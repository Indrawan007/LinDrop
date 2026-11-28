//! `lindrop-ffi` — Android JNI & C-ABI Bridge with Zero-Copy FD-to-mTLS Streaming,
//! Permanent QR Pairing (`v=2`), and E2EE Offline Mailbox (`ChaCha20-Poly1305`).

#![allow(non_snake_case)]

use std::ffi::CStr;
use std::fs::File as StdFile;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::raw::c_char;
#[cfg(unix)]
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::RwLock as StdRwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use lindrop_core::identity::DeviceIdentity;
use lindrop_core::lan_http::{LanTransferClient, TransferControlHandle};
use lindrop_core::mailbox::{ChannelKeys, EncryptedMailboxClient, MAX_MAILBOX_FILE_BYTES};
use lindrop_core::manifest::select_compression_mode;
use lindrop_core::outbox::{OutboxJob, OutboxStore};
use lindrop_core::progress::ThrottledProgressTracker;
use lindrop_core::protocol::{
    FileManifestItem, FinalizeFileRequest, Platform, SessionKind, TransferSessionAnswer,
    TransferSessionOffer,
};
use lindrop_core::qr::{compute_pair_complete_proof, PermanentPairQr};
use lindrop_core::trust::{PairCompletePayload, PendingQrInvite, TrustStore, TrustedPeer};
use lindrop_core::LAN_STREAM_CHUNK_BYTES;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub type ProgressCallback = extern "C" fn(transferred: u64, total: u64, speed_bps: u64);

/// Streams a detached Unix/Android File Descriptor directly to a `lindropd` mTLS 1.3 server.
#[cfg(unix)]
pub fn send_detached_fd_over_lan(
    detached_fd: i32,
    peer_addr: SocketAddr,
    file_name: &str,
    sender_name: &str,
    total_bytes: u64,
    on_progress: Option<ProgressCallback>,
) -> i64 {
    if detached_fd < 0 {
        return -1;
    }
    let mut std_file = unsafe { StdFile::from_raw_fd(detached_fd) };
    stream_std_file_over_lan(
        &mut std_file,
        None,
        None,
        peer_addr,
        file_name,
        sender_name,
        total_bytes,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn stream_std_file_over_lan(
    std_file: &mut StdFile,
    identity_opt: Option<DeviceIdentity>,
    expected_peer_fp: Option<String>,
    peer_addr: SocketAddr,
    file_name: &str,
    sender_name: &str,
    total_bytes: u64,
    on_progress: Option<ProgressCallback>,
) -> i64 {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return -2;
    };

    rt.block_on(async move {
        let identity = match identity_opt {
            Some(id) => id,
            None => match DeviceIdentity::generate(sender_name) {
                Ok(id) => id,
                Err(_) => return -2,
            },
        };
        let Ok(client_cfg) = identity.build_mtls_client_config(expected_peer_fp) else {
            return -2;
        };
        let connector = TlsConnector::from(client_cfg);

        let Ok(Ok(tcp)) = tokio::time::timeout(
            std::time::Duration::from_millis(1800),
            TcpStream::connect(peer_addr),
        )
        .await
        else {
            return -2;
        };
        let _ = tcp.set_nodelay(true);
        let Ok(sni) = ServerName::try_from("lindrop.local") else {
            return -2;
        };
        let Ok(Ok(mut tls)) = tokio::time::timeout(
            std::time::Duration::from_millis(2500),
            connector.connect(sni, tcp),
        )
        .await
        else {
            return -2;
        };

        let session_id = format!(
            "and-{}",
            &blake3::hash(format!("{file_name}:{}", unix_now_secs()).as_bytes()).to_hex()[..12]
        );
        let offer = TransferSessionOffer {
            session_id: session_id.clone(),
            sender_name: sender_name.to_string(),
            sender_platform: Platform::Android,
            kind: SessionKind::Files,
            total_bytes,
            files: vec![FileManifestItem {
                file_id: 0,
                rel_path: file_name.to_string(),
                size: total_bytes,
                compression: select_compression_mode(Path::new(file_name), total_bytes),
                blake3: None,
            }],
        };

        let Ok(offer_json) = serde_json::to_vec(&offer) else {
            return -4;
        };
        if write_json_req(&mut tls, "POST", "/v1/sessions", &offer_json)
            .await
            .is_err()
        {
            return -2;
        }
        let Ok((status, ans_body)) = read_simple_http_resp(&mut tls).await else {
            return -2;
        };
        if status != 200 {
            return -3;
        }
        let Ok(answer) = serde_json::from_slice::<TransferSessionAnswer>(&ans_body) else {
            return -4;
        };
        if !answer.accepted {
            return -3;
        }

        let resume_at = answer
            .resume_offsets
            .get(&0)
            .copied()
            .unwrap_or(0)
            .min(total_bytes);
        let mut slab = vec![0u8; LAN_STREAM_CHUNK_BYTES];
        let mut hasher = blake3::Hasher::new();

        if resume_at > 0 {
            if std_file.seek(SeekFrom::Start(0)).is_err() {
                return -4;
            }
            let mut rem = resume_at;
            while rem > 0 {
                let n_req = (rem as usize).min(slab.len());
                let Ok(n) = std_file.read(&mut slab[..n_req]) else {
                    return -4;
                };
                if n == 0 {
                    break;
                }
                hasher.update(&slab[..n]);
                rem -= n as u64;
            }
        }
        if std_file.seek(SeekFrom::Start(resume_at)).is_err() {
            return -4;
        }

        let to_send = total_bytes - resume_at;
        let range_hdr = if total_bytes == 0 {
            "bytes */0".to_string()
        } else {
            format!("bytes {resume_at}-{}/{total_bytes}", total_bytes - 1)
        };
        let put_hdr = format!(
            "PUT /v1/sessions/{session_id}/files/0 HTTP/1.1\r\n\
             Host: lindrop.local\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Range: {range_hdr}\r\n\
             Content-Length: {to_send}\r\n\r\n"
        );
        if tls.write_all(put_hdr.as_bytes()).await.is_err() {
            return -4;
        }

        let mut tracker = ThrottledProgressTracker::new(session_id.clone(), total_bytes, resume_at);
        let mut rem_send = to_send;
        while rem_send > 0 {
            let n_req = (rem_send as usize).min(slab.len());
            let Ok(n) = std_file.read(&mut slab[..n_req]) else {
                return -4;
            };
            if n == 0 {
                return -4;
            }
            hasher.update(&slab[..n]);
            if tls.write_all(&slab[..n]).await.is_err() {
                return -4;
            }
            rem_send -= n as u64;

            if let Some(cb) = on_progress {
                if let Some(snap) = tracker.record_chunk(n as u64) {
                    cb(
                        snap.transferred_bytes,
                        snap.total_bytes,
                        snap.speed_bytes_per_sec,
                    );
                }
            }
        }
        let _ = tls.flush().await;

        let Ok((put_status, _)) = read_simple_http_resp(&mut tls).await else {
            return -4;
        };
        if put_status != 200 {
            return -4;
        }

        let fin = FinalizeFileRequest {
            blake3: hasher.finalize().to_hex().to_string(),
        };
        let Ok(fin_json) = serde_json::to_vec(&fin) else {
            return -4;
        };
        let fin_path = format!("/v1/sessions/{session_id}/files/0/finalize");
        if write_json_req(&mut tls, "POST", &fin_path, &fin_json)
            .await
            .is_err()
        {
            return -4;
        }
        let Ok((fin_status, _)) = read_simple_http_resp(&mut tls).await else {
            return -4;
        };
        if fin_status != 200 {
            return -4;
        }

        total_bytes as i64
    })
}

async fn write_json_req<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let hdr = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: lindrop.local\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    w.write_all(hdr.as_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await
}

async fn read_simple_http_resp<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<(u16, Vec<u8>)> {
    let mut head = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF",
            ));
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized header",
            ));
        }
    }
    let head_str = std::str::from_utf8(&head[..head.len() - 4])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        r.read_exact(&mut body).await?;
    }
    Ok((status, body))
}

#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn lindrop_send_detached_fd_c(
    detached_fd: i32,
    peer_endpoint_cstr: *const c_char,
    file_name_cstr: *const c_char,
    total_bytes: u64,
    on_progress: Option<ProgressCallback>,
) -> i64 {
    if peer_endpoint_cstr.is_null() || file_name_cstr.is_null() {
        return -1;
    }
    let Ok(endpoint) = unsafe { CStr::from_ptr(peer_endpoint_cstr) }.to_str() else {
        return -1;
    };
    let Ok(file_name) = unsafe { CStr::from_ptr(file_name_cstr) }.to_str() else {
        return -1;
    };
    let Ok(addr) = endpoint.parse::<SocketAddr>() else {
        return -1;
    };
    send_detached_fd_over_lan(
        detached_fd,
        addr,
        file_name,
        "Android-Device",
        total_bytes,
        on_progress,
    )
}

#[cfg(unix)]
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSendDetachedFdLan(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    detached_fd: jint,
    peer_endpoint: JString<'_>,
    file_name: JString<'_>,
    sender_name: JString<'_>,
    total_bytes: jlong,
) -> jlong {
    if total_bytes < 0 {
        return -1;
    }
    let Some(endpoint_str) = get_jstr(&mut env, &peer_endpoint) else {
        return -1;
    };
    let Some(file_name_str) = get_jstr(&mut env, &file_name) else {
        return -1;
    };
    let Some(sender_name_str) = get_jstr(&mut env, &sender_name) else {
        return -1;
    };
    let Ok(addr) = endpoint_str.parse::<SocketAddr>() else {
        return -1;
    };
    send_detached_fd_over_lan(
        detached_fd,
        addr,
        &file_name_str,
        &sender_name_str,
        total_bytes as u64,
        None,
    )
}

/// SmartSend JNI entrypoint (`1` = LAN P2P, `2` = E2EE Cloud Mailbox, `3` = Local Outbox, `<0` = Error).
/// Works seamlessly even when the paired Linux PC is completely powered OFF!
#[cfg(unix)]
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSmartSendDetachedFd(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    detached_fd: jint,
    state_dir: JString<'_>,
    target_peer_id: JString<'_>,
    live_lan_endpoint: JString<'_>,
    file_name: JString<'_>,
    sender_name: JString<'_>,
    total_bytes: jlong,
) -> jint {
    if detached_fd < 0 || total_bytes < 0 {
        return -1;
    }
    // Always wrap `detached_fd` immediately so kernel FD is closed deterministically on return!
    let mut std_file = unsafe { StdFile::from_raw_fd(detached_fd) };

    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return -1;
    };
    let Some(target_id_str) = get_jstr(&mut env, &target_peer_id) else {
        return -1;
    };
    let live_ep_str = get_jstr(&mut env, &live_lan_endpoint).unwrap_or_default();
    let Some(file_name_str) = get_jstr(&mut env, &file_name) else {
        return -1;
    };
    let Some(sender_name_str) = get_jstr(&mut env, &sender_name) else {
        return -1;
    };

    let base_dir = PathBuf::from(state_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let identity_path = base_dir.join("android_identity.json");
    let trust_path = base_dir.join("trusted_peers.json");
    let outbox_path = base_dir.join("outbox.json");

    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_path, &sender_name_str) else {
        return -2;
    };
    let mut trust_store = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    let paired_opt = trust_store.find_by_id_or_name(&target_id_str).cloned();

    // Candidate LAN SocketAddr: live mDNS endpoint -> explicit IP:port -> cached last_known_addr
    let candidate_lan: Option<SocketAddr> = live_ep_str
        .trim()
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| target_id_str.trim().parse::<SocketAddr>().ok())
        .or_else(|| {
            paired_opt
                .as_ref()
                .and_then(|p| p.last_known_addr.as_deref())
                .and_then(|s| s.parse::<SocketAddr>().ok())
        });

    // 1. Try instant LAN mTLS 1.3 first (`0` cloud bytes, full Wi-Fi speed!)
    if let Some(addr) = candidate_lan {
        let expected_fp = paired_opt.as_ref().map(|p| p.cert_fingerprint_hex.clone());
        let rc = stream_std_file_over_lan(
            &mut std_file,
            Some(identity.clone()),
            expected_fp,
            addr,
            &file_name_str,
            &sender_name_str,
            total_bytes as u64,
            None,
        );
        if rc >= 0 {
            if let Some(tp) = &paired_opt {
                trust_store.update_last_known_addr(&tp.cert_fingerprint_hex, addr.to_string());
                let _ = trust_store.save_atomic(&trust_path);
            }
            return 1; // Direct LAN P2P!
        }
    }

    // 2. Target Linux PC is powered OFF -> E2EE Cloud Mailbox (`ChaCha20-Poly1305`)!
    let Some(tp) = paired_opt else {
        return -3;
    };
    let effective_mbx = tp
        .mailbox_url
        .clone()
        .or_else(|| trust_store.default_mailbox_url.clone());

    if (total_bytes as u64) <= MAX_MAILBOX_FILE_BYTES {
        if let (Some(secret), Some(mbx_url)) = (tp.shared_secret_bytes(), effective_mbx) {
            if std_file.seek(SeekFrom::Start(0)).is_ok() {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    let keys = ChannelKeys::derive_directional(
                        &secret,
                        identity.fingerprint_hex(),
                        &tp.cert_fingerprint_hex,
                    );
                    let client = EncryptedMailboxClient::new(mbx_url);
                    let upload_res = rt.block_on(client.upload_single_reader(
                        &keys,
                        identity.fingerprint_hex(),
                        &sender_name_str,
                        Platform::Android,
                        &file_name_str,
                        total_bytes as u64,
                        &mut std_file,
                    ));
                    if upload_res.is_ok() {
                        return 2; // Stored E2EE in Cloudflare R2 Mailbox!
                    }
                }
            }
        }
    }

    // 3. Fallback: Stage to persistent local Outbox (`outbox.json`) for automatic delivery on next sync!
    if std_file.seek(SeekFrom::Start(0)).is_err() {
        return -4;
    }
    let outbox_files_dir = base_dir.join("outbox_staged");
    if std::fs::create_dir_all(&outbox_files_dir).is_err() {
        return -4;
    }
    let job_id = format!("and-ob-{}", unix_now_secs());
    let staged_dir = outbox_files_dir.join(&job_id);
    if std::fs::create_dir_all(&staged_dir).is_err() {
        return -4;
    }
    let safe_leaf = Path::new(&file_name_str)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    let staged_file_path = staged_dir.join(safe_leaf);

    let Ok(mut dst) = StdFile::create(&staged_file_path) else {
        return -4;
    };
    let mut copy_slab = vec![0u8; LAN_STREAM_CHUNK_BYTES];
    loop {
        let Ok(n) = std_file.read(&mut copy_slab) else {
            let _ = std::fs::remove_dir_all(&staged_dir);
            return -4;
        };
        if n == 0 {
            break;
        }
        if dst.write_all(&copy_slab[..n]).is_err() {
            let _ = std::fs::remove_dir_all(&staged_dir);
            return -4;
        }
    }
    let _ = dst.flush();

    let mut ob = OutboxStore::load_or_default(&outbox_path).unwrap_or_default();
    ob.enqueue(OutboxJob {
        job_id,
        target_peer_fp: tp.cert_fingerprint_hex,
        target_peer_name: tp.display_name,
        paths: vec![staged_file_path],
        clipboard_text: None,
        total_bytes: total_bytes as u64,
        created_at_unix_secs: unix_now_secs(),
        last_error: None,
    });
    if ob.save_atomic(&outbox_path).is_err() {
        return -4;
    }
    3 // Queued in Persistent Local Outbox!
}

/// Generates a `v=2` Permanent Pairing QR URI on Android (`lindrop://pair?v=2&...`).
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeGeneratePermanentQr(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
    device_name: JString<'_>,
    local_ip_port: JString<'_>,
    mailbox_url: JString<'_>,
) -> jstring {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return to_jstring(&mut env, "");
    };
    let dev_name = get_jstr(&mut env, &device_name).unwrap_or_else(|| "Android".into());
    let local_ep = get_jstr(&mut env, &local_ip_port).unwrap_or_default();
    let mbx_arg = get_jstr(&mut env, &mailbox_url).unwrap_or_default();

    let base_dir = PathBuf::from(state_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let identity_path = base_dir.join("android_identity.json");
    let trust_path = base_dir.join("trusted_peers.json");

    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_path, &dev_name) else {
        return to_jstring(&mut env, "");
    };
    let mut trust_store = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    let effective_mbx = if !mbx_arg.trim().is_empty() {
        let cleaned = mbx_arg.trim().trim_end_matches('/').to_string();
        trust_store.default_mailbox_url = Some(cleaned.clone());
        Some(cleaned)
    } else {
        trust_store.default_mailbox_url.clone()
    };

    let mut addrs = Vec::new();
    if let Ok(a) = local_ep.trim().parse::<SocketAddr>() {
        addrs.push(a);
    }

    let Ok(qr) = PermanentPairQr::generate(
        dev_name,
        Platform::Android,
        identity.fingerprint_hex().to_string(),
        addrs,
        effective_mbx.clone(),
    ) else {
        return to_jstring(&mut env, "");
    };

    if let Ok(invite_id) = qr.invite_id() {
        trust_store.register_pending_invite(PendingQrInvite {
            invite_id,
            shared_secret_hex: qr.shared_secret_hex.clone(),
            mailbox_url: effective_mbx,
            created_at_unix_secs: unix_now_secs(),
        });
        let _ = trust_store.save_atomic(&trust_path);
    }

    to_jstring(&mut env, &qr.to_uri())
}

/// Accepts a scanned `lindrop://pair?v=2&...` QR code on Android, stores the paired Linux PC
/// permanently, and completes 1-RTT reverse registration via LAN mTLS or R2 `PairAck`!
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeAcceptPermanentQr(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
    device_name: JString<'_>,
    qr_uri: JString<'_>,
) -> jstring {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return to_jstring(&mut env, "{\"ok\":false,\"error\":\"invalid state_dir\"}");
    };
    let dev_name = get_jstr(&mut env, &device_name).unwrap_or_else(|| "Android".into());
    let Some(uri_str) = get_jstr(&mut env, &qr_uri) else {
        return to_jstring(&mut env, "{\"ok\":false,\"error\":\"empty QR\"}");
    };

    let qr = match PermanentPairQr::from_uri(&uri_str) {
        Ok(q) => q,
        Err(e) => {
            let err_json = serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
            return to_jstring(&mut env, &err_json);
        }
    };
    let Ok(secret) = qr.shared_secret_bytes() else {
        return to_jstring(&mut env, "{\"ok\":false,\"error\":\"invalid QR key\"}");
    };
    let Ok(invite_id) = qr.invite_id() else {
        return to_jstring(&mut env, "{\"ok\":false,\"error\":\"invalid invite id\"}");
    };

    let base_dir = PathBuf::from(state_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let identity_path = base_dir.join("android_identity.json");
    let trust_path = base_dir.join("trusted_peers.json");

    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_path, &dev_name) else {
        return to_jstring(&mut env, "{\"ok\":false,\"error\":\"identity init failed\"}");
    };
    let mut trust_store = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    let effective_mbx = qr
        .mailbox_url
        .clone()
        .or_else(|| trust_store.default_mailbox_url.clone());

    if trust_store.default_mailbox_url.is_none() && effective_mbx.is_some() {
        trust_store.default_mailbox_url = effective_mbx.clone();
    }

    let peer = TrustedPeer {
        cert_fingerprint_hex: qr.cert_fingerprint_hex.clone(),
        display_name: qr.device_name.clone(),
        platform: qr.platform,
        auto_accept_files: true,
        paired_at_unix_secs: unix_now_secs(),
        shared_secret_hex: Some(qr.shared_secret_hex.clone()),
        mailbox_url: effective_mbx.clone(),
        last_known_addr: qr.local_addrs.first().map(ToString::to_string),
    };
    trust_store.upsert(peer.clone());
    let _ = trust_store.save_atomic(&trust_path);

    let my_fp = identity.fingerprint_hex().to_string();
    let proof_hex = compute_pair_complete_proof(&secret, &my_fp, &dev_name);
    let ack = PairCompletePayload {
        invite_id,
        responder_fp_hex: my_fp,
        responder_name: dev_name.clone(),
        responder_platform: Platform::Android,
        responder_addr: None,
        mailbox_url: effective_mbx.clone(),
        proof_hex,
    };

    let mut completed_lan = false;
    let mut queued_cloud_ack = false;
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        rt.block_on(async {
            let client = LanTransferClient::new(identity, dev_name, Platform::Android);
            for addr in &qr.local_addrs {
                if client
                    .send_pair_complete(*addr, Some(qr.cert_fingerprint_hex.clone()), &ack)
                    .await
                    .is_ok()
                {
                    completed_lan = true;
                    break;
                }
            }

            if !completed_lan {
                if let Some(mbx) = &effective_mbx {
                    let ack_keys = ChannelKeys::derive_pair_ack(&secret, &qr.cert_fingerprint_hex);
                    let mbx_client = EncryptedMailboxClient::new(mbx.clone());
                    if mbx_client.upload_pair_ack(&ack_keys, ack).await.is_ok() {
                        queued_cloud_ack = true;
                    }
                }
            }
        });
    }

    let res = serde_json::json!({
        "ok": true,
        "peer_name": peer.display_name,
        "peer_fp": peer.cert_fingerprint_hex,
        "completed_lan": completed_lan,
        "queued_cloud_ack": queued_cloud_ack,
    })
    .to_string();
    to_jstring(&mut env, &res)
}

#[derive(Serialize)]
struct AndroidPairedPeerView {
    peer_fp: String,
    display_name: String,
    last_known_addr: String,
    has_cloud_mailbox: bool,
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeListPairedPeersJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
) -> jstring {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return to_jstring(&mut env, "[]");
    };
    let trust_path = PathBuf::from(state_dir_str).join("trusted_peers.json");
    let ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    let default_mbx = ts.default_mailbox_url.is_some();

    let items: Vec<AndroidPairedPeerView> = ts
        .list()
        .into_iter()
        .map(|p| AndroidPairedPeerView {
            peer_fp: p.cert_fingerprint_hex.clone(),
            display_name: p.display_name.clone(),
            last_known_addr: p.last_known_addr.clone().unwrap_or_default(),
            has_cloud_mailbox: p.shared_secret_hex.is_some()
                && (p.mailbox_url.is_some() || default_mbx),
        })
        .collect();
    let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeGetDefaultMailboxUrl(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
) -> jstring {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return to_jstring(&mut env, "");
    };
    let trust_path = PathBuf::from(state_dir_str).join("trusted_peers.json");
    let ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    to_jstring(&mut env, ts.default_mailbox_url.as_deref().unwrap_or(""))
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSetDefaultMailboxUrl(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
    mailbox_url: JString<'_>,
) -> jint {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return -1;
    };
    let raw_url = get_jstr(&mut env, &mailbox_url).unwrap_or_default();
    let clean = raw_url.trim().trim_end_matches('/').to_string();
    let base_dir = PathBuf::from(state_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let trust_path = base_dir.join("trusted_peers.json");
    let mut ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    ts.default_mailbox_url = if clean.is_empty() { None } else { Some(clean) };
    if ts.save_atomic(&trust_path).is_ok() {
        0
    } else {
        -2
    }
}

/// Runs on `MainActivity` manual open (`0%` background battery drain!):
/// Pulls & `BLAKE3`-verifies offline E2EE files from Cloudflare R2, deletes them from R2,
/// and flushes any pending Android Outbox jobs.
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSyncOffline(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
    inbox_staging_dir: JString<'_>,
    device_name: JString<'_>,
) -> jstring {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return to_jstring(&mut env, "{}");
    };
    let Some(inbox_dir_str) = get_jstr(&mut env, &inbox_staging_dir) else {
        return to_jstring(&mut env, "{}");
    };
    let dev_name = get_jstr(&mut env, &device_name).unwrap_or_else(|| "Android".into());

    let base_dir = PathBuf::from(state_dir_str);
    let inbox_dir = PathBuf::from(inbox_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let _ = std::fs::create_dir_all(&inbox_dir);

    let identity_path = base_dir.join("android_identity.json");
    let trust_path = base_dir.join("trusted_peers.json");
    let outbox_path = base_dir.join("outbox.json");

    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_path, &dev_name) else {
        return to_jstring(&mut env, "{}");
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return to_jstring(&mut env, "{}");
    };

    let my_fp = identity.fingerprint_hex().to_string();
    let result_json = rt.block_on(async {
        let mut ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();
        let mut downloaded_files: Vec<String> = Vec::new();
        let mut clipboards: Vec<String> = Vec::new();
        let mut newly_paired: Vec<String> = Vec::new();

        // 1. Check pending QR invites for PairAck
        let pending_list: Vec<_> = ts.pending_invites.values().cloned().collect();
        for inv in pending_list {
            let Some(secret) = inv.shared_secret_bytes() else {
                continue;
            };
            let Some(mbx) = inv.mailbox_url.or_else(|| ts.default_mailbox_url.clone()) else {
                continue;
            };
            let ack_keys = ChannelKeys::derive_pair_ack(&secret, &my_fp);
            let client = EncryptedMailboxClient::new(mbx);
            if let Ok(pulled) = client.pull_and_ack_inbox(&ack_keys, &inbox_dir).await {
                for ack in pulled.pair_acks {
                    if let Some(peer) = ts.accept_pair_complete(&ack, unix_now_secs()) {
                        newly_paired.push(peer.display_name);
                    }
                }
            }
        }
        if !newly_paired.is_empty() {
            let _ = ts.save_atomic(&trust_path);
        }

        // 2. Pull E2EE offline files & clipboards
        let peers_list: Vec<TrustedPeer> = ts.list().into_iter().cloned().collect();
        for peer in &peers_list {
            let Some(secret) = peer.shared_secret_bytes() else {
                continue;
            };
            let Some(mbx) = peer
                .mailbox_url
                .clone()
                .or_else(|| ts.default_mailbox_url.clone())
            else {
                continue;
            };
            let inbox_keys =
                ChannelKeys::derive_directional(&secret, &peer.cert_fingerprint_hex, &my_fp);
            let client = EncryptedMailboxClient::new(mbx);
            if let Ok(pulled) = client.pull_and_ack_inbox(&inbox_keys, &inbox_dir).await {
                clipboards.extend(pulled.received_clipboards);
                for p in pulled.downloaded_files {
                    downloaded_files.push(p.to_string_lossy().into_owned());
                }
            }
        }

        // 3. Flush persistent Outbox jobs
        let mut ob = OutboxStore::load_or_default(&outbox_path).unwrap_or_default();
        let mut flushed_outbox = 0usize;
        for job in ob.list() {
            let Some(tp) = ts.get(&job.target_peer_fp).cloned() else {
                continue;
            };
            let mut sent = false;
            if let Some(addr) = tp
                .last_known_addr
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok())
            {
                let client =
                    LanTransferClient::new(identity.clone(), dev_name.clone(), Platform::Android);
                if let Some(clip_txt) = &job.clipboard_text {
                    sent = client
                        .send_clipboard(addr, Some(tp.cert_fingerprint_hex.clone()), clip_txt.clone())
                        .await
                        .is_ok();
                } else {
                    let ctrl = TransferControlHandle::new();
                    sent = client
                        .send_paths(
                            addr,
                            Some(tp.cert_fingerprint_hex.clone()),
                            job.job_id.clone(),
                            &job.paths,
                            &ctrl,
                            |_| {},
                        )
                        .await
                        .is_ok();
                }
            }

            if !sent && job.total_bytes <= MAX_MAILBOX_FILE_BYTES {
                if let (Some(secret), Some(mbx)) = (
                    tp.shared_secret_bytes(),
                    tp.mailbox_url
                        .clone()
                        .or_else(|| ts.default_mailbox_url.clone()),
                ) {
                    let keys = ChannelKeys::derive_directional(
                        &secret,
                        &my_fp,
                        &tp.cert_fingerprint_hex,
                    );
                    let client = EncryptedMailboxClient::new(mbx);
                    if let Some(clip_txt) = &job.clipboard_text {
                        sent = client
                            .upload_clipboard(&keys, &my_fp, &dev_name, Platform::Android, clip_txt.clone())
                            .await
                            .is_ok();
                    } else {
                        sent = client
                            .upload_paths(&keys, &my_fp, &dev_name, Platform::Android, &job.paths)
                            .await
                            .is_ok();
                    }
                }
            }

            if sent {
                flushed_outbox += 1;
                for p in &job.paths {
                    let _ = std::fs::remove_file(p);
                    if let Some(parent) = p.parent() {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
                ob.remove(&job.job_id);
            }
        }
        if flushed_outbox > 0 {
            let _ = ob.save_atomic(&outbox_path);
        }

        serde_json::json!({
            "downloaded_files": downloaded_files,
            "clipboards": clipboards,
            "newly_paired": newly_paired,
            "flushed_outbox": flushed_outbox,
            "pending_outbox": ob.len(),
        })
        .to_string()
    });

    to_jstring(&mut env, &result_json)
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSmartSendClipboard(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state_dir: JString<'_>,
    target_peer_id: JString<'_>,
    live_lan_endpoint: JString<'_>,
    sender_name: JString<'_>,
    text: JString<'_>,
) -> jint {
    let Some(state_dir_str) = get_jstr(&mut env, &state_dir) else {
        return -1;
    };
    let Some(target_id_str) = get_jstr(&mut env, &target_peer_id) else {
        return -1;
    };
    let live_ep_str = get_jstr(&mut env, &live_lan_endpoint).unwrap_or_default();
    let sender_str = get_jstr(&mut env, &sender_name).unwrap_or_else(|| "Android".into());
    let Some(text_str) = get_jstr(&mut env, &text) else {
        return -1;
    };

    let base_dir = PathBuf::from(state_dir_str);
    let _ = std::fs::create_dir_all(&base_dir);
    let identity_path = base_dir.join("android_identity.json");
    let trust_path = base_dir.join("trusted_peers.json");
    let outbox_path = base_dir.join("outbox.json");

    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_path, &sender_str) else {
        return -2;
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return -2;
    };

    let ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();
    let paired_opt = ts.find_by_id_or_name(&target_id_str).cloned();
    let candidate_lan: Option<SocketAddr> = live_ep_str
        .trim()
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| target_id_str.trim().parse::<SocketAddr>().ok())
        .or_else(|| {
            paired_opt
                .as_ref()
                .and_then(|p| p.last_known_addr.as_deref())
                .and_then(|s| s.parse::<SocketAddr>().ok())
        });

    rt.block_on(async move {
        if let Some(addr) = candidate_lan {
            let client =
                LanTransferClient::new(identity.clone(), sender_str.clone(), Platform::Android);
            let exp_fp = paired_opt.as_ref().map(|p| p.cert_fingerprint_hex.clone());
            if client.send_clipboard(addr, exp_fp, text_str.clone()).await.is_ok() {
                return 1;
            }
        }

        let Some(tp) = paired_opt else {
            return -3;
        };
        if let (Some(secret), Some(mbx)) = (
            tp.shared_secret_bytes(),
            tp.mailbox_url.or(ts.default_mailbox_url),
        ) {
            let keys = ChannelKeys::derive_directional(
                &secret,
                identity.fingerprint_hex(),
                &tp.cert_fingerprint_hex,
            );
            let client = EncryptedMailboxClient::new(mbx);
            if client
                .upload_clipboard(
                    &keys,
                    identity.fingerprint_hex(),
                    &sender_str,
                    Platform::Android,
                    text_str.clone(),
                )
                .await
                .is_ok()
            {
                return 2;
            }
        }

        let mut ob = OutboxStore::load_or_default(&outbox_path).unwrap_or_default();
        ob.enqueue(OutboxJob {
            job_id: format!("and-clip-{}", unix_now_secs()),
            target_peer_fp: tp.cert_fingerprint_hex,
            target_peer_name: tp.display_name,
            paths: Vec::new(),
            clipboard_text: Some(text_str),
            total_bytes: 0,
            created_at_unix_secs: unix_now_secs(),
            last_error: None,
        });
        if ob.save_atomic(&outbox_path).is_ok() {
            3
        } else {
            -4
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSendClipboardLan(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    peer_endpoint: JString<'_>,
    sender_name: JString<'_>,
    text: JString<'_>,
) -> jint {
    let Some(endpoint_str) = get_jstr(&mut env, &peer_endpoint) else {
        return -1;
    };
    let Some(sender_str) = get_jstr(&mut env, &sender_name) else {
        return -1;
    };
    let Some(text_str) = get_jstr(&mut env, &text) else {
        return -1;
    };

    let Ok(addr) = endpoint_str.parse::<SocketAddr>() else {
        return -1;
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return -2;
    };

    rt.block_on(async move {
        let Ok(identity) = DeviceIdentity::generate(&sender_str) else {
            return -2;
        };
        let client = LanTransferClient::new(identity, sender_str, Platform::Android);
        match client.send_clipboard(addr, None, text_str).await {
            Ok(()) => 0,
            Err(_) => -3,
        }
    })
}

static RECEIVER_STOP_NOTIFY: std::sync::OnceLock<
    std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>,
> = std::sync::OnceLock::new();

struct AndroidInboundHooks {
    staging_dir: PathBuf,
    trust_store_path: PathBuf,
    trust_store: StdRwLock<TrustStore>,
}

impl lindrop_core::lan_http::SessionHooks for AndroidInboundHooks {
    fn approve_session(
        &self,
        _peer_fingerprint_hex: &str,
        _offer: &TransferSessionOffer,
    ) -> bool {
        true
    }

    fn on_progress(&self, _snapshot: lindrop_core::progress::ProgressSnapshot) {}

    fn on_clipboard(
        &self,
        _peer_fingerprint_hex: &str,
        payload: lindrop_core::lan_http::ClipboardPayload,
    ) {
        let clip_file = self.staging_dir.join(".lindrop_clipboard.txt");
        let _ = std::fs::write(clip_file, payload.text.as_bytes());
    }

    fn on_pair_complete(
        &self,
        _peer_addr: Option<SocketAddr>,
        payload: PairCompletePayload,
    ) -> bool {
        let Ok(mut ts) = self.trust_store.write() else {
            return false;
        };
        if ts.accept_pair_complete(&payload, unix_now_secs()).is_some() {
            let _ = ts.save_atomic(&self.trust_store_path);
            return true;
        }
        false
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeRunReceiverServer(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    bind_port: jint,
    staging_dir: JString<'_>,
    device_name: JString<'_>,
) -> jint {
    if !(1..=65535).contains(&bind_port) {
        return -1;
    }
    let Some(dir_str) = get_jstr(&mut env, &staging_dir) else {
        return -1;
    };
    let Some(dev_name) = get_jstr(&mut env, &device_name) else {
        return -1;
    };
    let staging_path = PathBuf::from(dir_str);

    if std::fs::create_dir_all(&staging_path).is_err() {
        return -2;
    }

    let state_dir = staging_path
        .parent()
        .unwrap_or(&staging_path)
        .join("lindrop_state");
    let _ = std::fs::create_dir_all(&state_dir);
    let identity_file = state_dir.join("android_identity.json");
    let trust_path = state_dir.join("trusted_peers.json");
    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_file, &dev_name) else {
        return -2;
    };
    let ts = TrustStore::load_or_default(&trust_path).unwrap_or_default();

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return -3;
    };

    let notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let slot = RECEIVER_STOP_NOTIFY.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(std::sync::Arc::clone(&notify));
    }

    let hooks = std::sync::Arc::new(AndroidInboundHooks {
        staging_dir: staging_path.clone(),
        trust_store_path: trust_path,
        trust_store: StdRwLock::new(ts),
    });
    let server = lindrop_core::lan_http::LanTransferServer::new(identity, staging_path, hooks);
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], bind_port as u16));

    rt.block_on(async move {
        tokio::select! {
            res = server.serve(bind_addr) => {
                match res {
                    Ok(()) => 0,
                    Err(_) => -4,
                }
            }
            _ = notify.notified() => 0,
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeStopReceiverServer(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Some(slot) = RECEIVER_STOP_NOTIFY.get() {
        if let Ok(mut guard) = slot.lock() {
            if let Some(notify) = guard.take() {
                notify.notify_waiters();
            }
        }
    }
}

fn get_jstr(env: &mut JNIEnv<'_>, js: &JString<'_>) -> Option<String> {
    env.get_string(js).ok().map(Into::into)
}

fn to_jstring(env: &mut JNIEnv<'_>, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
