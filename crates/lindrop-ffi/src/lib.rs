//! `lindrop-ffi` — Android JNI & C-ABI Bridge with True Zero-Copy FD-to-mTLS Streaming.
//!
//! Data path when sharing a 4 GB 4K video from Android Gallery to Linux:
//! 1. Kotlin opens `content://media/...` via `ContentResolver.openFileDescriptor(uri, "r")`.
//! 2. Kotlin transfers raw kernel FD ownership via `pfd.detachFd()` into JNI.
//! 3. Rust wraps `detached_fd` (`File::from_raw_fd`), dials `lindropd` over **mTLS 1.3**,
//!    negotiates `POST /v1/sessions` (respecting any `.lindrop.part` byte-offset resume!),
//!    streams chunks directly from the kernel FD into the TLS 1.3 socket using a single
//!    `512 KiB` slab (`O(1)` memory), and verifies end-to-end `BLAKE3` on `/finalize`.
//! 4. `File::drop` deterministically closes `detached_fd` — **0 bytes copied to `/cache`**.

#![allow(non_snake_case)]

use std::ffi::CStr;
use std::fs::File as StdFile;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::os::raw::c_char;
#[cfg(unix)]
use std::os::fd::FromRawFd;
use std::path::Path;

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong};
use jni::JNIEnv;
use lindrop_core::identity::DeviceIdentity;
use lindrop_core::manifest::select_compression_mode;
use lindrop_core::progress::ThrottledProgressTracker;
use lindrop_core::protocol::{
    FileManifestItem, FinalizeFileRequest, Platform, SessionKind, TransferSessionAnswer,
    TransferSessionOffer,
};
use lindrop_core::LAN_STREAM_CHUNK_BYTES;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub type ProgressCallback = extern "C" fn(transferred: u64, total: u64, speed_bps: u64);

/// Streams a detached Unix/Android File Descriptor directly to a `lindropd` mTLS 1.3 server.
///
/// Returns total transferred/verified bytes on success, or negative error code on failure:
/// `-1` invalid arguments, `-2` connection/TLS error, `-3` rejected by peer, `-4` stream/BLAKE3 error.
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

    // Take sole ownership of the kernel FD immediately so even early returns close it cleanly!
    let mut std_file = unsafe { StdFile::from_raw_fd(detached_fd) };

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return -2;
    };

    rt.block_on(async move {
        let Ok(identity) = DeviceIdentity::generate(sender_name) else {
            return -2;
        };
        let Ok(client_cfg) = identity.build_mtls_client_config(None) else {
            return -2;
        };
        let connector = TlsConnector::from(client_cfg);

        let Ok(tcp) = TcpStream::connect(peer_addr).await else {
            return -2;
        };
        let _ = tcp.set_nodelay(true);
        let Ok(sni) = ServerName::try_from("lindrop.local") else {
            return -2;
        };
        let Ok(mut tls) = connector.connect(sni, tcp).await else {
            return -2;
        };

        let session_id = format!(
            "and-{}",
            &blake3::hash(file_name.as_bytes()).to_hex()[..12]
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

        let resume_at = answer.resume_offsets.get(&0).copied().unwrap_or(0).min(total_bytes);
        let mut slab = vec![0u8; LAN_STREAM_CHUNK_BYTES];
        let mut hasher = blake3::Hasher::new();

        // Hash any resumed prefix once so full-file BLAKE3 trailer remains exact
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
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF"));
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

/// C-ABI export for non-JVM native callers.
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

/// JNI entrypoint for `io.github.indrawan007.lindrop.core.LinDropNative.nativeSendDetachedFdLan`.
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
    let Ok(endpoint_rs) = env.get_string(&peer_endpoint) else {
        return -1;
    };
    let Ok(file_name_rs) = env.get_string(&file_name) else {
        return -1;
    };
    let Ok(sender_name_rs) = env.get_string(&sender_name) else {
        return -1;
    };
    let endpoint_str: String = endpoint_rs.into();
    let file_name_str: String = file_name_rs.into();
    let sender_name_str: String = sender_name_rs.into();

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

/// JNI entrypoint for sending quick clipboard/text from Android Share Sheet to `lindropd`.
#[no_mangle]
pub extern "system" fn Java_io_github_indrawan007_lindrop_core_LinDropNative_nativeSendClipboardLan(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    peer_endpoint: JString<'_>,
    sender_name: JString<'_>,
    text: JString<'_>,
) -> jint {
    let Ok(endpoint_rs) = env.get_string(&peer_endpoint) else {
        return -1;
    };
    let Ok(sender_rs) = env.get_string(&sender_name) else {
        return -1;
    };
    let Ok(text_rs) = env.get_string(&text) else {
        return -1;
    };
    let endpoint_str: String = endpoint_rs.into();
    let sender_str: String = sender_rs.into();
    let text_str: String = text_rs.into();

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
        let client = lindrop_core::lan_http::LanTransferClient::new(
            identity,
            sender_str,
            Platform::Android,
        );
        match client.send_clipboard(addr, None, text_str).await {
            Ok(()) => 0,
            Err(_) => -3,
        }
    })
}

static RECEIVER_STOP_NOTIFY: std::sync::OnceLock<std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>> =
    std::sync::OnceLock::new();

struct AndroidInboundHooks {
    staging_dir: std::path::PathBuf,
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
}

/// Runs the inbound mTLS 1.3 `LanTransferServer` (`Linux -> Android` direction) until
/// `nativeStopReceiverServer()` is called by `ReceiveForegroundService`.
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
    let Ok(dir_rs) = env.get_string(&staging_dir) else {
        return -1;
    };
    let Ok(name_rs) = env.get_string(&device_name) else {
        return -1;
    };
    let staging_path = std::path::PathBuf::from(String::from(dir_rs));
    let dev_name: String = name_rs.into();

    if std::fs::create_dir_all(&staging_path).is_err() {
        return -2;
    }

    let identity_file = staging_path.join("android_identity.json");
    let Ok(identity) = DeviceIdentity::load_or_generate(&identity_file, &dev_name) else {
        return -2;
    };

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

/// Signals `nativeRunReceiverServer` to stop cleanly and release port `53317`.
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
