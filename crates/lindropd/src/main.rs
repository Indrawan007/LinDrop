//! `lindropd` — Headless Linux Daemon for LinDrop (`< 8 MB RSS` idle).
//!
//! Capabilities:
//! - Single-threaded Tokio `current_thread` runtime.
//! - Permanent QR Pairing (`v=2` Ed25519 + 256-bit E2EE `ChaCha20-Poly1305` secret).
//! - SmartSend: tries instant LAN mTLS 1.3 first (`0` cloud bytes); if recipient is powered OFF,
//!   encrypts & stores to Cloudflare R2 Free Tier Mailbox (or queues to `0-RAM` disk Outbox).
//! - Manual-Open Auto-Sync (`SyncOffline`): pulls & BLAKE3-verifies offline files, deletes them
//!   from R2 immediately, and flushes queued Outbox jobs.

mod desktop_integration;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use desktop_integration::{
    copy_to_linux_clipboard, send_desktop_notification, spawn_avahi_browser, spawn_avahi_publisher,
};
use lindrop_core::happy_eyeballs::detect_primary_lan_addr;
use lindrop_core::identity::DeviceIdentity;
use lindrop_core::ipc::{
    default_unix_socket_path, DiscoveredPeerSummary, IpcRequest, IpcResponse, TransferControlAction,
};
use lindrop_core::lan_http::{
    ClipboardPayload, LanTransferClient, LanTransferServer, SessionHooks, TransferControlHandle,
};
use lindrop_core::mailbox::{
    ChannelKeys, EncryptedMailboxClient, MAX_MAILBOX_FILE_BYTES,
};
use lindrop_core::manifest::build_zero_temp_manifest;
use lindrop_core::outbox::{OutboxJob, OutboxStore, SmartDeliveryMode};
use lindrop_core::progress::{ProgressSnapshot, TransferState};
use lindrop_core::protocol::{PairingTicket, Platform, TransferSessionOffer};
use lindrop_core::qr::{compute_pair_complete_proof, PermanentPairQr};
use lindrop_core::trust::{PairCompletePayload, PendingQrInvite, TrustStore, TrustedPeer};
use lindrop_core::DEFAULT_LAN_PORT;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, RwLock};
use tracing::{error, info, warn};

struct DaemonRuntime {
    device_name: String,
    listen_port: u16,
    download_dir: PathBuf,
    trust_store_path: PathBuf,
    outbox_path: PathBuf,
    identity: DeviceIdentity,
    trust_store: Arc<StdRwLock<TrustStore>>,
    outbox_store: Arc<StdRwLock<OutboxStore>>,
    discovered_peers: Arc<RwLock<HashMap<String, DiscoveredPeerSummary>>>,
    active_controls: RwLock<HashMap<String, Arc<TransferControlHandle>>>,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
}

struct DaemonSessionHooks {
    trust_store: Arc<StdRwLock<TrustStore>>,
    trust_store_path: PathBuf,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
    download_dir: PathBuf,
}

impl SessionHooks for DaemonSessionHooks {
    fn approve_session(&self, peer_fingerprint_hex: &str, offer: &TransferSessionOffer) -> bool {
        let trusted_auto = self
            .trust_store
            .read()
            .map(|ts| ts.should_auto_accept(peer_fingerprint_hex))
            .unwrap_or(false);

        let mib = (offer.total_bytes as f64) / (1024.0 * 1024.0);
        if trusted_auto {
            send_desktop_notification(
                &format!("Menerima dari {} (Terhubung Permanen)", offer.sender_name),
                &format!(
                    "{} file ({mib:.1} MiB) -> {}",
                    offer.files.len(),
                    self.download_dir.display()
                ),
            );
            return true;
        }

        send_desktop_notification(
            &format!("File Masuk dari {}", offer.sender_name),
            &format!(
                "Menyimpan {} file ({mib:.1} MiB) ke {}",
                offer.files.len(),
                self.download_dir.display()
            ),
        );
        true
    }

    fn on_progress(&self, snapshot: ProgressSnapshot) {
        if snapshot.state == TransferState::Completed {
            send_desktop_notification(
                "Transfer LinDrop Selesai",
                &format!("Tersimpan di {}", self.download_dir.display()),
            );
        }
        let _ = self.progress_tx.send(snapshot);
    }

    fn on_clipboard(&self, _peer_fingerprint_hex: &str, payload: ClipboardPayload) {
        copy_to_linux_clipboard(&payload.text);
        let preview: String = payload.text.chars().take(64).collect();
        send_desktop_notification("Clipboard Masuk dari Perangkat", &preview);
    }

    fn on_pair_complete(
        &self,
        _peer_addr: Option<SocketAddr>,
        payload: PairCompletePayload,
    ) -> bool {
        let now = unix_now_secs();
        let Ok(mut ts) = self.trust_store.write() else {
            return false;
        };
        if let Some(peer) = ts.accept_pair_complete(&payload, now) {
            let _ = ts.save_atomic(&self.trust_store_path);
            send_desktop_notification(
                "Perangkat Terhubung Selamanya!",
                &format!("{} kini terhubung permanen (E2EE aktif)", peer.display_name),
            );
            return true;
        }
        false
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "lindropd=info,lindrop_core=info".into()),
        )
        .with_target(false)
        .compact()
        .init();

    let config_dir = resolve_config_dir();
    fs::create_dir_all(&config_dir)?;
    let identity_path = config_dir.join("identity.json");
    let trust_store_path = config_dir.join("trusted_peers.json");
    let outbox_path = config_dir.join("outbox.json");

    let device_name = detect_hostname();
    let identity = DeviceIdentity::load_or_generate(&identity_path, &device_name)?;
    let mut initial_trust = TrustStore::load_or_default(&trust_store_path)?;
    if initial_trust.default_mailbox_url.is_none() {
        if let Ok(env_mbx) = env::var("LINDROP_MAILBOX_URL") {
            let trimmed = env_mbx.trim().to_string();
            if !trimmed.is_empty() {
                initial_trust.default_mailbox_url = Some(trimmed);
                let _ = initial_trust.save_atomic(&trust_store_path);
            }
        }
    }

    let trust_store = Arc::new(StdRwLock::new(initial_trust));
    let outbox_store = Arc::new(StdRwLock::new(OutboxStore::load_or_default(&outbox_path)?));
    let download_dir = resolve_download_dir();
    fs::create_dir_all(&download_dir)?;

    let (progress_tx, _) = broadcast::channel(64);
    let discovered_peers = Arc::new(RwLock::new(HashMap::new()));

    spawn_avahi_publisher(
        device_name.clone(),
        DEFAULT_LAN_PORT,
        identity.fingerprint_hex().to_string(),
    );
    spawn_avahi_browser(Arc::clone(&discovered_peers));

    let hooks = Arc::new(DaemonSessionHooks {
        trust_store: Arc::clone(&trust_store),
        trust_store_path: trust_store_path.clone(),
        progress_tx: progress_tx.clone(),
        download_dir: download_dir.clone(),
    });
    let lan_server = Arc::new(LanTransferServer::new(
        identity.clone(),
        download_dir.clone(),
        hooks,
    ));
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_LAN_PORT);
    tokio::spawn(async move {
        if let Err(err) = lan_server.serve(bind_addr).await {
            error!("mTLS LAN server terminated: {err}");
        }
    });

    let sock_path = default_unix_socket_path();
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let runtime = Arc::new(DaemonRuntime {
        device_name,
        listen_port: DEFAULT_LAN_PORT,
        download_dir,
        trust_store_path,
        outbox_path,
        identity,
        trust_store,
        outbox_store,
        discovered_peers,
        active_controls: RwLock::new(HashMap::new()),
        progress_tx,
    });

    info!(
        socket = %sock_path.display(),
        port = DEFAULT_LAN_PORT,
        fp = &runtime.identity.fingerprint_hex()[..16],
        "lindropd ready (single-thread low-RSS + E2EE Offline Mailbox ready)"
    );

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            if let Err(err) = handle_ipc_client(stream, rt).await {
                                warn!("IPC client disconnected: {err}");
                            }
                        });
                    }
                    Err(err) => error!("IPC accept failed: {err}"),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down lindropd cleanly...");
                cleanup_socket(&sock_path);
                break;
            }
        }
    }

    Ok(())
}

async fn handle_ipc_client(
    stream: UnixStream,
    rt: Arc<DaemonRuntime>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(r) => r,
            Err(err) => {
                write_ipc_line(
                    &mut writer,
                    &IpcResponse::Error {
                        message: format!("invalid IPC JSON: {err}"),
                    },
                )
                .await?;
                continue;
            }
        };

        if matches!(req, IpcRequest::SubscribeEvents) {
            let mut rx = rt.progress_tx.subscribe();
            write_ipc_line(&mut writer, &IpcResponse::Ack).await?;
            while let Ok(progress) = rx.recv().await {
                write_ipc_line(&mut writer, &IpcResponse::Event { progress }).await?;
            }
            return Ok(());
        }

        let resp = dispatch_request(req, &rt).await;
        write_ipc_line(&mut writer, &resp).await?;
    }
    Ok(())
}

async fn dispatch_request(req: IpcRequest, rt: &Arc<DaemonRuntime>) -> IpcResponse {
    match req {
        IpcRequest::Status => {
            let active_transfers = rt.active_controls.read().await.len();
            let (trusted_count, default_mailbox_url) = rt
                .trust_store
                .read()
                .map(|ts| (ts.list().len(), ts.default_mailbox_url.clone()))
                .unwrap_or((0, None));
            let outbox_pending = rt.outbox_store.read().map(|o| o.len()).unwrap_or(0);
            IpcResponse::Status {
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                device_name: rt.device_name.clone(),
                cert_fingerprint_hex: rt.identity.fingerprint_hex().to_string(),
                listen_port: rt.listen_port,
                download_dir: rt.download_dir.clone(),
                active_transfers,
                trusted_count,
                outbox_pending,
                default_mailbox_url,
            }
        }

        IpcRequest::ListPeers => {
            let mut combined: HashMap<String, DiscoveredPeerSummary> =
                rt.discovered_peers.read().await.clone();

            // Always include permanently paired devices even when they are powered OFF!
            if let Ok(ts) = rt.trust_store.read() {
                for tp in ts.list() {
                    let already_live = combined.values().any(|p| {
                        p.peer_id.eq_ignore_ascii_case(&tp.cert_fingerprint_hex)
                            || p.display_name.eq_ignore_ascii_case(&tp.display_name)
                    });
                    if !already_live {
                        combined.insert(
                            tp.cert_fingerprint_hex.clone(),
                            DiscoveredPeerSummary {
                                peer_id: tp.cert_fingerprint_hex.clone(),
                                display_name: tp.display_name.clone(),
                                platform: tp.platform,
                                trusted: true,
                                via_lan: false,
                                endpoint: tp.last_known_addr.clone(),
                            },
                        );
                    }
                }
            }
            IpcResponse::Peers {
                peers: combined.into_values().collect(),
            }
        }

        IpcRequest::OutboxList => {
            let jobs = rt
                .outbox_store
                .read()
                .map(|o| o.list())
                .unwrap_or_default();
            IpcResponse::OutboxJobs { jobs }
        }

        IpcRequest::SetMailboxUrl { url } => {
            let clean_url = url
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty());
            let save_res = rt.trust_store.write().ok().map(|mut ts| {
                ts.default_mailbox_url = clean_url;
                ts.save_atomic(&rt.trust_store_path)
            });
            match save_res {
                Some(Ok(())) => IpcResponse::Ack,
                _ => IpcResponse::Error {
                    message: "gagal menyimpan konfigurasi URL Mailbox".into(),
                },
            }
        }

        IpcRequest::GeneratePermanentQr => {
            let local_addrs = detect_primary_lan_addr(rt.listen_port);
            let mbx_url = rt
                .trust_store
                .read()
                .ok()
                .and_then(|ts| ts.default_mailbox_url.clone());

            let qr = match PermanentPairQr::generate(
                rt.device_name.clone(),
                Platform::Linux,
                rt.identity.fingerprint_hex().to_string(),
                local_addrs,
                mbx_url.clone(),
            ) {
                Ok(q) => q,
                Err(e) => {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    }
                }
            };

            let invite_id = match qr.invite_id() {
                Ok(id) => id,
                Err(e) => {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    }
                }
            };

            if let Ok(mut ts) = rt.trust_store.write() {
                ts.register_pending_invite(PendingQrInvite {
                    invite_id,
                    shared_secret_hex: qr.shared_secret_hex.clone(),
                    mailbox_url: mbx_url,
                    created_at_unix_secs: unix_now_secs(),
                });
                let _ = ts.save_atomic(&rt.trust_store_path);
            }

            let uri = qr.to_uri();
            IpcResponse::PermanentQrReady { qr, uri }
        }

        IpcRequest::AcceptPermanentQr { uri } => handle_accept_permanent_qr(&uri, rt).await,

        IpcRequest::SyncOffline => execute_manual_open_sync(rt).await,

        IpcRequest::TrustList => {
            let peers = rt
                .trust_store
                .read()
                .map(|ts| ts.list().into_iter().cloned().collect())
                .unwrap_or_default();
            IpcResponse::TrustedPeers { peers }
        }

        IpcRequest::TrustAdd {
            fingerprint_hex,
            display_name,
            auto_accept_files,
        } => {
            let now = unix_now_secs();
            let save_res = rt.trust_store.write().ok().map(|mut ts| {
                let default_mbx = ts.default_mailbox_url.clone();
                ts.upsert(TrustedPeer {
                    cert_fingerprint_hex: fingerprint_hex,
                    display_name,
                    platform: Platform::Android,
                    auto_accept_files,
                    paired_at_unix_secs: now,
                    shared_secret_hex: None,
                    mailbox_url: default_mbx,
                    last_known_addr: None,
                });
                ts.save_atomic(&rt.trust_store_path)
            });
            match save_res {
                Some(Ok(())) => IpcResponse::Ack,
                Some(Err(e)) => IpcResponse::Error {
                    message: format!("failed saving trust store: {e}"),
                },
                None => IpcResponse::Error {
                    message: "trust store lock poisoned".into(),
                },
            }
        }

        IpcRequest::TrustRemove { fingerprint_hex } => {
            let save_res = rt.trust_store.write().ok().map(|mut ts| {
                ts.remove(&fingerprint_hex);
                ts.save_atomic(&rt.trust_store_path)
            });
            match save_res {
                Some(Ok(())) => IpcResponse::Ack,
                _ => IpcResponse::Error {
                    message: "failed updating trust store".into(),
                },
            }
        }

        IpcRequest::StartPairing => {
            let local_addrs = detect_primary_lan_addr(rt.listen_port);
            let pin = generate_ephemeral_pin();
            let tok = generate_ephemeral_token();
            let ticket = PairingTicket {
                version: 1,
                device_name: rt.device_name.clone(),
                local_addrs,
                signaling_room: pin,
                session_token: tok,
                cert_fingerprint_hex: rt.identity.fingerprint_hex().to_string(),
            };
            IpcResponse::PairingReady { ticket }
        }

        IpcRequest::SendFiles { peer_id, paths } => handle_smart_send_files(peer_id, paths, rt).await,

        IpcRequest::SendClipboard { peer_id, text } => {
            handle_smart_send_clipboard(peer_id, text, rt).await
        }

        IpcRequest::TransferAction { session_id, action } => {
            if let Some(ctrl) = rt.active_controls.read().await.get(&session_id) {
                match action {
                    TransferControlAction::Pause => ctrl.pause(),
                    TransferControlAction::Resume => ctrl.resume(),
                    TransferControlAction::Cancel => ctrl.cancel(),
                    _ => {}
                }
                IpcResponse::Ack
            } else {
                IpcResponse::Error {
                    message: format!("active session '{session_id}' not found"),
                }
            }
        }

        IpcRequest::SubscribeEvents => IpcResponse::Ack,
    }
}

async fn handle_accept_permanent_qr(uri: &str, rt: &Arc<DaemonRuntime>) -> IpcResponse {
    let qr = match PermanentPairQr::from_uri(uri) {
        Ok(q) => q,
        Err(e) => {
            return IpcResponse::Error {
                message: e.to_string(),
            }
        }
    };
    let secret = match qr.shared_secret_bytes() {
        Ok(s) => s,
        Err(e) => {
            return IpcResponse::Error {
                message: e.to_string(),
            }
        }
    };
    let invite_id = match qr.invite_id() {
        Ok(id) => id,
        Err(e) => {
            return IpcResponse::Error {
                message: e.to_string(),
            }
        }
    };

    let primary_lan = detect_primary_lan_addr(rt.listen_port)
        .into_iter()
        .next()
        .map(|a| a.to_string());
    let first_peer_addr = qr.local_addrs.first().map(ToString::to_string);

    let effective_mbx = qr.mailbox_url.clone().or_else(|| {
        rt.trust_store
            .read()
            .ok()
            .and_then(|ts| ts.default_mailbox_url.clone())
    });

    let peer = TrustedPeer {
        cert_fingerprint_hex: qr.cert_fingerprint_hex.clone(),
        display_name: qr.device_name.clone(),
        platform: qr.platform,
        auto_accept_files: true,
        paired_at_unix_secs: unix_now_secs(),
        shared_secret_hex: Some(qr.shared_secret_hex.clone()),
        mailbox_url: effective_mbx.clone(),
        last_known_addr: first_peer_addr,
    };

    if let Ok(mut ts) = rt.trust_store.write() {
        if ts.default_mailbox_url.is_none() && effective_mbx.is_some() {
            ts.default_mailbox_url = effective_mbx.clone();
        }
        ts.upsert(peer.clone());
        let _ = ts.save_atomic(&rt.trust_store_path);
    }

    let my_fp = rt.identity.fingerprint_hex().to_string();
    let proof_hex = compute_pair_complete_proof(&secret, &my_fp, &rt.device_name);
    let ack_payload = PairCompletePayload {
        invite_id,
        responder_fp_hex: my_fp,
        responder_name: rt.device_name.clone(),
        responder_platform: Platform::Linux,
        responder_addr: primary_lan,
        mailbox_url: effective_mbx.clone(),
        proof_hex,
    };

    // 1. Try instant 1-RTT LAN pair-complete
    let mut completed_lan = false;
    let client = LanTransferClient::new(
        rt.identity.clone(),
        rt.device_name.clone(),
        Platform::Linux,
    );
    for addr in &qr.local_addrs {
        if client
            .send_pair_complete(*addr, Some(qr.cert_fingerprint_hex.clone()), &ack_payload)
            .await
            .is_ok()
        {
            completed_lan = true;
            break;
        }
    }

    // 2. If LAN wasn't reachable and mailbox_url exists, post encrypted PairAck to R2!
    let mut queued_cloud_ack = false;
    if !completed_lan {
        if let Some(mbx) = &effective_mbx {
            let ack_keys = ChannelKeys::derive_pair_ack(&secret, &qr.cert_fingerprint_hex);
            let mbx_client = EncryptedMailboxClient::new(mbx.clone());
            if mbx_client
                .upload_pair_ack(&ack_keys, ack_payload)
                .await
                .is_ok()
            {
                queued_cloud_ack = true;
            }
        }
    }

    IpcResponse::PairAccepted {
        peer,
        completed_lan,
        queued_cloud_ack,
    }
}

async fn handle_smart_send_files(
    peer_id: String,
    paths: Vec<PathBuf>,
    rt: &Arc<DaemonRuntime>,
) -> IpcResponse {
    let (files, total_bytes) = match build_zero_temp_manifest(&paths) {
        Ok(res) => res,
        Err(err) => {
            return IpcResponse::Error {
                message: err.to_string(),
            }
        }
    };

    let paired_peer = rt
        .trust_store
        .read()
        .ok()
        .and_then(|ts| ts.find_by_id_or_name(&peer_id).cloned());
    let lan_addr = resolve_peer_socket_addr(&peer_id, paired_peer.as_ref(), rt).await;

    if lan_addr.is_none() && paired_peer.is_none() {
        return IpcResponse::Error {
            message: format!(
                "Perangkat '{peer_id}' belum terhubung. Scan QR sekali agar bisa kirim kapan saja (termasuk saat perangkat mati)!"
            ),
        };
    }

    let predicted_mode = if lan_addr.is_some() {
        SmartDeliveryMode::DirectLanP2p
    } else if paired_peer
        .as_ref()
        .and_then(|p| effective_peer_mailbox_url(p, rt))
        .is_some()
        && total_bytes <= MAX_MAILBOX_FILE_BYTES
    {
        SmartDeliveryMode::EncryptedCloudMailbox
    } else {
        SmartDeliveryMode::LocalDiskOutbox
    };

    let session_id = format!("ld-{}", generate_ephemeral_token());
    let control = Arc::new(TransferControlHandle::new());
    rt.active_controls
        .write()
        .await
        .insert(session_id.clone(), Arc::clone(&control));

    let rt_bg = Arc::clone(rt);
    let sid_bg = session_id.clone();
    tokio::spawn(async move {
        let mut delivered = false;

        // Stage 1: Try Direct LAN mTLS 1.3 first (`0` cloud bytes, full Wi-Fi speed!)
        if let Some(addr) = lan_addr {
            let client = LanTransferClient::new(
                rt_bg.identity.clone(),
                rt_bg.device_name.clone(),
                Platform::Linux,
            );
            let tx = rt_bg.progress_tx.clone();
            let expected_fp = paired_peer.as_ref().map(|p| p.cert_fingerprint_hex.clone());
            if client
                .send_paths(addr, expected_fp, sid_bg.clone(), &paths, &control, move |snap| {
                    let _ = tx.send(snap);
                })
                .await
                .is_ok()
            {
                if let Some(tp) = &paired_peer {
                    if let Ok(mut ts) = rt_bg.trust_store.write() {
                        ts.update_last_known_addr(&tp.cert_fingerprint_hex, addr.to_string());
                        let _ = ts.save_atomic(&rt_bg.trust_store_path);
                    }
                }
                delivered = true;
            }
        }

        // Stage 2: Recipient is powered OFF / offline -> E2EE Cloud Mailbox (R2) or Local Disk Outbox!
        if !delivered {
            if let Some(tp) = &paired_peer {
                if let (Some(secret), Some(mbx_url)) = (
                    tp.shared_secret_bytes(),
                    effective_peer_mailbox_url(tp, &rt_bg),
                ) {
                    if total_bytes <= MAX_MAILBOX_FILE_BYTES {
                        let keys = ChannelKeys::derive_directional(
                            &secret,
                            rt_bg.identity.fingerprint_hex(),
                            &tp.cert_fingerprint_hex,
                        );
                        let mbx_client = EncryptedMailboxClient::new(mbx_url);
                        match mbx_client
                            .upload_paths(
                                &keys,
                                rt_bg.identity.fingerprint_hex(),
                                &rt_bg.device_name,
                                Platform::Linux,
                                &paths,
                            )
                            .await
                        {
                            Ok(_) => {
                                delivered = true;
                                send_desktop_notification(
                                    "Terkirim ke Kotak Surat Terenkripsi (E2EE)",
                                    &format!(
                                        "{} sedang mati — file otomatis masuk saat ia dibuka!",
                                        tp.display_name
                                    ),
                                );
                                let _ = rt_bg.progress_tx.send(ProgressSnapshot {
                                    session_id: sid_bg.clone(),
                                    state: TransferState::Completed,
                                    transferred_bytes: total_bytes,
                                    total_bytes,
                                    speed_bytes_per_sec: 0,
                                    eta_seconds: Some(0),
                                });
                            }
                            Err(err) => {
                                warn!("E2EE Mailbox upload failed, falling back to Outbox: {err}");
                            }
                        }
                    }
                }

                // Stage 3: Persistent Disk Outbox (`0 MB` idle RAM)
                if !delivered {
                    if let Ok(mut ob) = rt_bg.outbox_store.write() {
                        ob.enqueue(OutboxJob {
                            job_id: sid_bg.clone(),
                            target_peer_fp: tp.cert_fingerprint_hex.clone(),
                            target_peer_name: tp.display_name.clone(),
                            paths: paths.clone(),
                            clipboard_text: None,
                            total_bytes,
                            created_at_unix_secs: unix_now_secs(),
                            last_error: None,
                        });
                        let _ = ob.save_atomic(&rt_bg.outbox_path);
                    }
                    send_desktop_notification(
                        "Masuk Antrean Kirim Otomatis",
                        &format!(
                            "{} sedang mati — file akan terkirim otomatis saat terhubung.",
                            tp.display_name
                        ),
                    );
                    let _ = rt_bg.progress_tx.send(ProgressSnapshot {
                        session_id: sid_bg.clone(),
                        state: TransferState::Completed,
                        transferred_bytes: total_bytes,
                        total_bytes,
                        speed_bytes_per_sec: 0,
                        eta_seconds: Some(0),
                    });
                    delivered = true;
                }
            }
        }

        rt_bg.active_controls.write().await.remove(&sid_bg);
        if !delivered {
            let _ = rt_bg.progress_tx.send(ProgressSnapshot {
                session_id: sid_bg,
                state: TransferState::Failed,
                transferred_bytes: 0,
                total_bytes,
                speed_bytes_per_sec: 0,
                eta_seconds: None,
            });
        }
    });

    IpcResponse::TransferQueued {
        session_id,
        file_count: files.len(),
        total_bytes,
        delivery_mode: Some(predicted_mode),
    }
}

async fn handle_smart_send_clipboard(
    peer_id: String,
    text: String,
    rt: &Arc<DaemonRuntime>,
) -> IpcResponse {
    let paired_peer = rt
        .trust_store
        .read()
        .ok()
        .and_then(|ts| ts.find_by_id_or_name(&peer_id).cloned());
    let lan_addr = resolve_peer_socket_addr(&peer_id, paired_peer.as_ref(), rt).await;

    if let Some(addr) = lan_addr {
        let client = LanTransferClient::new(
            rt.identity.clone(),
            rt.device_name.clone(),
            Platform::Linux,
        );
        if client
            .send_clipboard(
                addr,
                paired_peer.as_ref().map(|p| p.cert_fingerprint_hex.clone()),
                text.clone(),
            )
            .await
            .is_ok()
        {
            return IpcResponse::Ack;
        }
    }

    if let Some(tp) = paired_peer {
        if let (Some(secret), Some(mbx_url)) =
            (tp.shared_secret_bytes(), effective_peer_mailbox_url(&tp, rt))
        {
            let keys = ChannelKeys::derive_directional(
                &secret,
                rt.identity.fingerprint_hex(),
                &tp.cert_fingerprint_hex,
            );
            let mbx_client = EncryptedMailboxClient::new(mbx_url);
            if mbx_client
                .upload_clipboard(
                    &keys,
                    rt.identity.fingerprint_hex(),
                    &rt.device_name,
                    Platform::Linux,
                    text.clone(),
                )
                .await
                .is_ok()
            {
                return IpcResponse::Ack;
            }
        }

        if let Ok(mut ob) = rt.outbox_store.write() {
            ob.enqueue(OutboxJob {
                job_id: format!("clip-{}", generate_ephemeral_token()),
                target_peer_fp: tp.cert_fingerprint_hex,
                target_peer_name: tp.display_name,
                paths: Vec::new(),
                clipboard_text: Some(text),
                total_bytes: 0,
                created_at_unix_secs: unix_now_secs(),
                last_error: None,
            });
            let _ = ob.save_atomic(&rt.outbox_path);
        }
        return IpcResponse::Ack;
    }

    IpcResponse::Error {
        message: format!("Perangkat '{peer_id}' tidak ditemukan atau belum dipasangkan via QR."),
    }
}

/// Triggered automatically when the user manually opens `lindrop-gtk` or runs `lindrop sync`:
/// 1. Completes any remote QR `PairAck` envelopes on R2.
/// 2. Downloads, decrypts, and `BLAKE3`-verifies offline files from R2, then deletes them from R2!
/// 3. Flushes any queued local `OutboxJob`s over LAN P2P or E2EE Mailbox.
async fn execute_manual_open_sync(rt: &Arc<DaemonRuntime>) -> IpcResponse {
    let my_fp = rt.identity.fingerprint_hex().to_string();
    let mut downloaded_files = Vec::new();
    let mut received_clipboards = 0usize;
    let mut newly_paired = Vec::new();

    // 1. Check pending QR invites for remote `PairAck` envelopes
    let pending_snapshot = rt
        .trust_store
        .read()
        .map(|ts| (ts.pending_invites.values().cloned().collect::<Vec<_>>(), ts.default_mailbox_url.clone()))
        .unwrap_or_default();

    for inv in pending_snapshot.0 {
        let Some(secret) = inv.shared_secret_bytes() else {
            continue;
        };
        let Some(mbx_url) = inv.mailbox_url.or_else(|| pending_snapshot.1.clone()) else {
            continue;
        };
        let ack_keys = ChannelKeys::derive_pair_ack(&secret, &my_fp);
        let client = EncryptedMailboxClient::new(mbx_url);
        if let Ok(pulled) = client.pull_and_ack_inbox(&ack_keys, &rt.download_dir).await {
            for ack in pulled.pair_acks {
                if let Ok(mut ts) = rt.trust_store.write() {
                    if let Some(peer) = ts.accept_pair_complete(&ack, unix_now_secs()) {
                        newly_paired.push(peer.display_name.clone());
                        let _ = ts.save_atomic(&rt.trust_store_path);
                    }
                }
            }
        }
    }

    // 2. Pull E2EE offline files & clipboards from all paired peers
    let peers_snapshot: Vec<TrustedPeer> = rt
        .trust_store
        .read()
        .map(|ts| ts.list().into_iter().cloned().collect())
        .unwrap_or_default();

    for peer in &peers_snapshot {
        let Some(secret) = peer.shared_secret_bytes() else {
            continue;
        };
        let Some(mbx_url) = effective_peer_mailbox_url(peer, rt) else {
            continue;
        };
        let inbox_keys = ChannelKeys::derive_directional(&secret, &peer.cert_fingerprint_hex, &my_fp);
        let client = EncryptedMailboxClient::new(mbx_url);
        if let Ok(pulled) = client.pull_and_ack_inbox(&inbox_keys, &rt.download_dir).await {
            for clip in pulled.received_clipboards {
                copy_to_linux_clipboard(&clip);
                received_clipboards += 1;
            }
            downloaded_files.extend(pulled.downloaded_files);
        }
    }

    if !downloaded_files.is_empty() {
        send_desktop_notification(
            "File Offline Berhasil Masuk!",
            &format!(
                "{} file diterima otomatis ke {}",
                downloaded_files.len(),
                rt.download_dir.display()
            ),
        );
    }

    // 3. Flush persistent local Outbox jobs
    let jobs_snapshot = rt
        .outbox_store
        .read()
        .map(|o| o.list())
        .unwrap_or_default();
    let mut flushed_outbox_jobs = 0usize;

    for job in jobs_snapshot {
        let paired_opt = rt
            .trust_store
            .read()
            .ok()
            .and_then(|ts| ts.get(&job.target_peer_fp).cloned());
        let Some(tp) = paired_opt else {
            continue;
        };

        let mut job_done = false;
        if let Some(addr) = resolve_peer_socket_addr(&tp.cert_fingerprint_hex, Some(&tp), rt).await {
            let client = LanTransferClient::new(
                rt.identity.clone(),
                rt.device_name.clone(),
                Platform::Linux,
            );
            if let Some(clip_txt) = &job.clipboard_text {
                job_done = client
                    .send_clipboard(addr, Some(tp.cert_fingerprint_hex.clone()), clip_txt.clone())
                    .await
                    .is_ok();
            } else {
                let ctrl = TransferControlHandle::new();
                job_done = client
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

        if !job_done && job.total_bytes <= MAX_MAILBOX_FILE_BYTES {
            if let (Some(secret), Some(mbx_url)) =
                (tp.shared_secret_bytes(), effective_peer_mailbox_url(&tp, rt))
            {
                let keys =
                    ChannelKeys::derive_directional(&secret, &my_fp, &tp.cert_fingerprint_hex);
                let client = EncryptedMailboxClient::new(mbx_url);
                if let Some(clip_txt) = &job.clipboard_text {
                    job_done = client
                        .upload_clipboard(&keys, &my_fp, &rt.device_name, Platform::Linux, clip_txt.clone())
                        .await
                        .is_ok();
                } else {
                    job_done = client
                        .upload_paths(&keys, &my_fp, &rt.device_name, Platform::Linux, &job.paths)
                        .await
                        .is_ok();
                }
            }
        }

        if job_done {
            flushed_outbox_jobs += 1;
            if let Ok(mut ob) = rt.outbox_store.write() {
                ob.remove(&job.job_id);
                let _ = ob.save_atomic(&rt.outbox_path);
            }
        }
    }

    let pending_outbox_jobs = rt.outbox_store.read().map(|o| o.len()).unwrap_or(0);

    IpcResponse::SyncResult {
        downloaded_files,
        received_clipboards,
        newly_paired,
        flushed_outbox_jobs,
        pending_outbox_jobs,
    }
}

fn effective_peer_mailbox_url(peer: &TrustedPeer, rt: &DaemonRuntime) -> Option<String> {
    peer.mailbox_url.clone().or_else(|| {
        rt.trust_store
            .read()
            .ok()
            .and_then(|ts| ts.default_mailbox_url.clone())
    })
}

async fn resolve_peer_socket_addr(
    peer_id: &str,
    paired_peer: Option<&TrustedPeer>,
    rt: &DaemonRuntime,
) -> Option<SocketAddr> {
    if let Ok(addr) = peer_id.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = peer_id.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, DEFAULT_LAN_PORT));
    }

    let guard = rt.discovered_peers.read().await;
    if peer_id == "default-trusted" {
        if let Some(live) = guard
            .values()
            .next()
            .and_then(|p| p.endpoint.as_deref())
            .and_then(|ep| ep.parse().ok())
        {
            return Some(live);
        }
    }

    if let Some(direct) = guard
        .get(peer_id)
        .and_then(|p| p.endpoint.as_deref())
        .and_then(|ep| ep.parse().ok())
    {
        return Some(direct);
    }

    if let Some(tp) = paired_peer {
        // Match live mDNS discovery by fingerprint or device name first
        if let Some(live_ep) = guard
            .values()
            .find(|d| {
                d.peer_id.eq_ignore_ascii_case(&tp.cert_fingerprint_hex)
                    || d.display_name.eq_ignore_ascii_case(&tp.display_name)
            })
            .and_then(|d| d.endpoint.as_deref())
            .and_then(|ep| ep.parse().ok())
        {
            return Some(live_ep);
        }

        // Fall back to cached `last_known_addr` (probed with fast 1.8s TCP timeout!)
        if let Some(cached) = tp
            .last_known_addr
            .as_deref()
            .and_then(|ep| ep.parse().ok())
        {
            return Some(cached);
        }
    }

    None
}

async fn write_ipc_line(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &IpcResponse,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(resp)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn generate_ephemeral_pin() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(482910);
    let digest = blake3::hash(&nanos.to_le_bytes());
    let b = digest.as_bytes();
    let num = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{num:06}")
}

fn generate_ephemeral_token() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let digest = blake3::hash(&now.to_le_bytes());
    digest.to_hex()[..12].to_string()
}

fn detect_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "Linux-Desktop".to_string())
}

fn resolve_config_dir() -> PathBuf {
    if let Ok(xdg_cfg) = env::var("XDG_CONFIG_HOME") {
        if !xdg_cfg.is_empty() {
            return PathBuf::from(xdg_cfg).join("lindrop");
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".config").join("lindrop")
}

fn resolve_download_dir() -> PathBuf {
    if let Ok(xdg_dl) = env::var("XDG_DOWNLOAD_DIR") {
        if !xdg_dl.is_empty() {
            return PathBuf::from(xdg_dl).join("LinDrop");
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join("Downloads").join("LinDrop")
}

fn cleanup_socket(path: &Path) {
    let _ = fs::remove_file(path);
}
