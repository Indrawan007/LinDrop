//! `lindropd` — Headless Linux Background Daemon for LinDrop.
//!
//! Engineered for `< 8 MB RSS` idle memory:
//! - Single-threaded Tokio `current_thread` runtime (no 16-thread pool overhead).
//! - Holds zero GTK/Wayland/GPU resources; uses D-Bus / CLI portals for notifications & clipboard.
//! - Serves mTLS 1.3 HTTP Range transfers on `0.0.0.0:53317` and IPC on `$XDG_RUNTIME_DIR/lindrop.sock`.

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
use lindrop_core::manifest::build_zero_temp_manifest;
use lindrop_core::progress::{ProgressSnapshot, TransferState};
use lindrop_core::protocol::{PairingTicket, Platform, TransferSessionOffer};
use lindrop_core::trust::{TrustStore, TrustedPeer};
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
    identity: DeviceIdentity,
    trust_store: Arc<StdRwLock<TrustStore>>,
    discovered_peers: Arc<RwLock<HashMap<String, DiscoveredPeerSummary>>>,
    active_controls: RwLock<HashMap<String, Arc<TransferControlHandle>>>,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
}

struct DaemonSessionHooks {
    trust_store: Arc<StdRwLock<TrustStore>>,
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
                &format!("Receiving from {} (Trusted)", offer.sender_name),
                &format!("{} file(s) ({mib:.1} MiB) -> {}", offer.files.len(), self.download_dir.display()),
            );
            return true;
        }

        // Default LAN TOFU notification when running headless
        send_desktop_notification(
            &format!("Incoming Drop from {}", offer.sender_name),
            &format!("Streaming {} file(s) ({mib:.1} MiB) to {}", offer.files.len(), self.download_dir.display()),
        );
        true
    }

    fn on_progress(&self, snapshot: ProgressSnapshot) {
        if snapshot.state == TransferState::Completed {
            send_desktop_notification(
                "LinDrop Transfer Complete",
                &format!("Saved to {}", self.download_dir.display()),
            );
        }
        let _ = self.progress_tx.send(snapshot);
    }

    fn on_clipboard(&self, _peer_fingerprint_hex: &str, payload: ClipboardPayload) {
        copy_to_linux_clipboard(&payload.text);
        let preview: String = payload.text.chars().take(64).collect();
        send_desktop_notification("Clipboard Received from Android", &preview);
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

    let device_name = detect_hostname();
    let identity = DeviceIdentity::load_or_generate(&identity_path, &device_name)?;
    let trust_store = Arc::new(StdRwLock::new(TrustStore::load_or_default(&trust_store_path)?));
    let download_dir = resolve_download_dir();
    fs::create_dir_all(&download_dir)?;

    let (progress_tx, _) = broadcast::channel(64);
    let discovered_peers = Arc::new(RwLock::new(HashMap::new()));

    // Spawn conflict-free Avahi mDNS registration & discovery
    spawn_avahi_publisher(
        device_name.clone(),
        DEFAULT_LAN_PORT,
        identity.fingerprint_hex().to_string(),
    );
    spawn_avahi_browser(Arc::clone(&discovered_peers));

    // Spawn mTLS 1.3 LAN HTTP Range Server
    let hooks = Arc::new(DaemonSessionHooks {
        trust_store: Arc::clone(&trust_store),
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

    // Bind Unix Domain Socket IPC (`0600`)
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
        identity,
        trust_store,
        discovered_peers,
        active_controls: RwLock::new(HashMap::new()),
        progress_tx,
    });

    info!(
        socket = %sock_path.display(),
        port = DEFAULT_LAN_PORT,
        fp = &runtime.identity.fingerprint_hex()[..16],
        "lindropd ready (single-thread low-RSS mode)"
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

        // Streaming subscription mode (`SubscribeEvents`) keeps emitting 10 Hz ProgressSnapshots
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
            let trusted_count = rt
                .trust_store
                .read()
                .map(|ts| ts.list().len())
                .unwrap_or(0);
            IpcResponse::Status {
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                device_name: rt.device_name.clone(),
                cert_fingerprint_hex: rt.identity.fingerprint_hex().to_string(),
                listen_port: rt.listen_port,
                download_dir: rt.download_dir.clone(),
                active_transfers,
                trusted_count,
            }
        }

        IpcRequest::ListPeers => {
            let peers = rt.discovered_peers.read().await.values().cloned().collect();
            IpcResponse::Peers { peers }
        }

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
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let save_res = rt.trust_store.write().ok().map(|mut ts| {
                ts.upsert(TrustedPeer {
                    cert_fingerprint_hex: fingerprint_hex,
                    display_name,
                    platform: Platform::Android,
                    auto_accept_files,
                    paired_at_unix_secs: now,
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

        IpcRequest::SendFiles { peer_id, paths } => {
            let (files, total_bytes) = match build_zero_temp_manifest(&paths) {
                Ok(res) => res,
                Err(err) => {
                    return IpcResponse::Error {
                        message: err.to_string(),
                    }
                }
            };

            let Some(peer_addr) = resolve_peer_socket_addr(&peer_id, rt).await else {
                return IpcResponse::Error {
                    message: format!(
                        "peer '{peer_id}' not found on LAN (pass IP:port e.g. 192.168.1.50:53317 or scan device first)"
                    ),
                };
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
                let client = LanTransferClient::new(
                    rt_bg.identity.clone(),
                    rt_bg.device_name.clone(),
                    Platform::Linux,
                );
                let tx = rt_bg.progress_tx.clone();
                let res = client
                    .send_paths(peer_addr, None, sid_bg.clone(), &paths, &control, move |snap| {
                        let _ = tx.send(snap);
                    })
                    .await;

                rt_bg.active_controls.write().await.remove(&sid_bg);
                if let Err(err) = res {
                    warn!(session = %sid_bg, "Outbound transfer failed: {err}");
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
            }
        }

        IpcRequest::SendClipboard { peer_id, text } => {
            let Some(peer_addr) = resolve_peer_socket_addr(&peer_id, rt).await else {
                return IpcResponse::Error {
                    message: format!("peer '{peer_id}' not found (pass IP:port or discovered peer name)"),
                };
            };
            let client = LanTransferClient::new(
                rt.identity.clone(),
                rt.device_name.clone(),
                Platform::Linux,
            );
            match client.send_clipboard(peer_addr, None, text).await {
                Ok(()) => IpcResponse::Ack,
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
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

async fn resolve_peer_socket_addr(peer_id: &str, rt: &DaemonRuntime) -> Option<SocketAddr> {
    if let Ok(addr) = peer_id.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = peer_id.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, DEFAULT_LAN_PORT));
    }
    let guard = rt.discovered_peers.read().await;
    if peer_id == "default-trusted" {
        return guard
            .values()
            .next()
            .and_then(|p| p.endpoint.as_deref())
            .and_then(|ep| ep.parse().ok());
    }
    guard
        .get(peer_id)
        .and_then(|p| p.endpoint.as_deref())
        .and_then(|ep| ep.parse().ok())
}

async fn write_ipc_line(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &IpcResponse,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(resp)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await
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
