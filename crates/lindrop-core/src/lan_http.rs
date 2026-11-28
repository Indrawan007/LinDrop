//! Zero-Bloat HTTP/1.1 Binary Range Server & Client over Mutual TLS 1.3 (`tokio-rustls`).
//!
//! Why direct HTTP/1.1 framing over `TlsStream` instead of `hyper` + `axum` + `reqwest`?
//! - Eliminates ~60 transitive dependencies and ~2.5 MB of binary bloat.
//! - True `O(1)` memory: a single `512 KiB` slab moves bytes straight between kernel file FDs
//!   and the TLS 1.3 socket with zero intermediate `Bytes` reference-counted heap clones.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, SeekFrom};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{info, warn};

use crate::identity::{sha256_fingerprint_hex, DeviceIdentity, IdentityError};
use crate::manifest::{build_zero_temp_manifest, sanitize_relative_path, ManifestError};
use crate::progress::{ProgressSnapshot, ThrottledProgressTracker, TransferState};
use crate::protocol::{
    FinalizeFileRequest, Platform, SessionKind, TransferSessionAnswer, TransferSessionOffer,
};
use crate::trust::PairCompletePayload;
use crate::LAN_STREAM_CHUNK_BYTES;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("identity / TLS error: {0}")]
    Identity(#[from] IdentityError),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("JSON protocol error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP wire error: {0}")]
    Http(String),
    #[error("peer rejected transfer: {0}")]
    Rejected(String),
    #[error("transfer cancelled by user")]
    Cancelled,
    #[error("BLAKE3 integrity mismatch for file_id {file_id}")]
    IntegrityMismatch { file_id: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardPayload {
    pub text: String,
    pub mime: String,
}

/// Lock-free Pause / Resume / Cancel handle shared between UI/IPC and active streaming task.
pub struct TransferControlHandle {
    state: AtomicU8,
    notify: Notify,
}

impl Default for TransferControlHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferControlHandle {
    const RUNNING: u8 = 0;
    const PAUSED: u8 = 1;
    const CANCELLED: u8 = 2;

    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::RUNNING),
            notify: Notify::new(),
        }
    }

    pub fn pause(&self) {
        self.state.store(Self::PAUSED, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn resume(&self) {
        self.state.store(Self::RUNNING, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn cancel(&self) {
        self.state.store(Self::CANCELLED, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub async fn wait_until_runnable(&self) -> Result<(), TransferError> {
        loop {
            match self.state.load(Ordering::SeqCst) {
                Self::RUNNING => return Ok(()),
                Self::CANCELLED => return Err(TransferError::Cancelled),
                Self::PAUSED => {
                    self.notify.notified().await;
                }
                _ => return Ok(()),
            }
        }
    }
}

/// Callback traits so Linux (`lindropd` D-Bus) and Android (`ForegroundService`) plug in cleanly.
pub trait SessionHooks: Send + Sync + 'static {
    fn approve_session(&self, peer_fingerprint_hex: &str, offer: &TransferSessionOffer) -> bool;
    fn on_progress(&self, snapshot: ProgressSnapshot);
    fn on_clipboard(&self, peer_fingerprint_hex: &str, payload: ClipboardPayload);
    fn on_pair_complete(&self, _peer_addr: Option<SocketAddr>, _payload: PairCompletePayload) -> bool {
        false
    }
}

struct ActiveInboundSession {
    offer: TransferSessionOffer,
    /// Stores computed full-file BLAKE3 hex after `PUT` finishes, checked on `finalize`.
    computed_hashes: HashMap<u32, String>,
}

pub struct LanTransferServer {
    identity: DeviceIdentity,
    download_dir: PathBuf,
    hooks: Arc<dyn SessionHooks>,
    sessions: Arc<Mutex<HashMap<String, ActiveInboundSession>>>,
}

impl LanTransferServer {
    pub fn new(
        identity: DeviceIdentity,
        download_dir: PathBuf,
        hooks: Arc<dyn SessionHooks>,
    ) -> Self {
        Self {
            identity,
            download_dir,
            hooks,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn serve(&self, bind_addr: SocketAddr) -> Result<(), TransferError> {
        let tls_cfg = self.identity.build_mtls_server_config()?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind(bind_addr).await?;
        info!(addr = %bind_addr, "mTLS 1.3 LAN transfer server listening");

        loop {
            let (tcp, peer_addr) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let download_dir = self.download_dir.clone();
            let hooks = Arc::clone(&self.hooks);
            let sessions = Arc::clone(&self.sessions);

            tokio::spawn(async move {
                match acceptor.accept(tcp).await {
                    Ok(tls_stream) => {
                        let peer_fp = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|c| sha256_fingerprint_hex(c.as_ref()))
                            .unwrap_or_default();

                        if let Err(err) = handle_inbound_connection(
                            tls_stream,
                            peer_fp,
                            Some(peer_addr),
                            download_dir,
                            hooks,
                            sessions,
                        )
                        .await
                        {
                            warn!(peer = %peer_addr, "LAN connection closed with error: {err}");
                        }
                    }
                    Err(err) => warn!(peer = %peer_addr, "mTLS 1.3 handshake rejected: {err}"),
                }
            });
        }
    }
}

async fn handle_inbound_connection<S>(
    mut stream: S,
    peer_fp: String,
    peer_addr: Option<SocketAddr>,
    download_dir: PathBuf,
    hooks: Arc<dyn SessionHooks>,
    sessions: Arc<Mutex<HashMap<String, ActiveInboundSession>>>,
) -> Result<(), TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(req_head) = read_http_head(&mut stream).await? else {
            return Ok(());
        };

        match (req_head.method.as_str(), req_head.path.as_str()) {
            ("POST", "/v1/pair-complete") => {
                let body = read_exact_body(&mut stream, &req_head, MAX_JSON_BODY_BYTES).await?;
                let mut payload: PairCompletePayload = serde_json::from_slice(&body)?;
                if payload.responder_addr.is_none() {
                    if let Some(pa) = peer_addr {
                        payload.responder_addr = Some(SocketAddr::new(pa.ip(), crate::DEFAULT_LAN_PORT).to_string());
                    }
                }
                if hooks.on_pair_complete(peer_addr, payload) {
                    write_empty_response(&mut stream, 200, "OK").await?;
                } else {
                    write_empty_response(&mut stream, 403, "Invalid QR Pair Proof").await?;
                }
            }

            ("POST", "/v1/sessions") => {
                let body = read_exact_body(&mut stream, &req_head, MAX_JSON_BODY_BYTES).await?;
                let offer: TransferSessionOffer = serde_json::from_slice(&body)?;

                // Validate all relative paths upfront before touching disk.
                for f in &offer.files {
                    sanitize_relative_path(&f.rel_path)?;
                }

                if !hooks.approve_session(&peer_fp, &offer) {
                    let ans = TransferSessionAnswer {
                        accepted: false,
                        resume_offsets: BTreeMap::new(),
                        reject_reason: Some("Declined by recipient".into()),
                    };
                    write_json_response(&mut stream, 403, "Forbidden", &ans).await?;
                    continue;
                }

                // Inspect existing `.lindrop.part` files for zero-rework byte-offset resume!
                let mut resume_offsets = BTreeMap::new();
                for f in &offer.files {
                    let clean_rel = sanitize_relative_path(&f.rel_path)?;
                    let part_path = part_file_path(&download_dir, &clean_rel);
                    let offset = match fs::metadata(&part_path).await {
                        Ok(meta) if meta.len() < f.size => meta.len(),
                        _ => 0,
                    };
                    resume_offsets.insert(f.file_id, offset);
                }

                sessions.lock().await.insert(
                    offer.session_id.clone(),
                    ActiveInboundSession {
                        offer,
                        computed_hashes: HashMap::new(),
                    },
                );

                let ans = TransferSessionAnswer {
                    accepted: true,
                    resume_offsets,
                    reject_reason: None,
                };
                write_json_response(&mut stream, 200, "OK", &ans).await?;
            }

            ("POST", "/v1/clipboard") => {
                let body = read_exact_body(&mut stream, &req_head, MAX_JSON_BODY_BYTES).await?;
                let clip: ClipboardPayload = serde_json::from_slice(&body)?;
                hooks.on_clipboard(&peer_fp, clip);
                write_empty_response(&mut stream, 200, "OK").await?;
            }

            ("PUT", path) if path.starts_with("/v1/sessions/") => {
                // Path format: /v1/sessions/{session_id}/files/{file_id}
                let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
                if segs.len() != 5 || segs[3] != "files" {
                    write_empty_response(&mut stream, 404, "Not Found").await?;
                    continue;
                }
                let session_id = segs[2].to_string();
                let file_id: u32 = segs[4]
                    .parse()
                    .map_err(|_| TransferError::Http("invalid file_id".into()))?;

                let (rel_path, total_session_bytes) = {
                    let guard = sessions.lock().await;
                    let Some(sess) = guard.get(&session_id) else {
                        write_empty_response(&mut stream, 404, "Session Not Found").await?;
                        continue;
                    };
                    let Some(item) = sess.offer.files.iter().find(|f| f.file_id == file_id) else {
                        write_empty_response(&mut stream, 404, "File Not Found").await?;
                        continue;
                    };
                    (item.rel_path.clone(), sess.offer.total_bytes)
                };

                let start_offset = req_head
                    .headers
                    .get("content-range")
                    .and_then(|v| parse_content_range_start(v))
                    .unwrap_or(0);
                let content_len = req_head.content_length;

                let clean_rel = sanitize_relative_path(&rel_path)?;
                let part_path = part_file_path(&download_dir, &clean_rel);
                if let Some(parent) = part_path.parent() {
                    fs::create_dir_all(parent).await?;
                }

                let mut file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(start_offset == 0)
                    .open(&part_path)
                    .await?;

                let mut hasher = blake3::Hasher::new();
                let mut slab = vec![0u8; LAN_STREAM_CHUNK_BYTES];

                // If resuming from `start_offset > 0`, hash existing `.part` prefix once so
                // full-file BLAKE3 verification remains 100% cryptographically intact!
                if start_offset > 0 {
                    file.seek(SeekFrom::Start(0)).await?;
                    let mut rem_prefix = start_offset;
                    while rem_prefix > 0 {
                        let to_read = (rem_prefix as usize).min(slab.len());
                        let n = file.read(&mut slab[..to_read]).await?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&slab[..n]);
                        rem_prefix -= n as u64;
                    }
                }
                file.seek(SeekFrom::Start(start_offset)).await?;

                let mut tracker = ThrottledProgressTracker::new(
                    session_id.clone(),
                    total_session_bytes,
                    start_offset,
                );
                let mut remaining = content_len;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(slab.len());
                    let n = stream.read(&mut slab[..to_read]).await?;
                    if n == 0 {
                        return Err(TransferError::Http("unexpected EOF during PUT stream".into()));
                    }
                    let chunk = &slab[..n];
                    hasher.update(chunk);
                    file.write_all(chunk).await?;
                    remaining -= n as u64;

                    if let Some(snap) = tracker.record_chunk(n as u64) {
                        hooks.on_progress(snap);
                    }
                }
                file.flush().await?;

                let digest_hex = hasher.finalize().to_hex().to_string();
                if let Some(sess) = sessions.lock().await.get_mut(&session_id) {
                    sess.computed_hashes.insert(file_id, digest_hex);
                }
                write_empty_response(&mut stream, 200, "OK").await?;
            }

            ("POST", path) if path.starts_with("/v1/sessions/") && path.ends_with("/finalize") => {
                // Path format: /v1/sessions/{session_id}/files/{file_id}/finalize
                let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
                if segs.len() != 6 || segs[3] != "files" {
                    write_empty_response(&mut stream, 404, "Not Found").await?;
                    continue;
                }
                let session_id = segs[2];
                let file_id: u32 = segs[4]
                    .parse()
                    .map_err(|_| TransferError::Http("invalid file_id".into()))?;
                let body = read_exact_body(&mut stream, &req_head, MAX_JSON_BODY_BYTES).await?;
                let fin: FinalizeFileRequest = serde_json::from_slice(&body)?;

                let verification = {
                    let guard = sessions.lock().await;
                    guard.get(session_id).and_then(|sess| {
                        let item = sess.offer.files.iter().find(|f| f.file_id == file_id)?;
                        let computed = sess.computed_hashes.get(&file_id)?.clone();
                        Some((item.rel_path.clone(), computed))
                    })
                };

                let Some((rel_path, computed_hex)) = verification else {
                    write_empty_response(&mut stream, 404, "Finalize Target Not Found").await?;
                    continue;
                };

                let clean_rel = sanitize_relative_path(&rel_path)?;
                let part_path = part_file_path(&download_dir, &clean_rel);
                let final_path = download_dir.join(&clean_rel);

                if computed_hex != fin.blake3.to_ascii_lowercase() {
                    let _ = fs::remove_file(&part_path).await;
                    write_empty_response(&mut stream, 422, "BLAKE3 Mismatch").await?;
                    return Err(TransferError::IntegrityMismatch { file_id });
                }

                fs::rename(&part_path, &final_path).await?;
                write_empty_response(&mut stream, 200, "OK").await?;
            }

            _ => {
                write_empty_response(&mut stream, 404, "Not Found").await?;
            }
        }
    }
}

/// High-throughput LAN mTLS 1.3 Client supporting multi-file / directory streaming,
/// automatic byte-offset resume, Pause/Resume/Cancel, and end-to-end BLAKE3 verification.
pub struct LanTransferClient {
    identity: DeviceIdentity,
    sender_name: String,
    sender_platform: Platform,
}

impl LanTransferClient {
    pub fn new(
        identity: DeviceIdentity,
        sender_name: impl Into<String>,
        sender_platform: Platform,
    ) -> Self {
        Self {
            identity,
            sender_name: sender_name.into(),
            sender_platform,
        }
    }

    pub async fn send_pair_complete(
        &self,
        peer_addr: SocketAddr,
        expected_peer_fp: Option<String>,
        payload: &PairCompletePayload,
    ) -> Result<(), TransferError> {
        let mut tls = self.connect_mtls(peer_addr, expected_peer_fp).await?;
        let body = serde_json::to_vec(payload)?;
        write_http_request(&mut tls, "POST", "/v1/pair-complete", &[], &body).await?;
        let resp = read_http_head(&mut tls)
            .await?
            .ok_or_else(|| TransferError::Http("empty response on /v1/pair-complete".into()))?;
        let _ = read_exact_body(&mut tls, &resp, MAX_JSON_BODY_BYTES).await?;
        if resp.status_code != 200 {
            return Err(TransferError::Rejected(format!(
                "pair-complete HTTP {}",
                resp.status_code
            )));
        }
        Ok(())
    }

    pub async fn send_clipboard(
        &self,
        peer_addr: SocketAddr,
        expected_peer_fp: Option<String>,
        text: String,
    ) -> Result<(), TransferError> {
        let mut tls = self.connect_mtls(peer_addr, expected_peer_fp).await?;
        let payload = ClipboardPayload {
            text,
            mime: "text/plain;charset=utf-8".into(),
        };
        let body = serde_json::to_vec(&payload)?;
        write_http_request(&mut tls, "POST", "/v1/clipboard", &[], &body).await?;
        let resp = read_http_head(&mut tls)
            .await?
            .ok_or_else(|| TransferError::Http("empty response on /v1/clipboard".into()))?;
        let _ = read_exact_body(&mut tls, &resp, MAX_JSON_BODY_BYTES).await?;
        if resp.status_code != 200 {
            return Err(TransferError::Rejected(format!("HTTP {}", resp.status_code)));
        }
        Ok(())
    }

    pub async fn send_paths<F>(
        &self,
        peer_addr: SocketAddr,
        expected_peer_fp: Option<String>,
        session_id: String,
        paths: &[PathBuf],
        control: &TransferControlHandle,
        mut on_progress: F,
    ) -> Result<(), TransferError>
    where
        F: FnMut(ProgressSnapshot),
    {
        let (local_files, total_bytes) = build_zero_temp_manifest(paths)?;
        let mut tls = self.connect_mtls(peer_addr, expected_peer_fp).await?;

        let offer = TransferSessionOffer {
            session_id: session_id.clone(),
            sender_name: self.sender_name.clone(),
            sender_platform: self.sender_platform,
            kind: SessionKind::Files,
            total_bytes,
            files: local_files.iter().map(|f| f.manifest.clone()).collect(),
        };

        let offer_bytes = serde_json::to_vec(&offer)?;
        write_http_request(&mut tls, "POST", "/v1/sessions", &[], &offer_bytes).await?;
        let ans_head = read_http_head(&mut tls)
            .await?
            .ok_or_else(|| TransferError::Http("connection closed waiting for approval".into()))?;
        let ans_body = read_exact_body(&mut tls, &ans_head, MAX_JSON_BODY_BYTES).await?;
        let answer: TransferSessionAnswer = serde_json::from_slice(&ans_body)?;

        if !answer.accepted {
            return Err(TransferError::Rejected(
                answer
                    .reject_reason
                    .unwrap_or_else(|| "Rejected by recipient".into()),
            ));
        }

        let initial_resumed: u64 = answer.resume_offsets.values().copied().sum();
        let mut tracker = ThrottledProgressTracker::new(session_id.clone(), total_bytes, initial_resumed);
        let mut slab = vec![0u8; LAN_STREAM_CHUNK_BYTES];

        for src in &local_files {
            control.wait_until_runnable().await?;

            let file_id = src.manifest.file_id;
            let file_size = src.manifest.size;
            let resume_at = answer
                .resume_offsets
                .get(&file_id)
                .copied()
                .unwrap_or(0)
                .min(file_size);

            let mut file = fs::File::open(&src.local_path).await?;
            let mut hasher = blake3::Hasher::new();

            // Hash skipped prefix locally if resuming so trailer BLAKE3 covers the entire file
            if resume_at > 0 {
                let mut rem = resume_at;
                while rem > 0 {
                    let to_read = (rem as usize).min(slab.len());
                    let n = file.read(&mut slab[..to_read]).await?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&slab[..n]);
                    rem -= n as u64;
                }
            }

            let to_send = file_size - resume_at;
            let put_path = format!("/v1/sessions/{session_id}/files/{file_id}");
            let range_hdr = if file_size == 0 {
                "bytes */0".to_string()
            } else {
                format!("bytes {resume_at}-{}/{file_size}", file_size.saturating_sub(1))
            };
            let req_headers = format!(
                "PUT {put_path} HTTP/1.1\r\n\
                 Host: lindrop.local\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Range: {range_hdr}\r\n\
                 Content-Length: {to_send}\r\n\r\n"
            );
            tls.write_all(req_headers.as_bytes()).await?;

            let mut rem_send = to_send;
            while rem_send > 0 {
                control.wait_until_runnable().await?;
                let to_read = (rem_send as usize).min(slab.len());
                let n = file.read(&mut slab[..to_read]).await?;
                if n == 0 {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "source file shrunk during transfer",
                    )));
                }
                let chunk = &slab[..n];
                hasher.update(chunk);
                tls.write_all(chunk).await?;
                rem_send -= n as u64;

                if let Some(snap) = tracker.record_chunk(n as u64) {
                    on_progress(snap);
                }
            }
            tls.flush().await?;

            let put_resp = read_http_head(&mut tls)
                .await?
                .ok_or_else(|| TransferError::Http("EOF after PUT stream".into()))?;
            let _ = read_exact_body(&mut tls, &put_resp, MAX_JSON_BODY_BYTES).await?;
            if put_resp.status_code != 200 {
                return Err(TransferError::Http(format!(
                    "PUT failed with HTTP {}",
                    put_resp.status_code
                )));
            }

            // Finalize & commit atomic rename after BLAKE3 verification
            let fin_req = FinalizeFileRequest {
                blake3: hasher.finalize().to_hex().to_string(),
            };
            let fin_body = serde_json::to_vec(&fin_req)?;
            let fin_path = format!("/v1/sessions/{session_id}/files/{file_id}/finalize");
            write_http_request(&mut tls, "POST", &fin_path, &[], &fin_body).await?;
            let fin_resp = read_http_head(&mut tls)
                .await?
                .ok_or_else(|| TransferError::Http("EOF after finalize".into()))?;
            let _ = read_exact_body(&mut tls, &fin_resp, MAX_JSON_BODY_BYTES).await?;
            if fin_resp.status_code != 200 {
                return Err(TransferError::IntegrityMismatch { file_id });
            }
        }

        on_progress(ProgressSnapshot {
            session_id,
            state: TransferState::Completed,
            transferred_bytes: total_bytes,
            total_bytes,
            speed_bytes_per_sec: 0,
            eta_seconds: Some(0),
        });

        Ok(())
    }

    async fn connect_mtls(
        &self,
        peer_addr: SocketAddr,
        expected_peer_fp: Option<String>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransferError> {
        let client_cfg = self.identity.build_mtls_client_config(expected_peer_fp)?;
        let connector = TlsConnector::from(client_cfg);
        let tcp = tokio::time::timeout(
            std::time::Duration::from_millis(1800),
            TcpStream::connect(peer_addr),
        )
        .await
        .map_err(|_| {
            TransferError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer LAN port unreachable (device offline or different network)",
            ))
        })??;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from("lindrop.local")
            .map_err(|e| TransferError::Http(e.to_string()))?;
        let tls = tokio::time::timeout(
            std::time::Duration::from_millis(2500),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| {
            TransferError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "mTLS handshake timed out",
            ))
        })??;
        Ok(tls)
    }
}

fn part_file_path(download_dir: &Path, clean_rel: &Path) -> PathBuf {
    let mut os = download_dir.join(clean_rel).into_os_string();
    os.push(".lindrop.part");
    PathBuf::from(os)
}

fn parse_content_range_start(val: &str) -> Option<u64> {
    // Format: "bytes 1048576-4194303/4194304"
    let rest = val.trim().strip_prefix("bytes ")?;
    let (start_str, _) = rest.split_once('-')?;
    start_str.parse::<u64>().ok()
}

struct HttpHead {
    method: String,
    path: String,
    status_code: u16,
    content_length: u64,
    headers: HashMap<String, String>,
    leftover_body: Vec<u8>,
}

async fn read_http_head<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<HttpHead>, TransferError> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];

    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(TransferError::Http("truncated HTTP header".into()));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(TransferError::Http("HTTP header exceeds 16 KiB limit".into()));
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let head_str = std::str::from_utf8(&buf[..buf.len() - 4])
        .map_err(|_| TransferError::Http("invalid UTF-8 in HTTP header".into()))?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| TransferError::Http("empty HTTP start line".into()))?;

    let mut method = String::new();
    let mut path = String::new();
    let mut status_code = 0u16;

    if first_line.starts_with("HTTP/") {
        let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
        if parts.len() < 2 {
            return Err(TransferError::Http("malformed HTTP status line".into()));
        }
        status_code = parts[1]
            .parse()
            .map_err(|_| TransferError::Http("invalid HTTP status code".into()))?;
    } else {
        let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
        if parts.len() < 2 {
            return Err(TransferError::Http("malformed HTTP request line".into()));
        }
        method = parts[0].to_string();
        path = parts[1].to_string();
    }

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    Ok(Some(HttpHead {
        method,
        path,
        status_code,
        content_length,
        headers,
        leftover_body: Vec::new(),
    }))
}

async fn read_exact_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    head: &HttpHead,
    max_bytes: usize,
) -> Result<Vec<u8>, TransferError> {
    if head.content_length == 0 {
        return Ok(Vec::new());
    }
    if head.content_length > max_bytes as u64 {
        return Err(TransferError::Http(format!(
            "HTTP JSON body {} exceeds max {max_bytes}",
            head.content_length
        )));
    }
    let len = head.content_length as usize;
    let mut out = vec![0u8; len];
    let pre = head.leftover_body.len().min(len);
    out[..pre].copy_from_slice(&head.leftover_body[..pre]);
    if pre < len {
        reader.read_exact(&mut out[pre..]).await?;
    }
    Ok(out)
}

async fn write_http_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut hdr = format!(
        "{method} {path} HTTP/1.1\r\nHost: lindrop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("\r\n");
    writer.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

async fn write_json_response<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    code: u16,
    reason: &str,
    payload: &T,
) -> Result<(), TransferError> {
    let body = serde_json::to_vec(payload)?;
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    writer.write_all(hdr.as_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_empty_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: u16,
    reason: &str,
) -> io::Result<()> {
    let hdr = format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\n\r\n");
    writer.write_all(hdr.as_bytes()).await?;
    writer.flush().await
}
