use std::env;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::outbox::{OutboxJob, SmartDeliveryMode};
use crate::progress::ProgressSnapshot;
use crate::protocol::{PairingTicket, Platform};
use crate::qr::PermanentPairQr;
use crate::trust::TrustedPeer;

/// Resolves the secure per-user runtime Unix Domain Socket path (`0600` permissions):
/// `$XDG_RUNTIME_DIR/lindrop.sock` (typically `/run/user/1000/lindrop.sock`).
pub fn default_unix_socket_path() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("lindrop.sock");
        }
    }
    let user = env::var("USER").unwrap_or_else(|_| "local".into());
    env::temp_dir().join(format!("lindrop-{user}.sock"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeerSummary {
    pub peer_id: String,
    pub display_name: String,
    pub platform: Platform,
    pub trusted: bool,
    pub via_lan: bool,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferControlAction {
    Accept,
    Reject,
    Pause,
    Resume,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    ListPeers,
    StartPairing,
    GeneratePermanentQr,
    AcceptPermanentQr {
        uri: String,
    },
    SetMailboxUrl {
        url: Option<String>,
    },
    SyncOffline,
    OutboxList,
    SendFiles {
        peer_id: String,
        paths: Vec<PathBuf>,
    },
    SendClipboard {
        peer_id: String,
        text: String,
    },
    TransferAction {
        session_id: String,
        action: TransferControlAction,
    },
    TrustList,
    TrustAdd {
        fingerprint_hex: String,
        display_name: String,
        auto_accept_files: bool,
    },
    TrustRemove {
        fingerprint_hex: String,
    },
    SubscribeEvents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status {
        daemon_version: String,
        device_name: String,
        cert_fingerprint_hex: String,
        listen_port: u16,
        download_dir: PathBuf,
        active_transfers: usize,
        trusted_count: usize,
        #[serde(default)]
        outbox_pending: usize,
        #[serde(default)]
        default_mailbox_url: Option<String>,
    },
    Peers {
        peers: Vec<DiscoveredPeerSummary>,
    },
    TrustedPeers {
        peers: Vec<TrustedPeer>,
    },
    OutboxJobs {
        jobs: Vec<OutboxJob>,
    },
    PairingReady {
        ticket: PairingTicket,
    },
    PermanentQrReady {
        qr: PermanentPairQr,
        uri: String,
    },
    PairAccepted {
        peer: TrustedPeer,
        completed_lan: bool,
        queued_cloud_ack: bool,
    },
    SyncResult {
        downloaded_files: Vec<PathBuf>,
        received_clipboards: usize,
        newly_paired: Vec<String>,
        flushed_outbox_jobs: usize,
        pending_outbox_jobs: usize,
    },
    TransferQueued {
        session_id: String,
        file_count: usize,
        total_bytes: u64,
        #[serde(default)]
        delivery_mode: Option<SmartDeliveryMode>,
    },
    Event {
        progress: ProgressSnapshot,
    },
    Ack,
    Error {
        message: String,
    },
}
