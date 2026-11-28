//! Persistent Disk Outbox Queue (`outbox.json`) for Zero-RAM Deferred Delivery.
//!
//! When the target paired device is powered OFF and:
//! 1. The transfer exceeds the 256 MiB Cloudflare R2 Free Tier per-message cap (e.g., 15 GB video), OR
//! 2. No cloud mailbox URL is configured (100% pure local mode),
//!
//! the transfer job is persisted atomically to `outbox.json` (`0 MB` idle RAM) and automatically
//! flushed P2P / E2EE the next time the user opens LinDrop.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartDeliveryMode {
    /// Target device was online on LAN -> streamed directly via mTLS 1.3 (`0` cloud bytes).
    DirectLanP2p,
    /// Target device was powered off -> uploaded E2EE (`ChaCha20-Poly1305`) to R2 Mailbox.
    EncryptedCloudMailbox,
    /// Target device was powered off & file > cloud cap (or no cloud URL) -> saved in local Outbox.
    LocalDiskOutbox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxJob {
    pub job_id: String,
    pub target_peer_fp: String,
    pub target_peer_name: String,
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub clipboard_text: Option<String>,
    pub total_bytes: u64,
    pub created_at_unix_secs: u64,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct OutboxStore {
    jobs: BTreeMap<String, OutboxJob>,
}

impl OutboxStore {
    pub fn load_or_default(path: &Path) -> io::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn save_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        fs::write(&tmp_path, payload)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn enqueue(&mut self, job: OutboxJob) {
        self.jobs.insert(job.job_id.clone(), job);
    }

    pub fn remove(&mut self, job_id: &str) -> bool {
        self.jobs.remove(job_id).is_some()
    }

    pub fn update_error(&mut self, job_id: &str, err: String) {
        if let Some(j) = self.jobs.get_mut(job_id) {
            j.last_error = Some(err);
        }
    }

    pub fn list(&self) -> Vec<OutboxJob> {
        let mut items: Vec<OutboxJob> = self.jobs.values().cloned().collect();
        items.sort_by_key(|j| j.created_at_unix_secs);
        items
    }

    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}
