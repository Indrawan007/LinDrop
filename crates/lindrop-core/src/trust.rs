use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::protocol::Platform;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    /// Full 64-char SHA-256 hex fingerprint of peer's Ed25519 certificate SPKI.
    pub cert_fingerprint_hex: String,
    pub display_name: String,
    pub platform: Platform,
    /// When enabled, incoming files from this cryptographic identity skip manual prompt.
    pub auto_accept_files: bool,
    pub paired_at_unix_secs: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TrustStore {
    peers: BTreeMap<String, TrustedPeer>,
}

impl TrustStore {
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

    pub fn upsert(&mut self, peer: TrustedPeer) {
        self.peers
            .insert(peer.cert_fingerprint_hex.to_ascii_lowercase(), peer);
    }

    pub fn remove(&mut self, fingerprint_hex: &str) -> bool {
        self.peers
            .remove(&fingerprint_hex.to_ascii_lowercase())
            .is_some()
    }

    pub fn get(&self, fingerprint_hex: &str) -> Option<&TrustedPeer> {
        self.peers.get(&fingerprint_hex.to_ascii_lowercase())
    }

    pub fn should_auto_accept(&self, fingerprint_hex: &str) -> bool {
        self.get(fingerprint_hex)
            .map(|p| p.auto_accept_files)
            .unwrap_or(false)
    }

    pub fn list(&self) -> Vec<&TrustedPeer> {
        self.peers.values().collect()
    }
}
