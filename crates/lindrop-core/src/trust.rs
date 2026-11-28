use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::protocol::Platform;
use crate::qr::verify_pair_complete_proof;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    /// Full 64-char SHA-256 hex fingerprint of peer's Ed25519 certificate SPKI.
    pub cert_fingerprint_hex: String,
    pub display_name: String,
    pub platform: Platform,
    /// When enabled, incoming files from this cryptographic identity skip manual prompt.
    pub auto_accept_files: bool,
    pub paired_at_unix_secs: u64,
    /// 64-char hex (256-bit) root secret from QR pairing for E2EE Offline Mailbox (`ChaCha20-Poly1305`).
    #[serde(default)]
    pub shared_secret_hex: Option<String>,
    /// Optional Cloudflare Worker + R2 Encrypted Mailbox base URL (`https://...`).
    #[serde(default)]
    pub mailbox_url: Option<String>,
    /// Last known LAN `IP:port` endpoint for instant Happy Eyeballs direct probe.
    #[serde(default)]
    pub last_known_addr: Option<String>,
}

impl TrustedPeer {
    pub fn shared_secret_bytes(&self) -> Option<[u8; 32]> {
        let hex_str = self.shared_secret_hex.as_deref()?;
        let raw = hex::decode(hex_str).ok()?;
        <[u8; 32]>::try_from(raw).ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingQrInvite {
    pub invite_id: String,
    pub shared_secret_hex: String,
    pub mailbox_url: Option<String>,
    pub created_at_unix_secs: u64,
}

impl PendingQrInvite {
    pub fn shared_secret_bytes(&self) -> Option<[u8; 32]> {
        let raw = hex::decode(&self.shared_secret_hex).ok()?;
        <[u8; 32]>::try_from(raw).ok()
    }
}

/// Cryptographically authenticated reverse-registration sent by the device that scanned
/// the QR code (`POST /v1/pair-complete` on LAN or `PairAck` via R2 Mailbox).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairCompletePayload {
    pub invite_id: String,
    pub responder_fp_hex: String,
    pub responder_name: String,
    pub responder_platform: Platform,
    #[serde(default)]
    pub responder_addr: Option<String>,
    #[serde(default)]
    pub mailbox_url: Option<String>,
    pub proof_hex: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TrustStore {
    peers: BTreeMap<String, TrustedPeer>,
    #[serde(default)]
    pub pending_invites: BTreeMap<String, PendingQrInvite>,
    #[serde(default)]
    pub default_mailbox_url: Option<String>,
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

    pub fn find_by_id_or_name(&self, query: &str) -> Option<&TrustedPeer> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        if q == "default-trusted" {
            return self.peers.values().next();
        }
        let q_lower = q.to_ascii_lowercase();
        if let Some(exact) = self.peers.get(&q_lower) {
            return Some(exact);
        }
        if q_lower.len() >= 8 {
            if let Some(prefix_match) = self
                .peers
                .iter()
                .find(|(k, _)| k.starts_with(&q_lower))
                .map(|(_, v)| v)
            {
                return Some(prefix_match);
            }
        }
        self.peers
            .values()
            .find(|p| p.display_name.eq_ignore_ascii_case(q))
    }

    pub fn update_last_known_addr(&mut self, fingerprint_hex: &str, addr: String) -> bool {
        if let Some(peer) = self.peers.get_mut(&fingerprint_hex.to_ascii_lowercase()) {
            peer.last_known_addr = Some(addr);
            return true;
        }
        false
    }

    pub fn register_pending_invite(&mut self, invite: PendingQrInvite) {
        // Bound pending unconsumed QR invites to max 8 entries
        while self.pending_invites.len() >= 8 {
            if let Some(oldest_key) = self
                .pending_invites
                .iter()
                .min_by_key(|(_, v)| v.created_at_unix_secs)
                .map(|(k, _)| k.clone())
            {
                self.pending_invites.remove(&oldest_key);
            } else {
                break;
            }
        }
        self.pending_invites.insert(invite.invite_id.clone(), invite);
    }

    /// Verifies incoming `PairCompletePayload` against pending QR invites and promotes
    /// the scanner into a permanent bidirectional `TrustedPeer`.
    pub fn accept_pair_complete(
        &mut self,
        payload: &PairCompletePayload,
        now_unix_secs: u64,
    ) -> Option<TrustedPeer> {
        let invite = self.pending_invites.get(&payload.invite_id)?.clone();
        let secret = invite.shared_secret_bytes()?;
        if !verify_pair_complete_proof(
            &secret,
            &payload.responder_fp_hex,
            &payload.responder_name,
            &payload.proof_hex,
        ) {
            return None;
        }

        self.pending_invites.remove(&payload.invite_id);
        let effective_mbx = payload
            .mailbox_url
            .clone()
            .or(invite.mailbox_url)
            .or_else(|| self.default_mailbox_url.clone());

        let peer = TrustedPeer {
            cert_fingerprint_hex: payload.responder_fp_hex.to_ascii_lowercase(),
            display_name: payload.responder_name.clone(),
            platform: payload.responder_platform,
            auto_accept_files: true,
            paired_at_unix_secs: now_unix_secs,
            shared_secret_hex: Some(invite.shared_secret_hex),
            mailbox_url: effective_mbx,
            last_known_addr: payload.responder_addr.clone(),
        };
        self.upsert(peer.clone());
        Some(peer)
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
