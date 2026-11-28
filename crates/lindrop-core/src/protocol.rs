use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{WEBRTC_FRAME_HEADER_BYTES, WEBRTC_MAX_FRAME_BYTES};

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid QR pairing URI: {0}")]
    InvalidQrUri(String),
    #[error("frame exceeds maximum SCTP size ({0} > {WEBRTC_MAX_FRAME_BYTES})")]
    FrameTooLarge(usize),
    #[error("frame shorter than 16-byte header ({0} bytes)")]
    FrameTooShort(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Android,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionMode {
    /// Zero CPU overhead for pre-compressed media/archives (.mp4, .jpg, .apk, .zip, etc.).
    None,
    /// Ultra-fast LZ4 stream compression for compressible text/raw assets.
    Lz4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifestItem {
    pub file_id: u32,
    pub rel_path: String,
    pub size: u64,
    pub compression: CompressionMode,
    /// Optional upfront BLAKE3 hex digest; when streaming live from Android FD,
    /// verified via finalize trailer so the file is read only once.
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionKind {
    Files,
    Clipboard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferSessionOffer {
    pub session_id: String,
    pub sender_name: String,
    pub sender_platform: Platform,
    pub kind: SessionKind,
    pub total_bytes: u64,
    pub files: Vec<FileManifestItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferSessionAnswer {
    pub accepted: bool,
    /// Maps `file_id` -> existing `.lindrop.part` byte offset for native zero-rework resume.
    pub resume_offsets: BTreeMap<u32, u64>,
    pub reject_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizeFileRequest {
    pub blake3: String,
}

/// Unified QR Payload supporting Happy Eyeballs (simultaneous LAN direct + WebRTC fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingTicket {
    pub version: u8,
    pub device_name: String,
    pub local_addrs: Vec<SocketAddr>,
    pub signaling_room: String,
    pub session_token: String,
    pub cert_fingerprint_hex: String,
}

impl PairingTicket {
    /// Encodes into `lindrop://pair?v=1&name=...&addrs=...&room=...&tok=...&fp=...`
    pub fn to_uri(&self) -> String {
        let addrs = self
            .local_addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "lindrop://pair?v={}&name={}&addrs={}&room={}&tok={}&fp={}",
            self.version,
            url_encode_simple(&self.device_name),
            addrs,
            self.signaling_room,
            self.session_token,
            self.cert_fingerprint_hex
        )
    }

    pub fn from_uri(uri: &str) -> Result<Self, ProtocolError> {
        let query = uri
            .strip_prefix("lindrop://pair?")
            .ok_or_else(|| ProtocolError::InvalidQrUri("missing lindrop://pair? prefix".into()))?;

        let mut params = BTreeMap::new();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                params.insert(k, v);
            }
        }

        let version = params
            .get("v")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(1);
        let device_name = params
            .get("name")
            .map(|s| url_decode_simple(s))
            .ok_or_else(|| ProtocolError::InvalidQrUri("missing name".into()))?;
        let room = params
            .get("room")
            .ok_or_else(|| ProtocolError::InvalidQrUri("missing room".into()))?
            .to_string();
        let tok = params
            .get("tok")
            .ok_or_else(|| ProtocolError::InvalidQrUri("missing tok".into()))?
            .to_string();
        let fp = params
            .get("fp")
            .ok_or_else(|| ProtocolError::InvalidQrUri("missing fp".into()))?
            .to_string();

        let mut local_addrs = Vec::new();
        if let Some(addrs_str) = params.get("addrs") {
            for raw in addrs_str.split(',').filter(|s| !s.is_empty()) {
                let addr = raw.parse::<SocketAddr>().map_err(|e| {
                    ProtocolError::InvalidQrUri(format!("invalid socket addr '{raw}': {e}"))
                })?;
                local_addrs.push(addr);
            }
        }

        Ok(Self {
            version,
            device_name,
            local_addrs,
            signaling_room: room,
            session_token: tok,
            cert_fingerprint_hex: fp,
        })
    }
}

/// Bit flags for the 16-byte WebRTC DataChannel binary chunk header.
pub mod frame_flags {
    pub const EOF: u8 = 0b0000_0001;
    pub const LZ4_COMPRESSED: u8 = 0b0000_0010;
}

/// Compact 16-byte header + payload frame for WebRTC DataChannel transfers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelChunk<'a> {
    pub file_id: u32,
    pub flags: u8,
    pub byte_offset: u64,
    pub payload: &'a [u8],
}

impl<'a> DataChannelChunk<'a> {
    /// Writes the header and payload into a reusable caller-supplied buffer (`O(1)` allocation).
    pub fn encode_into(&self, out_buf: &mut [u8]) -> Result<usize, ProtocolError> {
        let total = WEBRTC_FRAME_HEADER_BYTES + self.payload.len();
        if total > WEBRTC_MAX_FRAME_BYTES || total > out_buf.len() {
            return Err(ProtocolError::FrameTooLarge(total));
        }
        out_buf[0..4].copy_from_slice(&self.file_id.to_be_bytes());
        out_buf[4] = self.flags;
        out_buf[5..8].fill(0);
        out_buf[8..16].copy_from_slice(&self.byte_offset.to_be_bytes());
        out_buf[16..total].copy_from_slice(self.payload);
        Ok(total)
    }

    pub fn decode(frame: &'a [u8]) -> Result<Self, ProtocolError> {
        if frame.len() < WEBRTC_FRAME_HEADER_BYTES {
            return Err(ProtocolError::FrameTooShort(frame.len()));
        }
        if frame.len() > WEBRTC_MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge(frame.len()));
        }
        let file_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let flags = frame[4];
        let byte_offset = u64::from_be_bytes([
            frame[8], frame[9], frame[10], frame[11], frame[12], frame[13], frame[14], frame[15],
        ]);
        Ok(Self {
            file_id,
            flags,
            byte_offset,
            payload: &frame[WEBRTC_FRAME_HEADER_BYTES..],
        })
    }
}

fn url_encode_simple(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_pairing_ticket_uri() {
        let ticket = PairingTicket {
            version: 1,
            device_name: "Arch Workstation".into(),
            local_addrs: vec!["192.168.1.24:53317".parse().unwrap()],
            signaling_room: "482910".into(),
            session_token: "k9Qp2xL8".into(),
            cert_fingerprint_hex: "7f83b1657ff1fc53".into(),
        };
        let uri = ticket.to_uri();
        let parsed = PairingTicket::from_uri(&uri).unwrap();
        assert_eq!(ticket, parsed);
    }

    #[test]
    fn roundtrip_datachannel_chunk_zero_alloc() {
        let payload = b"hello zero-copy webrtc";
        let chunk = DataChannelChunk {
            file_id: 7,
            flags: frame_flags::EOF,
            byte_offset: 1_048_576,
            payload,
        };
        let mut slab = [0u8; 128];
        let written = chunk.encode_into(&mut slab).unwrap();
        let decoded = DataChannelChunk::decode(&slab[..written]).unwrap();
        assert_eq!(chunk, decoded);
    }
}
