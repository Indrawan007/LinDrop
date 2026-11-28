//! Zero-Bloat Ephemeral Signaling Client (`RFC 6455` WebSocket over TLS 1.3) +
//! Authenticated SDP Session Binding (`BLAKE3` Keyed MAC).
//!
//! Connects to the Cloudflare Workers + Durable Objects signaling endpoint (`/v1/ws`),
//! exchanges compact (`< 8 KiB`) authenticated SDP/ICE messages, and immediately sends
//! `{"type":"p2p_connected"}` + closes the socket once the P2P DataChannel opens
//! (**Disconnect-After-Handshake**).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Maximum signaling frame size (`8 KiB`) matching `signaling/src/policy.mjs`.
pub const MAX_SIGNALING_FRAME_BYTES: usize = 8 * 1024;

#[derive(Debug, Error)]
pub enum SignalingError {
    #[error("I/O error on signaling socket: {0}")]
    Io(#[from] io::Error),
    #[error("invalid signaling URL: {0}")]
    InvalidUrl(String),
    #[error("WebSocket upgrade failed: {0}")]
    UpgradeFailed(String),
    #[error("signaling frame exceeds 8 KiB cap ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cryptographic SDP authentication tag mismatch (possible MITM or wrong PIN)")]
    AuthTagMismatch,
    #[error("signaling room closed by server")]
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignalingRole {
    Host,
    Guest,
}

impl SignalingRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
        }
    }
}

/// Wire messages exchanged inside a 6-digit PIN Durable Object room.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingEnvelope {
    PeerJoined {
        role: SignalingRole,
    },
    SdpOffer {
        sdp: String,
        cert_fp_hex: String,
        /// Keyed BLAKE3 MAC binding `(room || session_token)` to `(sdp || cert_fp_hex)`.
        auth_tag_hex: String,
    },
    SdpAnswer {
        sdp: String,
        cert_fp_hex: String,
        auth_tag_hex: String,
    },
    IceCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u16>,
    },
    /// Triggers immediate Durable Object room eviction (`Disconnect-After-Handshake`).
    P2pConnected,
}

/// Derives a 32-byte symmetric key from `(room_pin, session_token)` and computes a
/// `BLAKE3` keyed MAC over `(role_label || cert_fp_hex || sdp)` so the public signaling
/// server cannot tamper with WebRTC DTLS fingerprints.
pub fn compute_sdp_auth_tag(
    room_pin: &str,
    session_token: &str,
    role_label: &str,
    cert_fp_hex: &str,
    sdp: &str,
) -> String {
    let key_seed = format!("lindrop-v1-pake:{room_pin}:{session_token}");
    let derived_key = blake3::derive_key("lindrop/1 sdp-binding-mac", key_seed.as_bytes());
    let mut mac = blake3::Hasher::new_keyed(&derived_key);
    mac.update(role_label.as_bytes());
    mac.update(b"|");
    mac.update(cert_fp_hex.to_ascii_lowercase().as_bytes());
    mac.update(b"|");
    mac.update(sdp.as_bytes());
    mac.finalize().to_hex().to_string()
}

/// Constant-time verification of the SDP authentication tag.
pub fn verify_sdp_auth_tag(
    room_pin: &str,
    session_token: &str,
    role_label: &str,
    cert_fp_hex: &str,
    sdp: &str,
    provided_tag_hex: &str,
) -> Result<(), SignalingError> {
    let expected_hex = compute_sdp_auth_tag(room_pin, session_token, role_label, cert_fp_hex, sdp);
    let Ok(expected_bytes) = <[u8; 32]>::try_from(hex::decode(expected_hex).unwrap_or_default())
    else {
        return Err(SignalingError::AuthTagMismatch);
    };
    let Ok(provided_bytes) =
        <[u8; 32]>::try_from(hex::decode(provided_tag_hex).unwrap_or_default())
    else {
        return Err(SignalingError::AuthTagMismatch);
    };
    // `blake3::Hash` PartialEq executes in constant time!
    if blake3::Hash::from(expected_bytes) != blake3::Hash::from(provided_bytes) {
        return Err(SignalingError::AuthTagMismatch);
    }
    Ok(())
}

enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx, buf_unused_flush()),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[inline]
fn buf_unused_flush() {}

impl MaybeTlsStream {
    async fn flush_io(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }
}

/// Lightweight RFC 6455 WebSocket Signaling Client tailored for ephemeral `< 8 KiB` handshakes.
pub struct EphemeralSignalingClient {
    stream: MaybeTlsStream,
    mask_seed: u64,
}

impl EphemeralSignalingClient {
    /// Connects to `wss://<worker-host>/v1/ws?room=<6-digit>&role=<host|guest>` (or `ws://` in dev).
    pub async fn connect(
        base_ws_url: &str,
        room_pin: &str,
        role: SignalingRole,
    ) -> Result<Self, SignalingError> {
        let (use_tls, host_port, base_path) = parse_ws_endpoint(base_ws_url)?;
        let (host, port) = split_host_port(&host_port, if use_tls { 443 } else { 80 })?;

        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        let _ = tcp.set_nodelay(true);

        let mut stream = if use_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(default_provider());
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;
            let tls = connector.connect(sni, tcp).await?;
            MaybeTlsStream::Tls(Box::new(tls))
        } else {
            MaybeTlsStream::Plain(tcp)
        };

        let nonce_hash = blake3::hash(format!("{room_pin}:{}:{host}", role.as_str()).as_bytes());
        let ws_key = BASE64_STD.encode(&nonce_hash.as_bytes()[..16]);
        let req_path = format!(
            "{}/v1/ws?room={room_pin}&role={}",
            base_path.trim_end_matches('/'),
            role.as_str()
        );

        let handshake = format!(
            "GET {req_path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes()).await?;
        stream.flush_io().await?;

        // Read HTTP 101 Switching Protocols header
        let mut resp_buf = Vec::with_capacity(512);
        let mut b = [0u8; 1];
        loop {
            if stream.read(&mut b).await? == 0 {
                return Err(SignalingError::UpgradeFailed("unexpected EOF".into()));
            }
            resp_buf.push(b[0]);
            if resp_buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if resp_buf.len() > 8192 {
                return Err(SignalingError::UpgradeFailed("oversized HTTP header".into()));
            }
        }

        let resp_str = String::from_utf8_lossy(&resp_buf);
        if !resp_str.starts_with("HTTP/1.1 101") {
            let first = resp_str.lines().next().unwrap_or("unknown status");
            return Err(SignalingError::UpgradeFailed(first.to_string()));
        }

        Ok(Self {
            stream,
            mask_seed: 0x9E37_79B9_7F4A_7C15,
        })
    }

    pub async fn send_envelope(&mut self, msg: &SignalingEnvelope) -> Result<(), SignalingError> {
        let json = serde_json::to_string(msg)?;
        self.write_masked_frame(0x1, json.as_bytes()).await
    }

    pub async fn recv_envelope(&mut self) -> Result<SignalingEnvelope, SignalingError> {
        loop {
            let (opcode, payload) = self.read_frame().await?;
            match opcode {
                0x1 => {
                    // Text frame
                    let env: SignalingEnvelope = serde_json::from_slice(&payload)?;
                    return Ok(env);
                }
                0x8 => return Err(SignalingError::Closed),
                0x9 => {
                    // Ping -> reply Pong immediately
                    self.write_masked_frame(0xA, &payload).await?;
                }
                _ => {}
            }
        }
    }

    /// Immediately notifies the Cloudflare Durable Object that P2P WebRTC is live so both
    /// sockets are evicted (`Disconnect-After-Handshake` -> preserves free tier concurrency!).
    pub async fn notify_p2p_connected_and_close(mut self) -> Result<(), SignalingError> {
        let _ = self.send_envelope(&SignalingEnvelope::P2pConnected).await;
        let _ = self.write_masked_frame(0x8, &1000u16.to_be_bytes()).await;
        Ok(())
    }

    async fn write_masked_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
    ) -> Result<(), SignalingError> {
        if payload.len() > MAX_SIGNALING_FRAME_BYTES {
            return Err(SignalingError::FrameTooLarge(payload.len()));
        }

        self.mask_seed = self.mask_seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mask = (self.mask_seed as u32).to_be_bytes();

        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F)); // FIN = 1
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8)); // MASK = 1
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[i & 3]);
        }

        self.stream.write_all(&frame).await?;
        self.stream.flush_io().await?;
        Ok(())
    }

    async fn read_frame(&mut self) -> Result<(u8, Vec<u8>), SignalingError> {
        let mut hdr = [0u8; 2];
        if self.stream.read_exact(&mut hdr).await.is_err() {
            return Err(SignalingError::Closed);
        }
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7F) as usize;

        if len == 126 {
            let mut ext = [0u8; 2];
            self.stream.read_exact(&mut ext).await?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            return Err(SignalingError::FrameTooLarge(usize::MAX));
        }

        if len > MAX_SIGNALING_FRAME_BYTES {
            return Err(SignalingError::FrameTooLarge(len));
        }

        let mut mask = [0u8; 4];
        if masked {
            self.stream.read_exact(&mut mask).await?;
        }

        let mut payload = vec![0u8; len];
        if len > 0 {
            self.stream.read_exact(&mut payload).await?;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        Ok((opcode, payload))
    }
}

fn parse_ws_endpoint(url: &str) -> Result<(bool, String, String), SignalingError> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(SignalingError::InvalidUrl(
            "URL must start with wss:// or ws://".into(),
        ));
    };

    let (host_port, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), String::new()),
    };
    if host_port.is_empty() {
        return Err(SignalingError::InvalidUrl("empty host".into()));
    }
    Ok((use_tls, host_port, path))
}

fn split_host_port(host_port: &str, default_port: u16) -> Result<(String, u16), SignalingError> {
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| SignalingError::InvalidUrl(format!("invalid port '{p}'")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((host_port.to_string(), default_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdp_auth_tag_detects_dtls_fingerprint_tampering() {
        let pin = "482910";
        let tok = "k9Qp2xL8";
        let sdp = "v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n";
        let fp = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069";

        let tag = compute_sdp_auth_tag(pin, tok, "offer", fp, sdp);
        assert!(verify_sdp_auth_tag(pin, tok, "offer", fp, sdp, &tag).is_ok());

        // Tampered SDP (MITM signaling server swaps DTLS fingerprint) -> rejected!
        let evil_sdp = "v=0\r\na=fingerprint:sha-256 EE:FF:00\r\n";
        assert!(verify_sdp_auth_tag(pin, tok, "offer", fp, evil_sdp, &tag).is_err());

        // Wrong 6-digit PIN -> rejected!
        assert!(verify_sdp_auth_tag("000000", tok, "offer", fp, sdp, &tag).is_err());
    }
}
