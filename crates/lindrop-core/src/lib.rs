//! `lindrop-core` — Shared transfer, discovery, cryptographic trust, and resource-bounded
//! streaming engine for Linux Desktop (`lindropd` / `lindrop-gtk` / `lindrop-cli`) and Android.
//!
//! Core engineering guarantees:
//! - `O(1)` memory footprint regardless of file size (bounded chunk buffers).
//! - Zero-temp directory manifest streaming (never pre-zips multi-GB folders to disk).
//! - Strict SCTP/WebRTC backpressure watermarks (`1 MiB` high / `256 KiB` low).
//! - UI progress update throttling (`<= 10 Hz`) to eliminate UI render/GC jank.

pub mod backpressure;
pub mod happy_eyeballs;
pub mod identity;
pub mod ipc;
pub mod lan_http;
pub mod mailbox;
pub mod manifest;
pub mod outbox;
pub mod progress;
pub mod protocol;
pub mod qr;
pub mod signaling;
pub mod trust;
pub mod webrtc_p2p;

/// Default mTLS LAN port (`_lindrop._tcp.local.`).
pub const DEFAULT_LAN_PORT: u16 = 53317;

/// Fixed LAN stream chunk buffer size (`512 KiB`) for optimal Wi-Fi 5/6 saturation.
pub const LAN_STREAM_CHUNK_BYTES: usize = 512 * 1024;

/// Maximum SCTP DataChannel frame size (`64 KiB`) for cross-browser/native WebRTC safety.
pub const WEBRTC_MAX_FRAME_BYTES: usize = 64 * 1024;

/// Binary header size in bytes for WebRTC DataChannel file chunks.
pub const WEBRTC_FRAME_HEADER_BYTES: usize = 16;
