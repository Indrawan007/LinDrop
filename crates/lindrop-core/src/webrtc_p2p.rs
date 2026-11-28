//! WebRTC Dual-Channel (`control` + `data`) P2P File & Clipboard Transfer Engine.
//!
//! Engineered specifically to prevent the #1 cause of WebRTC file-transfer crashes (SCTP OOM):
//! - Caps every binary SCTP frame at `64 KiB` (`WEBRTC_MAX_FRAME_BYTES`).
//! - Enforces deterministic `BackpressureController` hysteresis (`1 MiB` high / `256 KiB` low)
//!   before reading each disk chunk so memory stays strictly `O(1)`.
//! - Applies smart on-the-fly `LZ4` block compression (`lz4_flex`) ONLY when beneficial and
//!   never wastes CPU on pre-compressed media (`.mp4`, `.jpg`, `.apk`, `.zip`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};

use lz4_flex::{compress_prepend_size, decompress_size_prepended};
use serde::{Deserialize, Serialize};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::backpressure::{BackpressureController, FlowDecision};
use crate::lan_http::{ClipboardPayload, SessionHooks, TransferControlHandle, TransferError};
use crate::manifest::{build_zero_temp_manifest, sanitize_relative_path};
use crate::progress::{ProgressSnapshot, ThrottledProgressTracker, TransferState};
use crate::protocol::{
    frame_flags, CompressionMode, DataChannelChunk, Platform, ProtocolError, SessionKind,
    TransferSessionAnswer, TransferSessionOffer,
};
use crate::{WEBRTC_FRAME_HEADER_BYTES, WEBRTC_MAX_FRAME_BYTES};

/// Maximum raw payload per SCTP frame (`64 KiB - 16 B = 65,520 bytes`).
pub const MAX_RAW_CHUNK_PAYLOAD: usize = WEBRTC_MAX_FRAME_BYTES - WEBRTC_FRAME_HEADER_BYTES;

/// JSON messages carried over the ordered `control` DataChannel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum P2pControlMessage {
    SessionOffer {
        offer: TransferSessionOffer,
    },
    SessionAnswer {
        answer: TransferSessionAnswer,
    },
    FinalizeFile {
        session_id: String,
        file_id: u32,
        blake3: String,
    },
    FinalizeAck {
        file_id: u32,
        ok: bool,
    },
    Clipboard {
        payload: ClipboardPayload,
    },
    ClipboardAck,
}

/// Runtime-agnostic WebRTC DataChannel transport contract (works with `webrtc-rs`, `str0m`,
/// Android native `org.webrtc.DataChannel`, or deterministic backpressure test harnesses).
pub trait P2pDataTransport: Send {
    fn peer_fingerprint_hex(&self) -> &str;

    fn send_control(
        &mut self,
        msg: &P2pControlMessage,
    ) -> impl Future<Output = Result<(), TransferError>> + Send;

    fn recv_control(
        &mut self,
    ) -> impl Future<Output = Result<Option<P2pControlMessage>, TransferError>> + Send;

    fn send_data_frame(
        &mut self,
        frame: &[u8],
    ) -> impl Future<Output = Result<(), TransferError>> + Send;

    fn recv_data_frame(
        &mut self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, TransferError>> + Send;

    /// Current unacknowledged bytes queued inside the WebRTC SCTP outbound send buffer.
    fn buffered_amount(&self) -> usize;

    /// Suspends until the SCTP outbound queue drains at or below `low_water_bytes`.
    fn wait_buffered_amount_low(
        &mut self,
        low_water_bytes: usize,
    ) -> impl Future<Output = Result<(), TransferError>> + Send;
}

/// Streams files & folders over an established WebRTC P2P connection with strict SCTP backpressure,
/// byte-offset resume, smart LZ4 compression, and end-to-end `BLAKE3` verification.
pub async fn send_paths_over_p2p<T, F>(
    transport: &mut T,
    sender_name: &str,
    sender_platform: Platform,
    session_id: String,
    paths: &[PathBuf],
    control: &TransferControlHandle,
    mut on_progress: F,
) -> Result<(), TransferError>
where
    T: P2pDataTransport,
    F: FnMut(ProgressSnapshot),
{
    let (local_files, total_bytes) = build_zero_temp_manifest(paths)?;
    let offer = TransferSessionOffer {
        session_id: session_id.clone(),
        sender_name: sender_name.to_string(),
        sender_platform,
        kind: SessionKind::Files,
        total_bytes,
        files: local_files.iter().map(|f| f.manifest.clone()).collect(),
    };

    transport
        .send_control(&P2pControlMessage::SessionOffer { offer })
        .await?;

    let answer = match transport.recv_control().await? {
        Some(P2pControlMessage::SessionAnswer { answer }) => answer,
        _ => return Err(TransferError::Http("unexpected P2P control response".into())),
    };

    if !answer.accepted {
        return Err(TransferError::Rejected(
            answer
                .reject_reason
                .unwrap_or_else(|| "Rejected by P2P peer".into()),
        ));
    }

    let initial_resumed: u64 = answer.resume_offsets.values().copied().sum();
    let mut tracker = ThrottledProgressTracker::new(session_id.clone(), total_bytes, initial_resumed);
    let mut backpressure = BackpressureController::default();

    // Fixed O(1) buffers reused across every chunk of every file
    let mut read_buf = vec![0u8; MAX_RAW_CHUNK_PAYLOAD];
    let mut frame_buf = vec![0u8; WEBRTC_MAX_FRAME_BYTES];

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

        // Hash resumed prefix locally so final BLAKE3 covers the entire file
        if resume_at > 0 {
            let mut rem = resume_at;
            while rem > 0 {
                let to_read = (rem as usize).min(read_buf.len());
                let n = file.read(&mut read_buf[..to_read]).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&read_buf[..n]);
                rem -= n as u64;
            }
        }

        let mut offset = resume_at;
        if offset == file_size {
            // Zero-byte file or already 100% present -> send empty EOF marker frame
            let chunk = DataChannelChunk {
                file_id,
                flags: frame_flags::EOF,
                byte_offset: offset,
                payload: &[],
            };
            let n_frame = chunk
                .encode_into(&mut frame_buf)
                .map_err(|e: ProtocolError| TransferError::Http(e.to_string()))?;
            transport.send_data_frame(&frame_buf[..n_frame]).await?;
        } else {
            while offset < file_size {
                control.wait_until_runnable().await?;

                // Enforce SCTP High/Low Watermark Backpressure BEFORE reading next chunk!
                if backpressure.observe_buffered_bytes(transport.buffered_amount())
                    == FlowDecision::PauseDiskRead
                {
                    transport
                        .wait_buffered_amount_low(backpressure.low_water_threshold())
                        .await?;
                    let _ = backpressure.observe_buffered_bytes(transport.buffered_amount());
                }

                let n = file.read(&mut read_buf).await?;
                if n == 0 {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "source file truncated mid-transfer",
                    )));
                }

                let raw_slice = &read_buf[..n];
                hasher.update(raw_slice);
                let next_offset = offset + (n as u64);
                let is_eof = next_offset >= file_size;

                let mut flags = if is_eof { frame_flags::EOF } else { 0 };
                let maybe_compressed = if src.manifest.compression == CompressionMode::Lz4 {
                    let comp = compress_prepend_size(raw_slice);
                    if comp.len() < raw_slice.len() && comp.len() <= MAX_RAW_CHUNK_PAYLOAD {
                        flags |= frame_flags::LZ4_COMPRESSED;
                        Some(comp)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let wire_payload = maybe_compressed.as_deref().unwrap_or(raw_slice);
                let chunk = DataChannelChunk {
                    file_id,
                    flags,
                    byte_offset: offset,
                    payload: wire_payload,
                };
                let n_frame = chunk
                    .encode_into(&mut frame_buf)
                    .map_err(|e| TransferError::Http(e.to_string()))?;
                transport.send_data_frame(&frame_buf[..n_frame]).await?;

                offset = next_offset;
                if let Some(snap) = tracker.record_chunk(n as u64) {
                    on_progress(snap);
                }
            }
        }

        // Verify end-to-end BLAKE3 before moving to next file
        transport
            .send_control(&P2pControlMessage::FinalizeFile {
                session_id: session_id.clone(),
                file_id,
                blake3: hasher.finalize().to_hex().to_string(),
            })
            .await?;

        match transport.recv_control().await? {
            Some(P2pControlMessage::FinalizeAck {
                file_id: ack_id,
                ok: true,
            }) if ack_id == file_id => {}
            _ => return Err(TransferError::IntegrityMismatch { file_id }),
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

/// Receives a WebRTC P2P transfer or clipboard session into `download_dir` using `.lindrop.part`
/// resume offsets and incremental `BLAKE3` verification.
pub async fn serve_inbound_p2p_session<T>(
    transport: &mut T,
    download_dir: &Path,
    hooks: &dyn SessionHooks,
) -> Result<(), TransferError>
where
    T: P2pDataTransport,
{
    let peer_fp = transport.peer_fingerprint_hex().to_string();

    let Some(first_msg) = transport.recv_control().await? else {
        return Ok(());
    };

    match first_msg {
        P2pControlMessage::Clipboard { payload } => {
            hooks.on_clipboard(&peer_fp, payload);
            transport
                .send_control(&P2pControlMessage::ClipboardAck)
                .await?;
            Ok(())
        }

        P2pControlMessage::SessionOffer { offer } => {
            for f in &offer.files {
                sanitize_relative_path(&f.rel_path)?;
            }

            if !hooks.approve_session(&peer_fp, &offer) {
                let answer = TransferSessionAnswer {
                    accepted: false,
                    resume_offsets: BTreeMap::new(),
                    reject_reason: Some("Declined by recipient".into()),
                };
                transport
                    .send_control(&P2pControlMessage::SessionAnswer { answer })
                    .await?;
                return Ok(());
            }

            let mut resume_offsets = BTreeMap::new();
            let mut file_paths: HashMap<u32, (PathBuf, PathBuf, u64)> = HashMap::new();

            for f in &offer.files {
                let clean_rel = sanitize_relative_path(&f.rel_path)?;
                let final_path = download_dir.join(&clean_rel);
                let mut part_os = final_path.clone().into_os_string();
                part_os.push(".lindrop.part");
                let part_path = PathBuf::from(part_os);

                let offset = match fs::metadata(&part_path).await {
                    Ok(meta) if meta.len() < f.size => meta.len(),
                    _ => 0,
                };
                resume_offsets.insert(f.file_id, offset);
                file_paths.insert(f.file_id, (part_path, final_path, offset));
            }

            let initial_resumed: u64 = resume_offsets.values().copied().sum();
            let mut tracker = ThrottledProgressTracker::new(
                offer.session_id.clone(),
                offer.total_bytes,
                initial_resumed,
            );

            transport
                .send_control(&P2pControlMessage::SessionAnswer {
                    answer: TransferSessionAnswer {
                        accepted: true,
                        resume_offsets,
                        reject_reason: None,
                    },
                })
                .await?;

            let mut slab = vec![0u8; MAX_RAW_CHUNK_PAYLOAD];

            for f in &offer.files {
                let (part_path, final_path, start_offset) = file_paths
                    .get(&f.file_id)
                    .cloned()
                    .ok_or_else(|| TransferError::Http("missing file state".into()))?;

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
                if start_offset > 0 {
                    file.seek(SeekFrom::Start(0)).await?;
                    let mut rem = start_offset;
                    while rem > 0 {
                        let n_req = (rem as usize).min(slab.len());
                        let n = file.read(&mut slab[..n_req]).await?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&slab[..n]);
                        rem -= n as u64;
                    }
                }
                file.seek(SeekFrom::Start(start_offset)).await?;

                // Receive binary DataChannel chunks until EOF flag is set for this file_id
                loop {
                    let raw_frame = transport.recv_data_frame().await?.ok_or_else(|| {
                        TransferError::Http("WebRTC DataChannel closed mid-file".into())
                    })?;
                    let chunk = DataChannelChunk::decode(&raw_frame)
                        .map_err(|e| TransferError::Http(e.to_string()))?;

                    if chunk.file_id != f.file_id {
                        return Err(TransferError::Http("out-of-order file_id on ordered channel".into()));
                    }

                    if !chunk.payload.is_empty() {
                        if (chunk.flags & frame_flags::LZ4_COMPRESSED) != 0 {
                            let decompressed = decompress_size_prepended(chunk.payload)
                                .map_err(|e| TransferError::Http(format!("LZ4 decode error: {e}")))?;
                            hasher.update(&decompressed);
                            file.write_all(&decompressed).await?;
                            if let Some(snap) = tracker.record_chunk(decompressed.len() as u64) {
                                hooks.on_progress(snap);
                            }
                        } else {
                            hasher.update(chunk.payload);
                            file.write_all(chunk.payload).await?;
                            if let Some(snap) = tracker.record_chunk(chunk.payload.len() as u64) {
                                hooks.on_progress(snap);
                            }
                        }
                    }

                    if (chunk.flags & frame_flags::EOF) != 0 {
                        break;
                    }
                }
                file.flush().await?;

                // Expect FinalizeFile on control channel
                let Some(P2pControlMessage::FinalizeFile {
                    file_id: fin_id,
                    blake3: expected_hex,
                    ..
                }) = transport.recv_control().await?
                else {
                    return Err(TransferError::Http("expected FinalizeFile control message".into()));
                };

                let computed_hex = hasher.finalize().to_hex().to_string();
                let ok = fin_id == f.file_id && computed_hex == expected_hex.to_ascii_lowercase();
                transport
                    .send_control(&P2pControlMessage::FinalizeAck {
                        file_id: f.file_id,
                        ok,
                    })
                    .await?;

                if !ok {
                    let _ = fs::remove_file(&part_path).await;
                    return Err(TransferError::IntegrityMismatch { file_id: f.file_id });
                }
                fs::rename(&part_path, &final_path).await?;
            }

            Ok(())
        }

        _ => Err(TransferError::Http("unexpected initial P2P control message".into())),
    }
}
