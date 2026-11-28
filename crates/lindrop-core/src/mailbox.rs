//! End-to-End Encrypted (`ChaCha20-Poly1305`) Store-and-Forward Mailbox Client
//! for Cloudflare Workers + R2 Free Tier (`0` egress fee, immediate delete on BLAKE3 ACK).
//!
//! Security & resource properties:
//! - Cloudflare R2 is 100% blind (`Zero-Knowledge`): filenames, sizes, BLAKE3 digests,
//!   clipboard text, and file chunks are all AEAD-encrypted with keys derived via `BLAKE3`
//!   from the 256-bit QR `shared_secret`.
//! - Bounded `O(1)` memory (`2 MiB` chunk buffer) — never loads whole files into RAM.
//! - Atomic visibility (`manifest` uploaded last) + single-call R2 batch delete on delivery.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::fs;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::manifest::{
    build_zero_temp_manifest, sanitize_relative_path, select_compression_mode, ManifestError,
};
use crate::protocol::{CompressionMode, Platform};
use crate::trust::PairCompletePayload;

/// Plaintext chunk size (`2 MiB`) keeping peak RSS `< 6 MiB` during LZ4 + AEAD streaming.
pub const MAILBOX_PLAIN_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Maximum offline mailbox transfer size (`256 MiB` = 128 chunks of `2 MiB`).
/// Files larger than this automatically use the Persistent Local Outbox (`outbox.rs`).
pub const MAX_MAILBOX_FILE_BYTES: u64 = 256 * 1024 * 1024;

const CHUNK_FLAG_EOF: u8 = 0b0000_0001;
const CHUNK_FLAG_LZ4: u8 = 0b0000_0010;
const MAX_HTTP_RESP_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum MailboxError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid mailbox URL: {0}")]
    InvalidUrl(String),
    #[error("AEAD encryption/authentication failed (tampered ciphertext or wrong pair key)")]
    Crypto,
    #[error("file size ({0} bytes) exceeds 256 MiB offline cloud mailbox cap")]
    ExceedsCloudQuota(u64),
    #[error("mailbox HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("BLAKE3 integrity mismatch on decrypted offline file '{0}'")]
    IntegrityMismatch(String),
}

/// Directional E2EE capability & master encryption keys derived from the 256-bit QR secret.
#[derive(Debug, Clone)]
pub struct ChannelKeys {
    pub channel_ctx: String,
    /// 32-char lowercase hex (128-bit) opaque mailbox identifier.
    pub box_id: String,
    /// 64-char lowercase hex (256-bit) `X-LinDrop-Auth` capability token.
    pub auth_token: String,
    master_enc_key: [u8; 32],
}

impl ChannelKeys {
    pub fn derive_directional(
        shared_secret: &[u8; 32],
        sender_fp_hex: &str,
        recipient_fp_hex: &str,
    ) -> Self {
        let ctx = format!(
            "lindrop-v2:{}->{}",
            sender_fp_hex.to_ascii_lowercase(),
            recipient_fp_hex.to_ascii_lowercase()
        );
        Self::from_context(shared_secret, ctx)
    }

    /// Dedicated one-time reverse pairing box so scanning a QR code across different networks
    /// registers the scanner back onto the QR host automatically on next app open.
    pub fn derive_pair_ack(shared_secret: &[u8; 32], host_fp_hex: &str) -> Self {
        let ctx = format!("lindrop-v2:pair-ack->{}", host_fp_hex.to_ascii_lowercase());
        Self::from_context(shared_secret, ctx)
    }

    fn from_context(shared_secret: &[u8; 32], channel_ctx: String) -> Self {
        let mut id_mac = blake3::Hasher::new_keyed(shared_secret);
        id_mac.update(b"box-id|");
        id_mac.update(channel_ctx.as_bytes());
        let box_id = id_mac.finalize().to_hex()[..32].to_string();

        let mut auth_mac = blake3::Hasher::new_keyed(shared_secret);
        auth_mac.update(b"box-auth|");
        auth_mac.update(channel_ctx.as_bytes());
        let auth_token = auth_mac.finalize().to_hex().to_string();

        let mut enc_mac = blake3::Hasher::new_keyed(shared_secret);
        enc_mac.update(b"box-master-enc|");
        enc_mac.update(channel_ctx.as_bytes());
        let master_enc_key = *enc_mac.finalize().as_bytes();

        Self {
            channel_ctx,
            box_id,
            auth_token,
            master_enc_key,
        }
    }

    fn derive_message_key(&self, msg_id: &str, salt: &[u8; 16]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.master_enc_key);
        h.update(b"msg-aead-key|");
        h.update(self.channel_ctx.as_bytes());
        h.update(b"|");
        h.update(msg_id.as_bytes());
        h.update(b"|");
        h.update(salt);
        *h.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxEnvelopeKind {
    Files,
    Clipboard,
    PairAck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxEncryptedFileEntry {
    pub file_id: u32,
    pub rel_path: String,
    pub plain_size: u64,
    pub blake3_hex: String,
    pub chunk_start: u32,
    pub chunk_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxPlainManifest {
    pub msg_id: String,
    pub sender_fp_hex: String,
    pub sender_name: String,
    pub sender_platform: Platform,
    pub created_at_unix_secs: u64,
    pub kind: MailboxEnvelopeKind,
    pub files: Vec<MailboxEncryptedFileEntry>,
    pub clipboard_text: Option<String>,
    pub pair_ack: Option<PairCompletePayload>,
}

#[derive(Debug, Clone, Deserialize)]
struct MailboxListResponse {
    messages: Vec<MailboxListedItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MailboxListedItem {
    pub msg_id: String,
    #[serde(default)]
    pub chunks: u32,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PulledInboxSummary {
    pub downloaded_files: Vec<PathBuf>,
    pub received_clipboards: Vec<String>,
    pub pair_acks: Vec<PairCompletePayload>,
}

pub struct EncryptedMailboxClient {
    base_url: String,
}

impl EncryptedMailboxClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    /// Uploads local files/folders E2EE to the recipient's Cloudflare R2 Mailbox.
    pub async fn upload_paths(
        &self,
        keys: &ChannelKeys,
        sender_fp_hex: &str,
        sender_name: &str,
        sender_platform: Platform,
        paths: &[PathBuf],
    ) -> Result<String, MailboxError> {
        let (local_files, total_bytes) = build_zero_temp_manifest(paths)?;
        if total_bytes > MAX_MAILBOX_FILE_BYTES {
            return Err(MailboxError::ExceedsCloudQuota(total_bytes));
        }

        let (msg_id, salt) = generate_msg_id_and_salt()?;
        let msg_key = keys.derive_message_key(&msg_id, &salt);

        let mut global_chunk_idx: u32 = 0;
        let mut total_cipher_bytes: u64 = 0;
        let mut manifest_files = Vec::with_capacity(local_files.len());
        let mut plain_slab = vec![0u8; MAILBOX_PLAIN_CHUNK_BYTES];

        for src in &local_files {
            let file_id = src.manifest.file_id;
            let file_size = src.manifest.size;
            let comp_mode = src.manifest.compression;
            let chunk_start = global_chunk_idx;
            let mut hasher = blake3::Hasher::new();

            if file_size > 0 {
                let mut file = fs::File::open(&src.local_path).await?;
                let mut rem = file_size;
                while rem > 0 {
                    let n_req = (rem as usize).min(plain_slab.len());
                    let n = read_full_chunk(&mut file, &mut plain_slab[..n_req]).await?;
                    if n == 0 {
                        return Err(MailboxError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "source file truncated during E2EE upload",
                        )));
                    }
                    rem -= n as u64;
                    let is_eof = rem == 0;
                    hasher.update(&plain_slab[..n]);

                    let cipher_chunk = encrypt_chunk(
                        &msg_key,
                        &keys.box_id,
                        &msg_id,
                        file_id,
                        global_chunk_idx,
                        &plain_slab[..n],
                        comp_mode,
                        is_eof,
                    )?;
                    total_cipher_bytes += cipher_chunk.len() as u64;

                    let path = format!(
                        "/v1/mailbox/{}/{}/chunk/{}",
                        keys.box_id, msg_id, global_chunk_idx
                    );
                    self.http_send("PUT", &path, &keys.auth_token, &[], &cipher_chunk)
                        .await?;
                    global_chunk_idx += 1;
                }
            }

            let chunk_count = global_chunk_idx - chunk_start;
            manifest_files.push(MailboxEncryptedFileEntry {
                file_id,
                rel_path: src.manifest.rel_path.clone(),
                plain_size: file_size,
                blake3_hex: hasher.finalize().to_hex().to_string(),
                chunk_start,
                chunk_count,
            });
        }

        let manifest = MailboxPlainManifest {
            msg_id: msg_id.clone(),
            sender_fp_hex: sender_fp_hex.to_ascii_lowercase(),
            sender_name: sender_name.to_string(),
            sender_platform,
            created_at_unix_secs: unix_now_secs(),
            kind: MailboxEnvelopeKind::Files,
            files: manifest_files,
            clipboard_text: None,
            pair_ack: None,
        };

        self.commit_manifest(keys, &msg_id, &salt, &msg_key, &manifest, global_chunk_idx, total_cipher_bytes)
            .await?;
        Ok(msg_id)
    }

    /// Streams directly from a synchronous `Read` (e.g., Android's detached `ParcelFileDescriptor`)
    /// into E2EE `ChaCha20-Poly1305` chunks on R2 with `0 bytes` copied to `/cache`.
    pub async fn upload_single_reader<R: Read>(
        &self,
        keys: &ChannelKeys,
        sender_fp_hex: &str,
        sender_name: &str,
        sender_platform: Platform,
        file_name: &str,
        total_bytes: u64,
        mut reader: R,
    ) -> Result<String, MailboxError> {
        if total_bytes > MAX_MAILBOX_FILE_BYTES {
            return Err(MailboxError::ExceedsCloudQuota(total_bytes));
        }

        let clean_rel = sanitize_relative_path(file_name)?
            .to_string_lossy()
            .into_owned();
        let comp_mode = select_compression_mode(Path::new(&clean_rel), total_bytes);
        let (msg_id, salt) = generate_msg_id_and_salt()?;
        let msg_key = keys.derive_message_key(&msg_id, &salt);

        let mut chunk_idx: u32 = 0;
        let mut total_cipher_bytes: u64 = 0;
        let mut hasher = blake3::Hasher::new();
        let mut plain_slab = vec![0u8; MAILBOX_PLAIN_CHUNK_BYTES];
        let mut rem = total_bytes;

        while rem > 0 {
            let want = (rem as usize).min(plain_slab.len());
            let mut filled = 0usize;
            while filled < want {
                let n = reader.read(&mut plain_slab[filled..want])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                return Err(MailboxError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "detached FD ended early during E2EE upload",
                )));
            }
            rem -= filled as u64;
            let is_eof = rem == 0;
            hasher.update(&plain_slab[..filled]);

            let cipher_chunk = encrypt_chunk(
                &msg_key,
                &keys.box_id,
                &msg_id,
                0,
                chunk_idx,
                &plain_slab[..filled],
                comp_mode,
                is_eof,
            )?;
            total_cipher_bytes += cipher_chunk.len() as u64;

            let path = format!("/v1/mailbox/{}/{}/chunk/{}", keys.box_id, msg_id, chunk_idx);
            self.http_send("PUT", &path, &keys.auth_token, &[], &cipher_chunk)
                .await?;
            chunk_idx += 1;
        }

        let manifest = MailboxPlainManifest {
            msg_id: msg_id.clone(),
            sender_fp_hex: sender_fp_hex.to_ascii_lowercase(),
            sender_name: sender_name.to_string(),
            sender_platform,
            created_at_unix_secs: unix_now_secs(),
            kind: MailboxEnvelopeKind::Files,
            files: vec![MailboxEncryptedFileEntry {
                file_id: 0,
                rel_path: clean_rel,
                plain_size: total_bytes,
                blake3_hex: hasher.finalize().to_hex().to_string(),
                chunk_start: 0,
                chunk_count: chunk_idx,
            }],
            clipboard_text: None,
            pair_ack: None,
        };

        self.commit_manifest(keys, &msg_id, &salt, &msg_key, &manifest, chunk_idx, total_cipher_bytes)
            .await?;
        Ok(msg_id)
    }

    pub async fn upload_clipboard(
        &self,
        keys: &ChannelKeys,
        sender_fp_hex: &str,
        sender_name: &str,
        sender_platform: Platform,
        text: String,
    ) -> Result<String, MailboxError> {
        let (msg_id, salt) = generate_msg_id_and_salt()?;
        let msg_key = keys.derive_message_key(&msg_id, &salt);
        let manifest = MailboxPlainManifest {
            msg_id: msg_id.clone(),
            sender_fp_hex: sender_fp_hex.to_ascii_lowercase(),
            sender_name: sender_name.to_string(),
            sender_platform,
            created_at_unix_secs: unix_now_secs(),
            kind: MailboxEnvelopeKind::Clipboard,
            files: Vec::new(),
            clipboard_text: Some(text),
            pair_ack: None,
        };
        self.commit_manifest(keys, &msg_id, &salt, &msg_key, &manifest, 0, 0)
            .await?;
        Ok(msg_id)
    }

    pub async fn upload_pair_ack(
        &self,
        keys: &ChannelKeys,
        ack: PairCompletePayload,
    ) -> Result<String, MailboxError> {
        let (msg_id, salt) = generate_msg_id_and_salt()?;
        let msg_key = keys.derive_message_key(&msg_id, &salt);
        let manifest = MailboxPlainManifest {
            msg_id: msg_id.clone(),
            sender_fp_hex: ack.responder_fp_hex.clone(),
            sender_name: ack.responder_name.clone(),
            sender_platform: ack.responder_platform,
            created_at_unix_secs: unix_now_secs(),
            kind: MailboxEnvelopeKind::PairAck,
            files: Vec::new(),
            clipboard_text: None,
            pair_ack: Some(ack),
        };
        self.commit_manifest(keys, &msg_id, &salt, &msg_key, &manifest, 0, 0)
            .await?;
        Ok(msg_id)
    }

    /// Pulls all pending envelopes from `keys.box_id`, streams & decrypts files into
    /// `download_dir`, verifies full-file `BLAKE3`, and immediately sends `DELETE` to R2.
    pub async fn pull_and_ack_inbox(
        &self,
        keys: &ChannelKeys,
        download_dir: &Path,
    ) -> Result<PulledInboxSummary, MailboxError> {
        let list_path = format!("/v1/mailbox/{}", keys.box_id);
        let list_bytes = self
            .http_send("GET", &list_path, &keys.auth_token, &[], &[])
            .await?;
        let listed: MailboxListResponse = serde_json::from_slice(&list_bytes)?;

        let mut summary = PulledInboxSummary::default();
        if listed.messages.is_empty() {
            return Ok(summary);
        }

        fs::create_dir_all(download_dir).await?;

        for item in listed.messages {
            let msg_id = item.msg_id;
            let mf_path = format!("/v1/mailbox/{}/{}/manifest", keys.box_id, msg_id);
            let enc_manifest = self
                .http_send("GET", &mf_path, &keys.auth_token, &[], &[])
                .await?;
            let manifest = decrypt_manifest(keys, &msg_id, &enc_manifest)?;

            match manifest.kind {
                MailboxEnvelopeKind::Clipboard => {
                    if let Some(txt) = manifest.clipboard_text {
                        summary.received_clipboards.push(txt);
                    }
                }
                MailboxEnvelopeKind::PairAck => {
                    if let Some(ack) = manifest.pair_ack {
                        summary.pair_acks.push(ack);
                    }
                }
                MailboxEnvelopeKind::Files => {
                    for f in &manifest.files {
                        let clean_rel = sanitize_relative_path(&f.rel_path)?;
                        let final_path = unique_destination_path(download_dir, &clean_rel);
                        let mut part_os = final_path.clone().into_os_string();
                        part_os.push(".lindrop.part");
                        let part_path = PathBuf::from(part_os);

                        if let Some(parent) = part_path.parent() {
                            fs::create_dir_all(parent).await?;
                        }

                        let mut out_file = fs::File::create(&part_path).await?;
                        let mut hasher = blake3::Hasher::new();
                        let salt = extract_manifest_salt(&enc_manifest)?;
                        let msg_key = keys.derive_message_key(&msg_id, &salt);

                        for offset in 0..f.chunk_count {
                            let chunk_idx = f.chunk_start + offset;
                            let c_path = format!(
                                "/v1/mailbox/{}/{}/chunk/{}",
                                keys.box_id, msg_id, chunk_idx
                            );
                            let cipher_chunk = self
                                .http_send("GET", &c_path, &keys.auth_token, &[], &[])
                                .await?;
                            let plain_chunk = decrypt_chunk(
                                &msg_key,
                                &keys.box_id,
                                &msg_id,
                                f.file_id,
                                chunk_idx,
                                &cipher_chunk,
                            )?;
                            hasher.update(&plain_chunk);
                            out_file.write_all(&plain_chunk).await?;
                        }
                        out_file.flush().await?;

                        let got_blake3 = hasher.finalize().to_hex().to_string();
                        if got_blake3 != f.blake3_hex.to_ascii_lowercase() {
                            let _ = fs::remove_file(&part_path).await;
                            return Err(MailboxError::IntegrityMismatch(f.rel_path.clone()));
                        }

                        fs::rename(&part_path, &final_path).await?;
                        summary.downloaded_files.push(final_path);
                    }
                }
            }

            // Immediate Auto-Delete on ACK: free Cloudflare R2 Free Tier storage right away!
            let del_path = format!("/v1/mailbox/{}/{}", keys.box_id, msg_id);
            let _ = self
                .http_send("DELETE", &del_path, &keys.auth_token, &[], &[])
                .await;
        }

        Ok(summary)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_manifest(
        &self,
        keys: &ChannelKeys,
        msg_id: &str,
        salt: &[u8; 16],
        msg_key: &[u8; 32],
        manifest: &MailboxPlainManifest,
        chunks: u32,
        total_cipher_bytes: u64,
    ) -> Result<(), MailboxError> {
        let enc_manifest = encrypt_manifest(&keys.box_id, msg_id, salt, msg_key, manifest)?;
        let chunks_str = chunks.to_string();
        let bytes_str = total_cipher_bytes.to_string();
        let path = format!("/v1/mailbox/{}/{}/manifest", keys.box_id, msg_id);
        self.http_send(
            "PUT",
            &path,
            &keys.auth_token,
            &[
                ("X-LinDrop-Chunks", chunks_str.as_str()),
                ("X-LinDrop-Total-Bytes", bytes_str.as_str()),
            ],
            &enc_manifest,
        )
        .await?;
        Ok(())
    }

    async fn http_send(
        &self,
        method: &str,
        req_path: &str,
        auth_token: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Vec<u8>, MailboxError> {
        let (use_tls, host_port, base_path) = parse_http_url(&self.base_url)?;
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
                .map_err(|e| MailboxError::InvalidUrl(e.to_string()))?;
            let tls = connector.connect(sni, tcp).await?;
            HttpStream::Tls(Box::new(tls))
        } else {
            HttpStream::Plain(tcp)
        };

        let full_path = format!("{}{}", base_path.trim_end_matches('/'), req_path);
        let mut hdr = format!(
            "{method} {full_path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Connection: close\r\n\
             X-LinDrop-Auth: {auth_token}\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            hdr.push_str(&format!("{k}: {v}\r\n"));
        }
        hdr.push_str("\r\n");

        stream.write_all(hdr.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;

        let (status, resp_body) = read_http_response(&mut stream).await?;
        if !(200..300).contains(&status) {
            return Err(MailboxError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&resp_body).into_owned(),
            });
        }
        Ok(resp_body)
    }
}

fn encrypt_manifest(
    box_id: &str,
    msg_id: &str,
    salt: &[u8; 16],
    msg_key: &[u8; 32],
    manifest: &MailboxPlainManifest,
) -> Result<Vec<u8>, MailboxError> {
    let plain = serde_json::to_vec(manifest)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, msg_key).map_err(|_| MailboxError::Crypto)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]);
    let aad_str = format!("manifest:{box_id}:{msg_id}");

    let mut in_out = plain;
    key.seal_in_place_append_tag(nonce, Aad::from(aad_str.as_bytes()), &mut in_out)
        .map_err(|_| MailboxError::Crypto)?;

    let mut out = Vec::with_capacity(16 + in_out.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn extract_manifest_salt(enc_manifest: &[u8]) -> Result<[u8; 16], MailboxError> {
    if enc_manifest.len() < 32 {
        return Err(MailboxError::Crypto);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&enc_manifest[..16]);
    Ok(salt)
}

fn decrypt_manifest(
    keys: &ChannelKeys,
    msg_id: &str,
    enc_manifest: &[u8],
) -> Result<MailboxPlainManifest, MailboxError> {
    let salt = extract_manifest_salt(enc_manifest)?;
    let msg_key = keys.derive_message_key(msg_id, &salt);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &msg_key).map_err(|_| MailboxError::Crypto)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]);
    let aad_str = format!("manifest:{}:{msg_id}", keys.box_id);

    let mut cipher_buf = enc_manifest[16..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad_str.as_bytes()), &mut cipher_buf)
        .map_err(|_| MailboxError::Crypto)?;
    Ok(serde_json::from_slice(plain)?)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_chunk(
    msg_key: &[u8; 32],
    box_id: &str,
    msg_id: &str,
    file_id: u32,
    chunk_idx: u32,
    plain_bytes: &[u8],
    comp_mode: CompressionMode,
    is_eof: bool,
) -> Result<Vec<u8>, MailboxError> {
    let mut flags = if is_eof { CHUNK_FLAG_EOF } else { 0 };
    let mut body_buf = if comp_mode == CompressionMode::Lz4 && plain_bytes.len() >= 256 {
        let compressed = lz4_flex::compress_prepend_size(plain_bytes);
        // Only keep LZ4 compression if it genuinely shrinks the chunk!
        if compressed.len() + 32 < plain_bytes.len() {
            flags |= CHUNK_FLAG_LZ4;
            compressed
        } else {
            plain_bytes.to_vec()
        }
    } else {
        plain_bytes.to_vec()
    };

    let nonce = build_chunk_nonce(file_id, chunk_idx, flags);
    let aad_str = format!("chunk:{box_id}:{msg_id}:{file_id}:{chunk_idx}:{flags}");
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, msg_key).map_err(|_| MailboxError::Crypto)?;
    let key = LessSafeKey::new(unbound);
    key.seal_in_place_append_tag(nonce, Aad::from(aad_str.as_bytes()), &mut body_buf)
        .map_err(|_| MailboxError::Crypto)?;

    let mut out = Vec::with_capacity(1 + body_buf.len());
    out.push(flags);
    out.extend_from_slice(&body_buf);
    Ok(out)
}

fn decrypt_chunk(
    msg_key: &[u8; 32],
    box_id: &str,
    msg_id: &str,
    file_id: u32,
    chunk_idx: u32,
    wire_bytes: &[u8],
) -> Result<Vec<u8>, MailboxError> {
    if wire_bytes.len() < 17 {
        return Err(MailboxError::Crypto);
    }
    let flags = wire_bytes[0];
    let nonce = build_chunk_nonce(file_id, chunk_idx, flags);
    let aad_str = format!("chunk:{box_id}:{msg_id}:{file_id}:{chunk_idx}:{flags}");
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, msg_key).map_err(|_| MailboxError::Crypto)?;
    let key = LessSafeKey::new(unbound);

    let mut cipher_buf = wire_bytes[1..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad_str.as_bytes()), &mut cipher_buf)
        .map_err(|_| MailboxError::Crypto)?;

    if (flags & CHUNK_FLAG_LZ4) != 0 {
        let decompressed =
            lz4_flex::decompress_size_prepended(plain).map_err(|_| MailboxError::Crypto)?;
        if decompressed.len() > MAILBOX_PLAIN_CHUNK_BYTES + 4096 {
            return Err(MailboxError::Crypto);
        }
        Ok(decompressed)
    } else {
        Ok(plain.to_vec())
    }
}

fn build_chunk_nonce(file_id: u32, chunk_idx: u32, flags: u8) -> Nonce {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&file_id.to_be_bytes());
    n[4..8].copy_from_slice(&chunk_idx.to_be_bytes());
    n[8] = flags;
    Nonce::assume_unique_for_key(n)
}

fn generate_msg_id_and_salt() -> Result<(String, [u8; 16]), MailboxError> {
    let rng = SystemRandom::new();
    let mut id_bytes = [0u8; 16];
    let mut salt = [0u8; 16];
    rng.fill(&mut id_bytes).map_err(|_| MailboxError::Crypto)?;
    rng.fill(&mut salt).map_err(|_| MailboxError::Crypto)?;
    Ok((hex::encode(id_bytes), salt))
}

fn unique_destination_path(download_dir: &Path, clean_rel: &Path) -> PathBuf {
    let candidate = download_dir.join(clean_rel);
    if !candidate.exists() {
        return candidate;
    }
    let stem = candidate
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = candidate
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let parent = candidate.parent().unwrap_or(download_dir);
    for i in 1..1000u32 {
        let next = parent.join(format!("{stem} ({i}){ext}"));
        if !next.exists() {
            return next;
        }
    }
    parent.join(format!("{stem}-{}{ext}", unix_now_secs()))
}

async fn read_full_chunk(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..]).await?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

enum HttpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for HttpStream {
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

impl AsyncWrite for HttpStream {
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
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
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

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<u8>), MailboxError> {
    let mut head = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        if reader.read(&mut b).await? == 0 {
            return Err(MailboxError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading HTTP header",
            )));
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err(MailboxError::InvalidUrl("HTTP header > 16 KiB".into()));
        }
    }

    let head_str = std::str::from_utf8(&head[..head.len() - 4])
        .map_err(|_| MailboxError::InvalidUrl("non-UTF8 HTTP header".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if is_chunked {
        let decoded = read_chunked_body(reader).await?;
        return Ok((status, decoded));
    }

    if let Some(len) = content_len {
        if len > MAX_HTTP_RESP_BYTES {
            return Err(MailboxError::ExceedsCloudQuota(len as u64));
        }
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).await?;
        }
        return Ok((status, body));
    }

    let mut body = Vec::new();
    reader
        .take(MAX_HTTP_RESP_BYTES as u64)
        .read_to_end(&mut body)
        .await?;
    Ok((status, body))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut line_buf = Vec::with_capacity(32);
    let mut b = [0u8; 1];

    loop {
        line_buf.clear();
        loop {
            if reader.read(&mut b).await? == 0 {
                return Ok(out);
            }
            line_buf.push(b[0]);
            if line_buf.ends_with(b"\r\n") {
                break;
            }
        }
        let size_str = std::str::from_utf8(&line_buf[..line_buf.len() - 2])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_size = usize::from_str_radix(size_str, 16).unwrap_or(0);
        if chunk_size == 0 {
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
            break;
        }
        if out.len() + chunk_size > MAX_HTTP_RESP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked response exceeds limit",
            ));
        }
        let prev = out.len();
        out.resize(prev + chunk_size, 0);
        reader.read_exact(&mut out[prev..]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

fn parse_http_url(url: &str) -> Result<(bool, String, String), MailboxError> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(MailboxError::InvalidUrl(
            "mailbox URL must start with https:// or http://".into(),
        ));
    };

    let (host_port, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), String::new()),
    };
    if host_port.is_empty() {
        return Err(MailboxError::InvalidUrl("empty host".into()));
    }
    Ok((use_tls, host_port, path))
}

fn split_host_port(host_port: &str, default_port: u16) -> Result<(String, u16), MailboxError> {
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| MailboxError::InvalidUrl(format!("invalid port '{p}'")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((host_port.to_string(), default_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn e2ee_offline_mailbox_upload_decrypt_blake3_and_auto_delete() {
        // Spawn lightweight in-memory mock R2 server on 127.0.0.1:0
        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_bg = Arc::clone(&store);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = Arc::clone(&store_bg);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while sock.read(&mut b).await.unwrap_or(0) > 0 {
                        head.push(b[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&head);
                    let mut lines = hdr_str.split("\r\n");
                    let first = lines.next().unwrap_or("");
                    let parts: Vec<&str> = first.split_whitespace().collect();
                    if parts.len() < 2 {
                        return;
                    }
                    let method = parts[0];
                    let path = parts[1];
                    let mut clen = 0usize;
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                clen = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; clen];
                    if clen > 0 {
                        sock.read_exact(&mut body).await.unwrap();
                    }

                    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
                    // /v1/mailbox/:boxId[/:msgId[...]]
                    let box_id = segs.get(2).copied().unwrap_or("");
                    let mut guard = st.lock().await;

                    let (code, resp_body) = match (method, segs.len()) {
                        ("PUT", _) => {
                            guard.insert(path.to_string(), body);
                            (200, b"{\"ok\":true}".to_vec())
                        }
                        ("GET", 3) => {
                            let prefix = format!("/v1/mailbox/{box_id}/");
                            let mut msgs = Vec::new();
                            for k in guard.keys() {
                                if k.starts_with(&prefix) && k.ends_with("/manifest") {
                                    let mid = k.split('/').nth(4).unwrap_or("");
                                    msgs.push(serde_json::json!({ "msg_id": mid, "chunks": 1 }));
                                }
                            }
                            (200, serde_json::to_vec(&serde_json::json!({ "messages": msgs })).unwrap())
                        }
                        ("GET", _) => match guard.get(path) {
                            Some(v) => (200, v.clone()),
                            None => (404, b"not found".to_vec()),
                        },
                        ("DELETE", 4) => {
                            let mid = segs[3];
                            let prefix = format!("/v1/mailbox/{box_id}/{mid}/");
                            guard.retain(|k, _| !k.starts_with(&prefix));
                            (200, b"{\"deleted\":true}".to_vec())
                        }
                        _ => (404, b"not found".to_vec()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        });

        let secret = [0x42u8; 32];
        let fp_android = "11".repeat(32);
        let fp_linux = "22".repeat(32);
        let keys = ChannelKeys::derive_directional(&secret, &fp_android, &fp_linux);
        let client = EncryptedMailboxClient::new(format!("http://{addr}"));

        // Simulate Android sending while Linux laptop is completely powered OFF!
        let payload = b"Rahasia dokumen offline LinDrop ".repeat(512);
        let expected_hash = blake3::hash(&payload).to_hex().to_string();
        client
            .upload_single_reader(
                &keys,
                &fp_android,
                "Pixel 9 Pro",
                Platform::Android,
                "catatan_penting.txt",
                payload.len() as u64,
                std::io::Cursor::new(&payload),
            )
            .await
            .unwrap();

        // Confirm mock R2 holds ciphertext (never plaintext!)
        {
            let guard = store.lock().await;
            assert!(!guard.is_empty());
            for v in guard.values() {
                assert!(!String::from_utf8_lossy(v).contains("catatan_penting.txt"));
                assert!(!String::from_utf8_lossy(v).contains("Rahasia dokumen"));
            }
        }

        // Now Linux laptop boots / user opens LinDrop -> pulls, decrypts, verifies BLAKE3 & deletes!
        let tmp_dl = std::env::temp_dir().join(format!("lindrop-mbx-test-{}", addr.port()));
        let _ = std::fs::remove_dir_all(&tmp_dl);
        let pulled = client.pull_and_ack_inbox(&keys, &tmp_dl).await.unwrap();
        assert_eq!(pulled.downloaded_files.len(), 1);
        let saved_bytes = std::fs::read(&pulled.downloaded_files[0]).unwrap();
        assert_eq!(blake3::hash(&saved_bytes).to_hex().to_string(), expected_hash);

        // Storage on R2 immediately drops back to 0 objects!
        assert_eq!(store.lock().await.len(), 0);
        let _ = std::fs::remove_dir_all(&tmp_dl);
    }
}
