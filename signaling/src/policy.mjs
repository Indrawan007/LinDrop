/**
 * Resource & quota guardrails ensuring Cloudflare Free Plan (Workers + R2) stays at Rp 0 forever:
 * 1. WebRTC Signaling DO:
 *    - 6-digit PIN room IDs OR 32-hex paired channel IDs (`pair-<32hex>`)
 *    - Max 2 peers per room, max 8 KiB/frame, max 25 frames/session
 *    - Immediate Disconnect-After-Handshake (`{"type":"p2p_connected"}`)
 * 2. Encrypted Offline Mailbox (Cloudflare R2 Free Tier — 10 GB storage, $0 egress):
 *    - End-to-End Encrypted (`ChaCha20-Poly1305`): R2 never sees filenames, metadata, or plaintext
 *    - Max ~4 MiB per encrypted chunk (`MAX_CHUNK_CIPHERTEXT_BYTES`)
 *    - Max 128 chunks per message (~256 MiB per offline transfer)
 *    - Max 32 pending messages per directional mailbox
 *    - Immediate batch-delete upon recipient BLAKE3 verification (`DELETE /v1/mailbox/:boxId/:msgId`)
 *    - Automatic 7-day Cron TTL garbage collection (`MAILBOX_TTL_MS`)
 */

const textEncoder = new TextEncoder();

export const MAX_PEERS_PER_ROOM = 2;
export const MAX_FRAME_BYTES = 8 * 1024;
export const MAX_FRAMES_PER_SESSION = 25;
export const ROOM_TTL_MS = 180 * 1000;

export const MAX_MAILBOX_CHUNK_BYTES = 4 * 1024 * 1024 + 1024; // 4 MiB + AEAD overhead
export const MAX_MAILBOX_MANIFEST_BYTES = 256 * 1024; // 256 KiB encrypted manifest cap
export const MAX_CHUNKS_PER_MESSAGE = 128; // 128 * 2 MiB plain = 256 MiB max offline transfer
export const MAX_PENDING_MESSAGES_PER_BOX = 32;
export const MAILBOX_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export function isValidRoomCode(room) {
  if (typeof room !== "string") return false;
  // Supports both 6-digit manual PINs AND deterministic paired channels (`pair-<32 hex>`)
  return /^\d{6}$/.test(room) || /^pair-[0-9a-f]{32}$/.test(room);
}

export function isValidRole(role) {
  return role === "host" || role === "guest";
}

export function isValidHexId(value, exactHexLen) {
  if (typeof value !== "string" || value.length !== exactHexLen) return false;
  return /^[0-9a-f]+$/.test(value);
}

export function isValidAuthToken(token) {
  // 256-bit (64 lowercase hex chars) capability token derived via BLAKE3 KDF from QR secret
  return isValidHexId(token, 64);
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function evaluateSignalingFrame(rawMessage, currentFrameCount) {
  const byteLength =
    typeof rawMessage === "string"
      ? textEncoder.encode(rawMessage).byteLength
      : rawMessage.byteLength;

  if (byteLength > MAX_FRAME_BYTES) {
    return { action: "reject", code: 1009, reason: "Signaling frame exceeds 8 KiB cap" };
  }

  if (currentFrameCount + 1 > MAX_FRAMES_PER_SESSION) {
    return { action: "reject", code: 1008, reason: "Handshake frame quota exceeded" };
  }

  if (typeof rawMessage === "string") {
    try {
      const parsed = JSON.parse(rawMessage);
      if (parsed && parsed.type === "p2p_connected") {
        return { action: "complete_and_evict" };
      }
    } catch {
      return { action: "reject", code: 1007, reason: "Invalid JSON signaling frame" };
    }
  }

  return { action: "relay" };
}
