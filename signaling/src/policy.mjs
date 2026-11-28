/**
 * Resource & quota guardrails ensuring Cloudflare Free Plan stays at Rp 0 forever:
 * - Strict 6-digit PIN room IDs
 * - Max 2 peers per room (1 Host + 1 Guest)
 * - Max 8 KiB per signaling frame (SDP/ICE/SPAKE2 only — never file bytes!)
 * - Max 25 frames per room session
 * - Immediate Disconnect-After-Handshake teardown (`{"type":"p2p_connected"}`)
 */

export const MAX_PEERS_PER_ROOM = 2;
export const MAX_FRAME_BYTES = 8 * 1024;
export const MAX_FRAMES_PER_SESSION = 25;
export const ROOM_TTL_MS = 180 * 1000;

export function isValidRoomCode(room) {
  return typeof room === "string" && /^\d{6}$/.test(room);
}

export function isValidRole(role) {
  return role === "host" || role === "guest";
}

export function evaluateSignalingFrame(rawMessage, currentFrameCount) {
  const byteLength =
    typeof rawMessage === "string"
      ? Buffer.byteLength(rawMessage, "utf8")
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
