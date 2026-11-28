import test from "node:test";
import assert from "node:assert/strict";

import {
  MAX_FRAME_BYTES,
  MAX_FRAMES_PER_SESSION,
  evaluateSignalingFrame,
  isValidRole,
  isValidRoomCode,
} from "../src/policy.mjs";

test("validates 6-digit pairing PIN and roles", () => {
  assert.equal(isValidRoomCode("482910"), true);
  assert.equal(isValidRoomCode("12345"), false);
  assert.equal(isValidRoomCode("48291a"), false);
  assert.equal(isValidRole("host"), true);
  assert.equal(isValidRole("guest"), true);
  assert.equal(isValidRole("admin"), false);
});

test("relays valid compact SDP/ICE JSON frames", () => {
  const sdp = JSON.stringify({ type: "offer", sdp: "v=0..." });
  assert.deepEqual(evaluateSignalingFrame(sdp, 0), { action: "relay" });
});

test("blocks oversized frames (> 8 KiB) to prevent file relay abuse", () => {
  const huge = JSON.stringify({ payload: "x".repeat(MAX_FRAME_BYTES + 100) });
  const res = evaluateSignalingFrame(huge, 0);
  assert.equal(res.action, "reject");
  assert.equal(res.code, 1009);
});

test("enforces per-session frame cap and Disconnect-After-Handshake", () => {
  const overQuota = evaluateSignalingFrame(
    JSON.stringify({ type: "ice" }),
    MAX_FRAMES_PER_SESSION
  );
  assert.equal(overQuota.action, "reject");

  const done = evaluateSignalingFrame(JSON.stringify({ type: "p2p_connected" }), 4);
  assert.deepEqual(done, { action: "complete_and_evict" });
});
