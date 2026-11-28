import test from "node:test";
import assert from "node:assert/strict";

import worker, { purgeExpiredMailboxObjects } from "../src/index.mjs";
import {
  MAILBOX_TTL_MS,
  MAX_FRAME_BYTES,
  MAX_FRAMES_PER_SESSION,
  evaluateSignalingFrame,
  isValidRole,
  isValidRoomCode,
} from "../src/policy.mjs";

class MockR2Bucket {
  constructor() {
    this.store = new Map();
  }

  async put(key, body, options = {}) {
    const bytes = body instanceof Uint8Array ? body : new Uint8Array(body);
    this.store.set(key, {
      key,
      bytes,
      size: bytes.byteLength,
      customMetadata: options.customMetadata ?? {},
      uploaded: new Date(),
    });
  }

  async get(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    return {
      key: entry.key,
      size: entry.size,
      customMetadata: entry.customMetadata,
      body: entry.bytes,
    };
  }

  async head(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    return {
      key: entry.key,
      size: entry.size,
      customMetadata: entry.customMetadata,
    };
  }

  async delete(keys) {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) {
      this.store.delete(k);
    }
  }

  async list({ prefix = "", limit = 1000 } = {}) {
    const objects = [];
    for (const entry of this.store.values()) {
      if (entry.key.startsWith(prefix)) {
        objects.push({
          key: entry.key,
          size: entry.size,
          customMetadata: entry.customMetadata,
          uploaded: entry.uploaded,
        });
        if (objects.length >= limit) break;
      }
    }
    return { objects, truncated: false };
  }
}

test("validates 6-digit pairing PIN, permanent paired channels, and roles", () => {
  assert.equal(isValidRoomCode("482910"), true);
  assert.equal(isValidRoomCode("pair-0123456789abcdef0123456789abcdef"), true);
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

test("E2EE R2 Mailbox lifecycle: atomic manifest-last upload, download, auth enforcement & immediate auto-delete", async () => {
  const bucket = new MockR2Bucket();
  const env = { MAILBOX_BUCKET: bucket };

  const boxId = "a1b2c3d4e5f60718a1b2c3d4e5f60718";
  const msgId = "f0e1d2c3b4a59687f0e1d2c3b4a59687";
  const validAuth = "99".repeat(32);
  const attackerAuth = "11".repeat(32);

  const chunk0 = new Uint8Array([10, 20, 30, 40, 50]);
  const manifest = new Uint8Array([99, 88, 77, 66]);

  // 1. Upload chunk 0 BEFORE manifest -> inbox listing must still be empty (atomic visibility!)
  const putChunkRes = await worker.fetch(
    new Request(`https://lindrop.example/v1/mailbox/${boxId}/${msgId}/chunk/0`, {
      method: "PUT",
      headers: {
        "X-LinDrop-Auth": validAuth,
        "Content-Length": String(chunk0.byteLength),
      },
      body: chunk0,
    }),
    env
  );
  assert.equal(putChunkRes.status, 200);

  const earlyList = await (
    await worker.fetch(
      new Request(`https://lindrop.example/v1/mailbox/${boxId}`, {
        headers: { "X-LinDrop-Auth": validAuth },
      }),
      env
    )
  ).json();
  assert.equal(earlyList.messages.length, 0);

  // 2. Commit manifest -> message is now atomically visible
  const putManifestRes = await worker.fetch(
    new Request(`https://lindrop.example/v1/mailbox/${boxId}/${msgId}/manifest`, {
      method: "PUT",
      headers: {
        "X-LinDrop-Auth": validAuth,
        "X-LinDrop-Chunks": "1",
        "X-LinDrop-Total-Bytes": String(chunk0.byteLength),
      },
      body: manifest,
    }),
    env
  );
  assert.equal(putManifestRes.status, 200);

  // 3. Attacker with wrong X-LinDrop-Auth gets 403 Forbidden on list & delete
  const forbiddenRes = await worker.fetch(
    new Request(`https://lindrop.example/v1/mailbox/${boxId}`, {
      headers: { "X-LinDrop-Auth": attackerAuth },
    }),
    env
  );
  assert.equal(forbiddenRes.status, 403);

  // 4. Recipient lists, fetches manifest + chunk, then sends DELETE ACK
  const listJson = await (
    await worker.fetch(
      new Request(`https://lindrop.example/v1/mailbox/${boxId}`, {
        headers: { "X-LinDrop-Auth": validAuth },
      }),
      env
    )
  ).json();
  assert.equal(listJson.messages.length, 1);
  assert.equal(listJson.messages[0].msg_id, msgId);
  assert.equal(listJson.messages[0].chunks, 1);

  const gotChunk = new Uint8Array(
    await (
      await worker.fetch(
        new Request(`https://lindrop.example/v1/mailbox/${boxId}/${msgId}/chunk/0`, {
          headers: { "X-LinDrop-Auth": validAuth },
        }),
        env
      )
    ).arrayBuffer()
  );
  assert.deepEqual(gotChunk, chunk0);

  const delRes = await worker.fetch(
    new Request(`https://lindrop.example/v1/mailbox/${boxId}/${msgId}`, {
      method: "DELETE",
      headers: { "X-LinDrop-Auth": validAuth },
    }),
    env
  );
  assert.equal(delRes.status, 200);
  // Storage immediately drops back to 0 objects!
  assert.equal(bucket.store.size, 0);
});

test("7-day Cron TTL purges stale uncollected R2 objects automatically", async () => {
  const bucket = new MockR2Bucket();
  const staleTime = Date.now() - MAILBOX_TTL_MS - 60_000;
  await bucket.put("mbx/deadbeef/oldmsg/manifest", new Uint8Array([1, 2, 3]), {
    customMetadata: { createdAt: String(staleTime) },
  });
  await bucket.put("mbx/deadbeef/freshmsg/manifest", new Uint8Array([4, 5, 6]), {
    customMetadata: { createdAt: String(Date.now()) },
  });

  const removed = await purgeExpiredMailboxObjects(bucket, Date.now());
  assert.equal(removed, 1);
  assert.equal(bucket.store.has("mbx/deadbeef/oldmsg/manifest"), false);
  assert.equal(bucket.store.has("mbx/deadbeef/freshmsg/manifest"), true);
});
