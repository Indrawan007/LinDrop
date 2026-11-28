import {
  MAILBOX_TTL_MS,
  MAX_CHUNKS_PER_MESSAGE,
  MAX_MAILBOX_CHUNK_BYTES,
  MAX_MAILBOX_MANIFEST_BYTES,
  MAX_PEERS_PER_ROOM,
  MAX_PENDING_MESSAGES_PER_BOX,
  ROOM_TTL_MS,
  constantTimeEqualHex,
  evaluateSignalingFrame,
  isValidAuthToken,
  isValidHexId,
  isValidRole,
  isValidRoomCode,
  sha256Hex,
} from "./policy.mjs";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/healthz") {
      return jsonResponse({
        status: "ok",
        mode: "ephemeral-hibernation+r2-e2ee-mailbox",
        mailbox_enabled: Boolean(env.MAILBOX_BUCKET),
      });
    }

    if (url.pathname === "/v1/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket Upgrade", { status: 426 });
      }

      const room = url.searchParams.get("room") ?? "";
      const role = url.searchParams.get("role") ?? "";

      if (!isValidRoomCode(room) || !isValidRole(role)) {
        return new Response("Invalid room ID or role", { status: 400 });
      }

      const id = env.PAIRING_ROOMS.idFromName(room);
      const stub = env.PAIRING_ROOMS.get(id);
      return stub.fetch(request);
    }

    if (url.pathname.startsWith("/v1/mailbox/")) {
      return handleMailboxRequest(request, url, env);
    }

    return new Response("Not Found", { status: 404 });
  },

  /**
   * Daily Cron sweep (`0 3 * * *`) removes uncollected R2 objects older than 7 days
   * so Cloudflare R2 Free Tier (10 GB) never accumulates stale ciphertext.
   */
  async scheduled(_event, env) {
    if (!env.MAILBOX_BUCKET) return;
    await purgeExpiredMailboxObjects(env.MAILBOX_BUCKET, Date.now());
  },
};

/**
 * Zero-Knowledge E2EE Store-and-Forward Mailbox over Cloudflare R2:
 * - `PUT    /v1/mailbox/:boxId/:msgId/chunk/:idx` -> streams encrypted chunk to R2
 * - `PUT    /v1/mailbox/:boxId/:msgId/manifest`   -> atomic commit once all chunks are uploaded
 * - `GET    /v1/mailbox/:boxId`                   -> lists committed pending messages
 * - `GET    /v1/mailbox/:boxId/:msgId/manifest`   -> streams encrypted manifest
 * - `GET    /v1/mailbox/:boxId/:msgId/chunk/:idx` -> streams encrypted chunk
 * - `DELETE /v1/mailbox/:boxId/:msgId`            -> single-call batch delete after BLAKE3 ACK
 */
async function handleMailboxRequest(request, url, env) {
  const bucket = env.MAILBOX_BUCKET;
  if (!bucket) {
    return jsonResponse(
      { error: "R2 MAILBOX_BUCKET binding is not configured on this Worker" },
      503
    );
  }

  const authToken = request.headers.get("X-LinDrop-Auth") ?? "";
  if (!isValidAuthToken(authToken)) {
    return jsonResponse({ error: "Missing or invalid X-LinDrop-Auth token" }, 401);
  }
  const callerAuthHash = await sha256Hex(authToken);

  const parts = url.pathname.replace(/^\/+|\/+$/g, "").split("/");
  // parts[0] = "v1", parts[1] = "mailbox", parts[2] = boxId, ...
  const boxId = parts[2] ?? "";
  if (!isValidHexId(boxId, 32)) {
    return jsonResponse({ error: "Invalid 128-bit mailbox boxId" }, 400);
  }

  // Verify box ownership if this box already has objects (prevents unauthorized read/write/delete)
  const existingBoxAuth = await lookupBoxAuthHash(bucket, boxId);
  if (existingBoxAuth && !constantTimeEqualHex(existingBoxAuth, callerAuthHash)) {
    return jsonResponse({ error: "Forbidden mailbox token" }, 403);
  }

  // 1. GET /v1/mailbox/:boxId -> list committed manifests
  if (parts.length === 3 && request.method === "GET") {
    const listed = await bucket.list({
      prefix: `mbx/${boxId}/`,
      include: ["customMetadata"],
    });

    const messages = [];
    for (const obj of listed.objects) {
      if (!obj.key.endsWith("/manifest")) continue;
      const meta = obj.customMetadata ?? {};
      if (meta.authHash && !constantTimeEqualHex(meta.authHash, callerAuthHash)) {
        continue;
      }
      const keySegs = obj.key.split("/");
      const msgId = keySegs[2];
      messages.push({
        msg_id: msgId,
        manifest_bytes: obj.size,
        chunks: Number.parseInt(meta.chunks ?? "0", 10) || 0,
        total_cipher_bytes: Number.parseInt(meta.totalCipherBytes ?? "0", 10) || 0,
        created_at_ms: Number.parseInt(meta.createdAt ?? "0", 10) || 0,
      });
    }
    messages.sort((a, b) => a.created_at_ms - b.created_at_ms);
    return jsonResponse({ messages });
  }

  const msgId = parts[3] ?? "";
  if (!isValidHexId(msgId, 32)) {
    return jsonResponse({ error: "Invalid 128-bit msgId" }, 400);
  }

  // 2. PUT /v1/mailbox/:boxId/:msgId/chunk/:idx
  if (parts.length === 6 && parts[4] === "chunk" && request.method === "PUT") {
    const chunkIdx = parseChunkIndex(parts[5]);
    if (chunkIdx === null) {
      return jsonResponse({ error: "Invalid chunk index" }, 400);
    }
    const contentLen = Number.parseInt(request.headers.get("Content-Length") ?? "-1", 10);
    if (contentLen < 0 || contentLen > MAX_MAILBOX_CHUNK_BYTES) {
      return jsonResponse(
        { error: `Chunk Content-Length must be 0..${MAX_MAILBOX_CHUNK_BYTES}` },
        413
      );
    }

    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    if (bodyBytes.byteLength > MAX_MAILBOX_CHUNK_BYTES) {
      return jsonResponse({ error: "Chunk exceeds max allowed size" }, 413);
    }

    const key = `mbx/${boxId}/${msgId}/c/${chunkIdx}`;
    await bucket.put(key, bodyBytes, {
      customMetadata: {
        authHash: callerAuthHash,
        createdAt: String(Date.now()),
      },
    });
    return jsonResponse({ stored: true, chunk: chunkIdx });
  }

  // 3. PUT /v1/mailbox/:boxId/:msgId/manifest (atomic commit of complete envelope)
  if (parts.length === 5 && parts[4] === "manifest" && request.method === "PUT") {
    const chunks = Number.parseInt(request.headers.get("X-LinDrop-Chunks") ?? "0", 10);
    const totalCipherBytes = Number.parseInt(
      request.headers.get("X-LinDrop-Total-Bytes") ?? "0",
      10
    );
    if (!Number.isInteger(chunks) || chunks < 0 || chunks > MAX_CHUNKS_PER_MESSAGE) {
      return jsonResponse({ error: "Invalid X-LinDrop-Chunks header" }, 400);
    }

    // Enforce pending message cap per mailbox so abandoned boxes cannot exhaust Free Tier
    const current = await bucket.list({ prefix: `mbx/${boxId}/` });
    const manifestCount = current.objects.filter((o) => o.key.endsWith("/manifest")).length;
    if (manifestCount >= MAX_PENDING_MESSAGES_PER_BOX) {
      return jsonResponse({ error: "Recipient mailbox queue is full" }, 429);
    }

    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    if (bodyBytes.byteLength === 0 || bodyBytes.byteLength > MAX_MAILBOX_MANIFEST_BYTES) {
      return jsonResponse({ error: "Invalid manifest size" }, 413);
    }

    const key = `mbx/${boxId}/${msgId}/manifest`;
    await bucket.put(key, bodyBytes, {
      customMetadata: {
        authHash: callerAuthHash,
        chunks: String(chunks),
        totalCipherBytes: String(Math.max(0, totalCipherBytes)),
        createdAt: String(Date.now()),
      },
    });
    return jsonResponse({ committed: true, msg_id: msgId, chunks });
  }

  // 4. GET /v1/mailbox/:boxId/:msgId/manifest
  if (parts.length === 5 && parts[4] === "manifest" && request.method === "GET") {
    const obj = await bucket.get(`mbx/${boxId}/${msgId}/manifest`);
    if (!obj) {
      return new Response("Not Found", { status: 404, headers: { "Content-Length": "9" } });
    }
    if (!verifyObjectAuth(obj, callerAuthHash)) {
      return new Response("Forbidden", { status: 403, headers: { "Content-Length": "9" } });
    }
    return new Response(obj.body, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(obj.size),
      },
    });
  }

  // 5. GET /v1/mailbox/:boxId/:msgId/chunk/:idx
  if (parts.length === 6 && parts[4] === "chunk" && request.method === "GET") {
    const chunkIdx = parseChunkIndex(parts[5]);
    if (chunkIdx === null) {
      return new Response("Bad Request", { status: 400, headers: { "Content-Length": "11" } });
    }
    const obj = await bucket.get(`mbx/${boxId}/${msgId}/c/${chunkIdx}`);
    if (!obj) {
      return new Response("Not Found", { status: 404, headers: { "Content-Length": "9" } });
    }
    if (!verifyObjectAuth(obj, callerAuthHash)) {
      return new Response("Forbidden", { status: 403, headers: { "Content-Length": "9" } });
    }
    return new Response(obj.body, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(obj.size),
      },
    });
  }

  // 6. DELETE /v1/mailbox/:boxId/:msgId (Immediate auto-delete upon recipient BLAKE3 ACK!)
  if (parts.length === 4 && request.method === "DELETE") {
    const manifestKey = `mbx/${boxId}/${msgId}/manifest`;
    const head = await bucket.head(manifestKey);
    if (!head) {
      return jsonResponse({ deleted: true, already_gone: true });
    }
    if (!verifyObjectAuth(head, callerAuthHash)) {
      return jsonResponse({ error: "Forbidden" }, 403);
    }

    const chunks = Number.parseInt(head.customMetadata?.chunks ?? "0", 10) || 0;
    const keysToDelete = [manifestKey];
    for (let i = 0; i < chunks; i += 1) {
      keysToDelete.push(`mbx/${boxId}/${msgId}/c/${i}`);
    }
    await bucket.delete(keysToDelete);
    return jsonResponse({ deleted: true, objects_removed: keysToDelete.length });
  }

  return new Response("Not Found", { status: 404, headers: { "Content-Length": "9" } });
}

function jsonResponse(payload, status = 200) {
  const encoded = new TextEncoder().encode(JSON.stringify(payload));
  return new Response(encoded, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(encoded.byteLength),
    },
  });
}

function parseChunkIndex(raw) {
  if (!/^\d+$/.test(raw)) return null;
  const idx = Number.parseInt(raw, 10);
  if (!Number.isInteger(idx) || idx < 0 || idx >= MAX_CHUNKS_PER_MESSAGE) {
    return null;
  }
  return idx;
}

function verifyObjectAuth(obj, callerAuthHash) {
  const expected = obj.customMetadata?.authHash;
  if (!expected) return true;
  return constantTimeEqualHex(expected, callerAuthHash);
}

async function lookupBoxAuthHash(bucket, boxId) {
  const res = await bucket.list({
    prefix: `mbx/${boxId}/`,
    limit: 1,
    include: ["customMetadata"],
  });
  return res.objects[0]?.customMetadata?.authHash ?? null;
}

export async function purgeExpiredMailboxObjects(bucket, nowMs) {
  let cursor;
  let removed = 0;
  do {
    const listed = await bucket.list({
      prefix: "mbx/",
      cursor,
      include: ["customMetadata"],
    });
    const expiredKeys = [];
    for (const obj of listed.objects) {
      const createdAt = Number.parseInt(obj.customMetadata?.createdAt ?? "0", 10);
      const uploadedMs = createdAt > 0 ? createdAt : obj.uploaded?.getTime?.() ?? nowMs;
      if (nowMs - uploadedMs > MAILBOX_TTL_MS) {
        expiredKeys.push(obj.key);
      }
    }
    if (expiredKeys.length > 0) {
      await bucket.delete(expiredKeys);
      removed += expiredKeys.length;
    }
    cursor = listed.truncated ? listed.cursor : undefined;
  } while (cursor);
  return removed;
}

/**
 * Durable Object utilizing Cloudflare's WebSocket Hibernation API:
 * Idle waiting consumes ~0 billable CPU/GB-s duration!
 */
export class PairingRoomDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.frameCount = 0;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const role = url.searchParams.get("role") ?? "guest";
    const activeSockets = this.ctx.getWebSockets();

    if (activeSockets.length >= MAX_PEERS_PER_ROOM) {
      return new Response("Pairing room is full", { status: 409 });
    }

    if (this.ctx.getWebSockets(role).length > 0) {
      return new Response(`Role '${role}' already connected`, { status: 409 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [role]);
    await this.ctx.storage.setAlarm(Date.now() + ROOM_TTL_MS);

    for (const peer of activeSockets) {
      peer.send(JSON.stringify({ type: "peer_joined", role }));
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    const decision = evaluateSignalingFrame(message, this.frameCount);

    if (decision.action === "reject") {
      ws.close(decision.code, decision.reason);
      return;
    }

    if (decision.action === "complete_and_evict") {
      for (const sock of this.ctx.getWebSockets()) {
        sock.close(1000, "P2P channel established; signaling evicted");
      }
      await this.ctx.storage.deleteAll();
      return;
    }

    this.frameCount += 1;
    for (const sock of this.ctx.getWebSockets()) {
      if (sock !== ws) {
        sock.send(message);
      }
    }
  }

  async webSocketClose(ws, code, reason) {
    ws.close(code, reason);
    if (this.ctx.getWebSockets().length === 0) {
      await this.ctx.storage.deleteAll();
    }
  }

  async alarm() {
    for (const sock of this.ctx.getWebSockets()) {
      sock.close(1001, "Pairing PIN expired (180s TTL)");
    }
    await this.ctx.storage.deleteAll();
  }
}
