import {
  MAX_PEERS_PER_ROOM,
  ROOM_TTL_MS,
  evaluateSignalingFrame,
  isValidRole,
  isValidRoomCode,
} from "./policy.mjs";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/healthz") {
      return Response.json({ status: "ok", mode: "ephemeral-hibernation" });
    }

    if (url.pathname === "/v1/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket Upgrade", { status: 426 });
      }

      const room = url.searchParams.get("room") ?? "";
      const role = url.searchParams.get("role") ?? "";

      if (!isValidRoomCode(room) || !isValidRole(role)) {
        return new Response("Invalid 6-digit room PIN or role", { status: 400 });
      }

      const id = env.PAIRING_ROOMS.idFromName(room);
      const stub = env.PAIRING_ROOMS.get(id);
      return stub.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};

/**
 * Durable Object utilizing Cloudflare's WebSocket Hibernation API:
 * Idle waiting for PIN entry consumes ~0 billable CPU/GB-s duration!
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

    // Prevent duplicate host or guest slots
    if (this.ctx.getWebSockets(role).length > 0) {
      return new Response(`Role '${role}' already connected`, { status: 409 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [role]);
    await this.ctx.storage.setAlarm(Date.now() + ROOM_TTL_MS);

    // Notify existing peer when the counterpart joins so SDP offer starts immediately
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
      // Disconnect-After-Handshake: immediately free concurrent connection quota!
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
