/**
 * SendFile — Zero-Storage Cloudflare Workers + Durable Objects Relay
 * License: MIT
 *
 * Each 12-digit transfer code maps to an isolated ephemeral RelayRoom Durable Object.
 * Zero R2, zero KV, zero D1, zero Durable Object storage writes: chunks stream strictly in memory.
 *
 * Usage with web/index.html:
 * Connect WebSocket to: wss://<your-worker>.workers.dev/ws?code=<12digits>
 * (Or route both sender & receiver through /ws/<12digits>.)
 */

const WAITING_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_FRAME_BYTES = 256 * 1024;

function isValidCode12(code) {
  return typeof code === 'string' && /^\d{12}$/.test(code);
}

function validateMeta(meta, hasPassword) {
  if (!meta || typeof meta !== 'object') return false;
  if (meta.kind !== 'file' && meta.kind !== 'text') return false;
  if (typeof meta.name !== 'string' || meta.name.length === 0 || meta.name.length > 260) return false;
  if (typeof meta.size !== 'number' || !Number.isFinite(meta.size) || meta.size < 0) return false;
  if (typeof meta.mimeType !== 'string' || meta.mimeType.length > 150) return false;
  if (!Number.isInteger(meta.totalChunks) || meta.totalChunks < 0 || meta.totalChunks > 200_000) return false;
  if (typeof meta.chunkSize !== 'number' || meta.chunkSize < 1024 || meta.chunkSize > 128 * 1024) return false;

  if (hasPassword) {
    const e2ee = meta.e2ee;
    if (!e2ee || typeof e2ee !== 'object') return false;
    if (
      typeof e2ee.salt !== 'string' ||
      typeof e2ee.verifyIv !== 'string' ||
      typeof e2ee.verifier !== 'string' ||
      typeof e2ee.iterations !== 'number' ||
      e2ee.iterations < 100_000 ||
      e2ee.iterations > 1_000_000
    ) {
      return false;
    }
  }
  return true;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return new Response(JSON.stringify({ status: 'ok', zeroStorage: true, runtime: 'cloudflare-workers' }), {
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      });
    }

    if (url.pathname === '/ws' || url.pathname.startsWith('/ws/')) {
      const upgrade = request.headers.get('Upgrade');
      if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
        return new Response('Expected WebSocket Upgrade header.', { status: 426 });
      }

      const pathCode = url.pathname.startsWith('/ws/') ? url.pathname.slice(4) : '';
      const code = url.searchParams.get('code') || pathCode;

      if (!isValidCode12(code)) {
        return new Response('Missing or invalid 12-digit code query (?code=XXXXXXXXXXXX).', { status: 400 });
      }

      const roomId = env.RELAY_ROOM.idFromName(code);
      const roomStub = env.RELAY_ROOM.get(roomId);
      return roomStub.fetch(request);
    }

    return new Response('SendFile Zero-Storage Relay Worker. Connect via /ws?code=<12digits>.', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },
};

export class RelayRoom {
  constructor(state) {
    this.state = state;
    this.senderWS = null;
    this.receiverWS = null;
    this.code = null;
    this.hasPassword = false;
    this.meta = null;
    this.expiryTimer = null;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const code = url.searchParams.get('code') || url.pathname.slice(4);
    if (!isValidCode12(code)) {
      return new Response('Invalid 12-digit code.', { status: 400 });
    }

    const pair = new WebSocketPair();
    const [clientSocket, serverSocket] = Object.values(pair);
    serverSocket.accept();

    this.attachSocket(serverSocket, code);

    return new Response(null, { status: 101, webSocket: clientSocket });
  }

  sendJson(ws, obj) {
    if (!ws) return;
    try {
      ws.send(JSON.stringify(obj));
    } catch {
      // Ignore write error on closed socket
    }
  }

  resetExpiryTimer() {
    if (this.expiryTimer) clearTimeout(this.expiryTimer);
    this.expiryTimer = setTimeout(() => {
      this.sendJson(this.senderWS, { type: 'error', code: 'SESSION_EXPIRED', message: 'Session timed out.' });
      this.sendJson(this.receiverWS, { type: 'error', code: 'SESSION_EXPIRED', message: 'Session timed out.' });
      this.destroy('timeout', false);
    }, WAITING_TIMEOUT_MS);
  }

  destroy(reason, notifyPeer = true, originWS = null) {
    if (this.expiryTimer) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = null;
    }

    const s = this.senderWS;
    const r = this.receiverWS;
    this.senderWS = null;
    this.receiverWS = null;
    this.code = null;
    this.hasPassword = false;
    this.meta = null;

    if (notifyPeer) {
      if (s && s !== originWS) this.sendJson(s, { type: 'peer_disconnected', reason });
      if (r && r !== originWS) this.sendJson(r, { type: 'peer_disconnected', reason });
    }

    const closeSafe = (sock) => {
      if (!sock) return;
      try {
        sock.close(1000, reason);
      } catch {
        // Ignore already closed
      }
    };

    if (reason === 'completed') {
      setTimeout(() => {
        closeSafe(s);
        closeSafe(r);
      }, 150);
    } else {
      closeSafe(s);
      closeSafe(r);
    }
  }

  attachSocket(ws, routeCode) {
    ws.addEventListener('message', (event) => {
      const data = event.data;

      // Binary chunk frame -> relay directly from sender to receiver without storing
      if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        if (data.byteLength > MAX_FRAME_BYTES) {
          this.sendJson(ws, { type: 'error', code: 'PAYLOAD_TOO_LARGE', message: 'Chunk exceeds 256 KB limit.' });
          return;
        }
        if (ws !== this.senderWS || !this.receiverWS) return;
        this.resetExpiryTimer();
        try {
          this.receiverWS.send(data);
        } catch {
          this.destroy('relay_error', true);
        }
        return;
      }

      if (typeof data !== 'string' || data.length > 32 * 1024) return;
      let msg;
      try {
        msg = JSON.parse(data);
      } catch {
        this.sendJson(ws, { type: 'error', code: 'INVALID_JSON', message: 'Malformed JSON.' });
        return;
      }

      switch (msg.type) {
        case 'ping':
          this.sendJson(ws, { type: 'pong' });
          break;

        case 'register': {
          if (this.senderWS) {
            this.sendJson(ws, { type: 'code_collision', code: routeCode });
            return;
          }
          const hasPassword = Boolean(msg.hasPassword);
          if (!validateMeta(msg.meta, hasPassword)) {
            this.sendJson(ws, { type: 'error', code: 'INVALID_META', message: 'Invalid transfer metadata.' });
            return;
          }
          this.senderWS = ws;
          this.code = routeCode;
          this.hasPassword = hasPassword;
          this.meta = msg.meta;
          this.resetExpiryTimer();
          this.sendJson(ws, { type: 'registered', code: routeCode, expiresInMs: WAITING_TIMEOUT_MS });
          break;
        }

        case 'join': {
          if (!this.senderWS || !this.meta) {
            this.sendJson(ws, { type: 'error', code: 'SESSION_NOT_FOUND', message: 'Code not found or expired.' });
            return;
          }
          if (this.receiverWS) {
            this.sendJson(ws, { type: 'error', code: 'SESSION_BUSY', message: 'Another receiver already connected.' });
            return;
          }
          this.receiverWS = ws;
          this.resetExpiryTimer();
          this.sendJson(ws, {
            type: 'session_info',
            code: this.code,
            hasPassword: this.hasPassword,
            meta: this.meta,
          });
          this.sendJson(this.senderWS, { type: 'peer_joined' });
          break;
        }

        case 'ready':
          if (ws === this.receiverWS && this.senderWS) {
            this.resetExpiryTimer();
            this.sendJson(this.senderWS, { type: 'ready' });
          }
          break;

        case 'chunk_ack':
          if (ws === this.receiverWS && this.senderWS && Number.isInteger(msg.upToIndex)) {
            this.resetExpiryTimer();
            this.sendJson(this.senderWS, { type: 'chunk_ack', upToIndex: msg.upToIndex });
          }
          break;

        case 'eof':
          if (ws === this.senderWS && this.receiverWS) {
            this.resetExpiryTimer();
            this.sendJson(this.receiverWS, { type: 'eof' });
          }
          break;

        case 'complete_ack':
          if (ws === this.receiverWS && this.senderWS) {
            this.sendJson(this.senderWS, { type: 'complete_ack' });
            this.destroy('completed', false);
          }
          break;

        case 'cancel':
          this.destroy(msg.reason || 'cancelled', true, ws);
          break;
      }
    });

    ws.addEventListener('close', () => {
      if (ws === this.senderWS || ws === this.receiverWS) {
        this.destroy('peer_closed', true, ws);
      }
    });

    ws.addEventListener('error', () => {
      if (ws === this.senderWS || ws === this.receiverWS) {
        this.destroy('socket_error', true, ws);
      }
    });
  }
}
