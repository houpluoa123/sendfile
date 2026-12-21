/**
 * SendFile — Zero-Storage Node.js + WebSocket Stream Relay Server
 * License: MIT
 *
 * Holds ONLY an in-memory Map<code12, { senderWS, receiverWS, hasPassword, meta, ... }>.
 * Binary chunks are relayed directly between sockets; zero file bytes ever touch disk or a DB.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const WAITING_TIMEOUT_MS = Number(process.env.WAITING_TIMEOUT_MS) || 10 * 60 * 1000;
const TRANSFER_IDLE_TIMEOUT_MS = Number(process.env.TRANSFER_IDLE_TIMEOUT_MS) || 2 * 60 * 1000;
const MAX_SESSIONS = Number(process.env.MAX_SESSIONS) || 5000;
const MAX_WS_PAYLOAD = 256 * 1024; // 256 KB max frame size (64KB chunk + GCM overhead)
const WEB_INDEX_PATH = path.resolve(__dirname, '..', 'web', 'index.html');

// Pure RAM registry: { [code12]: { senderWS, receiverWS, hasPassword, meta, createdAt, lastActivityAt, state } }
const sessions = new Map();
const socketMeta = new WeakMap();

class SlidingWindowLimiter {
  constructor(limit, windowMs) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  allow(key, now = Date.now()) {
    const cutoff = now - this.windowMs;
    const active = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (active.length >= this.limit) {
      this.buckets.set(key, active);
      return false;
    }
    active.push(now);
    this.buckets.set(key, active);
    return true;
  }

  prune(now = Date.now()) {
    const cutoff = now - this.windowMs;
    for (const [key, list] of this.buckets.entries()) {
      const active = list.filter((ts) => ts > cutoff);
      if (active.length === 0) this.buckets.delete(key);
      else this.buckets.set(key, active);
    }
  }
}

const registerLimiter = new SlidingWindowLimiter(30, 60_000);
const joinLimiter = new SlidingWindowLimiter(60, 60_000);

function isValidCode12(code) {
  return typeof code === 'string' && /^\d{12}$/.test(code);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function sendJson(ws, payload) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    // Socket already closing
  }
}

function validateMeta(meta, hasPassword) {
  if (!meta || typeof meta !== 'object') return false;
  if (meta.kind !== 'file' && meta.kind !== 'text') return false;
  if (typeof meta.name !== 'string' || meta.name.length === 0 || meta.name.length > 260) return false;
  if (typeof meta.size !== 'number' || !Number.isFinite(meta.size) || meta.size < 0 || meta.size > 10 * 1024 ** 3) {
    return false;
  }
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
      e2ee.iterations > 2_000_000
    ) {
      return false;
    }
  }
  return true;
}

function destroySession(code, reason, notifyPeer = true, originWS = null) {
  const session = sessions.get(code);
  if (!session) return;
  sessions.delete(code);

  const sMeta = socketMeta.get(session.senderWS);
  if (sMeta) {
    sMeta.code = null;
    sMeta.role = null;
  }
  if (session.receiverWS) {
    const rMeta = socketMeta.get(session.receiverWS);
    if (rMeta) {
      rMeta.code = null;
      rMeta.role = null;
    }
  }

  if (notifyPeer) {
    if (originWS !== session.senderWS) {
      sendJson(session.senderWS, { type: 'peer_disconnected', reason });
    }
    if (session.receiverWS && originWS !== session.receiverWS) {
      sendJson(session.receiverWS, { type: 'peer_disconnected', reason });
    }
  }

  const closeSock = (sock) => {
    if (!sock) return;
    if (sock.readyState === WebSocket.OPEN || sock.readyState === WebSocket.CONNECTING) {
      try {
        sock.close(1000, reason);
      } catch {
        sock.terminate();
      }
    }
  };

  if (reason === 'completed') {
    setTimeout(() => {
      closeSock(session.senderWS);
      closeSock(session.receiverWS);
    }, 150);
  } else {
    closeSock(session.senderWS);
    closeSock(session.receiverWS);
  }
}

// HTTP Server serving the single-file zero-CDN frontend
const server = http.createServer((req, res) => {
  const urlPath = (req.url || '/').split('?')[0];

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (urlPath === '/health' || urlPath === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ status: 'ok', zeroStorage: true }));
    return;
  }

  if (urlPath === '/api/ice') {
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    const iceServers = [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
      { urls: 'stun:stun2.l.google.com:19302' },
      { urls: 'stun:stun.cloudflare.com:3478' },
    ];
    let hasTurn = false;
    const rawTurn = (process.env.TURN_URLS || '').trim();
    if (rawTurn) {
      const valid = rawTurn
        .split(',')
        .map((u) => u.trim())
        .filter((u) => /^turns?:[a-z0-9.-]+(?::\d{1,5})?(?:\?transport=(?:udp|tcp))?$/i.test(u));
      if (valid.length > 0) {
        const entry = { urls: valid.length === 1 ? valid[0] : valid };
        if (process.env.TURN_USERNAME) entry.username = process.env.TURN_USERNAME.trim();
        if (process.env.TURN_CREDENTIAL) entry.credential = process.env.TURN_CREDENTIAL.trim();
        iceServers.push(entry);
        hasTurn = true;
      }
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ iceServers, hasTurn }));
    return;
  }

  if (urlPath === '/' || urlPath === '/index.html') {
    fs.readFile(WEB_INDEX_PATH, (err, content) => {
      if (err) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Frontend file web/index.html not found.');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(content);
    });
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});

const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: MAX_WS_PAYLOAD,
  perMessageDeflate: false,
});

const p2pSwarms = new Map();
const socketSwarm = new WeakMap();

function leaveP2PSwarm(ws) {
  const info = socketSwarm.get(ws);
  if (!info) return;
  socketSwarm.delete(ws);
  const swarm = p2pSwarms.get(info.infoHash);
  if (!swarm) return;
  if (swarm.get(info.peerId) === ws) swarm.delete(info.peerId);
  if (swarm.size === 0) p2pSwarms.delete(info.infoHash);
}

function handleP2PAnnounce(ws, msg) {
  const infoHash = msg.info_hash;
  const peerId = msg.peer_id;
  if (typeof infoHash !== 'string' || infoHash.length !== 20) return;
  if (typeof peerId !== 'string' || peerId.length !== 20) return;

  let swarm = p2pSwarms.get(infoHash);
  if (!swarm) {
    swarm = new Map();
    p2pSwarms.set(infoHash, swarm);
  }
  const isNewSender = peerId.startsWith('-SFS100-') && !swarm.has(peerId);
  const hasExistingSender = Array.from(swarm.keys()).some((id) => id.startsWith('-SFS100-') && id !== peerId);
  if (isNewSender && hasExistingSender) {
    sendJson(ws, { action: 'announce', info_hash: infoHash, incomplete: swarm.size + 1, collision: true });
    return;
  }

  swarm.set(peerId, ws);
  socketSwarm.set(ws, { infoHash, peerId });

  if (msg.answer && typeof msg.to_peer_id === 'string' && typeof msg.offer_id === 'string') {
    const target = swarm.get(msg.to_peer_id);
    sendJson(target, { action: 'announce', info_hash: infoHash, peer_id: peerId, offer_id: msg.offer_id, answer: msg.answer });
    return;
  }

  if (Array.isArray(msg.offers) && msg.offers[0]) {
    const first = msg.offers[0];
    for (const [otherId, otherWs] of swarm.entries()) {
      if (otherId === peerId) continue;
      sendJson(otherWs, { action: 'announce', info_hash: infoHash, peer_id: peerId, offer_id: first.offer_id, offer: first.offer });
    }
  }

  sendJson(ws, { action: 'announce', info_hash: infoHash, complete: 0, incomplete: swarm.size, interval: 60 });
}

wss.on('connection', (ws, req) => {
  const client = {
    ip: getClientIp(req),
    code: null,
    role: null,
    isAlive: true,
  };
  socketMeta.set(ws, client);

  ws.on('pong', () => {
    client.isAlive = true;
  });

  ws.on('message', (data, isBinary) => {
    client.isAlive = true;

    if (isBinary) {
      if (!client.code || client.role !== 'sender') {
        sendJson(ws, { type: 'error', code: 'UNAUTHORIZED_STREAM', message: 'Only sender can stream binary chunks.' });
        return;
      }
      const session = sessions.get(client.code);
      if (!session || session.senderWS !== ws || !session.receiverWS) return;
      if (session.receiverWS.readyState !== WebSocket.OPEN) {
        destroySession(client.code, 'receiver_disconnected', true, session.receiverWS);
        return;
      }
      session.state = 'streaming';
      session.lastActivityAt = Date.now();
      try {
        session.receiverWS.send(data, { binary: true });
      } catch {
        destroySession(client.code, 'relay_error', true);
      }
      return;
    }

    let msg;
    try {
      const str = data.toString('utf8');
      if (str.length > 64 * 1024) {
        sendJson(ws, { type: 'error', code: 'PAYLOAD_TOO_LARGE', message: 'Control frame too large.' });
        return;
      }
      msg = JSON.parse(str);
    } catch {
      sendJson(ws, { type: 'error', code: 'INVALID_JSON', message: 'Malformed JSON payload.' });
      return;
    }

    if (msg && msg.action === 'announce') {
      handleP2PAnnounce(ws, msg);
      return;
    }

    if (!msg || typeof msg.type !== 'string') return;

    switch (msg.type) {
      case 'ping':
        sendJson(ws, { type: 'pong' });
        break;

      case 'register': {
        if (client.code) {
          sendJson(ws, { type: 'error', code: 'ALREADY_IN_SESSION', message: 'Socket already registered.' });
          return;
        }
        if (!registerLimiter.allow(client.ip)) {
          sendJson(ws, { type: 'error', code: 'RATE_LIMITED', message: 'Too many sessions created. Try again shortly.' });
          return;
        }
        if (sessions.size >= MAX_SESSIONS) {
          sendJson(ws, { type: 'error', code: 'SERVER_BUSY', message: 'Relay capacity reached.' });
          return;
        }
        if (!isValidCode12(msg.code)) {
          sendJson(ws, { type: 'error', code: 'INVALID_CODE', message: 'Code must be exactly 12 digits.' });
          return;
        }
        const hasPassword = Boolean(msg.hasPassword);
        if (!validateMeta(msg.meta, hasPassword)) {
          sendJson(ws, { type: 'error', code: 'INVALID_META', message: 'Invalid transfer metadata.' });
          return;
        }
        if (sessions.has(msg.code)) {
          sendJson(ws, { type: 'code_collision', code: msg.code });
          return;
        }

        const now = Date.now();
        sessions.set(msg.code, {
          senderWS: ws,
          receiverWS: null,
          hasPassword,
          meta: msg.meta,
          createdAt: now,
          lastActivityAt: now,
          state: 'waiting',
        });
        client.code = msg.code;
        client.role = 'sender';
        sendJson(ws, { type: 'registered', code: msg.code, expiresInMs: WAITING_TIMEOUT_MS });
        break;
      }

      case 'join': {
        if (client.code) {
          sendJson(ws, { type: 'error', code: 'ALREADY_IN_SESSION', message: 'Socket already in a session.' });
          return;
        }
        if (!joinLimiter.allow(client.ip)) {
          sendJson(ws, { type: 'error', code: 'RATE_LIMITED', message: 'Too many join attempts. Please wait.' });
          return;
        }
        if (!isValidCode12(msg.code)) {
          sendJson(ws, { type: 'error', code: 'INVALID_CODE', message: 'Code must be exactly 12 digits.' });
          return;
        }
        const session = sessions.get(msg.code);
        if (!session) {
          sendJson(ws, { type: 'error', code: 'SESSION_NOT_FOUND', message: 'Code not found or expired.' });
          return;
        }
        if (session.receiverWS !== null) {
          sendJson(ws, { type: 'error', code: 'SESSION_BUSY', message: 'A receiver is already connected.' });
          return;
        }
        if (session.senderWS.readyState !== WebSocket.OPEN) {
          destroySession(msg.code, 'sender_gone', false);
          sendJson(ws, { type: 'error', code: 'SESSION_NOT_FOUND', message: 'Sender disconnected.' });
          return;
        }

        session.receiverWS = ws;
        session.state = 'paired';
        session.lastActivityAt = Date.now();
        client.code = msg.code;
        client.role = 'receiver';

        sendJson(ws, {
          type: 'session_info',
          code: msg.code,
          hasPassword: session.hasPassword,
          meta: session.meta,
        });
        sendJson(session.senderWS, { type: 'peer_joined' });
        break;
      }

      case 'ready': {
        if (!client.code || client.role !== 'receiver') return;
        const session = sessions.get(client.code);
        if (!session || session.receiverWS !== ws) return;
        session.state = 'streaming';
        session.lastActivityAt = Date.now();
        const readyPayload = { type: 'ready' };
        if (typeof msg.ecdhPub === 'string' && msg.ecdhPub.length <= 512) readyPayload.ecdhPub = msg.ecdhPub;
        if (typeof msg.proof === 'string' && msg.proof.length <= 512) readyPayload.proof = msg.proof;
        sendJson(session.senderWS, readyPayload);
        break;
      }

      case 'meta_sealed': {
        if (!client.code || client.role !== 'sender') return;
        const session = sessions.get(client.code);
        if (!session || session.senderWS !== ws || !session.receiverWS) return;
        if (typeof msg.sealedMeta !== 'string' || msg.sealedMeta.length > 16 * 1024) return;
        if (typeof msg.serverProof !== 'string' || msg.serverProof.length > 512) return;
        session.lastActivityAt = Date.now();
        sendJson(session.receiverWS, {
          type: 'meta_sealed',
          sealedMeta: msg.sealedMeta,
          serverProof: msg.serverProof,
        });
        break;
      }

      case 'chunk_ack': {
        if (!client.code || client.role !== 'receiver') return;
        const session = sessions.get(client.code);
        if (!session || session.receiverWS !== ws) return;
        if (!Number.isInteger(msg.upToIndex) || msg.upToIndex < 0) return;
        session.lastActivityAt = Date.now();
        sendJson(session.senderWS, { type: 'chunk_ack', upToIndex: msg.upToIndex });
        break;
      }

      case 'eof': {
        if (!client.code || client.role !== 'sender') return;
        const session = sessions.get(client.code);
        if (!session || session.senderWS !== ws || !session.receiverWS) return;
        session.lastActivityAt = Date.now();
        const eofPayload = { type: 'eof' };
        if (typeof msg.integritySeal === 'string' && msg.integritySeal.length <= 2048) {
          eofPayload.integritySeal = msg.integritySeal;
        }
        sendJson(session.receiverWS, eofPayload);
        break;
      }

      case 'complete_ack': {
        if (!client.code || client.role !== 'receiver') return;
        const session = sessions.get(client.code);
        if (!session || session.receiverWS !== ws) return;
        sendJson(session.senderWS, { type: 'complete_ack' });
        destroySession(client.code, 'completed', false);
        break;
      }

      case 'cancel': {
        if (client.code) {
          destroySession(client.code, msg.reason || 'cancelled', true, ws);
        }
        break;
      }
    }
  });

  ws.on('close', () => {
    leaveP2PSwarm(ws);
    if (client.code) destroySession(client.code, 'peer_closed', true, ws);
  });

  ws.on('error', () => {
    leaveP2PSwarm(ws);
    if (client.code) destroySession(client.code, 'socket_error', true, ws);
  });
});

// Sweep stale/hanging sessions & clean rate-limit buckets every 30s
const sweepInterval = setInterval(() => {
  const now = Date.now();
  registerLimiter.prune(now);
  joinLimiter.prune(now);

  for (const [code, session] of sessions.entries()) {
    const timeout = session.state === 'waiting' ? WAITING_TIMEOUT_MS : TRANSFER_IDLE_TIMEOUT_MS;
    if (now - session.lastActivityAt > timeout) {
      sendJson(session.senderWS, { type: 'error', code: 'SESSION_EXPIRED', message: 'Session timed out.' });
      sendJson(session.receiverWS, { type: 'error', code: 'SESSION_EXPIRED', message: 'Session timed out.' });
      destroySession(code, 'timeout', false);
      continue;
    }

    for (const sock of [session.senderWS, session.receiverWS]) {
      if (!sock || sock.readyState !== WebSocket.OPEN) continue;
      const m = socketMeta.get(sock);
      if (m && !m.isAlive) {
        sock.terminate();
        destroySession(code, 'heartbeat_timeout', true, sock);
        break;
      }
      if (m) {
        m.isAlive = false;
        sock.ping();
      }
    }
  }
}, 30_000);
sweepInterval.unref();

const shutdown = () => {
  clearInterval(sweepInterval);
  p2pSwarms.clear();
  for (const code of Array.from(sessions.keys())) {
    destroySession(code, 'server_shutdown', false);
  }
  wss.close(() => {
    server.close(() => process.exit(0));
  });
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, HOST, () => {
  console.log(`SendFile Zero-Storage Relay running at http://${HOST}:${PORT}`);
});
