import type { IncomingMessage, Server as HttpServer } from 'http';
import { WebSocketServer, WebSocket, type RawData } from 'ws';
import {
  isValidCode12,
  MAX_WS_PAYLOAD,
  type ClientMessage,
  type ServerMessage,
  type TransferMeta,
} from '../lib/protocol';

export interface RelaySession {
  code: string;
  senderWS: WebSocket;
  receiverWS: WebSocket | null;
  hasPassword: boolean;
  meta: TransferMeta;
  createdAt: number;
  lastActivityAt: number;
  state: 'waiting' | 'paired' | 'streaming';
}

export interface RelayHubOptions {
  wsPath?: string;
  waitingTimeoutMs?: number;
  transferIdleTimeoutMs?: number;
  maxSessions?: number;
  maxRegistrationsPerMinute?: number;
  maxJoinsPerMinute?: number;
  sweepIntervalMs?: number;
}

interface SocketMeta {
  ip: string;
  code: string | null;
  role: 'sender' | 'receiver' | null;
  isAlive: boolean;
}

class SlidingWindowLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number
  ) {}

  allow(key: string, now = Date.now()): boolean {
    const cutoff = now - this.windowMs;
    const prev = this.buckets.get(key) ?? [];
    const active = prev.filter((ts) => ts > cutoff);
    if (active.length >= this.limit) {
      this.buckets.set(key, active);
      return false;
    }
    active.push(now);
    this.buckets.set(key, active);
    return true;
  }

  prune(now = Date.now()): void {
    const cutoff = now - this.windowMs;
    for (const [key, timestamps] of this.buckets.entries()) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        this.buckets.delete(key);
      } else {
        this.buckets.set(key, active);
      }
    }
  }
}

function safeSendJson(ws: WebSocket | null, payload: ServerMessage): void {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    // Ignore transient write errors on closing sockets
  }
}

function getClientIp(req: IncomingMessage): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress ?? 'unknown';
}

function validateMeta(meta: unknown, hasPassword: boolean): meta is TransferMeta {
  if (!meta || typeof meta !== 'object') return false;
  const m = meta as Record<string, unknown>;
  if (m.kind !== 'file' && m.kind !== 'text') return false;
  if (typeof m.name !== 'string' || m.name.length === 0 || m.name.length > 260) return false;
  if (typeof m.size !== 'number' || !Number.isFinite(m.size) || m.size < 0 || m.size > 10 * 1024 * 1024 * 1024) {
    return false;
  }
  if (typeof m.mimeType !== 'string' || m.mimeType.length > 150) return false;
  if (
    typeof m.totalChunks !== 'number' ||
    !Number.isInteger(m.totalChunks) ||
    m.totalChunks < 0 ||
    m.totalChunks > 200_000
  ) {
    return false;
  }
  if (typeof m.chunkSize !== 'number' || m.chunkSize < 1024 || m.chunkSize > 128 * 1024) {
    return false;
  }
  if (hasPassword) {
    const e2ee = m.e2ee as Record<string, unknown> | undefined;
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

export class ZeroStorageRelayHub {
  private readonly sessions = new Map<string, RelaySession>();
  private readonly p2pSwarms = new Map<string, Map<string, WebSocket>>();
  private readonly socketSwarm = new WeakMap<WebSocket, { infoHash: string; peerId: string }>();
  private readonly socketMeta = new WeakMap<WebSocket, SocketMeta>();
  private readonly registerLimiter: SlidingWindowLimiter;
  private readonly joinLimiter: SlidingWindowLimiter;
  private readonly waitingTimeoutMs: number;
  private readonly transferIdleTimeoutMs: number;
  private readonly maxSessions: number;
  private readonly wss: WebSocketServer;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(httpServer: HttpServer, options: RelayHubOptions = {}) {
    this.waitingTimeoutMs = options.waitingTimeoutMs ?? 10 * 60 * 1000;
    this.transferIdleTimeoutMs = options.transferIdleTimeoutMs ?? 2 * 60 * 1000;
    this.maxSessions = options.maxSessions ?? 5_000;
    this.registerLimiter = new SlidingWindowLimiter(options.maxRegistrationsPerMinute ?? 30, 60_000);
    this.joinLimiter = new SlidingWindowLimiter(options.maxJoinsPerMinute ?? 60, 60_000);

    this.wss = new WebSocketServer({
      server: httpServer,
      path: options.wsPath ?? '/ws',
      maxPayload: MAX_WS_PAYLOAD,
      perMessageDeflate: false, // Zero CPU/memory overhead on already-compressed or encrypted streams
    });

    this.wss.on('connection', (ws, req) => this.handleConnection(ws, req));

    this.sweepTimer = setInterval(
      () => this.sweepStaleSessions(),
      options.sweepIntervalMs ?? 30_000
    );
    this.sweepTimer.unref?.();
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }

  hasSession(code: string): boolean {
    return this.sessions.has(code);
  }

  close(): Promise<void> {
    clearInterval(this.sweepTimer);
    for (const code of Array.from(this.sessions.keys())) {
      this.destroySession(code, 'server_shutdown', false);
    }
    this.p2pSwarms.clear();
    return new Promise((resolve) => {
      this.wss.close(() => resolve());
    });
  }

  private leaveP2PSwarm(ws: WebSocket): void {
    const info = this.socketSwarm.get(ws);
    if (!info) return;
    this.socketSwarm.delete(ws);
    const swarm = this.p2pSwarms.get(info.infoHash);
    if (!swarm) return;
    if (swarm.get(info.peerId) === ws) {
      swarm.delete(info.peerId);
    }
    if (swarm.size === 0) {
      this.p2pSwarms.delete(info.infoHash);
    }
  }

  private handleP2PAnnounce(ws: WebSocket, rawMsg: Record<string, unknown>): void {
    const infoHash = rawMsg.info_hash;
    const peerId = rawMsg.peer_id;
    if (typeof infoHash !== 'string' || infoHash.length !== 20) return;
    if (typeof peerId !== 'string' || peerId.length !== 20) return;

    let swarm = this.p2pSwarms.get(infoHash);
    if (!swarm) {
      swarm = new Map();
      this.p2pSwarms.set(infoHash, swarm);
    }

    // Detect duplicate sender registration for collision protection
    const isNewSender = peerId.startsWith('-SFS100-') && !swarm.has(peerId);
    const hasExistingSender = Array.from(swarm.keys()).some(
      (id) => id.startsWith('-SFS100-') && id !== peerId
    );
    if (isNewSender && hasExistingSender) {
      ws.send(
        JSON.stringify({
          action: 'announce',
          info_hash: infoHash,
          incomplete: swarm.size + 1,
          collision: true,
        })
      );
      return;
    }

    swarm.set(peerId, ws);
    this.socketSwarm.set(ws, { infoHash, peerId });

    // Forward answer to specific peer
    if (rawMsg.answer && typeof rawMsg.to_peer_id === 'string' && typeof rawMsg.offer_id === 'string') {
      const target = swarm.get(rawMsg.to_peer_id);
      if (target && target.readyState === WebSocket.OPEN) {
        target.send(
          JSON.stringify({
            action: 'announce',
            info_hash: infoHash,
            peer_id: peerId,
            offer_id: rawMsg.offer_id,
            answer: rawMsg.answer,
          })
        );
      }
      return;
    }

    // Forward offers to other peers currently in swarm
    if (Array.isArray(rawMsg.offers)) {
      for (const [otherId, otherWs] of swarm.entries()) {
        if (otherId === peerId || otherWs.readyState !== WebSocket.OPEN) continue;
        const first = rawMsg.offers[0] as { offer_id?: string; offer?: unknown } | undefined;
        if (first && typeof first.offer_id === 'string' && first.offer) {
          otherWs.send(
            JSON.stringify({
              action: 'announce',
              info_hash: infoHash,
              peer_id: peerId,
              offer_id: first.offer_id,
              offer: first.offer,
            })
          );
        }
      }
    }

    ws.send(
      JSON.stringify({
        action: 'announce',
        info_hash: infoHash,
        complete: 0,
        incomplete: swarm.size,
        interval: 60,
      })
    );
  }

  private handleConnection(ws: WebSocket, req: IncomingMessage): void {
    const meta: SocketMeta = {
      ip: getClientIp(req),
      code: null,
      role: null,
      isAlive: true,
    };
    this.socketMeta.set(ws, meta);

    ws.on('pong', () => {
      meta.isAlive = true;
    });

    ws.on('message', (data: RawData, isBinary: boolean) => {
      meta.isAlive = true;
      if (isBinary) {
        this.handleBinaryFrame(ws, meta, data);
      } else {
        this.handleControlMessage(ws, meta, data);
      }
    });

    ws.on('close', () => {
      this.leaveP2PSwarm(ws);
      if (meta.code) {
        this.destroySession(meta.code, 'peer_closed', true, ws);
      }
    });

    ws.on('error', () => {
      this.leaveP2PSwarm(ws);
      if (meta.code) {
        this.destroySession(meta.code, 'socket_error', true, ws);
      }
    });
  }

  private handleBinaryFrame(ws: WebSocket, meta: SocketMeta, data: RawData): void {
    if (!meta.code || meta.role !== 'sender') {
      safeSendJson(ws, {
        type: 'error',
        code: 'UNAUTHORIZED_STREAM',
        message: 'Only the registered sender may stream binary chunks.',
      });
      return;
    }

    const session = this.sessions.get(meta.code);
    if (!session || session.senderWS !== ws || !session.receiverWS) {
      return;
    }

    if (session.receiverWS.readyState !== WebSocket.OPEN) {
      this.destroySession(meta.code, 'receiver_disconnected', true, session.receiverWS);
      return;
    }

    session.state = 'streaming';
    session.lastActivityAt = Date.now();

    // Zero-storage relay: forward raw Buffer/ArrayBuffer directly to receiver WebSocket
    try {
      session.receiverWS.send(data, { binary: true });
    } catch {
      this.destroySession(meta.code, 'relay_write_error', true);
    }
  }

  private handleControlMessage(ws: WebSocket, meta: SocketMeta, raw: RawData): void {
    let parsed: Record<string, unknown>;
    try {
      const text = typeof raw === 'string' ? raw : raw.toString('utf8');
      if (text.length > 64 * 1024) {
        safeSendJson(ws, { type: 'error', code: 'PAYLOAD_TOO_LARGE', message: 'Control frame too large.' });
        return;
      }
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      safeSendJson(ws, { type: 'error', code: 'INVALID_JSON', message: 'Malformed JSON message.' });
      return;
    }

    if (parsed && parsed.action === 'announce') {
      this.handleP2PAnnounce(ws, parsed);
      return;
    }

    const msg = parsed as unknown as ClientMessage;
    if (!msg || typeof msg.type !== 'string') {
      safeSendJson(ws, { type: 'error', code: 'INVALID_MESSAGE', message: 'Missing message type.' });
      return;
    }

    switch (msg.type) {
      case 'ping':
        safeSendJson(ws, { type: 'pong' });
        return;

      case 'register':
        this.onRegister(ws, meta, msg);
        return;

      case 'join':
        this.onJoin(ws, meta, msg);
        return;

      case 'ready':
        this.onReady(ws, meta, msg);
        return;

      case 'meta_sealed':
        this.onMetaSealed(ws, meta, msg);
        return;

      case 'chunk_ack':
        this.onChunkAck(ws, meta, msg);
        return;

      case 'eof':
        this.onEof(ws, meta, msg);
        return;

      case 'complete_ack':
        this.onCompleteAck(ws, meta);
        return;

      case 'cancel':
        if (meta.code) {
          this.destroySession(meta.code, msg.reason ?? 'cancelled', true, ws);
        }
        return;

      default:
        safeSendJson(ws, { type: 'error', code: 'UNKNOWN_TYPE', message: 'Unsupported message type.' });
    }
  }

  private onRegister(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'register' }>
  ): void {
    if (meta.code) {
      safeSendJson(ws, { type: 'error', code: 'ALREADY_IN_SESSION', message: 'Socket already bound to a session.' });
      return;
    }
    if (!this.registerLimiter.allow(meta.ip)) {
      safeSendJson(ws, {
        type: 'error',
        code: 'RATE_LIMITED',
        message: 'Too many transfer sessions created. Please wait a minute.',
      });
      return;
    }
    if (this.sessions.size >= this.maxSessions) {
      safeSendJson(ws, {
        type: 'error',
        code: 'SERVER_BUSY',
        message: 'Relay capacity reached. Please try again shortly.',
      });
      return;
    }
    if (typeof msg.code !== 'string' || !isValidCode12(msg.code)) {
      safeSendJson(ws, { type: 'error', code: 'INVALID_CODE', message: 'Code must be exactly 12 digits.' });
      return;
    }
    const hasPassword = Boolean(msg.hasPassword);
    if (!validateMeta(msg.meta, hasPassword)) {
      safeSendJson(ws, { type: 'error', code: 'INVALID_META', message: 'Invalid transfer metadata.' });
      return;
    }
    if (this.sessions.has(msg.code)) {
      safeSendJson(ws, { type: 'code_collision', code: msg.code });
      return;
    }

    const now = Date.now();
    const session: RelaySession = {
      code: msg.code,
      senderWS: ws,
      receiverWS: null,
      hasPassword,
      meta: msg.meta,
      createdAt: now,
      lastActivityAt: now,
      state: 'waiting',
    };

    this.sessions.set(msg.code, session);
    meta.code = msg.code;
    meta.role = 'sender';

    safeSendJson(ws, {
      type: 'registered',
      code: msg.code,
      expiresInMs: this.waitingTimeoutMs,
    });
  }

  private onJoin(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'join' }>
  ): void {
    if (meta.code) {
      safeSendJson(ws, { type: 'error', code: 'ALREADY_IN_SESSION', message: 'Socket already bound to a session.' });
      return;
    }
    if (!this.joinLimiter.allow(meta.ip)) {
      safeSendJson(ws, {
        type: 'error',
        code: 'RATE_LIMITED',
        message: 'Too many join attempts. Please wait a minute.',
      });
      return;
    }
    if (typeof msg.code !== 'string' || !isValidCode12(msg.code)) {
      safeSendJson(ws, { type: 'error', code: 'INVALID_CODE', message: 'Code must be exactly 12 digits.' });
      return;
    }

    const session = this.sessions.get(msg.code);
    if (!session) {
      safeSendJson(ws, {
        type: 'error',
        code: 'SESSION_NOT_FOUND',
        message: 'Code not found or transfer session has already expired.',
      });
      return;
    }
    if (session.receiverWS !== null) {
      safeSendJson(ws, {
        type: 'error',
        code: 'SESSION_BUSY',
        message: 'Another receiver has already connected to this code.',
      });
      return;
    }
    if (session.senderWS.readyState !== WebSocket.OPEN) {
      this.destroySession(msg.code, 'sender_gone', false);
      safeSendJson(ws, {
        type: 'error',
        code: 'SESSION_NOT_FOUND',
        message: 'Sender is no longer connected.',
      });
      return;
    }

    session.receiverWS = ws;
    session.state = 'paired';
    session.lastActivityAt = Date.now();
    meta.code = msg.code;
    meta.role = 'receiver';

    safeSendJson(ws, {
      type: 'session_info',
      code: session.code,
      hasPassword: session.hasPassword,
      meta: session.meta,
    });
    safeSendJson(session.senderWS, { type: 'peer_joined' });
  }

  private onReady(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'ready' }>
  ): void {
    if (!meta.code || meta.role !== 'receiver') return;
    const session = this.sessions.get(meta.code);
    if (!session || session.receiverWS !== ws) return;
    session.state = 'streaming';
    session.lastActivityAt = Date.now();
    const out: Extract<ServerMessage, { type: 'ready' }> = { type: 'ready' };
    if (typeof msg.ecdhPub === 'string' && msg.ecdhPub.length <= 256) {
      out.ecdhPub = msg.ecdhPub;
    }
    if (typeof msg.proof === 'string' && msg.proof.length <= 512) {
      out.proof = msg.proof;
    }
    safeSendJson(session.senderWS, out);
  }

  private onMetaSealed(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'meta_sealed' }>
  ): void {
    if (!meta.code || meta.role !== 'sender') return;
    const session = this.sessions.get(meta.code);
    if (!session || session.senderWS !== ws || !session.receiverWS) return;
    if (typeof msg.sealedMeta !== 'string' || msg.sealedMeta.length > 8192) return;
    session.lastActivityAt = Date.now();
    const out: Extract<ServerMessage, { type: 'meta_sealed' }> = {
      type: 'meta_sealed',
      sealedMeta: msg.sealedMeta,
    };
    if (typeof msg.serverProof === 'string' && msg.serverProof.length <= 256) {
      out.serverProof = msg.serverProof;
    }
    safeSendJson(session.receiverWS, out);
  }

  private onChunkAck(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'chunk_ack' }>
  ): void {
    if (!meta.code || meta.role !== 'receiver') return;
    const session = this.sessions.get(meta.code);
    if (!session || session.receiverWS !== ws) return;
    if (typeof msg.upToIndex !== 'number' || !Number.isInteger(msg.upToIndex) || msg.upToIndex < 0) return;
    session.lastActivityAt = Date.now();
    safeSendJson(session.senderWS, { type: 'chunk_ack', upToIndex: msg.upToIndex });
  }

  private onEof(
    ws: WebSocket,
    meta: SocketMeta,
    msg: Extract<ClientMessage, { type: 'eof' }>
  ): void {
    if (!meta.code || meta.role !== 'sender') return;
    const session = this.sessions.get(meta.code);
    if (!session || session.senderWS !== ws || !session.receiverWS) return;
    session.lastActivityAt = Date.now();
    const out: Extract<ServerMessage, { type: 'eof' }> = { type: 'eof' };
    if (typeof msg.integritySeal === 'string' && msg.integritySeal.length <= 1024) {
      out.integritySeal = msg.integritySeal;
    }
    safeSendJson(session.receiverWS, out);
  }

  private onCompleteAck(ws: WebSocket, meta: SocketMeta): void {
    if (!meta.code || meta.role !== 'receiver') return;
    const session = this.sessions.get(meta.code);
    if (!session || session.receiverWS !== ws) return;

    // Notify sender of verified completion, then immediately destroy RAM session
    safeSendJson(session.senderWS, { type: 'complete_ack' });
    this.destroySession(meta.code, 'completed', false);
  }

  private destroySession(
    code: string,
    reason: string,
    notifyOtherPeer: boolean,
    originSocket?: WebSocket
  ): void {
    const session = this.sessions.get(code);
    if (!session) return;

    // Immediately remove from RAM first (idempotent cleanup)
    this.sessions.delete(code);

    const senderMeta = this.socketMeta.get(session.senderWS);
    if (senderMeta) {
      senderMeta.code = null;
      senderMeta.role = null;
    }
    if (session.receiverWS) {
      const receiverMeta = this.socketMeta.get(session.receiverWS);
      if (receiverMeta) {
        receiverMeta.code = null;
        receiverMeta.role = null;
      }
    }

    if (notifyOtherPeer) {
      if (originSocket !== session.senderWS) {
        safeSendJson(session.senderWS, { type: 'peer_disconnected', reason });
      }
      if (session.receiverWS && originSocket !== session.receiverWS) {
        safeSendJson(session.receiverWS, { type: 'peer_disconnected', reason });
      }
    }

    // Close sockets gracefully after flushing notification
    const closeQuietly = (sock: WebSocket | null) => {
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
      // Allow complete_ack JSON frame to flush cleanly before closing
      setTimeout(() => {
        closeQuietly(session.senderWS);
        closeQuietly(session.receiverWS);
      }, 150);
    } else {
      closeQuietly(session.senderWS);
      closeQuietly(session.receiverWS);
    }
  }

  private sweepStaleSessions(): void {
    const now = Date.now();
    this.registerLimiter.prune(now);
    this.joinLimiter.prune(now);

    for (const [code, session] of this.sessions.entries()) {
      const limit =
        session.state === 'waiting' ? this.waitingTimeoutMs : this.transferIdleTimeoutMs;

      if (now - session.lastActivityAt > limit) {
        safeSendJson(session.senderWS, {
          type: 'error',
          code: 'SESSION_EXPIRED',
          message: 'Transfer session timed out and was cleared from memory.',
        });
        safeSendJson(session.receiverWS, {
          type: 'error',
          code: 'SESSION_EXPIRED',
          message: 'Transfer session timed out and was cleared from memory.',
        });
        this.destroySession(code, 'timeout', false);
        continue;
      }

      // Ping sockets to detect silent network drops
      for (const sock of [session.senderWS, session.receiverWS]) {
        if (!sock || sock.readyState !== WebSocket.OPEN) continue;
        const m = this.socketMeta.get(sock);
        if (m && !m.isAlive) {
          sock.terminate();
          this.destroySession(code, 'heartbeat_timeout', true, sock);
          break;
        }
        if (m) {
          m.isAlive = false;
          sock.ping();
        }
      }
    }
  }
}
