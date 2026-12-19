import {
  ACK_WINDOW,
  CHUNK_SIZE,
  packChunkFrame,
  unpackChunkFrame,
  type ServerMessage,
  type TransferMeta,
} from './protocol';
import {
  createE2EEContext,
  decryptChunk,
  encryptChunk,
  generateCode12,
  unlockE2EEContext,
} from './crypto';

export interface TransferProgress {
  bytesTransferred: number;
  totalBytes: number;
  chunksDone: number;
  totalChunks: number;
  percent: number;
  speedBytesPerSec: number;
}

export function getWebSocketUrl(): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws`;
}

export function triggerHaptic(pattern: number | number[] = 12): void {
  if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
    try {
      navigator.vibrate(pattern);
    } catch {
      // Ignore unsupported environments
    }
  }
}

class SpeedMeter {
  private readonly samples: Array<{ t: number; bytes: number }> = [];
  private readonly windowMs = 2_000;

  record(bytes: number): number {
    const now = performance.now();
    this.samples.push({ t: now, bytes });
    const cutoff = now - this.windowMs;
    while (this.samples.length > 1 && this.samples[0].t < cutoff) {
      this.samples.shift();
    }
    if (this.samples.length === 0) return 0;
    const total = this.samples.reduce((acc, s) => acc + s.bytes, 0);
    const elapsedMs = Math.max(now - this.samples[0].t, 120);
    return (total * 1000) / elapsedMs;
  }
}

export interface SenderSessionCallbacks {
  onRegistered: (code: string, meta: TransferMeta) => void;
  onPeerJoined: () => void;
  onProgress: (progress: TransferProgress) => void;
  onComplete: () => void;
  onError: (code: string, message: string) => void;
}

export interface SenderSessionHandle {
  cancel: () => void;
}

/**
 * Starts a Zero-Storage Sender session over WebSocket:
 * - Generates 12-digit code via crypto.getRandomValues (auto-retries on server collision)
 * - Optionally derives AES-256-GCM key via PBKDF2 in browser
 * - Streams 64KB chunks with ACK_WINDOW backpressure so server RAM stays flat
 */
export async function startSenderSession(
  source: { kind: 'file'; file: File } | { kind: 'text'; text: string },
  password: string,
  callbacks: SenderSessionCallbacks
): Promise<SenderSessionHandle> {
  let closed = false;
  let completed = false;
  let ws: WebSocket | null = null;
  let ackResolver: (() => void) | null = null;
  let lastAckedIndex = -1;

  const trimmedPassword = password.trim();
  const hasPassword = trimmedPassword.length > 0;
  let aesKey: CryptoKey | null = null;

  const textBytes =
    source.kind === 'text' ? new TextEncoder().encode(source.text) : null;
  const totalBytes = source.kind === 'file' ? source.file.size : textBytes!.byteLength;
  const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / CHUNK_SIZE);

  let e2eeHandshake = undefined;
  if (hasPassword) {
    const ctx = await createE2EEContext(trimmedPassword);
    aesKey = ctx.key;
    e2eeHandshake = ctx.handshake;
  }

  const meta: TransferMeta = {
    kind: source.kind,
    name: source.kind === 'file' ? source.file.name : 'shared-text.txt',
    size: totalBytes,
    mimeType:
      source.kind === 'file'
        ? source.file.type || 'application/octet-stream'
        : 'text/plain;charset=utf-8',
    totalChunks,
    chunkSize: CHUNK_SIZE,
    e2ee: e2eeHandshake,
  };

  let collisionAttempts = 0;

  const registerWithFreshCode = (socket: WebSocket) => {
    const code = generateCode12();
    socket.send(
      JSON.stringify({
        type: 'register',
        code,
        hasPassword,
        meta,
      })
    );
  };

  const waitForAckWindow = (sentIndex: number): Promise<void> => {
    if (closed || sentIndex - lastAckedIndex < ACK_WINDOW) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      ackResolver = () => {
        if (closed || sentIndex - lastAckedIndex < ACK_WINDOW) {
          ackResolver = null;
          resolve();
        }
      };
    });
  };

  const waitForSocketDrain = (socket: WebSocket): Promise<void> => {
    if (socket.bufferedAmount < 512 * 1024) return Promise.resolve();
    return new Promise((resolve) => {
      const poll = () => {
        if (closed || socket.readyState !== WebSocket.OPEN || socket.bufferedAmount < 256 * 1024) {
          resolve();
        } else {
          setTimeout(poll, 16);
        }
      };
      setTimeout(poll, 16);
    });
  };

  const streamAllChunks = async (socket: WebSocket) => {
    const speedMeter = new SpeedMeter();
    let bytesSent = 0;

    try {
      for (let i = 0; i < totalChunks; i++) {
        if (closed || socket.readyState !== WebSocket.OPEN) return;

        const start = i * CHUNK_SIZE;
        const end = Math.min(start + CHUNK_SIZE, totalBytes);
        let rawChunk: Uint8Array;

        if (source.kind === 'file') {
          const buf = await source.file.slice(start, end).arrayBuffer();
          rawChunk = new Uint8Array(buf);
        } else {
          rawChunk = textBytes!.subarray(start, end);
        }

        const payload = aesKey ? await encryptChunk(aesKey, i, rawChunk) : rawChunk;
        const frame = packChunkFrame(i, payload);

        await waitForSocketDrain(socket);
        if (closed || socket.readyState !== WebSocket.OPEN) return;

        socket.send(frame);
        bytesSent += rawChunk.byteLength;
        const speed = speedMeter.record(rawChunk.byteLength);

        callbacks.onProgress({
          bytesTransferred: bytesSent,
          totalBytes,
          chunksDone: i + 1,
          totalChunks,
          percent: totalBytes === 0 ? 100 : Math.min(100, (bytesSent / totalBytes) * 100),
          speedBytesPerSec: speed,
        });

        await waitForAckWindow(i);
      }

      if (!closed && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: 'eof' }));
      }
    } catch (err) {
      if (!closed) {
        closed = true;
        callbacks.onError(
          'STREAM_ERROR',
          err instanceof Error ? err.message : 'Failed while streaming chunks.'
        );
      }
    }
  };

  ws = new WebSocket(getWebSocketUrl());
  ws.binaryType = 'arraybuffer';

  ws.addEventListener('open', () => {
    if (!closed && ws) {
      registerWithFreshCode(ws);
    }
  });

  ws.addEventListener('message', (event) => {
    if (closed || typeof event.data !== 'string') return;
    let msg: ServerMessage;
    try {
      msg = JSON.parse(event.data) as ServerMessage;
    } catch {
      return;
    }

    switch (msg.type) {
      case 'registered':
        callbacks.onRegistered(msg.code, meta);
        break;

      case 'code_collision':
        collisionAttempts++;
        if (collisionAttempts > 5) {
          closed = true;
          ws?.close();
          callbacks.onError('COLLISION_LIMIT', 'Could not allocate a unique 12-digit code.');
        } else if (ws && ws.readyState === WebSocket.OPEN) {
          registerWithFreshCode(ws);
        }
        break;

      case 'peer_joined':
        callbacks.onPeerJoined();
        break;

      case 'ready':
        if (ws) {
          void streamAllChunks(ws);
        }
        break;

      case 'chunk_ack':
        lastAckedIndex = Math.max(lastAckedIndex, msg.upToIndex);
        ackResolver?.();
        break;

      case 'complete_ack':
        completed = true;
        closed = true;
        ackResolver?.();
        triggerHaptic([15, 40, 15]);
        callbacks.onComplete();
        break;

      case 'peer_disconnected':
        if (!completed) {
          closed = true;
          ackResolver?.();
          callbacks.onError('PEER_DISCONNECTED', msg.reason);
        }
        break;

      case 'error':
        if (!completed) {
          closed = true;
          ackResolver?.();
          callbacks.onError(msg.code, msg.message);
        }
        break;
    }
  });

  ws.addEventListener('error', () => {
    if (!closed && !completed) {
      closed = true;
      ackResolver?.();
      callbacks.onError('WS_ERROR', 'WebSocket connection error.');
    }
  });

  ws.addEventListener('close', () => {
    if (!closed && !completed) {
      closed = true;
      ackResolver?.();
      callbacks.onError('WS_CLOSED', 'Relay connection closed unexpectedly.');
    }
  });

  return {
    cancel: () => {
      if (closed) return;
      closed = true;
      ackResolver?.();
      if (ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(JSON.stringify({ type: 'cancel', reason: 'sender_cancelled' }));
        } catch {
          // Ignore
        }
      }
      ws?.close(1000, 'sender_cancelled');
    },
  };
}

export interface ReceiverSessionCallbacks {
  onSessionInfo: (meta: TransferMeta, hasPassword: boolean) => void;
  onProgress: (progress: TransferProgress) => void;
  onComplete: (result: { kind: 'file'; blob: Blob; meta: TransferMeta } | { kind: 'text'; text: string; meta: TransferMeta }) => void;
  onError: (code: string, message: string) => void;
}

export interface ReceiverSessionHandle {
  unlockAndStart: (password?: string) => Promise<boolean>;
  cancel: () => void;
}

/**
 * Starts a Zero-Storage Receiver session over WebSocket:
 * - Joins the 12-digit code
 * - If password-protected, verifies password locally via PBKDF2 + AES-GCM verifier before requesting stream
 * - Receives & decrypts 64KB chunks sequentially in order, sends periodic chunk_ack, and finalizes Blob/Text
 */
export function startReceiverSession(
  code12: string,
  callbacks: ReceiverSessionCallbacks
): ReceiverSessionHandle {
  let closed = false;
  let completed = false;
  let sessionMeta: TransferMeta | null = null;
  let sessionHasPassword = false;
  let aesKey: CryptoKey | null = null;

  const chunks: Uint8Array<ArrayBuffer>[] = [];
  let expectedChunkIndex = 0;
  let bytesReceived = 0;
  let eofReceived = false;
  let processingChain = Promise.resolve();
  const speedMeter = new SpeedMeter();

  const ws = new WebSocket(getWebSocketUrl());
  ws.binaryType = 'arraybuffer';

  const maybeFinalize = () => {
    if (closed || completed || !eofReceived || !sessionMeta) return;
    if (expectedChunkIndex < sessionMeta.totalChunks) return;

    completed = true;
    closed = true;

    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'complete_ack' }));
    }

    triggerHaptic([15, 40, 15]);

    if (sessionMeta.kind === 'text') {
      const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.byteLength;
      }
      chunks.length = 0; // Release chunk memory immediately
      const text = new TextDecoder().decode(merged);
      callbacks.onComplete({ kind: 'text', text, meta: sessionMeta });
    } else {
      const blob = new Blob(chunks, {
        type: sessionMeta.mimeType || 'application/octet-stream',
      });
      chunks.length = 0; // Release chunk array references once Blob owns the data
      callbacks.onComplete({ kind: 'file', blob, meta: sessionMeta });
    }
  };

  ws.addEventListener('open', () => {
    if (!closed) {
      ws.send(JSON.stringify({ type: 'join', code: code12 }));
    }
  });

  ws.addEventListener('message', (event) => {
    if (closed) return;

    if (typeof event.data === 'string') {
      let msg: ServerMessage;
      try {
        msg = JSON.parse(event.data) as ServerMessage;
      } catch {
        return;
      }

      switch (msg.type) {
        case 'session_info':
          sessionMeta = msg.meta;
          sessionHasPassword = msg.hasPassword;
          callbacks.onSessionInfo(msg.meta, msg.hasPassword);
          break;

        case 'eof':
          eofReceived = true;
          processingChain = processingChain.then(() => maybeFinalize());
          break;

        case 'peer_disconnected':
          if (!completed) {
            closed = true;
            callbacks.onError('PEER_DISCONNECTED', msg.reason);
          }
          break;

        case 'error':
          if (!completed) {
            closed = true;
            callbacks.onError(msg.code, msg.message);
          }
          break;
      }
      return;
    }

    // Binary chunk frame -> process strictly in arrival order
    const rawBuffer = event.data as ArrayBuffer;
    processingChain = processingChain.then(async () => {
      if (closed || !sessionMeta) return;
      try {
        const { chunkIndex, payload } = unpackChunkFrame(rawBuffer);
        if (chunkIndex !== expectedChunkIndex) {
          throw new Error(`Out-of-order chunk received (expected ${expectedChunkIndex}, got ${chunkIndex}).`);
        }

        const plainBytes = aesKey
          ? await decryptChunk(aesKey, chunkIndex, payload)
          : payload;

        // Copy into tightly-sized ArrayBuffer to avoid retaining oversized WS buffers
        const copy = new Uint8Array(new ArrayBuffer(plainBytes.byteLength));
        copy.set(plainBytes);
        chunks.push(copy);

        expectedChunkIndex++;
        bytesReceived += copy.byteLength;
        const speed = speedMeter.record(copy.byteLength);

        callbacks.onProgress({
          bytesTransferred: bytesReceived,
          totalBytes: sessionMeta.size,
          chunksDone: expectedChunkIndex,
          totalChunks: sessionMeta.totalChunks,
          percent:
            sessionMeta.size === 0
              ? 100
              : Math.min(100, (bytesReceived / sessionMeta.size) * 100),
          speedBytesPerSec: speed,
        });

        // Send sliding-window ACK to sender
        if (
          ws.readyState === WebSocket.OPEN &&
          (expectedChunkIndex % Math.max(1, Math.floor(ACK_WINDOW / 2)) === 0 ||
            expectedChunkIndex === sessionMeta.totalChunks)
        ) {
          ws.send(JSON.stringify({ type: 'chunk_ack', upToIndex: chunkIndex }));
        }

        maybeFinalize();
      } catch (err) {
        if (!closed) {
          closed = true;
          ws.close(1008, 'decryption_failed');
          callbacks.onError(
            'DECRYPT_ERROR',
            err instanceof Error ? err.message : 'Chunk decryption or integrity check failed.'
          );
        }
      }
    });
  });

  ws.addEventListener('error', () => {
    if (!closed && !completed) {
      closed = true;
      callbacks.onError('WS_ERROR', 'WebSocket connection error.');
    }
  });

  ws.addEventListener('close', () => {
    if (!closed && !completed) {
      closed = true;
      callbacks.onError('WS_CLOSED', 'Relay connection closed unexpectedly.');
    }
  });

  return {
    unlockAndStart: async (password?: string): Promise<boolean> => {
      if (closed || !sessionMeta) return false;
      if (sessionHasPassword) {
        if (!password || !sessionMeta.e2ee) return false;
        const derived = await unlockE2EEContext(password.trim(), sessionMeta.e2ee);
        if (!derived) return false;
        aesKey = derived;
      }
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'ready' }));
        return true;
      }
      return false;
    },
    cancel: () => {
      if (closed) return;
      closed = true;
      if (ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(JSON.stringify({ type: 'cancel', reason: 'receiver_cancelled' }));
        } catch {
          // Ignore
        }
      }
      ws.close(1000, 'receiver_cancelled');
    },
  };
}
