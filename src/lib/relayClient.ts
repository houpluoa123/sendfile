import {
  ACK_WINDOW,
  CHUNK_SIZE,
  packChunkFrame,
  unpackChunkFrame,
  type TransferMeta,
} from './protocol';
import {
  base64ToBytes,
  createAuthProof,
  createE2EEContext,
  decryptChunk,
  derivePasswordBits,
  deriveSessionAesKey,
  encryptChunk,
  generateAuthChallenge,
  generateCode12,
  generateEcdhKeyPair,
  unlockE2EEContext,
  verifyAuthProof,
} from './crypto';
import {
  codeToRoomHash,
  createPeerId,
  fetchIceServers,
  openSignalMesh,
  RECEIVER_PEER_PREFIX,
  SENDER_PEER_PREFIX,
  waitForIceGathering,
  type SignalMeshHandle,
} from './p2pSignal';

export interface TransferProgress {
  bytesTransferred: number;
  totalBytes: number;
  chunksDone: number;
  totalChunks: number;
  percent: number;
  speedBytesPerSec: number;
}

type ControlMessage =
  | { type: 'registered'; code: string }
  | { type: 'peer_joined' }
  | { type: 'session_info'; code?: string; hasPassword: boolean; meta: TransferMeta }
  | { type: 'ready'; ecdhPub?: string; proof?: string }
  | { type: 'chunk_ack'; upToIndex: number }
  | { type: 'eof' }
  | { type: 'complete_ack' }
  | { type: 'cancel'; reason?: string }
  | { type: 'peer_disconnected'; reason?: string }
  | { type: 'error'; code: string; message: string };

type ActiveLink =
  | { kind: 'webrtc'; dc: RTCDataChannel }
  | { kind: 'ws_fallback'; ws: WebSocket };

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

function isLinkOpen(link: ActiveLink | null): boolean {
  if (!link) return false;
  return link.kind === 'webrtc'
    ? link.dc.readyState === 'open'
    : link.ws.readyState === WebSocket.OPEN;
}

function sendLinkJson(link: ActiveLink | null, payload: Record<string, unknown>): void {
  if (!isLinkOpen(link) || !link) return;
  try {
    const raw = JSON.stringify(payload);
    if (link.kind === 'webrtc') {
      link.dc.send(raw);
    } else {
      link.ws.send(raw);
    }
  } catch {
    // Ignore write error on closing link
  }
}

function sendLinkBinary(link: ActiveLink, frame: Uint8Array<ArrayBuffer>): void {
  if (link.kind === 'webrtc') {
    link.dc.send(frame);
  } else {
    link.ws.send(frame);
  }
}

function waitForLinkDrain(link: ActiveLink, isClosed: () => boolean): Promise<void> {
  const threshold = 512 * 1024;
  const lowThreshold = 256 * 1024;

  if (link.kind === 'webrtc') {
    const dc = link.dc;
    if (dc.bufferedAmount < threshold) return Promise.resolve();
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearInterval(pollTimer);
        dc.removeEventListener('bufferedamountlow', finish);
        dc.removeEventListener('close', finish);
        resolve();
      };
      dc.bufferedAmountLowThreshold = lowThreshold;
      dc.addEventListener('bufferedamountlow', finish);
      dc.addEventListener('close', finish);
      const pollTimer = setInterval(() => {
        if (isClosed() || dc.readyState !== 'open' || dc.bufferedAmount < lowThreshold) {
          finish();
        }
      }, 30);
    });
  }

  const ws = link.ws;
  if (ws.bufferedAmount < threshold) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setInterval(() => {
      if (isClosed() || ws.readyState !== WebSocket.OPEN || ws.bufferedAmount < lowThreshold) {
        clearInterval(timer);
        resolve();
      }
    }, 20);
  });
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
 * Direct Device-to-Device WebRTC P2P Sender:
 * - Dynamic ephemeral TURN support via /api/ice (Cloudflare Calls / Metered / Coturn) + STUN.
 * - PBKDF2-stretched (100k iters) room hash slows offline brute-force of 12-digit codes.
 * - Mandatory Ephemeral ECDH P-256 + HKDF-SHA256 forward-secret AES-256-GCM encryption
 *   on EVERY transfer (combined with PBKDF2 password key + sender-verified proof when password is set).
 */
export async function startSenderSession(
  source: { kind: 'file'; file: File } | { kind: 'text'; text: string },
  password: string,
  callbacks: SenderSessionCallbacks
): Promise<SenderSessionHandle> {
  let closed = false;
  let completed = false;
  let activeCode = '';
  let activeLink: ActiveLink | null = null;
  let pairedPeerId: string | null = null;
  let pairedOfferId: string | null = null;
  let cachedAnswer: RTCSessionDescriptionInit | null = null;
  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let signalMesh: SignalMeshHandle | null = null;
  let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  let expiryTimer: ReturnType<typeof setTimeout> | null = null;
  let ackResolver: (() => void) | null = null;
  let lastAckedIndex = -1;
  let streamingStarted = false;
  let failedProofAttempts = 0;

  const trimmedPassword = password.trim();
  const hasPassword = trimmedPassword.length > 0;
  let passwordBits: Uint8Array<ArrayBuffer> | null = null;

  const textBytes =
    source.kind === 'text' ? new TextEncoder().encode(source.text) : null;
  const totalBytes = source.kind === 'file' ? source.file.size : textBytes!.byteLength;
  const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / CHUNK_SIZE);

  // Prepare ephemeral ECDH P-256 keypair, optional password E2EE context, and dynamic ICE servers in parallel
  const [ecdh, iceConfig, e2eeData] = await Promise.all([
    generateEcdhKeyPair(),
    fetchIceServers(),
    hasPassword ? createE2EEContext(trimmedPassword) : Promise.resolve(null),
  ]);

  if (hasPassword && e2eeData) {
    passwordBits = await derivePasswordBits(
      trimmedPassword,
      base64ToBytes(e2eeData.handshake.salt),
      e2eeData.handshake.iterations
    );
  }

  const authChallenge = hasPassword ? generateAuthChallenge() : undefined;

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
    e2ee: e2eeData?.handshake,
    ecdhPub: ecdh.publicKeyB64,
    authChallenge,
  };

  const cleanup = () => {
    if (keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
    if (expiryTimer) {
      clearTimeout(expiryTimer);
      expiryTimer = null;
    }
    signalMesh?.close();
    signalMesh = null;
    if (dc) {
      try {
        dc.close();
      } catch {
        // Ignore
      }
      dc = null;
    }
    if (pc) {
      try {
        pc.close();
      } catch {
        // Ignore
      }
      pc = null;
    }
    activeLink = null;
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

  const streamAllChunks = async (link: ActiveLink, sessionKey: CryptoKey) => {
    if (streamingStarted) return;
    streamingStarted = true;
    const speedMeter = new SpeedMeter();
    let bytesSent = 0;

    try {
      for (let i = 0; i < totalChunks; i++) {
        if (closed || !isLinkOpen(link)) return;

        const start = i * CHUNK_SIZE;
        const end = Math.min(start + CHUNK_SIZE, totalBytes);
        let rawChunk: Uint8Array;

        if (source.kind === 'file') {
          const buf = await source.file.slice(start, end).arrayBuffer();
          rawChunk = new Uint8Array(buf);
        } else {
          rawChunk = textBytes!.subarray(start, end);
        }

        const payload = await encryptChunk(sessionKey, i, rawChunk);
        const frame = packChunkFrame(i, payload);

        await waitForLinkDrain(link, () => closed);
        if (closed || !isLinkOpen(link)) return;

        sendLinkBinary(link, frame);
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

      if (!closed && isLinkOpen(link)) {
        sendLinkJson(link, { type: 'eof' });
      }
    } catch (err) {
      if (!closed) {
        closed = true;
        cleanup();
        callbacks.onError(
          'STREAM_ERROR',
          err instanceof Error ? err.message : 'Failed while streaming chunks.'
        );
      }
    }
  };

  const handleReadyFromReceiver = async (
    msg: Extract<ControlMessage, { type: 'ready' }>,
    link: ActiveLink
  ) => {
    if (closed || streamingStarted) return;
    if (!msg.ecdhPub || typeof msg.ecdhPub !== 'string') {
      sendLinkJson(link, { type: 'error', code: 'AUTH_FAILED', message: 'Missing ECDH key.' });
      return;
    }

    try {
      const sessionKey = await deriveSessionAesKey(
        ecdh.keyPair.privateKey,
        msg.ecdhPub,
        activeCode,
        passwordBits
      );

      // Zero-knowledge sender-side verification: never stream a single encrypted chunk until receiver proves password
      if (hasPassword && authChallenge) {
        const valid = await verifyAuthProof(sessionKey, authChallenge, msg.proof);
        if (!valid) {
          failedProofAttempts++;
          if (failedProofAttempts >= 3) {
            sendLinkJson(link, {
              type: 'error',
              code: 'AUTH_FAILED',
              message: 'Authentication failed.',
            });
            closed = true;
            cleanup();
            callbacks.onError('AUTH_FAILED', 'Unauthorized peer rejected.');
          }
          return;
        }
      }

      await streamAllChunks(link, sessionKey);
    } catch {
      if (!closed) {
        closed = true;
        cleanup();
        callbacks.onError('STREAM_ERROR', 'Failed to derive forward-secret session key.');
      }
    }
  };

  const handleControlMessage = (msg: ControlMessage, link: ActiveLink) => {
    if (closed) return;
    switch (msg.type) {
      case 'ready':
        void handleReadyFromReceiver(msg, link);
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
        setTimeout(() => cleanup(), 150);
        callbacks.onComplete();
        break;

      case 'cancel':
      case 'peer_disconnected':
        if (!completed) {
          closed = true;
          ackResolver?.();
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', msg.reason ?? 'peer_closed');
        }
        break;

      case 'error':
        if (msg.code === 'CODE_IN_USE' && !activeLink) {
          collisionAttempts++;
          if (collisionAttempts <= 5) {
            void startWaitingWithFreshCode();
            return;
          }
        }
        if (!completed) {
          closed = true;
          ackResolver?.();
          cleanup();
          callbacks.onError(msg.code, msg.message);
        }
        break;
    }
  };

  const peerId = createPeerId('sender');
  let collisionAttempts = 0;

  const startWaitingWithFreshCode = async () => {
    if (closed) return;
    signalMesh?.close();
    if (keepaliveTimer) clearInterval(keepaliveTimer);
    if (expiryTimer) clearTimeout(expiryTimer);

    const code = generateCode12();
    activeCode = code;
    const infoHash = await codeToRoomHash(code);
    if (closed) return;

    signalMesh = openSignalMesh(infoHash, peerId, 'sender', {
      onReady: () => {
        if (closed) return;
        callbacks.onRegistered(code, meta);

        keepaliveTimer = setInterval(() => {
          if (!closed && !activeLink) {
            signalMesh?.announce();
          }
        }, 45_000);

        expiryTimer = setTimeout(() => {
          if (!closed && !activeLink) {
            closed = true;
            cleanup();
            callbacks.onError('SESSION_EXPIRED', 'Session timed out.');
          }
        }, 10 * 60 * 1000);
      },

      onLocalRelayOpen: (ws) => {
        if (closed || activeLink) return;
        try {
          ws.send(JSON.stringify({ type: 'register', code, hasPassword, meta }));
        } catch {
          // Ignore
        }
      },

      onLocalRelayMessage: (ws, ev) => {
        if (closed || typeof ev.data !== 'string') return;
        let msg: ControlMessage;
        try {
          msg = JSON.parse(ev.data) as ControlMessage;
        } catch {
          return;
        }

        if (msg.type === 'peer_joined') {
          if (activeLink) return;
          activeLink = { kind: 'ws_fallback', ws };
          if (keepaliveTimer) {
            clearInterval(keepaliveTimer);
            keepaliveTimer = null;
          }
          if (expiryTimer) {
            clearTimeout(expiryTimer);
            expiryTimer = null;
          }
          signalMesh?.closePublicOnly();
          if (pc) {
            try {
              pc.close();
            } catch {
              // Ignore
            }
            pc = null;
            dc = null;
          }
          callbacks.onPeerJoined();
          return;
        }

        if (activeLink?.kind === 'ws_fallback') {
          handleControlMessage(msg, activeLink);
        } else if (msg.type === 'error' && msg.code === 'CODE_IN_USE') {
          handleControlMessage(msg, { kind: 'ws_fallback', ws });
        }
      },

      onLocalRelayClose: () => {
        if (activeLink?.kind === 'ws_fallback' && !closed && !completed) {
          closed = true;
          ackResolver?.();
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', 'relay_closed');
        }
      },

      onCollision: () => {
        collisionAttempts++;
        if (collisionAttempts > 5) {
          closed = true;
          cleanup();
          callbacks.onError('COLLISION_LIMIT', 'Could not allocate a unique 12-digit code.');
        } else {
          void startWaitingWithFreshCode();
        }
      },

      onOffer: async ({ fromPeerId, offerId, offer }) => {
        if (closed || activeLink) return;
        if (!fromPeerId.startsWith(RECEIVER_PEER_PREFIX)) return;

        if (pairedPeerId === fromPeerId && pairedOfferId === offerId && cachedAnswer) {
          signalMesh?.sendAnswer(fromPeerId, offerId, cachedAnswer);
          return;
        }
        if (pairedPeerId !== null) return;

        pairedPeerId = fromPeerId;
        pairedOfferId = offerId;

        try {
          const conn = new RTCPeerConnection({ iceServers: iceConfig.iceServers });
          pc = conn;

          conn.ondatachannel = (event) => {
            const channel = event.channel;
            channel.binaryType = 'arraybuffer';
            dc = channel;

            channel.onopen = () => {
              if (closed || activeLink) {
                channel.close();
                return;
              }
              const link: ActiveLink = { kind: 'webrtc', dc: channel };
              activeLink = link;

              if (keepaliveTimer) {
                clearInterval(keepaliveTimer);
                keepaliveTimer = null;
              }
              if (expiryTimer) {
                clearTimeout(expiryTimer);
                expiryTimer = null;
              }
              signalMesh?.close();
              signalMesh = null;

              callbacks.onPeerJoined();
              sendLinkJson(link, { type: 'session_info', hasPassword, meta });
            };

            channel.onmessage = (ev) => {
              if (closed || typeof ev.data !== 'string' || activeLink?.kind !== 'webrtc') return;
              let msg: ControlMessage;
              try {
                msg = JSON.parse(ev.data) as ControlMessage;
              } catch {
                return;
              }
              handleControlMessage(msg, activeLink);
            };

            channel.onclose = () => {
              if (activeLink?.kind === 'webrtc' && !closed && !completed) {
                closed = true;
                ackResolver?.();
                cleanup();
                callbacks.onError('PEER_DISCONNECTED', 'peer_closed');
              }
            };

            channel.onerror = () => {
              if (activeLink?.kind === 'webrtc' && !closed && !completed) {
                closed = true;
                ackResolver?.();
                cleanup();
                callbacks.onError('PEER_DISCONNECTED', 'channel_error');
              }
            };
          };

          conn.onconnectionstatechange = () => {
            if (
              activeLink?.kind === 'webrtc' &&
              !closed &&
              !completed &&
              (conn.connectionState === 'failed' || conn.connectionState === 'disconnected')
            ) {
              closed = true;
              ackResolver?.();
              cleanup();
              callbacks.onError('PEER_DISCONNECTED', 'p2p_disconnected');
            }
          };

          await conn.setRemoteDescription(new RTCSessionDescription(offer));
          const answer = await conn.createAnswer();
          await conn.setLocalDescription(answer);
          await waitForIceGathering(conn, iceConfig.hasTurn ? 3_000 : 2_000);

          if (!closed && !activeLink && conn.localDescription) {
            cachedAnswer = {
              type: conn.localDescription.type,
              sdp: conn.localDescription.sdp,
            };
            signalMesh?.sendAnswer(fromPeerId, offerId, cachedAnswer);
          }
        } catch {
          if (!closed && !activeLink) {
            pairedPeerId = null;
            pairedOfferId = null;
            cachedAnswer = null;
            pc?.close();
            pc = null;
          }
        }
      },

      onAllFailed: () => {
        if (!closed && !completed && !activeLink) {
          closed = true;
          cleanup();
          callbacks.onError('WS_ERROR', 'All signaling relays unreachable.');
        }
      },
    });
  };

  await startWaitingWithFreshCode();

  return {
    cancel: () => {
      if (closed) return;
      closed = true;
      ackResolver?.();
      sendLinkJson(activeLink, { type: 'cancel', reason: 'sender_cancelled' });
      cleanup();
    },
  };
}

export interface ReceiverSessionCallbacks {
  onSessionInfo: (meta: TransferMeta, hasPassword: boolean) => void;
  onProgress: (progress: TransferProgress) => void;
  onComplete: (
    result:
      | { kind: 'file'; blob: Blob; meta: TransferMeta }
      | { kind: 'text'; text: string; meta: TransferMeta }
  ) => void;
  onError: (code: string, message: string) => void;
}

export interface ReceiverSessionHandle {
  unlockAndStart: (password?: string) => Promise<boolean>;
  cancel: () => void;
}

/**
 * Direct Device-to-Device WebRTC P2P Receiver:
 * - Dynamic ephemeral TURN via /api/ice + STUN for Symmetric NAT / strict firewalls.
 * - Mandatory Ephemeral ECDH P-256 + HKDF-SHA256 AES-256-GCM session decryption.
 * - Sends zero-knowledge password proof to Sender when password E2EE is enabled.
 */
export function startReceiverSession(
  code12: string,
  callbacks: ReceiverSessionCallbacks
): ReceiverSessionHandle {
  let closed = false;
  let completed = false;
  let answerApplied = false;
  let fallbackTriggered = false;
  let activeLink: ActiveLink | null = null;
  let sessionMeta: TransferMeta | null = null;
  let sessionHasPassword = false;
  let sessionKey: CryptoKey | null = null;

  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let signalMesh: SignalMeshHandle | null = null;
  let retryTimer: ReturnType<typeof setInterval> | null = null;
  let iceFallbackTimer: ReturnType<typeof setTimeout> | null = null;
  let notFoundTimer: ReturnType<typeof setTimeout> | null = null;

  const chunks: Uint8Array<ArrayBuffer>[] = [];
  let expectedChunkIndex = 0;
  let bytesReceived = 0;
  let eofReceived = false;
  let processingChain = Promise.resolve();
  const speedMeter = new SpeedMeter();

  const clearTimers = () => {
    if (retryTimer) {
      clearInterval(retryTimer);
      retryTimer = null;
    }
    if (iceFallbackTimer) {
      clearTimeout(iceFallbackTimer);
      iceFallbackTimer = null;
    }
    if (notFoundTimer) {
      clearTimeout(notFoundTimer);
      notFoundTimer = null;
    }
  };

  const cleanup = () => {
    clearTimers();
    signalMesh?.close();
    signalMesh = null;
    if (dc) {
      try {
        dc.close();
      } catch {
        // Ignore
      }
      dc = null;
    }
    if (pc) {
      try {
        pc.close();
      } catch {
        // Ignore
      }
      pc = null;
    }
    activeLink = null;
  };

  const maybeFinalize = () => {
    if (closed || completed || !eofReceived || !sessionMeta) return;
    if (expectedChunkIndex < sessionMeta.totalChunks) return;

    completed = true;
    closed = true;

    sendLinkJson(activeLink, { type: 'complete_ack' });
    triggerHaptic([15, 40, 15]);

    const finalMeta = sessionMeta;
    setTimeout(() => cleanup(), 150);

    if (finalMeta.kind === 'text') {
      const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.byteLength;
      }
      chunks.length = 0;
      const text = new TextDecoder().decode(merged);
      callbacks.onComplete({ kind: 'text', text, meta: finalMeta });
    } else {
      const blob = new Blob(chunks, {
        type: finalMeta.mimeType || 'application/octet-stream',
      });
      chunks.length = 0;
      callbacks.onComplete({ kind: 'file', blob, meta: finalMeta });
    }
  };

  const handleIncomingBinary = (rawBuffer: ArrayBuffer, link: ActiveLink) => {
    processingChain = processingChain.then(async () => {
      if (closed || !sessionMeta || !sessionKey) return;
      try {
        const { chunkIndex, payload } = unpackChunkFrame(rawBuffer);
        if (chunkIndex !== expectedChunkIndex) {
          throw new Error(
            `Out-of-order chunk received (expected ${expectedChunkIndex}, got ${chunkIndex}).`
          );
        }

        const plainBytes = await decryptChunk(sessionKey, chunkIndex, payload);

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

        if (
          isLinkOpen(link) &&
          (expectedChunkIndex % Math.max(1, Math.floor(ACK_WINDOW / 2)) === 0 ||
            expectedChunkIndex === sessionMeta.totalChunks)
        ) {
          sendLinkJson(link, { type: 'chunk_ack', upToIndex: chunkIndex });
        }

        maybeFinalize();
      } catch (err) {
        if (!closed) {
          closed = true;
          chunks.length = 0;
          cleanup();
          callbacks.onError(
            'DECRYPT_ERROR',
            err instanceof Error ? err.message : 'Chunk decryption or integrity check failed.'
          );
        }
      }
    });
  };

  const handleIncomingControl = (msg: ControlMessage) => {
    if (closed) return;
    switch (msg.type) {
      case 'session_info':
        clearTimers();
        sessionMeta = msg.meta;
        sessionHasPassword = msg.hasPassword;
        callbacks.onSessionInfo(msg.meta, msg.hasPassword);
        break;

      case 'eof':
        eofReceived = true;
        processingChain = processingChain.then(() => maybeFinalize());
        break;

      case 'cancel':
      case 'peer_disconnected':
        if (!completed) {
          closed = true;
          chunks.length = 0;
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', msg.reason ?? 'peer_closed');
        }
        break;

      case 'error':
        if (!completed) {
          closed = true;
          chunks.length = 0;
          cleanup();
          callbacks.onError(msg.code, msg.message);
        }
        break;
    }
  };

  const tryActivateLocalWsFallback = (): boolean => {
    if (closed || activeLink || fallbackTriggered) return false;
    const localWs = signalMesh?.getLocalRelaySocket();
    if (!localWs) return false;

    fallbackTriggered = true;
    clearTimers();
    signalMesh?.closePublicOnly();
    if (pc) {
      try {
        pc.close();
      } catch {
        // Ignore
      }
      pc = null;
      dc = null;
    }

    activeLink = { kind: 'ws_fallback', ws: localWs };
    sendLinkJson(activeLink, { type: 'join', code: code12 });
    return true;
  };

  const init = async () => {
    try {
      const [infoHash, iceConfig] = await Promise.all([
        codeToRoomHash(code12),
        fetchIceServers(),
      ]);
      if (closed) return;

      const peerId = createPeerId('receiver');
      const offerId = createPeerId('receiver');

      const conn = new RTCPeerConnection({ iceServers: iceConfig.iceServers });
      pc = conn;

      const channel = conn.createDataChannel('sendfile', { ordered: true });
      channel.binaryType = 'arraybuffer';
      dc = channel;

      channel.onopen = () => {
        if (closed || activeLink) {
          channel.close();
          return;
        }
        activeLink = { kind: 'webrtc', dc: channel };
        clearTimers();
        signalMesh?.close();
        signalMesh = null;
      };

      channel.onmessage = (event) => {
        if (closed || activeLink?.kind !== 'webrtc') return;
        if (typeof event.data === 'string') {
          let msg: ControlMessage;
          try {
            msg = JSON.parse(event.data) as ControlMessage;
          } catch {
            return;
          }
          handleIncomingControl(msg);
          return;
        }
        handleIncomingBinary(event.data as ArrayBuffer, activeLink);
      };

      channel.onclose = () => {
        if (activeLink?.kind === 'webrtc' && !closed && !completed) {
          closed = true;
          chunks.length = 0;
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', 'peer_closed');
        }
      };

      conn.onconnectionstatechange = () => {
        if (closed || completed) return;
        if (conn.connectionState === 'failed') {
          if (!activeLink && tryActivateLocalWsFallback()) {
            return;
          }
          if (!activeLink && answerApplied) {
            closed = true;
            chunks.length = 0;
            cleanup();
            callbacks.onError('NAT_BLOCKED', 'Symmetric NAT or strict firewall blocked direct P2P.');
            return;
          }
          if (activeLink?.kind === 'webrtc') {
            closed = true;
            chunks.length = 0;
            cleanup();
            callbacks.onError('PEER_DISCONNECTED', 'p2p_disconnected');
          }
        } else if (conn.connectionState === 'disconnected' && activeLink?.kind === 'webrtc') {
          closed = true;
          chunks.length = 0;
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', 'p2p_disconnected');
        }
      };

      const offer = await conn.createOffer();
      await conn.setLocalDescription(offer);
      const hasIceCandidates = await waitForIceGathering(conn, iceConfig.hasTurn ? 3_000 : 2_000);
      if (closed || !conn.localDescription) return;

      const bundledOffer: RTCSessionDescriptionInit = {
        type: conn.localDescription.type,
        sdp: conn.localDescription.sdp,
      };

      signalMesh = openSignalMesh(infoHash, peerId, 'receiver', {
        onLocalRelayOpen: () => {
          if (!hasIceCandidates && !activeLink && !closed) {
            tryActivateLocalWsFallback();
          }
        },

        onLocalRelayMessage: (_ws, ev) => {
          if (closed || activeLink?.kind !== 'ws_fallback') return;
          if (typeof ev.data === 'string') {
            let msg: ControlMessage;
            try {
              msg = JSON.parse(ev.data) as ControlMessage;
            } catch {
              return;
            }
            handleIncomingControl(msg);
            return;
          }
          handleIncomingBinary(ev.data as ArrayBuffer, activeLink);
        },

        onLocalRelayClose: () => {
          if (activeLink?.kind === 'ws_fallback' && !closed && !completed) {
            closed = true;
            chunks.length = 0;
            cleanup();
            callbacks.onError('PEER_DISCONNECTED', 'relay_closed');
          }
        },

        onReady: () => {
          if (closed || answerApplied || activeLink) return;

          if (!hasIceCandidates && tryActivateLocalWsFallback()) {
            return;
          }

          signalMesh?.announce({
            offers: [{ offer_id: offerId, offer: bundledOffer }],
          });

          retryTimer = setInterval(() => {
            if (!closed && !answerApplied && !activeLink) {
              signalMesh?.announce({
                offers: [{ offer_id: offerId, offer: bundledOffer }],
              });
            }
          }, 2_500);

          notFoundTimer = setTimeout(() => {
            if (!closed && !activeLink) {
              if (tryActivateLocalWsFallback()) return;
              closed = true;
              cleanup();
              callbacks.onError(
                answerApplied ? 'NAT_BLOCKED' : 'SESSION_NOT_FOUND',
                answerApplied
                  ? 'Symmetric NAT or strict firewall blocked direct P2P.'
                  : 'Code not found or sender not ready.'
              );
            }
          }, 15_000);
        },

        onAnswer: async ({ fromPeerId, offerId: ansOfferId, answer }) => {
          if (closed || answerApplied || activeLink) return;
          if (!fromPeerId.startsWith(SENDER_PEER_PREFIX)) return;
          if (ansOfferId !== offerId) return;

          answerApplied = true;
          if (retryTimer) {
            clearInterval(retryTimer);
            retryTimer = null;
          }

          try {
            await conn.setRemoteDescription(new RTCSessionDescription(answer));

            iceFallbackTimer = setTimeout(() => {
              if (!closed && !activeLink) {
                tryActivateLocalWsFallback();
              }
            }, 4_500);
          } catch {
            if (!closed && !tryActivateLocalWsFallback()) {
              closed = true;
              cleanup();
              callbacks.onError('NAT_BLOCKED', 'Failed to establish WebRTC P2P connection.');
            }
          }
        },

        onAllFailed: () => {
          if (!closed && !completed && !activeLink) {
            closed = true;
            cleanup();
            callbacks.onError('WS_ERROR', 'All signaling relays unreachable.');
          }
        },
      });
    } catch (err) {
      if (!closed) {
        closed = true;
        cleanup();
        callbacks.onError(
          'WS_ERROR',
          err instanceof Error ? err.message : 'Failed to initialize WebRTC.'
        );
      }
    }
  };

  void init();

  return {
    unlockAndStart: async (password?: string): Promise<boolean> => {
      if (closed || !sessionMeta || !sessionMeta.ecdhPub || !isLinkOpen(activeLink)) return false;

      let passwordBits: Uint8Array<ArrayBuffer> | null = null;
      if (sessionHasPassword) {
        const trimmed = password?.trim() ?? '';
        if (!trimmed || !sessionMeta.e2ee) return false;
        const verified = await unlockE2EEContext(trimmed, sessionMeta.e2ee);
        if (!verified) return false;
        passwordBits = await derivePasswordBits(
          trimmed,
          base64ToBytes(sessionMeta.e2ee.salt),
          sessionMeta.e2ee.iterations
        );
      }

      const receiverEcdh = await generateEcdhKeyPair();
      const derivedKey = await deriveSessionAesKey(
        receiverEcdh.keyPair.privateKey,
        sessionMeta.ecdhPub,
        code12,
        passwordBits
      );
      sessionKey = derivedKey;

      let proof: string | undefined;
      if (sessionHasPassword && sessionMeta.authChallenge) {
        proof = await createAuthProof(derivedKey, sessionMeta.authChallenge);
      }

      sendLinkJson(activeLink, {
        type: 'ready',
        ecdhPub: receiverEcdh.publicKeyB64,
        proof,
      });
      return true;
    },
    cancel: () => {
      if (closed) return;
      closed = true;
      chunks.length = 0;
      sendLinkJson(activeLink, { type: 'cancel', reason: 'receiver_cancelled' });
      cleanup();
    },
  };
}
