import {
  ACK_WINDOW,
  CHUNK_SIZE,
  packChunkFrame,
  unpackChunkFrame,
  type SecretMetaPayload,
  type TransferMeta,
} from './protocol';
import {
  createE2EEContext,
  createMutualProof,
  decryptChunkV3,
  deriveSessionKeyBundle,
  E2EE_PROTOCOL_VERSION,
  encryptChunkV3,
  generateAuthChallenge,
  generateCode12,
  generateEcdhKeyPair,
  openSecretMetadata,
  RollingIntegrityHasher,
  sealIntegrityEof,
  sealSecretMetadata,
  unlockE2EEContextWithBits,
  verifyIntegrityEof,
  verifyMutualProof,
  wipeBytes,
  type SessionKeyBundle,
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
  | { type: 'meta_sealed'; sealedMeta: string; serverProof?: string }
  | { type: 'chunk_ack'; upToIndex: number }
  | { type: 'eof'; integritySeal?: string }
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
 * Direct Device-to-Device WebRTC P2P Sender (E2EE v3):
 * - Always-on Ephemeral ECDH P-384 (192-bit CNSA curve) + Transcript-bound HKDF-SHA-384.
 * - Optional Password mode strengthens key schedule with PBKDF2-SHA-512 (600,000 iterations)
 *   and verifies Receiver's HMAC-SHA-384 proof BEFORE revealing metadata or streaming chunks.
 * - Zero-Metadata-Leakage: Real filename, size, and MIME type travel strictly inside an
 *   AES-256-GCM sealed envelope after mutual authentication succeeds.
 * - Anti-Truncation Streaming: TLS 1.3-style XOR counter IVs, rich chunk AAD, and an
 *   authenticated rolling SHA-384 EOF integrity seal.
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

  const [ecdh, iceConfig, e2eeData] = await Promise.all([
    generateEcdhKeyPair(),
    fetchIceServers(),
    hasPassword ? createE2EEContext(trimmedPassword) : Promise.resolve(null),
  ]);

  if (hasPassword && e2eeData) {
    passwordBits = e2eeData.passwordBits;
  }

  const authChallenge = generateAuthChallenge();

  // Real metadata shown ONLY to the local sender UI and sealed inside AES-256-GCM after auth
  const secretMeta: SecretMetaPayload = {
    kind: source.kind,
    name: source.kind === 'file' ? source.file.name : 'shared-text.txt',
    size: totalBytes,
    mimeType:
      source.kind === 'file'
        ? source.file.type || 'application/octet-stream'
        : 'text/plain;charset=utf-8',
    totalChunks,
    chunkSize: CHUNK_SIZE,
  };

  const localDisplayMeta: TransferMeta = {
    ...secretMeta,
    e2ee: e2eeData?.handshake,
    ecdhPub: ecdh.publicKeyB64,
    authChallenge,
    protocolVersion: E2EE_PROTOCOL_VERSION,
  };

  // Opaque handshake header sent on wire / standby /ws relay — reveals ZERO filename, size, or MIME type
  const opaqueWireMeta: TransferMeta = {
    kind: 'file',
    name: 'encrypted-payload.bin',
    size: 0,
    mimeType: 'application/octet-stream',
    totalChunks: 0,
    chunkSize: CHUNK_SIZE,
    e2ee: e2eeData?.handshake,
    ecdhPub: ecdh.publicKeyB64,
    authChallenge,
    protocolVersion: E2EE_PROTOCOL_VERSION,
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
    wipeBytes(passwordBits);
    passwordBits = null;
    wipeBytes(textBytes);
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

  const streamAllChunks = async (link: ActiveLink, bundle: SessionKeyBundle) => {
    if (streamingStarted) return;
    streamingStarted = true;
    const speedMeter = new SpeedMeter();
    const hasher = new RollingIntegrityHasher(bundle.transcriptHash);
    let bytesSent = 0;

    try {
      for (let i = 0; i < totalChunks; i++) {
        if (closed || !isLinkOpen(link)) return;

        const start = i * CHUNK_SIZE;
        const end = Math.min(start + CHUNK_SIZE, totalBytes);
        let rawChunk: Uint8Array;
        let isTempBuffer = false;

        if (source.kind === 'file') {
          const buf = await source.file.slice(start, end).arrayBuffer();
          rawChunk = new Uint8Array(buf);
          isTempBuffer = true;
        } else {
          rawChunk = textBytes!.subarray(start, end);
        }

        await hasher.update(i, rawChunk);
        const encryptedPayload = await encryptChunkV3(bundle, i, totalChunks, rawChunk);
        if (isTempBuffer) {
          wipeBytes(rawChunk);
        }

        const frame = packChunkFrame(i, encryptedPayload);

        await waitForLinkDrain(link, () => closed);
        if (closed || !isLinkOpen(link)) return;

        sendLinkBinary(link, frame);
        bytesSent += end - start;
        const speed = speedMeter.record(end - start);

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
        const finalDigest = await hasher.finalize();
        const integritySeal = await sealIntegrityEof(bundle, finalDigest, totalChunks, totalBytes);
        sendLinkJson(link, { type: 'eof', integritySeal });
      }
    } catch (err) {
      if (!closed) {
        closed = true;
        cleanup();
        callbacks.onError(
          'STREAM_ERROR',
          err instanceof Error ? err.message : 'Failed while streaming encrypted chunks.'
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
      const bundle = await deriveSessionKeyBundle(
        ecdh.keyPair.privateKey,
        msg.ecdhPub,
        {
          code12: activeCode,
          hasPassword,
          senderEcdhPub: ecdh.publicKeyB64,
          receiverEcdhPub: msg.ecdhPub,
          authChallenge,
          passwordSalt: e2eeData?.handshake.salt,
        },
        passwordBits
      );

      // Mutual Zero-Knowledge Authentication: verify Receiver's transcript-bound HMAC-SHA-384 proof
      // BEFORE revealing encrypted metadata or streaming a single byte!
      const valid = await verifyMutualProof(
        bundle.authKey,
        'receiver-auth',
        bundle.transcriptHash,
        msg.proof
      );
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

      // Password bits no longer needed once session bundle is authenticated — wipe immediately
      wipeBytes(passwordBits);
      passwordBits = null;

      // Send mutual sender proof + AES-256-GCM sealed real metadata envelope
      const [sealedMeta, serverProof] = await Promise.all([
        sealSecretMetadata(bundle, secretMeta),
        createMutualProof(bundle.authKey, 'sender-auth', bundle.transcriptHash),
      ]);

      sendLinkJson(link, { type: 'meta_sealed', sealedMeta, serverProof });
      await streamAllChunks(link, bundle);
    } catch {
      if (!closed) {
        closed = true;
        cleanup();
        callbacks.onError('STREAM_ERROR', 'Failed to establish E2EE v3 session keys.');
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
        callbacks.onRegistered(code, localDisplayMeta);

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
        // Register ONLY opaqueWireMeta on standby /ws relay — real filename/size never exposed to relay!
        try {
          ws.send(JSON.stringify({ type: 'register', code, hasPassword, meta: opaqueWireMeta }));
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
              // Send opaqueWireMeta first; real metadata is sealed and sent only after mutual auth
              sendLinkJson(link, { type: 'session_info', hasPassword, meta: opaqueWireMeta });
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
  onMetaDecrypted?: (meta: TransferMeta) => void;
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
 * Direct Device-to-Device WebRTC P2P Receiver (E2EE v3):
 * - Ephemeral ECDH P-384 + Transcript-bound HKDF-SHA-384 + mutual HMAC-SHA-384 verification.
 * - Decrypts sealed metadata envelope, decrypts chunks with anti-truncation AAD, and verifies
 *   the end-to-end rolling SHA-384 EOF integrity seal before releasing the file/text.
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
  let handshakeMeta: TransferMeta | null = null;
  let realMeta: TransferMeta | null = null;
  let sessionHasPassword = false;
  let keyBundle: SessionKeyBundle | null = null;
  let integrityHasher: RollingIntegrityHasher | null = null;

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
  let eofIntegritySeal: string | undefined = undefined;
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

  const wipeChunks = () => {
    for (const c of chunks) {
      wipeBytes(c);
    }
    chunks.length = 0;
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
    if (keyBundle) {
      wipeBytes(keyBundle.baseIv);
      keyBundle = null;
    }
  };

  const maybeFinalize = async () => {
    if (closed || completed || !eofReceived || !realMeta || !keyBundle || !integrityHasher) return;
    if (expectedChunkIndex < realMeta.totalChunks) return;

    // Verify end-to-end authenticated rolling SHA-384 EOF seal before releasing payload
    const localDigest = await integrityHasher.finalize();
    const sealValid = await verifyIntegrityEof(
      keyBundle,
      eofIntegritySeal,
      localDigest,
      realMeta.totalChunks,
      bytesReceived
    );
    if (!sealValid) {
      if (!closed) {
        closed = true;
        wipeChunks();
        cleanup();
        callbacks.onError('DECRYPT_ERROR', 'End-to-end SHA-384 integrity verification failed.');
      }
      return;
    }

    completed = true;
    closed = true;

    sendLinkJson(activeLink, { type: 'complete_ack' });
    triggerHaptic([15, 40, 15]);

    const finalMeta = realMeta;
    setTimeout(() => cleanup(), 150);

    if (finalMeta.kind === 'text') {
      const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.byteLength;
      }
      wipeChunks();
      const text = new TextDecoder().decode(merged);
      wipeBytes(merged);
      callbacks.onComplete({ kind: 'text', text, meta: finalMeta });
    } else {
      const blob = new Blob(chunks, {
        type: finalMeta.mimeType || 'application/octet-stream',
      });
      wipeChunks();
      callbacks.onComplete({ kind: 'file', blob, meta: finalMeta });
    }
  };

  const handleIncomingBinary = (rawBuffer: ArrayBuffer, link: ActiveLink) => {
    processingChain = processingChain.then(async () => {
      if (closed || !realMeta || !keyBundle || !integrityHasher) return;
      try {
        const { chunkIndex, payload } = unpackChunkFrame(rawBuffer);
        if (chunkIndex !== expectedChunkIndex) {
          throw new Error(
            `Out-of-order chunk received (expected ${expectedChunkIndex}, got ${chunkIndex}).`
          );
        }

        const plainBytes = await decryptChunkV3(keyBundle, chunkIndex, realMeta.totalChunks, payload);
        await integrityHasher.update(chunkIndex, plainBytes);

        chunks.push(plainBytes);
        expectedChunkIndex++;
        bytesReceived += plainBytes.byteLength;
        const speed = speedMeter.record(plainBytes.byteLength);

        callbacks.onProgress({
          bytesTransferred: bytesReceived,
          totalBytes: realMeta.size,
          chunksDone: expectedChunkIndex,
          totalChunks: realMeta.totalChunks,
          percent:
            realMeta.size === 0
              ? 100
              : Math.min(100, (bytesReceived / realMeta.size) * 100),
          speedBytesPerSec: speed,
        });

        if (
          isLinkOpen(link) &&
          (expectedChunkIndex % Math.max(1, Math.floor(ACK_WINDOW / 2)) === 0 ||
            expectedChunkIndex === realMeta.totalChunks)
        ) {
          sendLinkJson(link, { type: 'chunk_ack', upToIndex: chunkIndex });
        }

        await maybeFinalize();
      } catch (err) {
        if (!closed) {
          closed = true;
          wipeChunks();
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
        handshakeMeta = msg.meta;
        sessionHasPassword = msg.hasPassword;
        callbacks.onSessionInfo(msg.meta, msg.hasPassword);
        break;

      case 'meta_sealed':
        processingChain = processingChain.then(async () => {
          if (closed || !keyBundle || !handshakeMeta) return;
          try {
            // Verify Sender's mutual HMAC-SHA-384 authentication proof first
            const senderValid = await verifyMutualProof(
              keyBundle.authKey,
              'sender-auth',
              keyBundle.transcriptHash,
              msg.serverProof
            );
            if (!senderValid) {
              throw new Error('Sender authentication proof verification failed.');
            }

            const decrypted = await openSecretMetadata(keyBundle, msg.sealedMeta);
            realMeta = {
              ...handshakeMeta,
              ...decrypted,
            };
            callbacks.onMetaDecrypted?.(realMeta);
          } catch (err) {
            if (!closed) {
              closed = true;
              wipeChunks();
              cleanup();
              callbacks.onError(
                'DECRYPT_ERROR',
                err instanceof Error ? err.message : 'Metadata authentication failed.'
              );
            }
          }
        });
        break;

      case 'eof':
        eofReceived = true;
        eofIntegritySeal = msg.integritySeal;
        processingChain = processingChain.then(() => maybeFinalize());
        break;

      case 'cancel':
      case 'peer_disconnected':
        if (!completed) {
          closed = true;
          wipeChunks();
          cleanup();
          callbacks.onError('PEER_DISCONNECTED', msg.reason ?? 'peer_closed');
        }
        break;

      case 'error':
        if (!completed) {
          closed = true;
          wipeChunks();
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
          wipeChunks();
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
            wipeChunks();
            cleanup();
            callbacks.onError('NAT_BLOCKED', 'Symmetric NAT or strict firewall blocked direct P2P.');
            return;
          }
          if (activeLink?.kind === 'webrtc') {
            closed = true;
            wipeChunks();
            cleanup();
            callbacks.onError('PEER_DISCONNECTED', 'p2p_disconnected');
          }
        } else if (conn.connectionState === 'disconnected' && activeLink?.kind === 'webrtc') {
          closed = true;
          wipeChunks();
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
            wipeChunks();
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
      if (
        closed ||
        !handshakeMeta ||
        !handshakeMeta.ecdhPub ||
        !handshakeMeta.authChallenge ||
        !isLinkOpen(activeLink)
      ) {
        return false;
      }

      let passwordBits: Uint8Array<ArrayBuffer> | null = null;
      if (sessionHasPassword) {
        const trimmed = password?.trim() ?? '';
        if (!trimmed || !handshakeMeta.e2ee) return false;
        const unlocked = await unlockE2EEContextWithBits(trimmed, handshakeMeta.e2ee);
        if (!unlocked) return false;
        passwordBits = unlocked.passwordBits;
      }

      try {
        const receiverEcdh = await generateEcdhKeyPair();
        const bundle = await deriveSessionKeyBundle(
          receiverEcdh.keyPair.privateKey,
          handshakeMeta.ecdhPub,
          {
            code12,
            hasPassword: sessionHasPassword,
            senderEcdhPub: handshakeMeta.ecdhPub,
            receiverEcdhPub: receiverEcdh.publicKeyB64,
            authChallenge: handshakeMeta.authChallenge,
            passwordSalt: handshakeMeta.e2ee?.salt,
          },
          passwordBits
        );

        keyBundle = bundle;
        integrityHasher = new RollingIntegrityHasher(bundle.transcriptHash);

        const proof = await createMutualProof(
          bundle.authKey,
          'receiver-auth',
          bundle.transcriptHash
        );

        sendLinkJson(activeLink, {
          type: 'ready',
          ecdhPub: receiverEcdh.publicKeyB64,
          proof,
        });
        return true;
      } finally {
        wipeBytes(passwordBits);
      }
    },
    cancel: () => {
      if (closed) return;
      closed = true;
      wipeChunks();
      sendLinkJson(activeLink, { type: 'cancel', reason: 'receiver_cancelled' });
      cleanup();
    },
  };
}
