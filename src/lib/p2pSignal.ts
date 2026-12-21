/**
 * Zero-Storage WebRTC P2P Signaling Layer.
 *
 * Works natively on Vercel (static hosting) and any other static host with zero database
 * and zero file storage:
 * - Only a one-way SHA-256 hash of the 12-digit code and ephemeral WebRTC SDP are exchanged.
 * - Zero filenames, passwords, or file bytes ever touch public signaling servers.
 * - Connects redundantly to multiple public WSS signaling relays (+ same-origin /ws if available)
 *   and closes all signaling sockets the instant the direct P2P DataChannel opens.
 */

export const PUBLIC_SIGNAL_RELAYS = [
  'wss://tracker.openwebtorrent.com',
  'wss://tracker.webtorrent.dev',
  'wss://tracker.novage.com.ua',
] as const;

export const RTC_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  { urls: 'stun:stun2.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
];

export const SENDER_PEER_PREFIX = '-SFS100-';
export const RECEIVER_PEER_PREFIX = '-SFR100-';
export const ROOM_HASH_ITERATIONS = 150_000;

/**
 * Fetches dynamic ICE servers (STUN + optional ephemeral TURN) from /api/ice.
 * Falls back cleanly to public STUN servers when TURN is not configured or offline.
 */
export async function fetchIceServers(): Promise<{
  iceServers: RTCIceServer[];
  hasTurn: boolean;
}> {
  if (typeof window === 'undefined' || typeof fetch !== 'function') {
    return { iceServers: RTC_ICE_SERVERS, hasTurn: false };
  }
  if (window.location.protocol !== 'http:' && window.location.protocol !== 'https:') {
    return { iceServers: RTC_ICE_SERVERS, hasTurn: false };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1_500);
    const res = await fetch('/api/ice', {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      return { iceServers: RTC_ICE_SERVERS, hasTurn: false };
    }
    const data = (await res.json()) as {
      iceServers?: RTCIceServer[];
      hasTurn?: boolean;
    };
    if (Array.isArray(data.iceServers) && data.iceServers.length > 0) {
      return {
        iceServers: data.iceServers,
        hasTurn: Boolean(data.hasTurn),
      };
    }
  } catch {
    // Graceful STUN fallback when /api/ice is unavailable
  }
  return { iceServers: RTC_ICE_SERVERS, hasTurn: false };
}

/**
 * Derives an irreversible 20-char hex room hash from the 12-digit code using
 * PBKDF2-HMAC-SHA256 (100,000 iterations) so offline brute-force of the 40-bit
 * transfer code from a public tracker info_hash is slowed by 100,000x.
 */
export async function codeToRoomHash(code12: string): Promise<string> {
  const cryptoApi = globalThis.crypto;
  const encoder = new TextEncoder();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(code12),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: encoder.encode('sendfile-p2p-room-v2'),
      iterations: ROOM_HASH_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    80 // 10 bytes = 20 hex chars matching WebTorrent info_hash format
  );
  const arr = new Uint8Array(bits);
  let hex = '';
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Generates a 20-char peer/offer ID prefixed with role marker (-SFS100- or -SFR100-).
 * Strict 20-char length ensures compatibility with all WebTorrent WSS trackers.
 */
export function createPeerId(role: 'sender' | 'receiver'): string {
  const prefix = role === 'sender' ? SENDER_PEER_PREFIX : RECEIVER_PEER_PREFIX;
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const rand = new Uint8Array(12);
  globalThis.crypto.getRandomValues(rand);
  let suffix = '';
  for (let i = 0; i < 12; i++) {
    suffix += alphabet[rand[i] % alphabet.length];
  }
  return `${prefix}${suffix}`;
}

/**
 * Returns the optional same-origin /ws URL (or ?relay= override) when available.
 */
export function getLocalRelayUrl(): string | null {
  if (typeof window === 'undefined') return null;
  const params = new URLSearchParams(window.location.search);
  const custom = params.get('relay');
  if (custom && /^wss?:\/\//i.test(custom)) {
    return custom;
  }
  if (window.location.protocol === 'http:' || window.location.protocol === 'https:') {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/ws`;
  }
  return null;
}

/**
 * Builds the list of signaling WebSocket URLs to connect in parallel.
 * Supports optional ?relay=wss://... override, same-origin /ws on self-hosted Node/LAN,
 * and redundant global WSS trackers for Vercel / static hosting.
 */
export function getSignalRelayUrls(): string[] {
  const urls: string[] = [];
  const local = getLocalRelayUrl();
  if (local) {
    urls.push(local);
  }
  for (const pub of PUBLIC_SIGNAL_RELAYS) {
    if (!urls.includes(pub)) {
      urls.push(pub);
    }
  }
  return urls;
}

/**
 * Waits for Vanilla ICE gathering to complete (fast-completes 500ms after first srflx
 * candidate or hard-caps at maxWaitMs so users never stall on dead network interfaces).
 */
export function waitForIceGathering(
  pc: RTCPeerConnection,
  maxWaitMs = 2_000
): Promise<boolean> {
  let hasCandidate = Boolean(pc.localDescription?.sdp?.includes('a=candidate:'));
  if (pc.iceGatheringState === 'complete') {
    return Promise.resolve(hasCandidate);
  }

  return new Promise((resolve) => {
    let settled = false;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      if (debounceTimer) clearTimeout(debounceTimer);
      clearTimeout(hardTimer);
      pc.removeEventListener('icegatheringstatechange', onState);
      pc.removeEventListener('icecandidate', onCandidate);
      if (pc.localDescription?.sdp?.includes('a=candidate:')) {
        hasCandidate = true;
      }
      resolve(hasCandidate);
    };

    const onState = () => {
      if (pc.iceGatheringState === 'complete') {
        finish();
      }
    };

    const onCandidate = (ev: RTCPeerConnectionIceEvent) => {
      if (!ev.candidate) {
        finish();
        return;
      }
      hasCandidate = true;
      // Once a server-reflexive (public NAT) candidate arrives, gather briefly then proceed
      if (ev.candidate.candidate.includes('srflx') && !debounceTimer) {
        debounceTimer = setTimeout(finish, 500);
      }
    };

    const hardTimer = setTimeout(finish, maxWaitMs);
    pc.addEventListener('icegatheringstatechange', onState);
    pc.addEventListener('icecandidate', onCandidate);
  });
}

export interface TrackerOfferEvent {
  fromPeerId: string;
  offerId: string;
  offer: RTCSessionDescriptionInit;
}

export interface TrackerAnswerEvent {
  fromPeerId: string;
  offerId: string;
  answer: RTCSessionDescriptionInit;
}

export interface SignalMeshCallbacks {
  onReady: () => void;
  onCollision?: () => void;
  onOffer?: (ev: TrackerOfferEvent) => void;
  onAnswer?: (ev: TrackerAnswerEvent) => void;
  onLocalRelayOpen?: (ws: WebSocket) => void;
  onLocalRelayMessage?: (ws: WebSocket, ev: MessageEvent) => void;
  onLocalRelayClose?: () => void;
  onAllFailed: () => void;
}

export interface SignalMeshHandle {
  announce: (extra?: {
    offers?: Array<{ offer_id: string; offer: RTCSessionDescriptionInit }>;
  }) => void;
  sendAnswer: (
    toPeerId: string,
    offerId: string,
    answer: RTCSessionDescriptionInit
  ) => void;
  getLocalRelaySocket: () => WebSocket | null;
  closePublicOnly: () => void;
  close: () => void;
}

/**
 * Opens redundant signaling WebSockets in parallel. Succeeds as soon as ANY single
 * signaling relay connects; fails only if every configured relay is unreachable.
 */
export function openSignalMesh(
  infoHash: string,
  peerId: string,
  role: 'sender' | 'receiver',
  callbacks: SignalMeshCallbacks,
  relayUrls: string[] = getSignalRelayUrls()
): SignalMeshHandle {
  let closed = false;
  let readyFired = false;
  let collisionFired = false;
  let settledFailures = 0;
  const openSockets = new Set<WebSocket>();
  const publicSockets = new Set<WebSocket>();
  const allSockets: WebSocket[] = [];
  const localUrl = getLocalRelayUrl();
  let localSocket: WebSocket | null = null;
  let pendingAnnounce: { offers?: Array<{ offer_id: string; offer: RTCSessionDescriptionInit }> } | null = null;

  const sendAnnounce = (
    ws: WebSocket,
    extra?: { offers?: Array<{ offer_id: string; offer: RTCSessionDescriptionInit }> }
  ) => {
    if (closed || ws.readyState !== WebSocket.OPEN) return;
    const payload: Record<string, unknown> = {
      action: 'announce',
      info_hash: infoHash,
      peer_id: peerId,
      numwant: 5,
      uploaded: 0,
      downloaded: 0,
      left: 1,
    };
    if (extra?.offers && extra.offers.length > 0) {
      payload.offers = extra.offers;
    }
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // Ignore write error on closing relay
    }
  };

  const markFailure = () => {
    settledFailures++;
    if (!closed && !readyFired && settledFailures >= relayUrls.length) {
      closed = true;
      callbacks.onAllFailed();
    }
  };

  for (const url of relayUrls) {
    const isLocal = localUrl !== null && url === localUrl;
    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
      if (isLocal) {
        ws.binaryType = 'arraybuffer';
      }
    } catch {
      markFailure();
      continue;
    }

    allSockets.push(ws);
    if (!isLocal) {
      publicSockets.add(ws);
    }
    let opened = false;

    const connectTimer = setTimeout(() => {
      if (!opened && !closed) {
        try {
          ws.close();
        } catch {
          // Ignore
        }
        markFailure();
      }
    }, 5_000);

    ws.addEventListener('open', () => {
      if (closed) {
        ws.close();
        return;
      }
      opened = true;
      clearTimeout(connectTimer);
      openSockets.add(ws);

      if (isLocal) {
        localSocket = ws;
        callbacks.onLocalRelayOpen?.(ws);
      }

      if (role === 'sender') {
        sendAnnounce(ws);
      } else if (pendingAnnounce) {
        sendAnnounce(ws, pendingAnnounce);
      }

      if (!readyFired) {
        readyFired = true;
        callbacks.onReady();
      }
    });

    ws.addEventListener('message', (ev) => {
      if (closed) return;

      // Binary frames only arrive on same-origin /ws fallback stream
      if (typeof ev.data !== 'string') {
        if (isLocal) {
          callbacks.onLocalRelayMessage?.(ws, ev);
        }
        return;
      }

      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(ev.data) as Record<string, unknown>;
      } catch {
        return;
      }

      // Forward non-tracker protocol messages on same-origin /ws fallback
      if (isLocal && typeof msg.type === 'string' && msg.action !== 'announce') {
        callbacks.onLocalRelayMessage?.(ws, ev);
        return;
      }

      // Collision check: if another sender already registered this room before us
      if (
        role === 'sender' &&
        !collisionFired &&
        msg.action === 'announce' &&
        !msg.offer &&
        !msg.answer &&
        typeof msg.incomplete === 'number' &&
        msg.incomplete > 1 &&
        msg.collision === true
      ) {
        collisionFired = true;
        callbacks.onCollision?.();
        return;
      }

      if (
        msg.offer &&
        typeof msg.peer_id === 'string' &&
        typeof msg.offer_id === 'string' &&
        msg.peer_id !== peerId
      ) {
        callbacks.onOffer?.({
          fromPeerId: msg.peer_id,
          offerId: msg.offer_id,
          offer: msg.offer as RTCSessionDescriptionInit,
        });
      }

      if (
        msg.answer &&
        typeof msg.peer_id === 'string' &&
        typeof msg.offer_id === 'string' &&
        msg.peer_id !== peerId
      ) {
        callbacks.onAnswer?.({
          fromPeerId: msg.peer_id,
          offerId: msg.offer_id,
          answer: msg.answer as RTCSessionDescriptionInit,
        });
      }
    });

    ws.addEventListener('error', () => {
      clearTimeout(connectTimer);
      openSockets.delete(ws);
      if (isLocal && localSocket === ws) {
        localSocket = null;
      }
      if (!opened) {
        opened = true;
        markFailure();
      }
    });

    ws.addEventListener('close', () => {
      clearTimeout(connectTimer);
      openSockets.delete(ws);
      if (isLocal && localSocket === ws) {
        localSocket = null;
        callbacks.onLocalRelayClose?.();
      }
      if (!opened) {
        opened = true;
        markFailure();
      }
    });
  }

  return {
    announce: (extra) => {
      if (closed) return;
      pendingAnnounce = extra ?? {};
      for (const ws of openSockets) {
        sendAnnounce(ws, pendingAnnounce);
      }
    },
    sendAnswer: (toPeerId, offerId, answer) => {
      if (closed) return;
      const body = JSON.stringify({
        action: 'announce',
        info_hash: infoHash,
        peer_id: peerId,
        to_peer_id: toPeerId,
        offer_id: offerId,
        answer,
      });
      // Broadcast answer across all open signaling relays for maximum delivery reliability
      for (const ws of openSockets) {
        if (ws.readyState !== WebSocket.OPEN) continue;
        try {
          ws.send(body);
        } catch {
          // Ignore write error on closing relay
        }
      }
    },
    getLocalRelaySocket: () =>
      localSocket && localSocket.readyState === WebSocket.OPEN ? localSocket : null,
    closePublicOnly: () => {
      for (const ws of publicSockets) {
        openSockets.delete(ws);
        try {
          ws.close(1000);
        } catch {
          // Ignore
        }
      }
      publicSockets.clear();
    },
    close: () => {
      if (closed) return;
      closed = true;
      for (const ws of allSockets) {
        try {
          ws.close(1000);
        } catch {
          // Ignore
        }
      }
      openSockets.clear();
      publicSockets.clear();
      localSocket = null;
    },
  };
}
