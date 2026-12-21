export const CHUNK_SIZE = 63 * 1024; // 63KB payload so +32B E2EE framing stays under 64KiB WebRTC SCTP limit
export const ACK_WINDOW = 8; // Acknowledge every 8 chunks for flat memory backpressure
export const CODE_LENGTH = 12;
export const MAX_WS_PAYLOAD = 256 * 1024; // 256KB hard cap per WS message

export type TransferKind = 'file' | 'text';

export interface E2EEHandshake {
  salt: string; // Base64 32-byte PBKDF2-SHA512 salt (or 16-byte legacy)
  iterations: number; // PBKDF2 iteration count (600000)
  hash?: 'SHA-256' | 'SHA-512'; // Explicit KDF hash algorithm
  verifyIv: string; // Base64 12-byte AES-GCM IV for password verification token
  verifier: string; // Base64 AES-GCM ciphertext of verification sentinel
}

export interface SecretMetaPayload {
  kind: TransferKind;
  name: string;
  size: number;
  mimeType: string;
  totalChunks: number;
  chunkSize: number;
}

export interface TransferMeta {
  kind: TransferKind;
  name: string;
  size: number; // Unencrypted original byte length (0 in opaque relay header)
  mimeType: string;
  totalChunks: number;
  chunkSize: number;
  e2ee?: E2EEHandshake;
  ecdhPub?: string; // Base64 raw P-384 ephemeral public key (97 bytes) for 192-bit forward secrecy
  authChallenge?: string; // Base64 32-byte random challenge bound into transcript & HMAC-SHA-384 proof
  protocolVersion?: number; // 3 = E2EE v3 (P-384 + PBKDF2-SHA512 + HKDF-SHA384 + encrypted metadata)
}

export type ClientMessage =
  | { type: 'register'; code: string; hasPassword: boolean; meta: TransferMeta }
  | { type: 'join'; code: string }
  | { type: 'ready'; ecdhPub?: string; proof?: string }
  | { type: 'meta_sealed'; sealedMeta: string; serverProof?: string }
  | { type: 'chunk_ack'; upToIndex: number }
  | { type: 'eof'; integritySeal?: string }
  | { type: 'complete_ack' }
  | { type: 'cancel'; reason?: string }
  | { type: 'ping' };

export type ServerMessage =
  | { type: 'registered'; code: string; expiresInMs: number }
  | { type: 'code_collision'; code: string }
  | { type: 'peer_joined' }
  | { type: 'session_info'; code: string; hasPassword: boolean; meta: TransferMeta }
  | { type: 'ready'; ecdhPub?: string; proof?: string }
  | { type: 'meta_sealed'; sealedMeta: string; serverProof?: string }
  | { type: 'chunk_ack'; upToIndex: number }
  | { type: 'eof'; integritySeal?: string }
  | { type: 'complete_ack' }
  | { type: 'peer_disconnected'; reason: string }
  | { type: 'error'; code: string; message: string }
  | { type: 'pong' };

/**
 * Formats a raw 12-digit string as "XXXX-XXXX-XXXX".
 */
export function formatCode12(raw: string): string {
  const digits = parseCode12(raw);
  const parts: string[] = [];
  for (let i = 0; i < digits.length; i += 4) {
    parts.push(digits.slice(i, i + 4));
  }
  return parts.join('-');
}

/**
 * Strips non-digits and clamps to 12 characters.
 */
export function parseCode12(input: string): string {
  return input.replace(/\D/g, '').slice(0, CODE_LENGTH);
}

/**
 * Validates that a string is strictly 12 ASCII digits.
 */
export function isValidCode12(code: string): boolean {
  return /^\d{12}$/.test(code);
}

/**
 * Sanitizes an untrusted remote filename before triggering a browser download.
 */
export function sanitizeFilename(name: string): string {
  const stripped = name
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/:"*?<>|]/g, '_')
    .replace(/^\.+/, '')
    .trim();
  if (!stripped) return 'download.bin';
  return stripped.slice(0, 200);
}

/**
 * Formats byte count with human-readable units.
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${idx === 0 ? Math.round(value) : value.toFixed(value >= 100 ? 1 : 2)} ${units[idx]}`;
}

/**
 * Formats bytes-per-second throughput as MB/s or KB/s.
 */
export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '0.00 MB/s';
  if (bytesPerSec < 1024 * 1024) {
    return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  }
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

/**
 * Packs a binary chunk frame: [4-byte uint32BE chunkIndex][payload bytes].
 */
export function packChunkFrame(chunkIndex: number, payload: Uint8Array): Uint8Array<ArrayBuffer> {
  const frame = new Uint8Array(new ArrayBuffer(4 + payload.byteLength));
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(0, chunkIndex >>> 0, false);
  frame.set(payload, 4);
  return frame;
}

/**
 * Unpacks a binary chunk frame into chunkIndex and payload slice.
 */
export function unpackChunkFrame(buffer: ArrayBuffer | Uint8Array): {
  chunkIndex: number;
  payload: Uint8Array;
} {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < 4) {
    throw new Error('Malformed chunk frame: missing 4-byte index header.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkIndex = view.getUint32(0, false);
  const payload = bytes.subarray(4);
  return { chunkIndex, payload };
}
