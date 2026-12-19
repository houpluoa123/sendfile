import { CODE_LENGTH, type E2EEHandshake } from './protocol';

export const PBKDF2_ITERATIONS = 210_000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
const VERIFIER_SENTINEL = 'SENDFILE-E2EE-AES256GCM-V1';

function getCrypto(): Crypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable. Use HTTPS or localhost.');
  }
  return globalThis.crypto;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Generates an unbiased cryptographically random 12-digit numeric string
 * using crypto.getRandomValues with rejection sampling (eliminates modulo bias).
 */
export function generateCode12(): string {
  const cryptoApi = getCrypto();
  const digits: string[] = [];
  const buf = new Uint8Array(32);

  while (digits.length < CODE_LENGTH) {
    cryptoApi.getRandomValues(buf);
    for (let i = 0; i < buf.length && digits.length < CODE_LENGTH; i++) {
      // 250 is the largest multiple of 10 <= 255
      if (buf[i] < 250) {
        digits.push(String(buf[i] % 10));
      }
    }
  }
  return digits.join('');
}

/**
 * Builds the 4-byte big-endian chunk index used as AES-GCM Additional Authenticated Data (AAD)
 * so chunks cannot be reordered, substituted, or replayed without failing authentication.
 */
function buildChunkAad(chunkIndex: number): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(new ArrayBuffer(4));
  new DataView(aad.buffer).setUint32(0, chunkIndex >>> 0, false);
  return aad;
}

function toArrayBufferView(input: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);
  return copy;
}

/**
 * Derives an AES-256-GCM CryptoKey from a user password and salt via PBKDF2-SHA256.
 */
export async function deriveAesKey(
  password: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const cryptoApi = getCrypto();
  const encoder = new TextEncoder();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBufferView(salt),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Creates a fresh salt, derives the AES-256-GCM key, and produces an encrypted
 * password verifier so the receiver can validate the password before streaming begins.
 */
export async function createE2EEContext(password: string): Promise<{
  key: CryptoKey;
  handshake: E2EEHandshake;
}> {
  const cryptoApi = getCrypto();
  const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
  cryptoApi.getRandomValues(salt);

  const key = await deriveAesKey(password, salt, PBKDF2_ITERATIONS);

  const verifyIv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(verifyIv);

  const sentinelBytes = new TextEncoder().encode(VERIFIER_SENTINEL);
  const cipherBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv: verifyIv },
    key,
    sentinelBytes
  );

  return {
    key,
    handshake: {
      salt: bytesToBase64(salt),
      iterations: PBKDF2_ITERATIONS,
      verifyIv: bytesToBase64(verifyIv),
      verifier: bytesToBase64(new Uint8Array(cipherBuffer)),
    },
  };
}

/**
 * Derives the AES-256-GCM key from the receiver's entered password and validates
 * it against the sender's verifier. Returns null if the password is incorrect.
 */
export async function unlockE2EEContext(
  password: string,
  handshake: E2EEHandshake
): Promise<CryptoKey | null> {
  if (
    !handshake ||
    typeof handshake.salt !== 'string' ||
    typeof handshake.verifyIv !== 'string' ||
    typeof handshake.verifier !== 'string' ||
    typeof handshake.iterations !== 'number' ||
    handshake.iterations < 100_000 ||
    handshake.iterations > 1_000_000
  ) {
    return null;
  }

  try {
    const salt = base64ToBytes(handshake.salt);
    const verifyIv = base64ToBytes(handshake.verifyIv);
    const verifier = base64ToBytes(handshake.verifier);
    if (salt.byteLength !== SALT_BYTES || verifyIv.byteLength !== IV_BYTES) {
      return null;
    }

    const key = await deriveAesKey(password, salt, handshake.iterations);
    const plainBuffer = await getCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBufferView(verifyIv) },
      key,
      toArrayBufferView(verifier)
    );

    const decoded = new TextDecoder().decode(plainBuffer);
    return decoded === VERIFIER_SENTINEL ? key : null;
  } catch {
    return null;
  }
}

/**
 * Encrypts a single chunk with a fresh random 12-byte IV and chunk-index AAD.
 * Returns [12-byte IV][ciphertext + 16-byte GCM auth tag].
 */
export async function encryptChunk(
  key: CryptoKey,
  chunkIndex: number,
  plaintext: Uint8Array
): Promise<Uint8Array> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);

  const aad = buildChunkAad(chunkIndex);
  const cipherBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    toArrayBufferView(plaintext)
  );

  const cipherBytes = new Uint8Array(cipherBuffer);
  const packed = new Uint8Array(IV_BYTES + cipherBytes.byteLength);
  packed.set(iv, 0);
  packed.set(cipherBytes, IV_BYTES);
  return packed;
}

/**
 * Decrypts a single chunk encrypted by `encryptChunk` and verifies chunk-index AAD.
 */
export async function decryptChunk(
  key: CryptoKey,
  chunkIndex: number,
  encryptedPayload: Uint8Array
): Promise<Uint8Array> {
  if (encryptedPayload.byteLength < IV_BYTES + 16) {
    throw new Error('Encrypted chunk is truncated or corrupted.');
  }
  const iv = toArrayBufferView(encryptedPayload.subarray(0, IV_BYTES));
  const ciphertext = toArrayBufferView(encryptedPayload.subarray(IV_BYTES));
  const aad = buildChunkAad(chunkIndex);

  const plainBuffer = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    ciphertext
  );
  return new Uint8Array(plainBuffer);
}
