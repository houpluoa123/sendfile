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

const STRONG_PW_ALPHABET =
  'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_';

/**
 * Generates an unbiased, high-entropy password (~96 bits at 16 chars)
 * using crypto.getRandomValues with rejection sampling.
 */
export function generateStrongPassword(length = 16): string {
  const cryptoApi = getCrypto();
  const maxUnbiased = Math.floor(256 / STRONG_PW_ALPHABET.length) * STRONG_PW_ALPHABET.length;
  const out: string[] = [];
  const buf = new Uint8Array(32);

  while (out.length < length) {
    cryptoApi.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i++) {
      if (buf[i] < maxUnbiased) {
        out.push(STRONG_PW_ALPHABET[buf[i] % STRONG_PW_ALPHABET.length]);
      }
    }
  }
  return out.join('');
}

/**
 * Generates a fresh 16-byte random Base64 authentication challenge for sender-side proof verification.
 */
export function generateAuthChallenge(): string {
  const buf = new Uint8Array(new ArrayBuffer(16));
  getCrypto().getRandomValues(buf);
  return bytesToBase64(buf);
}

/**
 * Generates an ephemeral ECDH P-256 keypair for Perfect Forward Secrecy on every transfer.
 */
export async function generateEcdhKeyPair(): Promise<{
  keyPair: CryptoKeyPair;
  publicKeyB64: string;
}> {
  const cryptoApi = getCrypto();
  const keyPair = await cryptoApi.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const rawPub = await cryptoApi.subtle.exportKey('raw', keyPair.publicKey);
  return {
    keyPair,
    publicKeyB64: bytesToBase64(new Uint8Array(rawPub)),
  };
}

/**
 * Derives 32 raw key bytes from a user password + salt via PBKDF2-SHA256 so they
 * can be cryptographically combined with ephemeral ECDH bits via HKDF-SHA256.
 */
export async function derivePasswordBits(
  password: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoApi = getCrypto();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toArrayBufferView(salt),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return new Uint8Array(bits);
}

/**
 * Derives a forward-secret AES-256-GCM session key via ECDH P-256 + HKDF-SHA256.
 * When `passwordBits` is provided, both the ephemeral ECDH shared secret and the
 * PBKDF2-stretched user password are mixed into HKDF, defending against both
 * active signaling MITM and future password compromise.
 */
export async function deriveSessionAesKey(
  ownPrivateKey: CryptoKey,
  peerPublicKeyB64: string,
  code12: string,
  passwordBits?: Uint8Array | null
): Promise<CryptoKey> {
  const cryptoApi = getCrypto();
  const peerRaw = base64ToBytes(peerPublicKeyB64);
  if (peerRaw.byteLength !== 65 || peerRaw[0] !== 0x04) {
    throw new Error('Invalid ephemeral ECDH P-256 public key.');
  }

  const peerPubKey = await cryptoApi.subtle.importKey(
    'raw',
    toArrayBufferView(peerRaw),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const ecdhBits = new Uint8Array(
    await cryptoApi.subtle.deriveBits(
      { name: 'ECDH', public: peerPubKey },
      ownPrivateKey,
      256
    )
  );

  const ikmLen = ecdhBits.byteLength + (passwordBits ? passwordBits.byteLength : 0);
  const ikm = new Uint8Array(new ArrayBuffer(ikmLen));
  ikm.set(ecdhBits, 0);
  if (passwordBits) {
    ikm.set(passwordBits, ecdhBits.byteLength);
  }

  const hkdfBase = await cryptoApi.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  const salt = new TextEncoder().encode(`sendfile-hkdf-v2:${code12}`);
  const info = new TextEncoder().encode('sendfile-chunk-aes256gcm-v2');

  return cryptoApi.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const AUTH_PROOF_PREFIX = 'SENDFILE-AUTH-PROOF-V2:';

/**
 * Creates an authenticated AES-256-GCM proof over the sender's random challenge
 * so the sender verifies password possession before streaming any file chunks.
 */
export async function createAuthProof(
  sessionKey: CryptoKey,
  challengeB64: string
): Promise<string> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);
  const pt = new TextEncoder().encode(`${AUTH_PROOF_PREFIX}${challengeB64}`);
  const ct = new Uint8Array(
    await cryptoApi.subtle.encrypt({ name: 'AES-GCM', iv }, sessionKey, pt)
  );
  const packed = new Uint8Array(IV_BYTES + ct.byteLength);
  packed.set(iv, 0);
  packed.set(ct, IV_BYTES);
  return bytesToBase64(packed);
}

/**
 * Verifies the receiver's zero-knowledge proof against the sender's random challenge.
 */
export async function verifyAuthProof(
  sessionKey: CryptoKey,
  challengeB64: string,
  proofB64: string | undefined
): Promise<boolean> {
  if (!proofB64 || typeof proofB64 !== 'string' || proofB64.length > 512) return false;
  try {
    const packed = base64ToBytes(proofB64);
    if (packed.byteLength < IV_BYTES + 16) return false;
    const iv = toArrayBufferView(packed.subarray(0, IV_BYTES));
    const ct = toArrayBufferView(packed.subarray(IV_BYTES));
    const plain = await getCrypto().subtle.decrypt({ name: 'AES-GCM', iv }, sessionKey, ct);
    return new TextDecoder().decode(plain) === `${AUTH_PROOF_PREFIX}${challengeB64}`;
  } catch {
    return false;
  }
}

