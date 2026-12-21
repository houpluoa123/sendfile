import { CODE_LENGTH, type E2EEHandshake, type SecretMetaPayload } from './protocol';

/**
 * SendFile E2EE v3 Cryptographic Core (Zero-Dependency Web Crypto API)
 *
 * Security Properties:
 * - Asymmetric Key Exchange: Ephemeral ECDH P-384 (CNSA / Suite-B 192-bit curve)
 *   for Perfect Forward Secrecy on EVERY transfer (passwordless and password-protected).
 * - Password Key Stretching: PBKDF2-HMAC-SHA-512, 600,000 iterations (OWASP strict standard)
 *   with 256-bit (32-byte) random salt.
 * - Full Transcript Binding: SHA-384 digest of the entire handshake transcript salted into
 *   HKDF-SHA-384, defending against MITM key-substitution and protocol downgrade attacks.
 * - Domain-Separated Subkeys: Distinct keys for mutual authentication (HMAC-SHA-384),
 *   metadata envelope encryption (AES-256-GCM), chunk encryption (AES-256-GCM), and a
 *   HKDF-derived 96-bit base IV XORed with a monotonic chunk counter (zero IV reuse risk).
 * - Anti-Truncation & Integrity: Rich chunk AAD binds (chunkIndex, totalChunks, isFinal,
 *   transcriptHash) plus an authenticated rolling SHA-384 plaintext integrity seal.
 * - Memory Zeroization: Intermediate secret buffers are actively wiped with .fill(0).
 */

export const PBKDF2_ITERATIONS = 600_000;
export const SALT_BYTES = 32;
export const IV_BYTES = 12;
export const E2EE_PROTOCOL_VERSION = 3;
const VERIFIER_SENTINEL = 'SENDFILE-E2EE-AES256GCM-V3';

function getCrypto(): Crypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable. Use HTTPS or localhost.');
  }
  return globalThis.crypto;
}

export function wipeBytes(buf: Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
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

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  if (typeof Buffer !== 'undefined') {
    const raw = Buffer.from(b64, 'base64');
    const out = new Uint8Array(new ArrayBuffer(raw.byteLength));
    out.set(raw);
    return out;
  }
  const binary = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toArrayBufferView(input: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);
  return copy;
}

/**
 * Constant-time byte array equality check to eliminate timing side-channels on MACs/digests.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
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
      if (buf[i] < 250) {
        digits.push(String(buf[i] % 10));
      }
    }
  }
  return digits.join('');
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
 * Generates a fresh 32-byte (256-bit) random Base64 challenge for transcript-bound mutual auth.
 */
export function generateAuthChallenge(): string {
  const buf = new Uint8Array(new ArrayBuffer(32));
  getCrypto().getRandomValues(buf);
  return bytesToBase64(buf);
}

/**
 * Derives 32 raw key bytes from a user password + salt via PBKDF2-HMAC-SHA-512 (600k iterations).
 */
export async function derivePasswordBits(
  password: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS,
  hash: 'SHA-256' | 'SHA-512' = 'SHA-512'
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoApi = getCrypto();
  const pwBytes = new TextEncoder().encode(password);
  try {
    const keyMaterial = await cryptoApi.subtle.importKey('raw', pwBytes, 'PBKDF2', false, [
      'deriveBits',
    ]);
    const bits = await cryptoApi.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: toArrayBufferView(salt),
        iterations,
        hash,
      },
      keyMaterial,
      256
    );
    return new Uint8Array(bits);
  } finally {
    wipeBytes(pwBytes);
  }
}

/**
 * Derives an AES-256-GCM CryptoKey from a user password and salt via PBKDF2.
 */
export async function deriveAesKey(
  password: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS,
  hash: 'SHA-256' | 'SHA-512' = 'SHA-512'
): Promise<CryptoKey> {
  const bits = await derivePasswordBits(password, salt, iterations, hash);
  try {
    return await getCrypto().subtle.importKey(
      'raw',
      bits,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    wipeBytes(bits);
  }
}

/**
 * Creates a fresh 32-byte salt, derives password bits via PBKDF2-SHA512 (600,000 iters),
 * and produces an encrypted verifier so the receiver gets instant feedback on wrong passwords.
 */
export async function createE2EEContext(password: string): Promise<{
  key: CryptoKey;
  passwordBits: Uint8Array<ArrayBuffer>;
  handshake: E2EEHandshake;
}> {
  const cryptoApi = getCrypto();
  const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
  cryptoApi.getRandomValues(salt);

  const passwordBits = await derivePasswordBits(password, salt, PBKDF2_ITERATIONS, 'SHA-512');
  const key = await cryptoApi.subtle.importKey(
    'raw',
    passwordBits,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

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
    passwordBits,
    handshake: {
      salt: bytesToBase64(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-512',
      verifyIv: bytesToBase64(verifyIv),
      verifier: bytesToBase64(new Uint8Array(cipherBuffer)),
    },
  };
}

/**
 * Validates the receiver's entered password against the sender's verifier and returns
 * the AES verifier key + raw 32-byte PBKDF2 password bits (or null if incorrect).
 */
export async function unlockE2EEContext(
  password: string,
  handshake: E2EEHandshake
): Promise<CryptoKey | null> {
  const unlocked = await unlockE2EEContextWithBits(password, handshake);
  if (!unlocked) return null;
  wipeBytes(unlocked.passwordBits);
  return unlocked.key;
}

export async function unlockE2EEContextWithBits(
  password: string,
  handshake: E2EEHandshake
): Promise<{ key: CryptoKey; passwordBits: Uint8Array<ArrayBuffer> } | null> {
  if (
    !handshake ||
    typeof handshake.salt !== 'string' ||
    typeof handshake.verifyIv !== 'string' ||
    typeof handshake.verifier !== 'string' ||
    typeof handshake.iterations !== 'number' ||
    handshake.iterations < 100_000 ||
    handshake.iterations > 2_000_000
  ) {
    return null;
  }

  const hashAlg: 'SHA-256' | 'SHA-512' = handshake.hash === 'SHA-256' ? 'SHA-256' : 'SHA-512';

  try {
    const salt = base64ToBytes(handshake.salt);
    const verifyIv = base64ToBytes(handshake.verifyIv);
    const verifier = base64ToBytes(handshake.verifier);
    if (
      (salt.byteLength !== SALT_BYTES && salt.byteLength !== 16) ||
      verifyIv.byteLength !== IV_BYTES
    ) {
      return null;
    }

    const passwordBits = await derivePasswordBits(password, salt, handshake.iterations, hashAlg);
    const key = await getCrypto().subtle.importKey(
      'raw',
      passwordBits,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const plainBuffer = await getCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv: verifyIv },
      key,
      verifier
    );

    const decoded = new TextDecoder().decode(plainBuffer);
    if (decoded !== VERIFIER_SENTINEL && decoded !== 'SENDFILE-E2EE-AES256GCM-V1') {
      wipeBytes(passwordBits);
      return null;
    }
    return { key, passwordBits };
  } catch {
    return null;
  }
}

/**
 * Generates an ephemeral ECDH P-384 keypair (192-bit security / CNSA Suite-B curve)
 * for Perfect Forward Secrecy on every transfer.
 */
export async function generateEcdhKeyPair(): Promise<{
  keyPair: CryptoKeyPair;
  publicKeyB64: string;
}> {
  const cryptoApi = getCrypto();
  const keyPair = await cryptoApi.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    ['deriveBits']
  );
  const rawPub = await cryptoApi.subtle.exportKey('raw', keyPair.publicKey);
  return {
    keyPair,
    publicKeyB64: bytesToBase64(new Uint8Array(rawPub)),
  };
}

export interface HandshakeTranscriptInput {
  code12: string;
  hasPassword: boolean;
  senderEcdhPub: string;
  receiverEcdhPub: string;
  authChallenge: string;
  passwordSalt?: string;
}

export interface SessionKeyBundle {
  chunkKey: CryptoKey;
  metaKey: CryptoKey;
  authKey: CryptoKey;
  baseIv: Uint8Array<ArrayBuffer>;
  transcriptHash: Uint8Array<ArrayBuffer>;
}

/**
 * Computes a domain-separated SHA-384 digest over the entire handshake transcript
 * so both sides cryptographically bind every handshake parameter into key derivation.
 */
export async function computeTranscriptHash(
  t: HandshakeTranscriptInput
): Promise<Uint8Array<ArrayBuffer>> {
  const canonical = JSON.stringify([
    'sendfile-e2ee-v3',
    t.code12,
    t.hasPassword ? 1 : 0,
    t.senderEcdhPub,
    t.receiverEcdhPub,
    t.authChallenge,
    t.passwordSalt ?? '',
  ]);
  const digest = await getCrypto().subtle.digest('SHA-384', new TextEncoder().encode(canonical));
  return new Uint8Array(digest);
}

/**
 * Derives the full E2EE v3 domain-separated key bundle from:
 * - Ephemeral ECDH P-384 shared secret (384 bits)
 * - Optional PBKDF2-SHA512 password key material (256 bits)
 * - Full SHA-384 handshake transcript hash as HKDF-SHA-384 salt
 */
export async function deriveSessionKeyBundle(
  ownPrivateKey: CryptoKey,
  peerPublicKeyB64: string,
  transcript: HandshakeTranscriptInput,
  passwordBits?: Uint8Array | null
): Promise<SessionKeyBundle> {
  const cryptoApi = getCrypto();
  const peerRaw = base64ToBytes(peerPublicKeyB64);
  // Uncompressed NIST P-384 raw public key is strictly 97 bytes (0x04 || 48B X || 48B Y)
  if (peerRaw.byteLength !== 97 || peerRaw[0] !== 0x04) {
    throw new Error('Invalid ephemeral ECDH P-384 public key.');
  }

  const peerPubKey = await cryptoApi.subtle.importKey(
    'raw',
    peerRaw,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    []
  );

  const ecdhBits = new Uint8Array(
    await cryptoApi.subtle.deriveBits({ name: 'ECDH', public: peerPubKey }, ownPrivateKey, 384)
  );

  const ikmLen = ecdhBits.byteLength + (passwordBits ? passwordBits.byteLength : 0);
  const ikm = new Uint8Array(new ArrayBuffer(ikmLen));
  ikm.set(ecdhBits, 0);
  if (passwordBits) {
    ikm.set(passwordBits, ecdhBits.byteLength);
  }
  wipeBytes(ecdhBits);

  try {
    const transcriptHash = await computeTranscriptHash(transcript);
    const hkdfBase = await cryptoApi.subtle.importKey('raw', ikm, 'HKDF', false, [
      'deriveKey',
      'deriveBits',
    ]);
    const enc = new TextEncoder();

    const [chunkKey, metaKey, authKey, baseIvBuf] = await Promise.all([
      cryptoApi.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-384',
          salt: transcriptHash,
          info: enc.encode('sendfile-v3-chunk-aes256gcm'),
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      ),
      cryptoApi.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-384',
          salt: transcriptHash,
          info: enc.encode('sendfile-v3-meta-aes256gcm'),
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      ),
      cryptoApi.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-384',
          salt: transcriptHash,
          info: enc.encode('sendfile-v3-mutual-hmac-sha384'),
        },
        hkdfBase,
        { name: 'HMAC', hash: 'SHA-384', length: 384 },
        false,
        ['sign', 'verify']
      ),
      cryptoApi.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-384',
          salt: transcriptHash,
          info: enc.encode('sendfile-v3-chunk-base-iv-96'),
        },
        hkdfBase,
        96
      ),
    ]);

    return {
      chunkKey,
      metaKey,
      authKey,
      baseIv: new Uint8Array(baseIvBuf),
      transcriptHash,
    };
  } finally {
    wipeBytes(ikm);
  }
}

/**
 * Computes a transcript-bound HMAC-SHA-384 authentication tag for mutual zero-knowledge proof.
 */
export async function createMutualProof(
  authKey: CryptoKey,
  roleLabel: 'receiver-auth' | 'sender-auth',
  transcriptHash: Uint8Array<ArrayBuffer>
): Promise<string> {
  const prefix = new TextEncoder().encode(`sendfile-v3:${roleLabel}:`);
  const data = new Uint8Array(new ArrayBuffer(prefix.byteLength + transcriptHash.byteLength));
  data.set(prefix, 0);
  data.set(transcriptHash, prefix.byteLength);
  const sig = await getCrypto().subtle.sign('HMAC', authKey, data);
  return bytesToBase64(new Uint8Array(sig));
}

/**
 * Verifies a transcript-bound HMAC-SHA-384 proof in constant time.
 */
export async function verifyMutualProof(
  authKey: CryptoKey,
  roleLabel: 'receiver-auth' | 'sender-auth',
  transcriptHash: Uint8Array<ArrayBuffer>,
  proofB64: string | undefined
): Promise<boolean> {
  if (!proofB64 || typeof proofB64 !== 'string' || proofB64.length > 256) return false;
  try {
    const provided = base64ToBytes(proofB64);
    if (provided.byteLength !== 48) return false; // SHA-384 HMAC is strictly 48 bytes
    const prefix = new TextEncoder().encode(`sendfile-v3:${roleLabel}:`);
    const data = new Uint8Array(new ArrayBuffer(prefix.byteLength + transcriptHash.byteLength));
    data.set(prefix, 0);
    data.set(transcriptHash, prefix.byteLength);
    const expected = new Uint8Array(await getCrypto().subtle.sign('HMAC', authKey, data));
    return constantTimeEqual(expected, provided);
  } catch {
    return false;
  }
}

/**
 * Encrypts sensitive file/text metadata (filename, size, mimeType, kind, totalChunks)
 * with the dedicated HKDF-derived `metaKey` bound to the handshake transcript AAD.
 */
export async function sealSecretMetadata(
  bundle: SessionKeyBundle,
  payload: SecretMetaPayload
): Promise<string> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);
  const plain = new TextEncoder().encode(JSON.stringify(payload));
  const ct = new Uint8Array(
    await cryptoApi.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: bundle.transcriptHash },
      bundle.metaKey,
      plain
    )
  );
  wipeBytes(plain);
  const packed = new Uint8Array(new ArrayBuffer(IV_BYTES + ct.byteLength));
  packed.set(iv, 0);
  packed.set(ct, IV_BYTES);
  return bytesToBase64(packed);
}

/**
 * Decrypts and validates the sealed metadata envelope against the handshake transcript AAD.
 */
export async function openSecretMetadata(
  bundle: SessionKeyBundle,
  sealedB64: string
): Promise<SecretMetaPayload> {
  const packed = base64ToBytes(sealedB64);
  if (packed.byteLength < IV_BYTES + 16) {
    throw new Error('Malformed encrypted metadata envelope.');
  }
  const iv = toArrayBufferView(packed.subarray(0, IV_BYTES));
  const ct = toArrayBufferView(packed.subarray(IV_BYTES));
  const plain = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: bundle.transcriptHash },
    bundle.metaKey,
    ct
  );
  const parsed = JSON.parse(new TextDecoder().decode(plain)) as SecretMetaPayload;
  if (
    !parsed ||
    (parsed.kind !== 'file' && parsed.kind !== 'text') ||
    typeof parsed.name !== 'string' ||
    typeof parsed.size !== 'number' ||
    typeof parsed.totalChunks !== 'number' ||
    typeof parsed.chunkSize !== 'number'
  ) {
    throw new Error('Invalid decrypted metadata payload.');
  }
  return parsed;
}

/**
 * Derives a guaranteed-unique 96-bit chunk IV by XORing the HKDF base IV with the
 * 64-bit monotonic chunk index counter (RFC 8446 / TLS 1.3 AEAD nonce construction).
 */
function buildDeterministicChunkIv(
  baseIv: Uint8Array<ArrayBuffer>,
  chunkIndex: number
): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  iv.set(baseIv, 0);
  const view = new DataView(iv.buffer);
  const hi = Math.floor(chunkIndex / 0x1_0000_0000) >>> 0;
  const lo = chunkIndex >>> 0;
  view.setUint32(4, view.getUint32(4, false) ^ hi, false);
  view.setUint32(8, view.getUint32(8, false) ^ lo, false);
  return iv;
}

/**
 * Builds rich Anti-Truncation AAD binding chunkIndex, totalChunks, isFinal flag,
 * and the 48-byte SHA-384 handshake transcript hash.
 */
function buildRichChunkAad(
  chunkIndex: number,
  totalChunks: number,
  isFinal: boolean,
  transcriptHash: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(new ArrayBuffer(9 + transcriptHash.byteLength));
  const view = new DataView(aad.buffer);
  view.setUint32(0, chunkIndex >>> 0, false);
  view.setUint32(4, totalChunks >>> 0, false);
  aad[8] = isFinal ? 1 : 0;
  aad.set(transcriptHash, 9);
  return aad;
}

/**
 * Encrypts a single chunk under E2EE v3 (TLS 1.3-style XOR counter IV + anti-truncation AAD).
 * Returns [ciphertext + 16-byte GCM tag] (no redundant IV bytes on wire -> smaller frames!).
 */
export async function encryptChunkV3(
  bundle: SessionKeyBundle,
  chunkIndex: number,
  totalChunks: number,
  plaintext: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const isFinal = chunkIndex === totalChunks - 1;
  const iv = buildDeterministicChunkIv(bundle.baseIv, chunkIndex);
  const aad = buildRichChunkAad(chunkIndex, totalChunks, isFinal, bundle.transcriptHash);
  const ct = await getCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    bundle.chunkKey,
    toArrayBufferView(plaintext)
  );
  return new Uint8Array(ct);
}

/**
 * Decrypts a single E2EE v3 chunk and verifies chunkIndex, totalChunks, isFinal, and transcript AAD.
 */
export async function decryptChunkV3(
  bundle: SessionKeyBundle,
  chunkIndex: number,
  totalChunks: number,
  ciphertext: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  if (ciphertext.byteLength < 16) {
    throw new Error('Encrypted chunk is truncated or corrupted.');
  }
  const isFinal = chunkIndex === totalChunks - 1;
  const iv = buildDeterministicChunkIv(bundle.baseIv, chunkIndex);
  const aad = buildRichChunkAad(chunkIndex, totalChunks, isFinal, bundle.transcriptHash);
  const pt = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    bundle.chunkKey,
    toArrayBufferView(ciphertext)
  );
  return new Uint8Array(pt);
}

/**
 * Streaming constant-memory SHA-384 rolling chain hash across all plaintext chunks:
 * H_0 = SHA-384("sendfile-integrity-v3" || transcriptHash)
 * H_i = SHA-384(H_{i-1} || uint32BE(chunkIndex) || chunkPlaintext)
 *
 * Detects any missing, duplicated, reordered, truncated, or corrupted byte across
 * arbitrarily large multi-GB files with O(1) RAM overhead.
 */
export class RollingIntegrityHasher {
  private state: Uint8Array<ArrayBuffer> | null = null;
  private readonly transcriptHash: Uint8Array<ArrayBuffer>;

  constructor(transcriptHash: Uint8Array<ArrayBuffer>) {
    this.transcriptHash = transcriptHash;
  }

  async update(chunkIndex: number, plaintext: Uint8Array): Promise<void> {
    const cryptoApi = getCrypto();
    if (!this.state) {
      const prefix = new TextEncoder().encode('sendfile-integrity-v3:');
      const initBuf = new Uint8Array(
        new ArrayBuffer(prefix.byteLength + this.transcriptHash.byteLength)
      );
      initBuf.set(prefix, 0);
      initBuf.set(this.transcriptHash, prefix.byteLength);
      this.state = new Uint8Array(await cryptoApi.subtle.digest('SHA-384', initBuf));
    }

    const combined = new Uint8Array(
      new ArrayBuffer(this.state.byteLength + 4 + plaintext.byteLength)
    );
    combined.set(this.state, 0);
    new DataView(combined.buffer).setUint32(this.state.byteLength, chunkIndex >>> 0, false);
    combined.set(plaintext, this.state.byteLength + 4);
    this.state = new Uint8Array(await cryptoApi.subtle.digest('SHA-384', combined));
  }

  async finalize(): Promise<Uint8Array<ArrayBuffer>> {
    if (!this.state) {
      const prefix = new TextEncoder().encode('sendfile-integrity-v3:empty:');
      const initBuf = new Uint8Array(
        new ArrayBuffer(prefix.byteLength + this.transcriptHash.byteLength)
      );
      initBuf.set(prefix, 0);
      initBuf.set(this.transcriptHash, prefix.byteLength);
      this.state = new Uint8Array(await getCrypto().subtle.digest('SHA-384', initBuf));
    }
    return this.state;
  }
}

/**
 * Encrypts the final rolling SHA-384 plaintext digest + totalChunks into an authenticated
 * AES-256-GCM EOF seal using `metaKey`.
 */
export async function sealIntegrityEof(
  bundle: SessionKeyBundle,
  digestBytes: Uint8Array<ArrayBuffer>,
  totalChunks: number,
  totalBytes: number
): Promise<string> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);
  const payload = new TextEncoder().encode(
    JSON.stringify({
      digest: bytesToBase64(digestBytes),
      totalChunks,
      totalBytes,
    })
  );
  const ct = new Uint8Array(
    await cryptoApi.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: bundle.transcriptHash },
      bundle.metaKey,
      payload
    )
  );
  const packed = new Uint8Array(new ArrayBuffer(IV_BYTES + ct.byteLength));
  packed.set(iv, 0);
  packed.set(ct, IV_BYTES);
  return bytesToBase64(packed);
}

/**
 * Decrypts and verifies the authenticated EOF integrity seal against the locally computed
 * rolling SHA-384 digest, chunk count, and byte length in constant time.
 */
export async function verifyIntegrityEof(
  bundle: SessionKeyBundle,
  sealB64: string | undefined,
  expectedDigest: Uint8Array<ArrayBuffer>,
  expectedChunks: number,
  expectedBytes: number
): Promise<boolean> {
  if (!sealB64 || typeof sealB64 !== 'string') return false;
  try {
    const packed = base64ToBytes(sealB64);
    if (packed.byteLength < IV_BYTES + 16) return false;
    const iv = toArrayBufferView(packed.subarray(0, IV_BYTES));
    const ct = toArrayBufferView(packed.subarray(IV_BYTES));
    const plain = await getCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: bundle.transcriptHash },
      bundle.metaKey,
      ct
    );
    const parsed = JSON.parse(new TextDecoder().decode(plain)) as {
      digest?: string;
      totalChunks?: number;
      totalBytes?: number;
    };
    if (
      typeof parsed.digest !== 'string' ||
      parsed.totalChunks !== expectedChunks ||
      parsed.totalBytes !== expectedBytes
    ) {
      return false;
    }
    const providedDigest = base64ToBytes(parsed.digest);
    return constantTimeEqual(providedDigest, expectedDigest);
  } catch {
    return false;
  }
}

// ---------- Legacy Helpers (Preserved for direct unit-test compatibility) ----------

function buildLegacyChunkAad(chunkIndex: number): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(new ArrayBuffer(4));
  new DataView(aad.buffer).setUint32(0, chunkIndex >>> 0, false);
  return aad;
}

export async function encryptChunk(
  key: CryptoKey,
  chunkIndex: number,
  plaintext: Uint8Array
): Promise<Uint8Array> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);

  const aad = buildLegacyChunkAad(chunkIndex);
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
  const aad = buildLegacyChunkAad(chunkIndex);

  const plainBuffer = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    ciphertext
  );
  return new Uint8Array(plainBuffer);
}
