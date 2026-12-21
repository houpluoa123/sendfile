import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PBKDF2_ITERATIONS,
  RollingIntegrityHasher,
  base64ToBytes,
  computeTranscriptHash,
  constantTimeEqual,
  createE2EEContext,
  createMutualProof,
  decryptChunk,
  decryptChunkV3,
  derivePasswordBits,
  deriveSessionKeyBundle,
  encryptChunk,
  encryptChunkV3,
  generateAuthChallenge,
  generateCode12,
  generateEcdhKeyPair,
  generateStrongPassword,
  openSecretMetadata,
  sealIntegrityEof,
  sealSecretMetadata,
  unlockE2EEContext,
  unlockE2EEContextWithBits,
  verifyIntegrityEof,
  verifyMutualProof,
  wipeBytes,
} from './crypto';
import {
  formatCode12,
  parseCode12,
  isValidCode12,
  sanitizeFilename,
  packChunkFrame,
  unpackChunkFrame,
  formatBytes,
  formatSpeed,
  type SecretMetaPayload,
} from './protocol';

test('generateCode12 produces valid, non-repeating 12-digit numeric codes', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 50; i++) {
    const code = generateCode12();
    assert.match(code, /^\d{12}$/);
    assert.equal(isValidCode12(code), true);
    seen.add(code);
  }
  assert.equal(seen.size, 50);
});

test('code formatting and filename sanitization handle edge cases safely', () => {
  assert.equal(formatCode12('123456789012'), '1234-5678-9012');
  assert.equal(parseCode12('1234-5678-9012-9999'), '123456789012');
  assert.equal(isValidCode12('12345678901'), false);
  assert.equal(sanitizeFilename('../../etc/passwd'), '_.._etc_passwd');
  assert.equal(sanitizeFilename('...'), 'download.bin');
  assert.equal(formatBytes(65536), '64.00 KB');
  assert.equal(formatSpeed(2 * 1024 * 1024), '2.00 MB/s');
});

test('PBKDF2-SHA-512 (600k) + AES-256-GCM verifier unlocks on right password and rejects wrong password', async () => {
  const { key: senderKey, passwordBits, handshake } = await createE2EEContext('s3cr3t-passphrase!');
  assert.equal(handshake.iterations, PBKDF2_ITERATIONS);
  assert.equal(handshake.iterations, 600_000);
  assert.equal(handshake.hash, 'SHA-512');
  assert.equal(base64ToBytes(handshake.salt).byteLength, 32);

  const wrongKey = await unlockE2EEContext('wrong-passphrase', handshake);
  assert.equal(wrongKey, null);

  const unlocked = await unlockE2EEContextWithBits('s3cr3t-passphrase!', handshake);
  assert.ok(unlocked !== null);
  assert.equal(constantTimeEqual(passwordBits, unlocked.passwordBits), true);

  const original = new Uint8Array(64 * 1024);
  for (let i = 0; i < original.length; i++) original[i] = i & 0xff;

  const encrypted = await encryptChunk(senderKey, 7, original);
  assert.equal(encrypted.byteLength, 12 + original.byteLength + 16);

  const decrypted = await decryptChunk(unlocked.key, 7, encrypted);
  assert.deepEqual(decrypted, original);

  wipeBytes(passwordBits);
  wipeBytes(unlocked.passwordBits);
  assert.equal(passwordBits.every((b) => b === 0), true);
});

test('AES-GCM AAD blocks chunk reordering and ciphertext tampering', async () => {
  const { key, passwordBits } = await createE2EEContext('integrity-key');
  wipeBytes(passwordBits);
  const payload = new TextEncoder().encode('Confidential payload chunk');
  const encrypted = await encryptChunk(key, 3, payload);

  // Wrong chunk index must fail AAD authentication
  await assert.rejects(() => decryptChunk(key, 4, encrypted));

  // Mutating 1 byte of ciphertext must fail GCM authentication tag
  const tampered = encrypted.slice();
  tampered[tampered.length - 1] ^= 0x01;
  await assert.rejects(() => decryptChunk(key, 3, tampered));
});

test('packChunkFrame and unpackChunkFrame preserve chunk index and payload', () => {
  const payload = new Uint8Array([10, 20, 30, 40, 50]);
  const packed = packChunkFrame(42, payload);
  const unpacked = unpackChunkFrame(packed);
  assert.equal(unpacked.chunkIndex, 42);
  assert.deepEqual(unpacked.payload, payload);
});

test('E2EE v3: ECDH P-384 + PBKDF2-SHA512 + HKDF-SHA384 mutual auth, sealed metadata, anti-truncation chunks, and rolling SHA-384 EOF seal', async () => {
  const senderEcdh = await generateEcdhKeyPair();
  const receiverEcdh = await generateEcdhKeyPair();
  // NIST P-384 uncompressed raw public key is strictly 97 bytes (0x04 || 48B X || 48B Y)
  assert.equal(base64ToBytes(senderEcdh.publicKeyB64).byteLength, 97);
  assert.equal(base64ToBytes(receiverEcdh.publicKeyB64).byteLength, 97);

  const code12 = '987654321098';
  const authChallenge = generateAuthChallenge();
  const { handshake, passwordBits: senderPwBits } = await createE2EEContext('SensitiveDoc!2026');
  const salt = base64ToBytes(handshake.salt);
  const receiverPwBits = await derivePasswordBits('SensitiveDoc!2026', salt, handshake.iterations, 'SHA-512');
  const wrongPwBits = await derivePasswordBits('WrongPass!2026', salt, handshake.iterations, 'SHA-512');

  const transcript = {
    code12,
    hasPassword: true,
    senderEcdhPub: senderEcdh.publicKeyB64,
    receiverEcdhPub: receiverEcdh.publicKeyB64,
    authChallenge,
    passwordSalt: handshake.salt,
  };

  const senderBundle = await deriveSessionKeyBundle(
    senderEcdh.keyPair.privateKey,
    receiverEcdh.publicKeyB64,
    transcript,
    senderPwBits
  );
  const receiverBundle = await deriveSessionKeyBundle(
    receiverEcdh.keyPair.privateKey,
    senderEcdh.publicKeyB64,
    transcript,
    receiverPwBits
  );
  const wrongPwBundle = await deriveSessionKeyBundle(
    receiverEcdh.keyPair.privateKey,
    senderEcdh.publicKeyB64,
    transcript,
    wrongPwBits
  );
  const mitmTranscriptBundle = await deriveSessionKeyBundle(
    receiverEcdh.keyPair.privateKey,
    senderEcdh.publicKeyB64,
    { ...transcript, code12: '111122223333' },
    receiverPwBits
  );

  assert.equal(constantTimeEqual(senderBundle.transcriptHash, receiverBundle.transcriptHash), true);
  assert.equal(constantTimeEqual(senderBundle.baseIv, receiverBundle.baseIv), true);

  // 1. Mutual HMAC-SHA-384 proofs (blocks wrong password, role confusion, and transcript MITM)
  const rxProof = await createMutualProof(receiverBundle.authKey, 'receiver-auth', receiverBundle.transcriptHash);
  const wrongRxProof = await createMutualProof(wrongPwBundle.authKey, 'receiver-auth', wrongPwBundle.transcriptHash);
  const mitmRxProof = await createMutualProof(mitmTranscriptBundle.authKey, 'receiver-auth', mitmTranscriptBundle.transcriptHash);

  assert.equal(await verifyMutualProof(senderBundle.authKey, 'receiver-auth', senderBundle.transcriptHash, rxProof), true);
  assert.equal(await verifyMutualProof(senderBundle.authKey, 'sender-auth', senderBundle.transcriptHash, rxProof), false);
  assert.equal(await verifyMutualProof(senderBundle.authKey, 'receiver-auth', senderBundle.transcriptHash, wrongRxProof), false);
  assert.equal(await verifyMutualProof(senderBundle.authKey, 'receiver-auth', senderBundle.transcriptHash, mitmRxProof), false);

  const txProof = await createMutualProof(senderBundle.authKey, 'sender-auth', senderBundle.transcriptHash);
  assert.equal(await verifyMutualProof(receiverBundle.authKey, 'sender-auth', receiverBundle.transcriptHash, txProof), true);

  // 2. Zero-metadata-leakage envelope (meta_sealed)
  const secretMeta: SecretMetaPayload = {
    kind: 'file',
    name: 'classified-audit-2026.pdf',
    size: 131_072,
    mimeType: 'application/pdf',
    totalChunks: 2,
    chunkSize: 65_536,
  };
  const sealedMeta = await sealSecretMetadata(senderBundle, secretMeta);
  assert.equal(sealedMeta.includes('classified-audit-2026.pdf'), false);
  const openedMeta = await openSecretMetadata(receiverBundle, sealedMeta);
  assert.deepEqual(openedMeta, secretMeta);
  await assert.rejects(() => openSecretMetadata(wrongPwBundle, sealedMeta));
  await assert.rejects(() => openSecretMetadata(mitmTranscriptBundle, sealedMeta));

  // 3. Deterministic XOR counter IV + Anti-Truncation AAD chunks + Rolling SHA-384 EOF integrity seal
  const chunk0 = new TextEncoder().encode('First chunk of forward-secret payload');
  const chunk1 = new TextEncoder().encode('Final chunk of forward-secret payload');
  const ct0 = await encryptChunkV3(senderBundle, 0, 2, chunk0);
  const ct1 = await encryptChunkV3(senderBundle, 1, 2, chunk1);

  // Overhead is strictly 16 bytes (GCM tag only, no redundant 12-byte IV on wire)
  assert.equal(ct0.byteLength, chunk0.byteLength + 16);

  const pt0 = await decryptChunkV3(receiverBundle, 0, 2, ct0);
  const pt1 = await decryptChunkV3(receiverBundle, 1, 2, ct1);
  assert.deepEqual(pt0, chunk0);
  assert.deepEqual(pt1, chunk1);

  // Anti-truncation & reordering defenses
  await assert.rejects(() => decryptChunkV3(receiverBundle, 0, 1, ct0)); // Attacker claims totalChunks=1
  await assert.rejects(() => decryptChunkV3(receiverBundle, 1, 2, ct0)); // Reordered chunk
  const flipped = ct1.slice();
  flipped[0] ^= 0xff;
  await assert.rejects(() => decryptChunkV3(receiverBundle, 1, 2, flipped));

  // Rolling SHA-384 integrity seal across stream
  const senderHasher = new RollingIntegrityHasher(senderBundle.transcriptHash);
  await senderHasher.update(0, chunk0);
  await senderHasher.update(1, chunk1);
  const senderDigest = await senderHasher.finalize();
  const totalBytes = chunk0.byteLength + chunk1.byteLength;
  const eofSeal = await sealIntegrityEof(senderBundle, senderDigest, 2, totalBytes);

  const receiverHasher = new RollingIntegrityHasher(receiverBundle.transcriptHash);
  await receiverHasher.update(0, pt0);
  await receiverHasher.update(1, pt1);
  const receiverDigest = await receiverHasher.finalize();

  assert.equal(await verifyIntegrityEof(receiverBundle, eofSeal, receiverDigest, 2, totalBytes), true);
  assert.equal(await verifyIntegrityEof(receiverBundle, eofSeal, receiverDigest, 1, totalBytes), false);
  assert.equal(await verifyIntegrityEof(receiverBundle, eofSeal, receiverDigest, 2, totalBytes - 1), false);

  const tamperedDigest = receiverDigest.slice();
  tamperedDigest[0] ^= 0x01;
  assert.equal(await verifyIntegrityEof(receiverBundle, eofSeal, tamperedDigest, 2, totalBytes), false);

  // Passwordless E2EE v3 mode still works seamlessly with ECDH P-384 + transcript hash
  const plainTranscript = {
    code12,
    hasPassword: false,
    senderEcdhPub: senderEcdh.publicKeyB64,
    receiverEcdhPub: receiverEcdh.publicKeyB64,
    authChallenge,
  };
  const h1 = await computeTranscriptHash(plainTranscript);
  const h2 = await computeTranscriptHash({ ...plainTranscript, hasPassword: true });
  assert.equal(constantTimeEqual(h1, h2), false);

  const plainSender = await deriveSessionKeyBundle(
    senderEcdh.keyPair.privateKey,
    receiverEcdh.publicKeyB64,
    plainTranscript,
    null
  );
  const plainReceiver = await deriveSessionKeyBundle(
    receiverEcdh.keyPair.privateKey,
    senderEcdh.publicKeyB64,
    plainTranscript,
    null
  );
  const plainCt = await encryptChunkV3(plainSender, 0, 1, chunk0);
  const plainPt = await decryptChunkV3(plainReceiver, 0, 1, plainCt);
  assert.deepEqual(plainPt, chunk0);

  wipeBytes(senderPwBits);
  wipeBytes(receiverPwBits);
  wipeBytes(wrongPwBits);
});

test('generateStrongPassword generates high-entropy unique passwords', () => {
  const p1 = generateStrongPassword(16);
  const p2 = generateStrongPassword(16);
  assert.equal(p1.length, 16);
  assert.equal(p2.length, 16);
  assert.notEqual(p1, p2);
});
