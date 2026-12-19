import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateCode12,
  createE2EEContext,
  unlockE2EEContext,
  encryptChunk,
  decryptChunk,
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

test('AES-256-GCM + PBKDF2 round-trip succeeds with correct password and fails on wrong password', async () => {
  const { key: senderKey, handshake } = await createE2EEContext('s3cr3t-passphrase!');

  const wrongKey = await unlockE2EEContext('wrong-passphrase', handshake);
  assert.equal(wrongKey, null);

  const receiverKey = await unlockE2EEContext('s3cr3t-passphrase!', handshake);
  assert.ok(receiverKey !== null);

  const original = new Uint8Array(64 * 1024);
  for (let i = 0; i < original.length; i++) original[i] = i & 0xff;

  const encrypted = await encryptChunk(senderKey, 7, original);
  assert.equal(encrypted.byteLength, 12 + original.byteLength + 16);

  const decrypted = await decryptChunk(receiverKey, 7, encrypted);
  assert.deepEqual(decrypted, original);
});

test('AES-GCM AAD blocks chunk reordering and ciphertext tampering', async () => {
  const { key } = await createE2EEContext('integrity-key');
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
