import test from 'node:test';
import assert from 'node:assert/strict';
import {
  codeToRoomHash,
  createPeerId,
  SENDER_PEER_PREFIX,
  RECEIVER_PEER_PREFIX,
} from './p2pSignal';

test('codeToRoomHash derives deterministic 20-char irreversible SHA-256 room hash', async () => {
  const h1 = await codeToRoomHash('123456789012');
  const h2 = await codeToRoomHash('123456789012');
  const h3 = await codeToRoomHash('123456789013');

  assert.equal(h1.length, 20);
  assert.match(h1, /^[0-9a-f]{20}$/);
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
  assert.equal(h1.includes('123456'), false);
});

test('createPeerId generates 20-char role-prefixed unique peer IDs', () => {
  const s1 = createPeerId('sender');
  const s2 = createPeerId('sender');
  const r1 = createPeerId('receiver');

  assert.equal(s1.length, 20);
  assert.equal(r1.length, 20);
  assert.equal(s1.startsWith(SENDER_PEER_PREFIX), true);
  assert.equal(r1.startsWith(RECEIVER_PEER_PREFIX), true);
  assert.notEqual(s1, s2);
});
