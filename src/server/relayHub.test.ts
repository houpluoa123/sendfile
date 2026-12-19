import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import WebSocket from 'ws';
import { ZeroStorageRelayHub } from './relayHub';
import { CHUNK_SIZE, packChunkFrame, unpackChunkFrame, type ServerMessage } from '../lib/protocol';

function createTestServer() {
  const server = http.createServer();
  const hub = new ZeroStorageRelayHub(server, {
    wsPath: '/ws',
    waitingTimeoutMs: 5_000,
    transferIdleTimeoutMs: 5_000,
    sweepIntervalMs: 60_000,
  });

  return new Promise<{ server: http.Server; hub: ZeroStorageRelayHub; url: string }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      resolve({ server, hub, url: `ws://127.0.0.1:${addr.port}/ws` });
    });
  });
}

function nextMessage(ws: WebSocket): Promise<{ isBinary: boolean; data: Buffer | ServerMessage }> {
  return new Promise((resolve, reject) => {
    const onMsg = (data: WebSocket.RawData, isBinary: boolean) => {
      cleanup();
      if (isBinary) {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer);
        resolve({ isBinary: true, data: buf });
      } else {
        resolve({ isBinary: false, data: JSON.parse(data.toString('utf8')) as ServerMessage });
      }
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      ws.off('message', onMsg);
      ws.off('error', onErr);
    };
    ws.on('message', onMsg);
    ws.on('error', onErr);
  });
}

function openWs(url: string): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
}

test('ZeroStorageRelayHub streams 64KB chunks end-to-end and purges RAM immediately after completion', async () => {
  const { server, hub, url } = await createTestServer();
  try {
    const sender = await openWs(url);
    const code = '123456789012';
    const chunk0 = Buffer.alloc(CHUNK_SIZE, 0xab);
    const chunk1 = Buffer.from('final tail bytes');

    sender.send(
      JSON.stringify({
        type: 'register',
        code,
        hasPassword: false,
        meta: {
          kind: 'file',
          name: 'sample.bin',
          size: chunk0.length + chunk1.length,
          mimeType: 'application/octet-stream',
          totalChunks: 2,
          chunkSize: CHUNK_SIZE,
        },
      })
    );

    const regMsg = await nextMessage(sender);
    assert.equal(regMsg.isBinary, false);
    assert.equal((regMsg.data as ServerMessage).type, 'registered');
    assert.equal(hub.getActiveSessionCount(), 1);

    // Duplicate registration with same 12-digit code must trigger collision
    const dupSender = await openWs(url);
    dupSender.send(
      JSON.stringify({
        type: 'register',
        code,
        hasPassword: false,
        meta: {
          kind: 'text',
          name: 'note.txt',
          size: 5,
          mimeType: 'text/plain',
          totalChunks: 1,
          chunkSize: CHUNK_SIZE,
        },
      })
    );
    const colMsg = await nextMessage(dupSender);
    assert.equal((colMsg.data as ServerMessage).type, 'code_collision');
    dupSender.close();

    // Receiver joins
    const receiver = await openWs(url);
    const senderJoinPromise = nextMessage(sender);
    const receiverInfoPromise = nextMessage(receiver);
    receiver.send(JSON.stringify({ type: 'join', code }));

    const [senderJoin, receiverInfo] = await Promise.all([senderJoinPromise, receiverInfoPromise]);
    assert.equal((senderJoin.data as ServerMessage).type, 'peer_joined');
    assert.equal((receiverInfo.data as ServerMessage).type, 'session_info');

    // Second receiver attempting to join must be rejected with SESSION_BUSY
    const intruder = await openWs(url);
    intruder.send(JSON.stringify({ type: 'join', code }));
    const busyMsg = await nextMessage(intruder);
    assert.equal((busyMsg.data as ServerMessage).type, 'error');
    assert.equal((busyMsg.data as Extract<ServerMessage, { type: 'error' }>).code, 'SESSION_BUSY');
    intruder.close();

    // Receiver signals ready -> sender streams 2 binary chunks -> eof -> complete_ack
    const senderReadyPromise = nextMessage(sender);
    receiver.send(JSON.stringify({ type: 'ready' }));
    assert.equal(((await senderReadyPromise).data as ServerMessage).type, 'ready');

    const recvChunk0Promise = nextMessage(receiver);
    sender.send(packChunkFrame(0, chunk0));
    const recv0 = await recvChunk0Promise;
    assert.equal(recv0.isBinary, true);
    const unpacked0 = unpackChunkFrame(recv0.data as Buffer);
    assert.equal(unpacked0.chunkIndex, 0);
    assert.deepEqual(Buffer.from(unpacked0.payload), chunk0);

    const recvChunk1Promise = nextMessage(receiver);
    sender.send(packChunkFrame(1, chunk1));
    const recv1 = await recvChunk1Promise;
    const unpacked1 = unpackChunkFrame(recv1.data as Buffer);
    assert.equal(unpacked1.chunkIndex, 1);
    assert.deepEqual(Buffer.from(unpacked1.payload), chunk1);

    const eofPromise = nextMessage(receiver);
    sender.send(JSON.stringify({ type: 'eof' }));
    assert.equal(((await eofPromise).data as ServerMessage).type, 'eof');

    const completePromise = nextMessage(sender);
    receiver.send(JSON.stringify({ type: 'complete_ack' }));
    assert.equal(((await completePromise).data as ServerMessage).type, 'complete_ack');

    // Session must be purged from RAM immediately
    assert.equal(hub.getActiveSessionCount(), 0);
    assert.equal(hub.hasSession(code), false);

    sender.close();
    receiver.close();
  } finally {
    await hub.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('ZeroStorageRelayHub purges session immediately when sender disconnects mid-wait', async () => {
  const { server, hub, url } = await createTestServer();
  try {
    const sender = await openWs(url);
    const code = '999988887777';
    sender.send(
      JSON.stringify({
        type: 'register',
        code,
        hasPassword: false,
        meta: {
          kind: 'text',
          name: 'message.txt',
          size: 12,
          mimeType: 'text/plain',
          totalChunks: 1,
          chunkSize: CHUNK_SIZE,
        },
      })
    );
    await nextMessage(sender);
    assert.equal(hub.getActiveSessionCount(), 1);

    sender.close();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(hub.getActiveSessionCount(), 0);
  } finally {
    await hub.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
