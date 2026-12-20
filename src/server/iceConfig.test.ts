import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_STUN_SERVERS,
  parseStaticTurnEnv,
  resolveIceServers,
} from './iceConfig';

test('parseStaticTurnEnv parses valid TURN/TURNS URLs and ignores invalid schemes', () => {
  const entries = parseStaticTurnEnv({
    TURN_URLS: 'turn:turn.example.com:3478?transport=udp, turns:turn.example.com:443?transport=tcp, http://evil.invalid',
    TURN_USERNAME: 'user1',
    TURN_CREDENTIAL: 'pass1',
  });

  assert.equal(entries.length, 1);
  assert.deepEqual(entries[0].urls, [
    'turn:turn.example.com:3478?transport=udp',
    'turns:turn.example.com:443?transport=tcp',
  ]);
  assert.equal(entries[0].username, 'user1');
  assert.equal(entries[0].credential, 'pass1');
});

test('resolveIceServers returns STUN defaults cleanly when no TURN env vars are configured', async () => {
  const res = await resolveIceServers({});
  assert.equal(res.hasTurn, false);
  assert.equal(res.iceServers.length, DEFAULT_STUN_SERVERS.length);
});

test('resolveIceServers fetches ephemeral Cloudflare Calls TURN credentials via allowlisted host', async () => {
  let calledUrl = '';
  const mockFetch = (async (input: string | URL | Request) => {
    calledUrl = String(input);
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: ['turn:turn.cloudflare.com:3478?transport=udp', 'turns:turn.cloudflare.com:5349?transport=tcp'],
          username: 'ephemeral-user',
          credential: 'ephemeral-cred',
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  const res = await resolveIceServers(
    {
      CLOUDFLARE_TURN_KEY_ID: 'cf_key_12345678',
      CLOUDFLARE_TURN_API_TOKEN: 'secret-token',
    },
    mockFetch
  );

  assert.equal(
    calledUrl,
    'https://rtc.live.cloudflare.com/v1/turn/keys/cf_key_12345678/credentials/generate-ice-servers'
  );
  assert.equal(res.hasTurn, true);
  assert.equal(res.iceServers.length, DEFAULT_STUN_SERVERS.length + 1);
});

test('resolveIceServers blocks unsafe METERED_DOMAIN values against SSRF', async () => {
  let fetched = false;
  const mockFetch = (async () => {
    fetched = true;
    return new Response('[]', { status: 200 });
  }) as typeof fetch;

  const res = await resolveIceServers(
    {
      METERED_DOMAIN: '169.254.169.254/latest#',
      METERED_API_KEY: 'abc',
    },
    mockFetch
  );

  assert.equal(fetched, false);
  assert.equal(res.hasTurn, false);
});
