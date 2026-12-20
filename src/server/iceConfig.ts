/**
 * Zero-Storage Ephemeral ICE/TURN Server Resolver.
 *
 * Keeps all TURN credentials strictly server-side (process.env) and exposes
 * short-lived WebRTC ICE server lists via GET /api/ice for both Vercel Serverless
 * Functions and local/self-hosted Node.js servers.
 *
 * Supported providers (zero database, zero storage):
 * 1. Cloudflare Calls TURN (recommended for Vercel — 1,000 GB/month free):
 *    CLOUDFLARE_TURN_KEY_ID + CLOUDFLARE_TURN_API_TOKEN
 * 2. Metered.ca OpenRelay / TURN API:
 *    METERED_DOMAIN (subdomain only, e.g. "myapp") + METERED_API_KEY
 * 3. Self-hosted Coturn / static TURN:
 *    TURN_URLS (comma-separated turn:/turns: URLs) + TURN_USERNAME + TURN_CREDENTIAL
 */

export interface IceServerEntry {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export const DEFAULT_STUN_SERVERS: IceServerEntry[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  { urls: 'stun:stun2.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
];

const SAFE_TURN_URL_RE = /^turns?:[a-z0-9.-]+(?::\d{1,5})?(?:\?transport=(?:udp|tcp))?$/i;
const SAFE_SUBDOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const SAFE_CF_KEY_ID_RE = /^[a-z0-9_-]{8,128}$/i;

export function parseStaticTurnEnv(env: Record<string, string | undefined>): IceServerEntry[] {
  const rawUrls = env.TURN_URLS?.trim();
  const username = env.TURN_USERNAME?.trim();
  const credential = env.TURN_CREDENTIAL?.trim();

  if (!rawUrls) return [];

  const validUrls = rawUrls
    .split(',')
    .map((u) => u.trim())
    .filter((u) => SAFE_TURN_URL_RE.test(u));

  if (validUrls.length === 0) return [];

  const entry: IceServerEntry = { urls: validUrls.length === 1 ? validUrls[0] : validUrls };
  if (username) entry.username = username;
  if (credential) entry.credential = credential;
  return [entry];
}

export async function resolveIceServers(
  env: Record<string, string | undefined> = process.env,
  fetchFn: typeof fetch = globalThis.fetch
): Promise<{ iceServers: IceServerEntry[]; hasTurn: boolean }> {
  const servers: IceServerEntry[] = [...DEFAULT_STUN_SERVERS];
  let hasTurn = false;

  // 1. Cloudflare Calls TURN (short-lived ephemeral credentials, 1 hour TTL)
  const cfKeyId = env.CLOUDFLARE_TURN_KEY_ID?.trim();
  const cfToken = env.CLOUDFLARE_TURN_API_TOKEN?.trim();
  if (cfKeyId && cfToken && SAFE_CF_KEY_ID_RE.test(cfKeyId)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3_500);
      const res = await fetchFn(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(cfKeyId)}/credentials/generate-ice-servers`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${cfToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ ttl: 3600 }),
          signal: controller.signal,
        }
      );
      clearTimeout(timer);
      if (res.ok) {
        const data = (await res.json()) as { iceServers?: IceServerEntry | IceServerEntry[] };
        const list = Array.isArray(data.iceServers)
          ? data.iceServers
          : data.iceServers
            ? [data.iceServers]
            : [];
        for (const item of list) {
          if (item && item.urls) {
            servers.push(item);
            hasTurn = true;
          }
        }
      }
    } catch {
      // Non-fatal: fall through to other TURN sources or STUN defaults
    }
  }

  // 2. Metered.ca TURN API (strictly allowlisted *.metered.live host to prevent SSRF)
  const meteredDomain = env.METERED_DOMAIN?.trim();
  const meteredApiKey = env.METERED_API_KEY?.trim();
  if (!hasTurn && meteredDomain && meteredApiKey && SAFE_SUBDOMAIN_RE.test(meteredDomain)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3_500);
      const url = `https://${meteredDomain}.metered.live/api/v1/turn/credentials?apiKey=${encodeURIComponent(meteredApiKey)}`;
      const res = await fetchFn(url, { signal: controller.signal });
      clearTimeout(timer);
      if (res.ok) {
        const list = (await res.json()) as IceServerEntry[];
        if (Array.isArray(list)) {
          for (const item of list) {
            if (item && item.urls) {
              servers.push(item);
              if (
                (typeof item.urls === 'string' && /^turns?:/i.test(item.urls)) ||
                (Array.isArray(item.urls) && item.urls.some((u) => /^turns?:/i.test(u)))
              ) {
                hasTurn = true;
              }
            }
          }
        }
      }
    } catch {
      // Non-fatal fallback
    }
  }

  // 3. Static / Self-hosted Coturn env vars
  const staticTurn = parseStaticTurnEnv(env);
  if (staticTurn.length > 0) {
    servers.push(...staticTurn);
    hasTurn = true;
  }

  return { iceServers: servers, hasTurn };
}
