import { resolveIceServers } from '../src/server/iceConfig';

interface VercelRequestLike {
  method?: string;
}

interface VercelResponseLike {
  setHeader: (name: string, value: string) => void;
  status: (code: number) => { json: (body: unknown) => void };
}

/**
 * Vercel Serverless Function: GET /api/ice
 * Returns STUN + optional short-lived ephemeral TURN credentials without exposing
 * provider API tokens to the browser. Zero database, zero storage.
 */
export default async function handler(req: VercelRequestLike, res: VercelResponseLike) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method && req.method !== 'GET') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const result = await resolveIceServers(process.env);
  res.status(200).json(result);
}
