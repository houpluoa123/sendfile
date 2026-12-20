import http from 'http';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { ZeroStorageRelayHub } from './src/server/relayHub';
import { resolveIceServers } from './src/server/iceConfig';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const IS_PROD = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Health endpoint for deployment probes (no sensitive data)
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', zeroStorage: true });
  });

  // Ephemeral ICE/TURN server resolver (keeps TURN API tokens strictly on server)
  app.get('/api/ice', async (_req, res) => {
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    const result = await resolveIceServers(process.env);
    res.json(result);
  });

  const httpServer = http.createServer(app);

  // Attach Zero-Storage RAM WebSocket Relay on /ws
  const relayHub = new ZeroStorageRelayHub(httpServer, {
    wsPath: '/ws',
    waitingTimeoutMs: 10 * 60 * 1000,
    transferIdleTimeoutMs: 2 * 60 * 1000,
    maxSessions: 5_000,
    maxRegistrationsPerMinute: 40,
    maxJoinsPerMinute: 60,
  });

  if (!IS_PROD) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir, { index: false }));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  const shutdown = async () => {
    await relayHub.close();
    httpServer.close(() => process.exit(0));
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  httpServer.listen(PORT, HOST, () => {
    console.log(`SendFile Zero-Storage Relay listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SendFile server:', err);
  process.exit(1);
});
