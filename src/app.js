import express from 'express';
import cors from 'cors';
import env from './config/env.js';
import health from './core/health.js';
import { initRedis, shutdownRedis } from './core/redisManager.js';
import { initPostgres, shutdownPostgres } from './core/pgManager.js';
import { SocketClient } from './core/socket/manager.js';
import { MESSAGE_TYPES } from './core/socket/protocol.js';
import logger from './utils/logger.js';
import auth from './routes/auth.routes.js';
import avatarRoutes from './routes/avatar.routes.js';
import { createProfessionalsRouter } from './modules/professionals/routes.js';
import { createAdminRouter } from './modules/admin/routes.js';
import { createOAuthRouter } from './modules/oauth/routes.js';
import { getGoogleProviderReadiness } from './modules/oauth/config.js';
import { createSeekersRouter } from './modules/seekers/routes.js';
import { createTalkNowRouter } from './modules/talkNow/routes.js';
import { createBookingsRouter } from './modules/bookings/routes.js';
import { createPaymentsRouter } from './modules/payments/routes.js';
import { createCorsOptions, securityHeadersMiddleware } from './modules/professionals/middleware.js';

const app = express();
app.disable('x-powered-by');
if (env.TRUST_PROXY !== false) {
  app.set('trust proxy', env.TRUST_PROXY);
}

const PORT = Number(env.PORT || 3000);
const HOST = env.HOST || "0.0.0.0";
const API_PREFIX = env.API_PREFIX || "";

// Core state
let socketClient = null;
let serverInstance = null;
let isShuttingDown = false;

// Request logger (Render free tier has no built-in HTTP request logs)
app.use((req, res, next) => {
  if (req.path === '/health' || req.path === '/healthz' || req.path.endsWith('/health')) return next();
  const start = Date.now();
  res.on('finish', () => {
    logger.info(`[REQ] ${req.method} ${req.originalUrl} ${res.statusCode} ${Date.now() - start}ms`);
  });
  next();
});

app.use(securityHeadersMiddleware);
app.use(cors(createCorsOptions(env)));
app.use(
  express.json({
    limit: '64kb',
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString('utf8');
    },
  }),
);
app.use(`${API_PREFIX}/avatars`, express.static('src/storage/processed'));
app.use(`${API_PREFIX}/avatars`, express.static('storage/processed'));
app.use(`${API_PREFIX}/avatars`, avatarRoutes);
app.use(`${API_PREFIX}/auth`, auth);
app.use(`${API_PREFIX}/api/v1/professionals`, createProfessionalsRouter());
app.use(`${API_PREFIX}/api/v1/admin`, createAdminRouter());
app.use(`${API_PREFIX}/api/v1/oauth`, createOAuthRouter());
app.use(`${API_PREFIX}/api/v1/seekers`, createSeekersRouter());
app.use(`${API_PREFIX}/api/v1/bookings`, createBookingsRouter());
app.use(`${API_PREFIX}/api/v1/payments`, createPaymentsRouter());
app.use(`${API_PREFIX}/api/v1`, createTalkNowRouter());

app.get(`/`, (req, res) => {
  res.json({
    success: true,
    service: 'psycbridge-backend',
    status: 'online',
    healthUrl: `${API_PREFIX}/health`,
  });
});

function sendHealthResponse(_req, res) {
  const snap = health.snapshot();
  const healthy = snap.redis.status === 'CONNECTED' && snap.postgres.status === 'CONNECTED';
  res.status(200).json({
    success: true,
    status: healthy ? 'ok' : 'degraded',
    uptime: process.uptime(),
    dependencies: {
      redis: snap.redis.status,
      postgres: snap.postgres.status,
      worker: snap.socket.workerConnected ? 'CONNECTED' : 'DISCONNECTED',
    },
    workers: snap.workers,
    timestamp: snap.timestamp,
  });
}

app.get(`${API_PREFIX}/health`, sendHealthResponse);
app.get(`/healthz`, sendHealthResponse);
if (API_PREFIX) {
  app.get(`${API_PREFIX}/healthz`, sendHealthResponse);
}

// Detailed health for internal / worker
app.get(`${API_PREFIX}/health/detailed`, (req, res) => {
  res.json({ success: true, ...health.snapshot(), uptime: process.uptime() });
})

// Worker status proxy (via socket if available)
app.get(`${API_PREFIX}/workers/status`, (req, res) => {
  const snap = health.snapshot();
  res.json({
    success: true,
    workerConnected: snap.socket.workerConnected,
    lastHeartbeat: snap.socket.lastHeartbeat,
    workers: snap.workers,
    socket: snap.socket,
  });
})

// 404 handler for unmatched routes
app.use((req, res) => {
  res.status(404).json({ success: false, error: { code: 'NOT_FOUND', message: `Route ${req.method} ${req.url} not found` } });
});

// Central error handler (never leaks stack traces)
app.use((err, req, res, _next) => {
  if (err) {
    if (err.code === 'CORS_ORIGIN_DENIED') {
      return res.status(403).json({
        success: false,
        error: { code: 'CORS_ORIGIN_DENIED', message: err.message },
      });
    }
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_JSON', message: 'Request body contains invalid JSON.' },
      });
    }
    const status = err.statusCode || err.status || 500;
    const isServerErr = status >= 500;
    if (isServerErr) {
      logger.error(`[app] ${req.method} ${req.originalUrl} -> ${status} (${err.code || 'INTERNAL_ERROR'}): ${err.message}\n${err.stack || ''}`);
    }
    return res.status(status).json({
      success: false,
      error: {
        code: err.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message: isServerErr && env.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
      },
    });
  }
});

// ---- Socket client (app -> worker) ----
function initSocketClient() {
  if (env.NODE_ENV === 'test') {
    logger.info('[app] test env - skipping socket client');
    return;
  }

  socketClient = new SocketClient({ host: env.WORKER_SOCKET_HOST, port: env.WORKER_SOCKET_PORT });

  socketClient.on('connect', () => {
    logger.info('[app] worker socket connected');
  });

  socketClient.on('disconnect', (reason) => {
    logger.warn(`[app] worker socket disconnected: ${reason}`);
  });

  socketClient.on('error', (err) => {
    // Already logged with retry scheduler - don't spam
  });

  socketClient.on('message', (msg) => {
    handleWorkerMessage(msg);
  });

  // Fire and forget - retry logic handles reconnection
  socketClient.connect().catch((e) => logger.warn(`[app] initial socket connect failed: ${e.message}`));

  // Listen to health changes to broadcast if needed
  health.on('change', (snap) => {
    // App could push health:update to worker if needed
    if (socketClient?.isConnected()) {
      // Optional: inform worker of app health
      // socketClient.send(MESSAGE_TYPES.HEALTH_UPDATE, snap);
    }
  });
}

function handleWorkerMessage(msg) {
  switch (msg.type) {
    case MESSAGE_TYPES.HANDSHAKE_ACK:
      logger.info(`[app] handshake ack from worker: ${JSON.stringify(msg.payload)}`);
      break;
    case MESSAGE_TYPES.WORKER_READY:
      logger.info(`[app] worker ready: ${JSON.stringify(msg.payload)}`);
      if (msg.payload?.worker) {
        health.setWorkerStatus(msg.payload.worker, 'READY');
      }
      break;
    case MESSAGE_TYPES.WORKER_DOWN:
      logger.warn(`[app] worker down: ${JSON.stringify(msg.payload)}`);
      break;
    case MESSAGE_TYPES.WORKER_ERROR:
      logger.error(`[app] worker error: ${JSON.stringify(msg.payload)}`);
      if (msg.payload?.worker) {
        health.setWorkerStatus(msg.payload.worker, 'ERROR', msg.payload.error);
      }
      break;
    case MESSAGE_TYPES.TASK_SUCCESS:
      logger.info(`[app] task success: ${JSON.stringify(msg.payload)}`);
      break;
    case MESSAGE_TYPES.TASK_FAILED:
      logger.warn(`[app] task failed: ${JSON.stringify(msg.payload)}`);
      break;
    case MESSAGE_TYPES.HEALTH_UPDATE:
      // Worker pushed health update
      if (msg.payload?.workers) {
        for (const [name, info] of Object.entries(msg.payload.workers)) {
          if (info.status) health.setWorkerStatus(name, info.status, info.lastError);
        }
      }
      break;
    case MESSAGE_TYPES.HEARTBEAT_PING:
      // Handled in channel, but just in case
      break;
    default:
      logger.info(`[app] unknown worker message: ${msg.type}`);
  }
}

// ---- Dependency init (non-blocking) ----
async function initDependencies() {
  if (env.NODE_ENV === 'test') {
    health.setRedisStatus('CONNECTED');
    health.setPostgresStatus('CONNECTED');
    return;
  }

  // Start in parallel, don't crash app if one fails - retry managers handle recovery
  const pgPromise = initPostgres().catch((e) => logger.warn(`[app] postgres init failed (will retry): ${e.message}`));
  const redisPromise = initRedis().catch((e) => logger.warn(`[app] redis init failed (will retry): ${e.message}`));

  await Promise.allSettled([pgPromise, redisPromise]);
  logger.info(`[app] dependencies init done - redis: ${health.getRedisStatus()}, postgres: ${health.getPostgresStatus()}`);
}

// ---- Server start ----
async function startServer() {
  await initDependencies();
  initSocketClient();

  if (process.env.NODE_ENV !== 'test') {
    serverInstance = app.listen(PORT, HOST, () => {
      logger.info(`Server running at http://${HOST}:${PORT}`);
      logger.info(`[app] health at http://${HOST}:${PORT}${API_PREFIX}/health`);
      logger.info(`[app] worker socket target ${env.WORKER_SOCKET_HOST}:${env.WORKER_SOCKET_PORT}`);
      const oauth = getGoogleProviderReadiness(env);
      if (oauth.configured) {
        logger.info(`[oauth:google] LIVE — start=${API_PREFIX}${oauth.startPath} callback=${oauth.callbackUri}`);
      } else {
        logger.info(`[oauth:google] awaiting GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET — callback=${oauth.callbackUri}`);
      }
    });

    // Track server for graceful shutdown
    serverInstance.on('error', (err) => {
      logger.error(`[app] server error: ${err.message}`);
    });
  }
}

// Graceful shutdown
async function gracefulShutdown(signal = 'SIGTERM') {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info(`[app] graceful shutdown (${signal})`);

  // Stop accepting new connections
  if (serverInstance) {
    await new Promise((resolve) => {
      serverInstance.close(() => {
        logger.info('[app] http server closed');
        resolve();
      });
      // Force close after 5s
      setTimeout(resolve, 5000).unref();
    });
  }

  // Close socket client
  try {
    if (socketClient) {
      await socketClient.shutdown();
      logger.info('[app] socket client closed');
    }
  } catch (e) {
    logger.warn(`[app] socket shutdown error: ${e.message}`);
  }

  // Close dependencies
  await shutdownRedis().catch((e) => logger.warn(`[app] redis shutdown error: ${e.message}`));
  await shutdownPostgres().catch((e) => logger.warn(`[app] pg shutdown error: ${e.message}`));

  logger.info('[app] shutdown complete');
  setTimeout(() => process.exit(0), 200);
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
process.on('uncaughtException', (err) => {
  logger.error(`[app] uncaughtException: ${err.message}\n${err.stack}`);
  // Don't crash on isolated errors if possible - but log
});
process.on('unhandledRejection', (reason) => {
  logger.error(`[app] unhandledRejection: ${reason}`);
});

// Only auto-start when imported normally (not test)
if (process.env.NODE_ENV !== 'test') {
  startServer().catch((err) => {
    logger.error(`[app] startup failed: ${err.message}\n${err.stack}`);
    process.exit(1);
  });
} else {
  // In test, still init health synchronously for mocks
  health.setRedisStatus('CONNECTED');
  health.setPostgresStatus('CONNECTED');
}

export default app;
export { gracefulShutdown, initDependencies, handleWorkerMessage };