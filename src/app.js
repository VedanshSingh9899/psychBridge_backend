import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import env from './config/env.js';
import health from './core/health.js';
import { initRedis, shutdownRedis } from './core/redisManager.js';
import { initPostgres, shutdownPostgres } from './core/pgManager.js';
import redisClient from './db/redis.js';
import { SocketClient } from './core/socket/manager.js';
import { MESSAGE_TYPES } from './core/socket/protocol.js';
import logger from './utils/logger.js';
import { sanitizeUrlForLog } from './utils/logSanitizer.js';
import { createProfessionalsRouter } from './modules/professionals/routes.js';
import { createAdminRouter } from './modules/admin/routes.js';
import { ADMIN_COOKIES } from './modules/admin/service.js';
import { isJtiRevoked, parseCookies, verifyScopedJwt } from './modules/professionals/tokens.js';
import { createOAuthHandlers, createOAuthRouter } from './modules/oauth/routes.js';
import { getGoogleProviderReadiness } from './modules/oauth/config.js';
import { createSeekersRouter } from './modules/seekers/routes.js';
import { sendConditionalJson } from './modules/seekers/etag.js';
import { createTalkNowRouter } from './modules/talkNow/routes.js';
import { createBookingsRouter } from './modules/bookings/routes.js';
import { createBookingsService } from './modules/bookings/service.js';
import { createPaymentsRouter } from './modules/payments/routes.js';
import { createVideoRouter } from './modules/video/routes.js';
import { createVideoService } from './modules/video/service.js';
import { getPool } from './core/pgManager.js';
import { closeSharedBullmqResources } from './worker/bullmqConnection.js';
import { getDefaultBookingVideoScheduler } from './worker/queues/bookingVideo.queue.js';
import {
  createCorsOptions,
  createScopedRateLimiter,
  securityHeadersMiddleware,
} from './modules/professionals/middleware.js';

const app = express();
app.disable('x-powered-by');
if (env.TRUST_PROXY !== false) {
  app.set('trust proxy', env.TRUST_PROXY);
}

const PORT = Number(env.PORT || 3000);
const HOST = env.HOST || '0.0.0.0';
const API_PREFIX = env.API_PREFIX || '';

// Core state
let socketClient = null;
let serverInstance = null;
let isShuttingDown = false;
let serverStarted = false;

// Request logger (Render free tier has no built-in HTTP request logs)
app.use((req, res, next) => {
  if (
    req.path === '/health' ||
    req.path === '/healthz' ||
    req.path === '/readyz' ||
    req.path.endsWith('/health') ||
    req.path.endsWith('/healthz') ||
    req.path.endsWith('/readyz')
  ) {
    return next();
  }
  const start = Date.now();
  res.on('finish', () => {
    logger.info(`[REQ] ${req.method} ${sanitizeUrlForLog(req.originalUrl)} ${res.statusCode} ${Date.now() - start}ms`);
  });
  next();
});

app.use(securityHeadersMiddleware);
const baseCorsOptions = createCorsOptions(env);
app.use(
  cors({
    ...baseCorsOptions,
    allowedHeaders: [
      ...new Set([...(baseCorsOptions.allowedHeaders || []), 'If-None-Match', 'X-Talk-Token', 'X-Diagnostics-Key']),
    ],
    exposedHeaders: [...new Set([...(baseCorsOptions.exposedHeaders || []), 'ETag'])],
  }),
);
app.use(
  express.json({
    limit: '64kb',
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString('utf8');
    },
  }),
);

// Backward-compatible Google OAuth aliases (`/auth/google*`, strictly seeker-only).
// All legacy LMS `/auth/*` and `/avatars/*` routes have been removed.
let googleOAuthAliasHandlers = null;
function getGoogleAliasHandlers() {
  if (!googleOAuthAliasHandlers) {
    googleOAuthAliasHandlers = createOAuthHandlers();
  }
  return googleOAuthAliasHandlers;
}
const googleAliasLimiter = createScopedRateLimiter({
  kv: redisClient,
  bucket: 'seeker-oauth',
  max: 30,
  windowSec: 600,
  failClosed: true,
});
app.get(`${API_PREFIX}/auth/google/status`, (req, res) => {
  const data = getGoogleAliasHandlers().service.getGoogleStatus();
  return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
});
app.get(`${API_PREFIX}/auth/google`, googleAliasLimiter, (req, res, next) =>
  getGoogleAliasHandlers().startHandler(req, res, next),
);
app.get(`${API_PREFIX}/auth/google/start`, googleAliasLimiter, (req, res, next) =>
  getGoogleAliasHandlers().startHandler(req, res, next),
);
app.get(`${API_PREFIX}/auth/google/callback`, googleAliasLimiter, (req, res, next) =>
  getGoogleAliasHandlers().callbackHandler(req, res, next),
);

const sharedBookingVideoScheduler = getDefaultBookingVideoScheduler(env);
const sharedVideoService = createVideoService({
  pool: getPool(),
  config: env,
  jobScheduler: sharedBookingVideoScheduler,
});
const sharedBookingsService = createBookingsService({
  pool: getPool(),
  config: env,
  videoService: sharedVideoService,
  jobScheduler: sharedBookingVideoScheduler,
});

app.use(`${API_PREFIX}/api/v1/professionals`, createProfessionalsRouter());
app.use(`${API_PREFIX}/api/v1/admin`, createAdminRouter());
app.use(`${API_PREFIX}/api/v1/oauth`, createOAuthRouter());
app.use(`${API_PREFIX}/api/v1/seekers`, createSeekersRouter());
app.use(
  `${API_PREFIX}/api/v1/bookings`,
  createBookingsRouter({
    service: sharedBookingsService,
    videoService: sharedVideoService,
    jobScheduler: sharedBookingVideoScheduler,
  }),
);
app.use(
  `${API_PREFIX}/api/v1/video`,
  createVideoRouter({
    service: sharedVideoService,
    jobScheduler: sharedBookingVideoScheduler,
  }),
);
app.use(`${API_PREFIX}/api/v1/payments`, createPaymentsRouter({ bookingsService: sharedBookingsService }));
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
  const hasReadyInProcessWorker = Object.values(snap.workers || {}).some((w) => w?.status === 'READY');
  const workerState =
    snap.socket.workerConnected
      ? 'CONNECTED'
      : hasReadyInProcessWorker
        ? 'IN_PROCESS'
        : env.KYC_WORKER_MODE === 'inline' && !env.BOOKING_WORKER_ENABLED
          ? 'INLINE'
          : 'DISCONNECTED';

  const isProd = env.NODE_ENV === 'production';
  res.status(200).json({
    success: true,
    status: healthy ? 'ok' : 'degraded',
    uptime: process.uptime(),
    dependencies: {
      redis: snap.redis.status,
      postgres: snap.postgres.status,
      worker: workerState,
    },
    ...(isProd ? {} : { workers: snap.workers }),
    timestamp: snap.timestamp,
  });
}

async function requireDiagnosticsAuth(req, res, next) {
  if (env.NODE_ENV !== 'production') return next();

  const diagKey = String(process.env.DIAGNOSTICS_API_KEY || '').trim();
  const providedKey = String(req.headers['x-diagnostics-key'] || '').trim();
  if (diagKey && providedKey) {
    const a = Buffer.from(diagKey);
    const b = Buffer.from(providedKey);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return next();
    }
  }

  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.headers.authorization || '';
  const [scheme, bearer] = authHeader.split(' ');
  const token = (scheme === 'Bearer' && bearer) || cookies[ADMIN_COOKIES.ACCESS] || null;
  if (token) {
    try {
      const decoded = verifyScopedJwt(token, ['admin_session'], env);
      if (
        ['coordinator', 'clinical_reviewer', 'super_admin'].includes(decoded.role) &&
        !(await isJtiRevoked(redisClient, decoded.jti))
      ) {
        return next();
      }
    } catch {
      // Fall through to 401
    }
  }

  return res.status(401).json({
    success: false,
    error: {
      code: 'NOT_AUTHENTICATED',
      message: 'Admin authentication is required for internal diagnostic endpoints.',
    },
  });
}

function sendReadinessResponse(_req, res) {
  const snap = health.snapshot();
  const ready = snap.redis.status === 'CONNECTED' && snap.postgres.status === 'CONNECTED';
  res.status(ready ? 200 : 503).json({
    success: ready,
    status: ready ? 'ready' : 'not_ready',
    dependencies: {
      redis: snap.redis.status,
      postgres: snap.postgres.status,
    },
    timestamp: snap.timestamp,
  });
}

app.get(`${API_PREFIX}/health`, sendHealthResponse);
app.get(`/healthz`, sendHealthResponse);
app.head(`/healthz`, (_req, res) => res.status(200).end());
app.get(`/readyz`, sendReadinessResponse);
app.get(`${API_PREFIX}/api/v1/healthz`, sendHealthResponse);
app.head(`${API_PREFIX}/api/v1/healthz`, (_req, res) => res.status(200).end());
app.get(`${API_PREFIX}/api/v1/readyz`, sendReadinessResponse);
if (API_PREFIX) {
  app.get(`${API_PREFIX}/healthz`, sendHealthResponse);
  app.head(`${API_PREFIX}/healthz`, (_req, res) => res.status(200).end());
  app.get(`${API_PREFIX}/readyz`, sendReadinessResponse);
}

// Detailed health for internal / worker (admin-gated in production)
app.get(`${API_PREFIX}/health/detailed`, requireDiagnosticsAuth, (req, res) => {
  res.json({ success: true, ...health.snapshot(), uptime: process.uptime() });
});

// Worker status proxy (admin-gated in production)
app.get(`${API_PREFIX}/workers/status`, requireDiagnosticsAuth, (req, res) => {
  const snap = health.snapshot();
  const anyWorkerReady = Object.values(snap.workers || {}).some((w) => w?.status === 'READY');
  res.json({
    success: true,
    workerMode: env.KYC_WORKER_MODE,
    bookingWorkerEnabled: Boolean(env.BOOKING_WORKER_ENABLED),
    workerConnected: snap.socket.workerConnected || anyWorkerReady,
    lastHeartbeat: snap.socket.lastHeartbeat,
    workers: snap.workers,
    socket: snap.socket,
  });
});

// 404 handler for unmatched routes
app.use((req, res) => {
  res
    .status(404)
    .json({ success: false, error: { code: 'NOT_FOUND', message: `Route ${req.method} ${req.url} not found` } });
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
    if (err.type === 'entity.too.large') {
      return res.status(413).json({
        success: false,
        error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds the maximum allowed size.' },
      });
    }
    const status = err.statusCode || err.status || 500;
    const isServerErr = status >= 500;
    if (isServerErr) {
      logger.error(
        `[app] ${req.method} ${sanitizeUrlForLog(req.originalUrl)} -> ${status} (${err.code || 'INTERNAL_ERROR'}): ${err.message}\n${err.stack || ''}`,
      );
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

// ---- Socket client (app -> external worker process only) ----
function shouldConnectWorkerSocket() {
  if (env.NODE_ENV === 'test') return false;
  if (process.env.WORKER_SOCKET_ENABLED === 'true') return true;
  if (process.env.WORKER_SOCKET_ENABLED === 'false') return false;
  // Connect TCP socket only when running API-only with an external BullMQ worker service
  return env.START_MODE === 'api' && (env.KYC_WORKER_MODE === 'queue' || Boolean(env.BOOKING_WORKER_ENABLED));
}

function initSocketClient() {
  if (!shouldConnectWorkerSocket()) {
    return;
  }

  socketClient = new SocketClient({ host: env.WORKER_SOCKET_HOST, port: env.WORKER_SOCKET_PORT });

  socketClient.on('connect', () => {
    logger.info('[app] worker socket connected');
  });

  socketClient.on('disconnect', (reason) => {
    logger.warn(`[app] worker socket disconnected: ${reason}`);
  });

  socketClient.on('error', () => {
    // Already logged with retry scheduler - don't spam
  });

  socketClient.on('message', (msg) => {
    handleWorkerMessage(msg);
  });

  // Fire and forget - retry logic handles reconnection
  socketClient.connect().catch((e) => logger.warn(`[app] initial socket connect failed: ${e.message}`));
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
      if (msg.payload?.workers) {
        for (const [name, info] of Object.entries(msg.payload.workers)) {
          if (info.status) health.setWorkerStatus(name, info.status, info.lastError);
        }
      }
      break;
    case MESSAGE_TYPES.HEARTBEAT_PING:
      break;
    default:
      logger.info(`[app] unknown worker message: ${msg.type}`);
  }
}

// ---- Dependency init (non-blocking, bounded startup wait) ----
let depsInitPromise = null;

async function initDependencies() {
  if (env.NODE_ENV === 'test') {
    health.setRedisStatus('CONNECTED');
    health.setPostgresStatus('CONNECTED');
    return;
  }
  if (depsInitPromise) return depsInitPromise;

  // Start in parallel; retry managers handle recovery if either is waking up
  const pgPromise = initPostgres().catch((e) => logger.warn(`[app] postgres init failed (will retry): ${e.message}`));
  const redisPromise = initRedis().catch((e) => logger.warn(`[app] redis init failed (will retry): ${e.message}`));

  depsInitPromise = Promise.allSettled([pgPromise, redisPromise]).then(() => {
    logger.info(
      `[app] dependencies init done - redis: ${health.getRedisStatus()}, postgres: ${health.getPostgresStatus()}`,
    );
  });

  return depsInitPromise;
}

// ---- Server start ----
async function startServer({ connectWorkerSocket } = {}) {
  if (serverStarted) return serverInstance;
  serverStarted = true;

  // Kick off DB + Redis handshakes immediately, but cap wait before binding HTTP port
  // so Render marks the container live quickly even if a managed DB/Redis is still waking up.
  const depsPromise = initDependencies();
  const maxListenWaitMs = Math.max(0, Number(process.env.STARTUP_DEPS_WAIT_MS ?? 1200));
  if (maxListenWaitMs > 0) {
    let timer;
    await Promise.race([
      depsPromise,
      new Promise((resolve) => {
        timer = setTimeout(resolve, maxListenWaitMs);
        if (timer.unref) timer.unref();
      }),
    ]);
    if (timer) clearTimeout(timer);
  }

  if (connectWorkerSocket !== false) {
    initSocketClient();
  }

  if (process.env.NODE_ENV !== 'test') {
    await new Promise((resolve, reject) => {
      serverInstance = app.listen(PORT, HOST, () => {
        logger.info(`Server running at http://${HOST}:${PORT}`);
        logger.info(`[app] health at http://${HOST}:${PORT}${API_PREFIX}/health`);
        if (socketClient) {
          logger.info(`[app] worker socket target ${env.WORKER_SOCKET_HOST}:${env.WORKER_SOCKET_PORT}`);
        } else {
          logger.info(`[app] kyc worker mode: ${env.KYC_WORKER_MODE}`);
        }
        const oauth = getGoogleProviderReadiness(env);
        if (oauth.configured) {
          logger.info(`[oauth:google] LIVE — start=${API_PREFIX}${oauth.startPath} callback=${oauth.callbackUri}`);
        } else {
          logger.info(
            `[oauth:google] awaiting GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET — callback=${oauth.callbackUri}`,
          );
        }
        resolve();
      });

      serverInstance.once('error', (err) => {
        logger.error(`[app] server error: ${err.message}`);
        reject(err);
      });
    });
  }

  return serverInstance;
}

// Graceful shutdown
async function gracefulShutdown(signal = 'SIGTERM', { exit = true } = {}) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info(`[app] graceful shutdown (${signal})`);

  if (serverInstance) {
    await new Promise((resolve) => {
      serverInstance.close(() => {
        logger.info('[app] http server closed');
        resolve();
      });
      setTimeout(resolve, 5000).unref();
    });
  }

  try {
    if (socketClient) {
      await socketClient.shutdown();
      logger.info('[app] socket client closed');
    }
  } catch (e) {
    logger.warn(`[app] socket shutdown error: ${e.message}`);
  }

  await closeSharedBullmqResources().catch((e) => logger.warn(`[app] bullmq shutdown error: ${e.message}`));
  await shutdownRedis().catch((e) => logger.warn(`[app] redis shutdown error: ${e.message}`));
  await shutdownPostgres().catch((e) => logger.warn(`[app] pg shutdown error: ${e.message}`));

  logger.info('[app] shutdown complete');
  if (exit) {
    setTimeout(() => process.exit(0), 200);
  }
}

if (process.env.PSYCBRIDGE_MANUAL_START !== '1') {
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
}
process.on('uncaughtException', (err) => {
  logger.error(`[app] uncaughtException: ${err.message}\n${err.stack}`);
});
process.on('unhandledRejection', (reason) => {
  logger.error(`[app] unhandledRejection: ${reason}`);
});

// Auto-start when imported via `src/index.js`, unless orchestrated in-process by `src/start.js`
if (process.env.NODE_ENV !== 'test' && process.env.PSYCBRIDGE_MANUAL_START !== '1') {
  startServer().catch((err) => {
    logger.error(`[app] startup failed: ${err.message}\n${err.stack}`);
    process.exit(1);
  });
} else if (process.env.NODE_ENV === 'test') {
  health.setRedisStatus('CONNECTED');
  health.setPostgresStatus('CONNECTED');
}

export default app;
export { gracefulShutdown, initDependencies, handleWorkerMessage, startServer, sanitizeUrlForLog };
