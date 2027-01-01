// src/worker/worker.js
// Central worker manager — process entry for `npm run worker`.
// Manages all individual workers, socket communication with app.js, health, and resilience.

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import env from '../config/env.js';
import logger from '../utils/logger.js';
import health, { WORKER_STATUS } from '../core/health.js';
import { initRedis, shutdownRedis, getRedisClient } from '../core/redisManager.js';
import { initPostgres, shutdownPostgres } from '../core/pgManager.js';
import { SocketServer } from '../core/socket/manager.js';
import { MESSAGE_TYPES } from '../core/socket/protocol.js';
import registry from './registry.js';
import { closeSharedBullmqResources, getWorkerConnectionOptions } from './bullmqConnection.js';
import { bookingVideoWorkerDef } from './workers/bookingVideo.worker.js';
import { kycDocumentWorkerDef } from './workers/kycDocument.worker.js';
import { computeBackoff } from '../core/retry.js';

const workerInstances = new Map(); // name -> instance
const startingWorkers = new Set(); // name (in-flight start guard)
const restartTrack = new Map(); // name -> { count, windowStart }
const restartTimers = new Map(); // name -> Timeout
let socketServer = null;
let shuttingDown = false;

// Register workers - clean, extensible
function registerAllWorkers() {
  registry.clear();
  registry.register(kycDocumentWorkerDef);
  registry.register(bookingVideoWorkerDef);
  logger.info(`[worker:manager] registered ${registry.count()} workers: ${registry.getAll().map(w => w.name).join(', ')}`);
}

async function startWorker(def, connection) {
  const name = def.name;
  if (shuttingDown) return null;
  if (workerInstances.has(name)) {
    logger.warn(`[worker:manager] worker ${name} already running`);
    return workerInstances.get(name);
  }
  if (startingWorkers.has(name)) {
    logger.info(`[worker:manager] worker ${name} start already in progress, skipping duplicate`);
    return null;
  }
  startingWorkers.add(name);

  health.setWorkerStatus(name, WORKER_STATUS.INITIALIZING);

  // Restart storm protection
  const now = Date.now();
  let track = restartTrack.get(name);
  if (!track) {
    track = { count: 0, windowStart: now };
    restartTrack.set(name, track);
  }
  if (now - track.windowStart > env.WORKER_RESTART_WINDOW_MS) {
    track.count = 0;
    track.windowStart = now;
  }
  if (track.count >= env.WORKER_MAX_RESTARTS) {
    startingWorkers.delete(name);
    const msg = `Restart limit exceeded (${track.count}/${env.WORKER_MAX_RESTARTS} in ${env.WORKER_RESTART_WINDOW_MS}ms)`;
    logger.error(`[worker:manager] ${name}: ${msg} - not restarting`);
    health.setWorkerStatus(name, WORKER_STATUS.ERROR, msg);
    if (socketServer) {
      socketServer.broadcast(MESSAGE_TYPES.WORKER_ERROR, { worker: name, error: msg, restartCount: track.count });
    }
    return null;
  }

  try {
    const instance = def.create();
    // Hook failure forwarding (BaseWorker invokes onJobFailed & onWorkerError once per event)
    instance.onJobFailed = (job, err) => {
      logger.warn(`[worker:manager] ${name} job ${job?.id} failed: ${err.message}`);
      socketServer?.broadcast(MESSAGE_TYPES.TASK_FAILED, {
        worker: name,
        jobId: job?.id,
        error: err.message,
      });
    };
    instance.onWorkerError = (err) => {
      logger.error(`[worker:manager] ${name} error: ${err.message}`);
      socketServer?.broadcast(MESSAGE_TYPES.WORKER_ERROR, { worker: name, error: err.message });
      // Attempt restart with deduplicated backoff
      scheduleWorkerRestart(def, err);
    };

    await instance.start(connection);
    if (shuttingDown) {
      await instance.stop().catch(() => {});
      return null;
    }
    workerInstances.set(name, instance);
    // Cancel any stale scheduled restart timer so it never kills this freshly healthy worker
    const pendingTimer = restartTimers.get(name);
    if (pendingTimer) {
      clearTimeout(pendingTimer);
      restartTimers.delete(name);
    }
    track.count = 0; // reset on successful start
    health.setWorkerStatus(name, WORKER_STATUS.READY);

    if (instance.worker) {
      instance.worker.on('completed', (job) => {
        socketServer?.broadcast(MESSAGE_TYPES.TASK_SUCCESS, {
          worker: name,
          jobId: job?.id,
          result: job.returnvalue,
        });
      });
    }

    socketServer?.broadcast(MESSAGE_TYPES.WORKER_READY, { worker: name, queue: def.queueName });
    logger.info(`[worker:manager] worker ${name} ready`);
    return instance;
  } catch (err) {
    logger.error(`[worker:manager] failed to start ${name}: ${err.message}`);
    health.setWorkerStatus(name, WORKER_STATUS.ERROR, err.message);
    socketServer?.broadcast(MESSAGE_TYPES.WORKER_ERROR, { worker: name, error: err.message });
    scheduleWorkerRestart(def, err);
    return null;
  } finally {
    startingWorkers.delete(name);
  }
}

function scheduleWorkerRestart(def, lastError) {
  const name = def.name;
  if (shuttingDown) return;
  if (!health.isRedisAvailable()) {
    // Do NOT exhaust WORKER_MAX_RESTARTS while Redis itself is down; health.on('change')
    // will cleanly restart all missing workers the moment Redis reconnects.
    health.setWorkerStatus(name, WORKER_STATUS.UNAVAILABLE, 'Waiting for Redis recovery');
    return;
  }
  if (restartTimers.has(name)) {
    // Deduplicate concurrent error bursts so a brief Redis blip doesn't exhaust WORKER_MAX_RESTARTS
    return;
  }
  const now = Date.now();
  let track = restartTrack.get(name);
  if (!track || now - track.windowStart > env.WORKER_RESTART_WINDOW_MS) {
    track = { count: 0, windowStart: now };
  }
  track.count++;
  restartTrack.set(name, track);

  if (track.count > env.WORKER_MAX_RESTARTS) {
    logger.error(`[worker:manager] ${name} max restarts exceeded, giving up`);
    return;
  }

  const delay = computeBackoff(track.count - 1, 1000, 30000, 2);
  logger.warn(`[worker:manager] scheduling restart for ${name} in ${delay}ms (attempt ${track.count}/${env.WORKER_MAX_RESTARTS})`);
  health.setWorkerStatus(name, WORKER_STATUS.UNAVAILABLE, `Restarting in ${delay}ms: ${lastError?.message || ''}`);

  const timer = setTimeout(async () => {
    restartTimers.delete(name);
    if (shuttingDown) return;
    // Clean up old instance if exists
    const old = workerInstances.get(name);
    if (old) {
      try { await old.stop(); } catch {}
      workerInstances.delete(name);
    }
    const conn = getRedisClient();
    if (!conn || !health.isRedisAvailable()) {
      logger.warn(`[worker:manager] redis not available, deferring ${name} until Redis recovers`);
      health.setWorkerStatus(name, WORKER_STATUS.UNAVAILABLE, 'Waiting for Redis recovery');
      return;
    }
    await startWorker(def, getWorkerConnectionOptions(env));
  }, delay);
  if (timer.unref) timer.unref();
  restartTimers.set(name, timer);
}

async function stopAllWorkers() {
  for (const [name, instance] of workerInstances.entries()) {
    try {
      await instance.stop();
      logger.info(`[worker:manager] stopped ${name}`);
    } catch (e) {
      logger.warn(`[worker:manager] error stopping ${name}: ${e.message}`);
    }
  }
  workerInstances.clear();
}

function setupSocketHandlers() {
  socketServer.on('message', (msg, channel) => {
    handleAppMessage(msg, channel);
  });
  socketServer.on('connect', () => {
    logger.info('[worker:manager] app connected');
  });
  socketServer.on('disconnect', () => {
    logger.info('[worker:manager] app disconnected');
  });
}

function handleAppMessage(msg, channel) {
  switch (msg.type) {
    case MESSAGE_TYPES.HEALTH_REQUEST:
      channel.send(MESSAGE_TYPES.HEALTH_UPDATE, health.snapshot());
      break;
    case MESSAGE_TYPES.WORKER_STATUS:
      channel.send(MESSAGE_TYPES.WORKER_STATUS, {
        workers: health.getAllWorkers(),
        snapshot: health.snapshot(),
      });
      break;
    case MESSAGE_TYPES.TASK_DISPATCH:
      // Future: app dispatches task via socket instead of direct Queue
      handleTaskDispatch(msg, channel);
      break;
    default:
      logger.warn(`[worker:manager] unknown message type: ${msg.type}`);
      channel.send(MESSAGE_TYPES.ERROR, { error: `Unknown type ${msg.type}` });
  }
}

async function handleTaskDispatch(msg, channel) {
  const { worker: workerName, data } = msg.payload || {};
  if (!workerName || !registry.has(workerName)) {
    channel.send(MESSAGE_TYPES.TASK_FAILED, { error: `Unknown worker ${workerName}` });
    return;
  }
  if (!health.isRedisAvailable()) {
    channel.send(MESSAGE_TYPES.TASK_FAILED, { worker: workerName, error: 'Redis unavailable' });
    return;
  }
  // For now just ack - actual dispatch via BullMQ would be here
  logger.info(`[worker:manager] task dispatch for ${workerName}: ${JSON.stringify(data)}`);
  channel.send(MESSAGE_TYPES.TASK_SUCCESS, { worker: workerName, dispatched: true });
}

async function start() {
  logger.info('[worker:manager] starting central worker process');

  registerAllWorkers();

  // Init dependencies non-blocking - mark status but don't crash if down
  // Postgres
  initPostgres().catch((e) => logger.warn(`[worker:manager] postgres init deferred: ${e.message}`));
  // Redis
  await initRedis().catch((e) => logger.warn(`[worker:manager] redis init deferred: ${e.message}`));

  // Start socket server on private host by default (override via WORKER_SOCKET_BIND_HOST for multi-host)
  const bindHost = process.env.WORKER_SOCKET_BIND_HOST || env.WORKER_SOCKET_HOST || '127.0.0.1';
  socketServer = new SocketServer({ host: bindHost, port: env.WORKER_SOCKET_PORT });
  await socketServer.start();
  setupSocketHandlers();

  // Start workers only if Redis available - otherwise they will be started when Redis recovers
  health.on('change', async (snap) => {
    // Broadcast health to app
    socketServer?.broadcast(MESSAGE_TYPES.HEALTH_UPDATE, snap);
    // If Redis is CONNECTED, reset restart counters & start any missing registered worker
    if (snap.redis.status === 'CONNECTED' && !shuttingDown) {
      for (const def of registry.getAll()) {
        if (!workerInstances.has(def.name) && !startingWorkers.has(def.name)) {
          restartTrack.delete(def.name);
          logger.info(`[worker:manager] redis available, starting worker ${def.name}`);
          await startWorker(def, getWorkerConnectionOptions(env));
        }
      }
    }
    if (snap.redis.status === 'DISCONNECTED' || snap.redis.status === 'RETRYING') {
      // Mark workers unavailable if redis down (deduplicate)
      for (const name of workerInstances.keys()) {
        const cur = health.getWorkerStatus(name);
        if (cur?.status !== WORKER_STATUS.UNAVAILABLE) {
          health.setWorkerStatus(name, WORKER_STATUS.UNAVAILABLE, 'Redis unavailable');
        }
      }
    }
  });

  // Initial worker start if Redis already connected
  if (health.isRedisAvailable()) {
    for (const def of registry.getAll()) {
      await startWorker(def, getWorkerConnectionOptions(env));
    }
  } else {
    logger.warn('[worker:manager] redis not available at startup - workers deferred, will start on recovery');
    for (const def of registry.getAll()) {
      health.setWorkerStatus(def.name, WORKER_STATUS.UNAVAILABLE, 'Redis not available at startup');
    }
  }

  logger.info('[worker:manager] central worker ready');
  // Broadcast ready
  socketServer.broadcast(MESSAGE_TYPES.WORKER_READY, { workers: health.getAllWorkers() });
}

async function shutdown(signal = 'SIGTERM') {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info(`[worker:manager] shutting down (${signal})`);

  for (const timer of restartTimers.values()) {
    clearTimeout(timer);
  }
  restartTimers.clear();

  try {
    socketServer?.broadcast(MESSAGE_TYPES.WORKER_DOWN, { reason: signal, workers: health.getAllWorkers() });
  } catch {}

  await stopAllWorkers();
  await closeSharedBullmqResources().catch((e) => logger.warn(`[worker:manager] bullmq close error: ${e.message}`));

  try {
    await socketServer?.stop();
  } catch (e) {
    logger.warn(`[worker:manager] socket stop error: ${e.message}`);
  }

  await shutdownRedis().catch(() => {});
  await shutdownPostgres().catch(() => {});

  logger.info('[worker:manager] shutdown complete');
  // Allow logs to flush
  setTimeout(() => process.exit(0), 200);
}

// Graceful shutdown
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('uncaughtException', (err) => {
  logger.error(`[worker:manager] uncaughtException: ${err.message}\n${err.stack}`);
  // Don't crash entire process for single worker error - log and continue unless critical
  health.setWorkerStatus('manager', WORKER_STATUS.ERROR, err.message);
});
process.on('unhandledRejection', (reason) => {
  logger.error(`[worker:manager] unhandledRejection: ${reason}`);
});

// Only auto-start when executed directly (`node src/worker/worker.js`)
const isMain = Boolean(
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url,
);
if (isMain) {
  start().catch((err) => {
    logger.error(`[worker:manager] startup failed: ${err.message}\n${err.stack}`);
    process.exit(1);
  });
}

export { start, shutdown, registerAllWorkers, startWorker, handleAppMessage };
export default { start, shutdown };
