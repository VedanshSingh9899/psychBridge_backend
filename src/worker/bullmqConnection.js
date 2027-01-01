// backend/src/worker/bullmqConnection.js
// Centralized BullMQ Redis connection helper reusing `env.REDIS_URL`.
// Avoids duplicate Redis connections across BullMQ Queue producers while providing
// clean connection options for Workers and graceful resource teardown on shutdown.

import env from '../config/env.js';
import logger from '../utils/logger.js';

let sharedProducerClient = null;
let inFlightProducerPromise = null;
let ioredisCtorPromise = null;
const registeredClosables = new Set();

async function loadIORedis() {
  if (!ioredisCtorPromise) {
    ioredisCtorPromise = import('ioredis').then((m) => m.default || m);
  }
  return ioredisCtorPromise;
}

/**
 * Parses `env.REDIS_URL` into standardized BullMQ / ioredis options.
 * Supports both `redis://` and `rediss://` (TLS, e.g. Upstash/managed cloud Redis).
 */
export function buildBullmqConnectionOptions(redisUrl = env.REDIS_URL) {
  const raw = String(redisUrl || 'redis://localhost:6379').trim();
  const parsed = new URL(raw);
  const isTls = parsed.protocol === 'rediss:';

  const opts = {
    host: parsed.hostname || '127.0.0.1',
    port: parsed.port ? Number(parsed.port) : 6379,
    maxRetriesPerRequest: null, // Required by BullMQ
    enableReadyCheck: false,
    lazyConnect: false,
    retryStrategy(times) {
      return Math.min(times * 500, 15_000);
    },
  };

  if (parsed.username) {
    opts.username = decodeURIComponent(parsed.username);
  }
  if (parsed.password) {
    opts.password = decodeURIComponent(parsed.password);
  }
  if (parsed.pathname && parsed.pathname.length > 1) {
    const dbNum = Number.parseInt(parsed.pathname.slice(1), 10);
    if (!Number.isNaN(dbNum) && dbNum >= 0) {
      opts.db = dbNum;
    }
  }
  if (isTls) {
    opts.tls = {};
  }

  return opts;
}

/**
 * Returns ONE shared `ioredis` connection for all BullMQ `Queue` producers.
 * BullMQ supports sharing a single non-blocking ioredis instance across multiple Queues,
 * avoiding unnecessary duplicate Redis connections (critical on constrained plans).
 */
export async function getSharedBullmqProducerConnection(config = env) {
  if (sharedProducerClient && sharedProducerClient.status !== 'end') {
    return sharedProducerClient;
  }
  if (inFlightProducerPromise) {
    return inFlightProducerPromise;
  }

  inFlightProducerPromise = (async () => {
    const IORedis = await loadIORedis();
    const opts = buildBullmqConnectionOptions(config.REDIS_URL);
    const client = new IORedis(opts);

    client.on('error', (err) => {
      logger.warn(`[bullmq:redis] producer connection error: ${err.message}`);
    });
    client.on('ready', () => {
      logger.info('[bullmq:redis] shared producer connection ready');
    });
    client.on('end', () => {
      if (sharedProducerClient === client) {
        sharedProducerClient = null;
      }
    });

    sharedProducerClient = client;
    return sharedProducerClient;
  })().finally(() => {
    inFlightProducerPromise = null;
  });

  return inFlightProducerPromise;
}

/**
 * BullMQ Workers issue blocking Redis commands (BZPOPMIN/BRPOPLPUSH) and therefore
 * require a dedicated connection per Worker instance. Consolidating related jobs
 * onto a single Worker keeps total blocking connections to a minimum.
 */
export function getWorkerConnectionOptions(config = env) {
  return buildBullmqConnectionOptions(config.REDIS_URL);
}

/**
 * Tracks BullMQ Queue instances so gracefulShutdown closes every queue cleanly.
 */
export function registerBullmqClosable(resource) {
  if (resource && typeof resource.close === 'function') {
    registeredClosables.add(resource);
  }
  return resource;
}

/**
 * Gracefully closes all registered BullMQ queues and the shared producer Redis socket.
 */
export async function closeSharedBullmqResources() {
  for (const res of [...registeredClosables]) {
    registeredClosables.delete(res);
    try {
      await res.close();
    } catch (err) {
      logger.warn(`[bullmq] error closing queue resource: ${err.message}`);
    }
  }

  if (sharedProducerClient) {
    const client = sharedProducerClient;
    sharedProducerClient = null;
    try {
      await client.quit();
      logger.info('[bullmq:redis] shared producer connection closed');
    } catch {
      try {
        client.disconnect();
      } catch {}
    }
  }
}
