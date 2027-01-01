// src/core/redisManager.js
// Centralized Redis lifecycle with single retry loop and exponential backoff.
// Prevents duplicate connection attempts and request-triggered reconnect storms.

import env from '../config/env.js';
import health, { STATUS } from './health.js';
import logger from '../utils/logger.js';
import { computeBackoff } from './retry.js';

let redisCreateClientPromise = null;
async function loadCreateClient() {
  if (!redisCreateClientPromise) {
    redisCreateClientPromise = import('@redis/client').then((m) => m.createClient);
  }
  return redisCreateClientPromise;
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

let client = null;
let retryTimer = null;
let connectPromise = null;
let shuttingDown = false;

// State tracking to prevent duplicate loops
let currentState = STATUS.DISCONNECTED; // mirrors health.redis.status
let retryCount = 0;

function setState(status, extra = {}) {
  currentState = status;
  health.setRedisStatus(status, { retryCount, ...extra });
}

function clearRetryTimer() {
  if (retryTimer) {
    clearTimeout(retryTimer);
    retryTimer = null;
  }
}

function scheduleRetry(reason) {
  if (shuttingDown) return;
  if (retryTimer) {
    // Already scheduled
    logger.info(`[redis] retry already scheduled, skipping duplicate (reason: ${reason})`);
    return;
  }
  if (currentState === STATUS.CONNECTING) {
    logger.info(`[redis] already CONNECTING, not scheduling another retry`);
    return;
  }

  const delay = computeBackoff(retryCount, env.REDIS_RETRY_MIN_MS, env.REDIS_RETRY_MAX_MS, env.REDIS_RETRY_FACTOR);
  const nextAt = Date.now() + delay;
  setState(STATUS.RETRYING, { nextRetryAt: nextAt, lastError: reason || null });
  logger.warn(`[redis] scheduling reconnect #${retryCount + 1} in ${delay}ms (reason: ${reason || 'unknown'})`);
  retryTimer = setTimeout(async () => {
    retryTimer = null;
    retryCount++;
    try {
      await connectInternal();
    } catch {}
  }, delay);
  // allow process to exit if only this timer remains
  if (retryTimer.unref) retryTimer.unref();
}

async function connectInternal() {
  if (shuttingDown) return;
  if (currentState === STATUS.CONNECTING) {
    logger.info('[redis] connectInternal called while already CONNECTING - deduplicated');
    return;
  }
  if (currentState === STATUS.CONNECTED && client?.isOpen) {
    logger.info('[redis] already CONNECTED, skipping connect');
    return;
  }

  setState(STATUS.CONNECTING);
  clearRetryTimer();

  try {
    if (!client) {
      const createClient = await loadCreateClient();
      client = createClient({
        url: env.REDIS_URL,
        socket: {
          reconnectStrategy: false, // we handle retry centrally
          connectTimeout: 5000,
        },
      });
      // Attach single set of listeners
      client.on('error', (err) => {
        const msg = err?.message || String(err) || 'unknown redis error';
        logger.error(`[redis] client error: ${msg}`);
        if (shuttingDown) return;
        // If we're in CONNECTING, let connectInternal's catch handle it to avoid duplicate
        if (currentState === STATUS.CONNECTING) return;
        if (currentState === STATUS.RETRYING) {
          // Already retrying, don't flip back to DISCONNECTED, just ensure retry scheduled
          if (!retryTimer) scheduleRetry(msg);
          return;
        }
        if (currentState !== STATUS.DISCONNECTED) {
          setState(STATUS.DISCONNECTED, { lastError: msg });
          scheduleRetry(msg);
        } else if (currentState === STATUS.DISCONNECTED) {
          scheduleRetry(msg);
        }
      });
      client.on('end', () => {
        logger.warn('[redis] connection ended');
        if (shuttingDown) return;
        if (currentState === STATUS.RETRYING || currentState === STATUS.DISCONNECTED) return;
        setState(STATUS.DISCONNECTED, { lastError: 'connection ended' });
        scheduleRetry('connection ended');
      });
    }

    if (!client.isOpen) {
      await withTimeout(client.connect(), 6000, 'redis connect');
    }

    // Verify with bounded ping timeout so a half-open socket can never wedge CONNECTING state
    await withTimeout(client.ping(), 5000, 'redis ping');
    retryCount = 0;
    setState(STATUS.CONNECTED, { lastError: null, nextRetryAt: null, retryCount: 0 });
    logger.info('[redis] connected and PING ok');
    clearRetryTimer();
    return client;
  } catch (err) {
    const msg = err?.message || String(err) || 'unknown';
    logger.error(`[redis] connect failed: ${msg}`);
    // Tear down a potentially wedged client socket before retrying
    if (client && /timed out/i.test(msg)) {
      const staleClient = client;
      client = null;
      try { await staleClient.disconnect(); } catch {}
    }
    if (currentState !== STATUS.RETRYING) {
      setState(STATUS.DISCONNECTED, { lastError: msg });
      scheduleRetry(msg);
    } else if (!retryTimer) {
      scheduleRetry(msg);
    }
    throw err;
  }
}

export async function initRedis() {
  if (env.NODE_ENV === 'test') {
    setState(STATUS.CONNECTED, { lastError: null });
    logger.info('[redis] test env - marking CONNECTED without real connection');
    return null;
  }
  if (connectPromise) return connectPromise;
  connectPromise = connectInternal().catch(() => null).finally(() => {
    connectPromise = null;
  });
  return connectPromise;
}

export function getRedisClient() {
  return client;
}

export function isRedisAvailable() {
  // Allow test env
  if (env.NODE_ENV === 'test') return true;
  return health.isRedisAvailable() && client?.isOpen;
}

export async function ensureRedis() {
  if (isRedisAvailable()) return client;
  // Do NOT trigger connect from request path - just return null and let recovery manager handle
  return null;
}

export async function shutdownRedis() {
  shuttingDown = true;
  clearRetryTimer();
  if (client) {
    try {
      if (client.isOpen) {
        await client.quit();
        logger.info('[redis] quit ok');
      } else {
        // force disconnect if needed
        try { await client.disconnect(); } catch (_) {}
      }
    } catch (e) {
      logger.warn(`[redis] shutdown error: ${e.message}`);
    }
    client = null;
  }
  setState(STATUS.DISCONNECTED, { lastError: 'shutdown' });
}

// For testing: reset state
export function __resetForTest() {
  shuttingDown = false;
  clearRetryTimer();
  retryCount = 0;
  currentState = STATUS.DISCONNECTED;
  connectPromise = null;
  // not closing client in test reset to avoid side effects - caller should handle
}
