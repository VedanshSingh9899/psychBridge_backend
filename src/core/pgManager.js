// src/core/pgManager.js
// Centralized Postgres pool health and single retry loop with exponential backoff.
// Does NOT spam reconnect on every request.

import pg from 'pg';
import env from '../config/env.js';
import health, { STATUS } from './health.js';
import logger from '../utils/logger.js';
import { computeBackoff } from './retry.js';

let pool = null;
let retryTimer = null;
let checkPromise = null;
let shuttingDown = false;

let currentState = STATUS.DISCONNECTED;
let retryCount = 0;

function setState(status, extra = {}) {
  currentState = status;
  health.setPostgresStatus(status, { retryCount, ...extra });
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
    logger.info(`[postgres] retry already scheduled, skipping duplicate (reason: ${reason})`);
    return;
  }
  if (currentState === STATUS.CONNECTING) {
    logger.info('[postgres] already CONNECTING, not scheduling another retry');
    return;
  }
  const delay = computeBackoff(retryCount, env.PG_RETRY_MIN_MS, env.PG_RETRY_MAX_MS, env.PG_RETRY_FACTOR);
  const nextAt = Date.now() + delay;
  setState(STATUS.RETRYING, { nextRetryAt: nextAt, lastError: reason || null });
  logger.warn(`[postgres] scheduling reconnect #${retryCount + 1} in ${delay}ms (reason: ${reason || 'unknown'})`);
  retryTimer = setTimeout(async () => {
    retryTimer = null;
    retryCount++;
    try {
      await checkConnection();
    } catch {}
  }, delay);
  if (retryTimer.unref) retryTimer.unref();
}

function createPool() {
  if (pool) return pool;
  const sslConfig = env.PG_SSL
    ? { rejectUnauthorized: Boolean(env.PG_SSL_REJECT_UNAUTHORIZED) }
    : false;

  const baseConfig = {
    max: Number(env.PG_POOL_MAX) || 10,
    idleTimeoutMillis: Number(env.PG_IDLE_TIMEOUT_MS) || 30000,
    connectionTimeoutMillis: Number(env.PG_CONN_TIMEOUT_MS) || 10000,
    query_timeout: Number(env.PG_QUERY_TIMEOUT_MS) || 15000,
    statement_timeout: Number(env.PG_STATEMENT_TIMEOUT_MS) || 15000,
    ...(sslConfig ? { ssl: sslConfig } : {}),
  };

  pool = env.DATABASE_URL
    ? new pg.Pool({
        connectionString: env.DATABASE_URL,
        ...baseConfig,
      })
    : new pg.Pool({
        host: env.PG_HOST || 'localhost',
        port: Number(env.PG_PORT) || 5432,
        user: env.PG_USER || 'postgres',
        password: env.PG_PASSWORD || 'postgres',
        database: env.PG_DATABASE || 'psycbridge',
        ...baseConfig,
      });

  pool.on('error', (err) => {
    // Background error (idle client)
    logger.error(`[postgres] pool error: ${err.message}`);
    if (shuttingDown) return;
    if (currentState === STATUS.RETRYING || currentState === STATUS.DISCONNECTED) {
      if (!retryTimer) scheduleRetry(err.message);
      return;
    }
    setState(STATUS.DISCONNECTED, { lastError: err.message });
    scheduleRetry(err.message);
  });

  return pool;
}

async function checkConnection() {
  if (shuttingDown) return;
  if (currentState === STATUS.CONNECTING) {
    logger.info('[postgres] checkConnection deduplicated (already CONNECTING)');
    return;
  }
  if (checkPromise) return checkPromise;

  setState(STATUS.CONNECTING);
  clearRetryTimer();

  checkPromise = (async () => {
    try {
      const p = createPool();
      const client = await p.connect();
      try {
        await client.query('SELECT 1 as ok');
      } finally {
        client.release();
      }
      retryCount = 0;
      setState(STATUS.CONNECTED, { lastError: null, nextRetryAt: null, retryCount: 0 });
      logger.info('[postgres] connected and SELECT 1 ok');
      clearRetryTimer();
      return true;
    } catch (err) {
      logger.error(`[postgres] connection check failed: ${err.message}`);
      setState(STATUS.DISCONNECTED, { lastError: err.message });
      scheduleRetry(err.message);
      return false;
    } finally {
      checkPromise = null;
    }
  })();

  return checkPromise;
}

export async function initPostgres() {
  if (env.NODE_ENV === 'test') {
    setState(STATUS.CONNECTED, { lastError: null });
    logger.info('[postgres] test env - marking CONNECTED');
    // still create a pool for mocks? In test they mock pool.query
    createPool();
    return pool;
  }
  createPool();
  // fire health check non-blocking if fails, retry will handle
  await checkConnection();
  return pool;
}

export function getPool() {
  if (!pool) createPool();
  return pool;
}

export function isPostgresAvailable() {
  if (env.NODE_ENV === 'test') return true;
  return health.isPostgresAvailable();
}

export async function shutdownPostgres() {
  shuttingDown = true;
  clearRetryTimer();
  if (pool) {
    try {
      await pool.end();
      logger.info('[postgres] pool ended');
    } catch (e) {
      logger.warn(`[postgres] shutdown error: ${e.message}`);
    }
    pool = null;
  }
  setState(STATUS.DISCONNECTED, { lastError: 'shutdown' });
}

export function __resetForTest() {
  shuttingDown = false;
  clearRetryTimer();
  retryCount = 0;
  currentState = STATUS.DISCONNECTED;
  checkPromise = null;
}
