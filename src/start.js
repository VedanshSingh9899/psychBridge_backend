// src/start.js
// Production process supervisor for Docker & Render deployments.
// Controlled via START_MODE:
//   - "all"    (default): Runs both API (`src/index.js`) and Central Worker Manager (`src/worker/worker.js`)
//                         in the same container with shared storage & localhost TCP health socket (:4500).
//                         Ideal for single-service Render (including Free Tier) or single-container Docker.
//   - "api"             : Runs only the Express HTTP API server (`src/index.js`).
//   - "worker"          : Runs only the Central Worker Manager (`src/worker/worker.js`).

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import env from './config/env.js';
import { runDbInit } from './scripts/initDb.js';
import logger from './utils/logger.js';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
let embeddedRedisChild = null;
let embeddedPgStarted = false;

function shouldStartEmbeddedServices() {
  const mode = (process.env.EMBEDDED_SERVICES || 'false').trim().toLowerCase();
  if (mode === 'true') return true;
  if (mode === 'false') return false;
  // "auto": start embedded Postgres & Redis if external URLs are not configured
  const hasExternalDb = Boolean((process.env.DATABASE_URL || '').trim()) || (process.env.PG_HOST && process.env.PG_HOST !== 'localhost' && process.env.PG_HOST !== '127.0.0.1');
  const hasExternalRedis = Boolean((process.env.REDIS_URL || '').trim()) && !/^redis:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(process.env.REDIS_URL.trim());
  return !hasExternalDb && !hasExternalRedis;
}

function startEmbeddedServicesIfNeeded() {
  if (!shouldStartEmbeddedServices()) return;

  logger.info('[launcher] starting embedded Redis & PostgreSQL inside container');

  // 1. Start Redis
  embeddedRedisChild = spawn('su-exec', ['redis', 'redis-server', '--dir', '/var/lib/redis', '--maxmemory-policy', 'noeviction'], {
    stdio: 'ignore',
  });
  process.env.REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';

  // 2. Initialize & start PostgreSQL
  const pgData = '/var/lib/postgresql/data';
  if (!fs.existsSync(path.join(pgData, 'PG_VERSION'))) {
    logger.info('[launcher] initializing embedded PostgreSQL data directory');
    execFileSync('su-exec', ['postgres', 'initdb', '-D', pgData, '--auth=trust'], { stdio: 'inherit' });
  }
  execFileSync('su-exec', ['postgres', 'pg_ctl', '-D', pgData, '-l', '/tmp/postgres.log', '-o', '-k /run/postgresql', 'start'], {
    stdio: 'inherit',
  });
  embeddedPgStarted = true;

  // Ensure database exists
  try {
    execFileSync('su-exec', ['postgres', 'psql', '-h', '/run/postgresql', '-tc', "SELECT 1 FROM pg_database WHERE datname='psycbridge'"], {
      stdio: 'pipe',
    });
    const out = execFileSync('su-exec', ['postgres', 'psql', '-h', '/run/postgresql', '-tAc', "SELECT 1 FROM pg_database WHERE datname='psycbridge'"], {
      encoding: 'utf8',
    }).trim();
    if (out !== '1') {
      execFileSync('su-exec', ['postgres', 'createdb', '-h', '/run/postgresql', 'psycbridge'], { stdio: 'inherit' });
    }
  } catch (err) {
    logger.warn(`[launcher] embedded createdb check: ${err.message}`);
  }

  process.env.PG_HOST = '127.0.0.1';
  process.env.PG_PORT = '5432';
  process.env.PG_USER = 'postgres';
  process.env.PG_DATABASE = 'psycbridge';
  process.env.PG_SSL = 'false';
  process.env.DATABASE_URL = 'postgresql://postgres@127.0.0.1:5432/psycbridge';
  logger.info('[launcher] embedded Redis (127.0.0.1:6379) & PostgreSQL (127.0.0.1:5432/psycbridge) ready');
}

function stopEmbeddedServices() {
  if (embeddedRedisChild && !embeddedRedisChild.killed) {
    try { embeddedRedisChild.kill('SIGTERM'); } catch {}
  }
  if (embeddedPgStarted) {
    try {
      execFileSync('su-exec', ['postgres', 'pg_ctl', '-D', '/var/lib/postgresql/data', 'stop', '-m', 'fast'], { stdio: 'ignore' });
    } catch {}
  }
}

function ensureStorageDirectories() {
  const dirs = [
    path.join(ROOT_DIR, 'storage', 'kyc', 'incoming'),
    path.join(ROOT_DIR, 'storage', 'kyc', 'vault'),
    path.join(ROOT_DIR, 'src', 'storage', 'raw'),
    path.join(ROOT_DIR, 'src', 'storage', 'processed'),
    path.resolve(env.KYC_STORAGE_DIR, 'incoming'),
    path.resolve(env.KYC_STORAGE_DIR, 'vault'),
  ];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

async function maybeInitDb() {
  if (!env.AUTO_INIT_DB) return;
  try {
    await runDbInit({ closePool: true });
  } catch (err) {
    logger.warn(`[launcher] AUTO_INIT_DB failed (continuing startup; DB retry loop will recover): ${err.message}`);
  }
}

function startSupervisorAll() {
  let shuttingDown = false;
  let apiChild = null;
  let workerChild = null;
  let workerRestartCount = 0;
  let workerWindowStart = Date.now();
  let workerRestartTimer = null;

  function spawnWorker() {
    if (shuttingDown) return;
    workerChild = spawn(process.execPath, [path.join(ROOT_DIR, 'src', 'worker', 'worker.js')], {
      cwd: ROOT_DIR,
      env: { ...process.env, WORKER_SOCKET_HOST: process.env.WORKER_SOCKET_HOST || '127.0.0.1' },
      stdio: 'inherit',
    });

    workerChild.on('exit', (code, signal) => {
      if (shuttingDown) return;
      logger.warn(`[launcher] worker process exited (code=${code}, signal=${signal})`);

      const now = Date.now();
      if (now - workerWindowStart > env.WORKER_RESTART_WINDOW_MS) {
        workerRestartCount = 0;
        workerWindowStart = now;
      }
      workerRestartCount += 1;

      if (workerRestartCount > env.WORKER_MAX_RESTARTS) {
        logger.error(`[launcher] worker exceeded restart budget (${env.WORKER_MAX_RESTARTS}); keeping API online in degraded mode`);
        return;
      }

      const delay = Math.min(30000, 1000 * 2 ** (workerRestartCount - 1));
      logger.info(`[launcher] restarting worker process in ${delay}ms (attempt ${workerRestartCount}/${env.WORKER_MAX_RESTARTS})`);
      workerRestartTimer = setTimeout(spawnWorker, delay);
      if (workerRestartTimer.unref) workerRestartTimer.unref();
    });
  }

  function spawnApi() {
    apiChild = spawn(process.execPath, [path.join(ROOT_DIR, 'src', 'index.js')], {
      cwd: ROOT_DIR,
      env: { ...process.env, WORKER_SOCKET_HOST: process.env.WORKER_SOCKET_HOST || '127.0.0.1' },
      stdio: 'inherit',
    });

    apiChild.on('exit', (code, signal) => {
      if (shuttingDown) return;
      logger.error(`[launcher] API process exited (code=${code}, signal=${signal}); shutting down container`);
      shutdown('SIGTERM', code ?? 1);
    });
  }

  function shutdown(signal = 'SIGTERM', exitCode = 0) {
    if (shuttingDown) return;
    shuttingDown = true;
    if (workerRestartTimer) clearTimeout(workerRestartTimer);
    logger.info(`[launcher] forwarding ${signal} to API and Worker processes`);

    const waitPromises = [];
    for (const child of [apiChild, workerChild]) {
      if (child && child.exitCode === null && !child.killed) {
        waitPromises.push(
          new Promise((resolve) => {
            child.once('exit', () => resolve());
            try {
              child.kill(signal);
            } catch {
              resolve();
            }
          }),
        );
      }
    }

    const forceTimer = setTimeout(() => {
      logger.warn('[launcher] force exiting after graceful timeout');
      process.exit(exitCode);
    }, 8000);
    if (forceTimer.unref) forceTimer.unref();

    Promise.allSettled(waitPromises).then(() => {
      clearTimeout(forceTimer);
      stopEmbeddedServices();
      process.exit(exitCode);
    });
  }

  process.on('SIGTERM', () => shutdown('SIGTERM', 0));
  process.on('SIGINT', () => shutdown('SIGINT', 0));

  logger.info('[launcher] START_MODE=all -> launching Central Worker Manager + HTTP API');
  spawnWorker();
  spawnApi();
}

async function boot() {
  ensureStorageDirectories();
  startEmbeddedServicesIfNeeded();
  const mode = (env.START_MODE || 'all').toLowerCase();

  if (mode === 'worker') {
    logger.info('[launcher] START_MODE=worker -> launching Central Worker Manager only');
    const workerMod = await import('./worker/worker.js');
    await workerMod.start();
    return;
  }

  await maybeInitDb();

  if (mode === 'api') {
    logger.info('[launcher] START_MODE=api -> launching HTTP API only');
    await import('./index.js');
    return;
  }

  startSupervisorAll();
}

boot().catch((err) => {
  logger.error(`[launcher] fatal boot error: ${err.message}\n${err.stack}`);
  process.exit(1);
});
