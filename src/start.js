// src/start.js
// Single-process production launcher for Docker & Render deployments.
// Eliminates multi-process V8 boot storms on constrained Free Tier containers (0.1 vCPU / 512 MB RAM):
//   - "all"    (default): Runs the Express HTTP API directly in-process (sharing one PG pool & Redis client)
//                         and only lazily starts the single `kyc-document-worker` in-process if
//                         KYC_WORKER_MODE=queue (zero child Node processes, zero startup DDL).
//   - "api"             : Runs only the Express HTTP API server in-process.
//   - "worker"          : Runs only the standalone Central Worker Manager (`src/worker/worker.js`).
// Note: Schema changes are applied manually via exact ALTER SQL commands (or `npm run db:init` once on a fresh DB).

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import env from './config/env.js';
import health, { WORKER_STATUS } from './core/health.js';
import logger from './utils/logger.js';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
let embeddedRedisChild = null;
let embeddedPgStarted = false;
const inProcessWorkers = new Map();
const inProcessWorkerStarts = new Map();
let shuttingDown = false;

function shouldStartEmbeddedServices() {
  const mode = (process.env.EMBEDDED_SERVICES || 'false').trim().toLowerCase();
  if (mode === 'true') return true;
  if (mode === 'false') return false;
  // "auto": start embedded Postgres & Redis if external URLs are not configured
  const hasExternalDb =
    Boolean((process.env.DATABASE_URL || '').trim()) ||
    (process.env.PG_HOST && process.env.PG_HOST !== 'localhost' && process.env.PG_HOST !== '127.0.0.1');
  const hasExternalRedis =
    Boolean((process.env.REDIS_URL || '').trim()) &&
    !/^redis:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(process.env.REDIS_URL.trim());
  return !hasExternalDb && !hasExternalRedis;
}

function startEmbeddedServicesIfNeeded() {
  if (!shouldStartEmbeddedServices()) return;

  logger.info('[launcher] starting embedded Redis & PostgreSQL inside container');

  embeddedRedisChild = spawn(
    'su-exec',
    ['redis', 'redis-server', '--dir', '/var/lib/redis', '--maxmemory-policy', 'noeviction'],
    { stdio: 'ignore' },
  );
  process.env.REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379';

  const pgData = '/var/lib/postgresql/data';
  if (!fs.existsSync(path.join(pgData, 'PG_VERSION'))) {
    logger.info('[launcher] initializing embedded PostgreSQL data directory');
    execFileSync('su-exec', ['postgres', 'initdb', '-D', pgData, '--auth=trust'], { stdio: 'inherit' });
  }
  execFileSync(
    'su-exec',
    ['postgres', 'pg_ctl', '-D', pgData, '-l', '/tmp/postgres.log', '-o', '-k /run/postgresql', 'start'],
    { stdio: 'inherit' },
  );
  embeddedPgStarted = true;

  try {
    const out = execFileSync(
      'su-exec',
      ['postgres', 'psql', '-h', '/run/postgresql', '-tAc', "SELECT 1 FROM pg_database WHERE datname='psycbridge'"],
      { encoding: 'utf8' },
    ).trim();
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
    try {
      embeddedRedisChild.kill('SIGTERM');
    } catch {}
  }
  if (embeddedPgStarted) {
    try {
      execFileSync('su-exec', ['postgres', 'pg_ctl', '-D', '/var/lib/postgresql/data', 'stop', '-m', 'fast'], {
        stdio: 'ignore',
      });
    } catch {}
  }
}

function ensureStorageDirectories() {
  const dirs = [
    path.join(ROOT_DIR, 'storage', 'kyc', 'incoming'),
    path.join(ROOT_DIR, 'storage', 'kyc', 'vault'),
    path.resolve(env.KYC_STORAGE_DIR, 'incoming'),
    path.resolve(env.KYC_STORAGE_DIR, 'vault'),
  ];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

async function startInProcessWorker(def) {
  if (shuttingDown || inProcessWorkers.has(def.name)) return;
  if (inProcessWorkerStarts.has(def.name)) {
    return inProcessWorkerStarts.get(def.name);
  }
  const startPromise = (async () => {
    try {
      const { getWorkerConnectionOptions } = await import('./worker/bullmqConnection.js');
      if (shuttingDown || inProcessWorkers.has(def.name)) return;
      const instance = def.create();
      await instance.start(getWorkerConnectionOptions(env));
      if (shuttingDown) {
        await instance.stop().catch(() => {});
        return;
      }
      inProcessWorkers.set(def.name, instance);
      health.setWorkerStatus(def.name, WORKER_STATUS.READY);
      logger.info(`[launcher] in-process ${def.name} ready`);
    } catch (err) {
      logger.warn(`[launcher] in-process ${def.name} start deferred: ${err.message}`);
      health.setWorkerStatus(def.name, WORKER_STATUS.UNAVAILABLE, err.message);
    } finally {
      inProcessWorkerStarts.delete(def.name);
    }
  })();
  inProcessWorkerStarts.set(def.name, startPromise);
  return startPromise;
}

function shouldRunInProcessKycWorker() {
  if (env.KYC_WORKER_MODE !== 'queue') return false;
  // Remote object storage (R2/S3) uploads run inline in the API process that holds the staged temp file,
  // so booting an idle in-process kyc-document-worker wastes a blocking Redis connection & RAM on Free Tier.
  const storageMode = String(env.STORAGE_PROVIDER || env.KYC_STORAGE_PROVIDER || '').trim().toLowerCase();
  return !['r2', 's3', 'cloudflare_r2'].includes(storageMode);
}

async function startInProcessWorkers() {
  if (shuttingDown) return;
  if (shouldRunInProcessKycWorker() && !inProcessWorkers.has('kyc-document-worker')) {
    const { kycDocumentWorkerDef } = await import('./worker/workers/kycDocument.worker.js');
    await startInProcessWorker(kycDocumentWorkerDef);
  }
  if (env.BOOKING_WORKER_ENABLED && !inProcessWorkers.has('booking-video-worker')) {
    const { bookingVideoWorkerDef } = await import('./worker/workers/bookingVideo.worker.js');
    await startInProcessWorker(bookingVideoWorkerDef);
  }
}

function attachInProcessWorkersWhenRedisReady() {
  const needsKycWorker = shouldRunInProcessKycWorker();
  const needsBookingWorker = Boolean(env.BOOKING_WORKER_ENABLED);
  if (!needsKycWorker && !needsBookingWorker) {
    return;
  }

  // Defer worker startup slightly so the API handles immediate post-cold-start traffic at full CPU
  const trigger = () => {
    if (shuttingDown || !health.isRedisAvailable()) return;
    void startInProcessWorkers();
  };

  if (health.isRedisAvailable()) {
    const t = setTimeout(trigger, 250);
    if (t.unref) t.unref();
  }

  health.on('change', (snap) => {
    if (snap.redis.status === 'CONNECTED' && !shuttingDown) {
      trigger();
    }
  });
}

async function boot() {
  const bootStart = Date.now();
  ensureStorageDirectories();
  startEmbeddedServicesIfNeeded();
  const mode = (env.START_MODE || 'all').toLowerCase();

  if (mode === 'worker') {
    logger.info('[launcher] START_MODE=worker -> launching Central Worker Manager only');
    const workerMod = await import('./worker/worker.js');
    await workerMod.start();
    return;
  }

  // Orchestrate HTTP API in-process so Render Free Tier boots ONE Node.js runtime instead of THREE.
  process.env.PSYCBRIDGE_MANUAL_START = '1';
  const { startServer, gracefulShutdown } = await import('./app.js');

  const shutdown = async (signal = 'SIGTERM') => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info(`[launcher] shutting down (${signal})`);
    for (const [name, instance] of [...inProcessWorkers.entries()]) {
      inProcessWorkers.delete(name);
      await instance.stop().catch((e) => logger.warn(`[launcher] ${name} stop error: ${e.message}`));
    }
    await gracefulShutdown(signal, { exit: false }).catch((e) =>
      logger.warn(`[launcher] app shutdown error: ${e.message}`),
    );
    stopEmbeddedServices();
    setTimeout(() => process.exit(0), 150);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  const connectExternalWorkerSocket =
    mode === 'api' && (env.KYC_WORKER_MODE === 'queue' || Boolean(env.BOOKING_WORKER_ENABLED));

  // Start HTTP server immediately while PG + Redis pools connect in parallel
  await startServer({ connectWorkerSocket: connectExternalWorkerSocket });

  if (mode === 'all') {
    attachInProcessWorkersWhenRedisReady();
  }

  logger.info(
    `[launcher] boot ready in ${Date.now() - bootStart}ms (mode=${mode}, kycWorker=${env.KYC_WORKER_MODE}, bookingWorker=${Boolean(env.BOOKING_WORKER_ENABLED)})`,
  );
}

boot().catch((err) => {
  logger.error(`[launcher] fatal boot error: ${err.message}\n${err.stack}`);
  process.exit(1);
});
