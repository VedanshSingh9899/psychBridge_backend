// src/scripts/initDb.js
// Idempotently applies psycbridge-schema.sql and optionally seeds an initial admin account
// when ADMIN_SEED_EMAIL and ADMIN_SEED_PASSWORD (>= 12 chars) are provided.
// Uses a lightweight SHA-256 fingerprint table (`_psycbridge_boot_meta`) so repeat cold starts
// verify schema & admin seed status in a single fast query (~5ms) instead of re-running 1,000+
// lines of DDL and cost-12 bcrypt hashing on every Render container wake-up.

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { getPool, shutdownPostgres } from '../core/pgManager.js';
import { normalizeEmail } from '../modules/professionals/validators.js';
import logger from '../utils/logger.js';

const SCHEMA_PATH = path.resolve(import.meta.dirname, '..', '..', 'psycbridge-schema.sql');

const META_TABLE_DDL = `
  CREATE TABLE IF NOT EXISTS _psycbridge_boot_meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
`;

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

async function readBootMeta(pool) {
  const probe = await pool.query(`
    SELECT
      to_regclass('public.accounts') IS NOT NULL AS has_accounts,
      to_regclass('public._psycbridge_boot_meta') IS NOT NULL AS has_meta
  `);
  const row = probe.rows[0] || { has_accounts: false, has_meta: false };
  const meta = {};
  if (row.has_meta) {
    const res = await pool.query(
      `SELECT key, value FROM _psycbridge_boot_meta WHERE key IN ('schema_sha256', 'admin_seed_sha256')`,
    );
    for (const r of res.rows || []) {
      meta[r.key] = r.value;
    }
  }
  return { hasAccounts: Boolean(row.has_accounts), hasMeta: Boolean(row.has_meta), meta };
}

async function upsertBootMeta(pool, key, value) {
  await pool.query(META_TABLE_DDL);
  await pool.query(
    `INSERT INTO _psycbridge_boot_meta (key, value, updated_at)
     VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, value],
  );
}

export async function runDbInit({
  pool: customPool = null,
  closePool = false,
  force = false,
  schemaPath = SCHEMA_PATH,
  envVars = process.env,
} = {}) {
  const pool = customPool || getPool();
  let schemaApplied = false;
  let adminSeeded = false;

  try {
    const sql = await fs.readFile(schemaPath, 'utf8');
    const schemaHash = sha256(sql);

    let bootState = { hasAccounts: false, hasMeta: false, meta: {} };
    if (!force) {
      try {
        bootState = await readBootMeta(pool);
      } catch (probeErr) {
        logger.warn(`[db:init] fast-path probe skipped (${probeErr.message}); applying schema`);
      }
    }

    if (!force && bootState.hasAccounts && bootState.meta.schema_sha256 === schemaHash) {
      logger.info('[db:init] PostgreSQL schema already up to date (hash match) — skipped DDL');
    } else {
      logger.info(`[db:init] applying schema from ${schemaPath}`);
      await pool.query(sql);
      await upsertBootMeta(pool, 'schema_sha256', schemaHash).catch((e) => {
        logger.warn(`[db:init] could not record schema hash: ${e.message}`);
      });
      schemaApplied = true;
      logger.info('[db:init] PostgreSQL schema verified/applied successfully');
    }

    const rawEmail = envVars.ADMIN_SEED_EMAIL;
    const password = String(envVars.ADMIN_SEED_PASSWORD || '');
    const role = String(envVars.ADMIN_SEED_ROLE || 'super_admin').trim();

    if (rawEmail && password) {
      const email = normalizeEmail(rawEmail);
      if (!email) {
        logger.warn('[db:init] ADMIN_SEED_EMAIL is not a valid email address; skipping admin seed');
      } else if (password.length < 12) {
        logger.warn('[db:init] ADMIN_SEED_PASSWORD must be at least 12 characters; skipping admin seed');
      } else if (!['super_admin', 'clinical_reviewer', 'coordinator'].includes(role)) {
        logger.warn(`[db:init] ADMIN_SEED_ROLE="${role}" invalid; must be super_admin, clinical_reviewer, or coordinator`);
      } else {
        const adminSeedHash = sha256(`${role}:${email}:${password}`);
        let needsAdminSeed = force || bootState.meta.admin_seed_sha256 !== adminSeedHash;

        if (!needsAdminSeed) {
          const existsRes = await pool.query(
            `SELECT 1 FROM accounts WHERE email = $1 AND primary_role = $2 AND status = 'active' LIMIT 1`,
            [email, role],
          );
          if (existsRes.rowCount === 0) {
            needsAdminSeed = true;
          }
        }

        if (!needsAdminSeed) {
          logger.info('[db:init] admin account already synced (hash match) — skipped bcrypt');
        } else {
          const { default: bcrypt } = await import('bcryptjs');
          const passwordHash = await bcrypt.hash(password, 12);
          const res = await pool.query(
            `INSERT INTO accounts (primary_role, email, password_hash, auth_provider, email_verified_at, status)
             VALUES ($1, $2, $3, 'password', now(), 'active')
             ON CONFLICT (email) DO UPDATE SET
               primary_role      = EXCLUDED.primary_role,
               password_hash     = EXCLUDED.password_hash,
               auth_provider     = 'password',
               email_verified_at = COALESCE(accounts.email_verified_at, now()),
               status            = 'active'
             RETURNING id, email, primary_role, status`,
            [role, email, passwordHash],
          );
          await upsertBootMeta(pool, 'admin_seed_sha256', adminSeedHash).catch((e) => {
            logger.warn(`[db:init] could not record admin seed hash: ${e.message}`);
          });
          adminSeeded = true;
          const row = res.rows[0];
          logger.info(`[db:init] admin account ensured: email=${row.email} role=${row.primary_role} id=${row.id}`);
        }
      }
    }

    return { ok: true, schemaApplied, adminSeeded };
  } finally {
    if (closePool && !customPool) {
      await shutdownPostgres();
    }
  }
}

const isMain =
  process.argv[1] &&
  (import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/')) || process.argv[1].endsWith('initDb.js'));

if (isMain) {
  runDbInit({ closePool: true }).catch((err) => {
    logger.error(`[db:init] failed: ${err.message}`);
    process.exit(1);
  });
}
