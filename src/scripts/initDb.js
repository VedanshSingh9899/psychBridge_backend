// src/scripts/initDb.js
// Idempotently applies psycbridge-schema.sql and optionally seeds an initial admin account
// when ADMIN_SEED_EMAIL and ADMIN_SEED_PASSWORD (>= 12 chars) are provided.
// Safe to run repeatedly (Pre-Deploy Command, CLI `npm run db:init`, or `AUTO_INIT_DB=true`).

import fs from 'node:fs/promises';
import path from 'node:path';
import bcrypt from 'bcryptjs';
import { getPool, shutdownPostgres } from '../core/pgManager.js';
import { normalizeEmail } from '../modules/professionals/validators.js';
import logger from '../utils/logger.js';

const SCHEMA_PATH = path.resolve(import.meta.dirname, '..', '..', 'psycbridge-schema.sql');

export async function runDbInit({ closePool = false } = {}) {
  const pool = getPool();
  try {
    const sql = await fs.readFile(SCHEMA_PATH, 'utf8');
    logger.info(`[db:init] applying schema from ${SCHEMA_PATH}`);
    await pool.query(sql);
    logger.info('[db:init] PostgreSQL schema verified/applied successfully');

    const rawEmail = process.env.ADMIN_SEED_EMAIL;
    const password = String(process.env.ADMIN_SEED_PASSWORD || '');
    const role = String(process.env.ADMIN_SEED_ROLE || 'super_admin').trim();

    if (rawEmail && password) {
      const email = normalizeEmail(rawEmail);
      if (!email) {
        logger.warn('[db:init] ADMIN_SEED_EMAIL is not a valid email address; skipping admin seed');
      } else if (password.length < 12) {
        logger.warn('[db:init] ADMIN_SEED_PASSWORD must be at least 12 characters; skipping admin seed');
      } else if (!['super_admin', 'clinical_reviewer'].includes(role)) {
        logger.warn(`[db:init] ADMIN_SEED_ROLE="${role}" invalid; must be super_admin or clinical_reviewer`);
      } else {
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
        const row = res.rows[0];
        logger.info(`[db:init] admin account ensured: email=${row.email} role=${row.primary_role} id=${row.id}`);
      }
    }
    return true;
  } finally {
    if (closePool) {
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
