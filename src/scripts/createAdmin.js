// backend/src/scripts/createAdmin.js
// CLI helper to create or update an active super_admin, clinical_reviewer, or coordinator account.
// Usage:
//   npm run create-admin -- --email admin@psycbridge.in --password "YourStrongPassword123!" --role super_admin

import bcrypt from 'bcryptjs';
import { getPool, shutdownPostgres } from '../core/pgManager.js';
import { normalizeEmail } from '../modules/professionals/validators.js';

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        out[key] = next;
        i++;
      } else {
        out[key] = 'true';
      }
    }
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const email = normalizeEmail(args.email || process.env.ADMIN_SEED_EMAIL);
  const password = String(args.password || process.env.ADMIN_SEED_PASSWORD || '');
  const role = String(args.role || 'super_admin').trim();

  if (!email) {
    console.error('Error: Provide a valid email via --email <email> (or ADMIN_SEED_EMAIL env var).');
    process.exit(1);
  }
  if (password.length < 12) {
    console.error('Error: Admin password must be at least 12 characters (--password <pw> or ADMIN_SEED_PASSWORD).');
    process.exit(1);
  }
  if (!['super_admin', 'clinical_reviewer', 'coordinator'].includes(role)) {
    console.error('Error: --role must be "super_admin", "clinical_reviewer", or "coordinator".');
    process.exit(1);
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const pool = getPool();

  try {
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
    console.log(`Admin account ready: id=${row.id} email=${row.email} role=${row.primary_role} status=${row.status}`);
  } finally {
    await shutdownPostgres();
  }
}

main().catch((err) => {
  console.error('Failed to create admin account:', err.message);
  process.exit(1);
});
