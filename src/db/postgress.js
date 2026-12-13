import env from '../config/env.js';
import { getPool, isPostgresAvailable } from '../core/pgManager.js';

// Backward compat export - now delegated to pgManager
// Pool lifecycle is managed centrally to avoid duplicate retry loops.

const pool = getPool();

// Keep connectPostgres for backward compat (used nowhere else)
async function connectPostgres() {
  try {
    const p = getPool();
    const client = await p.connect();
    await client.query("SELECT NOW()");
    client.release();
    console.log("✅ PostgreSQL connected");
  } catch (err) {
    console.error("❌ PostgreSQL connection failed:", err.message);
  }
}

export { pool, connectPostgres, isPostgresAvailable };
