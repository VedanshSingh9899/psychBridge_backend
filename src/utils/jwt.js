import jwt from 'jsonwebtoken';
import env from '../config/env.js';
import { pool } from '../db/postgress.js';
import health from '../core/health.js';
import logger from './logger.js';

const JWT_SECRET = env.JWT_SECRET;
const JWT_EXPIRES_IN = env.JWT_EXPIRES_IN || '1h';
const JWT_REFRESH_EXPIRES_IN = env.JWT_REFRESH_EXPIRES_IN || '7d';

export function signAccessToken(payload) {
  return jwt.sign(
    {
      ...payload,
      token_type: 'access',
    },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

export function signRefreshToken(payload) {
  return jwt.sign(
    {
      ...payload,
      token_type: 'refresh',
    },
    JWT_SECRET,
    { expiresIn: JWT_REFRESH_EXPIRES_IN }
  );
}

export function verifyAccessToken(token) {
  const decoded = jwt.verify(token, JWT_SECRET);

  if (decoded.token_type !== 'access') {
    throw new Error('Invalid token type');
  }

  return decoded;
}

export function verifyRefreshToken(token) {
  const decoded = jwt.verify(token, JWT_SECRET);

  if (decoded.token_type !== 'refresh') {
    throw new Error('Invalid token type');
  }

  return decoded;
}

export async function isTokenBlacklisted(token) {
  // If DB unavailable, conservatively treat token as not blacklisted but log
  if (health.getPostgresStatus() !== 'CONNECTED' && process.env.NODE_ENV !== 'test') {
    logger.warn('[jwt] postgres unavailable - skipping blacklist check');
    return false;
  }
  try {
    const result = await pool.query(
      'SELECT 1 FROM blacklisted_tokens WHERE token = $1 LIMIT 1',
      [token]
    );
    return result.rowCount > 0;
  } catch (err) {
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout/i.test(err.message);
    if (isConnError) {
      logger.warn(`[jwt] postgres unavailable during blacklist check: ${err.message}`);
      return false; // Fail open: allow request but will be retried via recovery
    }
    throw err;
  }
}

export async function blacklistToken(token) {
  if (health.getPostgresStatus() !== 'CONNECTED' && process.env.NODE_ENV !== 'test') {
    logger.warn('[jwt] postgres unavailable - skipping blacklist insert');
    return;
  }
  try {
    await pool.query(
      `
        INSERT INTO blacklisted_tokens (token)
        VALUES ($1)
        ON CONFLICT (token) DO NOTHING
      `,
      [token]
    );
  } catch (err) {
    const isConnError = /ECONNREFUSED|ETIMEDOUT/i.test(err.message);
    if (isConnError) {
      logger.warn(`[jwt] postgres unavailable during blacklist insert: ${err.message}`);
      return;
    }
    throw err;
  }
}