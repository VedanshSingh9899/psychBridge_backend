// backend/src/modules/bookings/middleware.js
// Shared authentication, CSRF, DB error normalization, and Express helpers
// reused by both the `bookings` and `video` modules (eliminates duplicated auth/CSRF guards).

import crypto from 'node:crypto';
import env from '../../config/env.js';
import logger from '../../utils/logger.js';
import { sanitizeUrlForLog } from '../../utils/logSanitizer.js';
import { COOKIES as PRO_COOKIES, isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { SEEKER_COOKIES, SEEKER_JWT_SCOPE } from '../seekers/tokens.js';

const PG_UNAVAILABLE_CODES = new Set([
  '08000',
  '08003',
  '08006',
  '08001',
  '08004',
  '57P01',
  '57P02',
  '57P03',
  '53300',
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'ENOTFOUND',
  'EPIPE',
]);

export function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

/**
 * Classifies PostgreSQL connectivity/concurrency failures into safe,
 * operational HTTP errors without leaking internal database details.
 */
export function mapDatabaseError(err, context = 'database') {
  if (!err) return err;
  if (err.statusCode && err.code) return err;

  const pgCode = String(err.code || '').toUpperCase();
  const msg = String(err.message || '');

  if (pgCode === '23P01') {
    return httpError(
      409,
      'SLOT_UNAVAILABLE',
      'This time slot is already reserved. Please pick another slot.',
    );
  }
  if (pgCode === '40001' || pgCode === '40P01') {
    return httpError(
      409,
      'CONCURRENT_BOOKING_CONFLICT',
      'A concurrent update conflicted with this request. Please retry.',
    );
  }
  if (
    PG_UNAVAILABLE_CODES.has(pgCode) ||
    /connection terminated|timeout expired|connect ECONNREFUSED|remaining connection slots|cannot connect now|pool is closed/i.test(
      msg,
    )
  ) {
    logger.error(`[${context}] PostgreSQL unavailable (${pgCode || 'CONN_ERR'}): ${msg}`);
    return httpError(
      503,
      'DATABASE_UNAVAILABLE',
      'Database service is temporarily unavailable. Please try again shortly.',
    );
  }
  return err;
}

export function createRequireSeeker({ kv, config = env }) {
  return async (req, _res, next) => {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const authHeader = req.headers.authorization || '';
      const [scheme, bearer] = authHeader.split(' ');
      let token = null;
      let source = null;
      if (scheme === 'Bearer' && bearer) {
        token = bearer;
        source = 'bearer';
      } else if (cookies[SEEKER_COOKIES.ACCESS]) {
        token = cookies[SEEKER_COOKIES.ACCESS];
        source = 'cookie';
      }
      if (!token) {
        return next(httpError(401, 'NOT_AUTHENTICATED', 'Please sign in with Phone Number or Google to continue.'));
      }
      const decoded = verifyScopedJwt(token, [SEEKER_JWT_SCOPE], config);
      if (await isJtiRevoked(kv, decoded.jti)) {
        return next(httpError(401, 'TOKEN_REVOKED', 'Session has been revoked. Please sign in again.'));
      }
      if (decoded.role !== 'seeker') {
        return next(httpError(403, 'FORBIDDEN', 'This action requires a regular client account.'));
      }
      req.actor = { accountId: decoded.sub, role: 'seeker', jti: decoded.jti, exp: decoded.exp };
      req.authSource = source;
      req.cookies = cookies;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

export function createRequireSeekerOrPractitioner({ kv, config = env }) {
  return async (req, _res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const authHeader = req.headers.authorization || '';
    const [scheme, bearer] = authHeader.split(' ');

    const candidates = [];
    if (scheme === 'Bearer' && bearer) {
      // When an explicit Bearer header is supplied, never silently fall back to ambient cookies
      candidates.push({ token: bearer, source: 'bearer' });
    } else {
      if (cookies[SEEKER_COOKIES.ACCESS]) {
        candidates.push({ token: cookies[SEEKER_COOKIES.ACCESS], source: 'cookie' });
      }
      if (cookies[PRO_COOKIES.ACCESS]) {
        candidates.push({ token: cookies[PRO_COOKIES.ACCESS], source: 'cookie' });
      }
    }

    let lastAuthErr = null;
    for (const c of candidates) {
      try {
        const decoded = verifyScopedJwt(c.token, [SEEKER_JWT_SCOPE, 'session'], config);
        if (await isJtiRevoked(kv, decoded.jti)) {
          lastAuthErr = httpError(401, 'TOKEN_REVOKED', 'Session has been revoked. Please sign in again.');
          continue;
        }
        if (decoded.role === 'seeker' || decoded.role === 'practitioner') {
          req.actor = {
            accountId: decoded.sub,
            role: decoded.role,
            jti: decoded.jti,
            exp: decoded.exp,
          };
          req.authSource = c.source;
          req.cookies = cookies;
          return next();
        }
        lastAuthErr = httpError(403, 'FORBIDDEN', 'Only booking participants may access this resource.');
      } catch (err) {
        if (err?.statusCode === 503) {
          return next(err);
        }
        lastAuthErr = err;
      }
    }

    if (lastAuthErr && lastAuthErr.statusCode === 403) {
      return next(lastAuthErr);
    }
    return next(
      httpError(401, 'NOT_AUTHENTICATED', 'Sign in as the client or assigned psychologist to access this resource.'),
    );
  };
}

export function createParticipantCsrfGuard(config = env) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return (req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (req.authSource !== 'cookie') return next();
    const origin = req.headers.origin;
    if (origin && !allowlist.has(origin)) {
      return next(httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.'));
    }
    const cookies = req.cookies || parseCookies(req.headers.cookie);
    const cookieName = req.actor?.role === 'practitioner' ? PRO_COOKIES.CSRF : SEEKER_COOKIES.CSRF;
    const cookieToken = cookies[cookieName];
    const headerToken = req.headers['x-csrf-token'];
    if (!cookieToken || !headerToken || typeof headerToken !== 'string') {
      return next(httpError(403, 'CSRF_TOKEN_MISSING', 'Missing CSRF verification token.'));
    }
    const bufA = Buffer.from(cookieToken);
    const bufB = Buffer.from(headerToken);
    if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
      return next(httpError(403, 'CSRF_TOKEN_INVALID', 'Invalid CSRF verification token.'));
    }
    return next();
  };
}

export function createModuleErrorHandler(config = env, tag = 'module') {
  return (err, req, res, _next) => {
    const normalized = mapDatabaseError(err, tag);
    const status = normalized?.statusCode || normalized?.status || 500;
    const isServerErr = status >= 500;
    if (isServerErr) {
      logger.error(
        `[${tag}] ${req.method} ${sanitizeUrlForLog(req.originalUrl)} -> ${status} (${normalized?.code || 'INTERNAL_ERROR'}): ${normalized?.message}`,
      );
    }
    return res.status(status).json({
      success: false,
      error: {
        code: normalized?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message:
          isServerErr && config.NODE_ENV === 'production' && status === 500
            ? 'An unexpected server error occurred.'
            : normalized.message,
        ...(normalized?.fields ? { fields: normalized.fields } : {}),
        ...(normalized?.retryable !== undefined ? { retryable: normalized.retryable } : {}),
        ...(normalized?.details ? { details: normalized.details } : {}),
      },
    });
  };
}
