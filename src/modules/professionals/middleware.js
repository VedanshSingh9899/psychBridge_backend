// backend/src/modules/professionals/middleware.js
// Hardened Express middlewares scoped cleanly for decoupled Backend operation.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import multer from 'multer';
import env from '../../config/env.js';
import { sha256Hex } from '../../utils/crypto.js';
import { MAX_DOC_BYTES, validateSingleExtension } from '../../utils/fileSecurity.js';
import { incrWithWindow } from '../../utils/redisRateLimit.js';
import { COOKIES, isJtiRevoked, parseCookies, verifyScopedJwt } from './tokens.js';
import { DOC_KIND_SET } from './constants.js';
import { httpError } from './validators.js';

export function securityHeadersMiddleware(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('Cache-Control', 'no-store');
  if (env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  }
  next();
}

export function createCorsOptions(config = env) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return {
    origin(origin, cb) {
      // Allow server-to-server / CLI / contract test requests with no Origin header
      if (!origin) return cb(null, true);
      if (allowlist.has(origin)) return cb(null, true);
      return cb(httpError(403, 'CORS_ORIGIN_DENIED', 'Origin is not permitted.'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    maxAge: 600,
  };
}

/**
 * Per-route Redis rate limiter keyed by hashed client IP.
 * Fails closed when failClosed=true (used on OTP & login routes).
 */
export function createScopedRateLimiter({ kv, bucket, max, windowSec, failClosed = true }) {
  return async (req, res, next) => {
    try {
      if (!kv || kv.isOpen === false) {
        if (failClosed) {
          return next(httpError(503, 'SERVICE_UNAVAILABLE', 'Rate limit service temporarily unavailable.'));
        }
        return next();
      }
      const ipHash = sha256Hex(req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 24);
      const key = `pb:rl:${bucket}:${ipHash}`;
      const { count, remainingTtlSec } = await incrWithWindow(kv, key, windowSec);
      if (count > max) {
        res.setHeader('Retry-After', String(remainingTtlSec));
        return next(httpError(429, 'RATE_LIMITED', 'Too many requests. Please try again shortly.'));
      }
      return next();
    } catch (err) {
      if (failClosed) {
        return next(httpError(503, 'SERVICE_UNAVAILABLE', 'Rate limit service temporarily unavailable.'));
      }
      return next();
    }
  };
}

/**
 * Reads either Authorization: Bearer <token> OR HttpOnly cookie (`pb_pro_access` / `pb_pro_onboarding`).
 * Records `req.authSource = 'bearer' | 'cookie'` so CSRF protection applies whenever cookies carry auth.
 */
export function createRequireAuth({ kv, config = env, allowedScopes = ['session'], allowedRoles = null }) {
  return async (req, _res, next) => {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const authHeader = req.headers.authorization || '';
      const [scheme, bearerToken] = authHeader.split(' ');

      let token = null;
      let source = null;
      if (scheme === 'Bearer' && bearerToken) {
        token = bearerToken;
        source = 'bearer';
      } else if (allowedScopes.includes('session') && cookies[COOKIES.ACCESS]) {
        token = cookies[COOKIES.ACCESS];
        source = 'cookie';
      } else if (allowedScopes.includes('onboarding') && cookies[COOKIES.ONBOARDING]) {
        token = cookies[COOKIES.ONBOARDING];
        source = 'cookie';
      }

      if (!token) {
        return next(httpError(401, 'NOT_AUTHENTICATED', 'Authentication is required.'));
      }

      const decoded = verifyScopedJwt(token, allowedScopes, config);
      if (await isJtiRevoked(kv, decoded.jti)) {
        return next(httpError(401, 'TOKEN_REVOKED', 'Session has been revoked. Please sign in again.'));
      }
      if (Array.isArray(allowedRoles) && !allowedRoles.includes(decoded.role)) {
        return next(httpError(403, 'FORBIDDEN', 'You do not have permission to perform this action.'));
      }

      req.actor = {
        accountId: decoded.sub,
        role: decoded.role,
        status: decoded.status || null,
        provisionalCode: decoded.provisional_code || null,
        scope: decoded.scope,
        jti: decoded.jti,
        exp: decoded.exp,
      };
      req.authSource = source;
      req.cookies = cookies;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * Double-submit CSRF guard enforced on cookie-authenticated mutations.
 */
export function createCsrfGuard(config = env) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return (req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (req.authSource !== 'cookie') return next();

    const origin = req.headers.origin;
    if (origin && !allowlist.has(origin)) {
      return next(httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.'));
    }

    const cookies = req.cookies || parseCookies(req.headers.cookie);
    const cookieToken = cookies[COOKIES.CSRF];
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

/**
 * Stages KYC files into `<storage.incomingDir>/<random-uuid>.<ext>`.
 * Never uses the user-supplied filename on disk. The KYC worker subsequently
 * checks binary magic bytes, computes SHA-256, renames safely, and moves to the vault.
 */
export function createKycUploadMiddleware(storage) {
  const incomingDir = storage.incomingDir || path.resolve(env.KYC_STORAGE_DIR, 'incoming');

  const diskStorage = multer.diskStorage({
    destination(_req, _file, cb) {
      fs.mkdir(incomingDir, { recursive: true }, (err) => cb(err, incomingDir));
    },
    filename(_req, file, cb) {
      const check = validateSingleExtension(file.originalname);
      const ext = check.valid ? check.ext : '.bin';
      cb(null, `${crypto.randomUUID()}${ext}`);
    },
  });

  const upload = multer({
    storage: diskStorage,
    limits: { fileSize: MAX_DOC_BYTES, files: 1, fields: 5 },
    fileFilter(req, file, cb) {
      const docKind = String(req.body?.docKind || req.query?.docKind || '').trim();
      if (docKind && !DOC_KIND_SET.has(docKind)) {
        return cb(httpError(400, 'INVALID_DOC_KIND', `docKind must be one of: ${[...DOC_KIND_SET].join(', ')}`));
      }
      const isSignature = docKind === 'signature';
      const check = validateSingleExtension(file.originalname, { isSignature });
      if (!check.valid) {
        return cb(httpError(400, 'INVALID_FILE_TYPE', check.reason));
      }
      return cb(null, true);
    },
  });

  return upload.single('file');
}

export function requestMeta(req) {
  return {
    ipHash: sha256Hex(req.ip || req.socket?.remoteAddress || 'unknown'),
    userAgent: String(req.headers['user-agent'] || '').slice(0, 255) || null,
    origin: req.headers?.origin || req.headers?.referer || null,
  };
}
