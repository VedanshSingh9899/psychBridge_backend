// backend/src/modules/seekers/routes.js
// Express router factory mounted at `/api/v1/seekers`.
// Provides seeker phone-OTP login, session refresh/logout, profile management,
// and backward-compatible Google OAuth aliases delegated to `src/modules/oauth/`.

import crypto from 'node:crypto';
import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import {
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createOAuthHandlers } from '../oauth/routes.js';
import { sendConditionalJson } from './etag.js';
import { createSeekersService } from './service.js';
import {
  clearSeekerSessionCookies,
  ensureSeekerCsrfCookie,
  SEEKER_COOKIES,
  SEEKER_JWT_SCOPE,
  setSeekerSessionCookies,
} from './tokens.js';

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function createRequireSeeker({ kv, config }) {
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
        return next(httpError(401, 'NOT_AUTHENTICATED', 'User authentication is required.'));
      }

      const decoded = verifyScopedJwt(token, [SEEKER_JWT_SCOPE], config);
      if (await isJtiRevoked(kv, decoded.jti)) {
        return next(httpError(401, 'TOKEN_REVOKED', 'Session has been revoked. Please sign in again.'));
      }
      if (decoded.role !== 'seeker') {
        return next(httpError(403, 'FORBIDDEN', 'This endpoint is restricted to regular user accounts.'));
      }

      req.actor = {
        accountId: decoded.sub,
        role: decoded.role,
        email: decoded.email || null,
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

function createSeekerCsrfGuard(config = env) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return (req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (req.authSource !== 'cookie') return next();

    const origin = req.headers.origin;
    if (origin && !allowlist.has(origin)) {
      return next(httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.'));
    }

    const cookies = req.cookies || parseCookies(req.headers.cookie);
    const cookieToken = cookies[SEEKER_COOKIES.CSRF];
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

export function createSeekerOAuthHandlers(deps = {}) {
  return createOAuthHandlers(deps);
}

export function createSeekersRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const storage = deps.storage || null;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });

  const service = deps.service || createSeekersService({ pool, kv, storage, config, fetchImpl, otpDelivery });
  const oauthHandlers = createOAuthHandlers({ pool, kv, storage, config, fetchImpl });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireSeeker = createRequireSeeker({ kv, config });
  const csrfGuard = createSeekerCsrfGuard(config);
  const oauthLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-oauth', max: 30, windowSec: 600, failClosed: true });
  const otpLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-phone-otp', max: 15, windowSec: 600, failClosed: true });
  const authLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-auth', max: 30, windowSec: 600, failClosed: true });
  const writeLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-write', max: 60, windowSec: 600, failClosed: false });

  // ---- Unified Email or Phone OTP Login (User / Seeker ONLY) ----
  router.post(
    '/auth/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendLoginOtp(req.body || {}, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/auth/verify-otp',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.verifyLoginOtp(req.body || {}, requestMeta(req));
      const csrfToken = setSeekerSessionCookies(res, result.tokens, config);
      return res.json({
        success: true,
        data: {
          user: result.user,
          tokens: {
            accessToken: result.tokens.accessToken,
            refreshToken: result.tokens.refreshToken,
          },
          csrfToken,
          isNewAccount: result.isNewAccount,
        },
      });
    }),
  );

  // ---- Seeker Email + Password Login (for password-enabled seeker accounts) ----
  router.post(
    '/auth/login/password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.loginWithPassword(req.body || {}, requestMeta(req));
      const csrfToken = setSeekerSessionCookies(res, result.tokens, config);
      return res.json({
        success: true,
        data: {
          user: result.user,
          tokens: {
            accessToken: result.tokens.accessToken,
            refreshToken: result.tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  // ---- Legacy Phone Number Login Aliases (kept for backward compatibility) ----
  router.post(
    '/auth/phone/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendPhoneLoginOtp(req.body || {}, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/auth/phone/verify-otp',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.verifyPhoneLoginOtp(req.body || {}, requestMeta(req));
      const csrfToken = setSeekerSessionCookies(res, result.tokens, config);
      return res.json({
        success: true,
        data: {
          user: result.user,
          tokens: {
            accessToken: result.tokens.accessToken,
            refreshToken: result.tokens.refreshToken,
          },
          csrfToken,
          isNewAccount: result.isNewAccount,
        },
      });
    }),
  );

  // ---- Google OAuth Aliases (delegated to dedicated `src/modules/oauth` module) ----
  router.get('/auth/google/status', (req, res) => {
    const data = oauthHandlers.service.getGoogleStatus();
    return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
  });

  router.get('/auth/google', oauthLimiter, oauthHandlers.startHandler);
  router.get('/auth/google/start', oauthLimiter, oauthHandlers.startHandler);
  router.get('/auth/google/callback', oauthLimiter, oauthHandlers.callbackHandler);

  // ---- Seeker Session Refresh & Logout ----
  router.post(
    '/auth/refresh',
    authLimiter,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[SEEKER_COOKIES.REFRESH];
      const { tokens } = await service.refreshSession(rawRefresh, requestMeta(req));
      const csrfToken = setSeekerSessionCookies(res, tokens, config);
      return res.json({
        success: true,
        data: {
          tokens: {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  router.post(
    '/auth/logout',
    requireSeeker,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[SEEKER_COOKIES.REFRESH];
      const data = await service.logoutSession(req.actor, rawRefresh, {
        allDevices: Boolean(req.body?.allDevices),
      });
      clearSeekerSessionCookies(res, config);
      return res.json({ success: true, data });
    }),
  );

  // ---- Authenticated Seeker Profile ----
  router.get(
    '/me',
    requireSeeker,
    asyncHandler(async (req, res) => {
      const data = await service.getMe(req.actor.accountId);
      const csrfToken = ensureSeekerCsrfCookie(req, res, config);
      return sendConditionalJson(
        req,
        res,
        {
          success: true,
          data: {
            ...data,
            ...(csrfToken ? { csrfToken } : {}),
          },
        },
        { hashSource: data, visibility: 'private' },
      );
    }),
  );

  // ---- Authenticated Seeker Profile Picture (streamed from R2 / local bucket) ----
  router.get(
    '/me/avatar',
    requireSeeker,
    asyncHandler(async (req, res, next) => {
      const meta = await service.getMyAvatarMeta(req.actor.accountId);
      if (meta.etag && req.headers['if-none-match'] === meta.etag) {
        res.setHeader('ETag', meta.etag);
        res.setHeader('Cache-Control', 'private, max-age=3600');
        res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
        return res.status(304).end();
      }

      const { stream, mimeType, sizeBytes, etag } = await service.openMyAvatarStream(req.actor.accountId);
      res.setHeader('Content-Type', mimeType);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
      res.setHeader('Cache-Control', 'private, max-age=3600');
      if (etag) res.setHeader('ETag', etag);
      if (sizeBytes) res.setHeader('Content-Length', String(sizeBytes));

      stream.on('error', (err) => {
        if (!res.headersSent) {
          next(err);
        } else {
          res.destroy(err);
        }
      });
      res.on('close', () => {
        if (!res.writableEnded && typeof stream.destroy === 'function') stream.destroy();
      });
      stream.pipe(res);
    }),
  );

  router.patch(
    '/me',
    writeLimiter,
    requireSeeker,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.updateProfile(req.actor.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  // Scoped structured JSON error serializer (never leaks stack traces)
  router.use((err, _req, res, _next) => {
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    return res.status(status).json({
      success: false,
      error: {
        code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message: isServerErr && config.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
        ...(err?.attemptsRemaining !== undefined ? { attemptsRemaining: err.attemptsRemaining } : {}),
        ...(err?.retryAfterSec !== undefined ? { retryAfterSec: err.retryAfterSec } : {}),
      },
    });
  });

  return router;
}
