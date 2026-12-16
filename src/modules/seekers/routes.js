// backend/src/modules/seekers/routes.js
// Express router factory mounted at `/api/v1/seekers` (and shared with `/auth/google*`).
// Provides one-click Google OAuth 2.0 + PKCE strictly for regular users (`seeker` role ONLY).
// Dedicated HttpOnly seeker cookies + double-submit CSRF guard + isolated rate limits.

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
import { createSeekersService } from './service.js';
import {
  clearOAuthStateCookie,
  clearSeekerSessionCookies,
  ensureSeekerCsrfCookie,
  SEEKER_COOKIES,
  SEEKER_JWT_SCOPE,
  setOAuthStateCookie,
  setSeekerSessionCookies,
} from './tokens.js';

const OAUTH_ERROR_REDIRECT_CODES = Object.freeze({
  GOOGLE_NOT_CONFIGURED: 'google_not_configured',
  OAUTH_ACCESS_DENIED: 'access_denied',
  OAUTH_STATE_INVALID: 'invalid_state',
  OAUTH_ROLE_NOT_ALLOWED: 'role_not_allowed',
  ACCOUNT_INACTIVE: 'account_inactive',
  OAUTH_EMAIL_UNVERIFIED: 'email_unverified',
  OAUTH_ACCOUNT_CONFLICT: 'account_conflict',
});

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function wantsJson(req) {
  const mode = String(req.query?.format || req.query?.mode || '').trim().toLowerCase();
  if (mode === 'json') return true;
  if (mode === 'redirect') return false;
  const accept = String(req.headers.accept || '');
  return accept.includes('application/json') && !accept.includes('text/html');
}

function mapOAuthErrorCode(err) {
  return OAUTH_ERROR_REDIRECT_CODES[err?.code] || 'oauth_failed';
}

function frontendBaseUrl(config = env) {
  return String(config.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, '');
}

function buildErrorRedirectUrl(err, config = env) {
  const code = mapOAuthErrorCode(err);
  return `${frontendBaseUrl(config)}/login?role=user&oauth_error=${encodeURIComponent(code)}`;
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
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const service = deps.service || createSeekersService({ pool, kv, config, fetchImpl, otpDelivery });

  const startHandler = asyncHandler(async (req, res) => {
    try {
      const result = await service.startGoogleOAuth(
        {
          role: req.query?.role,
          next: req.query?.next,
          deviceUuid: req.query?.device_uuid,
        },
        requestMeta(req),
      );

      setOAuthStateCookie(res, result.stateCookieNonce, config);

      if (wantsJson(req)) {
        return res.json({
          success: true,
          data: {
            authUrl: result.authUrl,
            role: 'seeker',
          },
        });
      }
      return res.redirect(302, result.authUrl);
    } catch (err) {
      if (!wantsJson(req)) {
        return res.redirect(302, buildErrorRedirectUrl(err, config));
      }
      throw err;
    }
  });

  const callbackHandler = asyncHandler(async (req, res) => {
    const cookies = parseCookies(req.headers.cookie);
    try {
      const result = await service.handleGoogleCallback(
        {
          code: req.query?.code,
          state: req.query?.state,
          error: req.query?.error,
          stateCookieNonce: cookies[SEEKER_COOKIES.OAUTH_STATE],
        },
        requestMeta(req),
      );

      clearOAuthStateCookie(res, config);
      const csrfToken = setSeekerSessionCookies(res, result.tokens, config);

      if (wantsJson(req)) {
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
            nextPath: result.nextPath,
          },
        });
      }

      const target = `${frontendBaseUrl(config)}${result.nextPath}?auth=google_success`;
      return res.redirect(302, target);
    } catch (err) {
      clearOAuthStateCookie(res, config);
      if (!wantsJson(req)) {
        return res.redirect(302, buildErrorRedirectUrl(err, config));
      }
      throw err;
    }
  });

  return { service, startHandler, callbackHandler };
}

export function createSeekersRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });

  const { service, startHandler, callbackHandler } = createSeekerOAuthHandlers({
    pool,
    kv,
    config,
    fetchImpl,
    otpDelivery,
  });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireSeeker = createRequireSeeker({ kv, config });
  const csrfGuard = createSeekerCsrfGuard(config);
  const oauthLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-oauth', max: 30, windowSec: 600, failClosed: true });
  const otpLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-phone-otp', max: 15, windowSec: 600, failClosed: true });
  const authLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-auth', max: 30, windowSec: 600, failClosed: true });
  const writeLimiter = createScopedRateLimiter({ kv, bucket: 'seeker-write', max: 60, windowSec: 600, failClosed: false });

  // ---- Simple Phone Number Login (User / Seeker ONLY) ----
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

  // ---- Google OAuth (User / Seeker ONLY) ----
  router.get('/auth/google/status', (_req, res) => {
    return res.json({ success: true, data: service.getGoogleStatus() });
  });

  router.get('/auth/google', oauthLimiter, startHandler);
  router.get('/auth/google/start', oauthLimiter, startHandler);
  router.get('/auth/google/callback', oauthLimiter, callbackHandler);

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
      return res.json({
        success: true,
        data: {
          ...data,
          ...(csrfToken ? { csrfToken } : {}),
        },
      });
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
