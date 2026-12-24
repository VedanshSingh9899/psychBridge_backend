// backend/src/modules/bookings/routes.js
// Express router mounted at `/api/v1/bookings`.
// Supports client session booking (Online / Offline / At Home Premium),
// psychologist tier directory (Psychologist & Psychologist Gold / Premium),
// seeker & practitioner booking lists, and internal video call room authorization.

import crypto from 'node:crypto';
import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import {
  createCsrfGuard,
  createRequireAuth,
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { COOKIES as PRO_COOKIES, isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { SEEKER_COOKIES, SEEKER_JWT_SCOPE } from '../seekers/tokens.js';
import { sendConditionalJson } from '../seekers/etag.js';
import { createPaymentGateway } from '../payments/gateway.js';
import { createBookingsService } from './service.js';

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

function createRequireSeekerOrPractitioner({ kv, config }) {
  return async (req, _res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const authHeader = req.headers.authorization || '';
    const [scheme, bearer] = authHeader.split(' ');

    const candidates = [];
    if (scheme === 'Bearer' && bearer) {
      candidates.push({ token: bearer, source: 'bearer' });
    }
    if (cookies[SEEKER_COOKIES.ACCESS]) {
      candidates.push({ token: cookies[SEEKER_COOKIES.ACCESS], source: 'cookie' });
    }
    if (cookies[PRO_COOKIES.ACCESS]) {
      candidates.push({ token: cookies[PRO_COOKIES.ACCESS], source: 'cookie' });
    }

    for (const c of candidates) {
      try {
        const decoded = verifyScopedJwt(c.token, [SEEKER_JWT_SCOPE, 'session'], config);
        if (await isJtiRevoked(kv, decoded.jti)) continue;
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
      } catch {
        // try next candidate
      }
    }

    return next(httpError(401, 'NOT_AUTHENTICATED', 'Sign in as the client or assigned psychologist to access this resource.'));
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

export function createBookingsRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const gateway = deps.gateway || createPaymentGateway(config, { fetchImpl });
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const service =
    deps.service ||
    createBookingsService({ pool, config, gateway, otpDelivery, fetchImpl });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireSeeker = createRequireSeeker({ kv, config });
  const requirePractitioner = createRequireAuth({ kv, config, allowedScopes: ['session'] });
  const requireParticipant = createRequireSeekerOrPractitioner({ kv, config });
  const csrfGuard = createSeekerCsrfGuard(config);
  const proCsrfGuard = createCsrfGuard(config);
  const writeLimiter = createScopedRateLimiter({ kv, bucket: 'bookings-write', max: 60, windowSec: 600, failClosed: false });

  // Public booking catalog (3 service modes: Online, Offline, At Home; 2 tiers: Psychologist & Gold)
  router.get('/catalog', (req, res) => {
    const data = service.getCatalog();
    return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
  });

  // Public verified psychologist directory filtered by tier & client service mode
  router.get(
    '/practitioners',
    asyncHandler(async (req, res) => {
      const data = await service.listPractitioners(req.query || {});
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
    }),
  );

  // Create a booking + server-priced payment gateway order
  router.post(
    '/',
    writeLimiter,
    requireSeeker,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.createBooking(req.actor.accountId, req.body || {}, requestMeta(req));
      return res.status(201).json({ success: true, data });
    }),
  );

  // Authenticated seeker's bookings
  router.get(
    '/mine',
    requireSeeker,
    asyncHandler(async (req, res) => {
      const data = await service.listSeekerBookings(req.actor.accountId);
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  // Authenticated practitioner's scheduled bookings
  router.get(
    '/practitioner',
    requirePractitioner,
    asyncHandler(async (req, res) => {
      const data = await service.listPractitionerBookings(req.actor.accountId);
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  // Cancel booking (seeker owner or assigned practitioner)
  router.post(
    '/:bookingId/cancel',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.cancelBooking(req.actor, req.params.bookingId, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  // Internal Video Call room authorization & metadata (strict participant anti-IDOR)
  router.get(
    '/video-rooms/:roomId',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getVideoRoomAccess(req.actor, req.params.roomId);
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  // Keep unused proCsrfGuard referenced cleanly for practitioner mutations if extended later
  void proCsrfGuard;

  router.use((err, _req, res, _next) => {
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    return res.status(status).json({
      success: false,
      error: {
        code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message: isServerErr && config.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
      },
    });
  });

  return router;
}
