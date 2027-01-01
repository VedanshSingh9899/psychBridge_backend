// backend/src/modules/payments/routes.js
// Express router mounted at `/api/v1/payments`.
// Clean Payment Gateway integration/placeholder endpoints for:
//   - Session Bookings (Online, Offline, At Home Premium)
//   - Talk Anonymously (Extended / Priority Anonymous Sessions)

import crypto from 'node:crypto';
import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import {
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { parseCookies } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { SEEKER_COOKIES, tryExtractSeekerAccountId } from '../seekers/tokens.js';
import { sendConditionalJson } from '../seekers/etag.js';
import { createBookingsService } from '../bookings/service.js';
import { createPaymentGateway } from './gateway.js';
import { createPaymentsService } from './service.js';

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

/**
 * Enforces CSRF double-submit when the caller authenticated via seeker HttpOnly cookies,
 * while still allowing anonymous `deviceUuid` Talk Anonymously checkout and Bearer API tests.
 */
function createOptionalSeekerAuthAndCsrf({ kv, config }) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return async (req, _res, next) => {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const authHeader = req.headers.authorization || '';
      const hasBearer = authHeader.startsWith('Bearer ');
      const seekerAccountId = await tryExtractSeekerAccountId(req, { kv, config });
      const usedCookie = Boolean(!hasBearer && seekerAccountId && cookies[SEEKER_COOKIES.ACCESS]);

      if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
        const origin = req.headers.origin;
        if (origin && !allowlist.has(origin)) {
          return next(httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.'));
        }
        if (usedCookie) {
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
        }
      }

      req.seekerAccountId = seekerAccountId;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

export function createPaymentsRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const gateway = deps.gateway || createPaymentGateway(config, { fetchImpl });
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const bookingsService =
    deps.bookingsService ||
    createBookingsService({ pool, config, gateway, otpDelivery, fetchImpl });
  const service =
    deps.service ||
    createPaymentsService({ pool, config, gateway, bookingsService, otpDelivery, fetchImpl });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const authContext = createOptionalSeekerAuthAndCsrf({ kv, config });
  const payLimiter = createScopedRateLimiter({ kv, bucket: 'payments-write', max: 60, windowSec: 600, failClosed: false });
  const webhookLimiter = createScopedRateLimiter({ kv, bucket: 'payments-webhook', max: 200, windowSec: 600, failClosed: false });

  // Public payment gateway config + Talk Anonymously pricing plans (ZERO secrets)
  router.get('/config', (req, res) => {
    const data = service.getConfig();
    return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
  });

  // Create server-priced payment order for session_booking OR talk_anonymously
  router.post(
    '/orders',
    payLimiter,
    authContext,
    asyncHandler(async (req, res) => {
      const data = await service.createOrder({
        seekerAccountId: req.seekerAccountId,
        body: req.body || {},
        meta: requestMeta(req),
      });
      return res.status(201).json({ success: true, data });
    }),
  );

  // Fetch payment order status (owner-checked, anti-IDOR 404)
  router.get(
    '/orders/:orderId',
    authContext,
    asyncHandler(async (req, res) => {
      const data = await service.getOrder({
        seekerAccountId: req.seekerAccountId,
        orderId: req.params.orderId,
        deviceUuid: String(req.query.device_uuid || ''),
      });
      return res.json({ success: true, data });
    }),
  );

  // Placeholder / Sandbox checkout completion (disabled automatically when live gateway keys are set)
  router.post(
    '/orders/:orderId/placeholder-complete',
    payLimiter,
    authContext,
    asyncHandler(async (req, res) => {
      const data = await service.completePlaceholderCheckout({
        seekerAccountId: req.seekerAccountId,
        orderId: req.params.orderId,
        body: req.body || {},
        meta: requestMeta(req),
      });
      return res.json({ success: true, data });
    }),
  );

  // Verify HMAC-SHA256 payment signature & confirm booking / activate Talk Anonymously pass
  router.post(
    '/verify',
    payLimiter,
    authContext,
    asyncHandler(async (req, res) => {
      const data = await service.verifyPayment({
        seekerAccountId: req.seekerAccountId,
        body: req.body || {},
        meta: requestMeta(req),
      });
      return res.json({ success: true, data });
    }),
  );

  // Gateway webhook endpoint (HMAC signature verified + burst rate limited)
  router.post(
    '/webhook',
    webhookLimiter,
    asyncHandler(async (req, res) => {
      const sig = req.headers['x-payment-signature'] || req.headers['x-razorpay-signature'];
      const data = await service.handleWebhook({
        rawBody: req.rawBody,
        body: req.body || {},
        signatureHeader: typeof sig === 'string' ? sig : '',
        meta: requestMeta(req),
      });
      return res.json({ success: true, data });
    }),
  );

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
