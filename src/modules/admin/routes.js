// backend/src/modules/admin/routes.js
// Express router factory mounted at `/api/v1/admin`.
// Enforces 3-tier admin role-based authorization (coordinator / clinical_reviewer / super_admin),
// dedicated HttpOnly SameSite=Strict admin cookies + double-submit CSRF guard,
// and isolated rate limits.

import crypto from 'node:crypto';
import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createStorageProvider } from '../../services/storage/index.js';
import { generateOpaqueToken } from '../../utils/crypto.js';
import {
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { ADMIN_COOKIES, createAdminService } from './service.js';

const ALLOWED_ADMIN_ROLES = new Set(['coordinator', 'clinical_reviewer', 'super_admin']);
const CLINICAL_OR_SUPER_ROLES = new Set(['clinical_reviewer', 'super_admin']);
const SUPER_ADMIN_ONLY_ROLES = new Set(['super_admin']);

function createRequireAdminRoles(allowedRoles) {
  return (req, _res, next) => {
    if (!req.actor || !allowedRoles.has(req.actor.role)) {
      return next(
        httpError(
          403,
          'INSUFFICIENT_ADMIN_ROLE',
          `This admin action requires one of the following roles: ${[...allowedRoles].join(', ')}.`,
        ),
      );
    }
    return next();
  };
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function cookieBase(config = env) {
  const rawSameSite = String(config.COOKIE_SAMESITE || 'strict').toLowerCase();
  const sameSite = ['strict', 'lax', 'none'].includes(rawSameSite) ? rawSameSite : 'strict';
  const isSecure = sameSite === 'none' || Boolean(config.COOKIE_SECURE) || config.NODE_ENV === 'production';
  const domain = String(config.COOKIE_DOMAIN || '').trim();
  return {
    httpOnly: true,
    secure: isSecure,
    sameSite,
    path: '/',
    ...(domain ? { domain } : {}),
  };
}

function setAdminCookies(res, { accessToken, refreshToken }, config = env) {
  const csrf = generateOpaqueToken(24);
  const base = cookieBase(config);
  res.cookie(ADMIN_COOKIES.ACCESS, accessToken, { ...base, maxAge: 15 * 60 * 1000 });
  res.cookie(ADMIN_COOKIES.REFRESH, refreshToken, { ...base, maxAge: 7 * 24 * 60 * 60 * 1000 });
  res.cookie(ADMIN_COOKIES.CSRF, csrf, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  return csrf;
}

function clearAdminCookies(res, config = env) {
  const base = cookieBase(config);
  res.clearCookie(ADMIN_COOKIES.ACCESS, base);
  res.clearCookie(ADMIN_COOKIES.REFRESH, base);
  res.clearCookie(ADMIN_COOKIES.CSRF, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
  });
}

function createRequireAdmin({ kv, config }) {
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
      } else if (cookies[ADMIN_COOKIES.ACCESS]) {
        token = cookies[ADMIN_COOKIES.ACCESS];
        source = 'cookie';
      }

      if (!token) {
        return next(httpError(401, 'NOT_AUTHENTICATED', 'Admin authentication is required.'));
      }

      const decoded = verifyScopedJwt(token, ['admin_session'], config);
      if (await isJtiRevoked(kv, decoded.jti)) {
        return next(httpError(401, 'TOKEN_REVOKED', 'Admin session has been revoked. Sign in again.'));
      }
      if (!ALLOWED_ADMIN_ROLES.has(decoded.role)) {
        return next(httpError(403, 'FORBIDDEN', 'Admin role required for this action.'));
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

function createAdminCsrfGuard(config = env) {
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  return (req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (req.authSource !== 'cookie') return next();

    const origin = req.headers.origin;
    if (origin && !allowlist.has(origin)) {
      return next(httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.'));
    }

    const cookies = req.cookies || parseCookies(req.headers.cookie);
    const cookieToken = cookies[ADMIN_COOKIES.CSRF];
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

export function createAdminRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const storage = deps.storage || createStorageProvider(config);
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config);

  const service = createAdminService({ pool, kv, storage, otpDelivery, config });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireAdmin = createRequireAdmin({ kv, config });
  const requireClinicalOrSuper = createRequireAdminRoles(CLINICAL_OR_SUPER_ROLES);
  const requireSuperAdmin = createRequireAdminRoles(SUPER_ADMIN_ONLY_ROLES);
  const csrfGuard = createAdminCsrfGuard(config);
  const loginLimiter = createScopedRateLimiter({ kv, bucket: 'admin-login', max: 20, windowSec: 600, failClosed: true });
  const writeLimiter = createScopedRateLimiter({ kv, bucket: 'admin-write', max: 120, windowSec: 600, failClosed: false });

  // ---- Admin Auth ----
  router.post(
    '/login',
    loginLimiter,
    asyncHandler(async (req, res) => {
      const { admin, tokens } = await service.loginAdmin(req.body, requestMeta(req));
      const csrfToken = setAdminCookies(res, tokens, config);
      return res.json({
        success: true,
        data: {
          admin,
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
    '/refresh',
    loginLimiter,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[ADMIN_COOKIES.REFRESH];
      const { tokens } = await service.refreshAdminSession(rawRefresh, requestMeta(req));
      const csrfToken = setAdminCookies(res, tokens, config);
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
    '/logout',
    requireAdmin,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[ADMIN_COOKIES.REFRESH];
      const data = await service.logoutAdminSession(req.actor, rawRefresh, {
        allDevices: Boolean(req.body?.allDevices),
      });
      clearAdminCookies(res, config);
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/me',
    requireAdmin,
    asyncHandler(async (req, res) => {
      const data = await service.getAdminProfile(req.actor.accountId);
      let csrfToken = req.cookies?.[ADMIN_COOKIES.CSRF] || null;
      if (req.authSource === 'cookie' && !csrfToken) {
        csrfToken = generateOpaqueToken(24);
        const base = cookieBase(config);
        res.cookie(ADMIN_COOKIES.CSRF, csrfToken, {
          httpOnly: false,
          secure: base.secure,
          sameSite: base.sameSite,
          path: '/',
          ...(base.domain ? { domain: base.domain } : {}),
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });
      }
      return res.json({ success: true, data: { ...data, ...(csrfToken ? { csrfToken } : {}) } });
    }),
  );

  // ---- Practitioner Registrations & Document Review (clinical_reviewer + super_admin) ----
  router.get(
    '/registrations',
    requireAdmin,
    requireClinicalOrSuper,
    asyncHandler(async (req, res) => {
      const data = await service.listRegistrations(req.query);
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/registrations/:accountId',
    requireAdmin,
    requireClinicalOrSuper,
    asyncHandler(async (req, res) => {
      const data = await service.getRegistrationDetail(req.actor, req.params.accountId, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/registrations/:accountId/decision',
    writeLimiter,
    requireAdmin,
    requireClinicalOrSuper,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.decideRegistration(req.actor, req.params.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.patch(
    '/registrations/:accountId/tier',
    writeLimiter,
    requireAdmin,
    requireSuperAdmin,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.updatePractitionerTier(req.actor, req.params.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/documents/:docId/download',
    requireAdmin,
    requireClinicalOrSuper,
    asyncHandler(async (req, res, next) => {
      const { stream, sizeBytes, mimeType, downloadFilename } = await service.downloadDocument(
        req.actor,
        req.params.docId,
        requestMeta(req),
      );
      const disposition = req.query.disposition === 'inline' ? 'inline' : 'attachment';
      res.setHeader('Content-Type', mimeType);
      res.setHeader('Content-Length', String(sizeBytes));
      res.setHeader('Content-Disposition', `${disposition}; filename="${downloadFilename.replace(/"/g, '')}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      stream.on('error', (err) => {
        if (!res.headersSent) next(err);
        else res.destroy(err);
      });
      res.on('close', () => {
        if (!res.writableEnded && typeof stream.destroy === 'function') stream.destroy();
      });
      stream.pipe(res);
    }),
  );

  router.patch(
    '/documents/:docId/review',
    writeLimiter,
    requireAdmin,
    requireClinicalOrSuper,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.reviewDocument(req.actor, req.params.docId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/registrations/:accountId/documents/approve-all',
    writeLimiter,
    requireAdmin,
    requireClinicalOrSuper,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.approveAllDocuments(req.actor, req.params.accountId, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/registrations/:accountId/notify',
    writeLimiter,
    requireAdmin,
    requireClinicalOrSuper,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.notifyPractitioner(req.actor, req.params.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/queue',
    requireAdmin,
    asyncHandler(async (_req, res) => {
      const data = await service.getLiveQueue();
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/queue/:caseId/dismiss',
    writeLimiter,
    requireAdmin,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.dismissQueueCase(req.actor, req.params.caseId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/queue/clear-stale',
    writeLimiter,
    requireAdmin,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.clearStaleQueueCases(req.actor, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/bookings',
    requireAdmin,
    requireClinicalOrSuper,
    asyncHandler(async (req, res) => {
      const data = await service.listBookings(req.query);
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/audit-logs',
    requireAdmin,
    requireSuperAdmin,
    asyncHandler(async (req, res) => {
      const data = await service.listAuditLogs(req.query);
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
        ...(err?.fields ? { fields: err.fields } : {}),
        ...(err?.missingDocuments ? { missingDocuments: err.missingDocuments } : {}),
        ...(err?.rejectedDocuments ? { rejectedDocuments: err.rejectedDocuments } : {}),
        ...(err?.retryAfterSec !== undefined ? { retryAfterSec: err.retryAfterSec } : {}),
      },
    });
  });

  return router;
}
