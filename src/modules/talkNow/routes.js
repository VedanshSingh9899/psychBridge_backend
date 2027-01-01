// backend/src/modules/talkNow/routes.js
// Express router factory mounted at `/api/v1` for Talk Now, Listener Auth/Queue & Ephemeral Chat.
// Security model:
//   - Listener Desk endpoints authenticate via server-issued HttpOnly `pb_listener_access` JWT
//     (`scope: 'listener_session'`) + double-submit `pb_listener_csrf` (or Bearer token),
//     or verified practitioner/admin tokens for responders.
//   - Anonymous seekers receive a signed ephemeral `talk_seeker` JWT (HttpOnly `pb_talk_case` cookie
//     + JSON `case_token` / `X-Talk-Token` header) scoped strictly to their own `case_id`.
//   - Zero unauthenticated access to `/coordinator/queue`, `/availability`, `/talk-now/accept`,
//     `/session/:id/messages`, or `/sessions/:id/end`.

import crypto from 'node:crypto';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { generateOpaqueToken, resolveJwtSecret } from '../../utils/crypto.js';
import { ADMIN_COOKIES } from '../admin/service.js';
import { createScopedRateLimiter, securityHeadersMiddleware } from '../professionals/middleware.js';
import { COOKIES as PRO_COOKIES, isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { tryExtractSeekerAccountId } from '../seekers/tokens.js';
import { createTalkNowService } from './service.js';

export const LISTENER_COOKIES = Object.freeze({
  ACCESS: 'pb_listener_access',
  CSRF: 'pb_listener_csrf',
  TALK_CASE: 'pb_talk_case',
});

const ADMIN_ROLES = new Set(['coordinator', 'clinical_reviewer', 'super_admin']);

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

export function signListenerAccessToken({ accountId, displayAlias, displayName }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: accountId,
      role: 'listener',
      displayAlias,
      displayName: displayName || displayAlias,
      scope: 'listener_session',
      jti,
    },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: '12h' },
  );
  return { token, jti };
}

export function signTalkSeekerToken({ caseId, deviceId }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: caseId,
      role: 'talk_seeker',
      caseId,
      deviceId: deviceId || null,
      scope: 'talk_seeker',
      jti,
    },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: '48h' },
  );
  return { token, jti };
}

function setListenerCookies(res, accessToken, config = env) {
  const csrf = generateOpaqueToken(24);
  const base = cookieBase(config);
  const twelveHoursMs = 12 * 60 * 60 * 1000;
  res.cookie(LISTENER_COOKIES.ACCESS, accessToken, { ...base, maxAge: twelveHoursMs });
  res.cookie(LISTENER_COOKIES.CSRF, csrf, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
    maxAge: twelveHoursMs,
  });
  return csrf;
}

function clearListenerCookies(res, config = env) {
  const base = cookieBase(config);
  res.clearCookie(LISTENER_COOKIES.ACCESS, base);
  res.clearCookie(LISTENER_COOKIES.CSRF, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
  });
}

function setTalkCaseCookie(res, caseToken, config = env) {
  const base = cookieBase(config);
  res.cookie(LISTENER_COOKIES.TALK_CASE, caseToken, { ...base, maxAge: 48 * 60 * 60 * 1000 });
}

async function resolveResponderActor(req, { kv, config }) {
  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.headers.authorization || '';
  const [scheme, bearer] = authHeader.split(' ');

  const candidates = [];
  if (scheme === 'Bearer' && bearer) {
    // When an explicit Bearer header is supplied, never silently fall back to ambient cookies
    candidates.push({ token: bearer, source: 'bearer', csrfCookie: null });
  } else {
    if (cookies[LISTENER_COOKIES.ACCESS]) {
      candidates.push({ token: cookies[LISTENER_COOKIES.ACCESS], source: 'cookie', csrfCookie: LISTENER_COOKIES.CSRF });
    }
    if (cookies[PRO_COOKIES.ACCESS]) {
      candidates.push({ token: cookies[PRO_COOKIES.ACCESS], source: 'cookie', csrfCookie: PRO_COOKIES.CSRF });
    }
    if (cookies[ADMIN_COOKIES.ACCESS]) {
      candidates.push({ token: cookies[ADMIN_COOKIES.ACCESS], source: 'cookie', csrfCookie: ADMIN_COOKIES.CSRF });
    }
  }

  for (const c of candidates) {
    try {
      const decoded = verifyScopedJwt(c.token, ['listener_session', 'session', 'admin_session'], config);
      if (await isJtiRevoked(kv, decoded.jti)) continue;
      if (decoded.scope === 'listener_session' && decoded.role === 'listener') {
        return {
          type: 'responder',
          accountId: decoded.sub,
          role: 'listener',
          displayAlias: decoded.displayAlias || 'listener',
          displayName: decoded.displayName || decoded.displayAlias || 'Listener',
          jti: decoded.jti,
          exp: decoded.exp,
          authSource: c.source,
          csrfCookie: c.csrfCookie,
          cookies,
        };
      }
      if (decoded.scope === 'session' && decoded.role === 'practitioner') {
        return {
          type: 'responder',
          accountId: decoded.sub,
          role: 'practitioner',
          displayAlias: decoded.provisional_code || decoded.sub,
          jti: decoded.jti,
          exp: decoded.exp,
          authSource: c.source,
          csrfCookie: c.csrfCookie,
          cookies,
        };
      }
      if (decoded.scope === 'admin_session' && ADMIN_ROLES.has(decoded.role)) {
        return {
          type: 'responder',
          accountId: decoded.sub,
          role: decoded.role,
          displayAlias: decoded.email || 'admin',
          jti: decoded.jti,
          exp: decoded.exp,
          authSource: c.source,
          csrfCookie: c.csrfCookie,
          cookies,
        };
      }
    } catch (err) {
      // Fail closed on Redis unavailability instead of downgrading 503 into 401
      if (err?.statusCode === 503) throw err;
      // Try next candidate
    }
  }
  return null;
}

function resolveTalkSeekerActor(req, { config }) {
  const cookies = parseCookies(req.headers.cookie);
  const headerToken = typeof req.headers['x-talk-token'] === 'string' ? req.headers['x-talk-token'].trim() : '';
  const authHeader = req.headers.authorization || '';
  const [scheme, bearer] = authHeader.split(' ');

  const candidates = [];
  if (headerToken) {
    candidates.push({ token: headerToken, source: 'header' });
  } else if (scheme === 'Bearer' && bearer) {
    candidates.push({ token: bearer, source: 'header' });
  } else if (cookies[LISTENER_COOKIES.TALK_CASE]) {
    candidates.push({ token: cookies[LISTENER_COOKIES.TALK_CASE], source: 'cookie' });
  }

  for (const c of candidates) {
    try {
      const decoded = verifyScopedJwt(c.token, ['talk_seeker'], config);
      if (decoded.role === 'talk_seeker' && decoded.caseId) {
        return {
          type: 'talk_seeker',
          caseId: decoded.caseId,
          deviceId: decoded.deviceId || null,
          jti: decoded.jti,
          authSource: c.source,
        };
      }
    } catch {
      // Try next candidate
    }
  }
  return null;
}

function verifyTalkSeekerCookieOrigin(req, seekerActor, config) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return;
  if (!seekerActor || seekerActor.authSource !== 'cookie') return;
  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  const origin = req.headers.origin;
  if (origin && allowlist.size > 0 && !allowlist.has(origin)) {
    throw httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.');
  }
}

function verifyResponderCsrf(req, responder, config) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return;
  if (!responder || responder.authSource !== 'cookie') return;

  const allowlist = new Set(config.CORS_ALLOWED_ORIGINS || []);
  const origin = req.headers.origin;
  if (origin && allowlist.size > 0 && !allowlist.has(origin)) {
    throw httpError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-site request origin blocked.');
  }

  const cookieName = responder.csrfCookie || LISTENER_COOKIES.CSRF;
  const cookieToken = responder.cookies?.[cookieName];
  const headerToken = req.headers['x-csrf-token'];
  if (!cookieToken || !headerToken || typeof headerToken !== 'string') {
    throw httpError(403, 'CSRF_TOKEN_MISSING', 'Missing CSRF verification token.');
  }
  const bufA = Buffer.from(cookieToken);
  const bufB = Buffer.from(headerToken);
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    throw httpError(403, 'CSRF_TOKEN_INVALID', 'Invalid CSRF verification token.');
  }
}

export function createTalkNowRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config);
  const service = createTalkNowService({ pool, kv, otpDelivery, config });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const otpLimiter = createScopedRateLimiter({ kv, bucket: 'listener-otp', max: 20, windowSec: 600, failClosed: true });
  const joinLimiter = createScopedRateLimiter({ kv, bucket: 'talk-join', max: 30, windowSec: 600, failClosed: false });
  const msgLimiter = createScopedRateLimiter({ kv, bucket: 'talk-msg', max: 180, windowSec: 600, failClosed: false });

  const requireListenerOnly = asyncHandler(async (req, _res, next) => {
    const responder = await resolveResponderActor(req, { kv, config });
    if (!responder || responder.role !== 'listener') {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Listener authentication is required.');
    }
    req.responder = responder;
    return next();
  });

  const requireResponder = asyncHandler(async (req, _res, next) => {
    const responder = await resolveResponderActor(req, { kv, config });
    if (!responder) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Listener or staff authentication is required.');
    }
    verifyResponderCsrf(req, responder, config);
    req.responder = responder;
    return next();
  });

  const requireTalkActor = asyncHandler(async (req, _res, next) => {
    const seeker = resolveTalkSeekerActor(req, { config });
    const responder = await resolveResponderActor(req, { kv, config });

    // When both cookies exist in the same browser (e.g. a listener testing seeker UI in one browser),
    // choose responder when X-Talk-Token isn't explicitly passed and body.sender === 'listener' or no seeker token.
    const explicitTalkHeader = Boolean(req.headers['x-talk-token']);
    const wantsListener =
      responder &&
      !explicitTalkHeader &&
      (String(req.body?.sender || '').toLowerCase() === 'listener' || !seeker);

    if (wantsListener) {
      verifyResponderCsrf(req, responder, config);
      req.talkActor = responder;
      return next();
    }
    if (seeker) {
      verifyTalkSeekerCookieOrigin(req, seeker, config);
      req.talkActor = seeker;
      return next();
    }
    if (responder) {
      verifyResponderCsrf(req, responder, config);
      req.talkActor = responder;
      return next();
    }
    throw httpError(401, 'NOT_AUTHENTICATED', 'Active Talk Now session token or responder authentication is required.');
  });

  // ---- Public non-PII Talk Now responder availability ----
  router.get(
    '/talk-now/availability',
    asyncHandler(async (_req, res) => {
      const data = await service.availabilitySummary();
      return res.json(data);
    }),
  );

  // ---- Server-side Listener OTP Auth ----
  router.post(
    '/listener/auth/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendListenerOtp(req.body || {});
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/listener/auth/verify-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const listener = await service.verifyListenerOtp(req.body || {});
      const { token: accessToken } = signListenerAccessToken(
        {
          accountId: listener.accountId,
          displayAlias: listener.listenerId,
          displayName: listener.displayName,
        },
        config,
      );
      const csrfToken = setListenerCookies(res, accessToken, config);
      return res.json({
        success: true,
        data: {
          listener,
          accessToken,
          csrfToken,
        },
      });
    }),
  );

  router.get(
    '/listener/auth/me',
    requireListenerOnly,
    asyncHandler(async (req, res) => {
      const listener = await service.getListenerMe(req.responder);
      let csrfToken = req.responder.cookies?.[LISTENER_COOKIES.CSRF] || null;
      if (req.responder.authSource === 'cookie' && !csrfToken) {
        csrfToken = generateOpaqueToken(24);
        const base = cookieBase(config);
        res.cookie(LISTENER_COOKIES.CSRF, csrfToken, {
          httpOnly: false,
          secure: base.secure,
          sameSite: base.sameSite,
          path: '/',
          ...(base.domain ? { domain: base.domain } : {}),
          maxAge: 12 * 60 * 60 * 1000,
        });
      }
      return res.json({
        success: true,
        data: {
          listener,
          ...(csrfToken ? { csrfToken } : {}),
        },
      });
    }),
  );

  router.post(
    '/listener/auth/logout',
    requireListenerOnly,
    asyncHandler(async (req, res) => {
      verifyResponderCsrf(req, req.responder, config);
      const data = await service.logoutListener(req.responder);
      clearListenerCookies(res, config);
      return res.json({ success: true, data });
    }),
  );

  // ---- Seeker Talk Now entry, triage & polling ----
  router.post(
    '/talk-now/join',
    joinLimiter,
    asyncHandler(async (req, res) => {
      const seekerAccountId = await tryExtractSeekerAccountId(req, { kv, config });
      const { device_id: deviceId, ...publicData } = await service.join(req.body || {}, { seekerAccountId });
      const { token: caseToken } = signTalkSeekerToken({ caseId: publicData.case_id, deviceId }, config);
      setTalkCaseCookie(res, caseToken, config);
      return res.json({
        ...publicData,
        case_token: caseToken,
      });
    }),
  );

  router.get(
    '/talk-now/status',
    requireTalkActor,
    asyncHandler(async (req, res) => {
      const caseId = String(req.query.case_id || '').trim();
      if (req.talkActor.type === 'talk_seeker' && req.talkActor.caseId !== caseId) {
        throw httpError(403, 'FORBIDDEN', 'You cannot inspect another seeker case.');
      }
      const data = await service.status(caseId);
      return res.json(data);
    }),
  );

  router.post(
    '/talk-now/triage',
    joinLimiter,
    requireTalkActor,
    asyncHandler(async (req, res) => {
      const caseId = String(req.body?.case_id || '').trim();
      if (req.talkActor.type === 'talk_seeker' && req.talkActor.caseId !== caseId) {
        throw httpError(403, 'FORBIDDEN', 'You cannot update another seeker case.');
      }
      const data = await service.triage(req.body || {});
      return res.json(data);
    }),
  );

  // ---- Authenticated Responder presence, queue & accept ----
  router.post(
    '/availability',
    requireResponder,
    asyncHandler(async (req, res) => {
      const data = await service.heartbeat(req.body || {}, req.responder);
      return res.json(data);
    }),
  );

  router.get(
    '/coordinator/queue',
    requireResponder,
    asyncHandler(async (_req, res) => {
      const data = await service.queueSnapshot();
      return res.json(data);
    }),
  );

  router.post(
    '/talk-now/accept',
    joinLimiter,
    requireResponder,
    asyncHandler(async (req, res) => {
      const data = await service.accept(req.body || {}, req.responder);
      return res.json(data);
    }),
  );

  // ---- Participant-owned session messages & completion ----
  router.get(
    '/session/:id/messages',
    requireTalkActor,
    asyncHandler(async (req, res) => {
      const data = await service.getMessages(req.params.id, req.talkActor);
      return res.json(data);
    }),
  );

  router.post(
    '/session/:id/messages',
    msgLimiter,
    requireTalkActor,
    asyncHandler(async (req, res) => {
      const data = await service.sendMessage(req.params.id, req.body || {}, req.talkActor);
      return res.json(data);
    }),
  );

  router.post(
    '/sessions/:id/end',
    joinLimiter,
    requireTalkActor,
    asyncHandler(async (req, res) => {
      const data = await service.endSession(req.params.id, req.body || {}, req.talkActor);
      return res.json(data);
    }),
  );

  // Keep error envelope compatible with web/lib/api.ts (`{ code, message, retry_after_sec }`)
  router.use((err, _req, res, _next) => {
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    return res.status(status).json({
      success: false,
      code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
      message: isServerErr && config.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
      ...(err?.retry_after_sec !== undefined ? { retry_after_sec: err.retry_after_sec } : {}),
      ...(err?.attemptsRemaining !== undefined ? { attemptsRemaining: err.attemptsRemaining } : {}),
    });
  });

  return router;
}
