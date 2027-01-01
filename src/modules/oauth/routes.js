// backend/src/modules/oauth/routes.js
// Dedicated OAuth Express router mounted at `/api/v1/oauth`.
// Handles 100% of OAuth state, PKCE, provider redirects, token exchange,
// JWKS verification, user account provisioning, and HttpOnly cookie issuance
// on the backend so the frontend only triggers a simple browser navigation.

import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import {
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { parseCookies } from '../professionals/tokens.js';
import {
  clearOAuthStateCookie,
  SEEKER_COOKIES,
  setOAuthStateCookie,
  setSeekerSessionCookies,
} from '../seekers/tokens.js';
import { sendConditionalJson } from '../seekers/etag.js';
import { buildOAuthErrorRedirectUrl, frontendBaseUrl } from './config.js';
import { createOAuthService } from './service.js';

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

export function createOAuthHandlers(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const storage = deps.storage || null;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const service = deps.service || createOAuthService({ pool, kv, storage, config, fetchImpl });

  function createStartHandler(fixedProvider = null) {
    return asyncHandler(async (req, res) => {
      const providerName = fixedProvider || req.params?.provider;
      const callerOrigin = req.headers.origin || req.headers.referer || null;
      try {
        const result = await service.startOAuth(
          providerName,
          {
            role: req.query?.role,
            next: req.query?.next,
            deviceUuid: req.query?.device_uuid,
            returnOrigin: callerOrigin,
          },
          requestMeta(req),
        );

        setOAuthStateCookie(res, result.stateCookieNonce, config);

        if (wantsJson(req)) {
          return res.json({
            success: true,
            data: {
              provider: result.provider,
              authUrl: result.authUrl,
              role: 'seeker',
            },
          });
        }
        return res.redirect(302, result.authUrl);
      } catch (err) {
        if (!wantsJson(req)) {
          return res.redirect(302, buildOAuthErrorRedirectUrl(err, config, callerOrigin));
        }
        throw err;
      }
    });
  }

  function createCallbackHandler(fixedProvider = null) {
    return asyncHandler(async (req, res) => {
      const providerName = fixedProvider || req.params?.provider;
      const cookies = parseCookies(req.headers.cookie);
      try {
        const result = await service.handleOAuthCallback(
          providerName,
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

        const targetBase = result.returnOrigin || frontendBaseUrl(config);
        const sep = result.nextPath.includes('?') ? '&' : '?';
        const target = `${targetBase}${result.nextPath}${sep}auth=${encodeURIComponent(providerName)}_success`;
        return res.redirect(302, target);
      } catch (err) {
        clearOAuthStateCookie(res, config);
        if (!wantsJson(req)) {
          return res.redirect(302, buildOAuthErrorRedirectUrl(err, config));
        }
        throw err;
      }
    });
  }

  return {
    service,
    createStartHandler,
    createCallbackHandler,
    startHandler: createStartHandler('google'),
    callbackHandler: createCallbackHandler('google'),
  };
}

export function createOAuthRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const storage = deps.storage || null;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;

  const { service, createStartHandler, createCallbackHandler } = createOAuthHandlers({
    pool,
    kv,
    storage,
    config,
    fetchImpl,
    service: deps.service,
  });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const oauthLimiter = createScopedRateLimiter({
    kv,
    bucket: 'seeker-oauth',
    max: 30,
    windowSec: 600,
    failClosed: true,
  });

  // Public provider discovery & live readiness metadata (never leaks secrets)
  router.get('/providers', (req, res) => {
    const data = service.listProviders();
    return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
  });

  router.get(
    '/:provider/status',
    asyncHandler(async (req, res) => {
      const status = service.getProviderStatus(req.params.provider);
      return sendConditionalJson(req, res, { success: true, data: status }, { hashSource: status, visibility: 'public' });
    }),
  );

  // Provider initiation & callback endpoints (strictly seeker/user-only)
  router.get('/:provider', oauthLimiter, createStartHandler());
  router.get('/:provider/start', oauthLimiter, createStartHandler());
  router.get('/:provider/callback', oauthLimiter, createCallbackHandler());

  // Scoped structured JSON error serializer (never leaks stack traces)
  router.use((err, _req, res, _next) => {
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    return res.status(status).json({
      success: false,
      error: {
        code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message: isServerErr && config.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
        ...(err?.retryAfterSec !== undefined ? { retryAfterSec: err.retryAfterSec } : {}),
      },
    });
  });

  return router;
}
