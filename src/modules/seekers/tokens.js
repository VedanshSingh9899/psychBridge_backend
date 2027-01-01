// backend/src/modules/seekers/tokens.js
// VibeSec-compliant JWT + HttpOnly cookie helpers strictly scoped to regular users ('seeker').
// Isolated from practitioner (`pb_pro_*`, scope='session'|'onboarding') and admin
// (`pb_admin_*`, scope='admin_session') sessions so cross-role token/cookie reuse is impossible.

import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import env from '../../config/env.js';
import { generateOpaqueToken, resolveJwtSecret } from '../../utils/crypto.js';
import { isJtiRevoked, parseCookies, verifyScopedJwt } from '../professionals/tokens.js';

export const SEEKER_COOKIES = Object.freeze({
  ACCESS: 'pb_seeker_access',
  REFRESH: 'pb_seeker_refresh',
  CSRF: 'pb_seeker_csrf',
  OAUTH_STATE: 'pb_oauth_state',
});

export const SEEKER_JWT_SCOPE = 'seeker_session';

export function signSeekerAccessToken({ accountId, email }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: accountId,
      role: 'seeker',
      email: email || null,
      scope: SEEKER_JWT_SCOPE,
      jti,
    },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: config.JWT_EXPIRES_IN || '15m' },
  );
  return { token, jti };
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

/**
 * OAuth state binding cookie MUST survive the top-level GET redirect back from
 * accounts.google.com, so SameSite must be 'lax' (or 'none'+Secure for cross-origin),
 * never 'strict'.
 */
function oauthStateCookieBase(config = env) {
  const rawSameSite = String(config.COOKIE_SAMESITE || 'strict').toLowerCase();
  const sameSite = rawSameSite === 'none' ? 'none' : 'lax';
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

export function setOAuthStateCookie(res, stateCookieNonce, config = env) {
  const ttlSec = Math.max(60, Number(config.GOOGLE_STATE_TTL_SEC) || 600);
  const base = oauthStateCookieBase(config);
  res.cookie(SEEKER_COOKIES.OAUTH_STATE, stateCookieNonce, {
    ...base,
    maxAge: ttlSec * 1000,
  });
}

export function clearOAuthStateCookie(res, config = env) {
  const base = oauthStateCookieBase(config);
  res.clearCookie(SEEKER_COOKIES.OAUTH_STATE, base);
}

export function setSeekerSessionCookies(res, { accessToken, refreshToken }, config = env) {
  const csrf = generateOpaqueToken(24);
  const base = cookieBase(config);
  res.cookie(SEEKER_COOKIES.ACCESS, accessToken, { ...base, maxAge: 15 * 60 * 1000 });
  res.cookie(SEEKER_COOKIES.REFRESH, refreshToken, { ...base, maxAge: 7 * 24 * 60 * 60 * 1000 });
  res.cookie(SEEKER_COOKIES.CSRF, csrf, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  return csrf;
}

export function ensureSeekerCsrfCookie(req, res, config = env) {
  let csrfToken = req.cookies?.[SEEKER_COOKIES.CSRF] || null;
  if (req.authSource === 'cookie' && !csrfToken) {
    csrfToken = generateOpaqueToken(24);
    const base = cookieBase(config);
    res.cookie(SEEKER_COOKIES.CSRF, csrfToken, {
      httpOnly: false,
      secure: base.secure,
      sameSite: base.sameSite,
      path: '/',
      ...(base.domain ? { domain: base.domain } : {}),
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
  }
  return csrfToken;
}

export function clearSeekerSessionCookies(res, config = env) {
  const base = cookieBase(config);
  res.clearCookie(SEEKER_COOKIES.ACCESS, base);
  res.clearCookie(SEEKER_COOKIES.REFRESH, base);
  res.clearCookie(SEEKER_COOKIES.CSRF, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
  });
  clearOAuthStateCookie(res, config);
}

/**
 * Best-effort extraction of an authenticated seeker accountId for endpoints that
 * allow both anonymous and signed-in seekers (e.g., Talk Now join).
 * Returns null if unauthenticated, revoked, non-seeker, or if KV check fails.
 */
export async function tryExtractSeekerAccountId(req, { kv, config = env } = {}) {
  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.headers.authorization || '';
  const [scheme, bearer] = authHeader.split(' ');
  const token = (scheme === 'Bearer' && bearer) || cookies[SEEKER_COOKIES.ACCESS] || null;
  if (!token) return null;

  try {
    const decoded = verifyScopedJwt(token, [SEEKER_JWT_SCOPE], config);
    if (decoded.role !== 'seeker') return null;
    if (await isJtiRevoked(kv, decoded.jti)) return null;
    return decoded.sub;
  } catch {
    return null;
  }
}
