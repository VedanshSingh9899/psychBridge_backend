// backend/src/modules/professionals/tokens.js
// VibeSec-compliant JWT + HttpOnly cookie + CSRF helpers:
// - Explicit HS256 algorithm on both sign and verify (blocks alg:none & confusion)
// - Unique UUIDv4 `jti` on every access/onboarding token for immediate revocation
// - Refresh tokens are opaque CSPRNG strings stored as SHA-256 hashes in PostgreSQL
// - Fail-closed revocation lookup when checking Redis deny-list

import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import env from '../../config/env.js';
import { generateOpaqueToken, resolveJwtSecret, sha256Hex } from '../../utils/crypto.js';
import { httpError } from './validators.js';

export const COOKIES = Object.freeze({
  ACCESS: 'pb_pro_access',
  REFRESH: 'pb_pro_refresh',
  ONBOARDING: 'pb_pro_onboarding',
  CSRF: 'pb_csrf',
});

export function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function parseExpiryMs(raw, fallbackMs = 48 * 60 * 60 * 1000) {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) return Math.round(raw * 1000);
  const s = String(raw || '').trim().toLowerCase();
  const match = s.match(/^(\d+)\s*([smhd]?)$/);
  if (!match) return fallbackMs;
  const num = Number(match[1]);
  if (!Number.isFinite(num) || num <= 0) return fallbackMs;
  const unit = match[2] || 's';
  if (unit === 'd') return num * 86400 * 1000;
  if (unit === 'h') return num * 3600 * 1000;
  if (unit === 'm') return num * 60 * 1000;
  return num * 1000;
}

export function signOnboardingToken({ accountId }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    { sub: accountId, role: 'practitioner', scope: 'onboarding', jti },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: config.ONBOARDING_TOKEN_EXPIRES_IN || '48h' },
  );
  return { token, jti };
}

export function signPractitionerAccessToken({ accountId, role, status, provisionalCode }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: accountId,
      role: role || 'practitioner',
      status: status || 'provisional',
      provisional_code: provisionalCode || null,
      scope: 'session',
      jti,
    },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: config.JWT_EXPIRES_IN || '15m' },
  );
  return { token, jti };
}

export function verifyScopedJwt(token, allowedScopes, config = env) {
  let decoded;
  try {
    decoded = jwt.verify(token, resolveJwtSecret(config), { algorithms: ['HS256'] });
  } catch {
    throw httpError(401, 'INVALID_TOKEN', 'Session token is invalid or expired.');
  }
  if (!decoded || typeof decoded !== 'object' || !decoded.sub || !decoded.jti) {
    throw httpError(401, 'INVALID_TOKEN', 'Malformed session token.');
  }
  if (Array.isArray(allowedScopes) && !allowedScopes.includes(decoded.scope)) {
    throw httpError(403, 'INSUFFICIENT_SCOPE', 'Token scope is not permitted for this action.');
  }
  return decoded;
}

export function createRefreshTokenPair(ttlDays = 7) {
  const raw = generateOpaqueToken(36);
  const hash = sha256Hex(raw);
  const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);
  return { raw, hash, expiresAt };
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

export function setOnboardingCookies(res, onboardingToken, config = env) {
  const csrf = generateOpaqueToken(24);
  const base = cookieBase(config);
  const maxAge = parseExpiryMs(config.PRO_DRAFT_TTL_SEC || config.ONBOARDING_TOKEN_EXPIRES_IN, 48 * 60 * 60 * 1000);
  res.cookie(COOKIES.ONBOARDING, onboardingToken, { ...base, maxAge });
  res.cookie(COOKIES.CSRF, csrf, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
    maxAge,
  });
  return csrf;
}

export function setSessionCookies(res, { accessToken, refreshToken }, config = env) {
  const csrf = generateOpaqueToken(24);
  const base = cookieBase(config);
  res.clearCookie(COOKIES.ONBOARDING, base);
  res.cookie(COOKIES.ACCESS, accessToken, { ...base, maxAge: 15 * 60 * 1000 });
  res.cookie(COOKIES.REFRESH, refreshToken, { ...base, maxAge: 7 * 24 * 60 * 60 * 1000 });
  res.cookie(COOKIES.CSRF, csrf, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  return csrf;
}

export function ensureCsrfCookie(req, res, config = env) {
  let csrfToken = req.cookies?.[COOKIES.CSRF] || null;
  if (req.authSource === 'cookie' && !csrfToken) {
    csrfToken = generateOpaqueToken(24);
    const base = cookieBase(config);
    res.cookie(COOKIES.CSRF, csrfToken, {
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

export function clearAuthCookies(res, config = env) {
  const base = cookieBase(config);
  res.clearCookie(COOKIES.ONBOARDING, base);
  res.clearCookie(COOKIES.ACCESS, base);
  res.clearCookie(COOKIES.REFRESH, base);
  res.clearCookie(COOKIES.CSRF, {
    httpOnly: false,
    secure: base.secure,
    sameSite: base.sameSite,
    path: '/',
    ...(base.domain ? { domain: base.domain } : {}),
  });
}

export function denyKey(jti) {
  return `pb:jwt:deny:${jti}`;
}

export async function isJtiRevoked(kv, jti) {
  if (!kv || kv.isOpen === false) {
    // Fail closed so revoked tokens cannot bypass auth while Redis is unreachable
    throw httpError(503, 'SERVICE_UNAVAILABLE', 'Session verification store temporarily unavailable.');
  }
  const hit = await kv.get(denyKey(jti));
  return Boolean(hit);
}

export async function revokeJti(kv, jti, expUnixSec) {
  if (!jti || !kv || kv.isOpen === false) return;
  const remaining = expUnixSec ? Math.max(1, Math.ceil(expUnixSec - Date.now() / 1000)) : 900;
  await kv.set(denyKey(jti), '1', { EX: remaining });
}

/**
 * Best-effort immediate revocation of access token JTIs returned by PostgreSQL
 * `UPDATE auth_sessions ... RETURNING access_jti`. Prevents revoked/suspended/
 * compromised access tokens from remaining valid until their JWT `exp`.
 */
export async function revokeSessionJtis(kv, rows = [], config = env) {
  if (!kv || kv.isOpen === false || !Array.isArray(rows) || rows.length === 0) return 0;
  const ttlSec = Math.max(60, Math.ceil(parseExpiryMs(config?.JWT_EXPIRES_IN || '15m', 15 * 60 * 1000) / 1000));
  const seen = new Set();
  let count = 0;
  for (const row of rows) {
    const jti = typeof row === 'string' ? row : row?.access_jti;
    if (!jti || seen.has(jti)) continue;
    seen.add(jti);
    try {
      await kv.set(denyKey(jti), '1', { EX: ttlSec });
      count += 1;
    } catch {
      // Best-effort: DB revocation is already committed; avoid masking caller errors.
    }
  }
  return count;
}
