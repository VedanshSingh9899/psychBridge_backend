// backend/src/modules/oauth/config.js
// Centralized OAuth configuration, readiness diagnostics, role gate, and redirect hygiene.
// OAuth is strictly for regular users (seekers) — admins, practitioners, and listeners
// authenticate through their own isolated portals and are never permitted through OAuth.

import env from '../../config/env.js';
import { httpError } from '../professionals/validators.js';

export const OAUTH_EXCLUDED_ROLES = Object.freeze([
  'practitioner',
  'listener',
  'coordinator',
  'clinical_reviewer',
  'super_admin',
]);

export const OAUTH_ERROR_REDIRECT_CODES = Object.freeze({
  GOOGLE_NOT_CONFIGURED: 'google_not_configured',
  OAUTH_PROVIDER_UNSUPPORTED: 'provider_unsupported',
  OAUTH_ACCESS_DENIED: 'access_denied',
  OAUTH_STATE_INVALID: 'invalid_state',
  OAUTH_ROLE_NOT_ALLOWED: 'role_not_allowed',
  ACCOUNT_INACTIVE: 'account_inactive',
  OAUTH_EMAIL_UNVERIFIED: 'email_unverified',
  OAUTH_ACCOUNT_CONFLICT: 'account_conflict',
  OAUTH_INVALID_ID_TOKEN: 'invalid_id_token',
});

export function isGoogleOAuthConfigured(config = env) {
  return Boolean(
    String(config.GOOGLE_CLIENT_ID || '').trim() &&
    String(config.GOOGLE_CLIENT_SECRET || '').trim(),
  );
}

export function resolveApiBaseUrl(config = env) {
  const host = config.HOST === '0.0.0.0' ? 'localhost' : config.HOST || 'localhost';
  const port = config.PORT || 3000;
  return String(config.API_PUBLIC_URL || `http://${host}:${port}`).replace(/\/+$/, '');
}

export function resolveGoogleRedirectUri(config = env) {
  const explicit = String(config.GOOGLE_REDIRECT_URI || '').trim();
  if (explicit) return explicit;
  const apiBase = resolveApiBaseUrl(config);
  const apiPrefix = String(config.API_PREFIX || '');
  return `${apiBase}${apiPrefix}/api/v1/oauth/google/callback`;
}

export function frontendBaseUrl(config = env) {
  return String(config.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, '');
}

/**
 * Resolves a safe post-OAuth return origin strictly from the configured frontend
 * origin allowlist (`APP_PUBLIC_URL` + `CORS_ALLOWED_ORIGINS`), allowing both
 * apex (`https://psycbridge.com`) and `www` (`https://www.psycbridge.com`) to
 * land back on the exact origin the user initiated sign-in from.
 */
export function resolveAllowedReturnOrigin(rawOriginOrReferer, config = env) {
  const fallback = frontendBaseUrl(config);
  if (!rawOriginOrReferer || typeof rawOriginOrReferer !== 'string') return fallback;

  let candidate;
  try {
    candidate = new URL(rawOriginOrReferer.trim()).origin;
  } catch {
    return fallback;
  }

  const allowed = new Set([fallback]);
  for (const item of config.CORS_ALLOWED_ORIGINS || []) {
    try {
      allowed.add(new URL(String(item).trim()).origin);
    } catch {
      // ignore malformed entry
    }
  }
  return allowed.has(candidate) ? candidate : fallback;
}

export function mapOAuthErrorCode(err) {
  return OAUTH_ERROR_REDIRECT_CODES[err?.code] || 'oauth_failed';
}

export function buildOAuthErrorRedirectUrl(err, config = env, returnOrigin = null) {
  const code = mapOAuthErrorCode(err);
  const base = resolveAllowedReturnOrigin(returnOrigin, config);
  return `${base}/login?oauth_error=${encodeURIComponent(code)}`;
}

/**
 * Enforces user-only OAuth: rejects any explicit attempt to initiate OAuth for
 * admin, practitioner, professional, listener, or coordinator roles.
 */
export function assertSeekerOnlyRoleParam(rawRole) {
  if (rawRole === undefined || rawRole === null || String(rawRole).trim() === '') {
    return 'seeker';
  }
  const normalized = String(rawRole).trim().toLowerCase();
  if (normalized === 'seeker' || normalized === 'user') {
    return 'seeker';
  }
  throw httpError(
    403,
    'OAUTH_ROLE_NOT_ALLOWED',
    'Google one-click sign-in is only available for regular users (seekers), not admins or professionals.',
  );
}

/**
 * Strict Open Redirect guard: only relative seeker / video-call paths are permitted.
 */
export function sanitizeOAuthNextPath(raw) {
  if (!raw || typeof raw !== 'string') return '/seeker';
  const trimmed = raw.trim();
  if (trimmed === '/') return '/seeker';
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('\\') ||
    trimmed.includes('@') ||
    trimmed.includes('?') ||
    trimmed.includes('#') ||
    /[\x00-\x1f\s]/.test(trimmed)
  ) {
    return '/seeker';
  }
  if (!/^\/(?:seeker|video-call)(?:\/[a-zA-Z0-9_-]+)*$/.test(trimmed)) {
    return '/seeker';
  }
  return trimmed;
}

export function getGoogleProviderReadiness(config = env) {
  const configured = isGoogleOAuthConfigured(config);
  const missingEnvVars = [];
  if (!String(config.GOOGLE_CLIENT_ID || '').trim()) missingEnvVars.push('GOOGLE_CLIENT_ID');
  if (!String(config.GOOGLE_CLIENT_SECRET || '').trim()) missingEnvVars.push('GOOGLE_CLIENT_SECRET');

  return {
    provider: 'google',
    configured,
    enabled: configured,
    allowedRole: 'seeker',
    excludedRoles: [...OAUTH_EXCLUDED_ROLES],
    startPath: '/api/v1/oauth/google/start',
    callbackUri: resolveGoogleRedirectUri(config),
    ...(config.NODE_ENV !== 'production' && missingEnvVars.length > 0 ? { missingEnvVars } : {}),
  };
}
