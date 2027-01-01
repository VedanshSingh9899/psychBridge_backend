// backend/src/modules/oauth/providers/google.js
// Google OAuth 2.0 + OIDC provider (100% server-side BFF):
// - Authorization Code + PKCE (S256) + OIDC nonce
// - Cryptographic RS256 id_token verification via Google's JWKS endpoint (cached with key-rotation refresh)
// - Cross-verification with Google OIDC /userinfo + verified-email enforcement

import crypto from 'node:crypto';
import env from '../../../config/env.js';
import { sha256Hex, timingSafeEqualHex } from '../../../utils/crypto.js';
import logger from '../../../utils/logger.js';
import { httpError, normalizeEmail } from '../../professionals/validators.js';
import { sanitizeGooglePictureUrl } from '../avatarSync.js';
import {
  getGoogleProviderReadiness,
  isGoogleOAuthConfigured,
  resolveGoogleRedirectUri,
} from '../config.js';

export const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo';
export const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';

const ALLOWED_GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const DEFAULT_JWKS_TTL_MS = 60 * 60 * 1000; // 1 hour fallback if Cache-Control absent

// In-memory JWKS key cache keyed by JWKS URL (auto-refreshes on TTL expiry or unknown kid)
const jwksCache = new Map();
const inFlightJwksFetches = new Map();
const lastForceRefreshAt = new Map();
const JWKS_FORCE_REFRESH_COOLDOWN_MS = 30_000;

export function clearGoogleJwksCache() {
  jwksCache.clear();
  inFlightJwksFetches.clear();
  lastForceRefreshAt.clear();
}

function decodeJwtSection(segment) {
  if (typeof segment !== 'string' || !segment) return null;
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function parseCacheMaxAgeMs(cacheControlHeader) {
  if (!cacheControlHeader || typeof cacheControlHeader !== 'string') return DEFAULT_JWKS_TTL_MS;
  const match = cacheControlHeader.match(/max-age=(\d+)/i);
  if (!match) return DEFAULT_JWKS_TTL_MS;
  const sec = Number(match[1]);
  if (!Number.isFinite(sec) || sec <= 0) return DEFAULT_JWKS_TTL_MS;
  return Math.min(Math.max(sec, 60), 86400) * 1000;
}

async function fetchGoogleJwksKeys({ jwksUrl = GOOGLE_JWKS_URL, fetchImpl = globalThis.fetch, forceRefresh = false }) {
  const now = Date.now();
  const cached = jwksCache.get(jwksUrl);
  if (!forceRefresh && cached && cached.expiresAt > now) {
    return cached.keys;
  }

  if (forceRefresh && cached) {
    const lastForced = lastForceRefreshAt.get(jwksUrl) || 0;
    if (now - lastForced < JWKS_FORCE_REFRESH_COOLDOWN_MS) {
      return cached.keys;
    }
    lastForceRefreshAt.set(jwksUrl, now);
  }

  // Deduplicate concurrent outbound JWKS fetches for the same URL when using default global fetch
  const canDedupe = fetchImpl === globalThis.fetch;
  if (canDedupe && inFlightJwksFetches.has(jwksUrl)) {
    return inFlightJwksFetches.get(jwksUrl);
  }

  const fetchPromise = (async () => {
    let res;
    try {
      res = await fetchImpl(jwksUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(8_000),
      });
    } catch (err) {
      logger.error(`[oauth:google] JWKS fetch error: ${err.message}`);
      throw httpError(502, 'OAUTH_JWKS_FETCH_FAILED', 'Unable to fetch Google signing keys.');
    }

    const body = await res.json().catch(() => ({}));
    if (!res.ok || !Array.isArray(body?.keys) || body.keys.length === 0) {
      logger.warn(`[oauth:google] JWKS fetch invalid [status=${res.status}]`);
      throw httpError(502, 'OAUTH_JWKS_FETCH_FAILED', 'Google signing keys could not be loaded.');
    }

    const ttlMs = parseCacheMaxAgeMs(res.headers?.get?.('cache-control'));
    jwksCache.set(jwksUrl, {
      keys: body.keys,
      expiresAt: Date.now() + ttlMs,
    });
    return body.keys;
  })();

  if (canDedupe) {
    inFlightJwksFetches.set(jwksUrl, fetchPromise);
    fetchPromise.finally(() => {
      if (inFlightJwksFetches.get(jwksUrl) === fetchPromise) {
        inFlightJwksFetches.delete(jwksUrl);
      }
    });
  }

  return fetchPromise;
}

async function verifyIdTokenRs256Signature({ signingInput, signatureB64Url, kid, jwksUrl, fetchImpl }) {
  if (!kid || typeof kid !== 'string') {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token is missing key identifier.');
  }

  let keys = await fetchGoogleJwksKeys({ jwksUrl, fetchImpl, forceRefresh: false });
  let jwk = keys.find((k) => k && k.kid === kid && k.kty === 'RSA');

  // Key rotation fallback: refresh JWKS once if kid wasn't in the cached set
  if (!jwk) {
    keys = await fetchGoogleJwksKeys({ jwksUrl, fetchImpl, forceRefresh: true });
    jwk = keys.find((k) => k && k.kid === kid && k.kty === 'RSA');
  }

  if (!jwk) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token signing key not recognized.');
  }

  let publicKey;
  try {
    publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google signing key format is invalid.');
  }

  const sigBuf = Buffer.from(signatureB64Url, 'base64url');
  const valid = crypto.verify('RSA-SHA256', Buffer.from(signingInput, 'utf8'), publicKey, sigBuf);
  if (!valid) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token signature verification failed.');
  }
}

export async function verifyGoogleIdToken(
  idToken,
  { clientId, expectedNonce, config = env, fetchImpl = globalThis.fetch } = {},
) {
  if (typeof idToken !== 'string') {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Invalid Google identity token.');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Invalid Google identity token.');
  }

  const header = decodeJwtSection(parts[0]);
  const claims = decodeJwtSection(parts[1]);
  if (!header || typeof header !== 'object' || !claims || typeof claims !== 'object') {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Invalid Google identity token.');
  }

  // Always enforce cryptographic RS256 JWKS verification in production and by default everywhere.
  // Only allow explicit opt-out in non-production test fixtures via GOOGLE_VERIFY_ID_TOKEN_SIGNATURE=false.
  const isProduction = config.NODE_ENV === 'production' || process.env.NODE_ENV === 'production';
  const mustVerifySig = isProduction ? true : config.GOOGLE_VERIFY_ID_TOKEN_SIGNATURE !== false;

  if (mustVerifySig) {
    if (header.alg !== 'RS256') {
      throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Unsupported Google identity token algorithm.');
    }
    await verifyIdTokenRs256Signature({
      signingInput: `${parts[0]}.${parts[1]}`,
      signatureB64Url: parts[2],
      kid: header.kid,
      jwksUrl: config.GOOGLE_JWKS_URL || GOOGLE_JWKS_URL,
      fetchImpl,
    });
  }

  if (!ALLOWED_GOOGLE_ISSUERS.has(claims.iss)) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Untrusted Google identity token issuer.');
  }
  const audMatches = Array.isArray(claims.aud)
    ? claims.aud.includes(clientId)
    : claims.aud === clientId;
  if (!audMatches) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token audience mismatch.');
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp + 60 < nowSec) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token has expired.');
  }
  if (typeof claims.nbf === 'number' && claims.nbf - 60 > nowSec) {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token is not yet valid.');
  }
  if (!claims.sub || typeof claims.sub !== 'string') {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google identity token is missing subject.');
  }
  if (expectedNonce) {
    const actualNonce = typeof claims.nonce === 'string' ? claims.nonce : '';
    if (!actualNonce || !timingSafeEqualHex(sha256Hex(actualNonce), sha256Hex(expectedNonce))) {
      throw httpError(401, 'OAUTH_NONCE_MISMATCH', 'Google sign-in nonce mismatch.');
    }
  }
  return claims;
}

export function createGoogleProvider({ config = env, fetchImpl = globalThis.fetch } = {}) {
  function isConfigured() {
    return isGoogleOAuthConfigured(config);
  }

  function assertConfigured() {
    if (!isConfigured()) {
      throw httpError(
        501,
        'GOOGLE_NOT_CONFIGURED',
        'Google sign-in is not configured yet. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.',
      );
    }
  }

  function getStatus() {
    return getGoogleProviderReadiness(config);
  }

  function buildAuthorizationUrl({ state, nonce, codeChallenge }) {
    assertConfigured();
    const params = new URLSearchParams({
      client_id: String(config.GOOGLE_CLIENT_ID).trim(),
      redirect_uri: resolveGoogleRedirectUri(config),
      response_type: 'code',
      scope: String(config.GOOGLE_AUTH_SCOPES || 'openid email profile').trim(),
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      prompt: String(config.GOOGLE_AUTH_PROMPT || 'select_account').trim(),
    });
    return `${GOOGLE_AUTH_URL}?${params.toString()}`;
  }

  async function exchangeCode({ code, codeVerifier, expectedNonce }) {
    assertConfigured();
    const clientId = String(config.GOOGLE_CLIENT_ID).trim();
    const clientSecret = String(config.GOOGLE_CLIENT_SECRET).trim();
    const redirectUri = resolveGoogleRedirectUri(config);

    const form = new URLSearchParams({
      code,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
      code_verifier: codeVerifier,
    });

    let tokenRes;
    try {
      tokenRes = await fetchImpl(GOOGLE_TOKEN_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: form.toString(),
        signal: AbortSignal.timeout(10_000),
      });
    } catch (err) {
      logger.error(`[oauth:google] Token exchange network error: ${err.message}`);
      throw httpError(502, 'OAUTH_TOKEN_EXCHANGE_FAILED', 'Unable to reach Google authentication service.');
    }

    const tokenBody = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenBody?.access_token) {
      const errCode = tokenBody?.error || `http_${tokenRes.status}`;
      logger.warn(`[oauth:google] Token exchange failed [status=${tokenRes.status}]: ${errCode}`);
      throw httpError(502, 'OAUTH_TOKEN_EXCHANGE_FAILED', 'Google sign-in could not be completed. Please try again.');
    }

    let idTokenClaims = null;
    if (tokenBody.id_token) {
      idTokenClaims = await verifyGoogleIdToken(tokenBody.id_token, {
        clientId,
        expectedNonce,
        config,
        fetchImpl,
      });
    } else if (config.NODE_ENV !== 'test') {
      throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Google did not return an identity token.');
    }

    let userinfoRes;
    try {
      userinfoRes = await fetchImpl(GOOGLE_USERINFO_URL, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${tokenBody.access_token}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(10_000),
      });
    } catch (err) {
      logger.error(`[oauth:google] Userinfo network error: ${err.message}`);
      throw httpError(502, 'OAUTH_USERINFO_FAILED', 'Unable to retrieve your Google profile.');
    }

    const userinfo = await userinfoRes.json().catch(() => ({}));
    if (!userinfoRes.ok || !userinfo?.sub) {
      logger.warn(`[oauth:google] Userinfo failed [status=${userinfoRes.status}]`);
      throw httpError(502, 'OAUTH_USERINFO_FAILED', 'Unable to verify your Google profile.');
    }

    if (idTokenClaims && String(idTokenClaims.sub) !== String(userinfo.sub)) {
      throw httpError(401, 'OAUTH_IDENTITY_MISMATCH', 'Google identity verification mismatch.');
    }

    const emailVerified = userinfo.email_verified === true || userinfo.email_verified === 'true';
    if (!emailVerified) {
      throw httpError(403, 'OAUTH_EMAIL_UNVERIFIED', 'Your Google email address must be verified to sign in.');
    }

    const email = normalizeEmail(userinfo.email);
    if (!email) {
      throw httpError(400, 'OAUTH_EMAIL_INVALID', 'Google did not provide a valid email address.');
    }

    const googleSub = String(userinfo.sub).trim();
    if (!googleSub || googleSub.length > 128) {
      throw httpError(400, 'OAUTH_INVALID_SUBJECT', 'Google returned an invalid account identifier.');
    }

    const rawPicture =
      (typeof userinfo.picture === 'string' && userinfo.picture.trim()) ||
      (typeof idTokenClaims?.picture === 'string' && idTokenClaims.picture.trim()) ||
      null;
    const picture = sanitizeGooglePictureUrl(rawPicture);

    return {
      provider: 'google',
      sub: googleSub,
      email,
      given_name: typeof userinfo.given_name === 'string' ? userinfo.given_name : null,
      name: typeof userinfo.name === 'string' ? userinfo.name : null,
      picture,
    };
  }

  return {
    name: 'google',
    isConfigured,
    assertConfigured,
    getStatus,
    buildAuthorizationUrl,
    exchangeCode,
  };
}
