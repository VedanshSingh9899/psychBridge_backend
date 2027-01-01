// backend/src/modules/oauth/stateStore.js
// Single-use Redis OAuth state store with RFC 7636 PKCE (S256), OIDC nonce,
// and double-bound HttpOnly cookie CSRF protection.

import crypto from 'node:crypto';
import { generateOpaqueToken, sha256Hex, timingSafeEqualHex } from '../../utils/crypto.js';
import { httpError } from '../professionals/validators.js';

export function createPkcePair() {
  const codeVerifier = generateOpaqueToken(32); // 43 chars base64url (RFC 7636)
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  return { codeVerifier, codeChallenge };
}

export function oauthStateKey(provider, state) {
  return `pb:oauth:${String(provider).toLowerCase()}:state:${sha256Hex(String(state))}`;
}

export async function issueOAuthState({
  kv,
  provider,
  stateTtlSec = 600,
  nextPath = '/seeker',
  returnOrigin = null,
  deviceUuid = '',
  meta = {},
}) {
  if (!kv || kv.isOpen === false) {
    throw httpError(
      503,
      'SERVICE_UNAVAILABLE',
      'Session store is temporarily unavailable. Please try again shortly.',
    );
  }

  const state = generateOpaqueToken(32);
  const stateCookieNonce = generateOpaqueToken(32);
  const nonce = generateOpaqueToken(24);
  const { codeVerifier, codeChallenge } = createPkcePair();
  const cleanDevice = typeof deviceUuid === 'string' ? deviceUuid.trim().slice(0, 128) : '';
  const deviceHash = cleanDevice ? sha256Hex(cleanDevice) : null;

  const payload = {
    provider: String(provider).toLowerCase(),
    role: 'seeker',
    stateCookieHash: sha256Hex(stateCookieNonce),
    codeVerifier,
    nonce,
    nextPath,
    returnOrigin: typeof returnOrigin === 'string' && returnOrigin ? returnOrigin : null,
    deviceHash,
    ipHash: meta.ipHash || null,
    createdAt: Date.now(),
  };

  await kv.set(oauthStateKey(provider, state), JSON.stringify(payload), {
    EX: Math.max(60, Number(stateTtlSec) || 600),
  });

  return {
    state,
    stateCookieNonce,
    nonce,
    codeChallenge,
    nextPath,
    returnOrigin: payload.returnOrigin,
  };
}

export async function consumeAndVerifyOAuthState({
  kv,
  provider,
  state,
  stateCookieNonce,
}) {
  const cleanState = typeof state === 'string' ? state.trim() : '';
  const cleanCookieNonce = typeof stateCookieNonce === 'string' ? stateCookieNonce.trim() : '';

  if (!cleanState) {
    throw httpError(400, 'OAUTH_INVALID_CALLBACK', 'Missing OAuth authorization state.');
  }
  if (!cleanCookieNonce) {
    throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth verification cookie is missing or expired. Please try again.');
  }
  if (!kv || kv.isOpen === false) {
    throw httpError(503, 'SERVICE_UNAVAILABLE', 'Session store is temporarily unavailable.');
  }

  const key = oauthStateKey(provider, cleanState);
  // Atomic single-use consume via Redis GETDEL (Redis 6.2+) to eliminate TOCTOU replay window,
  // with transparent fallback to GET+DEL for older Redis or test mocks.
  let rawStored;
  if (typeof kv.getDel === 'function') {
    try {
      rawStored = await kv.getDel(key);
    } catch (err) {
      if (/unknown command/i.test(String(err?.message || ''))) {
        rawStored = await kv.get(key);
        if (rawStored) {
          const deleted = await kv.del(key);
          if (deleted === 0) rawStored = null;
        }
      } else {
        throw err;
      }
    }
  } else {
    rawStored = await kv.get(key);
    if (rawStored) {
      const deleted = await kv.del(key);
      if (deleted === 0) rawStored = null;
    }
  }

  if (!rawStored) {
    throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth session expired or already used. Please try again.');
  }

  let stored;
  try {
    stored = JSON.parse(rawStored);
  } catch {
    throw httpError(400, 'OAUTH_STATE_INVALID', 'Malformed OAuth state.');
  }

  const expectedProvider = String(provider).toLowerCase();
  if (
    stored.provider !== expectedProvider ||
    stored.role !== 'seeker' ||
    !stored.stateCookieHash ||
    !timingSafeEqualHex(stored.stateCookieHash, sha256Hex(cleanCookieNonce))
  ) {
    throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth CSRF verification failed. Please start sign-in again.');
  }

  return stored;
}
