// ---------------------------------------------------------------------------
// Google OAuth — Regular Users (Seekers) ONLY
//
// Delegates directly to the dedicated server-side OAuth module in
// `src/modules/oauth/`, which enforces:
//   - Seeker-only accounts (admins, practitioners, and listeners are blocked)
//   - OAuth 2.0 Authorization Code + PKCE (S256) + OIDC nonce
//   - Cryptographic RS256 ID token JWKS verification
//   - Double-bound Redis + HttpOnly cookie CSRF state validation
//   - Verified Google email enforcement (`email_verified === true`)
// ---------------------------------------------------------------------------
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { isGoogleOAuthConfigured, resolveGoogleRedirectUri } from '../../modules/oauth/config.js';
import { createOAuthService } from '../../modules/oauth/service.js';

let defaultService = null;

function getDefaultService() {
  if (!defaultService) {
    defaultService = createOAuthService({
      pool: getPool(),
      kv: redisClient,
      config: env,
    });
  }
  return defaultService;
}

export function isGoogleConfigured(config = env) {
  return isGoogleOAuthConfigured(config);
}

export function getGoogleRedirectUri(config = env) {
  return resolveGoogleRedirectUri(config);
}

export function getGoogleStatus() {
  return getDefaultService().getGoogleStatus();
}

export async function startGoogleOAuth(options = {}, meta = {}) {
  return getDefaultService().startGoogleOAuth(options, meta);
}

export async function handleGoogleCallback(params = {}, meta = {}) {
  return getDefaultService().handleGoogleCallback(params, meta);
}
