// ---------------------------------------------------------------------------
// Google OAuth — SPACE RESERVED
//
// The email/OTP login at src/services/auth/otp.services.js is the primary
// sign-in path today. Everything Google ends up in this file:
//
//   1. GET /auth/google        -> googleAuth()      (below, works once env set)
//   2. GET /auth/google/cb     -> exchangeGoogleCode() (stubbed, verify id_token)
//
// To finish the flow later:
//   a. Fill GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_REDIRECT_URI in
//      backend/src/config/.env (see .env.example).
//   b. Implement steps (2a)-(2c) in exchangeGoogleCode() below:
//        (2a) POST code -> https://oauth2.googleapis.com/token
//        (2b) fetch https://www.googleapis.com/oauth2/v3/userinfo
//        (2c) upsert users row (provider='google') + issue createTokens()
//             from ../../utils/jwt.js exactly like login() does.
//   c. swap the 501 in google.auth.services.exchangeGoogleCode for the real
//      fetches. No route changes needed - /google + /google/callback are
//      already mounted in src/routes/auth.routes.js.
// ---------------------------------------------------------------------------
import crypto from 'node:crypto';
import env from '../../config/env.js';
import { authError } from '../../utils/validator.js';
import logger from '../../utils/logger.js';

export function isGoogleConfigured() {
  return Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
}

export function buildGoogleAuthUrl(state) {
  const params = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: env.GOOGLE_REDIRECT_URI,
    response_type: 'code',
    scope: env.GOOGLE_AUTH_SCOPES,
    access_type: 'offline',
    include_granted_scopes: 'true',
    prompt: 'consent',
    state: state || crypto.randomUUID(),
  });

  return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
}

// CSRF state lives in Redis until the callback lands (GOOGLE_STATE_TTL_SEC).
// Requires the same ensureRedis/redisClient pair used by otp.services.
export async function saveGoogleState(state) {
  throw authError(501, 'GOOGLE_NOT_IMPLEMENTED', 'Google OAuth state storage not wired yet');
}

export async function validateGoogleState(state) {
  throw authError(501, 'GOOGLE_NOT_IMPLEMENTED', 'Google OAuth state validation not wired yet');
}

export async function exchangeGoogleCode(code) {
  if (!isGoogleConfigured()) {
    throw authError(501, 'GOOGLE_NOT_CONFIGURED', 'Google OAuth is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.');
  }
  // TODO (2a): token exchange
  //   POST https://oauth2.googleapis.com/token
  //     body: { code, client_id, client_secret, redirect_uri, grant_type: 'authorization_code' }
  // TODO (2b): userinfo
  //   GET https://www.googleapis.com/oauth2/v3/userinfo
  //     headers: { Authorization: `Bearer ${access_token}` }
  // TODO (2c): upsert user + issue tokens (mirror signup()/login() paths)
  throw authError(501, 'GOOGLE_NOT_IMPLEMENTED', 'Google OAuth code exchange not wired yet');
}

export async function upsertGoogleUser(googleProfile) {
  logger.warn('[google-auth] upsertGoogleUser called but not implemented');
  throw authError(501, 'GOOGLE_NOT_IMPLEMENTED', 'Google user sync not wired yet');
}
