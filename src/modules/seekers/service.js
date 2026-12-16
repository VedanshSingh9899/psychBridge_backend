// backend/src/modules/seekers/service.js
// Hardened One-Click Google OAuth 2.0 (PKCE + OIDC nonce + double-bound CSRF state)
// STRICTLY FOR REGULAR USERS ('seeker' role ONLY).
// Admins (super_admin, clinical_reviewer, coordinator), Practitioners, and Listeners
// are explicitly blocked at both the initiation and callback layers and audited.

import crypto from 'node:crypto';
import env from '../../config/env.js';
import {
  generateNumericOtp,
  generateOpaqueToken,
  hmacSha256Hex,
  maskEmail,
  maskPhone,
  resolveOtpSecret,
  sha256Hex,
  timingSafeEqualHex,
} from '../../utils/crypto.js';
import logger from '../../utils/logger.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createRefreshTokenPair, revokeJti } from '../professionals/tokens.js';
import {
  httpError,
  normalizeEmail,
  normalizeIndianPhone,
  validateOtpCode,
} from '../professionals/validators.js';
import { signSeekerAccessToken } from './tokens.js';

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo';
const ALLOWED_GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const ALLOWED_GENDERS = new Set(['any', 'female', 'male', 'nonbinary']);
const ALLOWED_LANGS = new Set(['hi', 'en']);

const ALIAS_ADJ = [
  'Quiet', 'Warm', 'Gentle', 'Calm', 'Soft', 'Still', 'Clear', 'Kind', 'Steady', 'Bright',
];
const ALIAS_NOUN = [
  'Pine', 'River', 'Cloud', 'Cedar', 'Willow', 'Breeze', 'Meadow', 'Harbor', 'Lantern', 'Pebble',
];

function randomSeekerAlias() {
  const adj = ALIAS_ADJ[crypto.randomInt(0, ALIAS_ADJ.length)];
  const noun = ALIAS_NOUN[crypto.randomInt(0, ALIAS_NOUN.length)];
  const suffix = crypto.randomInt(10, 99);
  return `${adj}${noun}${suffix}`;
}

export function isGoogleOAuthConfigured(config = env) {
  return Boolean(
    String(config.GOOGLE_CLIENT_ID || '').trim() &&
    String(config.GOOGLE_CLIENT_SECRET || '').trim(),
  );
}

export function resolveGoogleRedirectUri(config = env) {
  const explicit = String(config.GOOGLE_REDIRECT_URI || '').trim();
  if (explicit) return explicit;
  const apiBase = String(
    config.API_PUBLIC_URL || `http://${config.HOST === '0.0.0.0' ? 'localhost' : config.HOST || 'localhost'}:${config.PORT || 3000}`,
  ).replace(/\/+$/, '');
  const apiPrefix = String(config.API_PREFIX || '');
  return `${apiBase}${apiPrefix}/api/v1/seekers/auth/google/callback`;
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
 * Strict Open Redirect guard: only relative seeker paths are permitted.
 */
export function sanitizeSeekerNextPath(raw) {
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

/**
 * Normalizes Indian 10-digit mobile numbers (+91) or standard international E.164 numbers.
 */
export function normalizeSeekerPhone(raw) {
  const str = String(raw || '').trim();
  if (!str) return null;
  if (str.startsWith('+') && !str.startsWith('+91')) {
    const compact = '+' + str.slice(1).replace(/\D/g, '');
    return /^\+[1-9][0-9]{7,14}$/.test(compact) ? compact : null;
  }
  return normalizeIndianPhone(str);
}

function phoneOtpKey(phoneE164) {
  return `pb:otp:seeker_phone_login:${sha256Hex(phoneE164)}`;
}

function phoneOtpCooldownKey(phoneE164) {
  return `pb:otp:cd:seeker_phone_login:${sha256Hex(phoneE164)}`;
}

function phoneOtpHourlyKey(phoneE164) {
  return `pb:rl:otp:seeker_phone:${sha256Hex(phoneE164)}`;
}

export function sanitizeDisplayAlias(raw, fallback = null) {
  if (typeof raw === 'string') {
    const cleaned = raw
      .replace(/[\x00-\x1f\x7f<>'"`&]/g, '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 32);
    if (cleaned.length >= 2) return cleaned;
  }
  if (fallback && fallback.length >= 2) return fallback.slice(0, 32);
  return randomSeekerAlias();
}

function deriveInitialAlias(googleProfile) {
  const candidates = [
    googleProfile?.given_name,
    typeof googleProfile?.name === 'string' ? googleProfile.name.trim().split(/\s+/)[0] : null,
    typeof googleProfile?.email === 'string'
      ? googleProfile.email.split('@')[0].replace(/[^a-zA-Z0-9 _-]/g, '')
      : null,
  ];
  for (const c of candidates) {
    if (typeof c === 'string') {
      const cleaned = c
        .replace(/[\x00-\x1f\x7f<>'"`&]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 32);
      if (cleaned.length >= 2) return cleaned;
    }
  }
  return randomSeekerAlias();
}

function createPkcePair() {
  const codeVerifier = generateOpaqueToken(32); // 43 chars base64url (RFC 7636)
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  return { codeVerifier, codeChallenge };
}

function oauthStateKey(state) {
  return `pb:oauth:google:state:${sha256Hex(String(state))}`;
}

function decodeJwtPayload(jwtToken) {
  if (typeof jwtToken !== 'string') return null;
  const parts = jwtToken.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function verifyGoogleIdTokenClaims(idToken, { clientId, expectedNonce }) {
  const claims = decodeJwtPayload(idToken);
  if (!claims || typeof claims !== 'object') {
    throw httpError(401, 'OAUTH_INVALID_ID_TOKEN', 'Invalid Google identity token.');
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

export function createSeekersService({
  pool,
  kv,
  config = env,
  fetchImpl = globalThis.fetch,
  otpDelivery = null,
}) {
  const stateTtlSec = Math.max(60, Number(config.GOOGLE_STATE_TTL_SEC) || 600);
  const otpTtlSec = Math.max(60, Number(config.OTP_EXPIRATION) || 600);
  const otpMaxAttempts = Math.max(1, Number(config.OTP_MAX_ATTEMPTS) || 5);
  const otpMaxSendsPerHour = Math.max(1, Number(config.OTP_MAX_SENDS_PER_HOUR) || 5);
  const otpCooldownSec = Math.max(0, Number(config.OTP_RESEND_COOLDOWN_SEC) || 30);
  const deliverySvc = otpDelivery || createOtpDeliveryService(config, { fetchImpl });

  async function writeAudit(db, {
    actorId = null,
    actorRole = 'seeker',
    action,
    targetType,
    targetId = null,
    reason = null,
    metadata = {},
    meta = {},
  }) {
    await db.query(
      `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason, metadata, ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
      [actorId, actorRole, action, targetType, targetId, reason, JSON.stringify(metadata), meta.ipHash || null],
    );
  }

  async function createSeekerAuthSession(db, { accountId, email, tokenFamilyId = null, meta = {} }) {
    const familyId = tokenFamilyId || crypto.randomUUID();
    const { token: accessToken, jti } = signSeekerAccessToken({ accountId, email }, config);
    const refresh = createRefreshTokenPair(7);

    await db.query(
      `INSERT INTO auth_sessions (account_id, token_family_id, refresh_token_sha256, access_jti, ip_hash, user_agent, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [accountId, familyId, refresh.hash, jti, meta.ipHash || null, meta.userAgent || null, refresh.expiresAt],
    );

    return {
      accessToken,
      refreshToken: refresh.raw,
      accessJti: jti,
      expiresAt: refresh.expiresAt,
    };
  }

  function getGoogleStatus() {
    const configured = isGoogleOAuthConfigured(config);
    return {
      provider: 'google',
      configured,
      enabled: configured,
      allowedRole: 'seeker',
      excludedRoles: ['practitioner', 'listener', 'coordinator', 'clinical_reviewer', 'super_admin'],
    };
  }

  // --------------------------------------------------------------------------
  // 1. START ONE-CLICK GOOGLE OAUTH (PKCE + DOUBLE-BOUND STATE)
  // --------------------------------------------------------------------------
  async function startGoogleOAuth({ role, next, deviceUuid } = {}, meta = {}) {
    // Hard-block any attempt to request OAuth for admin/practitioner/listener
    assertSeekerOnlyRoleParam(role);

    if (!isGoogleOAuthConfigured(config)) {
      throw httpError(
        501,
        'GOOGLE_NOT_CONFIGURED',
        'Google sign-in is not configured yet. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.',
      );
    }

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
    const nextPath = sanitizeSeekerNextPath(next);
    const cleanDevice = typeof deviceUuid === 'string' ? deviceUuid.trim().slice(0, 128) : '';
    const deviceHash = cleanDevice ? sha256Hex(cleanDevice) : null;

    const payload = {
      role: 'seeker',
      stateCookieHash: sha256Hex(stateCookieNonce),
      codeVerifier,
      nonce,
      nextPath,
      deviceHash,
      ipHash: meta.ipHash || null,
      createdAt: Date.now(),
    };

    await kv.set(oauthStateKey(state), JSON.stringify(payload), { EX: stateTtlSec });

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

    return {
      authUrl: `${GOOGLE_AUTH_URL}?${params.toString()}`,
      stateCookieNonce,
      nextPath,
    };
  }

  // --------------------------------------------------------------------------
  // 2. GOOGLE CALLBACK — EXCHANGE CODE, ENFORCE SEEKER-ONLY, ISSUE SESSION
  // --------------------------------------------------------------------------
  async function exchangeCodeWithGoogle({ code, codeVerifier, expectedNonce }) {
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
      logger.error(`[seeker-oauth] Google token exchange network error: ${err.message}`);
      throw httpError(502, 'OAUTH_TOKEN_EXCHANGE_FAILED', 'Unable to reach Google authentication service.');
    }

    const tokenBody = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenBody?.access_token) {
      const errCode = tokenBody?.error || `http_${tokenRes.status}`;
      logger.warn(`[seeker-oauth] Google token exchange failed [status=${tokenRes.status}]: ${errCode}`);
      throw httpError(502, 'OAUTH_TOKEN_EXCHANGE_FAILED', 'Google sign-in could not be completed. Please try again.');
    }

    let idTokenClaims = null;
    if (tokenBody.id_token) {
      idTokenClaims = verifyGoogleIdTokenClaims(tokenBody.id_token, {
        clientId,
        expectedNonce,
      });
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
      logger.error(`[seeker-oauth] Google userinfo network error: ${err.message}`);
      throw httpError(502, 'OAUTH_USERINFO_FAILED', 'Unable to retrieve your Google profile.');
    }

    const userinfo = await userinfoRes.json().catch(() => ({}));
    if (!userinfoRes.ok || !userinfo?.sub) {
      logger.warn(`[seeker-oauth] Google userinfo failed [status=${userinfoRes.status}]`);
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

    return {
      sub: googleSub,
      email,
      given_name: typeof userinfo.given_name === 'string' ? userinfo.given_name : null,
      name: typeof userinfo.name === 'string' ? userinfo.name : null,
    };
  }

  async function handleGoogleCallback({ code, state, error, stateCookieNonce } = {}, meta = {}) {
    if (error) {
      if (String(error).toLowerCase() === 'access_denied') {
        throw httpError(400, 'OAUTH_ACCESS_DENIED', 'Google sign-in was cancelled.');
      }
      throw httpError(400, 'OAUTH_PROVIDER_ERROR', 'Google sign-in could not be completed.');
    }

    if (!isGoogleOAuthConfigured(config)) {
      throw httpError(
        501,
        'GOOGLE_NOT_CONFIGURED',
        'Google sign-in is not configured yet. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.',
      );
    }

    const cleanCode = typeof code === 'string' ? code.trim() : '';
    const cleanState = typeof state === 'string' ? state.trim() : '';
    const cleanCookieNonce = typeof stateCookieNonce === 'string' ? stateCookieNonce.trim() : '';

    if (!cleanCode || !cleanState) {
      throw httpError(400, 'OAUTH_INVALID_CALLBACK', 'Missing Google authorization code or state.');
    }
    if (!cleanCookieNonce) {
      throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth verification cookie is missing or expired. Please try again.');
    }
    if (!kv || kv.isOpen === false) {
      throw httpError(503, 'SERVICE_UNAVAILABLE', 'Session store is temporarily unavailable.');
    }

    const stateKey = oauthStateKey(cleanState);
    const rawStored = await kv.get(stateKey);
    // Single-use state: delete immediately even if verification fails (blocks replay)
    await kv.del(stateKey);

    if (!rawStored) {
      throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth session expired or already used. Please try again.');
    }

    let stored;
    try {
      stored = JSON.parse(rawStored);
    } catch {
      throw httpError(400, 'OAUTH_STATE_INVALID', 'Malformed OAuth state.');
    }

    if (
      stored.role !== 'seeker' ||
      !stored.stateCookieHash ||
      !timingSafeEqualHex(stored.stateCookieHash, sha256Hex(cleanCookieNonce))
    ) {
      throw httpError(400, 'OAUTH_STATE_INVALID', 'OAuth CSRF verification failed. Please start sign-in again.');
    }

    const googleProfile = await exchangeCodeWithGoogle({
      code: cleanCode,
      codeVerifier: stored.codeVerifier,
      expectedNonce: stored.nonce,
    });

    const client = await pool.connect();
    let committed = false;

    try {
      await client.query('BEGIN');

      const existingRes = await client.query(
        `SELECT id, primary_role, email, google_sub, auth_provider, status, email_verified_at, created_at
         FROM accounts
         WHERE google_sub = $1 OR email = $2
         FOR UPDATE`,
        [googleProfile.sub, googleProfile.email],
      );

      // Defense-in-depth: if ANY matching account is not a seeker (admin, practitioner, listener, coordinator),
      // hard-block OAuth sign-in immediately without mutating that account.
      const nonSeekerMatch = existingRes.rows.find((row) => row.primary_role !== 'seeker');
      if (nonSeekerMatch) {
        await writeAudit(client, {
          actorId: nonSeekerMatch.id,
          actorRole: nonSeekerMatch.primary_role,
          action: 'SEEKER_OAUTH_ROLE_BLOCKED',
          targetType: 'account',
          targetId: nonSeekerMatch.id,
          reason: 'Non-seeker account attempted one-click Google OAuth login',
          metadata: {
            blockedRole: nonSeekerMatch.primary_role,
            provider: 'google',
          },
          meta,
        });
        await client.query('COMMIT');
        committed = true;
        throw httpError(
          403,
          'OAUTH_ROLE_NOT_ALLOWED',
          'Google one-click sign-in is only available for regular users (seekers). Practitioners must sign in via OTP and Admins must sign in with email & password.',
        );
      }

      if (existingRes.rowCount > 1) {
        throw httpError(
          409,
          'OAUTH_ACCOUNT_CONFLICT',
          'This Google identity conflicts with another account record. Please contact support.',
        );
      }

      let account;
      let profile;
      let isNewAccount = false;

      if (existingRes.rowCount === 1) {
        const existing = existingRes.rows[0];

        if (existing.google_sub && existing.google_sub !== googleProfile.sub) {
          throw httpError(
            409,
            'OAUTH_ACCOUNT_CONFLICT',
            'This email is already linked to a different Google account.',
          );
        }

        if (['suspended', 'deactivated'].includes(existing.status)) {
          await writeAudit(client, {
            actorId: existing.id,
            actorRole: 'seeker',
            action: 'SEEKER_OAUTH_INACTIVE_BLOCKED',
            targetType: 'account',
            targetId: existing.id,
            reason: `Seeker account status is ${existing.status}`,
            metadata: { status: existing.status, provider: 'google' },
            meta,
          });
          await client.query('COMMIT');
          committed = true;
          throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${existing.status}.`);
        }

        const updRes = await client.query(
          `UPDATE accounts
           SET google_sub = COALESCE(google_sub, $2),
               email = COALESCE(email, $3),
               email_verified_at = COALESCE(email_verified_at, now()),
               auth_provider = CASE WHEN auth_provider = 'otp_only' THEN 'google' ELSE auth_provider END,
               status = CASE WHEN status IN ('pending', 'provisional') THEN 'active' ELSE status END,
               last_login_at = now()
           WHERE id = $1
           RETURNING id, primary_role, email, auth_provider, status, email_verified_at, last_login_at, created_at`,
          [existing.id, googleProfile.sub, googleProfile.email],
        );
        account = updRes.rows[0];

        const defaultAlias = deriveInitialAlias(googleProfile);
        await client.query(
          `INSERT INTO seeker_profiles (account_id, display_alias)
           VALUES ($1, $2)
           ON CONFLICT (account_id) DO NOTHING`,
          [account.id, defaultAlias],
        );

        const profRes = await client.query(
          `SELECT display_alias, preferred_languages, gender_pref, reminders_opt_in
           FROM seeker_profiles
           WHERE account_id = $1`,
          [account.id],
        );
        profile = profRes.rows[0] || {
          display_alias: defaultAlias,
          preferred_languages: ['hi', 'en'],
          gender_pref: null,
          reminders_opt_in: false,
        };
      } else {
        isNewAccount = true;
        // HARDCODED primary_role = 'seeker' — never derived from client input
        const insRes = await client.query(
          `INSERT INTO accounts (primary_role, email, auth_provider, google_sub, email_verified_at, status, last_login_at)
           VALUES ('seeker', $1, 'google', $2, now(), 'active', now())
           RETURNING id, primary_role, email, auth_provider, status, email_verified_at, last_login_at, created_at`,
          [googleProfile.email, googleProfile.sub],
        );
        account = insRes.rows[0];

        const initialAlias = deriveInitialAlias(googleProfile);
        const profIns = await client.query(
          `INSERT INTO seeker_profiles (account_id, display_alias)
           VALUES ($1, $2)
           RETURNING display_alias, preferred_languages, gender_pref, reminders_opt_in`,
          [account.id, initialAlias],
        );
        profile = profIns.rows[0];
      }

      // Optionally link the user's anonymous browser device & prior unlinked cases
      if (stored.deviceHash) {
        const devRes = await client.query(
          `UPDATE seeker_devices
           SET claimed_account_id = $2
           WHERE device_fingerprint_sha256 = $1
             AND (claimed_account_id IS NULL OR claimed_account_id = $2)
           RETURNING id`,
          [stored.deviceHash, account.id],
        );
        const claimedDeviceId = devRes.rows[0]?.id || null;
        if (claimedDeviceId) {
          await client.query(
            `UPDATE support_cases
             SET seeker_account_id = $2
             WHERE seeker_device_id = $1 AND seeker_account_id IS NULL`,
            [claimedDeviceId, account.id],
          );
        }
      }

      const tokens = await createSeekerAuthSession(client, {
        accountId: account.id,
        email: account.email,
        meta,
      });

      await writeAudit(client, {
        actorId: account.id,
        actorRole: 'seeker',
        action: isNewAccount ? 'SEEKER_OAUTH_SIGNUP' : 'SEEKER_OAUTH_LOGIN',
        targetType: 'account',
        targetId: account.id,
        metadata: {
          provider: 'google',
          isNewAccount,
          deviceClaimed: Boolean(stored.deviceHash),
        },
        meta,
      });

      await client.query('COMMIT');
      committed = true;

      return {
        user: {
          accountId: account.id,
          role: 'seeker',
          email: account.email || null,
          maskedEmail: maskEmail(account.email),
          maskedPhone: maskPhone(account.phone_e164),
          authProvider: account.auth_provider,
          status: account.status,
          displayAlias: profile.display_alias,
          preferredLanguages: profile.preferred_languages || ['hi', 'en'],
          genderPref: profile.gender_pref || null,
          remindersOptIn: Boolean(profile.reminders_opt_in),
          emailVerified: Boolean(account.email_verified_at),
          phoneVerified: Boolean(account.phone_verified_at),
          lastLoginAt: account.last_login_at,
          createdAt: account.created_at,
        },
        tokens,
        isNewAccount,
        nextPath: sanitizeSeekerNextPath(stored.nextPath),
      };
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 2B. SIMPLE PHONE NUMBER LOGIN (OTP-BASED, SEEKER ROLE ONLY)
  // --------------------------------------------------------------------------
  async function sendPhoneLoginOtp({ phone, displayAlias } = {}, meta = {}) {
    const phoneE164 = normalizeSeekerPhone(phone);
    if (!phoneE164) {
      throw httpError(
        400,
        'VALIDATION_ERROR',
        'Enter a valid 10-digit Indian mobile number (or E.164 phone number starting with +).',
      );
    }

    const existingRes = await pool.query(
      `SELECT id, primary_role, status, phone_e164
       FROM accounts
       WHERE phone_e164 = $1
       LIMIT 1`,
      [phoneE164],
    );
    const existing = existingRes.rows[0] || null;

    if (existing && existing.primary_role !== 'seeker') {
      await writeAudit(pool, {
        actorId: existing.id,
        actorRole: existing.primary_role,
        action: 'SEEKER_PHONE_ROLE_BLOCKED',
        targetType: 'account',
        targetId: existing.id,
        reason: 'Non-seeker account attempted client phone login',
        metadata: { blockedRole: existing.primary_role },
        meta,
      });
      throw httpError(
        403,
        'PHONE_ROLE_NOT_ALLOWED',
        'Client phone login is only available for regular users (seekers). Practitioners must sign in via Practitioner Login.',
      );
    }

    if (existing && ['suspended', 'deactivated'].includes(existing.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${existing.status}.`);
    }

    const targetHash = sha256Hex(phoneE164);
    const kvReady = Boolean(kv && kv.isOpen !== false);
    const cdKey = phoneOtpCooldownKey(phoneE164);
    const hourKey = phoneOtpHourlyKey(phoneE164);

    if (kvReady) {
      if (otpCooldownSec > 0 && (await kv.get(cdKey))) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another OTP.`, {
          retryAfterSec: otpCooldownSec,
        });
      }
      const sentCount = await kv.incr(hourKey);
      if (sentCount === 1) await kv.expire(hourKey, 3600);
      if (sentCount > otpMaxSendsPerHour) {
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this number. Try again in an hour.');
      }
    } else {
      const recent = await pool.query(
        `SELECT COUNT(*)::int AS hour_count, MAX(created_at) AS last_sent_at
         FROM otp_verifications
         WHERE target_sha256 = $1
           AND created_at > now() - interval '1 hour'`,
        [targetHash],
      );
      const row = recent.rows[0] || { hour_count: 0, last_sent_at: null };
      if (
        otpCooldownSec > 0 &&
        row.last_sent_at &&
        Date.now() - new Date(row.last_sent_at).getTime() < otpCooldownSec * 1000
      ) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another OTP.`, {
          retryAfterSec: otpCooldownSec,
        });
      }
      if (Number(row.hour_count) >= otpMaxSendsPerHour) {
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this number. Try again in an hour.');
      }
    }

    const otp = generateNumericOtp(6);
    const secret = resolveOtpSecret(config);
    const hmac = hmacSha256Hex(`seeker_phone_login:${phoneE164}:${otp}`, secret);
    const expiresAtDate = new Date(Date.now() + otpTtlSec * 1000);
    const expiresAt = expiresAtDate.getTime();

    const delivery = await deliverySvc.sendOtp({
      channel: 'phone',
      target: phoneE164,
      otp,
      purpose: 'login',
      recipientName: displayAlias ? sanitizeDisplayAlias(displayAlias) : 'Client',
      ttlSec: otpTtlSec,
    });

    await pool.query(
      `UPDATE otp_verifications
       SET status = 'superseded'
       WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'`,
      [targetHash],
    );
    await pool.query(
      `INSERT INTO otp_verifications (
         account_id, channel, purpose, target_sha256, target_masked,
         otp_hmac, verify_token_sha256, max_attempts, status,
         delivery_mode, delivery_provider, ip_hash, expires_at
       )
       VALUES ($1, 'phone', 'login', $2, $3, $4, NULL, $5, 'pending', $6, $7, $8, $9)`,
      [
        existing?.id || null,
        targetHash,
        delivery.maskedTarget,
        hmac,
        otpMaxAttempts,
        delivery.mode === 'live' ? 'live' : 'dev_console',
        delivery.provider || null,
        meta.ipHash || null,
        expiresAtDate,
      ],
    );

    if (kvReady) {
      const key = phoneOtpKey(phoneE164);
      await kv.hSet(key, {
        hmac,
        attempts: '0',
        expiresAt: String(expiresAt),
        phone: phoneE164,
      });
      await kv.expire(key, otpTtlSec);
      if (otpCooldownSec > 0) {
        await kv.set(cdKey, '1', { EX: otpCooldownSec });
      }
    }

    return {
      channel: 'phone',
      maskedPhone: delivery.maskedTarget,
      maskedTarget: delivery.maskedTarget,
      expiresInSec: otpTtlSec,
      resendAfterSec: otpCooldownSec,
      deliveryMode: delivery.mode,
      provider: delivery.provider,
      isExistingUser: Boolean(existing),
      ...(delivery.note ? { note: delivery.note } : {}),
      ...(delivery.devOtp ? { devOtp: delivery.devOtp } : {}),
    };
  }

  async function verifyPhoneLoginOtp({ phone, code, otp, displayAlias, deviceUuid } = {}, meta = {}) {
    const phoneE164 = normalizeSeekerPhone(phone);
    if (!phoneE164) {
      throw httpError(
        400,
        'VALIDATION_ERROR',
        'Enter a valid 10-digit Indian mobile number (or E.164 phone number starting with +).',
      );
    }
    const cleanCode = validateOtpCode(code ?? otp);
    const targetHash = sha256Hex(phoneE164);
    const key = phoneOtpKey(phoneE164);
    const kvReady = Boolean(kv && kv.isOpen !== false);
    const secret = resolveOtpSecret(config);
    const expectedHmac = hmacSha256Hex(`seeker_phone_login:${phoneE164}:${cleanCode}`, secret);

    let verifiedViaKv = false;
    if (kvReady) {
      const cached = await kv.hGetAll(key);
      if (cached && cached.hmac) {
        if (!cached.expiresAt || Date.now() > Number(cached.expiresAt)) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'expired'
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'`,
            [targetHash],
          );
          throw httpError(410, 'OTP_EXPIRED', 'OTP has expired. Request a new 6-digit code.');
        }
        const curAttempts = Number(cached.attempts || '0');
        if (curAttempts >= otpMaxAttempts) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'locked'
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'`,
            [targetHash],
          );
          throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
        }
        if (!timingSafeEqualHex(cached.hmac, expectedHmac)) {
          const nextAttempts = curAttempts + 1;
          const locked = nextAttempts >= otpMaxAttempts;
          const dbRow = await pool.query(
            `SELECT id FROM otp_verifications
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'
             ORDER BY created_at DESC LIMIT 1`,
            [targetHash],
          );
          if (dbRow.rowCount > 0) {
            await pool.query(
              `UPDATE otp_verifications
               SET attempts = attempts + 1,
                   status = CASE WHEN attempts + 1 >= max_attempts THEN 'locked' ELSE 'pending' END
               WHERE id = $1
               RETURNING attempts, max_attempts, status`,
              [dbRow.rows[0].id],
            );
          }
          if (locked) {
            await kv.del(key);
            throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
          }
          await kv.hSet(key, { attempts: String(nextAttempts) });
          throw httpError(401, 'INVALID_OTP', 'Incorrect OTP code.', {
            attemptsRemaining: otpMaxAttempts - nextAttempts,
          });
        }

        await kv.del(key);
        const dbRow = await pool.query(
          `SELECT id FROM otp_verifications
           WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'
           ORDER BY created_at DESC LIMIT 1`,
          [targetHash],
        );
        if (dbRow.rowCount > 0) {
          await pool.query(
            `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1`,
            [dbRow.rows[0].id],
          );
        }
        verifiedViaKv = true;
      }
    }

    if (!verifiedViaKv) {
      const dbRes = await pool.query(
        `SELECT id, otp_hmac, attempts, max_attempts, status, expires_at
         FROM otp_verifications
         WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'
         ORDER BY created_at DESC
         LIMIT 1`,
        [targetHash],
      );
      if (dbRes.rowCount === 0) {
        if (kvReady) await kv.del(key);
        throw httpError(404, 'OTP_NOT_FOUND', 'No active OTP found. Request a new 6-digit code.');
      }
      const row = dbRes.rows[0];
      if (new Date(row.expires_at).getTime() <= Date.now()) {
        await pool.query(`UPDATE otp_verifications SET status = 'expired' WHERE id = $1`, [row.id]);
        if (kvReady) await kv.del(key);
        throw httpError(410, 'OTP_EXPIRED', 'OTP has expired. Request a new 6-digit code.');
      }
      const maxAtt = Number(row.max_attempts || otpMaxAttempts);
      const currentAttempts = Number(row.attempts || 0);
      if (currentAttempts >= maxAtt) {
        await pool.query(`UPDATE otp_verifications SET status = 'locked' WHERE id = $1`, [row.id]);
        if (kvReady) await kv.del(key);
        throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
      }
      if (!timingSafeEqualHex(row.otp_hmac, expectedHmac)) {
        const upd = await pool.query(
          `UPDATE otp_verifications
           SET attempts = attempts + 1,
               status = CASE WHEN attempts + 1 >= max_attempts THEN 'locked' ELSE 'pending' END
           WHERE id = $1
           RETURNING attempts, max_attempts, status`,
          [row.id],
        );
        const nextAttempts = Number(upd.rows[0]?.attempts ?? currentAttempts + 1);
        const locked = upd.rows[0]?.status === 'locked' || nextAttempts >= maxAtt;
        if (locked) {
          if (kvReady) await kv.del(key);
          throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
        }
        throw httpError(401, 'INVALID_OTP', 'Incorrect OTP code.', {
          attemptsRemaining: maxAtt - nextAttempts,
        });
      }
      await pool.query(
        `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1`,
        [row.id],
      );
      if (kvReady) await kv.del(key);
    }

    const cleanDevice = typeof deviceUuid === 'string' ? deviceUuid.trim().slice(0, 128) : '';
    const deviceHash = cleanDevice ? sha256Hex(cleanDevice) : null;

    const client = await pool.connect();
    let committed = false;
    try {
      await client.query('BEGIN');

      const existingRes = await client.query(
        `SELECT id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, created_at
         FROM accounts
         WHERE phone_e164 = $1
         FOR UPDATE`,
        [phoneE164],
      );

      let account;
      let profile;
      let isNewAccount = false;

      if (existingRes.rowCount > 0) {
        const existing = existingRes.rows[0];
        if (existing.primary_role !== 'seeker') {
          await writeAudit(client, {
            actorId: existing.id,
            actorRole: existing.primary_role,
            action: 'SEEKER_PHONE_ROLE_BLOCKED',
            targetType: 'account',
            targetId: existing.id,
            reason: 'Non-seeker account attempted client phone OTP verification',
            metadata: { blockedRole: existing.primary_role },
            meta,
          });
          await client.query('COMMIT');
          committed = true;
          throw httpError(
            403,
            'PHONE_ROLE_NOT_ALLOWED',
            'Client phone login is only available for regular users (seekers).',
          );
        }
        if (['suspended', 'deactivated'].includes(existing.status)) {
          throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${existing.status}.`);
        }

        const updRes = await client.query(
          `UPDATE accounts
           SET phone_verified_at = COALESCE(phone_verified_at, now()),
               status = CASE WHEN status IN ('pending', 'provisional') THEN 'active' ELSE status END,
               last_login_at = now()
           WHERE id = $1
           RETURNING id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, last_login_at, created_at`,
          [existing.id],
        );
        account = updRes.rows[0];

        const fallbackAlias = sanitizeDisplayAlias(displayAlias);
        await client.query(
          `INSERT INTO seeker_profiles (account_id, display_alias)
           VALUES ($1, $2)
           ON CONFLICT (account_id) DO NOTHING`,
          [account.id, fallbackAlias],
        );
        const profRes = await client.query(
          `SELECT display_alias, preferred_languages, gender_pref, reminders_opt_in
           FROM seeker_profiles
           WHERE account_id = $1`,
          [account.id],
        );
        profile = profRes.rows[0] || {
          display_alias: fallbackAlias,
          preferred_languages: ['hi', 'en'],
          gender_pref: null,
          reminders_opt_in: false,
        };
      } else {
        isNewAccount = true;
        const insRes = await client.query(
          `INSERT INTO accounts (primary_role, phone_e164, auth_provider, phone_verified_at, status, last_login_at)
           VALUES ('seeker', $1, 'otp_only', now(), 'active', now())
           RETURNING id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, last_login_at, created_at`,
          [phoneE164],
        );
        account = insRes.rows[0];

        const initialAlias = sanitizeDisplayAlias(displayAlias);
        const profIns = await client.query(
          `INSERT INTO seeker_profiles (account_id, display_alias)
           VALUES ($1, $2)
           RETURNING display_alias, preferred_languages, gender_pref, reminders_opt_in`,
          [account.id, initialAlias],
        );
        profile = profIns.rows[0];
      }

      if (deviceHash) {
        const devRes = await client.query(
          `UPDATE seeker_devices
           SET claimed_account_id = $2
           WHERE device_fingerprint_sha256 = $1
             AND (claimed_account_id IS NULL OR claimed_account_id = $2)
           RETURNING id`,
          [deviceHash, account.id],
        );
        const claimedDeviceId = devRes.rows[0]?.id || null;
        if (claimedDeviceId) {
          await client.query(
            `UPDATE support_cases
             SET seeker_account_id = $2
             WHERE seeker_device_id = $1 AND seeker_account_id IS NULL`,
            [claimedDeviceId, account.id],
          );
        }
      }

      const tokens = await createSeekerAuthSession(client, {
        accountId: account.id,
        email: account.email || null,
        meta,
      });

      await writeAudit(client, {
        actorId: account.id,
        actorRole: 'seeker',
        action: isNewAccount ? 'SEEKER_PHONE_SIGNUP' : 'SEEKER_PHONE_LOGIN',
        targetType: 'account',
        targetId: account.id,
        metadata: {
          channel: 'phone',
          isNewAccount,
          deviceClaimed: Boolean(deviceHash),
        },
        meta,
      });

      await client.query('COMMIT');
      committed = true;

      return {
        user: {
          accountId: account.id,
          role: 'seeker',
          email: account.email || null,
          maskedEmail: maskEmail(account.email),
          maskedPhone: maskPhone(account.phone_e164),
          authProvider: account.auth_provider,
          status: account.status,
          displayAlias: profile.display_alias,
          preferredLanguages: profile.preferred_languages || ['hi', 'en'],
          genderPref: profile.gender_pref || null,
          remindersOptIn: Boolean(profile.reminders_opt_in),
          emailVerified: Boolean(account.email_verified_at),
          phoneVerified: Boolean(account.phone_verified_at),
          lastLoginAt: account.last_login_at,
          createdAt: account.created_at,
        },
        tokens,
        isNewAccount,
      };
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 3. AUTHENTICATED SEEKER PROFILE, UPDATE, REFRESH & LOGOUT
  // --------------------------------------------------------------------------
  async function getMe(accountId) {
    const res = await pool.query(
      `SELECT a.id, a.primary_role, a.email, a.auth_provider, a.status,
              a.phone_e164, a.phone_verified_at, a.email_verified_at, a.last_login_at, a.created_at,
              p.display_alias, p.preferred_languages, p.gender_pref, p.reminders_opt_in
       FROM accounts a
       LEFT JOIN seeker_profiles p ON p.account_id = a.id
       WHERE a.id = $1 AND a.primary_role = 'seeker'`,
      [accountId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'SEEKER_NOT_FOUND', 'User account not found.');
    }
    const r = res.rows[0];
    if (['suspended', 'deactivated'].includes(r.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `User account is ${r.status}.`);
    }

    const sessionsRes = await pool.query(
      `SELECT c.id AS case_id, c.seeker_alias, c.lang, c.status AS case_status, c.created_at,
              s.id AS session_id, s.duration_sec, s.seeker_helped_vote, s.ended_at
       FROM support_cases c
       LEFT JOIN talk_sessions s ON s.case_id = c.id
       WHERE c.seeker_account_id = $1
       ORDER BY c.created_at DESC
       LIMIT 15`,
      [accountId],
    );

    return {
      accountId: r.id,
      role: 'seeker',
      email: r.email || null,
      maskedEmail: maskEmail(r.email),
      maskedPhone: maskPhone(r.phone_e164),
      authProvider: r.auth_provider,
      status: r.status,
      displayAlias: r.display_alias || 'QuietPine',
      preferredLanguages: r.preferred_languages || ['hi', 'en'],
      genderPref: r.gender_pref || null,
      remindersOptIn: Boolean(r.reminders_opt_in),
      emailVerified: Boolean(r.email_verified_at),
      phoneVerified: Boolean(r.phone_verified_at),
      lastLoginAt: r.last_login_at,
      createdAt: r.created_at,
      recentSessions: (sessionsRes.rows || []).map((row) => ({
        caseId: row.case_id,
        sessionId: row.session_id || null,
        alias: row.seeker_alias,
        lang: row.lang,
        status: row.case_status,
        durationSec: row.duration_sec ?? null,
        helpedVote: row.seeker_helped_vote ?? null,
        endedAt: row.ended_at || null,
        createdAt: row.created_at,
      })),
    };
  }

  async function updateProfile(accountId, body = {}, meta = {}) {
    // Explicit field whitelist (prevents mass assignment of role/status/email)
    const updates = {};

    if (body.displayAlias !== undefined) {
      const cleaned = typeof body.displayAlias === 'string'
        ? body.displayAlias.replace(/[\x00-\x1f\x7f<>'"`&]/g, '').replace(/\s+/g, ' ').trim()
        : '';
      if (cleaned.length < 2 || cleaned.length > 32) {
        throw httpError(400, 'VALIDATION_ERROR', 'Display alias must be between 2 and 32 characters.');
      }
      updates.displayAlias = cleaned;
    }

    if (body.preferredLanguages !== undefined) {
      if (!Array.isArray(body.preferredLanguages)) {
        throw httpError(400, 'VALIDATION_ERROR', 'preferredLanguages must be an array.');
      }
      const langs = [...new Set(body.preferredLanguages.map((l) => String(l).trim().toLowerCase()))]
        .filter((l) => ALLOWED_LANGS.has(l));
      if (langs.length === 0) {
        throw httpError(400, 'VALIDATION_ERROR', 'Select at least one supported language (hi or en).');
      }
      updates.preferredLanguages = langs;
    }

    if (body.genderPref !== undefined) {
      if (body.genderPref === null || body.genderPref === '') {
        updates.genderPref = null;
      } else {
        const g = String(body.genderPref).trim().toLowerCase();
        if (!ALLOWED_GENDERS.has(g)) {
          throw httpError(400, 'VALIDATION_ERROR', 'Invalid genderPref value.');
        }
        updates.genderPref = g;
      }
    }

    if (body.remindersOptIn !== undefined) {
      updates.remindersOptIn = Boolean(body.remindersOptIn);
    }

    const existing = await pool.query(
      `SELECT a.id, a.status, p.display_alias, p.preferred_languages, p.gender_pref, p.reminders_opt_in
       FROM accounts a
       LEFT JOIN seeker_profiles p ON p.account_id = a.id
       WHERE a.id = $1 AND a.primary_role = 'seeker'`,
      [accountId],
    );
    if (existing.rowCount === 0) {
      throw httpError(404, 'SEEKER_NOT_FOUND', 'User account not found.');
    }
    const curr = existing.rows[0];
    if (curr.status !== 'active') {
      throw httpError(403, 'ACCOUNT_INACTIVE', `User account is ${curr.status}.`);
    }

    const nextAlias = updates.displayAlias ?? curr.display_alias ?? randomSeekerAlias();
    const nextLangs = updates.preferredLanguages ?? curr.preferred_languages ?? ['hi', 'en'];
    const nextGender = updates.genderPref !== undefined ? updates.genderPref : curr.gender_pref ?? null;
    const nextReminders = updates.remindersOptIn !== undefined ? updates.remindersOptIn : Boolean(curr.reminders_opt_in);

    await pool.query(
      `INSERT INTO seeker_profiles (account_id, display_alias, preferred_languages, gender_pref, reminders_opt_in)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (account_id) DO UPDATE SET
         display_alias       = EXCLUDED.display_alias,
         preferred_languages = EXCLUDED.preferred_languages,
         gender_pref         = EXCLUDED.gender_pref,
         reminders_opt_in    = EXCLUDED.reminders_opt_in`,
      [accountId, nextAlias, nextLangs, nextGender, nextReminders],
    );

    await writeAudit(pool, {
      actorId: accountId,
      actorRole: 'seeker',
      action: 'SEEKER_PROFILE_UPDATED',
      targetType: 'seeker_profile',
      targetId: accountId,
      metadata: { updatedFields: Object.keys(updates) },
      meta,
    });

    return getMe(accountId);
  }

  async function refreshSession(rawRefreshToken, meta = {}) {
    if (!rawRefreshToken || typeof rawRefreshToken !== 'string') {
      throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Refresh token is required.');
    }
    const tokenHash = sha256Hex(rawRefreshToken);
    const client = await pool.connect();

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT s.id, s.account_id, s.token_family_id, s.expires_at, s.revoked_at,
                a.primary_role, a.email, a.status
         FROM auth_sessions s
         JOIN accounts a ON a.id = s.account_id
         WHERE s.refresh_token_sha256 = $1
         FOR UPDATE`,
        [tokenHash],
      );
      if (res.rowCount === 0) {
        throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Invalid refresh token.');
      }
      const sess = res.rows[0];
      if (sess.primary_role !== 'seeker') {
        throw httpError(403, 'FORBIDDEN', 'Account is not authorized for user OAuth session refresh.');
      }

      if (sess.revoked_at) {
        await client.query(
          `UPDATE auth_sessions
           SET revoked_at = COALESCE(revoked_at, now()), revoke_reason = 'reuse_detected'
           WHERE token_family_id = $1`,
          [sess.token_family_id],
        );
        await writeAudit(client, {
          actorId: sess.account_id,
          actorRole: 'seeker',
          action: 'SECURITY_SEEKER_REFRESH_REUSE_DETECTED',
          targetType: 'auth_session',
          targetId: sess.id,
          meta,
        });
        await client.query('COMMIT');
        throw httpError(401, 'SESSION_REVOKED', 'Session revoked due to token reuse. Please sign in again.');
      }

      if (new Date(sess.expires_at).getTime() <= Date.now() || sess.status !== 'active') {
        throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Session expired or inactive.');
      }

      await client.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'rotated' WHERE id = $1`,
        [sess.id],
      );

      const tokens = await createSeekerAuthSession(client, {
        accountId: sess.account_id,
        email: sess.email,
        tokenFamilyId: sess.token_family_id,
        meta,
      });

      await client.query('COMMIT');
      return { tokens };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async function logoutSession(actor, rawRefreshToken, { allDevices = false } = {}) {
    await revokeJti(kv, actor.jti, actor.exp);
    if (allDevices) {
      await pool.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout_all' WHERE account_id = $1 AND revoked_at IS NULL`,
        [actor.accountId],
      );
    } else if (rawRefreshToken) {
      await pool.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout' WHERE refresh_token_sha256 = $1 AND account_id = $2`,
        [sha256Hex(rawRefreshToken), actor.accountId],
      );
    } else if (actor.jti) {
      await pool.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout' WHERE access_jti = $1 AND account_id = $2`,
        [actor.jti, actor.accountId],
      );
    }
    return { loggedOut: true };
  }

  return {
    getGoogleStatus,
    startGoogleOAuth,
    handleGoogleCallback,
    sendPhoneLoginOtp,
    verifyPhoneLoginOtp,
    getMe,
    updateProfile,
    refreshSession,
    logoutSession,
  };
}
