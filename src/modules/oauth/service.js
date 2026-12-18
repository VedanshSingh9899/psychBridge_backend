// backend/src/modules/oauth/service.js
// Server-side OAuth orchestration service (BFF pattern — zero OAuth processing in frontend).
// Strictly restricted to regular user (`seeker`) accounts. Admins, practitioners,
// listeners, and coordinators are blocked at initiation & callback and audit-logged.

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { maskEmail, maskPhone } from '../../utils/crypto.js';
import { createRefreshTokenPair } from '../professionals/tokens.js';
import { httpError } from '../professionals/validators.js';
import { signSeekerAccessToken } from '../seekers/tokens.js';
import { assertSeekerOnlyRoleParam, sanitizeOAuthNextPath } from './config.js';
import { createOAuthProviderRegistry } from './providers/index.js';
import { consumeAndVerifyOAuthState, issueOAuthState } from './stateStore.js';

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

function deriveInitialAlias(profile) {
  const candidates = [
    profile?.given_name,
    typeof profile?.name === 'string' ? profile.name.trim().split(/\s+/)[0] : null,
    typeof profile?.email === 'string'
      ? profile.email.split('@')[0].replace(/[^a-zA-Z0-9 _-]/g, '')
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

export function createOAuthService({
  pool,
  kv,
  config = env,
  fetchImpl = globalThis.fetch,
}) {
  const registry = createOAuthProviderRegistry({ config, fetchImpl });
  const stateTtlSec = Math.max(60, Number(config.GOOGLE_STATE_TTL_SEC) || 600);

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

  function listProviders() {
    return {
      allowedRole: 'seeker',
      providers: registry.listProviders(),
    };
  }

  function getProviderStatus(providerName) {
    return registry.getProvider(providerName).getStatus();
  }

  function getGoogleStatus() {
    return getProviderStatus('google');
  }

  async function startOAuth(providerName, { role, next, deviceUuid } = {}, meta = {}) {
    // Hard-block any attempt to initiate OAuth for admin/practitioner/listener
    assertSeekerOnlyRoleParam(role);

    const provider = registry.getProvider(providerName);
    provider.assertConfigured();

    const nextPath = sanitizeOAuthNextPath(next);
    const issued = await issueOAuthState({
      kv,
      provider: provider.name,
      stateTtlSec,
      nextPath,
      deviceUuid,
      meta,
    });

    const authUrl = provider.buildAuthorizationUrl({
      state: issued.state,
      nonce: issued.nonce,
      codeChallenge: issued.codeChallenge,
    });

    return {
      provider: provider.name,
      authUrl,
      stateCookieNonce: issued.stateCookieNonce,
      nextPath: issued.nextPath,
    };
  }

  async function handleOAuthCallback(providerName, { code, state, error, stateCookieNonce } = {}, meta = {}) {
    const provider = registry.getProvider(providerName);

    if (error) {
      if (String(error).toLowerCase() === 'access_denied') {
        throw httpError(400, 'OAUTH_ACCESS_DENIED', 'Google sign-in was cancelled.');
      }
      throw httpError(400, 'OAUTH_PROVIDER_ERROR', 'OAuth sign-in could not be completed.');
    }

    provider.assertConfigured();

    const cleanCode = typeof code === 'string' ? code.trim() : '';
    const cleanState = typeof state === 'string' ? state.trim() : '';
    if (!cleanCode || !cleanState) {
      throw httpError(400, 'OAUTH_INVALID_CALLBACK', 'Missing Google authorization code or state.');
    }

    const stored = await consumeAndVerifyOAuthState({
      kv,
      provider: provider.name,
      state: cleanState,
      stateCookieNonce,
    });

    const identity = await provider.exchangeCode({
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
        [identity.sub, identity.email],
      );

      // Defense-in-depth: hard-block any non-seeker account without mutating it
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
            provider: provider.name,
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

        if (existing.google_sub && existing.google_sub !== identity.sub) {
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
            metadata: { status: existing.status, provider: provider.name },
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
          [existing.id, identity.sub, identity.email],
        );
        account = updRes.rows[0];

        const defaultAlias = deriveInitialAlias(identity);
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
          [identity.email, identity.sub],
        );
        account = insRes.rows[0];

        const initialAlias = deriveInitialAlias(identity);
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
          provider: provider.name,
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
        nextPath: sanitizeOAuthNextPath(stored.nextPath),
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

  return {
    listProviders,
    getProviderStatus,
    getGoogleStatus,
    startOAuth,
    handleOAuthCallback,
    startGoogleOAuth: (opts = {}, meta = {}) => startOAuth('google', opts, meta),
    handleGoogleCallback: (params = {}, meta = {}) => handleOAuthCallback('google', params, meta),
  };
}
