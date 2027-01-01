// backend/src/modules/seekers/service.js
// Regular user ('seeker' role ONLY) phone-OTP login, profile management, and session lifecycle.
// OAuth orchestration lives in the dedicated `src/modules/oauth/` module and is delegated here
// for backward compatibility.

import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import env from '../../config/env.js';
import {
  generateNumericOtp,
  hmacSha256Hex,
  maskEmail,
  maskPhone,
  resolveOtpSecret,
  sha256Hex,
  timingSafeEqualHex,
} from '../../utils/crypto.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createStorageProvider } from '../../services/storage/index.js';
import { incrWithWindow } from '../../utils/redisRateLimit.js';
import { createRefreshTokenPair, revokeJti, revokeSessionJtis } from '../professionals/tokens.js';
import {
  httpError,
  normalizeIndianPhone,
  validateOtpCode,
} from '../professionals/validators.js';
import { buildSeekerAvatarFields } from '../oauth/avatarSync.js';
import {
  assertSeekerOnlyRoleParam,
  isGoogleOAuthConfigured,
  resolveGoogleRedirectUri,
  sanitizeOAuthNextPath as sanitizeSeekerNextPath,
} from '../oauth/config.js';
import { createOAuthService } from '../oauth/service.js';
import { signSeekerAccessToken } from './tokens.js';

export {
  assertSeekerOnlyRoleParam,
  isGoogleOAuthConfigured,
  resolveGoogleRedirectUri,
  sanitizeSeekerNextPath,
};

const ALLOWED_GENDERS = new Set(['any', 'female', 'male', 'nonbinary']);
const ALLOWED_LANGS = new Set(['hi', 'en']);

// Constant-time dummy bcrypt hash used when a seeker account does not exist or has no password_hash
const DUMMY_BCRYPT_HASH = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
const SEEKER_PASSWORD_MAX_FAILS = 5;
const SEEKER_PASSWORD_LOCK_SEC = 900; // 15 minutes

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

export function normalizeSeekerEmail(raw) {
  const str = String(raw || '').trim().toLowerCase();
  if (!str || str.length > 254) return null;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(str) ? str : null;
}

export function resolveSeekerLoginTarget({ identifier, email, phone } = {}) {
  if (email !== undefined && email !== null && String(email).trim() !== '') {
    const emailNorm = normalizeSeekerEmail(email);
    if (!emailNorm) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.');
    }
    return { channel: 'email', target: emailNorm };
  }
  if (phone !== undefined && phone !== null && String(phone).trim() !== '') {
    const phoneE164 = normalizeSeekerPhone(phone);
    if (!phoneE164) {
      throw httpError(
        400,
        'VALIDATION_ERROR',
        'Enter a valid 10-digit Indian mobile number (or E.164 phone number starting with +).',
      );
    }
    return { channel: 'phone', target: phoneE164 };
  }
  const raw = String(identifier || '').trim();
  if (!raw) {
    throw httpError(400, 'VALIDATION_ERROR', 'Enter your email address or mobile number.');
  }
  if (raw.includes('@')) {
    const emailNorm = normalizeSeekerEmail(raw);
    if (!emailNorm) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.');
    }
    return { channel: 'email', target: emailNorm };
  }
  const phoneE164 = normalizeSeekerPhone(raw);
  if (!phoneE164) {
    throw httpError(
      400,
      'VALIDATION_ERROR',
      'Enter a valid email address or 10-digit mobile number.',
    );
  }
  return { channel: 'phone', target: phoneE164 };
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

function emailOtpKey(emailNorm) {
  return `pb:otp:seeker_email_login:${sha256Hex(emailNorm)}`;
}

function emailOtpCooldownKey(emailNorm) {
  return `pb:otp:cd:seeker_email_login:${sha256Hex(emailNorm)}`;
}

function emailOtpHourlyKey(emailNorm) {
  return `pb:rl:otp:seeker_email:${sha256Hex(emailNorm)}`;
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

export function createSeekersService({
  pool,
  kv,
  storage = null,
  config = env,
  fetchImpl = globalThis.fetch,
  otpDelivery = null,
}) {
  const otpTtlSec = Math.max(60, Number(config.OTP_EXPIRATION) || 600);
  const otpMaxAttempts = Math.max(1, Number(config.OTP_MAX_ATTEMPTS) || 5);
  const otpMaxSendsPerHour = Math.max(1, Number(config.OTP_MAX_SENDS_PER_HOUR) || 5);
  const otpCooldownSec = Math.max(0, Number(config.OTP_RESEND_COOLDOWN_SEC) || 30);
  const deliverySvc = otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const oauthService = createOAuthService({ pool, kv, storage, config, fetchImpl });
  let resolvedStorage = storage;

  function getStorageProvider() {
    if (!resolvedStorage) {
      resolvedStorage = createStorageProvider(config);
    }
    return resolvedStorage;
  }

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

  // OAuth methods delegate directly to the isolated `src/modules/oauth/` module
  const getGoogleStatus = () => oauthService.getGoogleStatus();
  const startGoogleOAuth = (opts = {}, meta = {}) => oauthService.startGoogleOAuth(opts, meta);
  const handleGoogleCallback = (params = {}, meta = {}) => oauthService.handleGoogleCallback(params, meta);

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
      const { count: sentCount } = await incrWithWindow(kv, hourKey, 3600);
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
          const nextAttempts =
            typeof kv.hIncrBy === 'function'
              ? Number(await kv.hIncrBy(key, 'attempts', 1))
              : curAttempts + 1;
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
          if (typeof kv.hIncrBy !== 'function') {
            await kv.hSet(key, { attempts: String(nextAttempts) });
          }
          throw httpError(401, 'INVALID_OTP', 'Incorrect OTP code.', {
            attemptsRemaining: Math.max(0, otpMaxAttempts - nextAttempts),
          });
        }

        const consumed = await kv.del(key);
        if (consumed === 0) {
          throw httpError(404, 'OTP_NOT_FOUND', 'OTP has already been used or expired. Request a new 6-digit code.');
        }
        const dbRow = await pool.query(
          `SELECT id FROM otp_verifications
           WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'phone' AND status = 'pending'
           ORDER BY created_at DESC LIMIT 1`,
          [targetHash],
        );
        if (dbRow.rowCount > 0) {
          await pool.query(
            `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1 AND status = 'pending'`,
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
      const consumedDb = await pool.query(
        `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1 AND status = 'pending'`,
        [row.id],
      );
      if (kvReady) await kv.del(key);
      if (consumedDb.rowCount === 0) {
        throw httpError(404, 'OTP_NOT_FOUND', 'OTP has already been used or expired. Request a new 6-digit code.');
      }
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
          ...buildSeekerAvatarFields(profile, config),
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
      if (err?.code === '23505') {
        throw httpError(409, 'CONCURRENT_SIGNUP_CONFLICT', 'Account creation is already in progress. Please try signing in again.');
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 2C. SIMPLE EMAIL LOGIN (OTP-BASED, SEEKER ROLE ONLY) + UNIFIED DISPATCH
  // --------------------------------------------------------------------------
  async function sendEmailLoginOtp({ email, displayAlias } = {}, meta = {}) {
    const emailNorm = normalizeSeekerEmail(email);
    if (!emailNorm) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.');
    }

    const existingRes = await pool.query(
      `SELECT id, primary_role, status, email
       FROM accounts
       WHERE email = $1
       LIMIT 1`,
      [emailNorm],
    );
    const existing = existingRes.rows[0] || null;

    if (existing && existing.primary_role !== 'seeker') {
      await writeAudit(pool, {
        actorId: existing.id,
        actorRole: existing.primary_role,
        action: 'SEEKER_EMAIL_ROLE_BLOCKED',
        targetType: 'account',
        targetId: existing.id,
        reason: 'Non-seeker account attempted client email login',
        metadata: { blockedRole: existing.primary_role },
        meta,
      });
      throw httpError(
        403,
        'EMAIL_ROLE_NOT_ALLOWED',
        'Client sign-in is only available for regular users (seekers).',
      );
    }

    if (existing && ['suspended', 'deactivated'].includes(existing.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${existing.status}.`);
    }

    const targetHash = sha256Hex(emailNorm);
    const kvReady = Boolean(kv && kv.isOpen !== false);
    const cdKey = emailOtpCooldownKey(emailNorm);
    const hourKey = emailOtpHourlyKey(emailNorm);

    if (kvReady) {
      if (otpCooldownSec > 0 && (await kv.get(cdKey))) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another OTP.`, {
          retryAfterSec: otpCooldownSec,
        });
      }
      const { count: sentCount } = await incrWithWindow(kv, hourKey, 3600);
      if (sentCount > otpMaxSendsPerHour) {
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this email. Try again in an hour.');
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
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this email. Try again in an hour.');
      }
    }

    const otp = generateNumericOtp(6);
    const secret = resolveOtpSecret(config);
    const hmac = hmacSha256Hex(`seeker_email_login:${emailNorm}:${otp}`, secret);
    const expiresAtDate = new Date(Date.now() + otpTtlSec * 1000);
    const expiresAt = expiresAtDate.getTime();

    const delivery = await deliverySvc.sendOtp({
      channel: 'email',
      target: emailNorm,
      otp,
      purpose: 'login',
      recipientName: displayAlias ? sanitizeDisplayAlias(displayAlias) : 'there',
      ttlSec: otpTtlSec,
      portalLabel: 'psycBridge',
    });

    await pool.query(
      `UPDATE otp_verifications
       SET status = 'superseded'
       WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'`,
      [targetHash],
    );
    await pool.query(
      `INSERT INTO otp_verifications (
         account_id, channel, purpose, target_sha256, target_masked,
         otp_hmac, verify_token_sha256, max_attempts, status,
         delivery_mode, delivery_provider, ip_hash, expires_at
       )
       VALUES ($1, 'email', 'login', $2, $3, $4, NULL, $5, 'pending', $6, $7, $8, $9)`,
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
      const key = emailOtpKey(emailNorm);
      await kv.hSet(key, {
        hmac,
        attempts: '0',
        expiresAt: String(expiresAt),
        email: emailNorm,
      });
      await kv.expire(key, otpTtlSec);
      if (otpCooldownSec > 0) {
        await kv.set(cdKey, '1', { EX: otpCooldownSec });
      }
    }

    return {
      channel: 'email',
      maskedEmail: delivery.maskedTarget,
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

  async function verifyEmailLoginOtp({ email, code, otp, displayAlias, deviceUuid } = {}, meta = {}) {
    const emailNorm = normalizeSeekerEmail(email);
    if (!emailNorm) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.');
    }
    const cleanCode = validateOtpCode(code ?? otp);
    const targetHash = sha256Hex(emailNorm);
    const key = emailOtpKey(emailNorm);
    const kvReady = Boolean(kv && kv.isOpen !== false);
    const secret = resolveOtpSecret(config);
    const expectedHmac = hmacSha256Hex(`seeker_email_login:${emailNorm}:${cleanCode}`, secret);

    let verifiedViaKv = false;
    if (kvReady) {
      const cached = await kv.hGetAll(key);
      if (cached && cached.hmac) {
        if (!cached.expiresAt || Date.now() > Number(cached.expiresAt)) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'expired'
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'`,
            [targetHash],
          );
          throw httpError(410, 'OTP_EXPIRED', 'OTP has expired. Request a new 6-digit code.');
        }
        const curAttempts = Number(cached.attempts || '0');
        if (curAttempts >= otpMaxAttempts) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'locked'
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'`,
            [targetHash],
          );
          throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
        }
        if (!timingSafeEqualHex(cached.hmac, expectedHmac)) {
          const nextAttempts =
            typeof kv.hIncrBy === 'function'
              ? Number(await kv.hIncrBy(key, 'attempts', 1))
              : curAttempts + 1;
          const locked = nextAttempts >= otpMaxAttempts;
          const dbRow = await pool.query(
            `SELECT id FROM otp_verifications
             WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'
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
          if (typeof kv.hIncrBy !== 'function') {
            await kv.hSet(key, { attempts: String(nextAttempts) });
          }
          throw httpError(401, 'INVALID_OTP', 'Incorrect OTP code.', {
            attemptsRemaining: Math.max(0, otpMaxAttempts - nextAttempts),
          });
        }

        const consumed = await kv.del(key);
        if (consumed === 0) {
          throw httpError(404, 'OTP_NOT_FOUND', 'OTP has already been used or expired. Request a new 6-digit code.');
        }
        const dbRow = await pool.query(
          `SELECT id FROM otp_verifications
           WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'
           ORDER BY created_at DESC LIMIT 1`,
          [targetHash],
        );
        if (dbRow.rowCount > 0) {
          await pool.query(
            `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1 AND status = 'pending'`,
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
         WHERE target_sha256 = $1 AND purpose = 'login' AND channel = 'email' AND status = 'pending'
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
      const consumedDb = await pool.query(
        `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1 AND status = 'pending'`,
        [row.id],
      );
      if (kvReady) await kv.del(key);
      if (consumedDb.rowCount === 0) {
        throw httpError(404, 'OTP_NOT_FOUND', 'OTP has already been used or expired. Request a new 6-digit code.');
      }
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
         WHERE email = $1
         FOR UPDATE`,
        [emailNorm],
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
            action: 'SEEKER_EMAIL_ROLE_BLOCKED',
            targetType: 'account',
            targetId: existing.id,
            reason: 'Non-seeker account attempted client email OTP verification',
            metadata: { blockedRole: existing.primary_role },
            meta,
          });
          await client.query('COMMIT');
          committed = true;
          throw httpError(
            403,
            'EMAIL_ROLE_NOT_ALLOWED',
            'Client sign-in is only available for regular users (seekers).',
          );
        }
        if (['suspended', 'deactivated'].includes(existing.status)) {
          throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${existing.status}.`);
        }

        const updRes = await client.query(
          `UPDATE accounts
           SET email_verified_at = COALESCE(email_verified_at, now()),
               status = CASE WHEN status IN ('pending', 'provisional') THEN 'active' ELSE status END,
               last_login_at = now()
           WHERE id = $1
           RETURNING id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, last_login_at, created_at`,
          [existing.id],
        );
        account = updRes.rows[0];

        const fallbackAlias = sanitizeDisplayAlias(displayAlias, emailNorm.split('@')[0]);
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
          `INSERT INTO accounts (primary_role, email, auth_provider, email_verified_at, status, last_login_at)
           VALUES ('seeker', $1, 'otp_only', now(), 'active', now())
           RETURNING id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, last_login_at, created_at`,
          [emailNorm],
        );
        account = insRes.rows[0];

        const initialAlias = sanitizeDisplayAlias(displayAlias, emailNorm.split('@')[0]);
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
        action: isNewAccount ? 'SEEKER_EMAIL_SIGNUP' : 'SEEKER_EMAIL_LOGIN',
        targetType: 'account',
        targetId: account.id,
        metadata: {
          channel: 'email',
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
          ...buildSeekerAvatarFields(profile, config),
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
      if (err?.code === '23505') {
        throw httpError(409, 'CONCURRENT_SIGNUP_CONFLICT', 'Account creation is already in progress. Please try signing in again.');
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async function sendLoginOtp({ identifier, email, phone, displayAlias } = {}, meta = {}) {
    const resolved = resolveSeekerLoginTarget({ identifier, email, phone });
    if (resolved.channel === 'email') {
      return sendEmailLoginOtp({ email: resolved.target, displayAlias }, meta);
    }
    return sendPhoneLoginOtp({ phone: resolved.target, displayAlias }, meta);
  }

  async function verifyLoginOtp({ identifier, email, phone, code, otp, displayAlias, deviceUuid } = {}, meta = {}) {
    const resolved = resolveSeekerLoginTarget({ identifier, email, phone });
    if (resolved.channel === 'email') {
      return verifyEmailLoginOtp({ email: resolved.target, code, otp, displayAlias, deviceUuid }, meta);
    }
    return verifyPhoneLoginOtp({ phone: resolved.target, code, otp, displayAlias, deviceUuid }, meta);
  }

  // --------------------------------------------------------------------------
  // 2D. SEEKER EMAIL + PASSWORD LOGIN (strictly seeker-only, password_hash required)
  // --------------------------------------------------------------------------
  async function loginWithPassword(body = {}, meta = {}) {
    const email = normalizeSeekerEmail(body?.email ?? body?.identifier);
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!email || password.length < 8 || password.length > 128) {
      throw httpError(400, 'VALIDATION_ERROR', 'Valid email and password (at least 8 characters) are required.');
    }

    const kvReady = Boolean(kv && kv.isOpen !== false);
    const emailHash = sha256Hex(email);
    const lockKey = `pb:seeker:lock:${emailHash}`;
    const failKey = `pb:seeker:fail:${emailHash}`;

    if (kvReady) {
      const locked = await kv.get(lockKey);
      if (locked) {
        throw httpError(429, 'SEEKER_LOGIN_LOCKED', 'Too many failed login attempts. Try again in 15 minutes.', {
          retryAfterSec: SEEKER_PASSWORD_LOCK_SEC,
        });
      }
    }

    const accRes = await pool.query(
      `SELECT id, primary_role, email, phone_e164, password_hash, auth_provider, status,
              email_verified_at, phone_verified_at, last_login_at, created_at
       FROM accounts
       WHERE email = $1 AND primary_role = 'seeker'
       LIMIT 1`,
      [email],
    );
    const acc = accRes.rows[0] || null;
    const hashToCheck = acc?.password_hash || DUMMY_BCRYPT_HASH;
    const passwordOk = await bcrypt.compare(password, hashToCheck);

    if (!acc || !acc.password_hash || !passwordOk) {
      if (kvReady) {
        const { count: fails } = await incrWithWindow(kv, failKey, SEEKER_PASSWORD_LOCK_SEC);
        if (fails >= SEEKER_PASSWORD_MAX_FAILS) {
          await kv.set(lockKey, '1', { EX: SEEKER_PASSWORD_LOCK_SEC });
          await kv.del(failKey);
        }
      }
      await writeAudit(pool, {
        actorId: acc?.id || null,
        actorRole: acc?.primary_role || 'anonymous',
        action: 'SEEKER_PASSWORD_LOGIN_FAILED',
        targetType: 'account',
        targetId: acc?.id || null,
        metadata: { emailHash },
        meta,
      }).catch(() => {});
      throw httpError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
    }

    if (['suspended', 'deactivated'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `This user account is ${acc.status}.`);
    }

    if (kvReady) {
      await kv.del(failKey);
      await kv.del(lockKey);
    }

    const client = await pool.connect();
    let committed = false;
    try {
      await client.query('BEGIN');

      const updRes = await client.query(
        `UPDATE accounts
         SET email_verified_at = COALESCE(email_verified_at, now()),
             status = CASE WHEN status IN ('pending', 'provisional') THEN 'active' ELSE status END,
             last_login_at = now()
         WHERE id = $1
         RETURNING id, primary_role, email, phone_e164, auth_provider, status,
                   email_verified_at, phone_verified_at, last_login_at, created_at`,
        [acc.id],
      );
      const account = updRes.rows[0] || acc;

      const fallbackAlias = sanitizeDisplayAlias(null, email.split('@')[0]);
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
      const profile = profRes.rows[0] || {
        display_alias: fallbackAlias,
        preferred_languages: ['hi', 'en'],
        gender_pref: null,
        reminders_opt_in: false,
      };

      const tokens = await createSeekerAuthSession(client, {
        accountId: account.id,
        email: account.email || null,
        meta,
      });

      await writeAudit(client, {
        actorId: account.id,
        actorRole: 'seeker',
        action: 'SEEKER_PASSWORD_LOGIN',
        targetType: 'account',
        targetId: account.id,
        metadata: { channel: 'password' },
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
          ...buildSeekerAvatarFields(profile, config),
          lastLoginAt: account.last_login_at,
          createdAt: account.created_at,
        },
        tokens,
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
              p.display_alias, p.preferred_languages, p.gender_pref, p.reminders_opt_in,
              p.avatar_storage_provider, p.avatar_object_key, p.avatar_sha256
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

    const avatarFields = buildSeekerAvatarFields(r, config);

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
      ...avatarFields,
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

  async function getMyAvatarMeta(accountId) {
    const res = await pool.query(
      `SELECT p.avatar_object_key, p.avatar_mime_type, p.avatar_size_bytes, p.avatar_sha256
       FROM accounts a
       JOIN seeker_profiles p ON p.account_id = a.id
       WHERE a.id = $1 AND a.primary_role = 'seeker' AND a.status = 'active'`,
      [accountId],
    );
    const row = res.rows[0];
    if (!row?.avatar_object_key) {
      throw httpError(404, 'AVATAR_NOT_FOUND', 'Profile picture not found.');
    }
    const allowedMimes = new Set(['image/webp', 'image/jpeg', 'image/png']);
    const mimeType = allowedMimes.has(row.avatar_mime_type) ? row.avatar_mime_type : 'image/webp';
    const etag = row.avatar_sha256 ? `"${String(row.avatar_sha256).trim()}"` : null;
    return {
      objectKey: row.avatar_object_key,
      mimeType,
      sizeBytes: row.avatar_size_bytes || null,
      etag,
    };
  }

  async function openMyAvatarStream(accountId) {
    const meta = await getMyAvatarMeta(accountId);
    const storageProvider = getStorageProvider();
    const { stream, sizeBytes } = await storageProvider.getReadStream(meta.objectKey);
    return {
      stream,
      mimeType: meta.mimeType,
      sizeBytes: sizeBytes || meta.sizeBytes,
      etag: meta.etag,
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
    let committed = false;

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
        const revRes = await client.query(
          `UPDATE auth_sessions
           SET revoked_at = COALESCE(revoked_at, now()), revoke_reason = 'reuse_detected'
           WHERE token_family_id = $1
           RETURNING access_jti`,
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
        committed = true;
        await revokeSessionJtis(kv, revRes.rows, config);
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
      committed = true;
      return { tokens };
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async function logoutSession(actor, rawRefreshToken, { allDevices = false } = {}) {
    await revokeJti(kv, actor.jti, actor.exp);
    if (allDevices) {
      const revRes = await pool.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout_all' WHERE account_id = $1 AND revoked_at IS NULL RETURNING access_jti`,
        [actor.accountId],
      );
      await revokeSessionJtis(kv, revRes.rows, config);
    } else if (rawRefreshToken) {
      const revRes = await pool.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout' WHERE refresh_token_sha256 = $1 AND account_id = $2 RETURNING access_jti`,
        [sha256Hex(rawRefreshToken), actor.accountId],
      );
      await revokeSessionJtis(kv, revRes.rows, config);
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
    sendEmailLoginOtp,
    verifyEmailLoginOtp,
    sendLoginOtp,
    verifyLoginOtp,
    loginWithPassword,
    getMe,
    getMyAvatarMeta,
    openMyAvatarStream,
    updateProfile,
    refreshSession,
    logoutSession,
  };
}
