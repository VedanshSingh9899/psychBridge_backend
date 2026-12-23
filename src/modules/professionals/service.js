// backend/src/modules/professionals/service.js
// Decoupled Practitioner Registration, Local/Cloud KYC Orchestration & Temporary Login ID Auth.
// All external dependencies (pool, kv, storage, otpDelivery, enqueueDocJob, config) are injected
// so `backend` stays strictly isolated from `frontend` and cleanly testable by `testing`.

import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import bcrypt from 'bcryptjs';
import env from '../../config/env.js';
import {
  generateNumericOtp,
  generateOpaqueToken,
  generateProvisionalCodes,
  hmacSha256Hex,
  maskAddressLine,
  maskEmail,
  maskPhone,
  maskUpi,
  resolveOtpSecret,
  sealField,
  sha256Hex,
  timingSafeEqualHex,
  unsealField,
} from '../../utils/crypto.js';
import {
  buildPractitionerFolderName,
  MAX_SIGNATURE_BYTES,
  sanitizeOriginalFilename,
} from '../../utils/fileSecurity.js';
import {
  capabilitiesForStage,
  DEFAULT_AT_HOME_SURCHARGE_INR,
  DOC_KIND_SET,
  getTierMeta,
  normalizeClientServiceModes,
  requiredDocumentsFor,
} from './constants.js';
import {
  createRefreshTokenPair,
  revokeJti,
  signOnboardingToken,
  signPractitionerAccessToken,
} from './tokens.js';
import {
  httpError,
  validateForgotPasswordCompleteBody,
  validateLicensePrecheck,
  validateLoginIdentifier,
  validateOtpChannel,
  validateOtpCode,
  validateOtpSendBody,
  validatePasswordLoginBody,
  validatePersonalStep,
  validateSetPasswordBody,
  validateSubmitPayload,
} from './validators.js';

const BCRYPT_SALT_ROUNDS = 12;
// Constant-time dummy bcrypt hash used when account is missing or has no password set
const DUMMY_BCRYPT_HASH = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
const PASSWORD_LOGIN_MAX_FAILS = 5;
const PASSWORD_LOGIN_LOCK_SEC = 900; // 15 minutes
const PASSWORD_RESET_TICKET_TTL_SEC = 600; // 10 minutes

function ensureKvReady(kv) {
  if (!kv || kv.isOpen === false) {
    throw httpError(
      503,
      'REDIS_UNAVAILABLE',
      'Redis is required for OTP verification and session security. Ensure Redis is running and try again.',
    );
  }
}

function otpKey(purpose, target) {
  return `pb:otp:${purpose}:${sha256Hex(String(target).toLowerCase())}`;
}

function otpCooldownKey(purpose, target) {
  return `pb:otp:cd:${purpose}:${sha256Hex(String(target).toLowerCase())}`;
}

function otpHourlyKey(target) {
  return `pb:rl:otp:${sha256Hex(String(target).toLowerCase())}`;
}

function passwordResetTicketKey(rawToken) {
  return `pb:pwreset:ticket:${sha256Hex(String(rawToken))}`;
}

function passwordLoginFailKey(subject) {
  return `pb:pro:pwfail:${sha256Hex(String(subject).toLowerCase())}`;
}

function passwordLoginLockKey(subject) {
  return `pb:pro:pwlock:${sha256Hex(String(subject).toLowerCase())}`;
}

async function unlinkQuietly(filePath) {
  if (!filePath) return;
  try {
    await fsPromises.unlink(filePath);
  } catch {
    // ignore
  }
}

function formatDocRow(row) {
  return {
    id: row.id,
    kind: row.doc_kind,
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    sizeBytes: row.size_bytes,
    sha256Checksum: row.sha256_checksum || null,
    storageProvider: row.storage_provider,
    storageBucket: row.storage_bucket,
    storageAddress: row.processing_status === 'stored' ? row.storage_object_key : null,
    processingStatus: row.processing_status,
    processingError: row.processing_error || null,
    reviewStatus: row.review_status,
    rejectionNote: row.rejection_note || null,
    uploadedAt: row.uploaded_at,
    processedAt: row.processed_at || null,
  };
}

export function createProfessionalsService({
  pool,
  kv,
  storage,
  otpDelivery,
  enqueueDocJob,
  config = env,
}) {
  const otpTtlSec = Number(config.OTP_EXPIRATION) || 600;
  const otpMaxAttempts = Number(config.OTP_MAX_ATTEMPTS) || 5;
  const otpMaxSendsPerHour = Number(config.OTP_MAX_SENDS_PER_HOUR) || 5;
  const otpCooldownSec = Number(config.OTP_RESEND_COOLDOWN_SEC) || 30;
  const policyVersion = config.POLICY_VERSION || '2026-01';

  async function writeAudit(db, { actorId, actorRole, action, targetType, targetId = null, reason = null, metadata = {}, meta = {} }) {
    await db.query(
      `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason, metadata, ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
      [actorId, actorRole, action, targetType, targetId, reason, JSON.stringify(metadata), meta.ipHash || null],
    );
  }

  async function issueOtp({ purpose, channel, target, accountId, recipientName, meta = {}, requireRedis = false }) {
    if (requireRedis) {
      ensureKvReady(kv);
    }
    const targetLower = String(target).toLowerCase();
    const targetHash = sha256Hex(targetLower);
    const kvReady = Boolean(kv && kv.isOpen !== false);

    // 1. Cooldown & hourly rate limits (Redis fast-path + PostgreSQL defense-in-depth)
    const cdKey = otpCooldownKey(purpose, targetLower);
    const hourKey = otpHourlyKey(targetLower);

    if (kvReady) {
      const inCooldown = await kv.get(cdKey);
      if (inCooldown) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another OTP.`, {
          retryAfterSec: otpCooldownSec,
        });
      }
      const sentCount = await kv.incr(hourKey);
      if (sentCount === 1) {
        await kv.expire(hourKey, 3600);
      }
      if (sentCount > otpMaxSendsPerHour) {
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this contact. Try again in an hour.');
      }
    } else {
      const recent = await pool.query(
        `SELECT COUNT(*)::int AS hour_count,
                MAX(created_at) AS last_sent_at
         FROM otp_verifications
         WHERE target_sha256 = $1
           AND created_at > now() - interval '1 hour'`,
        [targetHash],
      );
      const row = recent.rows[0] || { hour_count: 0, last_sent_at: null };
      if (row.last_sent_at && Date.now() - new Date(row.last_sent_at).getTime() < otpCooldownSec * 1000) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another OTP.`, {
          retryAfterSec: otpCooldownSec,
        });
      }
      if (Number(row.hour_count) >= otpMaxSendsPerHour) {
        throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this contact. Try again in an hour.');
      }
    }

    const otp = generateNumericOtp(6);
    const secret = resolveOtpSecret(config);
    const hmac = hmacSha256Hex(`${purpose}:${targetLower}:${otp}`, secret);
    const expiresAtDate = new Date(Date.now() + otpTtlSec * 1000);
    const expiresAt = expiresAtDate.getTime();

    // Generate single-use verification link token for mandatory email registration verification
    let verifyTokenSha256 = null;
    let verificationUrl = null;
    if (channel === 'email' && purpose === 'register_email') {
      const rawLinkToken = generateOpaqueToken(32);
      verifyTokenSha256 = sha256Hex(rawLinkToken);
      const apiBase = (config.API_PUBLIC_URL || `http://${config.HOST || 'localhost'}:${config.PORT || 3000}`).replace(/\/+$/, '');
      const apiPrefix = config.API_PREFIX || '';
      verificationUrl = `${apiBase}${apiPrefix}/api/v1/professionals/verify-email?token=${encodeURIComponent(rawLinkToken)}`;
    }

    const delivery = await otpDelivery.sendOtp({
      channel,
      target,
      otp,
      purpose: purpose === 'password_reset' ? 'password_reset' : purpose === 'login' ? 'login' : 'register',
      recipientName,
      ttlSec: otpTtlSec,
      verificationUrl,
    });

    // Persist hashed OTP & link token in PostgreSQL (NEVER plaintext!)
    try {
      await pool.query(
        `UPDATE otp_verifications
         SET status = 'superseded'
         WHERE account_id = $1 AND purpose = $2 AND status = 'pending'`,
        [accountId, purpose],
      );
      await pool.query(
        `INSERT INTO otp_verifications (
           account_id, channel, purpose, target_sha256, target_masked,
           otp_hmac, verify_token_sha256, max_attempts, status,
           delivery_mode, delivery_provider, ip_hash, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, $10, $11, $12)`,
        [
          accountId,
          channel,
          purpose,
          targetHash,
          delivery.maskedTarget,
          hmac,
          verifyTokenSha256,
          otpMaxAttempts,
          delivery.mode === 'live' ? 'live' : 'dev_console',
          delivery.provider || null,
          meta.ipHash || null,
          expiresAtDate,
        ],
      );
    } catch (err) {
      // Allow Redis-backed password_reset OTPs to succeed even on pre-migration databases
      if (!(purpose === 'password_reset' && kvReady && err?.code === '23514')) {
        throw err;
      }
    }

    if (kvReady) {
      const key = otpKey(purpose, targetLower);
      await kv.hSet(key, {
        hmac,
        attempts: '0',
        accountId: String(accountId),
        expiresAt: String(expiresAt),
        channel,
      });
      await kv.expire(key, otpTtlSec);
      await kv.set(cdKey, '1', { EX: otpCooldownSec });
    }

    return {
      channel,
      maskedTarget: delivery.maskedTarget,
      expiresInSec: otpTtlSec,
      resendAfterSec: otpCooldownSec,
      deliveryMode: delivery.mode,
      provider: delivery.provider,
      verificationLinkSent: Boolean(verificationUrl),
      ...(delivery.note ? { note: delivery.note } : {}),
      ...(delivery.devOtp ? { devOtp: delivery.devOtp } : {}),
      ...(delivery.devVerificationUrl ? { devVerificationUrl: delivery.devVerificationUrl } : {}),
    };
  }

  async function assertAndConsumeOtp({ purpose, target, accountId, code, requireRedis = false }) {
    if (requireRedis) {
      ensureKvReady(kv);
    }
    const targetLower = String(target).toLowerCase();
    const targetHash = sha256Hex(targetLower);
    const key = otpKey(purpose, targetLower);
    const kvReady = Boolean(kv && kv.isOpen !== false);
    const secret = resolveOtpSecret(config);
    const expectedHmac = hmacSha256Hex(`${purpose}:${targetLower}:${code}`, secret);

    // 1. Primary hot-path verification via Redis when connected (synced to PostgreSQL `otp_verifications`)
    if (kvReady) {
      const cached = await kv.hGetAll(key);
      if (cached && cached.hmac) {
        if (cached.accountId && String(cached.accountId) !== String(accountId)) {
          throw httpError(401, 'INVALID_OTP', 'Invalid OTP code.');
        }
        if (!cached.expiresAt || Date.now() > Number(cached.expiresAt)) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'expired'
             WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = 'pending'`,
            [accountId, purpose, targetHash],
          );
          throw httpError(410, 'OTP_EXPIRED', 'OTP has expired. Request a new 6-digit code.');
        }
        const curAttempts = Number(cached.attempts || '0');
        if (curAttempts >= otpMaxAttempts) {
          await kv.del(key);
          await pool.query(
            `UPDATE otp_verifications SET status = 'locked'
             WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = 'pending'`,
            [accountId, purpose, targetHash],
          );
          throw httpError(429, 'OTP_MAX_ATTEMPTS', 'Too many incorrect attempts. Request a new 6-digit code.');
        }

        if (!timingSafeEqualHex(cached.hmac, expectedHmac)) {
          const nextAttempts = curAttempts + 1;
          const locked = nextAttempts >= otpMaxAttempts;
          const dbRow = await pool.query(
            `SELECT id FROM otp_verifications
             WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = 'pending'
             ORDER BY created_at DESC LIMIT 1`,
            [accountId, purpose, targetHash],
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

        // Valid match via Redis -> consume Redis key & mark PostgreSQL audit row verified
        await kv.del(key);
        const dbRow = await pool.query(
          `SELECT id FROM otp_verifications
           WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = 'pending'
           ORDER BY created_at DESC LIMIT 1`,
          [accountId, purpose, targetHash],
        );
        if (dbRow.rowCount > 0) {
          await pool.query(
            `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1`,
            [dbRow.rows[0].id],
          );
        }
        return true;
      }

      if (requireRedis) {
        throw httpError(404, 'OTP_NOT_FOUND', 'No active OTP found in Redis. Request a new 6-digit code.');
      }
    }

    // 2. Authoritative PostgreSQL fallback (handles Redis restarts or cache eviction)
    const dbRes = await pool.query(
      `SELECT id, account_id, otp_hmac, attempts, max_attempts, status, expires_at
       FROM otp_verifications
       WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = 'pending'
       ORDER BY created_at DESC
       LIMIT 1`,
      [accountId, purpose, targetHash],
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
      if (kvReady) {
        await kv.hSet(key, { attempts: String(nextAttempts) });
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
    return true;
  }

  async function createAuthSession(db, { accountId, role, status, provisionalCode, tokenFamilyId = null, meta = {} }) {
    const familyId = tokenFamilyId || crypto.randomUUID();
    const { token: accessToken, jti } = signPractitionerAccessToken(
      { accountId, role, status, provisionalCode },
      config,
    );
    const refresh = createRefreshTokenPair(7);

    await db.query(
      `INSERT INTO auth_sessions (account_id, token_family_id, refresh_token_sha256, access_jti, ip_hash, user_agent, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [accountId, familyId, refresh.hash, jti, meta.ipHash || null, meta.userAgent || null, refresh.expiresAt],
    );

    return { accessToken, refreshToken: refresh.raw, accessJti: jti, expiresAt: refresh.expiresAt };
  }

  async function allocateUniqueCodes(client) {
    for (let attempt = 0; attempt < 8; attempt++) {
      const codes = generateProvisionalCodes();
      const collision = await client.query(
        `SELECT 1 FROM practitioner_profiles
         WHERE provisional_code = $1 OR application_code = $2
         LIMIT 1`,
        [codes.provisionalCode, codes.applicationCode],
      );
      if (collision.rowCount === 0) return codes;
    }
    throw httpError(500, 'CODE_GENERATION_FAILED', 'Unable to allocate unique provisional workspace ID.');
  }

  // --------------------------------------------------------------------------
  // 1. STEP 1 — CREATE OR UPDATE PERSONAL DRAFT
  // --------------------------------------------------------------------------
  async function upsertPersonalDraft(existingAccountId, body, meta = {}) {
    const input = validatePersonalStep(body);
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const conflicts = await client.query(
        `SELECT id, email, phone_e164, status
         FROM accounts
         WHERE ($1::citext IS NOT NULL AND email = $1)
            OR ($2::varchar IS NOT NULL AND phone_e164 = $2)`,
        [input.email, input.phoneE164],
      );

      let targetAccountId = existingAccountId || null;

      for (const row of conflicts.rows) {
        if (targetAccountId && row.id === targetAccountId) continue;
        // Allow resuming an unsubmitted pending draft when all provided contact identifiers match cleanly
        const rowEmail = row.email ? String(row.email).toLowerCase() : null;
        const emailMatches = !input.email || rowEmail === input.email;
        const phoneMatches = !input.phoneE164 || row.phone_e164 === input.phoneE164;
        const bothConsistent = emailMatches && phoneMatches && (Boolean(input.email && rowEmail === input.email) || Boolean(input.phoneE164 && row.phone_e164 === input.phoneE164));
        if (!targetAccountId && row.status === 'pending' && bothConsistent) {
          targetAccountId = row.id;
          continue;
        }
        throw httpError(
          409,
          'ACCOUNT_ALREADY_EXISTS',
          'An account with this email or mobile number is already registered. Sign in instead using your email, mobile number, or Temporary Login ID.',
        );
      }

      let phoneVerified = false;
      let emailVerified = false;
      let resumed = false;

      if (!targetAccountId) {
        const accRes = await client.query(
          `INSERT INTO accounts (primary_role, email, phone_e164, auth_provider, status)
           VALUES ('practitioner', $1, $2, 'otp_only', 'pending')
           RETURNING id, phone_verified_at, email_verified_at`,
          [input.email, input.phoneE164],
        );
        targetAccountId = accRes.rows[0].id;

        await client.query(
          `INSERT INTO practitioner_profiles (
             account_id, full_legal_name, public_alias, dob, gender,
             base_state, base_city, geo_lat, geo_lng, linkedin_url, verification_stage
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'draft')`,
          [
            targetAccountId,
            input.fullName,
            input.publicAlias,
            input.dob,
            input.gender,
            input.state,
            input.city,
            input.geoLat,
            input.geoLng,
            input.linkedinUrl,
          ],
        );
      } else {
        const currentRes = await client.query(
          `SELECT id, email, phone_e164, status, phone_verified_at, email_verified_at
           FROM accounts
           WHERE id = $1
           FOR UPDATE`,
          [targetAccountId],
        );
        if (currentRes.rowCount === 0) {
          throw httpError(404, 'DRAFT_NOT_FOUND', 'Registration draft not found.');
        }
        const curr = currentRes.rows[0];
        if (!['pending', 'provisional'].includes(curr.status)) {
          throw httpError(409, 'ACCOUNT_LOCKED', 'This account cannot modify a registration draft.');
        }

        const nextEmail = input.email ?? (curr.email ? String(curr.email).toLowerCase() : null);
        const nextPhone = input.phoneE164 ?? curr.phone_e164 ?? null;
        const phoneChanged = (curr.phone_e164 || null) !== nextPhone;
        const emailChanged = (curr.email ? String(curr.email).toLowerCase() : null) !== nextEmail;

        const updatedAcc = await client.query(
          `UPDATE accounts
           SET email = $2,
               phone_e164 = $3,
               phone_verified_at = CASE WHEN $4 THEN NULL ELSE phone_verified_at END,
               email_verified_at = CASE WHEN $5 THEN NULL ELSE email_verified_at END
           WHERE id = $1
           RETURNING phone_verified_at, email_verified_at`,
          [targetAccountId, nextEmail, nextPhone, phoneChanged, emailChanged],
        );
        phoneVerified = Boolean(updatedAcc.rows[0].phone_verified_at);
        emailVerified = Boolean(updatedAcc.rows[0].email_verified_at);
        resumed = true;

        await client.query(
          `INSERT INTO practitioner_profiles (
             account_id, full_legal_name, public_alias, dob, gender,
             base_state, base_city, geo_lat, geo_lng, linkedin_url, verification_stage
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'draft')
           ON CONFLICT (account_id) DO UPDATE SET
             full_legal_name = EXCLUDED.full_legal_name,
             public_alias    = EXCLUDED.public_alias,
             dob             = EXCLUDED.dob,
             gender          = EXCLUDED.gender,
             base_state      = EXCLUDED.base_state,
             base_city       = EXCLUDED.base_city,
             geo_lat         = EXCLUDED.geo_lat,
             geo_lng         = EXCLUDED.geo_lng,
             linkedin_url    = EXCLUDED.linkedin_url`,
          [
            targetAccountId,
            input.fullName,
            input.publicAlias,
            input.dob,
            input.gender,
            input.state,
            input.city,
            input.geoLat,
            input.geoLng,
            input.linkedinUrl,
          ],
        );
      }

      await writeAudit(client, {
        actorId: targetAccountId,
        actorRole: 'practitioner',
        action: resumed ? 'PRACTITIONER_DRAFT_UPDATED' : 'PRACTITIONER_DRAFT_CREATED',
        targetType: 'practitioner_profile',
        targetId: targetAccountId,
        meta,
      });

      await client.query('COMMIT');

      const { token: onboardingToken } = signOnboardingToken({ accountId: targetAccountId }, config);
      return {
        draftId: targetAccountId,
        resumed,
        verification: { phoneVerified, emailVerified },
        folderPreview: buildPractitionerFolderName(input.fullName, targetAccountId),
        maskedPhone: input.phoneE164 ? maskPhone(input.phoneE164) : null,
        maskedEmail: input.email ? maskEmail(input.email) : null,
        onboardingToken,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err.statusCode) throw err;
      if (err.code === '23505') {
        throw httpError(409, 'ACCOUNT_ALREADY_EXISTS', 'Email or mobile number is already registered.');
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 2. STEP 2 — EMAIL (MANDATORY FOR SUBMIT) & MOBILE (OPTIONAL) OTP + EMAIL LINK
  // --------------------------------------------------------------------------
  async function sendRegistrationOtp(accountId, body, meta = {}) {
    const { channel, email: suppliedEmail, phoneE164: suppliedPhone } = validateOtpSendBody(body);
    const res = await pool.query(
      `SELECT a.id, a.email, a.phone_e164, a.phone_verified_at, a.email_verified_at, p.full_legal_name
       FROM accounts a
       JOIN practitioner_profiles p ON p.account_id = a.id
       WHERE a.id = $1`,
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'DRAFT_NOT_FOUND', 'Registration draft not found.');
    const row = res.rows[0];

    let target = channel === 'phone' ? row.phone_e164 : row.email;

    // Allow attaching an email (or phone) directly at Step 2 if the user started with only one identifier
    if (channel === 'email' && suppliedEmail && suppliedEmail !== (row.email ? String(row.email).toLowerCase() : null)) {
      const taken = await pool.query('SELECT id FROM accounts WHERE email = $1 AND id <> $2 LIMIT 1', [suppliedEmail, accountId]);
      if (taken.rowCount > 0) {
        throw httpError(409, 'ACCOUNT_ALREADY_EXISTS', 'That email address is already registered to another account.');
      }
      await pool.query('UPDATE accounts SET email = $2, email_verified_at = NULL WHERE id = $1', [accountId, suppliedEmail]);
      target = suppliedEmail;
    } else if (channel === 'phone' && suppliedPhone && suppliedPhone !== row.phone_e164) {
      const taken = await pool.query('SELECT id FROM accounts WHERE phone_e164 = $1 AND id <> $2 LIMIT 1', [suppliedPhone, accountId]);
      if (taken.rowCount > 0) {
        throw httpError(409, 'ACCOUNT_ALREADY_EXISTS', 'That mobile number is already registered to another account.');
      }
      await pool.query('UPDATE accounts SET phone_e164 = $2, phone_verified_at = NULL WHERE id = $1', [accountId, suppliedPhone]);
      target = suppliedPhone;
    }

    if (!target) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} found on your draft. Provide your ${channel} to verify it.`);
    }

    const purpose = channel === 'phone' ? 'register_phone' : 'register_email';
    return issueOtp({ purpose, channel, target, accountId, recipientName: row.full_legal_name, meta });
  }

  async function verifyEmailByLinkToken(rawToken, meta = {}) {
    const token = String(rawToken || '').trim();
    if (token.length < 32 || token.length > 128) {
      throw httpError(400, 'INVALID_VERIFICATION_LINK', 'Verification link is invalid or malformed.');
    }
    const tokenHash = sha256Hex(token);
    const client = await pool.connect();

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT o.id, o.account_id, o.status, o.expires_at, o.target_masked,
                a.email, a.email_verified_at, a.phone_verified_at
         FROM otp_verifications o
         JOIN accounts a ON a.id = o.account_id
         WHERE o.verify_token_sha256 = $1 AND o.purpose = 'register_email'
         FOR UPDATE`,
        [tokenHash],
      );
      if (res.rowCount === 0) {
        throw httpError(404, 'INVALID_VERIFICATION_LINK', 'Verification link is invalid or has already been replaced.');
      }
      const row = res.rows[0];
      if (row.status === 'verified') {
        throw httpError(409, 'EMAIL_ALREADY_VERIFIED', 'This verification link has already been used.');
      }
      if (row.status !== 'pending' || new Date(row.expires_at).getTime() <= Date.now()) {
        await client.query(`UPDATE otp_verifications SET status = 'expired' WHERE id = $1 AND status = 'pending'`, [row.id]);
        await client.query('COMMIT');
        throw httpError(410, 'VERIFICATION_LINK_EXPIRED', 'This verification link has expired. Request a new verification email.');
      }

      await client.query(
        `UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1`,
        [row.id],
      );
      const upd = await client.query(
        `UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1 RETURNING email_verified_at, phone_verified_at`,
        [row.account_id],
      );
      await writeAudit(client, {
        actorId: row.account_id,
        actorRole: 'practitioner',
        action: 'EMAIL_LINK_VERIFIED',
        targetType: 'account',
        targetId: row.account_id,
        metadata: { maskedEmail: row.target_masked },
        meta,
      });
      await client.query('COMMIT');

      if (kv && kv.isOpen !== false && row.email) {
        await kv.del(otpKey('register_email', String(row.email).toLowerCase())).catch(() => {});
      }

      return {
        verified: true,
        channel: 'email',
        method: 'link',
        maskedEmail: row.target_masked,
        verification: {
          emailVerified: Boolean(upd.rows[0].email_verified_at),
          phoneVerified: Boolean(upd.rows[0].phone_verified_at),
        },
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async function verifyRegistrationOtp(accountId, body, meta = {}) {
    const channel = validateOtpChannel(body);
    const code = validateOtpCode(body?.code ?? body?.otp);

    const res = await pool.query(
      'SELECT id, email, phone_e164 FROM accounts WHERE id = $1',
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'DRAFT_NOT_FOUND', 'Registration draft not found.');
    const row = res.rows[0];
    const target = channel === 'phone' ? row.phone_e164 : row.email;
    if (!target) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} found on your draft.`);
    }

    const purpose = channel === 'phone' ? 'register_phone' : 'register_email';
    await assertAndConsumeOtp({ purpose, target, accountId, code });

    const col = channel === 'phone' ? 'phone_verified_at' : 'email_verified_at';
    const upd = await pool.query(
      `UPDATE accounts SET ${col} = now() WHERE id = $1 RETURNING phone_verified_at, email_verified_at`,
      [accountId],
    );
    await writeAudit(pool, {
      actorId: accountId,
      actorRole: 'practitioner',
      action: channel === 'phone' ? 'PHONE_OTP_VERIFIED' : 'EMAIL_OTP_VERIFIED',
      targetType: 'account',
      targetId: accountId,
      meta,
    });

    return {
      verified: true,
      channel,
      verification: {
        phoneVerified: Boolean(upd.rows[0].phone_verified_at),
        emailVerified: Boolean(upd.rows[0].email_verified_at),
      },
    };
  }

  // --------------------------------------------------------------------------
  // 3. RESUME DRAFT
  // --------------------------------------------------------------------------
  async function getDraft(accountId) {
    const res = await pool.query(
      `SELECT a.id, a.email, a.phone_e164, a.status, a.phone_verified_at, a.email_verified_at,
              p.application_code, p.provisional_code, p.full_legal_name, p.public_alias, p.dob,
              p.gender, p.base_state, p.base_city, p.geo_lat, p.geo_lng, p.linkedin_url,
              p.is_student_intern, p.category, p.custom_category, p.languages, p.focus_areas,
              p.therapeutic_approaches, p.consultation_mode, p.practitioner_tier,
              p.service_modes, p.at_home_surcharge_inr, p.session_fee_inr,
              p.opt_in_talk_now, p.short_bio, p.payout_upi_encrypted, p.verification_stage
       FROM accounts a
       JOIN practitioner_profiles p ON p.account_id = a.id
       WHERE a.id = $1`,
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'DRAFT_NOT_FOUND', 'Registration draft not found.');
    const r = res.rows[0];

    const [docsRes, credRes, addrRes, revRes] = await Promise.all([
      pool.query(
        `SELECT id, doc_kind, storage_provider, storage_bucket, storage_object_key,
                original_filename, mime_type, size_bytes, sha256_checksum,
                processing_status, processing_error, review_status, rejection_note,
                uploaded_at, processed_at
         FROM practitioner_documents
         WHERE practitioner_id = $1 AND deleted_at IS NULL
         ORDER BY uploaded_at DESC`,
        [accountId],
      ),
      pool.query('SELECT * FROM practitioner_credentials WHERE practitioner_id = $1', [accountId]),
      pool.query('SELECT * FROM practitioner_addresses WHERE practitioner_id = $1', [accountId]),
      pool.query(
        `SELECT id, decision, applicant_feedback, created_at
         FROM verification_reviews
         WHERE practitioner_id = $1
         ORDER BY created_at DESC
         LIMIT 20`,
        [accountId],
      ),
    ]);

    const cred = credRes.rows[0] || null;
    const addresses = {};
    for (const a of addrRes.rows) {
      addresses[a.address_kind] = {
        practiceSetting: a.practice_setting,
        clinicName: a.clinic_name || '',
        line1: a.line1_encrypted ? unsealField(a.line1_encrypted, config) || '' : '',
        line2: a.line2_encrypted ? unsealField(a.line2_encrypted, config) || '' : '',
        city: a.city || '',
        state: a.state || '',
        pincode: a.pincode || '',
        isPublic: Boolean(a.is_public),
      };
    }

    const plainPhone10 = r.phone_e164 ? String(r.phone_e164).replace(/^\+91/, '') : '';
    const plainUpi = r.payout_upi_encrypted ? unsealField(r.payout_upi_encrypted, config) : '';
    const latestFeedback = revRes.rows.find((rv) => rv.applicant_feedback)?.applicant_feedback || null;

    return {
      draftId: r.id,
      accountStatus: r.status,
      verificationStage: r.verification_stage,
      applicationId: r.application_code,
      provisionalWorkspaceId: r.provisional_code,
      latestFeedback,
      personal: {
        fullName: r.full_legal_name,
        publicAlias: r.public_alias,
        dob: r.dob instanceof Date ? r.dob.toISOString().slice(0, 10) : r.dob,
        gender: r.gender,
        state: r.base_state,
        city: r.base_city,
        geoLat: r.geo_lat,
        geoLng: r.geo_lng,
        linkedinOrProfileUrl: r.linkedin_url,
        email: r.email || '',
        phone: plainPhone10,
        maskedEmail: maskEmail(r.email),
        maskedPhone: maskPhone(r.phone_e164),
      },
      practice: r.category
        ? {
            isStudent: Boolean(r.is_student_intern),
            category: r.category || '',
            otherCategory: r.custom_category || '',
            qualification: cred?.highest_qualification || '',
            otherQualification: cred?.custom_qualification || '',
            university: cred?.university_name || '',
            qualifyingYear: cred?.qualifying_year ? String(cred.qualifying_year) : '',
            degreeMode: cred?.degree_mode || 'regular',
            experienceYears: cred?.experience_years ?? 0,
            licenseNo: cred?.license_number || '',
            stateMedicalCouncil: cred?.state_medical_council || '',
            licenseYear: cred?.license_registered_year ? String(cred.license_registered_year) : '',
            licenseValidUntil: cred?.license_valid_until_year ? String(cred.license_valid_until_year) : '',
            supervisorName: cred?.supervisor_name || '',
            supervisorCredential: cred?.supervisor_credential || '',
            languages: Array.isArray(r.languages) ? r.languages : [],
            focusAreas: Array.isArray(r.focus_areas) ? r.focus_areas : [],
            therapeuticApproaches: Array.isArray(r.therapeutic_approaches) ? r.therapeutic_approaches : [],
            modality: r.consultation_mode || 'online_chat_audio',
            practitionerTier: r.practitioner_tier || 'psychologist',
            serviceModes: normalizeClientServiceModes({
              serviceModes: r.service_modes,
              consultationMode: r.consultation_mode,
              tier: r.practitioner_tier || 'psychologist',
            }),
            atHomeSurchargeInr: r.at_home_surcharge_inr ?? DEFAULT_AT_HOME_SURCHARGE_INR,
            sessionFeeInr: r.session_fee_inr ?? 0,
            optInTalkNowFreeQueue: r.opt_in_talk_now ?? true,
            associationMembership: cred?.association_membership || '',
            hasIndemnityInsurance: Boolean(cred?.has_indemnity_insurance),
            indemnityPolicyNo: cred?.indemnity_policy_no || '',
            shortBio: r.short_bio || '',
          }
        : null,
      addresses: Object.keys(addresses).length > 0
        ? {
            practiceSetting: addresses.residential_kyc?.practiceSetting || 'online_home',
            sameAsResidential: !addresses.practice_clinic,
            clinicName: addresses.practice_clinic?.clinicName || addresses.residential_kyc?.clinicName || '',
            residentialAddress: addresses.residential_kyc || null,
            practiceAddress: addresses.practice_clinic || null,
            payoutUpiOrBankNote: plainUpi || '',
          }
        : null,
      verification: {
        phoneVerified: Boolean(r.phone_verified_at),
        emailVerified: Boolean(r.email_verified_at),
      },
      documents: docsRes.rows.map(formatDocRow),
    };
  }

  // --------------------------------------------------------------------------
  // 4. STEP 3 — LICENSE FORMAT + UNIQUENESS PRE-CHECK
  // --------------------------------------------------------------------------
  async function precheckLicense(accountId, body) {
    const { statutoryGroup, licenseNo, stateMedicalCouncil } = validateLicensePrecheck(body);

    const dup = await pool.query(
      `SELECT practitioner_id
       FROM practitioner_credentials
       WHERE statutory_group = $1
         AND upper(btrim(license_number)) = upper(btrim($2))
         AND coalesce(upper(btrim(state_medical_council)), '') = coalesce(upper(btrim($3)), '')
         AND practitioner_id <> $4
       LIMIT 1`,
      [statutoryGroup, licenseNo, stateMedicalCouncil, accountId],
    );

    if (dup.rowCount > 0) {
      return {
        formatValid: true,
        available: false,
        statutoryGroup,
        statusNote: 'This registration number is already linked to another account. Contact support@psycbridge.in if you believe this is an error.',
      };
    }

    const rciAdvisory =
      statutoryGroup === 'RCI' && !/^[A-Za-z]{1,3}[-/]?\d{3,8}$/.test(licenseNo)
        ? ' (Note: standard RCI CRR numbers typically look like A58921; queued for manual board check.)'
        : '';

    return {
      formatValid: true,
      available: true,
      statutoryGroup,
      statusNote: `Available — "${licenseNo}" will be queued for ${statutoryGroup} Primary Source Verification on submission.${rciAdvisory}`,
    };
  }

  // --------------------------------------------------------------------------
  // 5. STEP 5A — UPLOAD KYC DOCUMENT (STAGED -> WORKER -> LOCAL/CLOUD VAULT)
  // --------------------------------------------------------------------------
  async function uploadDocument(accountId, { docKind, file }, meta = {}) {
    const cleanKind = String(docKind || '').trim();
    if (!file) {
      throw httpError(400, 'FILE_REQUIRED', 'Attach a PDF, JPG, or PNG file under the form field "file".');
    }
    if (!DOC_KIND_SET.has(cleanKind)) {
      await unlinkQuietly(file.path);
      throw httpError(400, 'INVALID_DOC_KIND', `docKind must be one of: ${[...DOC_KIND_SET].join(', ')}.`);
    }
    if (cleanKind === 'signature' && file.size > MAX_SIGNATURE_BYTES) {
      await unlinkQuietly(file.path);
      throw httpError(400, 'FILE_TOO_LARGE', 'Digital signature image must be 2 MB or smaller.');
    }

    const safeOrigName = sanitizeOriginalFilename(file.originalname);
    const provisionalKey = `incoming/${file.filename}`;
    const provisionalMime =
      file.mimetype === 'application/pdf' || file.mimetype === 'image/png' ? file.mimetype : 'image/jpeg';

    const client = await pool.connect();
    let inserted;
    let replacedObjectKey = null;

    try {
      await client.query('BEGIN');

      const prev = await client.query(
        `SELECT id, storage_object_key, processing_status
         FROM practitioner_documents
         WHERE practitioner_id = $1 AND doc_kind = $2 AND deleted_at IS NULL AND processing_status <> 'rejected_invalid_file'
         FOR UPDATE`,
        [accountId, cleanKind],
      );
      if (prev.rowCount > 0) {
        replacedObjectKey = prev.rows[0].processing_status === 'stored' ? prev.rows[0].storage_object_key : null;
        await client.query(
          'UPDATE practitioner_documents SET deleted_at = now() WHERE id = $1',
          [prev.rows[0].id],
        );
      }

      const ins = await client.query(
        `INSERT INTO practitioner_documents (
           practitioner_id, doc_kind, storage_provider, storage_bucket,
           storage_object_key, original_filename, mime_type, size_bytes, processing_status
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'queued')
         RETURNING id, doc_kind, storage_provider, storage_bucket, storage_object_key,
                   original_filename, mime_type, size_bytes, sha256_checksum,
                   processing_status, processing_error, review_status, uploaded_at, processed_at`,
        [
          accountId,
          cleanKind,
          storage.provider,
          storage.bucket,
          provisionalKey,
          safeOrigName,
          provisionalMime,
          file.size,
        ],
      );
      inserted = ins.rows[0];

      await writeAudit(client, {
        actorId: accountId,
        actorRole: 'practitioner',
        action: 'KYC_DOCUMENT_UPLOADED',
        targetType: 'practitioner_document',
        targetId: inserted.id,
        metadata: { docKind: cleanKind, sizeBytes: file.size },
        meta,
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      await unlinkQuietly(file.path);
      throw err;
    } finally {
      client.release();
    }

    // Run remote object storage (Cloudflare R2 / S3) uploads inline inside the API process
    // holding the staged multer temp file: eliminates cross-container ENOENT and returns
    // immediate `stored` / validation / storage error status on Step 5.
    const effectiveWorkerMode = storage.provider === 's3' ? 'inline' : config.KYC_WORKER_MODE;

    let jobResult;
    try {
      jobResult = await enqueueDocJob(
        {
          documentId: inserted.id,
          practitionerId: accountId,
          docKind: cleanKind,
          incomingPath: file.path,
          replacedObjectKey,
        },
        { mode: effectiveWorkerMode, pool, storage, config },
      );
    } catch (err) {
      if (err?.statusCode) throw err;
      const reason = String(err?.message || 'Cloud storage upload failed').slice(0, 200);
      throw httpError(502, 'STORAGE_UPLOAD_FAILED', `Could not save document to secure storage: ${reason}`);
    }

    if (jobResult.status === 'rejected_invalid_file') {
      throw httpError(400, 'INVALID_FILE_CONTENT', jobResult.error || 'Uploaded file failed security validation.');
    }

    return {
      workerMode: jobResult.mode,
      ...(jobResult.jobId ? { jobId: jobResult.jobId } : {}),
      document: formatDocRow(jobResult.document || inserted),
    };
  }

  async function deleteDocument(accountId, docId, meta = {}) {
    if (!/^[0-9a-f-]{36}$/i.test(String(docId || ''))) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const res = await pool.query(
      `UPDATE practitioner_documents
       SET deleted_at = now()
       WHERE id = $1 AND practitioner_id = $2 AND deleted_at IS NULL
       RETURNING id, doc_kind, storage_object_key`,
      [docId, accountId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const doc = res.rows[0];
    await storage.deleteObject(doc.storage_object_key).catch(() => {});
    await writeAudit(pool, {
      actorId: accountId,
      actorRole: 'practitioner',
      action: 'KYC_DOCUMENT_DELETED',
      targetType: 'practitioner_document',
      targetId: doc.id,
      metadata: { docKind: doc.doc_kind },
      meta,
    });
    return { deleted: true, id: doc.id, kind: doc.doc_kind };
  }

  async function downloadDocument(actor, docId, meta = {}) {
    if (!/^[0-9a-f-]{36}$/i.test(String(docId || ''))) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const isReviewer = actor.role === 'clinical_reviewer' || actor.role === 'super_admin';
    const res = await pool.query(
      `SELECT id, practitioner_id, doc_kind, storage_object_key, original_filename, mime_type, processing_status
       FROM practitioner_documents
       WHERE id = $1 AND deleted_at IS NULL`,
      [docId],
    );
    // VibeSec anti-IDOR: return 404 (not 403) when another user requests someone else's document
    if (res.rowCount === 0) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const doc = res.rows[0];
    if (!isReviewer && doc.practitioner_id !== actor.accountId) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    if (doc.processing_status !== 'stored') {
      throw httpError(409, 'DOCUMENT_NOT_READY', `Document status is "${doc.processing_status}" and cannot be downloaded yet.`);
    }

    const { stream, sizeBytes } = await storage.getReadStream(doc.storage_object_key);
    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'KYC_DOCUMENT_DOWNLOADED',
      targetType: 'practitioner_document',
      targetId: doc.id,
      metadata: { docKind: doc.doc_kind, ownerId: doc.practitioner_id },
      meta,
    });

    return {
      stream,
      sizeBytes,
      mimeType: doc.mime_type,
      downloadFilename: sanitizeOriginalFilename(doc.original_filename),
    };
  }

  // --------------------------------------------------------------------------
  // 6. STEP 5B — ATOMIC SUBMIT & TEMPORARY LOGIN ID ISSUANCE
  // --------------------------------------------------------------------------
  async function submitApplication(accountId, body, meta = {}) {
    const clean = validateSubmitPayload(body);
    const requiredDocs = requiredDocumentsFor(clean.practice.statutoryGroup);
    const client = await pool.connect();

    let receipt;
    let tokens;
    let folderSummaryPayload;
    let folderName;
    let notifyEmail;
    let notifyName;

    try {
      await client.query('BEGIN');

      const accRes = await client.query(
        `SELECT a.id, a.email, a.phone_e164, a.status, a.phone_verified_at, a.email_verified_at,
                p.application_code, p.provisional_code, p.full_legal_name, p.verification_stage
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1
         FOR UPDATE`,
        [accountId],
      );
      if (accRes.rowCount === 0) {
        throw httpError(404, 'DRAFT_NOT_FOUND', 'Complete Step 1 (personal details) before submitting.');
      }
      const acc = accRes.rows[0];
      if (!['draft', 'changes_requested'].includes(acc.verification_stage)) {
        throw httpError(409, 'ALREADY_SUBMITTED', `Application is already in stage "${acc.verification_stage}".`);
      }

      if (clean.personal?.email && acc.email && clean.personal.email !== String(acc.email).toLowerCase()) {
        throw httpError(400, 'EMAIL_CHANGED_REVERIFY', 'Email address changed — save Step 1 and re-verify your email first.');
      }
      if (clean.personal?.phoneE164 && acc.phone_e164 && clean.personal.phoneE164 !== acc.phone_e164 && acc.phone_verified_at) {
        throw httpError(400, 'PHONE_CHANGED_REVERIFY', 'Mobile number changed — save Step 1 and re-verify via OTP first.');
      }
      if (!acc.email) {
        throw httpError(400, 'EMAIL_REQUIRED', 'An email address is required and must be verified before submitting.');
      }
      if (!acc.email_verified_at) {
        throw httpError(400, 'EMAIL_NOT_VERIFIED', 'Verify your email address via the 6-digit code or verification link before submitting.');
      }

      // Check uploaded KYC document completeness without blocking on healthy background worker processing,
      // while explicitly rejecting missing or failed documents so broken uploads never slip through.
      const docsRes = await client.query(
        `SELECT id, doc_kind, storage_object_key, processing_status, sha256_checksum
         FROM practitioner_documents
         WHERE practitioner_id = $1 AND deleted_at IS NULL AND processing_status <> 'rejected_invalid_file'`,
        [accountId],
      );
      const docByKind = new Map(docsRes.rows.map((d) => [d.doc_kind, d]));
      const failedDocuments = requiredDocs.filter((k) => docByKind.get(k)?.processing_status === 'failed');
      if (failedDocuments.length > 0) {
        const firstErr = docByKind.get(failedDocuments[0])?.processing_error;
        throw httpError(
          400,
          'DOCUMENT_PROCESSING_FAILED',
          `Document storage failed for: ${failedDocuments.join(', ')}${firstErr ? ` (${firstErr})` : ''}. Remove and re-upload those documents before submitting.`,
          {
            failedDocuments,
            statutoryGroup: clean.practice.statutoryGroup,
          },
        );
      }
      const missingDocuments = requiredDocs.filter((k) => !docByKind.has(k));
      if (missingDocuments.length > 0) {
        throw httpError(400, 'MISSING_DOCUMENTS', `Upload all required documents before submitting: ${missingDocuments.join(', ')}.`, {
          missingDocuments,
          statutoryGroup: clean.practice.statutoryGroup,
        });
      }
      const pendingProcessingDocuments = requiredDocs.filter((k) => docByKind.get(k)?.processing_status !== 'stored');

      // Check cross-account license collision
      if (clean.practice.licenseNo) {
        const dupLic = await client.query(
          `SELECT 1 FROM practitioner_credentials
           WHERE statutory_group = $1
             AND upper(btrim(license_number)) = upper(btrim($2))
             AND coalesce(upper(btrim(state_medical_council)), '') = coalesce(upper(btrim($3)), '')
             AND practitioner_id <> $4
           LIMIT 1`,
          [clean.practice.statutoryGroup, clean.practice.licenseNo, clean.practice.stateMedicalCouncil, accountId],
        );
        if (dupLic.rowCount > 0) {
          throw httpError(409, 'LICENSE_ALREADY_REGISTERED', 'This statutory registration / license number is already registered with another practitioner.');
        }
      }

      const codes =
        acc.provisional_code && acc.application_code
          ? { provisionalCode: acc.provisional_code, applicationCode: acc.application_code }
          : await allocateUniqueCodes(client);

      const finalLegalName = clean.personal?.fullName || acc.full_legal_name;
      const encryptedUpi = clean.addresses.payoutUpi ? sealField(clean.addresses.payoutUpi, config) : null;

      await client.query(
        `UPDATE practitioner_profiles
         SET application_code       = $2,
             provisional_code       = $3,
             full_legal_name        = COALESCE($4, full_legal_name),
             public_alias           = COALESCE($5, public_alias),
             is_student_intern      = $6,
             category               = $7,
             custom_category        = $8,
             languages              = $9,
             focus_areas            = $10,
             therapeutic_approaches = $11,
             consultation_mode      = $12,
             session_fee_inr        = $13,
             opt_in_talk_now        = $14,
             short_bio              = $15,
             payout_upi_encrypted   = $16,
             practitioner_tier      = $17,
             service_modes          = $18,
             at_home_surcharge_inr  = $19,
             verification_stage     = 'submitted',
             is_publicly_listed     = FALSE,
             submitted_at           = now()
         WHERE account_id = $1`,
        [
          accountId,
          codes.applicationCode,
          codes.provisionalCode,
          clean.personal?.fullName || null,
          clean.personal?.publicAlias ?? null,
          clean.practice.isStudent,
          clean.practice.category,
          clean.practice.customCategory,
          clean.practice.languages,
          clean.practice.focusAreas,
          clean.practice.therapeuticApproaches,
          clean.practice.modality,
          clean.practice.sessionFeeInr,
          clean.practice.optInTalkNow,
          clean.practice.shortBio,
          encryptedUpi,
          clean.practice.practitionerTier,
          clean.practice.serviceModes,
          clean.practice.atHomeSurchargeInr,
        ],
      );

      await client.query(
        `INSERT INTO practitioner_credentials (
           practitioner_id, statutory_group, highest_qualification, custom_qualification,
           university_name, qualifying_year, degree_mode, experience_years,
           license_number, state_medical_council, license_registered_year,
           license_valid_until_year, license_expires_on,
           supervisor_name, supervisor_credential, association_membership,
           has_indemnity_insurance, indemnity_policy_no, psv_status
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'pending')
         ON CONFLICT (practitioner_id) DO UPDATE SET
           statutory_group          = EXCLUDED.statutory_group,
           highest_qualification    = EXCLUDED.highest_qualification,
           custom_qualification     = EXCLUDED.custom_qualification,
           university_name          = EXCLUDED.university_name,
           qualifying_year          = EXCLUDED.qualifying_year,
           degree_mode              = EXCLUDED.degree_mode,
           experience_years         = EXCLUDED.experience_years,
           license_number           = EXCLUDED.license_number,
           state_medical_council    = EXCLUDED.state_medical_council,
           license_registered_year  = EXCLUDED.license_registered_year,
           license_valid_until_year = EXCLUDED.license_valid_until_year,
           license_expires_on       = EXCLUDED.license_expires_on,
           supervisor_name          = EXCLUDED.supervisor_name,
           supervisor_credential    = EXCLUDED.supervisor_credential,
           association_membership   = EXCLUDED.association_membership,
           has_indemnity_insurance  = EXCLUDED.has_indemnity_insurance,
           indemnity_policy_no      = EXCLUDED.indemnity_policy_no,
           psv_status               = 'pending'`,
        [
          accountId,
          clean.practice.statutoryGroup,
          clean.practice.qualification,
          clean.practice.customQualification,
          clean.practice.university,
          clean.practice.qualifyingYear,
          clean.practice.degreeMode,
          clean.practice.experienceYears,
          clean.practice.licenseNo,
          clean.practice.stateMedicalCouncil,
          clean.practice.licenseYear,
          clean.practice.licenseValidUntil,
          clean.practice.licenseExpiresOn,
          clean.practice.supervisorName,
          clean.practice.supervisorCredential,
          clean.practice.associationMembership,
          clean.practice.hasIndemnityInsurance,
          clean.practice.indemnityPolicyNo,
        ],
      );

      // Private residential KYC address (encrypted, NEVER public)
      const rAddr = clean.addresses.residentialAddress;
      await client.query(
        `INSERT INTO practitioner_addresses (
           practitioner_id, address_kind, practice_setting, clinic_name,
           line1_encrypted, line2_encrypted, city, state, pincode, is_public
         )
         VALUES ($1, 'residential_kyc', $2, $3, $4, $5, $6, $7, $8, FALSE)
         ON CONFLICT (practitioner_id, address_kind) DO UPDATE SET
           practice_setting = EXCLUDED.practice_setting,
           clinic_name      = EXCLUDED.clinic_name,
           line1_encrypted  = EXCLUDED.line1_encrypted,
           line2_encrypted  = EXCLUDED.line2_encrypted,
           city             = EXCLUDED.city,
           state            = EXCLUDED.state,
           pincode          = EXCLUDED.pincode,
           is_public        = FALSE`,
        [
          accountId,
          clean.addresses.practiceSetting,
          clean.addresses.sameAsResidential ? clean.addresses.clinicName : null,
          sealField(rAddr.line1, config),
          sealField(rAddr.line2, config),
          rAddr.city,
          rAddr.state,
          rAddr.pincode,
        ],
      );

      // Separate public clinic address (only when provided)
      if (clean.addresses.practiceAddress) {
        const pAddr = clean.addresses.practiceAddress;
        await client.query(
          `INSERT INTO practitioner_addresses (
             practitioner_id, address_kind, practice_setting, clinic_name,
             line1_encrypted, line2_encrypted, city, state, pincode, is_public
           )
           VALUES ($1, 'practice_clinic', $2, $3, $4, $5, $6, $7, $8, $9)
           ON CONFLICT (practitioner_id, address_kind) DO UPDATE SET
             practice_setting = EXCLUDED.practice_setting,
             clinic_name      = EXCLUDED.clinic_name,
             line1_encrypted  = EXCLUDED.line1_encrypted,
             line2_encrypted  = EXCLUDED.line2_encrypted,
             city             = EXCLUDED.city,
             state            = EXCLUDED.state,
             pincode          = EXCLUDED.pincode,
             is_public        = EXCLUDED.is_public`,
          [
            accountId,
            clean.addresses.practiceSetting,
            clean.addresses.clinicName,
            sealField(pAddr.line1, config),
            sealField(pAddr.line2, config),
            pAddr.city,
            pAddr.state,
            pAddr.pincode,
            clean.addresses.hasInPerson,
          ],
        );
      } else {
        await client.query(
          `DELETE FROM practitioner_addresses
           WHERE practitioner_id = $1 AND address_kind = 'practice_clinic'`,
          [accountId],
        );
      }

      // Immutable legal compliance attestations
      for (const consentType of ['good_standing_no_sanctions', 'mhca_telemedicine_dpdp_2023']) {
        await client.query(
          `INSERT INTO practitioner_consents (practitioner_id, consent_type, policy_version, accepted, ip_hash, user_agent)
           VALUES ($1, $2, $3, TRUE, $4, $5)`,
          [accountId, consentType, policyVersion, meta.ipHash || null, meta.userAgent || null],
        );
      }

      await client.query(
        `INSERT INTO verification_reviews (practitioner_id, decision, internal_notes)
         VALUES ($1, 'queued', $2)`,
        [accountId, `Queued for ${clean.practice.statutoryGroup} Primary Source Verification.`],
      );

      await client.query(
        `UPDATE accounts SET status = 'provisional', last_login_at = now() WHERE id = $1`,
        [accountId],
      );

      tokens = await createAuthSession(client, {
        accountId,
        role: 'practitioner',
        status: 'provisional',
        provisionalCode: codes.provisionalCode,
        meta,
      });

      await writeAudit(client, {
        actorId: accountId,
        actorRole: 'practitioner',
        action: 'PRACTITIONER_APPLICATION_SUBMITTED',
        targetType: 'practitioner_profile',
        targetId: accountId,
        metadata: {
          applicationCode: codes.applicationCode,
          provisionalCode: codes.provisionalCode,
          statutoryGroup: clean.practice.statutoryGroup,
          emailVerified: Boolean(acc.email_verified_at),
          pendingProcessingDocuments,
        },
        meta,
      });

      await client.query('COMMIT');

      const submittedAtIso = new Date().toISOString();
      receipt = {
        applicationId: codes.applicationCode,
        provisionalWorkspaceId: codes.provisionalCode,
        temporaryLoginId: codes.provisionalCode,
        status: 'PROVISIONAL_PENDING_AUDIT',
        verificationStage: 'submitted',
        submittedAtIso,
        estimatedSlaHours: '24–48 business hours',
        statutoryLookupQueue: clean.practice.statutoryGroup,
        practitionerTier: clean.practice.practitionerTier,
        tierLabel: getTierMeta(clean.practice.practitionerTier).label,
        serviceModes: clean.practice.serviceModes,
        emailVerified: Boolean(acc.email_verified_at),
        phoneVerified: Boolean(acc.phone_verified_at),
        capabilities: capabilitiesForStage('submitted'),
        pendingProcessingDocuments,
        loginHint: `Sign in anytime using Temporary Login ID "${codes.provisionalCode}", your verified email, or mobile number with your password (set one under Settings or Forgot Password) or OTP.`,
      };

      folderName = buildPractitionerFolderName(finalLegalName, accountId);
      notifyEmail = acc.email;
      notifyName = finalLegalName;
      folderSummaryPayload = {
        applicationId: codes.applicationCode,
        provisionalCode: codes.provisionalCode,
        submittedAtIso,
        fullLegalName: finalLegalName,
        maskedPhone: acc.phone_e164 ? maskPhone(acc.phone_e164) : null,
        maskedEmail: acc.email ? maskEmail(acc.email) : null,
        category: clean.practice.category,
        qualification: clean.practice.qualification,
        university: clean.practice.university,
        degreeMode: clean.practice.degreeMode,
        statutoryGroup: clean.practice.statutoryGroup,
        licenseNumber: clean.practice.licenseNo,
        stateMedicalCouncil: clean.practice.stateMedicalCouncil,
        documents: docsRes.rows.map((d) => ({
          kind: d.doc_kind,
          address: d.storage_object_key,
          sha256: d.sha256_checksum,
        })),
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err.statusCode) throw err;
      if (err.code === '23505') {
        throw httpError(409, 'DUPLICATE_CREDENTIAL', 'A unique credential or license number is already registered.');
      }
      throw err;
    } finally {
      client.release();
    }

    // Best-effort folder summary manifest (local vault / R2 bucket) & email confirmation
    if (typeof storage.writeFolderSummary === 'function') {
      await storage.writeFolderSummary({ folderName, summary: folderSummaryPayload }).catch(() => {});
    }
    if (typeof otpDelivery.sendApplicationSubmittedEmail === 'function') {
      await otpDelivery
        .sendApplicationSubmittedEmail({
          email: notifyEmail,
          fullLegalName: notifyName,
          applicationCode: receipt.applicationId,
          provisionalCode: receipt.provisionalWorkspaceId,
        })
        .catch(() => {});
    }

    return { receipt, tokens };
  }

  // --------------------------------------------------------------------------
  // 7. STATUS TRACKER & AUTHENTICATED PROFILE (`GET /me`, `GET /status`)
  // --------------------------------------------------------------------------
  async function getMe(accountId) {
    const res = await pool.query(
      `SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status,
              a.password_hash, a.auth_provider,
              a.phone_verified_at, a.email_verified_at, a.last_login_at, a.created_at,
              p.application_code, p.provisional_code, p.full_legal_name, p.public_alias,
              p.dob, p.gender, p.base_state, p.base_city, p.linkedin_url,
              p.is_student_intern, p.category, p.custom_category,
              p.languages, p.focus_areas, p.therapeutic_approaches,
              p.consultation_mode, p.practitioner_tier, p.service_modes, p.at_home_surcharge_inr,
              p.session_fee_inr, p.opt_in_talk_now, p.short_bio,
              p.payout_upi_encrypted, p.payout_verified,
              p.verification_stage, p.is_publicly_listed, p.availability_mode,
              p.submitted_at, p.verified_at
       FROM accounts a
       JOIN practitioner_profiles p ON p.account_id = a.id
       WHERE a.id = $1`,
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner profile not found.');
    const r = res.rows[0];

    const [credRes, addrRes, docRes, revRes] = await Promise.all([
      pool.query('SELECT * FROM practitioner_credentials WHERE practitioner_id = $1', [accountId]),
      pool.query('SELECT * FROM practitioner_addresses WHERE practitioner_id = $1', [accountId]),
      pool.query(
        `SELECT id, doc_kind, storage_provider, storage_bucket, storage_object_key,
                original_filename, mime_type, size_bytes, sha256_checksum,
                processing_status, processing_error, review_status, rejection_note,
                uploaded_at, processed_at
         FROM practitioner_documents
         WHERE practitioner_id = $1 AND deleted_at IS NULL
         ORDER BY uploaded_at DESC`,
        [accountId],
      ),
      pool.query(
        `SELECT id, decision, applicant_feedback, created_at
         FROM verification_reviews
         WHERE practitioner_id = $1
         ORDER BY created_at DESC
         LIMIT 20`,
        [accountId],
      ),
    ]);

    const cred = credRes.rows[0] || null;
    const addresses = {};
    for (const a of addrRes.rows) {
      const plainLine1 = a.line1_encrypted ? unsealField(a.line1_encrypted, config) : null;
      addresses[a.address_kind] = {
        practiceSetting: a.practice_setting,
        clinicName: a.clinic_name,
        line1: a.address_kind === 'residential_kyc' ? maskAddressLine(plainLine1) : plainLine1,
        city: a.city,
        state: a.state,
        pincode: a.pincode,
        isPublic: a.is_public,
      };
    }

    const plainUpi = r.payout_upi_encrypted ? unsealField(r.payout_upi_encrypted, config) : null;

    return {
      accountId: r.id,
      role: r.primary_role,
      accountStatus: r.status,
      hasPassword: Boolean(r.password_hash),
      authProvider: r.auth_provider || 'otp_only',
      temporaryLoginId: r.provisional_code,
      provisionalWorkspaceId: r.provisional_code,
      applicationId: r.application_code,
      verificationStage: r.verification_stage,
      isPubliclyListed: r.is_publicly_listed,
      availabilityMode: r.availability_mode,
      contact: {
        maskedEmail: maskEmail(r.email),
        maskedPhone: maskPhone(r.phone_e164),
        emailVerified: Boolean(r.email_verified_at),
        phoneVerified: Boolean(r.phone_verified_at),
      },
      profile: {
        fullLegalName: r.full_legal_name,
        publicAlias: r.public_alias,
        dob: r.dob instanceof Date ? r.dob.toISOString().slice(0, 10) : r.dob,
        gender: r.gender,
        state: r.base_state,
        city: r.base_city,
        linkedinUrl: r.linkedin_url,
        isStudentIntern: r.is_student_intern,
        category: r.category,
        customCategory: r.custom_category,
        languages: r.languages,
        focusAreas: r.focus_areas,
        therapeuticApproaches: r.therapeutic_approaches,
        consultationMode: r.consultation_mode,
        practitionerTier: r.practitioner_tier || 'psychologist',
        tierLabel: getTierMeta(r.practitioner_tier || 'psychologist').label,
        isPremiumEligible: (r.practitioner_tier || 'psychologist') === 'psychologist_gold',
        serviceModes: normalizeClientServiceModes({
          serviceModes: r.service_modes,
          consultationMode: r.consultation_mode,
          tier: r.practitioner_tier || 'psychologist',
        }),
        atHomeSurchargeInr: r.at_home_surcharge_inr ?? DEFAULT_AT_HOME_SURCHARGE_INR,
        sessionFeeInr: r.session_fee_inr,
        optInTalkNow: r.opt_in_talk_now,
        shortBio: r.short_bio,
        maskedPayoutUpi: maskUpi(plainUpi),
        payoutVerified: r.payout_verified,
        submittedAt: r.submitted_at,
        verifiedAt: r.verified_at,
      },
      credentials: cred
        ? {
            statutoryGroup: cred.statutory_group,
            highestQualification: cred.highest_qualification,
            customQualification: cred.custom_qualification,
            universityName: cred.university_name,
            qualifyingYear: cred.qualifying_year,
            degreeMode: cred.degree_mode,
            experienceYears: cred.experience_years,
            licenseNumber: cred.license_number,
            stateMedicalCouncil: cred.state_medical_council,
            licenseRegisteredYear: cred.license_registered_year,
            licenseValidUntilYear: cred.license_valid_until_year,
            supervisorName: cred.supervisor_name,
            supervisorCredential: cred.supervisor_credential,
            associationMembership: cred.association_membership,
            hasIndemnityInsurance: cred.has_indemnity_insurance,
            psvStatus: cred.psv_status,
            psvCheckedAt: cred.psv_checked_at,
          }
        : null,
      addresses,
      documents: docRes.rows.map(formatDocRow),
      reviews: revRes.rows,
      capabilities: capabilitiesForStage(r.verification_stage),
    };
  }

  async function updateAvailability(accountId, body = {}, meta = {}) {
    const allowed = new Set(['offline', 'available', 'scheduled_only', 'paused', 'full']);
    const mode = String(body?.availabilityMode || '').trim().toLowerCase();
    if (!allowed.has(mode)) {
      throw httpError(
        400,
        'VALIDATION_ERROR',
        'availabilityMode must be one of: offline, scheduled_only, available, paused, full.',
      );
    }

    const res = await pool.query(
      `SELECT a.status, p.verification_stage
       FROM accounts a
       JOIN practitioner_profiles p ON p.account_id = a.id
       WHERE a.id = $1`,
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner profile not found.');
    const row = res.rows[0];
    const isVerified = row.verification_stage === 'verified' && row.status === 'active';

    if (mode === 'available' && !isVerified) {
      throw httpError(
        403,
        'VERIFICATION_REQUIRED',
        'Live walk-in availability unlocks only after your clinical credentials are verified.',
      );
    }

    await pool.query(
      'UPDATE practitioner_profiles SET availability_mode = $2 WHERE account_id = $1',
      [accountId, mode],
    );
    await writeAudit(pool, {
      actorId: accountId,
      actorRole: 'practitioner',
      action: 'PRACTITIONER_AVAILABILITY_UPDATED',
      targetType: 'practitioner_profile',
      targetId: accountId,
      metadata: { availabilityMode: mode },
      meta,
    });
    return { availabilityMode: mode };
  }

  async function getApplicationStatus(accountId) {
    const me = await getMe(accountId);
    const statutoryGroup = me.credentials?.statutoryGroup || null;
    const reqDocs = statutoryGroup ? requiredDocumentsFor(statutoryGroup) : ['govt_id', 'degree', 'signature'];
    const storedKinds = new Set(me.documents.filter((d) => d.processingStatus === 'stored').map((d) => d.kind));
    const missingRequiredDocs = reqDocs.filter((k) => !storedKinds.has(k));

    return {
      applicationId: me.applicationId,
      temporaryLoginId: me.temporaryLoginId,
      verificationStage: me.verificationStage,
      accountStatus: me.accountStatus,
      phoneVerified: me.contact.phoneVerified,
      emailVerified: me.contact.emailVerified,
      missingRequiredDocs,
      documents: me.documents.map((d) => ({
        id: d.id,
        kind: d.kind,
        processingStatus: d.processingStatus,
        processingError: d.processingError,
        reviewStatus: d.reviewStatus,
        storageProvider: d.storageProvider,
        storageAddress: d.storageAddress,
      })),
      reviews: me.reviews,
      capabilities: me.capabilities,
    };
  }

  // --------------------------------------------------------------------------
  // 8. DPDP ACT 2023 — WITHDRAW APPLICATION & WIPE LOCAL VAULT FOLDER
  // --------------------------------------------------------------------------
  async function withdrawApplication(actor, meta = {}) {
    const res = await pool.query(
      'SELECT full_legal_name, verification_stage FROM practitioner_profiles WHERE account_id = $1',
      [actor.accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Account not found.');
    const folderName = buildPractitionerFolderName(res.rows[0].full_legal_name, actor.accountId);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'UPDATE practitioner_documents SET deleted_at = now() WHERE practitioner_id = $1 AND deleted_at IS NULL',
        [actor.accountId],
      );
      await client.query(
        `UPDATE practitioner_profiles
         SET is_publicly_listed = FALSE, availability_mode = 'offline'
         WHERE account_id = $1`,
        [actor.accountId],
      );
      await client.query(
        `UPDATE accounts SET status = 'deactivated' WHERE id = $1`,
        [actor.accountId],
      );
      await client.query(
        `UPDATE auth_sessions
         SET revoked_at = now(), revoke_reason = 'application_withdrawn'
         WHERE account_id = $1 AND revoked_at IS NULL`,
        [actor.accountId],
      );
      await writeAudit(client, {
        actorId: actor.accountId,
        actorRole: actor.role,
        action: 'APPLICATION_WITHDRAWN_DPDP',
        targetType: 'account',
        targetId: actor.accountId,
        meta,
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    await storage.deletePractitionerFolder(folderName).catch(() => {});
    await revokeJti(kv, actor.jti, actor.exp).catch(() => {});
    return { withdrawn: true, filesRemoved: true };
  }

  // --------------------------------------------------------------------------
  // 9. SIGN-IN VIA PASSWORD (DEFAULT) OR OTP + REDIS FORGOT/SET PASSWORD
  // --------------------------------------------------------------------------
  async function findAccountByLoginIdentifier(parsed) {
    let query;
    if (parsed.kind === 'provisional_code') {
      query = `
        SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status,
               a.password_hash, a.auth_provider,
               p.full_legal_name, p.provisional_code, p.verification_stage
        FROM practitioner_profiles p
        JOIN accounts a ON a.id = p.account_id
        WHERE p.provisional_code = $1
        LIMIT 1`;
    } else if (parsed.kind === 'email') {
      query = `
        SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status,
               a.password_hash, a.auth_provider,
               p.full_legal_name, p.provisional_code, p.verification_stage
        FROM accounts a
        JOIN practitioner_profiles p ON p.account_id = a.id
        WHERE a.email = $1
        LIMIT 1`;
    } else {
      query = `
        SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status,
               a.password_hash, a.auth_provider,
               p.full_legal_name, p.provisional_code, p.verification_stage
        FROM accounts a
        JOIN practitioner_profiles p ON p.account_id = a.id
        WHERE a.phone_e164 = $1
        LIMIT 1`;
    }
    const res = await pool.query(query, [parsed.value]);
    const row = res.rows[0] || null;
    if (row && row.primary_role !== 'practitioner') return null;
    return row;
  }

  async function recordPasswordFailure(subject) {
    if (!kv || kv.isOpen === false) return;
    const fKey = passwordLoginFailKey(subject);
    const lKey = passwordLoginLockKey(subject);
    const fails = await kv.incr(fKey);
    if (fails === 1) {
      await kv.expire(fKey, PASSWORD_LOGIN_LOCK_SEC);
    }
    if (fails >= PASSWORD_LOGIN_MAX_FAILS) {
      await kv.set(lKey, '1', { EX: PASSWORD_LOGIN_LOCK_SEC });
      await kv.del(fKey);
    }
  }

  async function clearPasswordFailures(subject) {
    if (!kv || kv.isOpen === false) return;
    await kv.del(passwordLoginFailKey(subject)).catch(() => {});
    await kv.del(passwordLoginLockKey(subject)).catch(() => {});
  }

  async function loginWithPassword(body, meta = {}) {
    const { parsed, password } = validatePasswordLoginBody(body);
    const acc = await findAccountByLoginIdentifier(parsed);
    const lockSubject = acc ? acc.id : `id:${parsed.value.toLowerCase()}`;

    if (kv && kv.isOpen !== false) {
      const locked = await kv.get(passwordLoginLockKey(lockSubject));
      if (locked) {
        throw httpError(
          429,
          'PASSWORD_LOGIN_LOCKED',
          'Too many failed password attempts. Try again in 15 minutes, or use OTP / Forgot password.',
          { retryAfterSec: PASSWORD_LOGIN_LOCK_SEC },
        );
      }
    }

    if (!acc) {
      await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
      await recordPasswordFailure(lockSubject);
      throw httpError(401, 'INVALID_CREDENTIALS', 'Invalid identifier or password.');
    }

    if (acc.status === 'pending') {
      throw httpError(
        400,
        'APPLICATION_NOT_SUBMITTED',
        'Your registration draft is not submitted yet. Continue onboarding via Step 1 with the same email and phone.',
      );
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}. Contact support@psycbridge.in.`);
    }

    if (!acc.password_hash) {
      await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
      throw httpError(
        401,
        'PASSWORD_NOT_SET',
        'No password is set for this account yet. Click "Forgot password?" to set one after OTP verification, or sign in using OTP.',
      );
    }

    const passwordOk = await bcrypt.compare(password, acc.password_hash);
    if (!passwordOk) {
      await recordPasswordFailure(lockSubject);
      await writeAudit(pool, {
        actorId: acc.id,
        actorRole: acc.primary_role,
        action: 'PRACTITIONER_LOGIN_PASSWORD_FAILED',
        targetType: 'account',
        targetId: acc.id,
        metadata: { identifierKind: parsed.kind },
        meta,
      });
      throw httpError(401, 'INVALID_CREDENTIALS', 'Invalid identifier or password.');
    }

    await clearPasswordFailures(lockSubject);
    await pool.query('UPDATE accounts SET last_login_at = now() WHERE id = $1', [acc.id]);
    const tokens = await createAuthSession(pool, {
      accountId: acc.id,
      role: acc.primary_role,
      status: acc.status,
      provisionalCode: acc.provisional_code,
      meta,
    });
    await writeAudit(pool, {
      actorId: acc.id,
      actorRole: acc.primary_role,
      action: 'PRACTITIONER_LOGIN_PASSWORD',
      targetType: 'account',
      targetId: acc.id,
      metadata: { identifierKind: parsed.kind },
      meta,
    });

    return {
      user: {
        accountId: acc.id,
        role: acc.primary_role,
        fullLegalName: acc.full_legal_name,
        accountStatus: acc.status,
        hasPassword: true,
        temporaryLoginId: acc.provisional_code,
        provisionalWorkspaceId: acc.provisional_code,
        verificationStage: acc.verification_stage,
        capabilities: capabilitiesForStage(acc.verification_stage),
      },
      tokens,
    };
  }

  async function sendForgotPasswordOtp(body, meta = {}) {
    ensureKvReady(kv);
    const parsed = validateLoginIdentifier(body);
    const acc = await findAccountByLoginIdentifier(parsed);
    if (!acc) {
      throw httpError(404, 'ACCOUNT_NOT_FOUND', 'No practitioner account matched that identifier.');
    }
    if (acc.status === 'pending') {
      throw httpError(
        400,
        'APPLICATION_NOT_SUBMITTED',
        'Your registration draft is not submitted yet. Continue onboarding via Step 1 with the same email and phone.',
      );
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}. Contact support@psycbridge.in.`);
    }

    const channel = parsed.preferredChannel || (acc.email ? 'email' : 'phone');
    const target = channel === 'phone' ? acc.phone_e164 : acc.email;
    if (!target) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} is registered on this account.`);
    }

    const delivery = await issueOtp({
      purpose: 'password_reset',
      channel,
      target,
      accountId: acc.id,
      recipientName: acc.full_legal_name,
      meta,
      requireRedis: true,
    });

    await writeAudit(pool, {
      actorId: acc.id,
      actorRole: acc.primary_role,
      action: 'PRACTITIONER_PASSWORD_OTP_SENT',
      targetType: 'account',
      targetId: acc.id,
      metadata: { identifierKind: parsed.kind, channel, hadPassword: Boolean(acc.password_hash) },
      meta,
    });

    return {
      ...delivery,
      temporaryLoginId: acc.provisional_code,
      verificationStage: acc.verification_stage,
      hasPassword: Boolean(acc.password_hash),
    };
  }

  async function verifyForgotPasswordOtp(body, meta = {}) {
    ensureKvReady(kv);
    const parsed = validateLoginIdentifier(body);
    const code = validateOtpCode(body?.code ?? body?.otp);
    const acc = await findAccountByLoginIdentifier(parsed);
    if (!acc) {
      throw httpError(401, 'INVALID_OTP', 'Invalid identifier or OTP code.');
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}.`);
    }

    const channel = parsed.preferredChannel || (acc.email ? 'email' : 'phone');
    const target = channel === 'phone' ? acc.phone_e164 : acc.email;
    if (!target) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} is registered on this account.`);
    }

    await assertAndConsumeOtp({
      purpose: 'password_reset',
      target,
      accountId: acc.id,
      code,
      requireRedis: true,
    });

    const resetToken = generateOpaqueToken(32);
    const ticketKey = passwordResetTicketKey(resetToken);
    await kv.hSet(ticketKey, {
      accountId: String(acc.id),
      channel,
      identifierKind: parsed.kind,
      hadPassword: acc.password_hash ? '1' : '0',
      expiresAt: String(Date.now() + PASSWORD_RESET_TICKET_TTL_SEC * 1000),
    });
    await kv.expire(ticketKey, PASSWORD_RESET_TICKET_TTL_SEC);

    await writeAudit(pool, {
      actorId: acc.id,
      actorRole: acc.primary_role,
      action: 'PRACTITIONER_PASSWORD_OTP_VERIFIED',
      targetType: 'account',
      targetId: acc.id,
      metadata: { identifierKind: parsed.kind, channel, hadPassword: Boolean(acc.password_hash) },
      meta,
    });

    return {
      verified: true,
      resetToken,
      expiresInSec: PASSWORD_RESET_TICKET_TTL_SEC,
      hasPassword: Boolean(acc.password_hash),
      channel,
      maskedTarget: channel === 'phone' ? maskPhone(target) : maskEmail(target),
    };
  }

  async function completeForgotPassword(body, meta = {}) {
    ensureKvReady(kv);
    const input = validateForgotPasswordCompleteBody(body);

    let acc = null;
    if (input.mode === 'ticket') {
      const ticketKey = passwordResetTicketKey(input.resetToken);
      const ticket = await kv.hGetAll(ticketKey);
      if (!ticket || !ticket.accountId || !ticket.expiresAt || Date.now() > Number(ticket.expiresAt)) {
        await kv.del(ticketKey).catch(() => {});
        throw httpError(
          401,
          'INVALID_RESET_TOKEN',
          'OTP verification has expired or was already used. Request a fresh OTP and try again.',
        );
      }
      // Single-use consumption prevents token replay
      await kv.del(ticketKey);

      const res = await pool.query(
        `SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status,
                a.password_hash, a.auth_provider,
                p.full_legal_name, p.provisional_code, p.verification_stage
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1`,
        [ticket.accountId],
      );
      acc = res.rows[0] || null;
    } else {
      acc = await findAccountByLoginIdentifier(input.parsed);
      if (!acc) {
        throw httpError(401, 'INVALID_OTP', 'Invalid identifier or OTP code.');
      }
      if (!['provisional', 'active'].includes(acc.status)) {
        throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}.`);
      }
      const channel = input.parsed.preferredChannel || (acc.email ? 'email' : 'phone');
      const target = channel === 'phone' ? acc.phone_e164 : acc.email;
      if (!target) {
        throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} is registered on this account.`);
      }
      await assertAndConsumeOtp({
        purpose: 'password_reset',
        target,
        accountId: acc.id,
        code: input.code,
        requireRedis: true,
      });
    }

    if (!acc || acc.primary_role !== 'practitioner') {
      throw httpError(404, 'ACCOUNT_NOT_FOUND', 'Practitioner account not found.');
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}. Contact support@psycbridge.in.`);
    }

    const hadPassword = Boolean(acc.password_hash);
    const passwordHash = await bcrypt.hash(input.newPassword, BCRYPT_SALT_ROUNDS);

    const client = await pool.connect();
    let tokens;
    try {
      await client.query('BEGIN');
      await client.query(
        `UPDATE accounts
         SET password_hash = $2,
             auth_provider = 'password',
             last_login_at = now()
         WHERE id = $1`,
        [acc.id, passwordHash],
      );
      await client.query(
        `UPDATE auth_sessions
         SET revoked_at = now(), revoke_reason = 'password_reset'
         WHERE account_id = $1 AND revoked_at IS NULL`,
        [acc.id],
      );
      tokens = await createAuthSession(client, {
        accountId: acc.id,
        role: acc.primary_role,
        status: acc.status,
        provisionalCode: acc.provisional_code,
        meta,
      });
      await writeAudit(client, {
        actorId: acc.id,
        actorRole: acc.primary_role,
        action: hadPassword ? 'PRACTITIONER_PASSWORD_RESET_OTP' : 'PRACTITIONER_PASSWORD_SET_OTP',
        targetType: 'account',
        targetId: acc.id,
        metadata: { hadPassword, mode: input.mode },
        meta,
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    await clearPasswordFailures(acc.id);

    return {
      passwordSet: true,
      hadPassword,
      user: {
        accountId: acc.id,
        role: acc.primary_role,
        fullLegalName: acc.full_legal_name,
        accountStatus: acc.status,
        hasPassword: true,
        temporaryLoginId: acc.provisional_code,
        provisionalWorkspaceId: acc.provisional_code,
        verificationStage: acc.verification_stage,
        capabilities: capabilitiesForStage(acc.verification_stage),
      },
      tokens,
    };
  }

  async function setMyPassword(actor, body, meta = {}) {
    const { currentPassword, newPassword } = validateSetPasswordBody(body);

    const accRes = await pool.query(
      `SELECT id, primary_role, status, password_hash
       FROM accounts
       WHERE id = $1`,
      [actor.accountId],
    );
    if (accRes.rowCount === 0) {
      throw httpError(404, 'ACCOUNT_NOT_FOUND', 'Practitioner account not found.');
    }
    const acc = accRes.rows[0];
    if (acc.primary_role !== 'practitioner') {
      throw httpError(403, 'FORBIDDEN', 'Only practitioner accounts may use this endpoint.');
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}.`);
    }

    const hadPassword = Boolean(acc.password_hash);
    if (hadPassword) {
      if (!currentPassword) {
        throw httpError(400, 'CURRENT_PASSWORD_REQUIRED', 'Enter your current password to change it.', {
          fields: { currentPassword: 'Current password is required.' },
        });
      }
      const ok = await bcrypt.compare(currentPassword, acc.password_hash);
      if (!ok) {
        throw httpError(401, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect.', {
          fields: { currentPassword: 'Current password is incorrect.' },
        });
      }
      if (currentPassword === newPassword) {
        throw httpError(400, 'VALIDATION_ERROR', 'New password must be different from your current password.', {
          fields: { newPassword: 'Choose a new password different from the current one.' },
        });
      }
    }

    const passwordHash = await bcrypt.hash(newPassword, BCRYPT_SALT_ROUNDS);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `UPDATE accounts
         SET password_hash = $2,
             auth_provider = 'password'
         WHERE id = $1`,
        [actor.accountId, passwordHash],
      );
      if (hadPassword && actor.jti) {
        await client.query(
          `UPDATE auth_sessions
           SET revoked_at = now(), revoke_reason = 'password_changed'
           WHERE account_id = $1 AND access_jti <> $2 AND revoked_at IS NULL`,
          [actor.accountId, actor.jti],
        );
      }
      await writeAudit(client, {
        actorId: actor.accountId,
        actorRole: acc.primary_role,
        action: hadPassword ? 'PRACTITIONER_PASSWORD_CHANGED' : 'PRACTITIONER_PASSWORD_SET',
        targetType: 'account',
        targetId: actor.accountId,
        metadata: { hadPassword },
        meta,
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    await clearPasswordFailures(actor.accountId);

    return {
      passwordSet: true,
      hadPassword,
      hasPassword: true,
      message: hadPassword
        ? 'Password updated successfully.'
        : 'Password set successfully. You can now sign in with your password or OTP.',
    };
  }

  async function sendLoginOtp(body) {
    const parsed = validateLoginIdentifier(body);
    const acc = await findAccountByLoginIdentifier(parsed);
    if (!acc) {
      throw httpError(404, 'ACCOUNT_NOT_FOUND', 'No practitioner account matched that identifier.');
    }
    if (acc.status === 'pending') {
      throw httpError(400, 'APPLICATION_NOT_SUBMITTED', 'Your registration draft is not submitted yet. Continue onboarding via Step 1 with the same email and phone.');
    }
    if (acc.status === 'suspended' || acc.status === 'deactivated') {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}. Contact support@psycbridge.in.`);
    }

    const channel = parsed.preferredChannel || (acc.email ? 'email' : 'phone');
    const target = channel === 'phone' ? acc.phone_e164 : acc.email;
    if (!target) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', `No ${channel} is registered on this account.`);
    }

    const delivery = await issueOtp({
      purpose: 'login',
      channel,
      target,
      accountId: acc.id,
      recipientName: acc.full_legal_name,
    });

    return {
      ...delivery,
      temporaryLoginId: acc.provisional_code,
      verificationStage: acc.verification_stage,
    };
  }

  async function verifyLoginOtp(body, meta = {}) {
    const parsed = validateLoginIdentifier(body);
    const code = validateOtpCode(body?.code ?? body?.otp);
    const acc = await findAccountByLoginIdentifier(parsed);
    if (!acc) {
      throw httpError(401, 'INVALID_CREDENTIALS', 'Invalid identifier or OTP code.');
    }
    if (!['provisional', 'active'].includes(acc.status)) {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Account is ${acc.status}.`);
    }

    const channel = parsed.preferredChannel || (acc.email ? 'email' : 'phone');
    const target = channel === 'phone' ? acc.phone_e164 : acc.email;
    await assertAndConsumeOtp({ purpose: 'login', target, accountId: acc.id, code });

    await pool.query('UPDATE accounts SET last_login_at = now() WHERE id = $1', [acc.id]);
    const tokens = await createAuthSession(pool, {
      accountId: acc.id,
      role: acc.primary_role,
      status: acc.status,
      provisionalCode: acc.provisional_code,
      meta,
    });
    await writeAudit(pool, {
      actorId: acc.id,
      actorRole: acc.primary_role,
      action: 'PRACTITIONER_LOGIN_OTP',
      targetType: 'account',
      targetId: acc.id,
      metadata: { identifierKind: parsed.kind, channel },
      meta,
    });

    return {
      user: {
        accountId: acc.id,
        role: acc.primary_role,
        fullLegalName: acc.full_legal_name,
        accountStatus: acc.status,
        hasPassword: Boolean(acc.password_hash),
        temporaryLoginId: acc.provisional_code,
        provisionalWorkspaceId: acc.provisional_code,
        verificationStage: acc.verification_stage,
        capabilities: capabilitiesForStage(acc.verification_stage),
      },
      tokens,
    };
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
                a.primary_role, a.status, p.provisional_code
         FROM auth_sessions s
         JOIN accounts a ON a.id = s.account_id
         LEFT JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE s.refresh_token_sha256 = $1
         FOR UPDATE OF s, a`,
        [tokenHash],
      );
      if (res.rowCount === 0) {
        throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Invalid refresh token.');
      }
      const sess = res.rows[0];

      // VibeSec: refresh token replay detected -> revoke entire token family!
      if (sess.revoked_at) {
        await client.query(
          `UPDATE auth_sessions
           SET revoked_at = COALESCE(revoked_at, now()), revoke_reason = 'reuse_detected'
           WHERE token_family_id = $1`,
          [sess.token_family_id],
        );
        await writeAudit(client, {
          actorId: sess.account_id,
          actorRole: sess.primary_role,
          action: 'SECURITY_REFRESH_REUSE_DETECTED',
          targetType: 'auth_session',
          targetId: sess.id,
          meta,
        });
        await client.query('COMMIT');
        throw httpError(401, 'SESSION_REVOKED', 'Session invalidated due to token reuse. Sign in again.');
      }

      if (new Date(sess.expires_at).getTime() <= Date.now() || !['provisional', 'active'].includes(sess.status)) {
        throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Session expired or inactive.');
      }

      await client.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'rotated' WHERE id = $1`,
        [sess.id],
      );

      const tokens = await createAuthSession(client, {
        accountId: sess.account_id,
        role: sess.primary_role,
        status: sess.status,
        provisionalCode: sess.provisional_code,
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
    ensureKvReady(kv);
    await revokeJti(kv, actor.jti, actor.exp);

    if (allDevices) {
      await pool.query(
        `UPDATE auth_sessions
         SET revoked_at = now(), revoke_reason = 'logout_all'
         WHERE account_id = $1 AND revoked_at IS NULL`,
        [actor.accountId],
      );
    } else if (rawRefreshToken) {
      await pool.query(
        `UPDATE auth_sessions
         SET revoked_at = now(), revoke_reason = 'logout'
         WHERE refresh_token_sha256 = $1 AND account_id = $2`,
        [sha256Hex(rawRefreshToken), actor.accountId],
      );
    } else if (actor.jti) {
      await pool.query(
        `UPDATE auth_sessions
         SET revoked_at = now(), revoke_reason = 'logout'
         WHERE access_jti = $1 AND account_id = $2`,
        [actor.jti, actor.accountId],
      );
    }
    return { loggedOut: true };
  }

  return {
    upsertPersonalDraft,
    sendRegistrationOtp,
    verifyRegistrationOtp,
    verifyEmailByLinkToken,
    getDraft,
    precheckLicense,
    uploadDocument,
    deleteDocument,
    downloadDocument,
    submitApplication,
    getMe,
    updateAvailability,
    getApplicationStatus,
    withdrawApplication,
    sendLoginOtp,
    verifyLoginOtp,
    loginWithPassword,
    sendForgotPasswordOtp,
    verifyForgotPasswordOtp,
    completeForgotPassword,
    setMyPassword,
    refreshSession,
    logoutSession,
  };
}
