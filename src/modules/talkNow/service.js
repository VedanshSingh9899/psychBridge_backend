// backend/src/modules/talkNow/service.js
// Live Talk Now, Triage, Listener Auth/Presence/Queue & Encrypted Ephemeral Chat Service.
// Backed by canonical PostgreSQL schema (`accounts`, `seeker_devices`, `support_cases`,
// `talk_sessions`, `session_messages`, `listener_profiles`) with AES-256-GCM
// message encryption, 48-hour auto-burn expiry, and strict participant ownership checks.

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import {
  generateNumericOtp,
  hmacSha256Hex,
  maskEmail,
  maskPhone,
  resolveOtpSecret,
  resolvePiiKey,
  sha256Hex,
  timingSafeEqualHex,
} from '../../utils/crypto.js';
import { getTalkAnonymouslyPlan } from '../payments/gateway.js';
import { incrWithWindow } from '../../utils/redisRateLimit.js';
import { revokeJti } from '../professionals/tokens.js';
import { httpError, normalizeEmail, normalizeIndianPhone } from '../professionals/validators.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ADMIN_ROLES = new Set(['coordinator', 'clinical_reviewer', 'super_admin']);

const ALIAS_ADJ = [
  'Quiet', 'Warm', 'Gentle', 'Calm', 'Soft', 'Still', 'Clear', 'Kind', 'Steady', 'Bright',
];
const ALIAS_NOUN = [
  'Pine', 'River', 'Cloud', 'Cedar', 'Willow', 'Breeze', 'Meadow', 'Harbor', 'Lantern', 'Pebble',
];

const SOS_HELPLINES = Object.freeze([
  { name: 'Tele-MANAS (24x7 National Helpline)', phone: '14416' },
  { name: 'KIRAN Mental Health Helpline', phone: '1800-599-0019' },
]);

function randomAlias() {
  const adj = ALIAS_ADJ[crypto.randomInt(0, ALIAS_ADJ.length)];
  const noun = ALIAS_NOUN[crypto.randomInt(0, ALIAS_NOUN.length)];
  const suffix = crypto.randomInt(10, 99);
  return `${adj}${noun}${suffix}`;
}

function isTalkHours(date = new Date()) {
  const istMs = date.getTime() + 5.5 * 60 * 60 * 1000;
  const h = new Date(istMs).getUTCHours();
  return h >= 19 && h < 23;
}

function nextSlotIso(date = new Date()) {
  const istOffsetMs = 5.5 * 60 * 60 * 1000;
  const ist = new Date(date.getTime() + istOffsetMs);
  const slot = new Date(Date.UTC(ist.getUTCFullYear(), ist.getUTCMonth(), ist.getUTCDate(), 19, 0, 0, 0));
  if (slot.getTime() <= ist.getTime()) {
    slot.setUTCDate(slot.getUTCDate() + 1);
  }
  return new Date(slot.getTime() - istOffsetMs).toISOString();
}

function etaFor(position, onlineCount) {
  if (!position || position <= 0) return 0;
  return Math.max(1, Math.ceil((position * 9) / Math.max(1, onlineCount)));
}

function encryptChatBody(plaintext, config = env) {
  const key = resolvePiiKey(config);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ciphertext_b64: encrypted.toString('base64'),
    iv_b64: iv.toString('base64'),
    auth_tag_b64: authTag.toString('base64'),
  };
}

function decryptChatBody({ ciphertext_b64, iv_b64, auth_tag_b64 }, config = env) {
  const key = resolvePiiKey(config);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv_b64, 'base64'));
  decipher.setAuthTag(Buffer.from(auth_tag_b64, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(ciphertext_b64, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

function sanitizeListenerSlug(raw) {
  const cleaned = String(raw || 'listener-1')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '')
    .slice(0, 32);
  return cleaned || 'listener-1';
}

function parseListenerIdentifier(body = {}) {
  const raw = String(body.identifier ?? body.email ?? body.phone ?? '').trim();
  if (!raw) {
    throw httpError(400, 'VALIDATION_ERROR', 'Enter your registered shift email or 10-digit mobile number.');
  }
  if (raw.includes('@')) {
    const email = normalizeEmail(raw);
    if (!email) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.');
    }
    return { channel: 'email', target: email, masked: maskEmail(email) };
  }
  const phoneE164 = normalizeIndianPhone(raw);
  if (!phoneE164) {
    throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid 10-digit Indian mobile number or email address.');
  }
  return { channel: 'phone', target: phoneE164, masked: maskPhone(phoneE164) };
}

function assertSessionAccess(sess, actor, { allowAdmin = false } = {}) {
  if (!actor) {
    throw httpError(401, 'NOT_AUTHENTICATED', 'Authentication is required for this session.');
  }
  if (actor.type === 'talk_seeker') {
    if (actor.caseId !== sess.case_id) {
      throw httpError(403, 'FORBIDDEN', 'You do not have access to this conversation.');
    }
    return 'seeker';
  }
  if (actor.type === 'responder') {
    if (ADMIN_ROLES.has(actor.role)) {
      if (allowAdmin) return 'listener';
      throw httpError(403, 'CHAT_PRIVACY_POLICY', 'Administrators cannot read or post private Talk Now chat messages.');
    }
    if (sess.responder_account_id && actor.accountId === sess.responder_account_id) {
      return 'listener';
    }
    throw httpError(403, 'FORBIDDEN', 'Only the assigned listener or practitioner can access this session.');
  }
  throw httpError(403, 'FORBIDDEN', 'Access denied.');
}

export function createTalkNowService({ pool, kv, otpDelivery = null, config = env }) {
  const deliverySvc = otpDelivery || createOtpDeliveryService(config);
  const queueCap = Number(config.TALK_NOW_QUEUE_CAP) || 50;
  const otpTtlSec = Math.max(120, Number(config.OTP_EXPIRATION) || 600);
  const otpMaxAttempts = Math.max(3, Number(config.OTP_MAX_ATTEMPTS) || 5);
  const otpMaxSendsPerHour = Math.max(1, Number(config.OTP_MAX_SENDS_PER_HOUR) || 5);
  const otpCooldownSec =
    config.NODE_ENV === 'test' ? 0 : Math.max(0, Number(config.OTP_RESEND_COOLDOWN_SEC ?? 30));
  const freeWindowSec =
    config.TALK_NOW_FREE_WINDOW_SEC !== undefined
      ? Number(config.TALK_NOW_FREE_WINDOW_SEC)
      : config.NODE_ENV === 'production'
        ? 24 * 60 * 60
        : 0;

  async function countOnlineResponders() {
    const res = await pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM listener_profiles WHERE is_approved = TRUE AND availability_mode = 'available')
         + (SELECT COUNT(*)::int FROM practitioner_profiles WHERE verification_stage = 'verified' AND availability_mode = 'available')
         AS total`,
    );
    return Number(res.rows[0]?.total || 0);
  }

  async function availabilitySummary() {
    const online = await countOnlineResponders();
    const openNow = isTalkHours();
    return {
      online_count: online,
      hours_open: openNow,
      next_slot: openNow ? undefined : nextSlotIso(),
    };
  }

  // --------------------------------------------------------------------------
  // SERVER-SIDE LISTENER OTP AUTHENTICATION (Redis HMAC-OTP + PostgreSQL role)
  // --------------------------------------------------------------------------
  async function sendListenerOtp(body = {}) {
    const { channel, target, masked } = parseListenerIdentifier(body);
    const displayName = body.displayName ? String(body.displayName).trim().slice(0, 40) : '';

    if (!kv || kv.isOpen === false) {
      throw httpError(503, 'SERVICE_UNAVAILABLE', 'Verification store is temporarily unavailable.');
    }

    const targetHash = sha256Hex(`${channel}:${target}`);
    const otpKey = `pb:listener:otp:${targetHash}`;
    const cdKey = `pb:listener:otp:cd:${targetHash}`;
    const hourKey = `pb:rl:listener:otp:${targetHash}`;

    if (otpCooldownSec > 0) {
      const onCooldown = await kv.get(cdKey);
      if (onCooldown) {
        throw httpError(429, 'OTP_COOLDOWN', `Please wait ${otpCooldownSec} seconds before requesting another code.`, {
          retry_after_sec: otpCooldownSec,
        });
      }
    }

    const { count: sentCount } = await incrWithWindow(kv, hourKey, 3600);
    if (sentCount > otpMaxSendsPerHour) {
      throw httpError(429, 'OTP_HOURLY_LIMIT', 'Maximum OTP requests reached for this contact. Try again in an hour.');
    }

    // Verify existing account role isolation before sending OTP
    const existingAcc = await pool.query(
      channel === 'email'
        ? `SELECT id, primary_role, status FROM accounts WHERE email = $1 LIMIT 1`
        : `SELECT id, primary_role, status FROM accounts WHERE phone_e164 = $1 LIMIT 1`,
      [target],
    );
    if (existingAcc.rowCount > 0) {
      const acc = existingAcc.rows[0];
      if (acc.primary_role !== 'listener') {
        throw httpError(
          403,
          'ROLE_NOT_ALLOWED',
          'This contact belongs to another portal role. Use your dedicated Listener shift email or mobile.',
        );
      }
      if (acc.status !== 'active') {
        throw httpError(403, 'ACCOUNT_INACTIVE', `Listener account is ${acc.status}. Contact operations.`);
      }
    }

    const otp = generateNumericOtp(6);
    const otpHmac = hmacSha256Hex(`${channel}:${target}:${otp}`, resolveOtpSecret(config));

    const delivery = await deliverySvc.sendOtp({
      channel,
      target,
      otp,
      purpose: 'login',
      recipientName: displayName || 'Supervised Listener',
      ttlSec: otpTtlSec,
      portalLabel: 'psycBridge Listener Desk',
    });

    const nowMs = Date.now();
    await kv.set(
      otpKey,
      JSON.stringify({
        channel,
        target,
        otpHmac,
        displayName,
        attempts: 0,
        createdAt: nowMs,
        expiresAt: nowMs + otpTtlSec * 1000,
      }),
      { EX: otpTtlSec },
    );
    if (otpCooldownSec > 0) {
      await kv.set(cdKey, '1', { EX: otpCooldownSec });
    }

    return {
      sent: true,
      channel,
      maskedTarget: delivery.maskedTarget || masked,
      expiresInSec: otpTtlSec,
      deliveryMode: delivery.mode || 'live',
      ...(delivery.devOtp && config.NODE_ENV !== 'production' ? { devOtp: delivery.devOtp } : {}),
    };
  }

  async function verifyListenerOtp(body = {}) {
    const { channel, target, masked } = parseListenerIdentifier(body);
    const code = String(body.code ?? body.otp ?? '').replace(/\D/g, '');
    const displayNameInput = body.displayName ? String(body.displayName).trim().slice(0, 40) : '';

    if (!/^\d{6}$/.test(code)) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter the 6-digit verification code.');
    }
    if (!kv || kv.isOpen === false) {
      throw httpError(503, 'SERVICE_UNAVAILABLE', 'Verification store is temporarily unavailable.');
    }

    const targetHash = sha256Hex(`${channel}:${target}`);
    const otpKey = `pb:listener:otp:${targetHash}`;
    const raw = await kv.get(otpKey);
    if (!raw) {
      throw httpError(401, 'OTP_EXPIRED', 'Verification code expired or was not requested. Send a new code.');
    }

    let rec;
    try {
      rec = JSON.parse(raw);
    } catch {
      await kv.del(otpKey).catch(() => {});
      throw httpError(401, 'OTP_EXPIRED', 'Verification code expired. Please request a new code.');
    }

    if (rec.expiresAt && Date.now() > Number(rec.expiresAt)) {
      await kv.del(otpKey).catch(() => {});
      throw httpError(401, 'OTP_EXPIRED', 'Verification code expired. Please request a new code.');
    }

    const expectedHmac = hmacSha256Hex(`${channel}:${target}:${code}`, resolveOtpSecret(config));
    if (!timingSafeEqualHex(expectedHmac, rec.otpHmac)) {
      const nextAttempts = Number(rec.attempts || 0) + 1;
      if (nextAttempts >= otpMaxAttempts) {
        await kv.del(otpKey).catch(() => {});
        throw httpError(429, 'OTP_LOCKED', 'Too many incorrect attempts. Request a fresh verification code.');
      }
      // Preserve remaining OTP TTL so failed guesses never extend code lifetime
      const expiresAtMs = Number(rec.expiresAt || (Number(rec.createdAt || Date.now()) + otpTtlSec * 1000));
      const remainingSec = Math.max(1, Math.ceil((expiresAtMs - Date.now()) / 1000));
      await kv.set(otpKey, JSON.stringify({ ...rec, attempts: nextAttempts, expiresAt: expiresAtMs }), { EX: remainingSec }).catch(() => {});
      throw httpError(401, 'INVALID_OTP', 'Incorrect verification code.', {
        attemptsRemaining: otpMaxAttempts - nextAttempts,
      });
    }

    // Consume OTP atomically (single-use; prevents concurrent replay)
    const consumed = await kv.del(otpKey);
    if (consumed === 0) {
      throw httpError(401, 'OTP_EXPIRED', 'Verification code expired or was already used. Send a new code.');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const accRes = await client.query(
        channel === 'email'
          ? `SELECT id, primary_role, email, phone_e164, status FROM accounts WHERE email = $1 LIMIT 1 FOR UPDATE`
          : `SELECT id, primary_role, email, phone_e164, status FROM accounts WHERE phone_e164 = $1 LIMIT 1 FOR UPDATE`,
        [target],
      );

      let account = accRes.rows[0] || null;
      if (account) {
        if (account.primary_role !== 'listener') {
          throw httpError(403, 'ROLE_NOT_ALLOWED', 'This contact is registered under a different portal role.');
        }
        if (account.status !== 'active') {
          throw httpError(403, 'ACCOUNT_INACTIVE', `Listener account is ${account.status}.`);
        }
        await client.query(
          channel === 'email'
            ? `UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, now()), last_login_at = now() WHERE id = $1`
            : `UPDATE accounts SET phone_verified_at = COALESCE(phone_verified_at, now()), last_login_at = now() WHERE id = $1`,
          [account.id],
        );
      } else {
        const insAcc = await client.query(
          channel === 'email'
            ? `INSERT INTO accounts (primary_role, email, auth_provider, status, email_verified_at, last_login_at)
               VALUES ('listener', $1, 'otp_only', 'active', now(), now())
               RETURNING id, primary_role, email, phone_e164, status`
            : `INSERT INTO accounts (primary_role, phone_e164, auth_provider, status, phone_verified_at, last_login_at)
               VALUES ('listener', $1, 'otp_only', 'active', now(), now())
               RETURNING id, primary_role, email, phone_e164, status`,
          [target],
        );
        account = insAcc.rows[0];
      }

      const lpRes = await client.query(
        `SELECT account_id, display_alias, availability_mode, is_approved
         FROM listener_profiles
         WHERE account_id = $1
         LIMIT 1`,
        [account.id],
      );

      let profile = lpRes.rows[0] || null;
      if (profile) {
        if (!profile.is_approved) {
          throw httpError(403, 'LISTENER_NOT_APPROVED', 'Your listener shift profile is pending supervisor approval.');
        }
      } else {
        const desired = displayNameInput || rec.displayName || `listener-${target.replace(/\W/g, '').slice(-4)}`;
        const baseAlias = sanitizeListenerSlug(desired);
        const collision = await client.query(
          `SELECT account_id FROM listener_profiles WHERE display_alias = $1 LIMIT 1`,
          [baseAlias],
        );
        const finalAlias =
          collision.rowCount > 0 ? `${baseAlias.slice(0, 26)}-${crypto.randomBytes(2).toString('hex')}` : baseAlias;

        const insLp = await client.query(
          `INSERT INTO listener_profiles (account_id, display_alias, languages, availability_mode, is_approved)
           VALUES ($1, $2, ARRAY['hi', 'en'], 'available', TRUE)
           RETURNING account_id, display_alias, availability_mode, is_approved`,
          [account.id, finalAlias],
        );
        profile = insLp.rows[0];
      }

      await client.query('COMMIT');

      const shiftStats = await getListenerShiftStats(account.id);
      return {
        accountId: account.id,
        listenerId: profile.display_alias,
        displayName: displayNameInput || rec.displayName || profile.display_alias,
        maskedContact: account.email ? maskEmail(account.email) : maskPhone(account.phone_e164) || masked,
        availabilityMode: profile.availability_mode || 'available',
        shiftStats,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err?.code === '23505') {
        throw httpError(409, 'CONCURRENT_SIGNUP_CONFLICT', 'Listener account setup collided with a concurrent request. Please retry.');
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async function getListenerShiftStats(accountId) {
    try {
      const statsRes = await pool.query(
        `SELECT
           COUNT(*)::int AS total_sessions,
           COUNT(*) FILTER (WHERE started_at >= CURRENT_DATE)::int AS sessions_today,
           COALESCE(SUM(COALESCE(duration_sec, 0)), 0)::int AS total_duration_sec
         FROM talk_sessions
         WHERE responder_account_id = $1`,
        [accountId],
      );
      const row = statsRes.rows[0] || {};
      return {
        sessionsToday: Number(row.sessions_today || 0),
        totalSessions: Number(row.total_sessions || 0),
        totalMinutes: Math.round(Number(row.total_duration_sec || 0) / 60),
      };
    } catch {
      return { sessionsToday: 0, totalSessions: 0, totalMinutes: 0 };
    }
  }

  async function getListenerMe(actor) {
    if (!actor?.accountId) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Listener authentication is required.');
    }
    const res = await pool.query(
      `SELECT a.id, a.email, a.phone_e164, a.status,
              l.display_alias, l.availability_mode, l.is_approved
       FROM accounts a
       JOIN listener_profiles l ON l.account_id = a.id
       WHERE a.id = $1 AND a.primary_role = 'listener'
       LIMIT 1`,
      [actor.accountId],
    );
    if (res.rowCount === 0) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Listener session is no longer valid.');
    }
    const r = res.rows[0];
    if (r.status !== 'active' || !r.is_approved) {
      throw httpError(403, 'LISTENER_NOT_APPROVED', 'Listener account is inactive or unapproved.');
    }
    const shiftStats = await getListenerShiftStats(r.id);
    return {
      accountId: r.id,
      listenerId: r.display_alias,
      displayName: actor.displayName || r.display_alias,
      maskedContact: r.email ? maskEmail(r.email) : maskPhone(r.phone_e164) || '',
      availabilityMode: r.availability_mode || 'paused',
      shiftStats,
    };
  }

  async function logoutListener(actor) {
    await revokeJti(kv, actor.jti, actor.exp);
    if (actor?.accountId) {
      await pool
        .query(`UPDATE listener_profiles SET availability_mode = 'paused', updated_at = now() WHERE account_id = $1`, [
          actor.accountId,
        ])
        .catch(() => {});
    }
    if (kv && kv.isOpen !== false && actor?.displayAlias) {
      await kv.del(`pb:presence:listener:${actor.displayAlias}`).catch(() => {});
    }
    return { loggedOut: true };
  }

  // --------------------------------------------------------------------------
  // SEEKER ENTRY, STATUS & TRIAGE
  // --------------------------------------------------------------------------
  async function join(body = {}, { seekerAccountId = null } = {}) {
    const deviceUuid = String(body.device_uuid || '').trim();
    const lang = String(body.lang || 'hi').trim().toLowerCase();
    const nicknameInput = body.nickname ? String(body.nickname).trim().slice(0, 32) : '';
    const genderPref = body.gender_pref && ['any', 'female', 'male', 'nonbinary'].includes(body.gender_pref)
      ? body.gender_pref
      : null;
    const paymentOrderId = body.payment_order_id ? String(body.payment_order_id).trim() : null;

    if (!deviceUuid) {
      throw httpError(400, 'VALIDATION_ERROR', 'device_uuid is required.');
    }
    if (!['hi', 'en'].includes(lang)) {
      throw httpError(400, 'VALIDATION_ERROR', 'lang must be "hi" or "en".');
    }
    if (paymentOrderId && !UUID_RE.test(paymentOrderId)) {
      throw httpError(400, 'VALIDATION_ERROR', 'payment_order_id must be a valid UUID.');
    }

    const fingerprint = sha256Hex(deviceUuid);
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      let signedInAlias = '';
      if (seekerAccountId) {
        const profRes = await client.query(
          `SELECT display_alias FROM seeker_profiles WHERE account_id = $1 LIMIT 1`,
          [seekerAccountId],
        );
        signedInAlias = String(profRes.rows[0]?.display_alias || '').trim().slice(0, 32);
      }

      const devRes = await client.query(
        `SELECT id, current_alias, last_free_session_at, is_blocked
         FROM seeker_devices
         WHERE device_fingerprint_sha256 = $1
         FOR UPDATE`,
        [fingerprint],
      );

      let dev = devRes.rows[0] || null;
      if (dev?.is_blocked) {
        throw httpError(403, 'DEVICE_BLOCKED', 'This device is temporarily restricted from Talk Now.');
      }

      if (!dev) {
        const alias =
          nicknameInput.length >= 2
            ? nicknameInput
            : signedInAlias.length >= 2
              ? signedInAlias
              : randomAlias();
        const insDev = await client.query(
          `INSERT INTO seeker_devices (device_fingerprint_sha256, current_alias, preferred_lang, gender_pref)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (device_fingerprint_sha256) DO UPDATE SET
             current_alias = EXCLUDED.current_alias,
             preferred_lang = EXCLUDED.preferred_lang,
             gender_pref = COALESCE(EXCLUDED.gender_pref, seeker_devices.gender_pref)
           RETURNING id, current_alias, last_free_session_at`,
          [fingerprint, alias, lang, genderPref],
        );
        dev = insDev.rows[0];
      } else {
        const nextAlias =
          nicknameInput.length >= 2
            ? nicknameInput
            : signedInAlias.length >= 2
              ? signedInAlias
              : dev.current_alias;
        await client.query(
          `UPDATE seeker_devices
           SET current_alias = $2, preferred_lang = $3, gender_pref = COALESCE($4, gender_pref)
           WHERE id = $1`,
          [dev.id, nextAlias, lang, genderPref],
        );
        dev.current_alias = nextAlias;
      }

      if (seekerAccountId) {
        await client.query(
          `UPDATE seeker_devices
           SET claimed_account_id = COALESCE(claimed_account_id, $2)
           WHERE id = $1`,
          [dev.id, seekerAccountId],
        );
      }

      // Reuse an existing open queued/in_session case for this device instead of duplicating
      const openCaseRes = await client.query(
        `SELECT id, seeker_alias, status, active_session_id, created_at
         FROM support_cases
         WHERE seeker_device_id = $1 AND status IN ('queued', 'in_session')
         ORDER BY created_at DESC
         LIMIT 1`,
        [dev.id],
      );

      let caseRow = openCaseRes.rows[0] || null;

      // Validate optional captured payment order for paid "Talk Anonymously" pass (strictly single-use)
      let paidPlan = null;
      if (paymentOrderId) {
        const payRes = await client.query(
          `SELECT id, purpose, status, plan_code, seeker_account_id, seeker_device_id, support_case_id
           FROM payment_orders
           WHERE id = $1
           FOR UPDATE`,
          [paymentOrderId],
        );
        if (payRes.rowCount === 0) {
          throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
        }
        const po = payRes.rows[0];
        const ownedBySeeker = Boolean(po.seeker_account_id && seekerAccountId && po.seeker_account_id === seekerAccountId);
        const ownedByDevice = Boolean(po.seeker_device_id && po.seeker_device_id === dev.id);
        if (!ownedBySeeker && !ownedByDevice) {
          throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
        }
        if (po.purpose !== 'talk_anonymously' || po.status !== 'captured') {
          throw httpError(402, 'PAYMENT_REQUIRED', 'Complete Talk Anonymously payment before starting this paid session.');
        }
        // Prevent single-pass reuse across multiple completed/closed cases
        if (po.support_case_id && (!caseRow || po.support_case_id !== caseRow.id)) {
          throw httpError(
            409,
            'PAYMENT_ORDER_ALREADY_USED',
            'This Talk Anonymously pass has already been redeemed for a session.',
          );
        }
        paidPlan = getTalkAnonymouslyPlan(po.plan_code) || {
          id: po.plan_code || 'talk_anon_30m',
          durationMin: 30,
          wrapAtSec: 1500,
          hardCloseAtSec: 1800,
        };
      }

      if (!caseRow) {
        if (!paidPlan && freeWindowSec > 0 && dev.last_free_session_at) {
          const elapsedSec = Math.floor((Date.now() - new Date(dev.last_free_session_at).getTime()) / 1000);
          if (elapsedSec < freeWindowSec) {
            throw httpError(429, 'FREE_LIMIT', 'One free Talk Now session per 24 hours.', {
              retry_after_sec: Math.max(60, freeWindowSec - elapsedSec),
            });
          }
        }

        const qCountRes = await client.query(
          `SELECT COUNT(*)::int AS cnt FROM support_cases WHERE status = 'queued'`,
        );
        if (Number(qCountRes.rows[0]?.cnt || 0) >= queueCap) {
          throw httpError(429, 'QUEUE_FULL', 'Talk Now queue is temporarily full. Please try again shortly.');
        }

        const insCase = await client.query(
          `INSERT INTO support_cases (seeker_device_id, seeker_alias, lang, gender_pref, risk_level, status)
           VALUES ($1, $2, $3, $4, 'low', 'queued')
           RETURNING id, seeker_alias, status, active_session_id, created_at`,
          [dev.id, dev.current_alias, lang, genderPref],
        );
        caseRow = insCase.rows[0];
      }

      if (paymentOrderId && paidPlan && caseRow?.id) {
        await client.query(
          `UPDATE support_cases SET payment_order_id = $2 WHERE id = $1`,
          [caseRow.id, paymentOrderId],
        );
        await client.query(
          `UPDATE payment_orders SET support_case_id = COALESCE(support_case_id, $2) WHERE id = $1`,
          [paymentOrderId, caseRow.id],
        );
      }

      if (seekerAccountId && caseRow?.id) {
        await client.query(
          `UPDATE support_cases
           SET seeker_account_id = COALESCE(seeker_account_id, $2)
           WHERE id = $1`,
          [caseRow.id, seekerAccountId],
        );
      }

      const posRes = await client.query(
        `SELECT COUNT(*)::int AS pos
         FROM support_cases
         WHERE status = 'queued'
           AND risk_level NOT IN ('high', 'critical_sos')
           AND created_at <= $1`,
        [caseRow.created_at],
      );

      await client.query('COMMIT');

      const position = caseRow.status === 'queued' ? Math.max(1, Number(posRes.rows[0]?.pos || 1)) : 0;
      const online = await countOnlineResponders();
      const openNow = isTalkHours();

      return {
        case_id: caseRow.id,
        device_id: dev.id,
        nickname: caseRow.seeker_alias,
        position,
        online_count: online,
        eta_min: etaFor(position, online || 1),
        hours_open: openNow,
        next_slot: openNow ? undefined : nextSlotIso(),
        ...(paidPlan
          ? {
              paid_pass: true,
              payment_order_id: paymentOrderId,
              plan_code: paidPlan.id,
              duration_min: paidPlan.durationMin,
            }
          : {}),
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async function status(caseId) {
    if (!UUID_RE.test(String(caseId || ''))) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }
    const res = await pool.query(
      `SELECT id, seeker_alias, lang, risk_level, status, active_session_id, created_at
       FROM support_cases
       WHERE id = $1`,
      [caseId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }
    const c = res.rows[0];
    let position = 0;
    if (c.status === 'queued' && !['high', 'critical_sos'].includes(c.risk_level)) {
      const posRes = await pool.query(
        `SELECT COUNT(*)::int AS pos
         FROM support_cases
         WHERE status = 'queued'
           AND risk_level NOT IN ('high', 'critical_sos')
           AND created_at <= $1`,
        [c.created_at],
      );
      position = Math.max(1, Number(posRes.rows[0]?.pos || 1));
    }
    const online = await countOnlineResponders();
    const openNow = isTalkHours();

    return {
      case_id: c.id,
      status: c.status,
      position,
      online_count: online,
      eta_min: etaFor(position, online || 1),
      hours_open: openNow,
      next_slot: openNow ? undefined : nextSlotIso(),
      risk: c.risk_level,
      session_id: c.active_session_id || null,
      sos: SOS_HELPLINES,
    };
  }

  async function triage(body = {}) {
    const caseId = String(body.case_id || '').trim();
    const unsafeSelf = String(body.unsafe_self || 'skip').trim().toLowerCase();
    if (!UUID_RE.test(caseId)) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }
    if (!['yes', 'no', 'skip'].includes(unsafeSelf)) {
      throw httpError(400, 'VALIDATION_ERROR', 'unsafe_self must be yes, no, or skip.');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const exists = await client.query(
        `SELECT id, seeker_alias, lang, risk_level, status, active_session_id, created_at
         FROM support_cases
         WHERE id = $1
         FOR UPDATE`,
        [caseId],
      );
      if (exists.rowCount === 0) {
        throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
      }
      const existingCase = exists.rows[0];
      if (['closed', 'post_help'].includes(existingCase.status)) {
        throw httpError(409, 'CASE_CLOSED', 'This Talk Now case has already ended.');
      }

      // Never downgrade an already SOS-routed case back to low risk
      if (existingCase.status === 'sos_routed') {
        await client.query('COMMIT');
        return {
          action: 'sos',
          helplines: SOS_HELPLINES,
          auto_page: true,
        };
      }

      if (unsafeSelf === 'yes') {
        await client.query(
          `UPDATE support_cases
           SET risk_level = 'high', triage_unsafe_self = 'yes', status = 'sos_routed'
           WHERE id = $1`,
          [caseId],
        );
        // Atomically close any active talk_session if SOS escalation occurred mid-session
        if (existingCase.active_session_id) {
          await client.query(
            `UPDATE talk_sessions
             SET ended_at = COALESCE(ended_at, now()),
                 duration_sec = COALESCE(duration_sec, GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - started_at)))::int)),
                 seeker_helped_vote = COALESCE($2, seeker_helped_vote)
             WHERE id = $1`,
            [existingCase.active_session_id, null],
          );
        }
        await client.query('COMMIT');
        return {
          action: 'sos',
          helplines: SOS_HELPLINES,
          auto_page: true,
        };
      }

      await client.query(
        `UPDATE support_cases
         SET triage_unsafe_self = $2,
             risk_level = CASE WHEN $2 = 'no' THEN 'low' ELSE risk_level END
         WHERE id = $1`,
        [caseId, unsafeSelf],
      );
      await client.query('COMMIT');
      return { action: 'queue' };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // AUTHENTICATED RESPONDER PRESENCE, QUEUE & ACCEPT
  // --------------------------------------------------------------------------
  async function heartbeat(body = {}, responder = null) {
    if (!responder?.accountId) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Responder authentication is required.');
    }
    const rawMode = String(body.availability || 'available').trim().toLowerCase();
    const mode = ['available', 'paused', 'full'].includes(rawMode) ? rawMode : 'available';

    if (responder.role === 'listener') {
      const checkRes = await pool.query(
        `SELECT a.id, a.email, a.phone_e164, a.status,
                l.display_alias, l.availability_mode, l.is_approved
         FROM accounts a
         JOIN listener_profiles l ON l.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'listener'
         LIMIT 1`,
        [responder.accountId],
      );
      const lr = checkRes.rows[0];
      if (!lr || lr.status !== 'active' || !lr.is_approved) {
        throw httpError(403, 'LISTENER_NOT_APPROVED', 'Listener account is inactive or unapproved.');
      }
      await pool.query(
        `UPDATE listener_profiles
         SET availability_mode = $2, updated_at = now()
         WHERE account_id = $1`,
        [responder.accountId, mode],
      );
      if (kv && kv.isOpen !== false && responder.displayAlias) {
        const key = `pb:presence:listener:${responder.displayAlias}`;
        if (mode === 'available') {
          await kv.set(key, '1', { EX: 90 }).catch(() => {});
        } else {
          await kv.del(key).catch(() => {});
        }
      }
    } else if (responder.role === 'practitioner') {
      const pracMode = mode === 'available' ? 'available' : 'scheduled_only';
      await pool.query(
        `UPDATE practitioner_profiles
         SET availability_mode = $2, updated_at = now()
         WHERE account_id = $1 AND verification_stage = 'verified'`,
        [responder.accountId, pracMode],
      );
    }

    const [onlineCount, queueRes] = await Promise.all([
      countOnlineResponders(),
      pool.query(`SELECT COUNT(*)::int AS cnt FROM support_cases WHERE status = 'queued'`),
    ]);

    return {
      online_count: onlineCount,
      queue_len: Number(queueRes.rows[0]?.cnt || 0),
      availability_mode: mode,
    };
  }

  async function queueSnapshot() {
    const [casesRes, listenersRes] = await Promise.all([
      pool.query(
        `SELECT id, seeker_alias, lang, risk_level, status, active_session_id, created_at
         FROM support_cases
         WHERE status = 'queued'
         ORDER BY CASE WHEN risk_level IN ('high', 'critical_sos') THEN 0 ELSE 1 END, created_at ASC
         LIMIT 50`,
      ),
      pool.query(
        `SELECT display_alias
         FROM listener_profiles
         WHERE is_approved = TRUE AND availability_mode = 'available'
         ORDER BY updated_at DESC
         LIMIT 50`,
      ),
    ]);

    return {
      queue_len: casesRes.rows.length,
      online_listeners: listenersRes.rows.map((l) => l.display_alias),
      cases: casesRes.rows.map((c) => ({
        id: c.id,
        nickname: c.seeker_alias,
        lang: c.lang,
        risk: c.risk_level,
        status: c.status,
        created_at: c.created_at,
        session_id: c.active_session_id || null,
      })),
    };
  }

  async function accept(body = {}, responder = null) {
    if (!responder?.accountId) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Responder authentication is required.');
    }
    const caseId = String(body.case_id || '').trim();
    const channel = ['chat', 'audio', 'video'].includes(body.channel) ? body.channel : 'chat';
    if (!UUID_RE.test(caseId)) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (responder.role === 'listener') {
        const listenerCheck = await client.query(
          `SELECT a.id, a.email, a.phone_e164, a.status,
                  l.display_alias, l.availability_mode, l.is_approved
           FROM accounts a
           JOIN listener_profiles l ON l.account_id = a.id
           WHERE a.id = $1 AND a.primary_role = 'listener'
           LIMIT 1`,
          [responder.accountId],
        );
        const lr = listenerCheck.rows[0];
        if (!lr || lr.status !== 'active' || !lr.is_approved) {
          throw httpError(
            403,
            'LISTENER_NOT_APPROVED',
            'Only active, supervisor-approved listeners may accept live Talk Now sessions.',
          );
        }
      } else if (responder.role === 'practitioner') {
        const pracCheck = await client.query(
          `SELECT a.status, p.verification_stage
           FROM accounts a
           JOIN practitioner_profiles p ON p.account_id = a.id
           WHERE a.id = $1 AND a.primary_role = 'practitioner'
           LIMIT 1`,
          [responder.accountId],
        );
        const pr = pracCheck.rows[0];
        if (!pr || pr.status !== 'active' || pr.verification_stage !== 'verified') {
          throw httpError(
            403,
            'VERIFICATION_REQUIRED',
            'Only verified, active practitioners may accept live Talk Now sessions.',
          );
        }
      }
      const caseRes = await client.query(
        `SELECT id, seeker_alias, lang, risk_level, status, payment_order_id
         FROM support_cases
         WHERE id = $1
         FOR UPDATE`,
        [caseId],
      );
      if (caseRes.rowCount === 0) {
        throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
      }
      const c = caseRes.rows[0];
      if (['high', 'critical_sos'].includes(c.risk_level) || c.status === 'sos_routed') {
        throw httpError(409, 'HIGH_RISK_SOS', 'High-risk case is routed to SOS helpline support.');
      }
      if (c.status !== 'queued') {
        throw httpError(409, 'CASE_NOT_QUEUED', 'This case has already been accepted or closed.');
      }

      let sessionKind = 'free_talk_now';
      let wrapAtSec = 480;
      let hardCloseAtSec = 600;
      if (c.payment_order_id) {
        const payRes = await client.query(
          `SELECT plan_code FROM payment_orders WHERE id = $1 AND status = 'captured' LIMIT 1`,
          [c.payment_order_id],
        );
        const plan = payRes.rowCount > 0 ? getTalkAnonymouslyPlan(payRes.rows[0].plan_code) : null;
        sessionKind = 'talk_anonymously_paid';
        wrapAtSec = plan?.wrapAtSec || 1500;
        hardCloseAtSec = plan?.hardCloseAtSec || 1800;
      }

      const responderId = responder.accountId;
      const responderRole = responder.role === 'practitioner' ? 'practitioner' : 'listener';
      const sessRes = await client.query(
        `INSERT INTO talk_sessions (case_id, responder_account_id, responder_role, session_kind, channel, wrap_at_sec, hard_close_at_sec)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, wrap_at_sec, hard_close_at_sec`,
        [caseId, responderId, responderRole, sessionKind, channel, wrapAtSec, hardCloseAtSec],
      );
      const sess = sessRes.rows[0];

      await client.query(
        `UPDATE support_cases
         SET status = 'in_session', active_session_id = $2, owner_responder_id = $3
         WHERE id = $1`,
        [caseId, sess.id, responderId],
      );

      await client.query('COMMIT');

      return {
        session_id: sess.id,
        alias: c.seeker_alias,
        lang: c.lang,
        risk: c.risk_level,
        wrap_at_min: Math.round((sess.wrap_at_sec || 480) / 60),
        close_at_min: Math.round((sess.hard_close_at_sec || 600) / 60),
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // PARTICIPANT-OWNED EPHEMERAL MESSAGES & SESSION END
  // --------------------------------------------------------------------------
  async function getMessages(sessionId, actor = null) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sessRes = await pool.query(
      `SELECT id, case_id, responder_account_id, ended_at, duration_sec FROM talk_sessions WHERE id = $1`,
      [sessionId],
    );
    if (sessRes.rowCount === 0) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sess = sessRes.rows[0];
    assertSessionAccess(sess, actor, { allowAdmin: false });

    const msgRes = await pool.query(
      `SELECT id, sender_type, ciphertext_b64, iv_b64, auth_tag_b64, created_at, expires_at
       FROM session_messages
       WHERE session_id = $1 AND expires_at > now()
       ORDER BY created_at ASC
       LIMIT 200`,
      [sessionId],
    );

    return {
      session_id: sessionId,
      ended: Boolean(sess.ended_at),
      messages: msgRes.rows.map((m) => {
        let bodyText = '[Message unavailable]';
        try {
          bodyText = decryptChatBody(m, config);
        } catch {
          // Corrupted or key-mismatched single row must not crash the entire session poll
        }
        return {
          id: m.id,
          sender: m.sender_type === 'responder' ? 'listener' : m.sender_type,
          body: bodyText,
          created_at: m.created_at,
          expires_at: m.expires_at,
        };
      }),
    };
  }

  async function sendMessage(sessionId, body = {}, actor = null) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const text = String(body.body || '').trim().slice(0, 2000);
    if (!text) {
      throw httpError(400, 'VALIDATION_ERROR', 'Message body cannot be empty.');
    }

    const sessRes = await pool.query(
      `SELECT id, case_id, responder_account_id, ended_at FROM talk_sessions WHERE id = $1`,
      [sessionId],
    );
    if (sessRes.rowCount === 0) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sess = sessRes.rows[0];
    const enforcedSender = assertSessionAccess(sess, actor, { allowAdmin: false });

    if (sess.ended_at) {
      throw httpError(409, 'SESSION_ENDED', 'This session has already ended.');
    }

    const enc = encryptChatBody(text, config);
    const senderType = enforcedSender === 'listener' ? 'responder' : 'seeker';
    const ins = await pool.query(
      `INSERT INTO session_messages (session_id, sender_type, ciphertext_b64, iv_b64, auth_tag_b64)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, created_at, expires_at`,
      [sessionId, senderType, enc.ciphertext_b64, enc.iv_b64, enc.auth_tag_b64],
    );
    const row = ins.rows[0];
    return {
      id: row.id,
      sender: enforcedSender,
      body: text,
      created_at: row.created_at,
      expires_at: row.expires_at,
    };
  }

  async function endSession(sessionId, body = {}, actor = null) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const helpedVote = typeof body.helped_vote === 'boolean' ? body.helped_vote : null;

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const sessRes = await client.query(
        `SELECT id, case_id, responder_account_id, started_at, ended_at
         FROM talk_sessions
         WHERE id = $1
         FOR UPDATE`,
        [sessionId],
      );
      if (sessRes.rowCount === 0) {
        throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
      }
      const sess = sessRes.rows[0];
      assertSessionAccess(sess, actor, { allowAdmin: true });

      const alreadyEnded = Boolean(sess.ended_at);
      // Only the seeker may record or update their helped satisfaction vote (responders cannot forge ratings)
      const effectiveHelpedVote = actor?.type === 'talk_seeker' ? helpedVote : null;

      const upd = await client.query(
        `UPDATE talk_sessions
         SET ended_at = COALESCE(ended_at, now()),
             duration_sec = COALESCE(duration_sec, GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - started_at)))::int)),
             seeker_helped_vote = COALESCE($2, seeker_helped_vote)
         WHERE id = $1
         RETURNING duration_sec, seeker_helped_vote, session_kind`,
        [sessionId, effectiveHelpedVote],
      );

      // Only transition case state & record free-session cooldown on the first end transition (idempotent replays
      // must never resurrect closed cases or extend the seeker's 24h cooldown window).
      if (!alreadyEnded) {
        const caseUpd = await client.query(
          `UPDATE support_cases
           SET status = 'post_help'
           WHERE id = $1 AND status IN ('queued', 'in_session', 'stuck')
           RETURNING seeker_device_id`,
          [sess.case_id],
        );

        // Only record 24h free cooldown for free sessions; never penalize paid Talk Anonymously passes
        const deviceId = caseUpd.rows[0]?.seeker_device_id || null;
        const endedKind = upd.rows[0]?.session_kind;
        if (deviceId && endedKind !== 'talk_anonymously_paid') {
          await client.query(
            `UPDATE seeker_devices SET last_free_session_at = now() WHERE id = $1`,
            [deviceId],
          );
        }
      }

      await client.query('COMMIT');
      return {
        session_id: sessionId,
        duration_sec: Number(upd.rows[0]?.duration_sec || 0),
        helped_vote: upd.rows[0]?.seeker_helped_vote ?? null,
        next: ['reminder_optional', 'create_account_optional', 'book_again_optional'],
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  return {
    availabilitySummary,
    sendListenerOtp,
    verifyListenerOtp,
    getListenerMe,
    logoutListener,
    join,
    status,
    triage,
    heartbeat,
    queueSnapshot,
    accept,
    getMessages,
    sendMessage,
    endSession,
  };
}
