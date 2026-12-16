// backend/src/modules/talkNow/service.js
// Live Talk Now, Triage, Listener Presence/Queue & Encrypted Ephemeral Chat Service.
// Backed by canonical PostgreSQL schema (`seeker_devices`, `support_cases`,
// `talk_sessions`, `session_messages`, `listener_profiles`) with AES-256-GCM
// message encryption and 48-hour auto-burn expiry.

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { resolvePiiKey, sha256Hex } from '../../utils/crypto.js';
import { httpError } from '../professionals/validators.js';
import { getTalkAnonymouslyPlan } from '../payments/gateway.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

export function createTalkNowService({ pool, kv, config = env }) {
  const queueCap = Number(config.TALK_NOW_QUEUE_CAP) || 50;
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

  async function ensurePilotListener(client, rawListenerId) {
    const slug = sanitizeListenerSlug(rawListenerId);
    const email = `${slug}@pilot.psycbridge.local`;

    const existing = await client.query(
      `SELECT l.account_id, l.display_alias
       FROM listener_profiles l
       WHERE l.display_alias = $1
       LIMIT 1`,
      [slug],
    );
    if (existing.rowCount > 0) {
      return existing.rows[0].account_id;
    }

    const accByEmail = await client.query(
      `SELECT id FROM accounts WHERE email = $1 LIMIT 1`,
      [email],
    );
    let accountId = accByEmail.rows[0]?.id || null;

    if (!accountId) {
      const insAcc = await client.query(
        `INSERT INTO accounts (primary_role, email, auth_provider, status)
         VALUES ('listener', $1, 'otp_only', 'active')
         ON CONFLICT (email) DO UPDATE SET updated_at = now()
         RETURNING id`,
        [email],
      );
      accountId = insAcc.rows[0].id;
    }

    await client.query(
      `INSERT INTO listener_profiles (account_id, display_alias, languages, availability_mode, is_approved)
       VALUES ($1, $2, ARRAY['hi', 'en'], 'available', TRUE)
       ON CONFLICT (account_id) DO UPDATE SET is_approved = TRUE`,
      [accountId, slug],
    );
    return accountId;
  }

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

      // When the seeker is signed in via Google OAuth, prefer their saved display_alias
      // unless they supplied an explicit nickname.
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

      // Validate optional captured payment order for paid "Talk Anonymously" pass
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
        paidPlan = getTalkAnonymouslyPlan(po.plan_code) || {
          id: po.plan_code || 'talk_anon_30m',
          durationMin: 30,
          wrapAtSec: 1500,
          hardCloseAtSec: 1800,
        };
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

      if (!caseRow) {
        // Enforce 24h free window when configured (production), unless backed by a captured Talk Anonymously pass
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

    const exists = await pool.query('SELECT id FROM support_cases WHERE id = $1', [caseId]);
    if (exists.rowCount === 0) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }

    if (unsafeSelf === 'yes') {
      await pool.query(
        `UPDATE support_cases
         SET risk_level = 'high', triage_unsafe_self = 'yes', status = 'sos_routed'
         WHERE id = $1`,
        [caseId],
      );
      return {
        action: 'sos',
        helplines: SOS_HELPLINES,
        auto_page: true,
      };
    }

    await pool.query(
      `UPDATE support_cases
       SET triage_unsafe_self = $2,
           risk_level = CASE WHEN $2 = 'no' THEN 'low' ELSE risk_level END
       WHERE id = $1`,
      [caseId, unsafeSelf],
    );
    return { action: 'queue' };
  }

  async function heartbeat(body = {}) {
    const slug = sanitizeListenerSlug(body.listener_id || 'listener-1');
    const rawMode = String(body.availability || 'available').trim().toLowerCase();
    const mode = ['available', 'paused', 'full'].includes(rawMode) ? rawMode : 'available';

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const accountId = await ensurePilotListener(client, slug);
      await client.query(
        `UPDATE listener_profiles
         SET availability_mode = $2, updated_at = now()
         WHERE account_id = $1`,
        [accountId, mode],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    if (kv && kv.isOpen !== false) {
      const key = `pb:presence:listener:${slug}`;
      if (mode === 'available') {
        await kv.set(key, '1', { EX: 90 }).catch(() => {});
      } else {
        await kv.del(key).catch(() => {});
      }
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

  async function accept(body = {}) {
    const caseId = String(body.case_id || '').trim();
    const channel = ['chat', 'audio', 'video'].includes(body.channel) ? body.channel : 'chat';
    if (!UUID_RE.test(caseId)) {
      throw httpError(404, 'CASE_NOT_FOUND', 'Case not found.');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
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

      const responderId = await ensurePilotListener(client, body.listener_id || 'listener-1');
      const sessRes = await client.query(
        `INSERT INTO talk_sessions (case_id, responder_account_id, responder_role, session_kind, channel, wrap_at_sec, hard_close_at_sec)
         VALUES ($1, $2, 'listener', $3, $4, $5, $6)
         RETURNING id, wrap_at_sec, hard_close_at_sec`,
        [caseId, responderId, sessionKind, channel, wrapAtSec, hardCloseAtSec],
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

  async function getMessages(sessionId) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sessRes = await pool.query(
      `SELECT id, ended_at, duration_sec FROM talk_sessions WHERE id = $1`,
      [sessionId],
    );
    if (sessRes.rowCount === 0) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sess = sessRes.rows[0];

    const msgRes = await pool.query(
      `SELECT id, sender_type, ciphertext_b64, iv_b64, auth_tag_b64, created_at, expires_at
       FROM session_messages
       WHERE session_id = $1 AND expires_at > now()
       ORDER BY created_at ASC`,
      [sessionId],
    );

    return {
      session_id: sessionId,
      ended: Boolean(sess.ended_at),
      messages: msgRes.rows.map((m) => ({
        id: m.id,
        sender: m.sender_type === 'responder' ? 'listener' : m.sender_type,
        body: decryptChatBody(m, config),
        created_at: m.created_at,
        expires_at: m.expires_at,
      })),
    };
  }

  async function sendMessage(sessionId, body = {}) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const sender = String(body.sender || '').trim().toLowerCase();
    const text = String(body.body || '').trim().slice(0, 2000);
    if (!['seeker', 'listener'].includes(sender)) {
      throw httpError(400, 'VALIDATION_ERROR', 'sender must be "seeker" or "listener".');
    }
    if (!text) {
      throw httpError(400, 'VALIDATION_ERROR', 'Message body cannot be empty.');
    }

    const sessRes = await pool.query(
      `SELECT id, ended_at FROM talk_sessions WHERE id = $1`,
      [sessionId],
    );
    if (sessRes.rowCount === 0) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    if (sessRes.rows[0].ended_at) {
      throw httpError(409, 'SESSION_ENDED', 'This session has already ended.');
    }

    const enc = encryptChatBody(text, config);
    const senderType = sender === 'listener' ? 'responder' : 'seeker';
    const ins = await pool.query(
      `INSERT INTO session_messages (session_id, sender_type, ciphertext_b64, iv_b64, auth_tag_b64)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, created_at, expires_at`,
      [sessionId, senderType, enc.ciphertext_b64, enc.iv_b64, enc.auth_tag_b64],
    );
    const row = ins.rows[0];
    return {
      id: row.id,
      sender,
      body: text,
      created_at: row.created_at,
      expires_at: row.expires_at,
    };
  }

  async function endSession(sessionId, body = {}) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
    }
    const helpedVote = typeof body.helped_vote === 'boolean' ? body.helped_vote : null;

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const sessRes = await client.query(
        `SELECT id, case_id, started_at, ended_at
         FROM talk_sessions
         WHERE id = $1
         FOR UPDATE`,
        [sessionId],
      );
      if (sessRes.rowCount === 0) {
        throw httpError(404, 'SESSION_NOT_FOUND', 'Session not found.');
      }
      const sess = sessRes.rows[0];

      const upd = await client.query(
        `UPDATE talk_sessions
         SET ended_at = COALESCE(ended_at, now()),
             duration_sec = COALESCE(duration_sec, GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - started_at)))::int)),
             seeker_helped_vote = COALESCE($2, seeker_helped_vote)
         WHERE id = $1
         RETURNING duration_sec, seeker_helped_vote`,
        [sessionId, helpedVote],
      );

      const caseUpd = await client.query(
        `UPDATE support_cases
         SET status = 'post_help'
         WHERE id = $1
         RETURNING seeker_device_id`,
        [sess.case_id],
      );

      const deviceId = caseUpd.rows[0]?.seeker_device_id || null;
      if (deviceId) {
        await client.query(
          `UPDATE seeker_devices SET last_free_session_at = now() WHERE id = $1`,
          [deviceId],
        );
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
