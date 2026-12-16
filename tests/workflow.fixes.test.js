// backend/tests/workflow.fixes.test.js
// Verifies end-to-end workflow fixes:
// - Practitioner /me & /register/draft return csrfToken and full resumable draft state
// - Practitioner /me/availability enforces verified-only walk-in pool & persists mode
// - Live Talk Now flow: join -> triage -> listener presence -> queue -> accept -> encrypted chat -> end + vote

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import bcrypt from 'bcryptjs';
import express from 'express';
import { createAdminRouter } from '../src/modules/admin/routes.js';
import { createProfessionalsRouter } from '../src/modules/professionals/routes.js';
import { createTalkNowRouter } from '../src/modules/talkNow/routes.js';
import { createOtpDeliveryService } from '../src/services/notifications/otpDelivery.service.js';
import { createLocalStorageProvider } from '../src/services/storage/localStorage.provider.js';
import {
  createFakeKv,
  createFakePgPool,
  makeCookieHeader,
  parseSetCookies,
  VALID_PDF_BYTES,
  VALID_PNG_BYTES,
} from './helpers/fakeInfra.js';

function createTalkNowFakePool() {
  const db = {
    accounts: [],
    listenerProfiles: [],
    practitionerProfiles: [],
    seekerDevices: [],
    supportCases: [],
    talkSessions: [],
    sessionMessages: [],
  };

  function norm(sql) {
    return sql.replace(/\s+/g, ' ').trim();
  }

  function exec(rawSql, params = []) {
    const sql = norm(rawSql);
    const now = new Date().toISOString();

    if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
      return { rowCount: 0, rows: [] };
    }

    if (sql.includes('FROM listener_profiles WHERE is_approved = TRUE') && sql.includes('AS total')) {
      const lCnt = db.listenerProfiles.filter((l) => l.is_approved && l.availability_mode === 'available').length;
      const pCnt = db.practitionerProfiles.filter((p) => p.verification_stage === 'verified' && p.availability_mode === 'available').length;
      return { rowCount: 1, rows: [{ total: lCnt + pCnt }] };
    }

    if (sql.startsWith('SELECT l.account_id, l.display_alias FROM listener_profiles l WHERE l.display_alias = $1')) {
      const hit = db.listenerProfiles.find((l) => l.display_alias === params[0]);
      return hit ? { rowCount: 1, rows: [{ account_id: hit.account_id, display_alias: hit.display_alias }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'SELECT id FROM accounts WHERE email = $1 LIMIT 1') {
      const hit = db.accounts.find((a) => a.email === params[0]);
      return hit ? { rowCount: 1, rows: [{ id: hit.id }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("INSERT INTO accounts (primary_role, email, auth_provider, status) VALUES ('listener'")) {
      let acc = db.accounts.find((a) => a.email === params[0]);
      if (!acc) {
        acc = { id: crypto.randomUUID(), primary_role: 'listener', email: params[0], status: 'active' };
        db.accounts.push(acc);
      }
      return { rowCount: 1, rows: [{ id: acc.id }] };
    }

    if (sql.startsWith('INSERT INTO listener_profiles')) {
      let lp = db.listenerProfiles.find((l) => l.account_id === params[0]);
      if (!lp) {
        lp = { account_id: params[0], display_alias: params[1], availability_mode: 'available', is_approved: true, updated_at: now };
        db.listenerProfiles.push(lp);
      } else {
        lp.is_approved = true;
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('UPDATE listener_profiles SET availability_mode = $2')) {
      const lp = db.listenerProfiles.find((l) => l.account_id === params[0]);
      if (lp) {
        lp.availability_mode = params[1];
        lp.updated_at = now;
      }
      return { rowCount: lp ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, current_alias, last_free_session_at, is_blocked FROM seeker_devices')) {
      const dev = db.seekerDevices.find((d) => d.device_fingerprint_sha256 === params[0]);
      return dev ? { rowCount: 1, rows: [{ ...dev }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('INSERT INTO seeker_devices')) {
      const dev = {
        id: crypto.randomUUID(),
        device_fingerprint_sha256: params[0],
        current_alias: params[1],
        preferred_lang: params[2],
        gender_pref: params[3],
        last_free_session_at: null,
        is_blocked: false,
      };
      db.seekerDevices.push(dev);
      return { rowCount: 1, rows: [{ ...dev }] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET current_alias = $2')) {
      const dev = db.seekerDevices.find((d) => d.id === params[0]);
      if (dev) {
        dev.current_alias = params[1];
        dev.preferred_lang = params[2];
      }
      return { rowCount: dev ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET last_free_session_at = now()')) {
      const dev = db.seekerDevices.find((d) => d.id === params[0]);
      if (dev) dev.last_free_session_at = now;
      return { rowCount: dev ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("SELECT id, seeker_alias, status, active_session_id, created_at FROM support_cases WHERE seeker_device_id = $1")) {
      const hit = db.supportCases.find((c) => c.seeker_device_id === params[0] && ['queued', 'in_session'].includes(c.status));
      return hit ? { rowCount: 1, rows: [{ ...hit }] } : { rowCount: 0, rows: [] };
    }

    if (sql === "SELECT COUNT(*)::int AS cnt FROM support_cases WHERE status = 'queued'") {
      return { rowCount: 1, rows: [{ cnt: db.supportCases.filter((c) => c.status === 'queued').length }] };
    }

    if (sql.startsWith('INSERT INTO support_cases')) {
      const row = {
        id: crypto.randomUUID(),
        seeker_device_id: params[0],
        seeker_alias: params[1],
        lang: params[2],
        gender_pref: params[3],
        risk_level: 'low',
        triage_unsafe_self: null,
        status: 'queued',
        active_session_id: null,
        owner_responder_id: null,
        created_at: now,
      };
      db.supportCases.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith("SELECT COUNT(*)::int AS pos FROM support_cases WHERE status = 'queued'")) {
      const pos = db.supportCases.filter(
        (c) => c.status === 'queued' && !['high', 'critical_sos'].includes(c.risk_level) && c.created_at <= params[0],
      ).length;
      return { rowCount: 1, rows: [{ pos }] };
    }

    if (sql === 'SELECT id FROM support_cases WHERE id = $1') {
      const c = db.supportCases.find((x) => x.id === params[0]);
      return c ? { rowCount: 1, rows: [{ id: c.id }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, seeker_alias, lang, risk_level, status, active_session_id, created_at FROM support_cases WHERE id = $1')) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      return c ? { rowCount: 1, rows: [{ ...c }] } : { rowCount: 0, rows: [] };
    }

    if (
      sql.startsWith('SELECT id, seeker_alias, lang, risk_level, status FROM support_cases WHERE id = $1') ||
      sql.startsWith('SELECT id, seeker_alias, lang, risk_level, status, payment_order_id FROM support_cases WHERE id = $1')
    ) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      return c ? { rowCount: 1, rows: [{ ...c }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("UPDATE support_cases SET risk_level = 'high', triage_unsafe_self = 'yes', status = 'sos_routed'")) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c) {
        c.risk_level = 'high';
        c.triage_unsafe_self = 'yes';
        c.status = 'sos_routed';
      }
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE support_cases SET triage_unsafe_self = $2')) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c) {
        c.triage_unsafe_self = params[1];
        if (params[1] === 'no') c.risk_level = 'low';
      }
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("SELECT id, seeker_alias, lang, risk_level, status, active_session_id, created_at FROM support_cases WHERE status = 'queued'")) {
      const rows = db.supportCases.filter((c) => c.status === 'queued').map((c) => ({ ...c }));
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT display_alias FROM listener_profiles WHERE is_approved = TRUE')) {
      const rows = db.listenerProfiles
        .filter((l) => l.is_approved && l.availability_mode === 'available')
        .map((l) => ({ display_alias: l.display_alias }));
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('INSERT INTO talk_sessions')) {
      const hasExtended = params.length >= 6;
      const s = {
        id: crypto.randomUUID(),
        case_id: params[0],
        responder_account_id: params[1],
        responder_role: 'listener',
        session_kind: hasExtended ? params[2] : 'free_talk_now',
        channel: hasExtended ? params[3] : params[2],
        wrap_at_sec: hasExtended ? params[4] : 480,
        hard_close_at_sec: hasExtended ? params[5] : 600,
        started_at: now,
        ended_at: null,
        duration_sec: null,
        seeker_helped_vote: null,
      };
      db.talkSessions.push(s);
      return { rowCount: 1, rows: [{ ...s }] };
    }

    if (sql.startsWith("UPDATE support_cases SET status = 'in_session'")) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c) {
        c.status = 'in_session';
        c.active_session_id = params[1];
        c.owner_responder_id = params[2];
      }
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, ended_at, duration_sec FROM talk_sessions') || sql.startsWith('SELECT id, ended_at FROM talk_sessions') || sql.startsWith('SELECT id, case_id, started_at, ended_at FROM talk_sessions')) {
      const s = db.talkSessions.find((x) => x.id === params[0]);
      return s ? { rowCount: 1, rows: [{ ...s }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('INSERT INTO session_messages')) {
      const m = {
        id: crypto.randomUUID(),
        session_id: params[0],
        sender_type: params[1],
        ciphertext_b64: params[2],
        iv_b64: params[3],
        auth_tag_b64: params[4],
        created_at: now,
        expires_at: new Date(Date.now() + 48 * 3600 * 1000).toISOString(),
      };
      db.sessionMessages.push(m);
      return { rowCount: 1, rows: [{ id: m.id, created_at: m.created_at, expires_at: m.expires_at }] };
    }

    if (sql.startsWith('SELECT id, sender_type, ciphertext_b64, iv_b64, auth_tag_b64, created_at, expires_at FROM session_messages')) {
      const rows = db.sessionMessages.filter((m) => m.session_id === params[0]);
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('UPDATE talk_sessions SET ended_at = COALESCE')) {
      const s = db.talkSessions.find((x) => x.id === params[0]);
      if (s) {
        s.ended_at = s.ended_at || now;
        s.duration_sec = s.duration_sec ?? 42;
        if (params[1] !== null && params[1] !== undefined) s.seeker_helped_vote = params[1];
      }
      return { rowCount: 1, rows: [{ duration_sec: s.duration_sec, seeker_helped_vote: s.seeker_helped_vote }] };
    }

    if (sql.startsWith("UPDATE support_cases SET status = 'post_help'")) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c) c.status = 'post_help';
      return { rowCount: c ? 1 : 0, rows: c ? [{ seeker_device_id: c.seeker_device_id }] : [] };
    }

    throw new Error(`Unhandled talkNow fake SQL: ${sql}`);
  }

  return {
    state: db,
    async query(sql, params) {
      return exec(sql, params);
    },
    async connect() {
      return {
        async query(sql, params) {
          return exec(sql, params);
        },
        release() {},
      };
    },
  };
}

describe('Workflow Discrepancy Fixes (CSRF, Draft Resume, Availability & Talk Now)', () => {
  let tmpRoot;
  let kv;
  let proPool;
  let talkPool;
  let storage;
  let server;
  let base;

  before(async () => {
    tmpRoot = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'psycbridge-workflow-test-'));
    kv = createFakeKv();
    proPool = createFakePgPool();
    talkPool = createTalkNowFakePool();
    storage = createLocalStorageProvider({ rootDir: tmpRoot });

    const testConfig = {
      NODE_ENV: 'development',
      API_PUBLIC_URL: 'http://127.0.0.1:3000',
      APP_PUBLIC_URL: 'http://localhost:3001',
      API_PREFIX: '',
      JWT_SECRET: 'test-workflow-jwt-secret-minimum-32-chars',
      JWT_EXPIRES_IN: '15m',
      ONBOARDING_TOKEN_EXPIRES_IN: '2h',
      OTP_HMAC_SECRET: 'test-workflow-otp-hmac-secret-32-chars-min',
      PII_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      COOKIE_SECURE: false,
      COOKIE_SAMESITE: 'lax',
      CORS_ALLOWED_ORIGINS: ['http://localhost:3001'],
      OTP_EXPIRATION: 600,
      OTP_MAX_ATTEMPTS: 5,
      OTP_MAX_SENDS_PER_HOUR: 20,
      OTP_RESEND_COOLDOWN_SEC: 30,
      OTP_DEV_ECHO: true,
      KYC_WORKER_MODE: 'inline',
      STORAGE_PROVIDER: 'local',
      KYC_STORAGE_DIR: tmpRoot,
      POLICY_VERSION: '2026-01',
    };

    const hash = await bcrypt.hash('AdminWorkflow#2026', 10);
    proPool.seedAdmin({ email: 'admin@psycbridge.in', passwordHash: hash, role: 'super_admin' });

    const otpDelivery = createOtpDeliveryService(testConfig);
    const app = express();
    app.use(express.json({ limit: '64kb' }));
    app.use('/api/v1/professionals', createProfessionalsRouter({ config: testConfig, pool: proPool, kv, storage, otpDelivery }));
    app.use('/api/v1/admin', createAdminRouter({ config: testConfig, pool: proPool, kv, storage, otpDelivery }));
    app.use('/api/v1', createTalkNowRouter({ config: testConfig, pool: talkPool, kv }));

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        base = `http://127.0.0.1:${server.address().port}/api/v1`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (tmpRoot) await fsPromises.rm(tmpRoot, { recursive: true, force: true });
  });

  it('returns csrfToken on /professionals/me & /register/draft, supports full draft hydration, and enforces availability rules', async () => {
    // 1. Register Step 1
    const reg = await fetch(`${base}/professionals/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dr. Kavya Nair',
        dob: '1991-09-10',
        gender: 'Female',
        state: 'Kerala',
        city: 'Kochi',
        email: 'kavya.nair@example.com',
      }),
    });
    assert.equal(reg.status, 201);
    const regCookies = parseSetCookies(reg);
    const regData = (await reg.json()).data;

    // 2. GET /register/draft returns csrfToken and full personal email
    const draftRes = await fetch(`${base}/professionals/register/draft`, {
      headers: { Cookie: makeCookieHeader({ pb_pro_onboarding: regCookies.pairs.pb_pro_onboarding }) },
    });
    assert.equal(draftRes.status, 200);
    const draftBody = (await draftRes.json()).data;
    assert.equal(draftBody.personal.email, 'kavya.nair@example.com');
    assert.ok(draftBody.csrfToken);

    // 3. Verify email + upload docs + submit
    const sendOtp = await fetch(`${base}/professionals/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regData.onboardingToken}` },
      body: JSON.stringify({ channel: 'email' }),
    });
    const otp = (await sendOtp.json()).data.devOtp;
    await fetch(`${base}/professionals/otp/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regData.onboardingToken}` },
      body: JSON.stringify({ channel: 'email', code: otp }),
    });

    for (const [kind, file, bytes, mime] of [
      ['govt_id', 'id.pdf', VALID_PDF_BYTES, 'application/pdf'],
      ['degree', 'deg.pdf', VALID_PDF_BYTES, 'application/pdf'],
      ['signature', 'sig.png', VALID_PNG_BYTES, 'image/png'],
    ]) {
      const form = new FormData();
      form.set('docKind', kind);
      form.set('file', new Blob([bytes], { type: mime }), file);
      const up = await fetch(`${base}/professionals/documents/upload`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${regData.onboardingToken}` },
        body: form,
      });
      assert.equal(up.status, 201);
    }

    const submit = await fetch(`${base}/professionals/register/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regData.onboardingToken}` },
      body: JSON.stringify({
        practice: {
          isStudent: false,
          category: 'Counselling Psychologist',
          qualification: 'M.A. / M.Sc. Clinical or Counselling Psychology',
          university: 'TISS Mumbai',
          qualifyingYear: 2020,
          degreeMode: 'regular',
          experienceYears: 4,
          languages: ['English', 'Malayalam'],
          focusAreas: ['Anxiety & Panic'],
          modality: 'online_video',
          sessionFeeInr: 900,
        },
        addresses: {
          practiceSetting: 'online_home',
          sameAsResidential: true,
          residentialAddress: {
            line1: '18 MG Road Ernakulam',
            city: 'Kochi',
            state: 'Kerala',
            pincode: '682011',
          },
        },
        compliance: {
          acceptedGoodStandingNoSanctions: true,
          acceptedIndianTelehealthAndDpdp: true,
        },
      }),
    });
    assert.equal(submit.status, 201);
    const subCookies = parseSetCookies(submit);

    // 4. GET /me with access cookie ONLY (no pb_csrf cookie) re-issues csrfToken for cross-origin reloads
    const meRes = await fetch(`${base}/professionals/me`, {
      headers: { Cookie: makeCookieHeader({ pb_pro_access: subCookies.pairs.pb_pro_access }) },
    });
    assert.equal(meRes.status, 200);
    const meReissuedCookies = parseSetCookies(meRes);
    const meData = (await meRes.json()).data;
    assert.ok(meData.csrfToken);
    assert.equal(meReissuedCookies.pairs.pb_csrf, meData.csrfToken);

    // 5. Provisional practitioner cannot go 'available' (403), but CAN set 'scheduled_only'
    const lockedAvail = await fetch(`${base}/professionals/me/availability`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader({ pb_pro_access: subCookies.pairs.pb_pro_access, pb_csrf: meData.csrfToken }),
        'X-CSRF-Token': meData.csrfToken,
      },
      body: JSON.stringify({ availabilityMode: 'available' }),
    });
    assert.equal(lockedAvail.status, 403);
    assert.equal((await lockedAvail.json()).error.code, 'VERIFICATION_REQUIRED');

    const okAvail = await fetch(`${base}/professionals/me/availability`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader({ pb_pro_access: subCookies.pairs.pb_pro_access, pb_csrf: meData.csrfToken }),
        'X-CSRF-Token': meData.csrfToken,
      },
      body: JSON.stringify({ availabilityMode: 'scheduled_only' }),
    });
    assert.equal(okAvail.status, 200);
    assert.equal((await okAvail.json()).data.availabilityMode, 'scheduled_only');

    // 6. Admin requests changes -> GET /register/draft returns full saved practice + feedback
    const adminLogin = await fetch(`${base}/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@psycbridge.in', password: 'AdminWorkflow#2026' }),
    });
    const adminToken = (await adminLogin.json()).data.tokens.accessToken;

    const reqChanges = await fetch(`${base}/admin/registrations/${regData.draftId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        decision: 'request_changes',
        applicantFeedback: 'Please upload a clearer degree scan.',
      }),
    });
    assert.equal(reqChanges.status, 200);

    const resumeDraft = await fetch(`${base}/professionals/register/draft`, {
      headers: { Cookie: makeCookieHeader({ pb_pro_access: subCookies.pairs.pb_pro_access }) },
    });
    assert.equal(resumeDraft.status, 200);
    const resumed = (await resumeDraft.json()).data;
    assert.equal(resumed.verificationStage, 'changes_requested');
    assert.equal(resumed.latestFeedback, 'Please upload a clearer degree scan.');
    assert.equal(resumed.practice.category, 'Counselling Psychologist');
    assert.equal(resumed.practice.sessionFeeInr, 900);
    assert.equal(resumed.addresses.residentialAddress.pincode, '682011');
  });

  it('runs complete Talk Now flow with encrypted chat messages, SOS triage, and session end sync', async () => {
    // 1. Listener announces availability
    const hb = await fetch(`${base}/availability`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ listener_id: 'listener-1', availability: 'available' }),
    });
    assert.equal(hb.status, 200);
    assert.equal((await hb.json()).online_count, 1);

    // 2. Seeker joins & clears triage
    const join = await fetch(`${base}/talk-now/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_uuid: 'dev-seeker-001', lang: 'en' }),
    });
    assert.equal(join.status, 200);
    const joinData = await join.json();
    assert.ok(joinData.case_id);
    assert.equal(joinData.position, 1);

    const triageOk = await fetch(`${base}/talk-now/triage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ case_id: joinData.case_id, unsafe_self: 'no' }),
    });
    assert.equal(triageOk.status, 200);
    assert.equal((await triageOk.json()).action, 'queue');

    // 3. Listener sees case in queue and accepts it
    const q = await fetch(`${base}/coordinator/queue`);
    assert.equal(q.status, 200);
    const qData = await q.json();
    assert.equal(qData.queue_len, 1);
    assert.equal(qData.cases[0].id, joinData.case_id);

    const acc = await fetch(`${base}/talk-now/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ case_id: joinData.case_id, listener_id: 'listener-1' }),
    });
    assert.equal(acc.status, 200);
    const accData = await acc.json();
    assert.ok(accData.session_id);

    // 4. Seeker polls status and receives session_id
    const st = await fetch(`${base}/talk-now/status?case_id=${encodeURIComponent(joinData.case_id)}`);
    assert.equal(st.status, 200);
    const stData = await st.json();
    assert.equal(stData.session_id, accData.session_id);
    assert.equal(stData.status, 'in_session');

    // 5. Encrypted messages exchanged (plaintext never stored raw in DB)
    const msg1 = await fetch(`${base}/session/${accData.session_id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sender: 'seeker', body: 'Feeling very overwhelmed tonight.' }),
    });
    assert.equal(msg1.status, 200);
    assert.equal(
      JSON.stringify(talkPool.state.sessionMessages).includes('overwhelmed'),
      false,
    );

    const list = await fetch(`${base}/session/${accData.session_id}/messages`);
    assert.equal(list.status, 200);
    const listData = await list.json();
    assert.equal(listData.ended, false);
    assert.equal(listData.messages.length, 1);
    assert.equal(listData.messages[0].body, 'Feeling very overwhelmed tonight.');

    // 6. End session + idempotent helped vote
    const end1 = await fetch(`${base}/sessions/${accData.session_id}/end`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(end1.status, 200);

    const end2 = await fetch(`${base}/sessions/${accData.session_id}/end`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ helped_vote: true }),
    });
    assert.equal(end2.status, 200);
    assert.equal((await end2.json()).helped_vote, true);

    const afterEnd = await fetch(`${base}/session/${accData.session_id}/messages`);
    assert.equal((await afterEnd.json()).ended, true);

    // 7. SOS triage path removes case from regular queue and returns Tele-MANAS helpline
    const joinSos = await fetch(`${base}/talk-now/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_uuid: 'dev-seeker-sos', lang: 'hi' }),
    });
    const sosCase = (await joinSos.json()).case_id;
    const sosTriage = await fetch(`${base}/talk-now/triage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ case_id: sosCase, unsafe_self: 'yes' }),
    });
    assert.equal(sosTriage.status, 200);
    const sosData = await sosTriage.json();
    assert.equal(sosData.action, 'sos');
    assert.ok(sosData.helplines.some((h) => h.phone === '14416'));
  });
});
