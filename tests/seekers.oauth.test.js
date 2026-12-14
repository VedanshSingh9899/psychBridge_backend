// backend/tests/seekers.oauth.test.js
// Comprehensive end-to-end tests for One-Click Google OAuth (Regular Users / Seekers ONLY):
// - Verifies PKCE S256 + OIDC nonce + double-bound state cookie (blocks Login CSRF & replay)
// - Verifies Open Redirect protection on `?next=`
// - Verifies strict role enforcement: blocks super_admin, clinical_reviewer, coordinator,
//   practitioner (draft & active), and listener at both initiation (?role=) and callback
// - Verifies cross-role JWT/cookie/refresh isolation across /seekers, /professionals, /admin
// - Verifies refresh rotation + replay family revocation, CSRF guard, mass-assignment safety,
//   unverified-email rejection, suspended-account rejection, and anonymous device claiming.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import bcrypt from 'bcryptjs';
import express from 'express';
import { createAdminRouter } from '../src/modules/admin/routes.js';
import { createProfessionalsRouter } from '../src/modules/professionals/routes.js';
import { createSeekerOAuthHandlers, createSeekersRouter } from '../src/modules/seekers/routes.js';
import { createTalkNowRouter } from '../src/modules/talkNow/routes.js';
import { createOtpDeliveryService } from '../src/services/notifications/otpDelivery.service.js';
import { createLocalStorageProvider } from '../src/services/storage/localStorage.provider.js';
import { sha256Hex } from '../src/utils/crypto.js';
import {
  createFakeKv,
  makeCookieHeader,
  parseSetCookies,
} from './helpers/fakeInfra.js';

function makeFakeIdToken(claims) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${header}.${payload}.fake-signature`;
}

function createSeekerFakePgPool() {
  const db = {
    accounts: [],
    seekerProfiles: [],
    seekerDevices: [],
    supportCases: [],
    talkSessions: [],
    sessions: [],
    audits: [],
    listenerProfiles: [],
    practitionerProfiles: [],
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

    if (sql.startsWith('INSERT INTO audit_events')) {
      let metadata = {};
      try {
        metadata = params[6] ? JSON.parse(params[6]) : {};
      } catch {
        metadata = {};
      }
      db.audits.push({
        id: crypto.randomUUID(),
        actor_account_id: params[0] || null,
        actor_role: params[1] || 'system',
        action: params[2],
        target_type: params[3],
        target_id: params[4] || null,
        reason: params[5] || null,
        metadata,
        ip_hash: params[7] || null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT id, primary_role, email, google_sub, auth_provider, status, email_verified_at, created_at FROM accounts WHERE google_sub = $1 OR email = $2')) {
      const sub = params[0];
      const email = String(params[1] || '').toLowerCase();
      const rows = db.accounts
        .filter((a) => (sub && a.google_sub === sub) || (a.email && a.email.toLowerCase() === email))
        .map((a) => ({ ...a }));
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith("INSERT INTO accounts (primary_role, email, auth_provider, google_sub, email_verified_at, status, last_login_at) VALUES ('seeker'")) {
      const row = {
        id: crypto.randomUUID(),
        primary_role: 'seeker',
        email: params[0],
        phone_e164: null,
        password_hash: null,
        auth_provider: 'google',
        google_sub: params[1],
        email_verified_at: now,
        phone_verified_at: null,
        status: 'active',
        last_login_at: now,
        created_at: now,
      };
      db.accounts.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith('UPDATE accounts SET google_sub = COALESCE(google_sub, $2)')) {
      const acc = db.accounts.find((a) => a.id === params[0]);
      if (!acc) return { rowCount: 0, rows: [] };
      acc.google_sub = acc.google_sub || params[1];
      acc.email = acc.email || params[2];
      acc.email_verified_at = acc.email_verified_at || now;
      if (acc.auth_provider === 'otp_only') acc.auth_provider = 'google';
      if (['pending', 'provisional'].includes(acc.status)) acc.status = 'active';
      acc.last_login_at = now;
      return { rowCount: 1, rows: [{ ...acc }] };
    }

    if (sql.startsWith('INSERT INTO seeker_profiles (account_id, display_alias) VALUES ($1, $2) ON CONFLICT (account_id) DO NOTHING')) {
      if (!db.seekerProfiles.find((p) => p.account_id === params[0])) {
        db.seekerProfiles.push({
          account_id: params[0],
          display_alias: params[1],
          preferred_languages: ['hi', 'en'],
          gender_pref: null,
          reminders_opt_in: false,
        });
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO seeker_profiles (account_id, display_alias) VALUES ($1, $2) RETURNING')) {
      const row = {
        account_id: params[0],
        display_alias: params[1],
        preferred_languages: ['hi', 'en'],
        gender_pref: null,
        reminders_opt_in: false,
      };
      db.seekerProfiles.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith('INSERT INTO seeker_profiles (account_id, display_alias, preferred_languages, gender_pref, reminders_opt_in)')) {
      let row = db.seekerProfiles.find((p) => p.account_id === params[0]);
      if (!row) {
        row = {
          account_id: params[0],
          display_alias: params[1],
          preferred_languages: params[2],
          gender_pref: params[3],
          reminders_opt_in: params[4],
        };
        db.seekerProfiles.push(row);
      } else {
        row.display_alias = params[1];
        row.preferred_languages = params[2];
        row.gender_pref = params[3];
        row.reminders_opt_in = params[4];
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql === 'SELECT display_alias, preferred_languages, gender_pref, reminders_opt_in FROM seeker_profiles WHERE account_id = $1') {
      const row = db.seekerProfiles.find((p) => p.account_id === params[0]);
      return row ? { rowCount: 1, rows: [{ ...row }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'SELECT display_alias FROM seeker_profiles WHERE account_id = $1 LIMIT 1') {
      const row = db.seekerProfiles.find((p) => p.account_id === params[0]);
      return row ? { rowCount: 1, rows: [{ display_alias: row.display_alias }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT a.id, a.primary_role, a.email, a.auth_provider, a.status') && sql.includes("a.primary_role = 'seeker'")) {
      const a = db.accounts.find((x) => x.id === params[0] && x.primary_role === 'seeker');
      if (!a) return { rowCount: 0, rows: [] };
      const p = db.seekerProfiles.find((x) => x.account_id === a.id) || {};
      return {
        rowCount: 1,
        rows: [
          {
            ...a,
            display_alias: p.display_alias || null,
            preferred_languages: p.preferred_languages || ['hi', 'en'],
            gender_pref: p.gender_pref || null,
            reminders_opt_in: Boolean(p.reminders_opt_in),
          },
        ],
      };
    }

    if (sql.startsWith('SELECT a.id, a.status, p.display_alias, p.preferred_languages, p.gender_pref, p.reminders_opt_in FROM accounts a')) {
      const a = db.accounts.find((x) => x.id === params[0] && x.primary_role === 'seeker');
      if (!a) return { rowCount: 0, rows: [] };
      const p = db.seekerProfiles.find((x) => x.account_id === a.id) || {};
      return {
        rowCount: 1,
        rows: [
          {
            id: a.id,
            status: a.status,
            display_alias: p.display_alias || null,
            preferred_languages: p.preferred_languages || ['hi', 'en'],
            gender_pref: p.gender_pref || null,
            reminders_opt_in: Boolean(p.reminders_opt_in),
          },
        ],
      };
    }

    if (sql.startsWith('SELECT c.id AS case_id, c.seeker_alias, c.lang, c.status AS case_status')) {
      const rows = db.supportCases
        .filter((c) => c.seeker_account_id === params[0])
        .map((c) => {
          const s = db.talkSessions.find((ts) => ts.case_id === c.id) || null;
          return {
            case_id: c.id,
            seeker_alias: c.seeker_alias,
            lang: c.lang,
            case_status: c.status,
            created_at: c.created_at,
            session_id: s?.id || null,
            duration_sec: s?.duration_sec ?? null,
            seeker_helped_vote: s?.seeker_helped_vote ?? null,
            ended_at: s?.ended_at || null,
          };
        });
      return { rowCount: rows.length, rows };
    }

    // ---- SEEKER DEVICES & SUPPORT CASES ----
    if (sql.startsWith('UPDATE seeker_devices SET claimed_account_id = $2 WHERE device_fingerprint_sha256 = $1')) {
      const dev = db.seekerDevices.find(
        (d) => d.device_fingerprint_sha256 === params[0] && (!d.claimed_account_id || d.claimed_account_id === params[1]),
      );
      if (!dev) return { rowCount: 0, rows: [] };
      dev.claimed_account_id = params[1];
      return { rowCount: 1, rows: [{ id: dev.id }] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET claimed_account_id = COALESCE(claimed_account_id, $2) WHERE id = $1')) {
      const dev = db.seekerDevices.find((d) => d.id === params[0]);
      if (dev && !dev.claimed_account_id) dev.claimed_account_id = params[1];
      return { rowCount: dev ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE support_cases SET seeker_account_id = $2 WHERE seeker_device_id = $1 AND seeker_account_id IS NULL')) {
      let count = 0;
      for (const c of db.supportCases) {
        if (c.seeker_device_id === params[0] && !c.seeker_account_id) {
          c.seeker_account_id = params[1];
          count++;
        }
      }
      return { rowCount: count, rows: [] };
    }

    if (sql.startsWith('UPDATE support_cases SET seeker_account_id = COALESCE(seeker_account_id, $2) WHERE id = $1')) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c && !c.seeker_account_id) c.seeker_account_id = params[1];
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    // ---- TALK NOW QUERIES ----
    if (sql.includes('FROM listener_profiles WHERE is_approved = TRUE') && sql.includes('AS total')) {
      return { rowCount: 1, rows: [{ total: 1 }] };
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
        claimed_account_id: null,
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

    if (sql.startsWith('SELECT id, seeker_alias, status, active_session_id, created_at FROM support_cases WHERE seeker_device_id = $1')) {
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
        seeker_account_id: null,
        seeker_alias: params[1],
        lang: params[2],
        gender_pref: params[3],
        risk_level: 'low',
        status: 'queued',
        active_session_id: null,
        created_at: now,
      };
      db.supportCases.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith("SELECT COUNT(*)::int AS pos FROM support_cases WHERE status = 'queued'")) {
      return { rowCount: 1, rows: [{ pos: 1 }] };
    }

    // ---- ADMIN LOGIN (for cross-role isolation tests) ----
    if (sql.startsWith("SELECT id, primary_role, email, password_hash, status, last_login_at FROM accounts WHERE email = $1 AND primary_role IN ('clinical_reviewer', 'super_admin')")) {
      const row = db.accounts.find(
        (a) =>
          a.email &&
          a.email.toLowerCase() === String(params[0]).toLowerCase() &&
          ['clinical_reviewer', 'super_admin'].includes(a.primary_role),
      );
      return { rowCount: row ? 1 : 0, rows: row ? [{ ...row }] : [] };
    }

    if (sql === 'UPDATE accounts SET last_login_at = now() WHERE id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) a.last_login_at = now;
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    // ---- AUTH SESSIONS ----
    if (sql.startsWith('INSERT INTO auth_sessions')) {
      db.sessions.push({
        id: crypto.randomUUID(),
        account_id: params[0],
        token_family_id: params[1],
        refresh_token_sha256: params[2],
        access_jti: params[3],
        ip_hash: params[4],
        user_agent: params[5],
        expires_at: params[6] instanceof Date ? params[6].toISOString() : params[6],
        revoked_at: null,
        revoke_reason: null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT s.id, s.account_id, s.token_family_id, s.expires_at, s.revoked_at')) {
      const s = db.sessions.find((x) => x.refresh_token_sha256 === params[0]);
      if (!s) return { rowCount: 0, rows: [] };
      const a = db.accounts.find((x) => x.id === s.account_id);
      return {
        rowCount: 1,
        rows: [
          {
            ...s,
            primary_role: a.primary_role,
            email: a.email,
            status: a.status,
          },
        ],
      };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = COALESCE(revoked_at, now()), revoke_reason = 'reuse_detected'")) {
      for (const s of db.sessions) {
        if (s.token_family_id === params[0]) {
          s.revoked_at = s.revoked_at || now;
          s.revoke_reason = 'reuse_detected';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'rotated'")) {
      const s = db.sessions.find((x) => x.id === params[0]);
      if (s) {
        s.revoked_at = now;
        s.revoke_reason = 'rotated';
      }
      return { rowCount: s ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout_all'")) {
      for (const s of db.sessions) {
        if (s.account_id === params[0] && !s.revoked_at) {
          s.revoked_at = now;
          s.revoke_reason = 'logout_all';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout' WHERE refresh_token_sha256 = $1")) {
      const s = db.sessions.find((x) => x.refresh_token_sha256 === params[0] && x.account_id === params[1]);
      if (s) {
        s.revoked_at = now;
        s.revoke_reason = 'logout';
      }
      return { rowCount: s ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout' WHERE access_jti = $1")) {
      const s = db.sessions.find((x) => x.access_jti === params[0] && x.account_id === params[1]);
      if (s) {
        s.revoked_at = now;
        s.revoke_reason = 'logout';
      }
      return { rowCount: s ? 1 : 0, rows: [] };
    }

    throw new Error(`Unhandled seeker fake SQL: ${sql}`);
  }

  return {
    state: db,
    seedAccount({
      primaryRole,
      email,
      passwordHash = null,
      authProvider = 'otp_only',
      googleSub = null,
      status = 'active',
      displayAlias = null,
    }) {
      const id = crypto.randomUUID();
      const row = {
        id,
        primary_role: primaryRole,
        email: email.toLowerCase(),
        phone_e164: null,
        password_hash: passwordHash,
        auth_provider: authProvider,
        google_sub: googleSub,
        email_verified_at: new Date().toISOString(),
        phone_verified_at: null,
        status,
        last_login_at: null,
        created_at: new Date().toISOString(),
      };
      db.accounts.push(row);
      if (primaryRole === 'seeker' && displayAlias) {
        db.seekerProfiles.push({
          account_id: id,
          display_alias: displayAlias,
          preferred_languages: ['hi', 'en'],
          gender_pref: null,
          reminders_opt_in: false,
        });
      }
      return row;
    },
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

describe('One-Click Google OAuth — Strictly Regular Users (Seekers) Only', () => {
  let tmpRoot;
  let kv;
  let pool;
  let server;
  let origin;
  let apiBase;
  let testConfig;
  let nextMockGoogleProfile;
  let lastTokenExchangeBody;

  before(async () => {
    tmpRoot = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'psycbridge-oauth-test-'));
    kv = createFakeKv();
    pool = createSeekerFakePgPool();
    const storage = createLocalStorageProvider({ rootDir: tmpRoot });

    testConfig = {
      NODE_ENV: 'development',
      API_PUBLIC_URL: 'http://127.0.0.1:3000',
      APP_PUBLIC_URL: 'http://localhost:3001',
      API_PREFIX: '',
      JWT_SECRET: 'test-seeker-oauth-jwt-secret-min-32-chars',
      JWT_EXPIRES_IN: '15m',
      OTP_HMAC_SECRET: 'test-seeker-oauth-otp-hmac-secret-32-chars',
      PII_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      COOKIE_SECURE: false,
      COOKIE_SAMESITE: 'strict',
      CORS_ALLOWED_ORIGINS: ['http://localhost:3001'],
      GOOGLE_CLIENT_ID: 'test-google-client-id.apps.googleusercontent.com',
      GOOGLE_CLIENT_SECRET: 'test-google-client-secret-value',
      GOOGLE_REDIRECT_URI: 'http://127.0.0.1:3000/api/v1/seekers/auth/google/callback',
      GOOGLE_AUTH_SCOPES: 'openid email profile',
      GOOGLE_AUTH_PROMPT: 'select_account',
      GOOGLE_STATE_TTL_SEC: 600,
    };

    // Seed non-seeker accounts that MUST be strictly blocked from Google OAuth
    const adminHash = await bcrypt.hash('SuperAdmin#2026', 10);
    pool.seedAccount({ primaryRole: 'super_admin', email: 'super.admin@psycbridge.in', passwordHash: adminHash, authProvider: 'password' });
    pool.seedAccount({ primaryRole: 'clinical_reviewer', email: 'reviewer@psycbridge.in', passwordHash: adminHash, authProvider: 'password' });
    pool.seedAccount({ primaryRole: 'coordinator', email: 'coord@psycbridge.in', authProvider: 'password' });
    pool.seedAccount({ primaryRole: 'practitioner', email: 'dr.active@example.com', status: 'active' });
    pool.seedAccount({ primaryRole: 'practitioner', email: 'dr.draft@example.com', status: 'pending' });
    pool.seedAccount({ primaryRole: 'listener', email: 'listener.shift@example.com', status: 'active' });

    // Seed an existing OTP-only seeker & a suspended seeker
    pool.seedAccount({ primaryRole: 'seeker', email: 'existing.seeker@example.com', authProvider: 'otp_only', status: 'active', displayAlias: 'CalmWillow' });
    pool.seedAccount({ primaryRole: 'seeker', email: 'suspended.seeker@example.com', authProvider: 'google', googleSub: 'sub-suspended-1', status: 'suspended', displayAlias: 'PausedPine' });

    // Seed an anonymous seeker device + unlinked case to test post-OAuth device claiming
    const anonDeviceId = crypto.randomUUID();
    pool.state.seekerDevices.push({
      id: anonDeviceId,
      device_fingerprint_sha256: sha256Hex('browser-anon-claim-001'),
      current_alias: 'QuietHarbor22',
      preferred_lang: 'en',
      gender_pref: null,
      claimed_account_id: null,
      last_free_session_at: null,
      is_blocked: false,
    });
    pool.state.supportCases.push({
      id: crypto.randomUUID(),
      seeker_device_id: anonDeviceId,
      seeker_account_id: null,
      seeker_alias: 'QuietHarbor22',
      lang: 'en',
      status: 'post_help',
      created_at: new Date().toISOString(),
    });

    const mockFetch = async (url, init = {}) => {
      const u = String(url);
      if (u.startsWith('https://oauth2.googleapis.com/token')) {
        lastTokenExchangeBody = new URLSearchParams(String(init.body || ''));
        const prof = nextMockGoogleProfile;
        if (!prof) {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
        }
        const idToken = makeFakeIdToken({
          iss: 'https://accounts.google.com',
          aud: testConfig.GOOGLE_CLIENT_ID,
          sub: prof.sub,
          email: prof.email,
          email_verified: prof.email_verified,
          nonce: prof.nonceOverride !== undefined ? prof.nonceOverride : prof._expectedNonce,
          exp: Math.floor(Date.now() / 1000) + 3600,
        });
        return new Response(
          JSON.stringify({
            access_token: 'mock-google-access-token',
            token_type: 'Bearer',
            id_token: idToken,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (u.startsWith('https://openidconnect.googleapis.com/v1/userinfo')) {
        const prof = nextMockGoogleProfile;
        return new Response(
          JSON.stringify({
            sub: prof.sub,
            email: prof.email,
            email_verified: prof.email_verified,
            given_name: prof.given_name,
            name: prof.name,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      throw new Error(`Unexpected outbound fetch URL in test: ${u}`);
    };

    const otpDelivery = createOtpDeliveryService(testConfig);
    const app = express();
    app.use(express.json({ limit: '64kb' }));
    app.use('/api/v1/seekers', createSeekersRouter({ config: testConfig, pool, kv, fetchImpl: mockFetch }));
    app.use('/api/v1/admin', createAdminRouter({ config: testConfig, pool, kv, storage, otpDelivery }));
    app.use('/api/v1/professionals', createProfessionalsRouter({ config: testConfig, pool, kv, storage, otpDelivery }));
    app.use('/api/v1', createTalkNowRouter({ config: testConfig, pool, kv }));

    // Mount legacy /auth/google* compatibility aliases using the exact same seeker handlers
    const legacy = createSeekerOAuthHandlers({ config: testConfig, pool, kv, fetchImpl: mockFetch });
    app.get('/auth/google', legacy.startHandler);
    app.get('/auth/google/callback', legacy.callbackHandler);
    app.use((err, _req, res, _next) => {
      res.status(err.statusCode || 500).json({ success: false, error: { code: err.code || 'INTERNAL_ERROR', message: err.message } });
    });

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        origin = `http://127.0.0.1:${server.address().port}`;
        apiBase = `${origin}/api/v1`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (tmpRoot) await fsPromises.rm(tmpRoot, { recursive: true, force: true });
  });

  beforeEach(() => {
    kv.clearPrefix('pb:rl:');
  });

  async function startFlow({ query = '', pathPrefix = '/api/v1/seekers/auth/google' } = {}) {
    const res = await fetch(`${origin}${pathPrefix}${query}`, { redirect: 'manual' });
    const cookies = parseSetCookies(res);
    let authUrl;
    if (res.status === 302) {
      authUrl = new URL(res.headers.get('location'));
    } else {
      const body = await res.json();
      authUrl = body?.data?.authUrl ? new URL(body.data.authUrl) : null;
      return { res, body, cookies, authUrl };
    }
    return { res, cookies, authUrl };
  }

  it('reports Google OAuth as seeker-only and returns 501/redirect when credentials are missing', async () => {
    const statusRes = await fetch(`${apiBase}/seekers/auth/google/status`);
    assert.equal(statusRes.status, 200);
    const statusData = (await statusRes.json()).data;
    assert.equal(statusData.configured, true);
    assert.equal(statusData.allowedRole, 'seeker');
    assert.ok(statusData.excludedRoles.includes('super_admin'));
    assert.ok(statusData.excludedRoles.includes('practitioner'));

    // Test isolated unconfigured router
    const unconfApp = express();
    unconfApp.use(
      '/api/v1/seekers',
      createSeekersRouter({
        config: { ...testConfig, GOOGLE_CLIENT_ID: '', GOOGLE_CLIENT_SECRET: '' },
        pool,
        kv,
      }),
    );
    const unconfSrv = await new Promise((resolve) => {
      const s = unconfApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    const unconfBase = `http://127.0.0.1:${unconfSrv.address().port}/api/v1/seekers`;

    try {
      const st = await (await fetch(`${unconfBase}/auth/google/status`)).json();
      assert.equal(st.data.configured, false);

      const apiErr = await fetch(`${unconfBase}/auth/google?format=json`);
      assert.equal(apiErr.status, 501);
      assert.equal((await apiErr.json()).error.code, 'GOOGLE_NOT_CONFIGURED');

      const browserRedir = await fetch(`${unconfBase}/auth/google`, { redirect: 'manual' });
      assert.equal(browserRedir.status, 302);
      assert.equal(
        browserRedir.headers.get('location'),
        'http://localhost:3001/login?role=user&oauth_error=google_not_configured',
      );
    } finally {
      await new Promise((resolve) => unconfSrv.close(resolve));
    }
  });

  it('rejects any attempt to initiate Google OAuth for admin, practitioner, or listener roles', async () => {
    for (const forbiddenRole of ['admin', 'super_admin', 'clinical_reviewer', 'coordinator', 'practitioner', 'professional', 'listener']) {
      const res = await fetch(`${apiBase}/seekers/auth/google?role=${encodeURIComponent(forbiddenRole)}&format=json`);
      assert.equal(res.status, 403, `Expected 403 for role=${forbiddenRole}`);
      const body = await res.json();
      assert.equal(body.error.code, 'OAUTH_ROLE_NOT_ALLOWED');

      // Browser mode redirects with role_not_allowed error code
      const redir = await fetch(`${apiBase}/seekers/auth/google?role=${encodeURIComponent(forbiddenRole)}`, { redirect: 'manual' });
      assert.equal(redir.status, 302);
      assert.equal(redir.headers.get('location'), 'http://localhost:3001/login?role=user&oauth_error=role_not_allowed');
    }

    // Legacy /auth/google alias enforces the exact same rule
    const legacyBlocked = await fetch(`${origin}/auth/google?role=practitioner&format=json`);
    assert.equal(legacyBlocked.status, 403);
    assert.equal((await legacyBlocked.json()).error.code, 'OAUTH_ROLE_NOT_ALLOWED');
  });

  it('completes one-click Google signup for new seeker, enforces PKCE & Open Redirect safety, claims anonymous device, and links Talk Now', async () => {
    // Pass malicious Open Redirect target + anonymous device_uuid
    const { res: startRes, cookies: startCookies, authUrl } = await startFlow({
      query: '?next=https://evil.example.com/steal&device_uuid=browser-anon-claim-001',
    });

    assert.equal(startRes.status, 302);
    assert.equal(authUrl.origin, 'https://accounts.google.com');
    assert.equal(authUrl.searchParams.get('client_id'), testConfig.GOOGLE_CLIENT_ID);
    assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(authUrl.searchParams.get('prompt'), 'select_account');
    assert.ok(authUrl.searchParams.get('code_challenge'));
    assert.ok(authUrl.searchParams.get('state'));
    assert.ok(authUrl.searchParams.get('nonce'));

    // State cookie must be HttpOnly + SameSite=Lax (not Strict, so Google callback sends it)
    assert.ok(startCookies.pairs.pb_oauth_state);
    const rawStateHeader = startCookies.rawList.find((c) => c.startsWith('pb_oauth_state='));
    assert.match(rawStateHeader, /HttpOnly/i);
    assert.match(rawStateHeader, /SameSite=Lax/i);

    const state = authUrl.searchParams.get('state');
    const nonce = authUrl.searchParams.get('nonce');
    nextMockGoogleProfile = {
      sub: 'google-sub-user-101',
      email: 'ananya.user@gmail.com',
      email_verified: true,
      given_name: 'Ananya',
      name: 'Ananya Verma',
      _expectedNonce: nonce,
    };

    const cbRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=google-auth-code-101&state=${encodeURIComponent(state)}`,
      {
        redirect: 'manual',
        headers: { Cookie: makeCookieHeader({ pb_oauth_state: startCookies.pairs.pb_oauth_state }) },
      },
    );

    assert.equal(cbRes.status, 302);
    // Open redirect was sanitized to /seeker
    assert.equal(cbRes.headers.get('location'), 'http://localhost:3001/seeker?auth=google_success');
    // PKCE code_verifier was submitted in token exchange
    assert.ok(lastTokenExchangeBody.get('code_verifier'));
    const computedChallenge = crypto
      .createHash('sha256')
      .update(lastTokenExchangeBody.get('code_verifier'))
      .digest('base64url');
    assert.equal(computedChallenge, authUrl.searchParams.get('code_challenge'));

    const sessionCookies = parseSetCookies(cbRes);
    assert.ok(sessionCookies.pairs.pb_seeker_access);
    assert.ok(sessionCookies.pairs.pb_seeker_refresh);
    assert.ok(sessionCookies.pairs.pb_seeker_csrf);

    // Check DB state: seeker account created, device & prior anonymous case claimed
    const createdAcc = pool.state.accounts.find((a) => a.email === 'ananya.user@gmail.com');
    assert.ok(createdAcc);
    assert.equal(createdAcc.primary_role, 'seeker');
    assert.equal(createdAcc.auth_provider, 'google');
    assert.equal(createdAcc.google_sub, 'google-sub-user-101');
    assert.equal(createdAcc.status, 'active');

    const claimedDevice = pool.state.seekerDevices.find(
      (d) => d.device_fingerprint_sha256 === sha256Hex('browser-anon-claim-001'),
    );
    assert.equal(claimedDevice.claimed_account_id, createdAcc.id);

    // GET /api/v1/seekers/me returns synced profile + claimed past session
    const meRes = await fetch(`${apiBase}/seekers/me`, {
      headers: { Cookie: makeCookieHeader({ pb_seeker_access: sessionCookies.pairs.pb_seeker_access }) },
    });
    assert.equal(meRes.status, 200);
    const meData = (await meRes.json()).data;
    assert.equal(meData.role, 'seeker');
    assert.equal(meData.displayAlias, 'Ananya');
    assert.equal(meData.recentSessions.length, 1);

    // PATCH /api/v1/seekers/me enforces CSRF double-submit guard
    const noCsrfPatch = await fetch(`${apiBase}/seekers/me`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader({
          pb_seeker_access: sessionCookies.pairs.pb_seeker_access,
          pb_seeker_csrf: sessionCookies.pairs.pb_seeker_csrf,
        }),
      },
      body: JSON.stringify({ displayAlias: 'QuietAnanya' }),
    });
    assert.equal(noCsrfPatch.status, 403);
    assert.equal((await noCsrfPatch.json()).error.code, 'CSRF_TOKEN_MISSING');

    // Valid CSRF updates alias and ignores mass-assignment attempt on role/status
    const validPatch = await fetch(`${apiBase}/seekers/me`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader({
          pb_seeker_access: sessionCookies.pairs.pb_seeker_access,
          pb_seeker_csrf: sessionCookies.pairs.pb_seeker_csrf,
        }),
        'X-CSRF-Token': sessionCookies.pairs.pb_seeker_csrf,
      },
      body: JSON.stringify({
        displayAlias: 'QuietAnanya',
        primary_role: 'super_admin',
        role: 'super_admin',
        status: 'suspended',
      }),
    });
    assert.equal(validPatch.status, 200);
    const patched = (await validPatch.json()).data;
    assert.equal(patched.displayAlias, 'QuietAnanya');
    assert.equal(patched.role, 'seeker');
    assert.equal(createdAcc.primary_role, 'seeker');

    // Signed-in seeker joining Talk Now links new case to seeker_account_id & uses displayAlias
    const joinRes = await fetch(`${apiBase}/talk-now/join`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader({ pb_seeker_access: sessionCookies.pairs.pb_seeker_access }),
      },
      body: JSON.stringify({ device_uuid: 'browser-signed-in-002', lang: 'en' }),
    });
    assert.equal(joinRes.status, 200);
    const joinData = await joinRes.json();
    assert.equal(joinData.nickname, 'QuietAnanya');
    const linkedCase = pool.state.supportCases.find((c) => c.id === joinData.case_id);
    assert.equal(linkedCase.seeker_account_id, createdAcc.id);
  });

  it('hard-blocks admins, clinical reviewers, coordinators, practitioners (draft & active), and listeners on Google OAuth callback', async () => {
    const blockedCases = [
      { role: 'super_admin', email: 'super.admin@psycbridge.in', sub: 'sub-admin-try-1' },
      { role: 'clinical_reviewer', email: 'reviewer@psycbridge.in', sub: 'sub-reviewer-try-2' },
      { role: 'coordinator', email: 'coord@psycbridge.in', sub: 'sub-coord-try-3' },
      { role: 'practitioner', email: 'dr.active@example.com', sub: 'sub-pro-active-4' },
      { role: 'practitioner', email: 'dr.draft@example.com', sub: 'sub-pro-draft-5' },
      { role: 'listener', email: 'listener.shift@example.com', sub: 'sub-listener-6' },
    ];

    for (const tc of blockedCases) {
      const { cookies: startCookies, authUrl } = await startFlow();
      const state = authUrl.searchParams.get('state');
      const nonce = authUrl.searchParams.get('nonce');

      nextMockGoogleProfile = {
        sub: tc.sub,
        email: tc.email,
        email_verified: true,
        given_name: 'Blocked',
        name: 'Blocked Role',
        _expectedNonce: nonce,
      };

      const cbRes = await fetch(
        `${apiBase}/seekers/auth/google/callback?code=code-${tc.sub}&state=${encodeURIComponent(state)}&format=json`,
        {
          headers: { Cookie: makeCookieHeader({ pb_oauth_state: startCookies.pairs.pb_oauth_state }) },
        },
      );

      assert.equal(cbRes.status, 403, `Expected 403 for ${tc.role} (${tc.email})`);
      const body = await cbRes.json();
      assert.equal(body.error.code, 'OAUTH_ROLE_NOT_ALLOWED');

      // Must NOT issue any seeker session cookies
      const respCookies = parseSetCookies(cbRes);
      assert.equal(respCookies.pairs.pb_seeker_access, undefined);
      assert.equal(respCookies.pairs.pb_seeker_refresh, undefined);

      // Account must remain completely untouched (google_sub NOT linked!)
      const acc = pool.state.accounts.find((a) => a.email === tc.email);
      assert.equal(acc.google_sub, null);
      assert.equal(acc.primary_role, tc.role);

      // Security audit event must be persisted
      const auditHit = pool.state.audits.find(
        (e) => e.action === 'SEEKER_OAUTH_ROLE_BLOCKED' && e.target_id === acc.id && e.metadata.blockedRole === tc.role,
      );
      assert.ok(auditHit, `Expected SEEKER_OAUTH_ROLE_BLOCKED audit for ${tc.role}`);
    }

    // Also verify browser redirect mode redirects cleanly with role_not_allowed
    const { cookies: bCookies, authUrl: bUrl } = await startFlow();
    nextMockGoogleProfile = {
      sub: 'sub-admin-browser-redir',
      email: 'super.admin@psycbridge.in',
      email_verified: true,
      given_name: 'Admin',
      name: 'Super Admin',
      _expectedNonce: bUrl.searchParams.get('nonce'),
    };
    const redirRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=code-admin-redir&state=${encodeURIComponent(bUrl.searchParams.get('state'))}`,
      {
        redirect: 'manual',
        headers: { Cookie: makeCookieHeader({ pb_oauth_state: bCookies.pairs.pb_oauth_state }) },
      },
    );
    assert.equal(redirRes.status, 302);
    assert.equal(redirRes.headers.get('location'), 'http://localhost:3001/login?role=user&oauth_error=role_not_allowed');
  });

  it('blocks Login CSRF (missing/mismatched state cookie), state replay, unverified Google email, and suspended seekers', async () => {
    // 1. Login CSRF: valid state in Redis, wrong cookie
    const { cookies: c1, authUrl: u1 } = await startFlow();
    const state1 = u1.searchParams.get('state');
    const csrfRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=some-code&state=${encodeURIComponent(state1)}&format=json`,
      { headers: { Cookie: makeCookieHeader({ pb_oauth_state: 'wrong-attacker-cookie' }) } },
    );
    assert.equal(csrfRes.status, 400);
    assert.equal((await csrfRes.json()).error.code, 'OAUTH_STATE_INVALID');

    // 2. State replay: state1 was consumed on failed attempt; retrying with original cookie still fails
    const replayRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=some-code&state=${encodeURIComponent(state1)}&format=json`,
      { headers: { Cookie: makeCookieHeader({ pb_oauth_state: c1.pairs.pb_oauth_state }) } },
    );
    assert.equal(replayRes.status, 400);
    assert.equal((await replayRes.json()).error.code, 'OAUTH_STATE_INVALID');

    // 3. Unverified Google email rejected
    const { cookies: c2, authUrl: u2 } = await startFlow();
    nextMockGoogleProfile = {
      sub: 'sub-unverified-1',
      email: 'unverified.user@example.com',
      email_verified: false,
      given_name: 'Unverified',
      name: 'Unverified User',
      _expectedNonce: u2.searchParams.get('nonce'),
    };
    const unvRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=code-unv&state=${encodeURIComponent(u2.searchParams.get('state'))}&format=json`,
      { headers: { Cookie: makeCookieHeader({ pb_oauth_state: c2.pairs.pb_oauth_state }) } },
    );
    assert.equal(unvRes.status, 403);
    assert.equal((await unvRes.json()).error.code, 'OAUTH_EMAIL_UNVERIFIED');

    // 4. Suspended seeker account rejected
    const { cookies: c3, authUrl: u3 } = await startFlow();
    nextMockGoogleProfile = {
      sub: 'sub-suspended-1',
      email: 'suspended.seeker@example.com',
      email_verified: true,
      given_name: 'Paused',
      name: 'Paused User',
      _expectedNonce: u3.searchParams.get('nonce'),
    };
    const suspRes = await fetch(
      `${apiBase}/seekers/auth/google/callback?code=code-susp&state=${encodeURIComponent(u3.searchParams.get('state'))}&format=json`,
      { headers: { Cookie: makeCookieHeader({ pb_oauth_state: c3.pairs.pb_oauth_state }) } },
    );
    assert.equal(suspRes.status, 403);
    assert.equal((await suspRes.json()).error.code, 'ACCOUNT_INACTIVE');
  });

  it('links existing OTP seeker on Google login, enforces cross-role token isolation, rotates refresh tokens with reuse detection, and revokes on logout', async () => {
    // 1. Existing seeker links google_sub cleanly via legacy /auth/google* alias
    const { cookies: sc, authUrl: su } = await startFlow({ pathPrefix: '/auth/google' });
    nextMockGoogleProfile = {
      sub: 'sub-existing-seeker-99',
      email: 'existing.seeker@example.com',
      email_verified: true,
      given_name: 'Existing',
      name: 'Existing Seeker',
      _expectedNonce: su.searchParams.get('nonce'),
    };
    const cb = await fetch(
      `${origin}/auth/google/callback?code=code-existing&state=${encodeURIComponent(su.searchParams.get('state'))}&format=json`,
      { headers: { Cookie: makeCookieHeader({ pb_oauth_state: sc.pairs.pb_oauth_state }) } },
    );
    assert.equal(cb.status, 200);
    const cbData = (await cb.json()).data;
    assert.equal(cbData.isNewAccount, false);
    assert.equal(cbData.user.displayAlias, 'CalmWillow'); // preserves existing alias
    const accessToken = cbData.tokens.accessToken;
    const refreshToken1 = cbData.tokens.refreshToken;

    // 2. Seeker token CANNOT access /api/v1/admin/me or /api/v1/professionals/me
    const adminProbe = await fetch(`${apiBase}/admin/me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    assert.equal(adminProbe.status, 403);
    assert.equal((await adminProbe.json()).error.code, 'INSUFFICIENT_SCOPE');

    const proProbe = await fetch(`${apiBase}/professionals/me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    assert.equal(proProbe.status, 403);
    assert.equal((await proProbe.json()).error.code, 'INSUFFICIENT_SCOPE');

    // 3. Admin refresh token CANNOT refresh on /api/v1/seekers/auth/refresh
    const adminLogin = await fetch(`${apiBase}/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'super.admin@psycbridge.in', password: 'SuperAdmin#2026' }),
    });
    assert.equal(adminLogin.status, 200);
    const adminRefresh = (await adminLogin.json()).data.tokens.refreshToken;

    const crossRefresh = await fetch(`${apiBase}/seekers/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: adminRefresh }),
    });
    assert.equal(crossRefresh.status, 403);
    assert.equal((await crossRefresh.json()).error.code, 'FORBIDDEN');

    // 4. Seeker refresh rotates cleanly; replaying old token revokes entire family
    const rot1 = await fetch(`${apiBase}/seekers/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: refreshToken1 }),
    });
    assert.equal(rot1.status, 200);
    const rot1Data = (await rot1.json()).data;
    const refreshToken2 = rot1Data.tokens.refreshToken;
    assert.notEqual(refreshToken2, refreshToken1);

    const replayOld = await fetch(`${apiBase}/seekers/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: refreshToken1 }),
    });
    assert.equal(replayOld.status, 401);
    assert.equal((await replayOld.json()).error.code, 'SESSION_REVOKED');

    // Newly rotated token from compromised family is now also revoked!
    const afterReuse = await fetch(`${apiBase}/seekers/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: refreshToken2 }),
    });
    assert.equal(afterReuse.status, 401);

    // 5. Logout immediately revokes access token JTI in Redis
    const logoutRes = await fetch(`${apiBase}/seekers/auth/logout`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({ allDevices: true }),
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${apiBase}/seekers/me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    assert.equal(afterLogout.status, 401);
    assert.equal((await afterLogout.json()).error.code, 'TOKEN_REVOKED');
  });
});
