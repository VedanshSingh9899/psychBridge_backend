// backend/tests/helpers/fakeInfra.js
// Isolated in-memory Redis KV & PostgreSQL Pool fakes for standalone backend tests.

import crypto from 'node:crypto';

export function createFakeKv() {
  const strings = new Map();
  const hashes = new Map();

  return {
    isOpen: true,
    _strings: strings,
    _hashes: hashes,
    async get(key) {
      return strings.has(key) ? strings.get(key) : null;
    },
    async set(key, value) {
      strings.set(key, String(value));
      return 'OK';
    },
    async del(key) {
      return Number(strings.delete(key)) + Number(hashes.delete(key));
    },
    async incr(key) {
      const next = Number(strings.get(key) || '0') + 1;
      strings.set(key, String(next));
      return next;
    },
    async expire() {
      return 1;
    },
    async hSet(key, fields) {
      const cur = hashes.get(key) || {};
      for (const [k, v] of Object.entries(fields)) {
        cur[k] = String(v);
      }
      hashes.set(key, cur);
      return Object.keys(fields).length;
    },
    async hGetAll(key) {
      return { ...(hashes.get(key) || {}) };
    },
    async exists(key) {
      return strings.has(key) || hashes.has(key) ? 1 : 0;
    },
    async EXISTS(key) {
      return this.exists(key);
    },
    clearPrefix(prefix) {
      for (const k of [...strings.keys()]) {
        if (k.startsWith(prefix)) strings.delete(k);
      }
      for (const k of [...hashes.keys()]) {
        if (k.startsWith(prefix)) hashes.delete(k);
      }
    },
    dumpRawValues() {
      return JSON.stringify({
        strings: [...strings.entries()],
        hashes: [...hashes.entries()],
      });
    },
  };
}

export function createFakePgPool() {
  let state = {
    accounts: [],
    profiles: [],
    credentials: [],
    addresses: [],
    documents: [],
    consents: [],
    reviews: [],
    sessions: [],
    otps: [],
    audits: [],
    supportCases: [],
    listenerProfiles: [],
  };

  function norm(sql) {
    return sql.replace(/\s+/g, ' ').trim();
  }

  function filterAdminRegistrations(db, sql, params) {
    let rows = db.accounts
      .filter((a) => a.primary_role === 'practitioner')
      .map((a) => {
        const p = db.profiles.find((x) => x.account_id === a.id);
        const c = db.credentials.find((x) => x.practitioner_id === a.id) || null;
        return p ? { a, p, c } : null;
      })
      .filter(Boolean);

    let pIdx = 0;
    if (sql.includes('p.verification_stage = $')) {
      const stageVal = params[pIdx++];
      rows = rows.filter((r) => r.p.verification_stage === stageVal);
    }
    if (sql.includes('c.statutory_group = $')) {
      const grpVal = params[pIdx++];
      rows = rows.filter((r) => r.c && r.c.statutory_group === grpVal);
    }
    if (sql.includes('a.email_verified_at IS NOT NULL')) {
      rows = rows.filter((r) => Boolean(r.a.email_verified_at));
    } else if (sql.includes('a.email_verified_at IS NULL')) {
      rows = rows.filter((r) => !r.a.email_verified_at);
    }
    if (sql.includes('ILIKE')) {
      const pattern = String(params[pIdx++] || '').replace(/^%|%$/g, '').toLowerCase();
      rows = rows.filter((r) => {
        const hay = [
          r.p.full_legal_name,
          r.a.email,
          r.a.phone_e164,
          r.p.provisional_code,
          r.p.application_code,
          r.c?.license_number,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return hay.includes(pattern);
      });
    }
    return { rows, nextParamIdx: pIdx };
  }

  function exec(db, rawSql, params = []) {
    const sql = norm(rawSql);
    const now = new Date().toISOString();

    if (sql.startsWith('INSERT INTO audit_events')) {
      let parsedMeta = {};
      try {
        parsedMeta = params[6] ? JSON.parse(params[6]) : {};
      } catch {
        parsedMeta = {};
      }
      db.audits.push({
        id: crypto.randomUUID(),
        actor_account_id: params[0] || null,
        actor_role: params[1] || 'system',
        action: params[2] || 'UNKNOWN',
        target_type: params[3] || 'unknown',
        target_id: params[4] || null,
        reason: params[5] || null,
        metadata: parsedMeta,
        ip_hash: params[7] || null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT e.id, e.actor_account_id, e.actor_role, e.action')) {
      const limit = Number(params[0] || 40);
      const rows = [...db.audits]
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, limit)
        .map((e) => {
          const actorAcc = e.actor_account_id ? db.accounts.find((a) => a.id === e.actor_account_id) : null;
          return {
            ...e,
            actor_email: actorAcc?.email || null,
          };
        });
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT id, seeker_alias, lang, risk_level, status, created_at FROM support_cases')) {
      const rows = db.supportCases.filter((c) => ['queued', 'in_session', 'stuck'].includes(c.status));
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT display_alias FROM listener_profiles')) {
      const rows = db.listenerProfiles.filter((l) => l.is_approved && l.availability_mode === 'available');
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT COALESCE(public_alias, full_legal_name) AS display_name FROM practitioner_profiles')) {
      const rows = db.profiles
        .filter((p) => p.verification_stage === 'verified' && p.availability_mode === 'available')
        .map((p) => ({ display_name: p.public_alias || p.full_legal_name }));
      return { rowCount: rows.length, rows };
    }

    // ---- OTP VERIFICATIONS ----
    if (sql.startsWith('SELECT COUNT(*)::int AS hour_count, MAX(created_at) AS last_sent_at FROM otp_verifications')) {
      const oneHourAgo = Date.now() - 3600 * 1000;
      const matching = db.otps.filter(
        (o) => o.target_sha256 === params[0] && new Date(o.created_at).getTime() > oneHourAgo,
      );
      const last = matching.length
        ? matching.map((o) => o.created_at).sort().slice(-1)[0]
        : null;
      return { rowCount: 1, rows: [{ hour_count: matching.length, last_sent_at: last }] };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'superseded'")) {
      for (const o of db.otps) {
        if (o.account_id === params[0] && o.purpose === params[1] && o.status === 'pending') {
          o.status = 'superseded';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO otp_verifications')) {
      db.otps.push({
        id: crypto.randomUUID(),
        account_id: params[0],
        channel: params[1],
        purpose: params[2],
        target_sha256: params[3],
        target_masked: params[4],
        otp_hmac: params[5],
        verify_token_sha256: params[6],
        attempts: 0,
        max_attempts: params[7],
        status: 'pending',
        delivery_mode: params[8],
        delivery_provider: params[9],
        ip_hash: params[10],
        expires_at: params[11] instanceof Date ? params[11].toISOString() : params[11],
        verified_at: null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT id FROM otp_verifications WHERE account_id = $1 AND purpose = $2 AND target_sha256 = $3 AND status = \'pending\'') || sql.startsWith('SELECT id, account_id, otp_hmac, attempts, max_attempts, status, expires_at FROM otp_verifications')) {
      const hits = db.otps
        .filter(
          (o) =>
            o.account_id === params[0] &&
            o.purpose === params[1] &&
            o.target_sha256 === params[2] &&
            o.status === 'pending',
        )
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { rowCount: hits.length ? 1 : 0, rows: hits.length ? [{ ...hits[0] }] : [] };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'expired' WHERE account_id = $1")) {
      for (const o of db.otps) {
        if (o.account_id === params[0] && o.purpose === params[1] && o.target_sha256 === params[2] && o.status === 'pending') {
          o.status = 'expired';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'locked' WHERE account_id = $1")) {
      for (const o of db.otps) {
        if (o.account_id === params[0] && o.purpose === params[1] && o.target_sha256 === params[2] && o.status === 'pending') {
          o.status = 'locked';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT o.id, o.account_id, o.status, o.expires_at, o.target_masked')) {
      const o = db.otps.find((x) => x.verify_token_sha256 === params[0] && x.purpose === 'register_email');
      if (!o) return { rowCount: 0, rows: [] };
      const a = db.accounts.find((x) => x.id === o.account_id);
      return {
        rowCount: 1,
        rows: [
          {
            id: o.id,
            account_id: o.account_id,
            status: o.status,
            expires_at: o.expires_at,
            target_masked: o.target_masked,
            email: a?.email || null,
            email_verified_at: a?.email_verified_at || null,
            phone_verified_at: a?.phone_verified_at || null,
          },
        ],
      };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'expired'")) {
      const o = db.otps.find((x) => x.id === params[0]);
      if (o && (!sql.includes("status = 'pending'") || o.status === 'pending')) o.status = 'expired';
      return { rowCount: o ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'locked'")) {
      const o = db.otps.find((x) => x.id === params[0]);
      if (o) o.status = 'locked';
      return { rowCount: o ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE otp_verifications SET attempts = attempts + 1')) {
      const o = db.otps.find((x) => x.id === params[0]);
      o.attempts += 1;
      if (o.attempts >= o.max_attempts) o.status = 'locked';
      return { rowCount: 1, rows: [{ attempts: o.attempts, max_attempts: o.max_attempts, status: o.status }] };
    }

    if (sql.startsWith("UPDATE otp_verifications SET status = 'verified', verified_at = now() WHERE id = $1")) {
      const o = db.otps.find((x) => x.id === params[0]);
      if (o) {
        o.status = 'verified';
        o.verified_at = now;
      }
      return { rowCount: o ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, channel, purpose, target_masked, attempts, max_attempts, status')) {
      const rows = db.otps
        .filter((o) => o.account_id === params[0])
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, 15)
        .map(({ id, channel, purpose, target_masked, attempts, max_attempts, status, delivery_mode, delivery_provider, expires_at, verified_at, created_at }) => ({
          id,
          channel,
          purpose,
          target_masked,
          attempts,
          max_attempts,
          status,
          delivery_mode,
          delivery_provider,
          expires_at,
          verified_at,
          created_at,
        }));
      return { rowCount: rows.length, rows };
    }

    // ---- ADMIN AUTH & LISTING ----
    if (sql.startsWith("SELECT id, primary_role, email, password_hash, status, last_login_at FROM accounts WHERE email = $1 AND primary_role IN ('clinical_reviewer', 'super_admin')")) {
      const row = db.accounts.find(
        (a) =>
          a.email &&
          a.email.toLowerCase() === String(params[0]).toLowerCase() &&
          ['clinical_reviewer', 'super_admin'].includes(a.primary_role),
      );
      return { rowCount: row ? 1 : 0, rows: row ? [{ ...row }] : [] };
    }

    if (sql.startsWith("SELECT id, email, primary_role, status, last_login_at, created_at FROM accounts WHERE id = $1 AND primary_role IN ('clinical_reviewer', 'super_admin')")) {
      const row = db.accounts.find(
        (a) => a.id === params[0] && ['clinical_reviewer', 'super_admin'].includes(a.primary_role),
      );
      return { rowCount: row ? 1 : 0, rows: row ? [{ ...row }] : [] };
    }

    if (sql.includes('COUNT(*) FILTER (WHERE p.verification_stage IN')) {
      const all = db.accounts
        .filter((a) => a.primary_role === 'practitioner')
        .map((a) => ({ a, p: db.profiles.find((x) => x.account_id === a.id) }))
        .filter((x) => x.p);
      return {
        rowCount: 1,
        rows: [
          {
            total: all.length,
            pending_review: all.filter((x) => ['submitted', 'in_review', 'onboarding_call'].includes(x.p.verification_stage)).length,
            verified: all.filter((x) => x.p.verification_stage === 'verified').length,
            rejected: all.filter((x) => x.p.verification_stage === 'rejected').length,
            changes_requested: all.filter((x) => x.p.verification_stage === 'changes_requested').length,
            draft: all.filter((x) => x.p.verification_stage === 'draft').length,
            email_verified_count: all.filter((x) => Boolean(x.a.email_verified_at)).length,
          },
        ],
      };
    }

    if (sql.startsWith('SELECT COUNT(*)::int AS total FROM accounts a JOIN practitioner_profiles p ON p.account_id = a.id')) {
      const { rows } = filterAdminRegistrations(db, sql, params);
      return { rowCount: 1, rows: [{ total: rows.length }] };
    }

    if (sql.startsWith('SELECT a.id, a.email, a.phone_e164, a.status AS account_status') && sql.includes('stored_docs_count')) {
      const { rows, nextParamIdx } = filterAdminRegistrations(db, sql, params);
      const limit = Number(params[nextParamIdx] || 20);
      const offset = Number(params[nextParamIdx + 1] || 0);
      rows.sort((x, y) => (y.p.submitted_at || y.a.created_at).localeCompare(x.p.submitted_at || x.a.created_at));
      const pageRows = rows.slice(offset, offset + limit).map(({ a, p, c }) => ({
        id: a.id,
        email: a.email,
        phone_e164: a.phone_e164,
        account_status: a.status,
        email_verified_at: a.email_verified_at,
        phone_verified_at: a.phone_verified_at,
        created_at: a.created_at,
        application_code: p.application_code,
        provisional_code: p.provisional_code,
        full_legal_name: p.full_legal_name,
        base_state: p.base_state,
        base_city: p.base_city,
        category: p.category,
        practitioner_tier: p.practitioner_tier || 'psychologist',
        service_modes: p.service_modes || ['online'],
        at_home_surcharge_inr: p.at_home_surcharge_inr ?? 1000,
        verification_stage: p.verification_stage,
        is_publicly_listed: p.is_publicly_listed,
        submitted_at: p.submitted_at,
        verified_at: p.verified_at,
        statutory_group: c?.statutory_group || null,
        highest_qualification: c?.highest_qualification || null,
        license_number: c?.license_number || null,
        psv_status: c?.psv_status || null,
        stored_docs_count: db.documents.filter((d) => d.practitioner_id === a.id && !d.deleted_at && d.processing_status === 'stored').length,
        approved_docs_count: db.documents.filter((d) => d.practitioner_id === a.id && !d.deleted_at && d.review_status === 'approved').length,
      }));
      return { rowCount: pageRows.length, rows: pageRows };
    }

    if (sql.includes("WHERE a.id = $1 AND a.primary_role = 'practitioner'")) {
      const a = db.accounts.find((x) => x.id === params[0] && x.primary_role === 'practitioner');
      const p = a && db.profiles.find((x) => x.account_id === a.id);
      if (!a || !p) return { rowCount: 0, rows: [] };
      const c = db.credentials.find((x) => x.practitioner_id === a.id) || null;
      return {
        rowCount: 1,
        rows: [
          {
            ...p,
            ...a,
            account_status: a.status,
            statutory_group: c?.statutory_group || null,
          },
        ],
      };
    }

    if (sql === 'SELECT a.email, p.full_legal_name, p.application_code FROM accounts a JOIN practitioner_profiles p ON p.account_id = a.id WHERE a.id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      const p = a && db.profiles.find((x) => x.account_id === a.id);
      return a && p
        ? { rowCount: 1, rows: [{ email: a.email, full_legal_name: p.full_legal_name, application_code: p.application_code }] }
        : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, consent_type, policy_version, accepted, accepted_at FROM practitioner_consents')) {
      const rows = db.consents.filter((c) => c.practitioner_id === params[0]);
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT id, reviewer_account_id, decision, applicant_feedback, internal_notes, created_at FROM verification_reviews')) {
      const rows = db.reviews.filter((r) => r.practitioner_id === params[0]);
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT id, doc_kind, processing_status, review_status FROM practitioner_documents')) {
      const rows = db.documents.filter(
        (d) =>
          d.practitioner_id === params[0] &&
          d.deleted_at === null &&
          d.processing_status !== 'rejected_invalid_file',
      );
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql.startsWith('UPDATE practitioner_documents SET review_status = $2, rejection_note = $3')) {
      const doc = db.documents.find((d) => d.id === params[0] && d.deleted_at === null);
      if (!doc) return { rowCount: 0, rows: [] };
      doc.review_status = params[1];
      doc.rejection_note = params[2];
      return {
        rowCount: 1,
        rows: [
          {
            id: doc.id,
            practitioner_id: doc.practitioner_id,
            doc_kind: doc.doc_kind,
            original_filename: doc.original_filename,
            review_status: doc.review_status,
            rejection_note: doc.rejection_note,
          },
        ],
      };
    }

    if (sql.startsWith('SELECT id, doc_kind, original_filename FROM practitioner_documents WHERE practitioner_id = $1')) {
      const rows = db.documents
        .filter((d) => d.practitioner_id === params[0] && !d.deleted_at && d.processing_status === 'stored' && d.review_status !== 'approved')
        .map((d) => ({ id: d.id, doc_kind: d.doc_kind, original_filename: d.original_filename }));
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith("UPDATE practitioner_documents SET review_status = 'approved', rejection_note = NULL WHERE practitioner_id = $1")) {
      let count = 0;
      for (const doc of db.documents) {
        if (doc.practitioner_id === params[0] && !doc.deleted_at && doc.processing_status === 'stored' && doc.review_status !== 'approved') {
          doc.review_status = 'approved';
          doc.rejection_note = null;
          count++;
        }
      }
      return { rowCount: count, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_documents SET review_status = 'approved' WHERE practitioner_id = $1")) {
      for (const doc of db.documents) {
        if (doc.practitioner_id === params[0] && !doc.deleted_at && doc.processing_status === 'stored' && doc.review_status === 'pending') {
          doc.review_status = 'approved';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql === "UPDATE accounts SET status = 'active' WHERE id = $1") {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) a.status = 'active';
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    if (sql === "UPDATE accounts SET status = 'suspended' WHERE id = $1") {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) a.status = 'suspended';
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET verification_stage = 'verified'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.verification_stage = 'verified';
        p.is_publicly_listed = true;
        p.verified_at = now;
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET verification_stage = 'rejected'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.verification_stage = 'rejected';
        p.is_publicly_listed = false;
        p.availability_mode = 'offline';
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET verification_stage = 'changes_requested'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.verification_stage = 'changes_requested';
        p.is_publicly_listed = false;
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET verification_stage = 'in_review'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) p.verification_stage = 'in_review';
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET verification_stage = 'onboarding_call'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) p.verification_stage = 'onboarding_call';
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET is_publicly_listed = FALSE, availability_mode = 'offline' WHERE account_id = $1")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.is_publicly_listed = false;
        p.availability_mode = 'offline';
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_credentials SET psv_status = 'matched'")) {
      const c = db.credentials.find((x) => x.practitioner_id === params[0]);
      if (c) {
        c.psv_status = 'matched';
        c.psv_checked_at = now;
      }
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'registration_rejected'") || sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'account_suspended'")) {
      const reason = sql.includes('account_suspended') ? 'account_suspended' : 'registration_rejected';
      for (const s of db.sessions) {
        if (s.account_id === params[0] && !s.revoked_at) {
          s.revoked_at = now;
          s.revoke_reason = reason;
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision')) {
      const decisionMatch = sql.match(/VALUES \(\$1, \$2, '([^']+)'/);
      db.reviews.push({
        id: crypto.randomUUID(),
        practitioner_id: params[0],
        reviewer_account_id: params[1],
        decision: decisionMatch ? decisionMatch[1] : 'queued',
        applicant_feedback: params[2],
        internal_notes: params[3],
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    // ---- REGISTRATION FLOW QUERIES ----
    if (sql.startsWith('SELECT 1 FROM practitioner_profiles WHERE provisional_code = $1 OR application_code = $2')) {
      const hit = db.profiles.find((p) => p.provisional_code === params[0] || p.application_code === params[1]);
      return { rowCount: hit ? 1 : 0, rows: hit ? [{ '?column?': 1 }] : [] };
    }

    if (sql.startsWith('SELECT id, email, phone_e164, status FROM accounts WHERE')) {
      const rows = db.accounts
        .filter(
          (a) =>
            (params[0] != null && a.email && a.email.toLowerCase() === String(params[0]).toLowerCase()) ||
            (params[1] != null && a.phone_e164 === params[1]),
        )
        .map(({ id, email, phone_e164, status }) => ({ id, email, phone_e164, status }));
      return { rowCount: rows.length, rows };
    }

    if (sql === 'SELECT id FROM accounts WHERE email = $1 AND id <> $2 LIMIT 1') {
      const hit = db.accounts.find((a) => a.email && a.email.toLowerCase() === String(params[0]).toLowerCase() && a.id !== params[1]);
      return { rowCount: hit ? 1 : 0, rows: hit ? [{ id: hit.id }] : [] };
    }

    if (sql === 'SELECT id FROM accounts WHERE phone_e164 = $1 AND id <> $2 LIMIT 1') {
      const hit = db.accounts.find((a) => a.phone_e164 === params[0] && a.id !== params[1]);
      return { rowCount: hit ? 1 : 0, rows: hit ? [{ id: hit.id }] : [] };
    }

    if (sql === 'UPDATE accounts SET email = $2, email_verified_at = NULL WHERE id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) {
        a.email = params[1];
        a.email_verified_at = null;
      }
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    if (sql === 'UPDATE accounts SET phone_e164 = $2, phone_verified_at = NULL WHERE id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) {
        a.phone_e164 = params[1];
        a.phone_verified_at = null;
      }
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("INSERT INTO accounts (primary_role, email, phone_e164, auth_provider, status) VALUES ('practitioner'")) {
      const row = {
        id: crypto.randomUUID(),
        primary_role: 'practitioner',
        email: params[0],
        phone_e164: params[1],
        password_hash: null,
        auth_provider: 'otp_only',
        status: 'pending',
        phone_verified_at: null,
        email_verified_at: null,
        last_login_at: null,
        created_at: now,
      };
      db.accounts.push(row);
      return {
        rowCount: 1,
        rows: [{ id: row.id, phone_verified_at: row.phone_verified_at, email_verified_at: row.email_verified_at }],
      };
    }

    if (sql.startsWith('INSERT INTO practitioner_profiles ( account_id, full_legal_name') || sql.startsWith('INSERT INTO practitioner_profiles (account_id, full_legal_name')) {
      const existing = db.profiles.find((p) => p.account_id === params[0]);
      if (existing && sql.includes('ON CONFLICT')) {
        Object.assign(existing, {
          full_legal_name: params[1],
          public_alias: params[2],
          dob: params[3],
          gender: params[4],
          base_state: params[5],
          base_city: params[6],
          geo_lat: params[7],
          geo_lng: params[8],
          linkedin_url: params[9],
        });
      } else {
        db.profiles.push({
          account_id: params[0],
          application_code: null,
          provisional_code: null,
          full_legal_name: params[1],
          public_alias: params[2],
          dob: params[3],
          gender: params[4],
          base_state: params[5],
          base_city: params[6],
          geo_lat: params[7],
          geo_lng: params[8],
          linkedin_url: params[9],
          is_student_intern: false,
          category: null,
          custom_category: null,
          languages: [],
          focus_areas: [],
          therapeutic_approaches: [],
          consultation_mode: null,
          practitioner_tier: 'psychologist',
          service_modes: ['online'],
          at_home_surcharge_inr: 1000,
          session_fee_inr: null,
          opt_in_talk_now: true,
          short_bio: null,
          payout_upi_encrypted: null,
          payout_verified: false,
          verification_stage: 'draft',
          is_publicly_listed: false,
          availability_mode: 'offline',
          submitted_at: null,
          verified_at: null,
        });
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql === 'SELECT id, email, phone_e164, status, phone_verified_at, email_verified_at FROM accounts WHERE id = $1 FOR UPDATE') {
      const row = db.accounts.find((a) => a.id === params[0]);
      return { rowCount: row ? 1 : 0, rows: row ? [{ ...row }] : [] };
    }

    if (sql.startsWith('UPDATE accounts SET email = $2, phone_e164 = $3')) {
      const row = db.accounts.find((a) => a.id === params[0]);
      row.email = params[1];
      row.phone_e164 = params[2];
      if (params[3]) row.phone_verified_at = null;
      if (params[4]) row.email_verified_at = null;
      return { rowCount: 1, rows: [{ phone_verified_at: row.phone_verified_at, email_verified_at: row.email_verified_at }] };
    }

    if (sql === 'SELECT id, email, phone_e164 FROM accounts WHERE id = $1') {
      const row = db.accounts.find((a) => a.id === params[0]);
      return { rowCount: row ? 1 : 0, rows: row ? [{ id: row.id, email: row.email, phone_e164: row.phone_e164 }] : [] };
    }

    if (sql.startsWith('UPDATE accounts SET phone_verified_at = now() WHERE id = $1')) {
      const row = db.accounts.find((a) => a.id === params[0]);
      row.phone_verified_at = now;
      return { rowCount: 1, rows: [{ phone_verified_at: row.phone_verified_at, email_verified_at: row.email_verified_at }] };
    }

    if (sql.startsWith('UPDATE accounts SET email_verified_at = now() WHERE id = $1') || sql.startsWith('UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1')) {
      const row = db.accounts.find((a) => a.id === params[0]);
      row.email_verified_at = row.email_verified_at || now;
      return { rowCount: 1, rows: [{ phone_verified_at: row.phone_verified_at, email_verified_at: row.email_verified_at }] };
    }

    if (sql.includes('FROM accounts a JOIN practitioner_profiles p ON p.account_id = a.id WHERE a.id = $1')) {
      const a = db.accounts.find((x) => x.id === params[0]);
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (!a || !p) return { rowCount: 0, rows: [] };
      return { rowCount: 1, rows: [{ ...p, ...a }] };
    }

    if (sql.includes('FROM practitioner_profiles p JOIN accounts a ON a.id = p.account_id WHERE p.provisional_code = $1')) {
      const p = db.profiles.find((x) => x.provisional_code === params[0]);
      const a = p && db.accounts.find((x) => x.id === p.account_id);
      return a && p ? { rowCount: 1, rows: [{ ...p, ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql.includes('FROM accounts a JOIN practitioner_profiles p ON p.account_id = a.id WHERE a.email = $1')) {
      const a = db.accounts.find((x) => x.email && x.email.toLowerCase() === String(params[0]).toLowerCase());
      const p = a && db.profiles.find((x) => x.account_id === a.id);
      return a && p ? { rowCount: 1, rows: [{ ...p, ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql.includes('FROM accounts a JOIN practitioner_profiles p ON p.account_id = a.id WHERE a.phone_e164 = $1')) {
      const a = db.accounts.find((x) => x.phone_e164 === params[0]);
      const p = a && db.profiles.find((x) => x.account_id === a.id);
      return a && p ? { rowCount: 1, rows: [{ ...p, ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'SELECT full_legal_name FROM practitioner_profiles WHERE account_id = $1') {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      return p ? { rowCount: 1, rows: [{ full_legal_name: p.full_legal_name }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'SELECT full_legal_name, verification_stage FROM practitioner_profiles WHERE account_id = $1') {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      return p
        ? { rowCount: 1, rows: [{ full_legal_name: p.full_legal_name, verification_stage: p.verification_stage }] }
        : { rowCount: 0, rows: [] };
    }

    if (sql.includes('FROM practitioner_credentials WHERE statutory_group = $1')) {
      const normText = (v) => String(v ?? '').trim().toUpperCase();
      const rows = db.credentials.filter(
        (c) =>
          c.statutory_group === params[0] &&
          normText(c.license_number) === normText(params[1]) &&
          normText(c.state_medical_council) === normText(params[2]) &&
          c.practitioner_id !== params[3],
      );
      return { rowCount: rows.length, rows: rows.slice(0, 1) };
    }

    if (sql === 'SELECT * FROM practitioner_credentials WHERE practitioner_id = $1') {
      const rows = db.credentials.filter((c) => c.practitioner_id === params[0]);
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql === 'SELECT * FROM practitioner_addresses WHERE practitioner_id = $1') {
      const rows = db.addresses.filter((a) => a.practitioner_id === params[0]);
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql.startsWith('SELECT id, storage_object_key, processing_status FROM practitioner_documents WHERE practitioner_id = $1 AND doc_kind = $2')) {
      const rows = db.documents.filter(
        (d) =>
          d.practitioner_id === params[0] &&
          d.doc_kind === params[1] &&
          d.deleted_at === null &&
          d.processing_status !== 'rejected_invalid_file',
      );
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql.startsWith('SELECT id, doc_kind, storage_object_key, processing_status, sha256_checksum FROM practitioner_documents WHERE practitioner_id = $1 AND deleted_at IS NULL')) {
      const rows = db.documents.filter(
        (d) =>
          d.practitioner_id === params[0] &&
          d.deleted_at === null &&
          d.processing_status !== 'rejected_invalid_file',
      );
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql.startsWith('SELECT id, doc_kind, storage_provider, storage_bucket, storage_object_key') && sql.includes('FROM practitioner_documents WHERE practitioner_id = $1 AND deleted_at IS NULL')) {
      const rows = db.documents
        .filter((d) => d.practitioner_id === params[0] && d.deleted_at === null)
        .sort((a, b) => b.uploaded_at.localeCompare(a.uploaded_at));
      return { rowCount: rows.length, rows: rows.map((r) => ({ ...r })) };
    }

    if (sql.startsWith('SELECT id, practitioner_id, doc_kind, storage_object_key, original_filename, mime_type, processing_status FROM practitioner_documents WHERE id = $1 AND deleted_at IS NULL')) {
      const doc = db.documents.find((d) => d.id === params[0] && d.deleted_at === null);
      return { rowCount: doc ? 1 : 0, rows: doc ? [{ ...doc }] : [] };
    }

    if (sql === 'UPDATE practitioner_documents SET deleted_at = now() WHERE id = $1') {
      const doc = db.documents.find((d) => d.id === params[0]);
      if (doc) doc.deleted_at = now;
      return { rowCount: doc ? 1 : 0, rows: [] };
    }

    if (sql === 'UPDATE practitioner_documents SET deleted_at = now() WHERE practitioner_id = $1 AND deleted_at IS NULL') {
      let count = 0;
      for (const doc of db.documents) {
        if (doc.practitioner_id === params[0] && doc.deleted_at === null) {
          doc.deleted_at = now;
          count++;
        }
      }
      return { rowCount: count, rows: [] };
    }

    if (sql.startsWith('UPDATE practitioner_documents SET deleted_at = now() WHERE id = $1 AND practitioner_id = $2 AND deleted_at IS NULL')) {
      const doc = db.documents.find((d) => d.id === params[0] && d.practitioner_id === params[1] && d.deleted_at === null);
      if (!doc) return { rowCount: 0, rows: [] };
      doc.deleted_at = now;
      return { rowCount: 1, rows: [{ id: doc.id, doc_kind: doc.doc_kind, storage_object_key: doc.storage_object_key }] };
    }

    if (sql.startsWith('INSERT INTO practitioner_documents')) {
      const row = {
        id: crypto.randomUUID(),
        practitioner_id: params[0],
        doc_kind: params[1],
        storage_provider: params[2],
        storage_bucket: params[3],
        storage_object_key: params[4],
        original_filename: params[5],
        mime_type: params[6],
        size_bytes: params[7],
        sha256_checksum: null,
        kms_key_id: null,
        processing_status: 'queued',
        processing_error: null,
        review_status: 'pending',
        rejection_note: null,
        uploaded_at: now,
        processed_at: null,
        deleted_at: null,
      };
      db.documents.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith("UPDATE practitioner_documents SET processing_status = 'processing'")) {
      const doc = db.documents.find((d) => d.id === params[0]);
      if (doc) {
        doc.processing_status = 'processing';
        doc.processing_error = null;
      }
      return { rowCount: doc ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_documents SET processing_status = 'rejected_invalid_file'")) {
      const doc = db.documents.find((d) => d.id === params[0]);
      if (doc) {
        doc.processing_status = 'rejected_invalid_file';
        doc.processing_error = params[1];
        doc.processed_at = now;
      }
      return { rowCount: doc ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_documents SET processing_status = 'failed'")) {
      const doc = db.documents.find((d) => d.id === params[0]);
      if (doc) {
        doc.processing_status = 'failed';
        doc.processing_error = params[1];
        doc.processed_at = now;
      }
      return { rowCount: doc ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE practitioner_documents SET storage_provider = $2')) {
      const doc = db.documents.find((d) => d.id === params[0]);
      Object.assign(doc, {
        storage_provider: params[1],
        storage_bucket: params[2],
        storage_object_key: params[3],
        mime_type: params[4],
        size_bytes: params[5],
        sha256_checksum: params[6],
        kms_key_id: params[7],
        processing_status: 'stored',
        processing_error: null,
        processed_at: now,
      });
      return { rowCount: 1, rows: [{ ...doc }] };
    }

    if (sql.startsWith('UPDATE practitioner_profiles SET application_code = $2')) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      Object.assign(p, {
        application_code: params[1],
        provisional_code: params[2],
        full_legal_name: params[3] || p.full_legal_name,
        public_alias: params[4] ?? p.public_alias,
        is_student_intern: params[5],
        category: params[6],
        custom_category: params[7],
        languages: params[8],
        focus_areas: params[9],
        therapeutic_approaches: params[10],
        consultation_mode: params[11],
        session_fee_inr: params[12],
        opt_in_talk_now: params[13],
        short_bio: params[14],
        payout_upi_encrypted: params[15],
        practitioner_tier: params[16] || 'psychologist',
        service_modes: params[17] || ['online'],
        at_home_surcharge_inr: params[18] ?? 1000,
        verification_stage: 'submitted',
        is_publicly_listed: false,
        submitted_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('UPDATE practitioner_profiles SET practitioner_tier = $2')) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.practitioner_tier = params[1];
        p.service_modes = params[2];
        p.at_home_surcharge_inr = params[3];
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql === 'UPDATE practitioner_profiles SET availability_mode = $2 WHERE account_id = $1') {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) p.availability_mode = params[1];
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE practitioner_profiles SET is_publicly_listed = FALSE, availability_mode = 'offline'")) {
      const p = db.profiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.is_publicly_listed = false;
        p.availability_mode = 'offline';
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('INSERT INTO practitioner_credentials')) {
      const record = {
        practitioner_id: params[0],
        statutory_group: params[1],
        highest_qualification: params[2],
        custom_qualification: params[3],
        university_name: params[4],
        qualifying_year: params[5],
        degree_mode: params[6],
        experience_years: params[7],
        license_number: params[8],
        state_medical_council: params[9],
        license_registered_year: params[10],
        license_valid_until_year: params[11],
        license_expires_on: params[12],
        supervisor_name: params[13],
        supervisor_credential: params[14],
        association_membership: params[15],
        has_indemnity_insurance: params[16],
        indemnity_policy_no: params[17],
        psv_status: 'pending',
        psv_checked_at: null,
      };
      const idx = db.credentials.findIndex((c) => c.practitioner_id === params[0]);
      if (idx >= 0) db.credentials[idx] = record;
      else db.credentials.push(record);
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO practitioner_addresses')) {
      const kind = sql.includes("'residential_kyc'") ? 'residential_kyc' : 'practice_clinic';
      const record = {
        practitioner_id: params[0],
        address_kind: kind,
        practice_setting: params[1],
        clinic_name: params[2],
        line1_encrypted: params[3],
        line2_encrypted: params[4],
        city: params[5],
        state: params[6],
        pincode: params[7],
        is_public: kind === 'practice_clinic' ? Boolean(params[8]) : false,
      };
      const idx = db.addresses.findIndex((a) => a.practitioner_id === params[0] && a.address_kind === kind);
      if (idx >= 0) db.addresses[idx] = record;
      else db.addresses.push(record);
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("DELETE FROM practitioner_addresses WHERE practitioner_id = $1 AND address_kind = 'practice_clinic'")) {
      db.addresses = db.addresses.filter((a) => !(a.practitioner_id === params[0] && a.address_kind === 'practice_clinic'));
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO practitioner_consents')) {
      db.consents.push({
        id: crypto.randomUUID(),
        practitioner_id: params[0],
        consent_type: params[1],
        policy_version: params[2],
        accepted: true,
        ip_hash: params[3],
        user_agent: params[4],
        accepted_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO verification_reviews (practitioner_id, decision, internal_notes)')) {
      db.reviews.push({
        id: crypto.randomUUID(),
        practitioner_id: params[0],
        reviewer_account_id: null,
        decision: 'queued',
        internal_notes: params[1],
        applicant_feedback: null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('SELECT id, decision, applicant_feedback, created_at FROM verification_reviews WHERE practitioner_id = $1')) {
      const rows = db.reviews
        .filter((r) => r.practitioner_id === params[0])
        .map(({ id, decision, applicant_feedback, created_at }) => ({ id, decision, applicant_feedback, created_at }));
      return { rowCount: rows.length, rows };
    }

    if (sql === "UPDATE accounts SET status = 'provisional', last_login_at = now() WHERE id = $1") {
      const a = db.accounts.find((x) => x.id === params[0]);
      a.status = 'provisional';
      a.last_login_at = now;
      return { rowCount: 1, rows: [] };
    }

    if (sql === "UPDATE accounts SET status = 'deactivated' WHERE id = $1") {
      const a = db.accounts.find((x) => x.id === params[0]);
      a.status = 'deactivated';
      return { rowCount: 1, rows: [] };
    }

    if (sql === 'UPDATE accounts SET last_login_at = now() WHERE id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      a.last_login_at = now;
      return { rowCount: 1, rows: [] };
    }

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
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.includes('FROM auth_sessions s JOIN accounts a ON a.id = s.account_id')) {
      const s = db.sessions.find((x) => x.refresh_token_sha256 === params[0]);
      if (!s) return { rowCount: 0, rows: [] };
      const a = db.accounts.find((x) => x.id === s.account_id);
      const p = db.profiles.find((x) => x.account_id === a.id);
      return {
        rowCount: 1,
        rows: [
          {
            id: s.id,
            account_id: s.account_id,
            token_family_id: s.token_family_id,
            expires_at: s.expires_at,
            revoked_at: s.revoked_at,
            primary_role: a.primary_role,
            email: a.email,
            status: a.status,
            provisional_code: p?.provisional_code || null,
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

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'rotated' WHERE id = $1")) {
      const s = db.sessions.find((x) => x.id === params[0]);
      if (s) {
        s.revoked_at = now;
        s.revoke_reason = 'rotated';
      }
      return { rowCount: s ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'application_withdrawn'")) {
      for (const s of db.sessions) {
        if (s.account_id === params[0] && !s.revoked_at) {
          s.revoked_at = now;
          s.revoke_reason = 'application_withdrawn';
        }
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'logout'")) {
      for (const s of db.sessions) {
        if (s.account_id === params[1] && (s.refresh_token_sha256 === params[0] || s.access_jti === params[0])) {
          s.revoked_at = now;
          s.revoke_reason = 'logout';
        }
      }
      return { rowCount: 1, rows: [] };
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

    throw new Error(`Unhandled SQL in test fake pool: ${sql}`);
  }

  return {
    get state() {
      return state;
    },
    seedAdmin({ email, passwordHash, role = 'super_admin', status = 'active' }) {
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      state.accounts.push({
        id,
        primary_role: role,
        email: email.toLowerCase(),
        phone_e164: null,
        password_hash: passwordHash,
        auth_provider: 'password',
        status,
        email_verified_at: now,
        phone_verified_at: null,
        last_login_at: null,
        created_at: now,
      });
      return id;
    },
    async query(sql, params) {
      return exec(state, sql, params);
    },
    async connect() {
      let txDb = null;
      return {
        async query(sql, params) {
          const clean = norm(sql);
          if (clean === 'BEGIN') {
            txDb = structuredClone(state);
            return { rowCount: 0, rows: [] };
          }
          if (clean === 'COMMIT') {
            if (txDb) state = txDb;
            txDb = null;
            return { rowCount: 0, rows: [] };
          }
          if (clean === 'ROLLBACK') {
            txDb = null;
            return { rowCount: 0, rows: [] };
          }
          return exec(txDb || state, sql, params);
        },
        release() {
          txDb = null;
        },
      };
    },
  };
}

export function parseSetCookies(res) {
  const rawList = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const pairs = {};
  for (const line of rawList) {
    const [nv] = line.split(';');
    const eq = nv.indexOf('=');
    if (eq > 0) pairs[nv.slice(0, eq).trim()] = nv.slice(eq + 1).trim();
  }
  return { rawList, pairs };
}

export function makeCookieHeader(pairs) {
  return Object.entries(pairs)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

export const VALID_PDF_BYTES = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');
export const VALID_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);
