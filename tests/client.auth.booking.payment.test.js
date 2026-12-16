// backend/tests/client.auth.booking.payment.test.js
// Comprehensive end-to-end test suite for:
// 1. Simple Client Phone Number Login (OTP + auto-provisioning + non-seeker role block + CSRF)
// 2. Psychologist Tiers (Psychologist vs Psychologist Gold / Premium) & Admin Tier Management
// 3. 3 Client Service Modes (Online, Offline, At Home Premium with extra pricing; Hybrid removed/blocked)
// 4. Internal Video Call Route generation, notification dispatch & participant anti-IDOR checks
// 5. Unified Payment Gateway (Placeholder + HMAC verification + Webhook) for Session Bookings & Talk Anonymously

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import bcrypt from 'bcryptjs';
import express from 'express';
import { createAdminRouter } from '../src/modules/admin/routes.js';
import { createBookingsRouter } from '../src/modules/bookings/routes.js';
import { createPaymentGateway } from '../src/modules/payments/gateway.js';
import { createPaymentsRouter } from '../src/modules/payments/routes.js';
import { validateSubmitPayload } from '../src/modules/professionals/validators.js';
import { signPractitionerAccessToken } from '../src/modules/professionals/tokens.js';
import { createSeekersRouter } from '../src/modules/seekers/routes.js';
import { createTalkNowRouter } from '../src/modules/talkNow/routes.js';
import { createOtpDeliveryService } from '../src/services/notifications/otpDelivery.service.js';
import { sha256Hex } from '../src/utils/crypto.js';
import {
  createFakeKv,
  makeCookieHeader,
  parseSetCookies,
} from './helpers/fakeInfra.js';

function createClientFlowFakePool() {
  const db = {
    accounts: [],
    seekerProfiles: [],
    seekerDevices: [],
    practitionerProfiles: [],
    practitionerCredentials: [],
    practitionerAddresses: [],
    listenerProfiles: [],
    supportCases: [],
    talkSessions: [],
    consultationBookings: [],
    paymentOrders: [],
    authSessions: [],
    otps: [],
    audits: [],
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

    // ---- ACCOUNTS & SEEKER PHONE LOGIN ----
    if (sql.startsWith('SELECT id, primary_role, status, phone_e164 FROM accounts WHERE phone_e164 = $1')) {
      const a = db.accounts.find((x) => x.phone_e164 === params[0]);
      return a ? { rowCount: 1, rows: [{ ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, primary_role, email, phone_e164, auth_provider, status, email_verified_at, phone_verified_at, created_at FROM accounts WHERE phone_e164 = $1')) {
      const a = db.accounts.find((x) => x.phone_e164 === params[0]);
      return a ? { rowCount: 1, rows: [{ ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("INSERT INTO accounts (primary_role, phone_e164, auth_provider, phone_verified_at, status, last_login_at) VALUES ('seeker'")) {
      const row = {
        id: crypto.randomUUID(),
        primary_role: 'seeker',
        email: null,
        phone_e164: params[0],
        password_hash: null,
        auth_provider: 'otp_only',
        google_sub: null,
        email_verified_at: null,
        phone_verified_at: now,
        status: 'active',
        last_login_at: now,
        created_at: now,
      };
      db.accounts.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith('UPDATE accounts SET phone_verified_at = COALESCE(phone_verified_at, now())')) {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (!a) return { rowCount: 0, rows: [] };
      a.phone_verified_at = a.phone_verified_at || now;
      if (['pending', 'provisional'].includes(a.status)) a.status = 'active';
      a.last_login_at = now;
      return { rowCount: 1, rows: [{ ...a }] };
    }

    if (sql.startsWith("SELECT id, primary_role, email, password_hash, status, last_login_at FROM accounts WHERE email = $1 AND primary_role IN ('clinical_reviewer', 'super_admin')")) {
      const a = db.accounts.find(
        (x) =>
          x.email &&
          x.email.toLowerCase() === String(params[0]).toLowerCase() &&
          ['clinical_reviewer', 'super_admin'].includes(x.primary_role),
      );
      return a ? { rowCount: 1, rows: [{ ...a }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'UPDATE accounts SET last_login_at = now() WHERE id = $1') {
      const a = db.accounts.find((x) => x.id === params[0]);
      if (a) a.last_login_at = now;
      return { rowCount: a ? 1 : 0, rows: [] };
    }

    // ---- OTP VERIFICATIONS ----
    if (sql.startsWith("UPDATE otp_verifications SET status = 'superseded'")) {
      for (const o of db.otps) {
        if (o.target_sha256 === params[0] && o.status === 'pending') o.status = 'superseded';
      }
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO otp_verifications')) {
      db.otps.push({
        id: crypto.randomUUID(),
        account_id: params[0],
        channel: 'phone',
        purpose: 'login',
        target_sha256: params[1],
        target_masked: params[2],
        otp_hmac: params[3],
        max_attempts: params[4],
        status: 'pending',
        delivery_mode: params[5],
        delivery_provider: params[6],
        ip_hash: params[7],
        expires_at: params[8] instanceof Date ? params[8].toISOString() : params[8],
        attempts: 0,
        verified_at: null,
        created_at: now,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith("SELECT id FROM otp_verifications WHERE target_sha256 = $1") || sql.startsWith('SELECT id, otp_hmac, attempts, max_attempts, status, expires_at FROM otp_verifications')) {
      const hits = db.otps
        .filter((o) => o.target_sha256 === params[0] && o.status === 'pending')
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return hits.length ? { rowCount: 1, rows: [{ ...hits[0] }] } : { rowCount: 0, rows: [] };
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

    // ---- SEEKER PROFILES & AUTH SESSIONS ----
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

    if (sql.startsWith('INSERT INTO auth_sessions')) {
      db.authSessions.push({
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

    // ---- ADMIN TIER MANAGEMENT ----
    if (sql.startsWith('SELECT a.id, p.practitioner_tier, p.service_modes, p.consultation_mode, p.at_home_surcharge_inr FROM accounts a')) {
      const a = db.accounts.find((x) => x.id === params[0] && x.primary_role === 'practitioner');
      const p = a && db.practitionerProfiles.find((x) => x.account_id === a.id);
      return a && p ? { rowCount: 1, rows: [{ id: a.id, ...p }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('UPDATE practitioner_profiles SET practitioner_tier = $2')) {
      const p = db.practitionerProfiles.find((x) => x.account_id === params[0]);
      if (p) {
        p.practitioner_tier = params[1];
        p.service_modes = params[2];
        p.at_home_surcharge_inr = params[3];
      }
      return { rowCount: p ? 1 : 0, rows: [] };
    }

    // ---- BOOKINGS: PRACTITIONER DIRECTORY & BOOKING CREATION ----
    if (sql.startsWith('SELECT a.id AS account_id, p.full_legal_name, p.public_alias, p.base_city, p.base_state')) {
      const rows = db.accounts
        .filter((a) => a.primary_role === 'practitioner' && a.status === 'active')
        .map((a) => {
          const p = db.practitionerProfiles.find(
            (x) => x.account_id === a.id && x.verification_stage === 'verified' && x.is_publicly_listed,
          );
          if (!p) return null;
          const c = db.practitionerCredentials.find((x) => x.practitioner_id === a.id) || {};
          const addr =
            db.practitionerAddresses.find(
              (x) => x.practitioner_id === a.id && x.address_kind === 'practice_clinic' && x.is_public,
            ) || {};
          return {
            account_id: a.id,
            ...p,
            highest_qualification: c.highest_qualification || null,
            experience_years: c.experience_years ?? 0,
            statutory_group: c.statutory_group || null,
            clinic_name: addr.clinic_name || null,
            clinic_city: addr.city || null,
            clinic_state: addr.state || null,
            clinic_pincode: addr.pincode || null,
          };
        })
        .filter(Boolean);
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT a.id, a.status, p.full_legal_name, p.public_alias, p.verification_stage, p.is_publicly_listed')) {
      const a = db.accounts.find((x) => x.id === params[0] && x.primary_role === 'practitioner');
      const p = a && db.practitionerProfiles.find((x) => x.account_id === a.id);
      return a && p ? { rowCount: 1, rows: [{ ...p, id: a.id, status: a.status }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("SELECT id FROM consultation_bookings WHERE practitioner_id = $1 AND status IN ('pending_payment', 'requested', 'confirmed')")) {
      const start = new Date(params[1]).getTime();
      const end = new Date(params[2]).getTime();
      const hit = db.consultationBookings.find(
        (b) =>
          b.practitioner_id === params[0] &&
          ['pending_payment', 'requested', 'confirmed'].includes(b.status) &&
          new Date(b.scheduled_start_at).getTime() < end &&
          new Date(b.scheduled_end_at).getTime() > start,
      );
      return hit ? { rowCount: 1, rows: [{ id: hit.id }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('INSERT INTO consultation_bookings')) {
      const row = {
        id: crypto.randomUUID(),
        seeker_account_id: params[0],
        practitioner_id: params[1],
        scheduled_start_at: params[2],
        scheduled_end_at: params[3],
        modality: params[4],
        service_mode: params[4],
        practitioner_tier: params[5],
        base_fee_inr: params[6],
        service_premium_inr: params[7],
        fee_inr: params[8],
        payment_mode: 'gateway_escrow',
        payment_status: 'pending',
        payment_order_id: null,
        payment_reference: null,
        video_room_id: null,
        video_join_token_sha256: null,
        video_call_url: null,
        video_link_sent_at: null,
        home_address_encrypted: params[9],
        home_city: params[10],
        home_pincode: params[11],
        client_notes: params[12],
        status: 'pending_payment',
        created_at: now,
        updated_at: now,
      };
      db.consultationBookings.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql === 'UPDATE consultation_bookings SET payment_order_id = $2 WHERE id = $1') {
      const b = db.consultationBookings.find((x) => x.id === params[0]);
      if (b) b.payment_order_id = params[1];
      return { rowCount: b ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier, b.scheduled_start_at, b.scheduled_end_at, b.base_fee_inr')) {
      const b = db.consultationBookings.find((x) => x.id === params[0]);
      if (!b) return { rowCount: 0, rows: [] };
      const p = db.practitionerProfiles.find((x) => x.account_id === b.practitioner_id) || {};
      const pa = db.accounts.find((x) => x.id === b.practitioner_id) || {};
      const sa = db.accounts.find((x) => x.id === b.seeker_account_id) || {};
      const sp = db.seekerProfiles.find((x) => x.account_id === b.seeker_account_id) || {};
      return {
        rowCount: 1,
        rows: [
          {
            ...b,
            practitioner_name: p.full_legal_name,
            practitioner_alias: p.public_alias,
            practitioner_email: pa.email || null,
            seeker_email: sa.email || null,
            seeker_phone: sa.phone_e164 || null,
            seeker_alias: sp.display_alias || 'Client',
          },
        ],
      };
    }

    if (sql.startsWith("UPDATE consultation_bookings SET status = 'confirmed'")) {
      const b = db.consultationBookings.find((x) => x.id === params[0]);
      if (!b) return { rowCount: 0, rows: [] };
      b.status = 'confirmed';
      b.payment_status = b.fee_inr === 0 ? 'not_required' : 'paid';
      b.payment_order_id = params[1] || b.payment_order_id;
      b.payment_reference = params[2] || b.payment_reference;
      b.video_room_id = b.video_room_id || params[3];
      b.video_join_token_sha256 = b.video_join_token_sha256 || params[4];
      b.video_call_url = b.video_call_url || params[5];
      if (params[3]) b.video_link_sent_at = b.video_link_sent_at || now;
      b.updated_at = now;
      return { rowCount: 1, rows: [{ ...b }] };
    }

    if (sql.startsWith('SELECT b.id, b.practitioner_id, b.service_mode, b.practitioner_tier') && sql.includes('WHERE b.seeker_account_id = $1')) {
      const rows = db.consultationBookings
        .filter((b) => b.seeker_account_id === params[0])
        .map((b) => {
          const p = db.practitionerProfiles.find((x) => x.account_id === b.practitioner_id) || {};
          const addr =
            db.practitionerAddresses.find(
              (x) => x.practitioner_id === b.practitioner_id && x.address_kind === 'practice_clinic' && x.is_public,
            ) || {};
          return {
            ...b,
            practitioner_name: p.full_legal_name,
            practitioner_alias: p.public_alias,
            practitioner_category: p.category,
            practitioner_city: p.base_city,
            clinic_name: addr.clinic_name || null,
            clinic_city: addr.city || null,
          };
        });
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT b.id, b.seeker_account_id, b.service_mode, b.practitioner_tier') && sql.includes('WHERE b.practitioner_id = $1')) {
      const rows = db.consultationBookings
        .filter((b) => b.practitioner_id === params[0])
        .map((b) => {
          const sp = db.seekerProfiles.find((x) => x.account_id === b.seeker_account_id) || {};
          return { ...b, seeker_alias: sp.display_alias || 'Client' };
        });
      return { rowCount: rows.length, rows };
    }

    if (sql.startsWith('SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier') && sql.includes('WHERE b.video_room_id = $1')) {
      const b = db.consultationBookings.find((x) => x.video_room_id === params[0]);
      if (!b) return { rowCount: 0, rows: [] };
      const p = db.practitionerProfiles.find((x) => x.account_id === b.practitioner_id) || {};
      const sp = db.seekerProfiles.find((x) => x.account_id === b.seeker_account_id) || {};
      return {
        rowCount: 1,
        rows: [
          {
            ...b,
            practitioner_name: p.full_legal_name,
            practitioner_alias: p.public_alias,
            practitioner_category: p.category,
            seeker_alias: sp.display_alias || 'Client',
          },
        ],
      };
    }

    if (sql.startsWith('SELECT b.id, b.service_mode, b.practitioner_tier, b.scheduled_start_at')) {
      const b = db.consultationBookings.find((x) => x.id === params[0]);
      if (!b) return { rowCount: 0, rows: [] };
      const p = db.practitionerProfiles.find((x) => x.account_id === b.practitioner_id) || {};
      return {
        rowCount: 1,
        rows: [{ ...b, practitioner_name: p.full_legal_name, practitioner_alias: p.public_alias }],
      };
    }

    // ---- PAYMENT ORDERS ----
    if (sql.startsWith("INSERT INTO payment_orders ( purpose, booking_id") || sql.startsWith("INSERT INTO payment_orders (purpose, booking_id")) {
      const row = {
        id: crypto.randomUUID(),
        purpose: 'session_booking',
        booking_id: params[0],
        support_case_id: null,
        seeker_account_id: params[1],
        seeker_device_id: null,
        plan_code: null,
        provider: params[2],
        provider_mode: params[3],
        provider_order_id: params[4],
        provider_payment_id: null,
        amount_inr: params[5],
        amount_paise: params[6],
        currency: params[7],
        status: 'created',
        payment_method: null,
        signature_verified: false,
        metadata: JSON.parse(params[8] || '{}'),
        paid_at: null,
        created_at: now,
        updated_at: now,
      };
      db.paymentOrders.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith("INSERT INTO payment_orders ( purpose, seeker_account_id") || sql.startsWith("INSERT INTO payment_orders (purpose, seeker_account_id")) {
      const row = {
        id: crypto.randomUUID(),
        purpose: 'talk_anonymously',
        booking_id: null,
        support_case_id: null,
        seeker_account_id: params[0],
        seeker_device_id: params[1],
        plan_code: params[2],
        provider: params[3],
        provider_mode: params[4],
        provider_order_id: params[5],
        provider_payment_id: null,
        amount_inr: params[6],
        amount_paise: params[7],
        currency: params[8],
        status: 'created',
        payment_method: null,
        signature_verified: false,
        metadata: JSON.parse(params[9] || '{}'),
        paid_at: null,
        created_at: now,
        updated_at: now,
      };
      db.paymentOrders.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql.startsWith('SELECT * FROM payment_orders WHERE id = $1')) {
      const o = db.paymentOrders.find((x) => x.id === params[0]);
      return o ? { rowCount: 1, rows: [{ ...o }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, seeker_account_id, seeker_device_id, status FROM payment_orders WHERE provider_order_id = $1')) {
      const o = db.paymentOrders.find((x) => x.provider_order_id === params[0]);
      return o ? { rowCount: 1, rows: [{ ...o }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("UPDATE payment_orders SET status = 'captured', provider_payment_id = $2")) {
      const o = db.paymentOrders.find((x) => x.id === params[0]);
      if (!o) return { rowCount: 0, rows: [] };
      o.status = 'captured';
      o.provider_payment_id = params[1];
      o.payment_method = params[2];
      o.signature_verified = true;
      o.paid_at = now;
      return { rowCount: 1, rows: [{ ...o }] };
    }

    if (sql.startsWith("UPDATE payment_orders SET status = 'captured', provider_payment_id = COALESCE")) {
      const o = db.paymentOrders.find((x) => x.id === params[0]);
      if (!o) return { rowCount: 0, rows: [] };
      o.status = 'captured';
      o.provider_payment_id = params[1] || o.provider_payment_id;
      o.signature_verified = true;
      o.paid_at = o.paid_at || now;
      return { rowCount: 1, rows: [{ ...o }] };
    }

    if (sql.startsWith('SELECT id, purpose, status, plan_code, seeker_account_id, seeker_device_id, support_case_id FROM payment_orders WHERE id = $1')) {
      const o = db.paymentOrders.find((x) => x.id === params[0]);
      return o ? { rowCount: 1, rows: [{ ...o }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("SELECT plan_code FROM payment_orders WHERE id = $1 AND status = 'captured'")) {
      const o = db.paymentOrders.find((x) => x.id === params[0] && x.status === 'captured');
      return o ? { rowCount: 1, rows: [{ plan_code: o.plan_code }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('UPDATE payment_orders SET support_case_id = COALESCE')) {
      const o = db.paymentOrders.find((x) => x.id === params[0]);
      if (o && !o.support_case_id) o.support_case_id = params[1];
      return { rowCount: o ? 1 : 0, rows: [] };
    }

    // ---- SEEKER DEVICES & TALK NOW ----
    if (sql.startsWith('SELECT id, claimed_account_id FROM seeker_devices WHERE device_fingerprint_sha256 = $1')) {
      const d = db.seekerDevices.find((x) => x.device_fingerprint_sha256 === params[0]);
      return d ? { rowCount: 1, rows: [{ ...d }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT id, current_alias, last_free_session_at, is_blocked FROM seeker_devices')) {
      const d = db.seekerDevices.find((x) => x.device_fingerprint_sha256 === params[0]);
      return d ? { rowCount: 1, rows: [{ ...d }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("INSERT INTO seeker_devices (device_fingerprint_sha256, current_alias, preferred_lang, claimed_account_id)")) {
      const d = {
        id: crypto.randomUUID(),
        device_fingerprint_sha256: params[0],
        current_alias: 'QuietGuest',
        preferred_lang: params[1],
        gender_pref: null,
        claimed_account_id: params[2],
        last_free_session_at: null,
        is_blocked: false,
      };
      db.seekerDevices.push(d);
      return { rowCount: 1, rows: [{ ...d }] };
    }

    if (sql.startsWith('INSERT INTO seeker_devices (device_fingerprint_sha256, current_alias, preferred_lang, gender_pref)')) {
      const d = {
        id: crypto.randomUUID(),
        device_fingerprint_sha256: params[0],
        current_alias: params[1],
        preferred_lang: params[2],
        gender_pref: params[3],
        claimed_account_id: null,
        last_free_session_at: null,
        is_blocked: false,
      };
      db.seekerDevices.push(d);
      return { rowCount: 1, rows: [{ ...d }] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET current_alias = $2')) {
      const d = db.seekerDevices.find((x) => x.id === params[0]);
      if (d) {
        d.current_alias = params[1];
        d.preferred_lang = params[2];
      }
      return { rowCount: d ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET claimed_account_id = $2 WHERE device_fingerprint_sha256 = $1')) {
      const d = db.seekerDevices.find(
        (x) => x.device_fingerprint_sha256 === params[0] && (!x.claimed_account_id || x.claimed_account_id === params[1]),
      );
      if (!d) return { rowCount: 0, rows: [] };
      d.claimed_account_id = params[1];
      return { rowCount: 1, rows: [{ id: d.id }] };
    }

    if (sql.startsWith('UPDATE seeker_devices SET claimed_account_id = COALESCE')) {
      const d = db.seekerDevices.find((x) => x.id === params[0]);
      if (d && !d.claimed_account_id) d.claimed_account_id = params[1];
      return { rowCount: d ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE support_cases SET seeker_account_id = $2 WHERE seeker_device_id = $1 AND seeker_account_id IS NULL')) {
      for (const c of db.supportCases) {
        if (c.seeker_device_id === params[0] && !c.seeker_account_id) c.seeker_account_id = params[1];
      }
      return { rowCount: 1, rows: [] };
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
        payment_order_id: null,
        created_at: now,
      };
      db.supportCases.push(row);
      return { rowCount: 1, rows: [{ ...row }] };
    }

    if (sql === 'UPDATE support_cases SET payment_order_id = $2 WHERE id = $1') {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c) c.payment_order_id = params[1];
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith('UPDATE support_cases SET seeker_account_id = COALESCE')) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      if (c && !c.seeker_account_id) c.seeker_account_id = params[1];
      return { rowCount: c ? 1 : 0, rows: [] };
    }

    if (sql.startsWith("SELECT COUNT(*)::int AS pos FROM support_cases WHERE status = 'queued'")) {
      return { rowCount: 1, rows: [{ pos: 1 }] };
    }

    if (sql.includes('FROM listener_profiles WHERE is_approved = TRUE') && sql.includes('AS total')) {
      return { rowCount: 1, rows: [{ total: 1 }] };
    }

    if (sql.startsWith('SELECT id, seeker_alias, lang, risk_level, status, payment_order_id FROM support_cases WHERE id = $1')) {
      const c = db.supportCases.find((x) => x.id === params[0]);
      return c ? { rowCount: 1, rows: [{ ...c }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith('SELECT l.account_id, l.display_alias FROM listener_profiles l WHERE l.display_alias = $1')) {
      const hit = db.listenerProfiles.find((l) => l.display_alias === params[0]);
      return hit ? { rowCount: 1, rows: [{ ...hit }] } : { rowCount: 0, rows: [] };
    }

    if (sql === 'SELECT id FROM accounts WHERE email = $1 LIMIT 1') {
      const a = db.accounts.find((x) => x.email === params[0]);
      return a ? { rowCount: 1, rows: [{ id: a.id }] } : { rowCount: 0, rows: [] };
    }

    if (sql.startsWith("INSERT INTO accounts (primary_role, email, auth_provider, status) VALUES ('listener'")) {
      const acc = { id: crypto.randomUUID(), primary_role: 'listener', email: params[0], status: 'active' };
      db.accounts.push(acc);
      return { rowCount: 1, rows: [{ id: acc.id }] };
    }

    if (sql.startsWith('INSERT INTO listener_profiles')) {
      db.listenerProfiles.push({
        account_id: params[0],
        display_alias: params[1],
        availability_mode: 'available',
        is_approved: true,
      });
      return { rowCount: 1, rows: [] };
    }

    if (sql.startsWith('INSERT INTO talk_sessions')) {
      const s = {
        id: crypto.randomUUID(),
        case_id: params[0],
        responder_account_id: params[1],
        responder_role: 'listener',
        session_kind: params[2],
        channel: params[3],
        wrap_at_sec: params[4],
        hard_close_at_sec: params[5],
        started_at: now,
        ended_at: null,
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

    throw new Error(`Unhandled client-flow fake SQL: ${sql}`);
  }

  return {
    state: db,
    seedAdmin({ email, passwordHash }) {
      const id = crypto.randomUUID();
      db.accounts.push({
        id,
        primary_role: 'super_admin',
        email: email.toLowerCase(),
        phone_e164: '+919999900000',
        password_hash: passwordHash,
        auth_provider: 'password',
        status: 'active',
        email_verified_at: new Date().toISOString(),
        phone_verified_at: null,
        created_at: new Date().toISOString(),
      });
      return id;
    },
    seedPractitioner({
      email,
      phone,
      fullName,
      tier = 'psychologist',
      serviceModes = ['online', 'offline'],
      consultationMode = 'hybrid',
      sessionFeeInr = 900,
      atHomeSurchargeInr = 1000,
      experienceYears = 3,
      clinicName = 'Care Clinic',
    }) {
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      db.accounts.push({
        id,
        primary_role: 'practitioner',
        email: email.toLowerCase(),
        phone_e164: phone,
        password_hash: null,
        auth_provider: 'otp_only',
        status: 'active',
        email_verified_at: now,
        phone_verified_at: now,
        created_at: now,
      });
      db.practitionerProfiles.push({
        account_id: id,
        full_legal_name: fullName,
        public_alias: fullName,
        base_city: 'Bengaluru',
        base_state: 'Karnataka',
        category: tier === 'psychologist_gold' ? 'Clinical Psychologist' : 'Counselling Psychologist',
        languages: ['English', 'Hindi'],
        focus_areas: ['Anxiety & Panic'],
        therapeutic_approaches: ['CBT'],
        consultation_mode: consultationMode,
        practitioner_tier: tier,
        service_modes: serviceModes,
        at_home_surcharge_inr: atHomeSurchargeInr,
        session_fee_inr: sessionFeeInr,
        short_bio: 'Verified clinician',
        verification_stage: 'verified',
        is_publicly_listed: true,
        availability_mode: 'scheduled_only',
      });
      db.practitionerCredentials.push({
        practitioner_id: id,
        statutory_group: tier === 'psychologist_gold' ? 'RCI' : 'NCAHP_OR_ALLIED',
        highest_qualification: tier === 'psychologist_gold' ? 'M.Phil Clinical Psychology (RCI)' : 'M.A. Psychology',
        experience_years: experienceYears,
      });
      if (clinicName) {
        db.practitionerAddresses.push({
          practitioner_id: id,
          address_kind: 'practice_clinic',
          clinic_name: clinicName,
          city: 'Bengaluru',
          state: 'Karnataka',
          pincode: '560038',
          is_public: true,
        });
      }
      return id;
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

describe('Client Phone Login, Booking Modes, Psychologist Tiers, Internal Video Call & Payment Gateway', () => {
  let kv;
  let pool;
  let server;
  let apiBase;
  let testConfig;
  let gateway;
  let sentBookingNotifications;
  let standardPracId;
  let goldPracId;
  let adminEmail;

  before(async () => {
    kv = createFakeKv();
    pool = createClientFlowFakePool();
    sentBookingNotifications = [];

    testConfig = {
      NODE_ENV: 'development',
      APP_PUBLIC_URL: 'http://localhost:3001',
      API_PUBLIC_URL: 'http://127.0.0.1:3000',
      API_PREFIX: '',
      JWT_SECRET: 'test-client-booking-jwt-secret-min-32-chars',
      JWT_EXPIRES_IN: '15m',
      OTP_HMAC_SECRET: 'test-client-booking-otp-hmac-secret-32-chars',
      PII_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      OTP_DEV_ECHO: true,
      OTP_RESEND_COOLDOWN_SEC: 0,
      COOKIE_SECURE: false,
      COOKIE_SAMESITE: 'strict',
      CORS_ALLOWED_ORIGINS: ['http://localhost:3001'],
      PAYMENT_GATEWAY_PROVIDER: 'placeholder',
      AT_HOME_PREMIUM_SURCHARGE_INR: 1000,
      TALK_NOW_FREE_WINDOW_SEC: 24 * 60 * 60,
    };

    adminEmail = 'super.admin@psycbridge.in';
    const adminHash = await bcrypt.hash('SuperAdmin#2026', 10);
    pool.seedAdmin({ email: adminEmail, passwordHash: adminHash });

    standardPracId = pool.seedPractitioner({
      email: 'std.psych@example.com',
      phone: '+919800011111',
      fullName: 'Ananya Standard',
      tier: 'psychologist',
      serviceModes: ['online', 'offline'],
      consultationMode: 'hybrid', // legacy hybrid must NEVER leak as 'hybrid' to clients
      sessionFeeInr: 900,
      experienceYears: 3,
      clinicName: 'Standard Care Studio',
    });

    goldPracId = pool.seedPractitioner({
      email: 'gold.psych@example.com',
      phone: '+919800022222',
      fullName: 'Dr. Meera Gold',
      tier: 'psychologist_gold',
      serviceModes: ['online', 'offline', 'at_home'],
      consultationMode: 'online',
      sessionFeeInr: 1800,
      atHomeSurchargeInr: 1200,
      experienceYears: 11,
      clinicName: 'Gold Specialist Clinic',
    });

    gateway = createPaymentGateway(testConfig);
    const baseDelivery = createOtpDeliveryService(testConfig);
    const spyDelivery = {
      ...baseDelivery,
      async sendBookingConfirmation(payload) {
        sentBookingNotifications.push(payload);
        return {
          delivered: true,
          channel: payload.email ? 'email' : 'phone',
          mode: 'dev_console',
          maskedTarget: payload.phoneE164 || payload.email,
        };
      },
    };

    const app = express();
    app.use(
      express.json({
        limit: '64kb',
        verify: (req, _res, buf) => {
          req.rawBody = buf.toString('utf8');
        },
      }),
    );
    app.use('/api/v1/seekers', createSeekersRouter({ config: testConfig, pool, kv, otpDelivery: spyDelivery }));
    app.use('/api/v1/admin', createAdminRouter({ config: testConfig, pool, kv, storage: {}, otpDelivery: spyDelivery }));
    app.use('/api/v1/bookings', createBookingsRouter({ config: testConfig, pool, kv, gateway, otpDelivery: spyDelivery }));
    app.use('/api/v1/payments', createPaymentsRouter({ config: testConfig, pool, kv, gateway, otpDelivery: spyDelivery }));
    app.use('/api/v1', createTalkNowRouter({ config: testConfig, pool, kv }));

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        apiBase = `http://127.0.0.1:${server.address().port}/api/v1`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  beforeEach(() => {
    kv.clearPrefix('pb:rl:');
    sentBookingNotifications.length = 0;
  });

  async function loginSeekerByPhone(phone, displayAlias = 'RiyaClient', deviceUuid = undefined) {
    const sendRes = await fetch(`${apiBase}/seekers/auth/phone/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone, displayAlias }),
    });
    assert.equal(sendRes.status, 200);
    const sendBody = await sendRes.json();
    assert.ok(sendBody.data.devOtp, 'Expected devOtp in development test mode');

    const verifyRes = await fetch(`${apiBase}/seekers/auth/phone/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone, code: sendBody.data.devOtp, displayAlias, deviceUuid }),
    });
    assert.equal(verifyRes.status, 200);
    const cookies = parseSetCookies(verifyRes);
    const body = await verifyRes.json();
    return {
      user: body.data.user,
      tokens: body.data.tokens,
      csrfToken: body.data.csrfToken,
      cookieHeader: makeCookieHeader({
        pb_seeker_access: cookies.pairs.pb_seeker_access,
        pb_seeker_refresh: cookies.pairs.pb_seeker_refresh,
        pb_seeker_csrf: cookies.pairs.pb_seeker_csrf,
      }),
    };
  }

  it('supports simple Phone Number login for clients, blocks non-seeker numbers, and enforces OTP validation', async () => {
    // 1. Practitioner phone must be hard-blocked from client phone login
    const blockedRes = await fetch(`${apiBase}/seekers/auth/phone/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: '9800011111' }),
    });
    assert.equal(blockedRes.status, 403);
    assert.equal((await blockedRes.json()).error.code, 'PHONE_ROLE_NOT_ALLOWED');
    assert.ok(pool.state.audits.some((a) => a.action === 'SEEKER_PHONE_ROLE_BLOCKED'));

    // 2. Invalid phone rejected
    const badPhoneRes = await fetch(`${apiBase}/seekers/auth/phone/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: '12345' }),
    });
    assert.equal(badPhoneRes.status, 400);

    // 3. Valid 10-digit Indian phone sends OTP; wrong OTP fails with attemptsRemaining
    const sendRes = await fetch(`${apiBase}/seekers/auth/phone/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: '9876543210', displayAlias: 'AaravClient' }),
    });
    assert.equal(sendRes.status, 200);
    const sent = (await sendRes.json()).data;
    assert.equal(sent.channel, 'phone');
    assert.match(sent.maskedPhone, /10$/);

    const wrongOtpRes = await fetch(`${apiBase}/seekers/auth/phone/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: '9876543210', code: '000000' }),
    });
    assert.equal(wrongOtpRes.status, 401);
    const wrongBody = await wrongOtpRes.json();
    assert.equal(wrongBody.error.code, 'INVALID_OTP');
    assert.equal(wrongBody.error.attemptsRemaining, 4);

    // 4. Correct OTP creates seeker account, sets HttpOnly cookies, and authenticates /me
    const verifyRes = await fetch(`${apiBase}/seekers/auth/phone/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: '9876543210', code: sent.devOtp, displayAlias: 'AaravClient' }),
    });
    assert.equal(verifyRes.status, 200);
    const cookies = parseSetCookies(verifyRes);
    assert.ok(cookies.pairs.pb_seeker_access);
    assert.ok(cookies.pairs.pb_seeker_csrf);
    const verified = (await verifyRes.json()).data;
    assert.equal(verified.isNewAccount, true);
    assert.equal(verified.user.role, 'seeker');
    assert.equal(verified.user.phoneVerified, true);
    assert.equal(verified.user.displayAlias, 'AaravClient');

    const meRes = await fetch(`${apiBase}/seekers/me`, {
      headers: { Cookie: makeCookieHeader({ pb_seeker_access: cookies.pairs.pb_seeker_access }) },
    });
    assert.equal(meRes.status, 200);
    const me = (await meRes.json()).data;
    assert.equal(me.phoneVerified, true);
    assert.match(me.maskedPhone, /10$/);
  });

  it('offers strictly 3 service modes (Online, Offline, At Home Premium), removes Hybrid, and enforces Psychologist vs Gold / Premium tiers', async () => {
    // 1. Catalog check
    const catRes = await fetch(`${apiBase}/bookings/catalog`);
    assert.equal(catRes.status, 200);
    const cat = (await catRes.json()).data;
    const modeIds = cat.serviceModes.map((m) => m.id);
    assert.deepEqual(modeIds, ['online', 'offline', 'at_home']);
    assert.ok(!modeIds.includes('hybrid'));

    const atHomeMeta = cat.serviceModes.find((m) => m.id === 'at_home');
    assert.equal(atHomeMeta.isPremium, true);
    assert.equal(atHomeMeta.requiresGoldTier, true);

    const tierIds = cat.tiers.map((t) => t.id);
    assert.deepEqual(tierIds, ['psychologist', 'psychologist_gold']);

    // 2. Rejects 'hybrid' filter in directory
    const hybridDirRes = await fetch(`${apiBase}/bookings/practitioners?serviceMode=hybrid`);
    assert.equal(hybridDirRes.status, 400);
    assert.equal((await hybridDirRes.json()).error.code, 'INVALID_SERVICE_MODE');

    // 3. Directory never leaks 'hybrid' even for legacy hybrid practitioner
    const allDirRes = await fetch(`${apiBase}/bookings/practitioners`);
    assert.equal(allDirRes.status, 200);
    const allItems = (await allDirRes.json()).data.items;
    assert.equal(allItems.length, 2);
    for (const p of allItems) {
      assert.ok(!p.availableServiceModes.includes('hybrid'), 'Client options must never contain hybrid');
    }

    // 4. At Home filter returns ONLY Psychologist Gold / Premium professionals
    const atHomeDirRes = await fetch(`${apiBase}/bookings/practitioners?serviceMode=at_home`);
    assert.equal(atHomeDirRes.status, 200);
    const atHomeItems = (await atHomeDirRes.json()).data.items;
    assert.equal(atHomeItems.length, 1);
    assert.equal(atHomeItems[0].practitionerId, goldPracId);
    assert.equal(atHomeItems[0].tier, 'psychologist_gold');
    assert.equal(atHomeItems[0].pricingByMode.at_home.baseFeeInr, 1800);
    assert.equal(atHomeItems[0].pricingByMode.at_home.servicePremiumInr, 1200);
    assert.equal(atHomeItems[0].pricingByMode.at_home.totalFeeInr, 3000);

    // 5. Validator blocks student/junior (<5 yrs) from self-selecting Gold tier or At Home mode
    assert.throws(
      () =>
        validateSubmitPayload({
          practice: {
            isStudent: false,
            category: 'Counselling Psychologist',
            qualification: 'M.A. / M.Sc. Clinical or Counselling Psychology',
            university: 'Delhi University',
            qualifyingYear: '2024',
            degreeMode: 'regular',
            experienceYears: 2,
            languages: ['English'],
            focusAreas: ['Anxiety & Panic'],
            therapeuticApproaches: ['CBT'],
            practitionerTier: 'psychologist_gold',
            serviceModes: ['online', 'at_home'],
            modality: 'online',
            sessionFeeInr: 1000,
          },
          addresses: {
            practiceSetting: 'online_home',
            sameAsResidential: true,
            residentialAddress: {
              line1: '42 Residency Road',
              city: 'Bengaluru',
              state: 'Karnataka',
              pincode: '560025',
            },
          },
          compliance: {
            acceptedGoodStandingNoSanctions: true,
            acceptedIndianTelehealthAndDpdp: true,
          },
        }),
      (err) => err.code === 'INCOMPLETE_APPLICATION' && Boolean(err.fields['practice.practitionerTier']),
    );
  });

  it('wires Online booking -> Payment Gateway verification -> internal /video-call/<roomId> link generation, dispatch & anti-IDOR room access', async () => {
    const seekerA = await loginSeekerByPhone('9811122233', 'SeekerAlpha');
    const seekerB = await loginSeekerByPhone('9811122244', 'SeekerBeta');
    const slotIso = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();

    // 1. Booking with 'hybrid' is rejected
    const hybridBk = await fetch(`${apiBase}/bookings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seekerA.cookieHeader,
        'X-CSRF-Token': seekerA.csrfToken,
      },
      body: JSON.stringify({
        practitionerId: standardPracId,
        serviceMode: 'hybrid',
        scheduledStartAt: slotIso,
      }),
    });
    assert.equal(hybridBk.status, 400);
    assert.equal((await hybridBk.json()).error.code, 'INVALID_SERVICE_MODE');

    // 2. Standard Psychologist CANNOT be booked for At Home (Premium)
    const stdAtHomeRes = await fetch(`${apiBase}/bookings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seekerA.cookieHeader,
        'X-CSRF-Token': seekerA.csrfToken,
      },
      body: JSON.stringify({
        practitionerId: standardPracId,
        serviceMode: 'at_home',
        scheduledStartAt: slotIso,
        homeAddress: { line1: '21 MG Road, Flat 4B', city: 'Bengaluru', pincode: '560001' },
      }),
    });
    assert.equal(stdAtHomeRes.status, 403);
    assert.equal((await stdAtHomeRes.json()).error.code, 'TIER_NOT_ELIGIBLE_FOR_PREMIUM');

    // 3. Create Online booking -> pending_payment + paymentOrder (NO video link before payment)
    const createRes = await fetch(`${apiBase}/bookings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seekerA.cookieHeader,
        'X-CSRF-Token': seekerA.csrfToken,
      },
      body: JSON.stringify({
        practitionerId: goldPracId,
        serviceMode: 'online',
        scheduledStartAt: slotIso,
        durationMin: 45,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()).data;
    assert.equal(created.booking.status, 'pending_payment');
    assert.equal(created.booking.videoRoomId, null);
    assert.equal(created.booking.totalFeeInr, 1800);
    assert.equal(created.paymentOrder.amountInr, 1800);
    assert.equal(created.paymentOrder.purpose, 'session_booking');

    // 4. Tampered signature is rejected
    const badSigRes = await fetch(`${apiBase}/payments/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seekerA.cookieHeader,
        'X-CSRF-Token': seekerA.csrfToken,
      },
      body: JSON.stringify({
        orderId: created.paymentOrder.id,
        providerPaymentId: 'pay_forged_123',
        providerSignature: '0000deadbeef',
      }),
    });
    assert.equal(badSigRes.status, 400);
    assert.equal((await badSigRes.json()).error.code, 'PAYMENT_SIGNATURE_INVALID');

    // 5. Complete placeholder payment -> verifies HMAC -> confirms booking + generates & sends internal video call link
    const payRes = await fetch(`${apiBase}/payments/orders/${created.paymentOrder.id}/placeholder-complete`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seekerA.cookieHeader,
        'X-CSRF-Token': seekerA.csrfToken,
      },
      body: JSON.stringify({ paymentMethod: 'upi' }),
    });
    assert.equal(payRes.status, 200);
    const paid = (await payRes.json()).data;
    assert.equal(paid.verified, true);
    assert.equal(paid.booking.status, 'confirmed');
    assert.equal(paid.booking.paymentStatus, 'paid');
    assert.match(paid.booking.videoCallPath, /^\/video-call\/pb-call-[a-f0-9]{16}$/);
    assert.equal(paid.booking.videoCallUrl, `http://localhost:3001${paid.booking.videoCallPath}`);

    // Notification with internal video call link was dispatched to both seeker and practitioner
    assert.ok(sentBookingNotifications.length >= 1);
    assert.equal(sentBookingNotifications[0].videoCallUrl, paid.booking.videoCallUrl);

    // 6. Internal Video Call room authorization: seekerA & goldPrac allowed; seekerB blocked with 404 (anti-IDOR)
    const roomId = paid.booking.videoRoomId;
    const seekerRoomRes = await fetch(`${apiBase}/bookings/video-rooms/${roomId}`, {
      headers: { Cookie: seekerA.cookieHeader },
    });
    assert.equal(seekerRoomRes.status, 200);
    assert.equal((await seekerRoomRes.json()).data.participantRole, 'seeker');

    const { token: pracToken } = signPractitionerAccessToken(
      { accountId: goldPracId, role: 'practitioner', status: 'active', provisionalCode: 'PB-PROV-999999' },
      testConfig,
    );
    const pracRoomRes = await fetch(`${apiBase}/bookings/video-rooms/${roomId}`, {
      headers: { Authorization: `Bearer ${pracToken}` },
    });
    assert.equal(pracRoomRes.status, 200);
    assert.equal((await pracRoomRes.json()).data.participantRole, 'practitioner');

    const intruderRes = await fetch(`${apiBase}/bookings/video-rooms/${roomId}`, {
      headers: { Cookie: seekerB.cookieHeader },
    });
    assert.equal(intruderRes.status, 404);
  });

  it('books At Home (Premium) with Gold practitioner, encrypts home address, charges extra surcharge, and omits video link', async () => {
    const seeker = await loginSeekerByPhone('9822233344', 'HomeClient');
    const slotIso = new Date(Date.now() + 72 * 60 * 60 * 1000).toISOString();

    const createRes = await fetch(`${apiBase}/bookings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seeker.cookieHeader,
        'X-CSRF-Token': seeker.csrfToken,
      },
      body: JSON.stringify({
        practitionerId: goldPracId,
        serviceMode: 'at_home',
        scheduledStartAt: slotIso,
        durationMin: 60,
        homeAddress: {
          line1: '14 Indiranagar 12th Main',
          line2: 'Near Metro Station',
          city: 'Bengaluru',
          pincode: '560038',
        },
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()).data;
    assert.equal(created.booking.isPremiumService, true);
    assert.equal(created.booking.baseFeeInr, 1800);
    assert.equal(created.booking.servicePremiumInr, 1200);
    assert.equal(created.booking.totalFeeInr, 3000);

    // Raw DB row must NOT contain plaintext home address (AES-256-GCM sealed)
    const rawRow = pool.state.consultationBookings.find((b) => b.id === created.booking.id);
    assert.ok(rawRow.home_address_encrypted);
    assert.ok(!rawRow.home_address_encrypted.includes('14 Indiranagar'));

    // Complete payment
    const payRes = await fetch(`${apiBase}/payments/orders/${created.paymentOrder.id}/placeholder-complete`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: seeker.cookieHeader,
        'X-CSRF-Token': seeker.csrfToken,
      },
      body: JSON.stringify({ paymentMethod: 'card' }),
    });
    assert.equal(payRes.status, 200);
    const paid = (await payRes.json()).data;
    assert.equal(paid.booking.status, 'confirmed');
    assert.equal(paid.booking.videoRoomId, null);
    assert.equal(paid.booking.videoCallUrl, null);

    // Assigned practitioner sees decrypted home visit address for confirmed At Home booking
    const { token: pracToken } = signPractitionerAccessToken(
      { accountId: goldPracId, role: 'practitioner', status: 'active', provisionalCode: 'PB-PROV-999999' },
      testConfig,
    );
    const pracListRes = await fetch(`${apiBase}/bookings/practitioner`, {
      headers: { Authorization: `Bearer ${pracToken}` },
    });
    assert.equal(pracListRes.status, 200);
    const atHomeRow = (await pracListRes.json()).data.items.find((b) => b.id === created.booking.id);
    assert.match(atHomeRow.homeVisitAddress, /14 Indiranagar 12th Main/);
  });

  it('wires Payment Gateway for Talk Anonymously (bypasses 24h free window & grants 30-min session) and verifies webhooks', async () => {
    // 1. Public payment config exposes plans & mode, never secret keys
    const cfgRes = await fetch(`${apiBase}/payments/config`);
    assert.equal(cfgRes.status, 200);
    const cfg = (await cfgRes.json()).data;
    assert.equal(cfg.mode, 'placeholder');
    assert.ok(cfg.talkAnonymouslyPlans.some((p) => p.id === 'talk_anon_30m' && p.amountInr === 199));
    assert.equal(cfg.keySecret, undefined);

    // 2. Seed an anonymous device that ALREADY used its 24h free Talk Now chat 1 minute ago
    const anonDeviceUuid = 'browser-anon-pay-test-01';
    pool.state.seekerDevices.push({
      id: crypto.randomUUID(),
      device_fingerprint_sha256: sha256Hex(anonDeviceUuid),
      current_alias: 'CalmCedar11',
      preferred_lang: 'en',
      gender_pref: null,
      claimed_account_id: null,
      last_free_session_at: new Date(Date.now() - 60_000).toISOString(),
      is_blocked: false,
    });

    // Free Talk Now is rate-limited by 24h window
    const freeBlocked = await fetch(`${apiBase}/talk-now/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_uuid: anonDeviceUuid, lang: 'en' }),
    });
    assert.equal(freeBlocked.status, 429);
    assert.equal((await freeBlocked.json()).code, 'FREE_LIMIT');

    // 3. Create Talk Anonymously payment order (zero login required)
    const ordRes = await fetch(`${apiBase}/payments/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        purpose: 'talk_anonymously',
        planId: 'talk_anon_30m',
        deviceUuid: anonDeviceUuid,
        lang: 'en',
      }),
    });
    assert.equal(ordRes.status, 201);
    const ordData = (await ordRes.json()).data;
    assert.equal(ordData.paymentOrder.amountInr, 199);

    // 4. Complete placeholder checkout -> verified talkPass
    const completeRes = await fetch(`${apiBase}/payments/orders/${ordData.paymentOrder.id}/placeholder-complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paymentMethod: 'upi', deviceUuid: anonDeviceUuid }),
    });
    assert.equal(completeRes.status, 200);
    const verified = (await completeRes.json()).data;
    assert.equal(verified.verified, true);
    assert.equal(verified.talkPass.readyToJoin, true);

    // 5. Join Talk Anonymously with verified payment_order_id -> bypasses 24h limit & grants 30-min session!
    const paidJoinRes = await fetch(`${apiBase}/talk-now/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        device_uuid: anonDeviceUuid,
        lang: 'en',
        payment_order_id: verified.talkPass.paymentOrderId,
      }),
    });
    assert.equal(paidJoinRes.status, 200);
    const paidJoin = await paidJoinRes.json();
    assert.equal(paidJoin.paid_pass, true);
    assert.equal(paidJoin.duration_min, 30);

    // Listener accept allocates 30-min (1800s) paid session
    const acceptRes = await fetch(`${apiBase}/talk-now/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ case_id: paidJoin.case_id, listener_id: 'listener-senior' }),
    });
    assert.equal(acceptRes.status, 200);
    const accepted = await acceptRes.json();
    assert.equal(accepted.close_at_min, 30);
    assert.equal(accepted.wrap_at_min, 25);

    // 6. Webhook rejects bad signature (401) & accepts valid HMAC signature (200)
    const webhookPayload = JSON.stringify({
      event: 'payment.captured',
      providerOrderId: ordData.paymentOrder.providerOrderId,
      providerPaymentId: 'pay_webhook_01',
    });
    const badWh = await fetch(`${apiBase}/payments/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment-Signature': 'bad-sig' },
      body: webhookPayload,
    });
    assert.equal(badWh.status, 401);

    const goodSig = gateway.signWebhookBody(webhookPayload);
    const goodWh = await fetch(`${apiBase}/payments/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment-Signature': goodSig },
      body: webhookPayload,
    });
    assert.equal(goodWh.status, 200);
    assert.equal((await goodWh.json()).data.idempotent, true);
  });

  it('allows Admin to promote a Psychologist to Psychologist Gold / Premium and audits the change', async () => {
    const loginRes = await fetch(`${apiBase}/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: adminEmail, password: 'SuperAdmin#2026' }),
    });
    assert.equal(loginRes.status, 200);
    const adminBody = await loginRes.json();

    const promoRes = await fetch(`${apiBase}/admin/registrations/${standardPracId}/tier`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminBody.data.tokens.accessToken}`,
      },
      body: JSON.stringify({ practitionerTier: 'psychologist_gold', enableAtHome: true, atHomeSurchargeInr: 1100 }),
    });
    assert.equal(promoRes.status, 200);
    const promo = (await promoRes.json()).data;
    assert.equal(promo.practitionerTier, 'psychologist_gold');
    assert.equal(promo.isPremiumEligible, true);
    assert.ok(promo.serviceModes.includes('at_home'));
    assert.ok(pool.state.audits.some((a) => a.action === 'ADMIN_PRACTITIONER_TIER_UPDATED'));
  });
});
