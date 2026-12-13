// backend/tests/admin.registrations.test.js
// Standalone contract & security tests for `/api/v1/admin/*`.
// Verifies admin bcrypt login + lockout, role separation, CSRF enforcement,
// listing/filtering registered users, inspecting OTP logs & encrypted addresses,
// secure sandboxed document downloads, per-document review, and Accept/Decline guards.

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

describe('Admin Verification Panel Backend (/api/v1/admin)', () => {
  let tmpRoot;
  let kv;
  let pool;
  let storage;
  let server;
  let proBaseUrl;
  let adminBaseUrl;
  let adminCookies;
  let adminCsrf;
  let adminAccessToken;

  let verifiedApplicantId;
  let verifiedApplicantLicenseDocId;
  let unverifiedApplicantId;
  let declinedApplicantId;
  let practitionerToken;
  const emailEvents = { docReviews: [], decisions: [], customEmails: [] };

  before(async () => {
    tmpRoot = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'psycbridge-admin-test-'));
    kv = createFakeKv();
    pool = createFakePgPool();
    storage = createLocalStorageProvider({ rootDir: tmpRoot });

    const testConfig = {
      NODE_ENV: 'development',
      API_PUBLIC_URL: 'http://127.0.0.1:3000',
      API_PREFIX: '',
      JWT_SECRET: 'test-admin-jwt-secret-minimum-32-chars-long',
      JWT_EXPIRES_IN: '15m',
      ONBOARDING_TOKEN_EXPIRES_IN: '2h',
      OTP_HMAC_SECRET: 'test-admin-otp-hmac-secret-32-chars-min',
      PII_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      COOKIE_SECURE: false,
      CORS_ALLOWED_ORIGINS: ['http://localhost:3001'],
      OTP_EXPIRATION: 600,
      OTP_MAX_ATTEMPTS: 5,
      OTP_MAX_SENDS_PER_HOUR: 20,
      OTP_RESEND_COOLDOWN_SEC: 30,
      OTP_DEV_ECHO: true,
      SMS_PROVIDER: '',
      SMTP_HOST: '',
      SMTP_USER: '',
      SMTP_PASS: '',
      KYC_WORKER_MODE: 'inline',
      STORAGE_PROVIDER: 'local',
      KYC_STORAGE_DIR: tmpRoot,
      POLICY_VERSION: '2026-01',
    };

    const hash = await bcrypt.hash('SuperSecureAdmin#2026', 10);
    pool.seedAdmin({ email: 'reviewer@psycbridge.in', passwordHash: hash, role: 'super_admin' });

    const baseOtpDelivery = createOtpDeliveryService(testConfig);
    const otpDelivery = {
      ...baseOtpDelivery,
      async sendDocumentReviewEmail(args) {
        emailEvents.docReviews.push(args);
        return { delivered: true, mode: 'live' };
      },
      async sendDecisionEmail(args) {
        emailEvents.decisions.push(args);
        return { delivered: true, mode: 'live' };
      },
      async sendCustomAdminEmail(args) {
        emailEvents.customEmails.push(args);
        return { delivered: true, mode: 'live' };
      },
    };
    const app = express();
    app.use(express.json({ limit: '64kb' }));
    app.use('/api/v1/professionals', createProfessionalsRouter({ config: testConfig, pool, kv, storage, otpDelivery }));
    app.use('/api/v1/admin', createAdminRouter({ config: testConfig, pool, kv, storage, otpDelivery }));

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const { port } = server.address();
        proBaseUrl = `http://127.0.0.1:${port}/api/v1/professionals`;
        adminBaseUrl = `http://127.0.0.1:${port}/api/v1/admin`;
        resolve();
      });
    });

    // Helper to register & submit a practitioner cleanly
    async function createSubmittedPractitioner({ name, email, licenseNo }) {
      const reg = await fetch(`${proBaseUrl}/register/personal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: name,
          dob: '1990-05-15',
          gender: 'Female',
          state: 'Karnataka',
          city: 'Bengaluru',
          email,
        }),
      });
      const draft = (await reg.json()).data;

      kv.clearPrefix('pb:otp:cd:');
      const sendOtp = await fetch(`${proBaseUrl}/otp/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draft.onboardingToken}` },
        body: JSON.stringify({ channel: 'email' }),
      });
      const otp = (await sendOtp.json()).data.devOtp;

      await fetch(`${proBaseUrl}/otp/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draft.onboardingToken}` },
        body: JSON.stringify({ channel: 'email', code: otp }),
      });

      const upload = async (docKind, filename, bytes, mime) => {
        const form = new FormData();
        form.set('docKind', docKind);
        form.set('file', new Blob([bytes], { type: mime }), filename);
        const r = await fetch(`${proBaseUrl}/documents/upload`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${draft.onboardingToken}` },
          body: form,
        });
        return (await r.json()).data.document;
      };

      await upload('govt_id', 'id.pdf', VALID_PDF_BYTES, 'application/pdf');
      await upload('degree', 'deg.pdf', VALID_PDF_BYTES, 'application/pdf');
      const licDoc = await upload('license', 'lic.pdf', VALID_PDF_BYTES, 'application/pdf');
      await upload('signature', 'sig.png', VALID_PNG_BYTES, 'image/png');

      const submit = await fetch(`${proBaseUrl}/register/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draft.onboardingToken}` },
        body: JSON.stringify({
          practice: {
            isStudent: false,
            category: 'Clinical Psychologist',
            qualification: 'M.Phil Clinical Psychology (RCI)',
            university: 'NIMHANS Bengaluru',
            qualifyingYear: 2018,
            degreeMode: 'regular',
            experienceYears: 5,
            licenseNo,
            licenseValidUntil: 2029,
            languages: ['English', 'Hindi'],
            focusAreas: ['Anxiety & Panic'],
            modality: 'online_video',
            sessionFeeInr: 1200,
          },
          addresses: {
            practiceSetting: 'online_home',
            sameAsResidential: true,
            residentialAddress: {
              line1: '12B Residency Road Bengaluru',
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
      });
      const subData = (await submit.json()).data;
      return { accountId: draft.draftId, licenseDocId: licDoc.id, accessToken: subData.tokens.accessToken };
    }

    const p1 = await createSubmittedPractitioner({
      name: 'Dr. Ananya Rao',
      email: 'ananya.rao@example.com',
      licenseNo: 'A99101',
    });
    verifiedApplicantId = p1.accountId;
    verifiedApplicantLicenseDocId = p1.licenseDocId;
    practitionerToken = p1.accessToken;

    const p2 = await createSubmittedPractitioner({
      name: 'Dr. Vikram Joshi',
      email: 'vikram.joshi@example.com',
      licenseNo: 'A99102',
    });
    declinedApplicantId = p2.accountId;

    // Also create an unverified draft applicant to prove admin cannot approve unverified emails
    const unvReg = await fetch(`${proBaseUrl}/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dr. Unverified User',
        dob: '1992-07-01',
        gender: 'Female',
        state: 'Kerala',
        city: 'Kochi',
        email: 'unverified@example.com',
      }),
    });
    unverifiedApplicantId = (await unvReg.json()).data.draftId;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (tmpRoot) await fsPromises.rm(tmpRoot, { recursive: true, force: true });
  });

  it('blocks non-admin practitioner tokens from accessing /api/v1/admin/*', async () => {
    const res = await fetch(`${adminBaseUrl}/registrations`, {
      headers: { Authorization: `Bearer ${practitionerToken}` },
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error.code, 'INSUFFICIENT_SCOPE');
  });

  it('locks admin login after 5 failed passwords and succeeds after lockout reset with HttpOnly + CSRF cookies', async () => {
    for (let i = 0; i < 5; i++) {
      const bad = await fetch(`${adminBaseUrl}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'reviewer@psycbridge.in', password: 'WrongPassword999' }),
      });
      assert.equal(bad.status, 401);
    }

    const locked = await fetch(`${adminBaseUrl}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'reviewer@psycbridge.in', password: 'SuperSecureAdmin#2026' }),
    });
    assert.equal(locked.status, 429);
    assert.equal((await locked.json()).error.code, 'ADMIN_LOGIN_LOCKED');

    // Clear lockout key and sign in cleanly
    kv.clearPrefix('pb:admin:');
    const ok = await fetch(`${adminBaseUrl}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'reviewer@psycbridge.in', password: 'SuperSecureAdmin#2026' }),
    });
    assert.equal(ok.status, 200);

    const parsed = parseSetCookies(ok);
    assert.ok(parsed.pairs.pb_admin_access);
    assert.ok(parsed.pairs.pb_admin_csrf);
    const accessCookieHeader = parsed.rawList.find((c) => c.startsWith('pb_admin_access='));
    assert.match(accessCookieHeader, /HttpOnly/i);
    assert.match(accessCookieHeader, /SameSite=Strict/i);

    adminCookies = {
      pb_admin_access: parsed.pairs.pb_admin_access,
      pb_admin_refresh: parsed.pairs.pb_admin_refresh,
      pb_admin_csrf: parsed.pairs.pb_admin_csrf,
    };
    adminCsrf = parsed.pairs.pb_admin_csrf;
    const body = await ok.json();
    adminAccessToken = body.data.tokens.accessToken;
    assert.equal(body.data.admin.role, 'super_admin');
  });

  it('enforces CSRF double-submit guard on cookie-authenticated admin mutations', async () => {
    const res = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
      },
      body: JSON.stringify({ decision: 'in_review' }),
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error.code, 'CSRF_TOKEN_MISSING');
  });

  it('lists and filters all registered practitioners with summary counts', async () => {
    const allRes = await fetch(`${adminBaseUrl}/registrations`, {
      headers: { Cookie: makeCookieHeader(adminCookies) },
    });
    assert.equal(allRes.status, 200);
    const allBody = (await allRes.json()).data;
    assert.equal(allBody.summary.total, 3);
    assert.equal(allBody.summary.emailVerifiedCount, 2);
    assert.equal(allBody.summary.pendingReview, 2);
    assert.equal(allBody.summary.draft, 1);

    const searchRes = await fetch(`${adminBaseUrl}/registrations?q=Ananya&emailVerified=true`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    assert.equal(searchRes.status, 200);
    const searchData = (await searchRes.json()).data;
    assert.equal(searchData.items.length, 1);
    assert.equal(searchData.items[0].accountId, verifiedApplicantId);
  });

  it('returns detailed dossier with decrypted address, safe OTP history (no hashes), and sandboxed document download', async () => {
    const detailRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()).data;
    assert.equal(detail.canApprove, true);
    assert.equal(detail.addresses.residential_kyc.line1, '12B Residency Road Bengaluru');
    assert.ok(detail.otpHistory.length >= 1);
    assert.equal(detail.otpHistory[0].otp_hmac, undefined);
    assert.equal(detail.documents.length, 4);

    // Download license document as admin -> verify sandbox CSP + nosniff + PDF magic bytes
    const dlRes = await fetch(`${adminBaseUrl}/documents/${verifiedApplicantLicenseDocId}/download?disposition=inline`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.match(dlRes.headers.get('content-security-policy'), /sandbox/);
    const bytes = Buffer.from(await dlRes.arrayBuffer());
    assert.equal(bytes.subarray(0, 5).toString('utf8'), '%PDF-');

    // Reject individual document -> triggers rejection email & locks canApprove until resolved
    const rejectDocRes = await fetch(`${adminBaseUrl}/documents/${verifiedApplicantLicenseDocId}/review`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({ status: 'rejected', rejectionNote: 'RCI seal is cropped on the bottom edge.' }),
    });
    assert.equal(rejectDocRes.status, 200);
    const rejectDocBody = (await rejectDocRes.json()).data;
    assert.equal(rejectDocBody.reviewStatus, 'rejected');
    assert.equal(rejectDocBody.emailSent, true);
    assert.equal(emailEvents.docReviews.slice(-1)[0].status, 'rejected');
    assert.equal(emailEvents.docReviews.slice(-1)[0].rejectionNote, 'RCI seal is cropped on the bottom edge.');

    const lockedDetailRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    const lockedDetail = (await lockedDetailRes.json()).data;
    assert.equal(lockedDetail.canApprove, false);
    assert.deepEqual(lockedDetail.rejectedDocs, ['license']);

    // Approve individual document -> triggers approval email & restores canApprove
    const reviewDocRes = await fetch(`${adminBaseUrl}/documents/${verifiedApplicantLicenseDocId}/review`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({ status: 'approved' }),
    });
    assert.equal(reviewDocRes.status, 200);
    const approveDocBody = (await reviewDocRes.json()).data;
    assert.equal(approveDocBody.reviewStatus, 'approved');
    assert.equal(approveDocBody.emailSent, true);
    assert.equal(emailEvents.docReviews.slice(-1)[0].status, 'approved');

    // Bulk approve remaining stored docs -> sends approval emails for the remaining 3
    const approveAllRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/documents/approve-all`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({}),
    });
    assert.equal(approveAllRes.status, 200);
    const approveAllBody = (await approveAllRes.json()).data;
    assert.equal(approveAllBody.approvedCount, 3);
    assert.equal(approveAllBody.emailSent, true);
  });

  it('blocks accepting unverified-email registrations and allows accepting verified ones', async () => {
    const badApprove = await fetch(`${adminBaseUrl}/registrations/${unverifiedApplicantId}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(badApprove.status, 400);
    assert.equal((await badApprove.json()).error.code, 'EMAIL_NOT_VERIFIED');

    const okApprove = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(adminCookies),
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({
        decision: 'approve',
        applicantFeedback: 'RCI CRR number verified against board registry.',
      }),
    });
    assert.equal(okApprove.status, 200);
    const data = (await okApprove.json()).data;
    assert.equal(data.decision, 'approved');
    assert.equal(data.accountStatus, 'active');
    assert.equal(data.verificationStage, 'verified');
    assert.equal(data.isPubliclyListed, true);
  });

  it('requires a reason to decline and suspends account + revokes practitioner sessions on decline', async () => {
    const missingReason = await fetch(`${adminBaseUrl}/registrations/${declinedApplicantId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminAccessToken}` },
      body: JSON.stringify({ decision: 'decline', applicantFeedback: '' }),
    });
    assert.equal(missingReason.status, 400);
    assert.equal((await missingReason.json()).error.code, 'REASON_REQUIRED');

    const declineOk = await fetch(`${adminBaseUrl}/registrations/${declinedApplicantId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminAccessToken}` },
      body: JSON.stringify({
        decision: 'decline',
        applicantFeedback: 'Submitted RCI license scan is unreadable and does not match registry.',
      }),
    });
    assert.equal(declineOk.status, 200);
    const data = (await declineOk.json()).data;
    assert.equal(data.decision, 'rejected');
    assert.equal(data.accountStatus, 'suspended');
    assert.equal(data.verificationStage, 'rejected');

    const activeSessions = pool.state.sessions.filter(
      (s) => s.account_id === declinedApplicantId && s.revoked_at === null,
    );
    assert.equal(activeSessions.length, 0);
  });

  it('supports call_scheduled, in_review, suspend, direct email notify, queue, and audit logs', async () => {
    const inRev = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: makeCookieHeader(adminCookies), 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ decision: 'in_review' }),
    });
    assert.equal(inRev.status, 200);
    assert.equal((await inRev.json()).data.emailSent, true);

    const callRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: makeCookieHeader(adminCookies), 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({
        decision: 'call_scheduled',
        applicantFeedback: 'Onboarding call scheduled for tomorrow at 4:00 PM IST.',
      }),
    });
    assert.equal(callRes.status, 200);
    assert.equal((await callRes.json()).data.verificationStage, 'onboarding_call');

    const notifyRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: makeCookieHeader(adminCookies), 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({
        subject: 'Meeting link for clinical onboarding call',
        message: 'Please join using the link sent to your portal 10 minutes early.',
      }),
    });
    assert.equal(notifyRes.status, 200);
    assert.equal((await notifyRes.json()).data.sent, true);
    assert.equal(emailEvents.customEmails.length, 1);

    const suspendRes = await fetch(`${adminBaseUrl}/registrations/${verifiedApplicantId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: makeCookieHeader(adminCookies), 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({
        decision: 'suspend',
        applicantFeedback: 'Temporary suspension pending annual CRR renewal upload.',
      }),
    });
    assert.equal(suspendRes.status, 200);
    assert.equal((await suspendRes.json()).data.accountStatus, 'suspended');
    assert.ok(emailEvents.decisions.some((d) => d.decision === 'suspended'));
    assert.ok(emailEvents.decisions.some((d) => d.decision === 'approved'));
    assert.ok(emailEvents.decisions.some((d) => d.decision === 'rejected'));

    const qRes = await fetch(`${adminBaseUrl}/queue`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    assert.equal(qRes.status, 200);
    assert.equal((await qRes.json()).success, true);

    const auditRes = await fetch(`${adminBaseUrl}/audit-logs?limit=20`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    assert.equal(auditRes.status, 200);
    const auditBody = (await auditRes.json()).data;
    assert.ok(auditBody.items.length >= 5);
  });
});
