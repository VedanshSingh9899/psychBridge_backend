// backend/tests/professionals.registration.test.js
// Standalone backend contract & security test suite for `/api/v1/professionals`.
// Verifies: email-or-phone registration, DB-persisted HMAC OTPs, single-use email verification links,
// mandatory email verification on submit, KYC worker renaming & magic-byte validation,
// Temporary Login ID auth, refresh replay revocation, CSRF, anti-IDOR, and DPDP wipe.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { createProfessionalsRouter } from '../src/modules/professionals/routes.js';
import { createOtpDeliveryService } from '../src/services/notifications/otpDelivery.service.js';
import { createLocalStorageProvider } from '../src/services/storage/localStorage.provider.js';
import { safeJoin } from '../src/utils/fileSecurity.js';
import {
  createFakeKv,
  createFakePgPool,
  makeCookieHeader,
  parseSetCookies,
  VALID_PDF_BYTES,
  VALID_PNG_BYTES,
} from './helpers/fakeInfra.js';

describe('Decoupled Professional Registration & Mandatory Email Verification (/api/v1/professionals)', () => {
  let tmpRoot;
  let kv;
  let pool;
  let storage;
  let server;
  let baseUrl;
  let testConfig;

  let draftA;
  let cookiesA;
  let csrfA;
  let licenseDocIdA;
  let temporaryLoginIdA;
  let tokensA;

  before(async () => {
    tmpRoot = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'psycbridge-kyc-test-'));
    kv = createFakeKv();
    pool = createFakePgPool();
    storage = createLocalStorageProvider({ rootDir: tmpRoot });

    testConfig = {
      NODE_ENV: 'development',
      API_PUBLIC_URL: 'http://127.0.0.1:3000',
      API_PREFIX: '',
      JWT_SECRET: 'test-jwt-secret-minimum-32-characters-long',
      JWT_EXPIRES_IN: '15m',
      ONBOARDING_TOKEN_EXPIRES_IN: '2h',
      OTP_HMAC_SECRET: 'test-otp-hmac-secret-minimum-32-chars',
      PII_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      COOKIE_SECURE: false,
      CORS_ALLOWED_ORIGINS: ['http://localhost:3001'],
      OTP_EXPIRATION: 600,
      OTP_MAX_ATTEMPTS: 5,
      OTP_MAX_SENDS_PER_HOUR: 10,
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

    const otpDelivery = createOtpDeliveryService(testConfig);
    const app = express();
    app.use(express.json({ limit: '64kb' }));
    app.use('/api/v1/professionals', createProfessionalsRouter({ config: testConfig, pool, kv, storage, otpDelivery }));

    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}/api/v1/professionals`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (tmpRoot) {
      await fsPromises.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  async function uploadDoc(token, docKind, filename, buffer, mimeType) {
    const form = new FormData();
    form.set('docKind', docKind);
    form.set('file', new Blob([buffer], { type: mimeType }), filename);
    const res = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    return { status: res.status, body: await res.json() };
  }

  function validSubmitPayload() {
    return {
      practice: {
        isStudent: false,
        category: 'Clinical Psychologist',
        qualification: 'M.Phil Clinical Psychology (RCI)',
        university: 'NIMHANS Bengaluru',
        qualifyingYear: 2019,
        degreeMode: 'regular',
        experienceYears: 6,
        licenseNo: 'A58921',
        licenseValidUntil: 2029,
        languages: ['English', 'Hindi'],
        focusAreas: ['Anxiety & Panic', 'Depression & Low Mood'],
        therapeuticApproaches: ['CBT', 'ACT'],
        modality: 'online_video',
        sessionFeeInr: 1500,
        shortBio: 'Licensed clinical psychologist focusing on anxiety and mood care.',
      },
      addresses: {
        practiceSetting: 'online_home',
        sameAsResidential: true,
        residentialAddress: {
          line1: 'Flat 402 Secret Palm Residency Indiranagar',
          line2: '100 Feet Road',
          city: 'Bengaluru',
          state: 'Karnataka',
          pincode: '560038',
        },
        payoutUpiOrBankNote: 'mayasenprivate@okicici',
      },
      compliance: {
        acceptedGoodStandingNoSanctions: true,
        acceptedIndianTelehealthAndDpdp: true,
      },
    };
  }

  it('rejects Step 1 payload with missing or invalid fields and returns field-level map', async () => {
    const res = await fetch(`${baseUrl}/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'A',
        dob: '2015-05-01',
        gender: 'Unknown',
        state: 'Atlantis',
        city: '',
        email: 'bad-email',
        phone: '12345',
        linkedinOrProfileUrl: 'javascript:alert(1)',
      }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.success, false);
    assert.equal(body.error.code, 'VALIDATION_ERROR');
    assert.ok(body.error.fields.fullName);
    assert.ok(body.error.fields.dob);
    assert.ok(body.error.fields.email);
    assert.ok(body.error.fields.phone);
    assert.ok(body.error.fields.linkedinOrProfileUrl);
  });

  it('allows registering with email only (phone optional) and saves draft + HttpOnly/CSRF cookies', async () => {
    const res = await fetch(`${baseUrl}/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dr. Maya Sen',
        dob: '1991-04-12',
        gender: 'Female',
        state: 'Karnataka',
        city: 'Bengaluru',
        email: 'maya.sen@example.com',
        linkedinOrProfileUrl: 'https://linkedin.com/in/dr-maya-sen',
      }),
    });
    assert.equal(res.status, 201);
    const parsedCookies = parseSetCookies(res);
    assert.ok(parsedCookies.pairs.pb_pro_onboarding);
    assert.ok(parsedCookies.pairs.pb_csrf);
    const onboardingHeader = parsedCookies.rawList.find((c) => c.startsWith('pb_pro_onboarding='));
    assert.match(onboardingHeader, /HttpOnly/i);
    assert.match(onboardingHeader, /SameSite=Strict/i);

    const body = await res.json();
    assert.equal(body.success, true);
    draftA = body.data;
    assert.equal(draftA.maskedPhone, null);
    assert.ok(draftA.maskedEmail);
    cookiesA = {
      pb_pro_onboarding: parsedCookies.pairs.pb_pro_onboarding,
      pb_csrf: parsedCookies.pairs.pb_csrf,
    };
    csrfA = parsedCookies.pairs.pb_csrf;
    assert.match(draftA.folderPreview, /^dr-maya-sen_[0-9a-f]{8}$/);
  });

  it('enforces CSRF double-submit token on cookie-authenticated mutations', async () => {
    const res = await fetch(`${baseUrl}/otp/send`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(cookiesA),
      },
      body: JSON.stringify({ channel: 'email' }),
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error.code, 'CSRF_TOKEN_MISSING');
  });

  it('persists HMAC-hashed email OTP in PostgreSQL, enforces brute-force lockout (5 tries), and verifies fresh OTP', async () => {
    const send1 = await fetch(`${baseUrl}/otp/send`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: makeCookieHeader(cookiesA),
        'X-CSRF-Token': csrfA,
      },
      body: JSON.stringify({ channel: 'email' }),
    });
    assert.equal(send1.status, 200);
    const send1Body = await send1.json();
    assert.equal(send1Body.data.deliveryMode, 'dev_console');
    assert.equal(send1Body.data.verificationLinkSent, true);
    assert.match(send1Body.data.devOtp, /^\d{6}$/);
    assert.ok(send1Body.data.devVerificationUrl.includes('/verify-email?token='));

    // Raw OTP must NEVER appear in Redis KV or PostgreSQL otp_verifications!
    assert.equal(kv.dumpRawValues().includes(send1Body.data.devOtp), false);
    assert.equal(JSON.stringify(pool.state.otps).includes(send1Body.data.devOtp), false);
    assert.equal(pool.state.otps.length, 1);
    assert.equal(pool.state.otps[0].status, 'pending');

    // Cooldown blocks immediate resend
    const cooldownRes = await fetch(`${baseUrl}/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ channel: 'email' }),
    });
    assert.equal(cooldownRes.status, 429);
    assert.equal((await cooldownRes.json()).error.code, 'OTP_COOLDOWN');

    // 4 wrong guesses decrement attemptsRemaining; 5th locks the OTP row in DB
    const wrongOtp = send1Body.data.devOtp === '000000' ? '111111' : '000000';
    for (let i = 1; i <= 4; i++) {
      const bad = await fetch(`${baseUrl}/otp/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
        body: JSON.stringify({ channel: 'email', code: wrongOtp }),
      });
      assert.equal(bad.status, 401);
      assert.equal((await bad.json()).error.attemptsRemaining, 5 - i);
    }
    const fifth = await fetch(`${baseUrl}/otp/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ channel: 'email', code: wrongOtp }),
    });
    assert.equal(fifth.status, 429);
    assert.equal((await fifth.json()).error.code, 'OTP_MAX_ATTEMPTS');
    assert.equal(pool.state.otps[0].status, 'locked');

    // Attempt to submit before email is verified MUST fail with EMAIL_NOT_VERIFIED
    const unverifiedSubmit = await fetch(`${baseUrl}/register/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify(validSubmitPayload()),
    });
    assert.equal(unverifiedSubmit.status, 400);
    assert.equal((await unverifiedSubmit.json()).error.code, 'EMAIL_NOT_VERIFIED');

    // Issue fresh email OTP and verify it
    kv.clearPrefix('pb:otp:cd:');
    const send2 = await fetch(`${baseUrl}/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ channel: 'email' }),
    });
    const freshOtp = (await send2.json()).data.devOtp;

    const ok = await fetch(`${baseUrl}/otp/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ channel: 'email', code: freshOtp }),
    });
    assert.equal(ok.status, 200);
    const okBody = await ok.json();
    assert.equal(okBody.data.verification.emailVerified, true);
    assert.equal(okBody.data.verification.phoneVerified, false);
    assert.equal(pool.state.otps[1].status, 'verified');
  });

  it('supports starting registration with phone only, attaching email, and verifying via single-use email link', async () => {
    const regPhoneOnly = await fetch(`${baseUrl}/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dr. Aarav Kapoor',
        dob: '1988-02-14',
        gender: 'Male',
        state: 'Delhi (NCT)',
        city: 'New Delhi',
        phone: '9876543299',
      }),
    });
    assert.equal(regPhoneOnly.status, 201);
    const phoneDraft = (await regPhoneOnly.json()).data;
    assert.equal(phoneDraft.maskedEmail, null);
    assert.ok(phoneDraft.maskedPhone);

    // Attach email directly at Step 2 and request verification link + code
    const sendEmail = await fetch(`${baseUrl}/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${phoneDraft.onboardingToken}` },
      body: JSON.stringify({ channel: 'email', email: 'aarav.kapoor@example.com' }),
    });
    assert.equal(sendEmail.status, 200);
    const linkUrl = new URL((await sendEmail.json()).data.devVerificationUrl);
    const rawToken = linkUrl.searchParams.get('token');
    assert.ok(rawToken && rawToken.length >= 32);

    // Clicking verification link marks email verified in DB
    const clickRes = await fetch(`${baseUrl}/verify-email?token=${encodeURIComponent(rawToken)}&format=json`);
    assert.equal(clickRes.status, 200);
    const clickBody = await clickRes.json();
    assert.equal(clickBody.data.verified, true);
    assert.equal(clickBody.data.method, 'link');
    assert.equal(clickBody.data.verification.emailVerified, true);

    // Reusing the same link is rejected (single-use)
    const reuseRes = await fetch(`${baseUrl}/verify-email?token=${encodeURIComponent(rawToken)}&format=json`);
    assert.equal(reuseRes.status, 409);
    assert.equal((await reuseRes.json()).error.code, 'EMAIL_ALREADY_VERIFIED');
  });

  it('fails closed in production when SMS/SMTP provider credentials are not configured', async () => {
    const prodOtp = createOtpDeliveryService({
      NODE_ENV: 'production',
      OTP_DEV_ECHO: true,
      SMS_PROVIDER: '',
      SMTP_HOST: '',
      SMTP_USER: '',
      SMTP_PASS: '',
    });
    await assert.rejects(
      () => prodOtp.sendOtp({ channel: 'phone', target: '+919876543210', otp: '123456', purpose: 'register' }),
      (err) => err.statusCode === 503 && err.code === 'OTP_PROVIDER_NOT_CONFIGURED',
    );
    await assert.rejects(
      () => prodOtp.sendOtp({ channel: 'email', target: 'maya@example.com', otp: '123456', purpose: 'register' }),
      (err) => err.statusCode === 503 && err.code === 'OTP_PROVIDER_NOT_CONFIGURED',
    );
  });

  it('validates statutory license pre-check rules (RCI available, NMC requires State Medical Council)', async () => {
    const nmcMissingSmc = await fetch(`${baseUrl}/verify-license-precheck`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ category: 'Psychiatrist (MD / DNB / DPM)', licenseNo: 'KMC-55123' }),
    });
    assert.equal(nmcMissingSmc.status, 400);
    assert.ok((await nmcMissingSmc.json()).error.fields.stateMedicalCouncil);

    const rciOk = await fetch(`${baseUrl}/verify-license-precheck`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify({ category: 'Clinical Psychologist', licenseNo: 'A58921' }),
    });
    assert.equal(rciOk.status, 200);
    assert.equal((await rciOk.json()).data.available, true);
  });

  it('rejects spoofed PDF magic bytes and cleans up staged incoming file', async () => {
    const spoofed = await uploadDoc(
      draftA.onboardingToken,
      'govt_id',
      'fake.pdf',
      Buffer.from('<script>alert(1)</script>'),
      'application/pdf',
    );
    assert.equal(spoofed.status, 400);
    assert.equal(spoofed.body.error.code, 'INVALID_FILE_CONTENT');
    assert.ok(pool.state.documents.find((d) => d.processing_status === 'rejected_invalid_file'));
    const incomingFiles = await fsPromises.readdir(path.join(tmpRoot, 'incoming'));
    assert.equal(incomingFiles.length, 0);
  });

  it('renames & stores valid KYC documents inside the practitioner vault folder with SHA-256 and _manifest.json', async () => {
    const govt = await uploadDoc(draftA.onboardingToken, 'govt_id', 'aadhaar_masked.pdf', VALID_PDF_BYTES, 'application/pdf');
    assert.equal(govt.status, 201);
    const degree = await uploadDoc(draftA.onboardingToken, 'degree', 'mphil.pdf', VALID_PDF_BYTES, 'application/pdf');
    assert.equal(degree.status, 201);
    const lic = await uploadDoc(draftA.onboardingToken, 'license', 'rci_crr.pdf', VALID_PDF_BYTES, 'application/pdf');
    assert.equal(lic.status, 201);
    const sig = await uploadDoc(draftA.onboardingToken, 'signature', 'sign.png', VALID_PNG_BYTES, 'image/png');
    assert.equal(sig.status, 201);

    licenseDocIdA = lic.body.data.document.id;
    assert.match(
      lic.body.data.document.storageAddress,
      /^vault\/dr-maya-sen_[0-9a-f]{8}\/dr-maya-sen_license_\d{4}_[0-9a-f]{8}\.pdf$/,
    );

    const manifestPath = path.join(tmpRoot, 'vault', draftA.folderPreview, '_manifest.json');
    const manifest = JSON.parse(await fsPromises.readFile(manifestPath, 'utf8'));
    assert.deepEqual(Object.keys(manifest.documents).sort(), ['degree', 'govt_id', 'license', 'signature']);
  });

  it('submits verified-email application, seals PII with AES-256-GCM, and issues Temporary Login ID', async () => {
    const submit = await fetch(`${baseUrl}/register/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${draftA.onboardingToken}` },
      body: JSON.stringify(validSubmitPayload()),
    });
    assert.equal(submit.status, 201);
    const body = await submit.json();
    assert.equal(body.data.status, 'PROVISIONAL_PENDING_AUDIT');
    assert.equal(body.data.emailVerified, true);
    assert.equal(body.data.phoneVerified, false);
    assert.match(body.data.temporaryLoginId, /^PB-PROV-\d{6}$/);
    temporaryLoginIdA = body.data.temporaryLoginId;

    const profileRow = pool.state.profiles.find((p) => p.account_id === draftA.draftId);
    assert.match(profileRow.payout_upi_encrypted, /^v1:/);
    assert.equal(profileRow.payout_upi_encrypted.includes('mayasenprivate'), false);

    const addrRow = pool.state.addresses.find((a) => a.practitioner_id === draftA.draftId && a.address_kind === 'residential_kyc');
    assert.match(addrRow.line1_encrypted, /^v1:/);
    assert.equal(addrRow.line1_encrypted.includes('Secret Palm Residency'), false);
  });

  it('logs in via Temporary Login ID using email OTP, masks PII on /me, and revokes refresh token family on replay', async () => {
    kv.clearPrefix('pb:otp:cd:');
    const sendLogin = await fetch(`${baseUrl}/login/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: temporaryLoginIdA }),
    });
    assert.equal(sendLogin.status, 200);
    const loginOtp = (await sendLogin.json()).data.devOtp;

    const verifyLogin = await fetch(`${baseUrl}/login/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: temporaryLoginIdA, code: loginOtp }),
    });
    assert.equal(verifyLogin.status, 200);
    tokensA = (await verifyLogin.json()).data.tokens;

    const meRes = await fetch(`${baseUrl}/me`, {
      headers: { Authorization: `Bearer ${tokensA.accessToken}` },
    });
    assert.equal(meRes.status, 200);
    const me = (await meRes.json()).data;
    assert.equal(me.temporaryLoginId, temporaryLoginIdA);
    assert.equal(me.profile.maskedPayoutUpi.includes('mayasenprivate'), false);

    const refresh1 = await fetch(`${baseUrl}/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: tokensA.refreshToken }),
    });
    assert.equal(refresh1.status, 200);
    const rotatedTokens = (await refresh1.json()).data.tokens;

    const replay = await fetch(`${baseUrl}/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: tokensA.refreshToken }),
    });
    assert.equal(replay.status, 401);
    assert.equal((await replay.json()).error.code, 'SESSION_REVOKED');

    const siblingAfterReplay = await fetch(`${baseUrl}/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: rotatedTokens.refreshToken }),
    });
    assert.equal(siblingAfterReplay.status, 401);
    assert.equal((await siblingAfterReplay.json()).error.code, 'SESSION_REVOKED');
  });

  it('blocks cross-account document download with 404 (anti-IDOR) and blocks path traversal via safeJoin', async () => {
    const regB = await fetch(`${baseUrl}/register/personal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dr. Rohan Mehta',
        dob: '1989-08-20',
        gender: 'Male',
        state: 'Maharashtra',
        city: 'Mumbai',
        email: 'rohan.mehta@example.com',
      }),
    });
    assert.equal(regB.status, 201);
    const tokenB = (await regB.json()).data.onboardingToken;

    const idorAttempt = await fetch(`${baseUrl}/documents/${licenseDocIdA}/download`, {
      headers: { Authorization: `Bearer ${tokenB}` },
    });
    assert.equal(idorAttempt.status, 404);

    assert.throws(
      () => safeJoin(tmpRoot, '../outside-secret.txt'),
      (err) => err.code === 'PATH_TRAVERSAL_BLOCKED',
    );
  });

  it('supports DPDP withdrawal by removing the practitioner vault folder and revoking JWT', async () => {
    const folderPath = path.join(tmpRoot, 'vault', draftA.folderPreview);
    await fsPromises.access(folderPath);

    const del = await fetch(`${baseUrl}/application`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tokensA.accessToken}` },
    });
    assert.equal(del.status, 200);
    await assert.rejects(() => fsPromises.access(folderPath), { code: 'ENOENT' });

    const afterWithdraw = await fetch(`${baseUrl}/me`, {
      headers: { Authorization: `Bearer ${tokensA.accessToken}` },
    });
    assert.equal(afterWithdraw.status, 401);
    assert.equal((await afterWithdraw.json()).error.code, 'TOKEN_REVOKED');
  });
});
