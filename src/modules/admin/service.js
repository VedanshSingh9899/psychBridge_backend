// backend/src/modules/admin/service.js
// Hardened Admin Review & Verification Service (coordinator / clinical_reviewer / super_admin).
// Enforces 3-tier admin power separation (ops / mid / max) with audited decisions.

import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import env from '../../config/env.js';
import {
  resolveJwtSecret,
  sha256Hex,
  unsealField,
} from '../../utils/crypto.js';
import {
  buildPractitionerFolderName,
  sanitizeOriginalFilename,
} from '../../utils/fileSecurity.js';
import { incrWithWindow } from '../../utils/redisRateLimit.js';
import {
  DEFAULT_AT_HOME_SURCHARGE_INR,
  getTierMeta,
  normalizeProfessionalServiceModes,
  PRACTITIONER_TIER_SET,
  requiredDocumentsFor,
} from '../professionals/constants.js';
import { createRefreshTokenPair, revokeJti, revokeSessionJtis } from '../professionals/tokens.js';
import { httpError, normalizeEmail } from '../professionals/validators.js';

export const ADMIN_ROLES = new Set(['coordinator', 'clinical_reviewer', 'super_admin']);

export const ADMIN_ROLE_POWERS = Object.freeze({
  coordinator: Object.freeze({
    powerLevel: 'ops',
    label: 'Coordinator (Ops Power)',
    permissions: Object.freeze(['queue:read']),
  }),
  clinical_reviewer: Object.freeze({
    powerLevel: 'mid',
    label: 'Clinical Reviewer (Mid Power)',
    permissions: Object.freeze([
      'queue:read',
      'registrations:read',
      'bookings:read',
      'documents:read',
      'documents:review',
      'registrations:decide',
      'registrations:notify',
    ]),
  }),
  super_admin: Object.freeze({
    powerLevel: 'max',
    label: 'Super Admin (Max / All Powers)',
    permissions: Object.freeze([
      'queue:read',
      'registrations:read',
      'bookings:read',
      'documents:read',
      'documents:review',
      'registrations:decide',
      'registrations:notify',
      'registrations:suspend',
      'registrations:tier',
      'audit_logs:read',
    ]),
  }),
});

export function getAdminRoleMeta(role) {
  return ADMIN_ROLE_POWERS[role] || ADMIN_ROLE_POWERS.coordinator;
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Constant-time dummy bcrypt hash (10 rounds) used when an email is not found so login timing doesn't enumerate admins
const DUMMY_BCRYPT_HASH = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
const ADMIN_LOGIN_MAX_FAILS = 5;
const ADMIN_LOGIN_LOCK_SEC = 900; // 15 minutes

export const ADMIN_COOKIES = Object.freeze({
  ACCESS: 'pb_admin_access',
  REFRESH: 'pb_admin_refresh',
  CSRF: 'pb_admin_csrf',
});

export function signAdminAccessToken({ accountId, role, email }, config = env) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: accountId,
      role,
      email,
      scope: 'admin_session',
      jti,
    },
    resolveJwtSecret(config),
    { algorithm: 'HS256', expiresIn: config.JWT_EXPIRES_IN || '15m' },
  );
  return { token, jti };
}

function formatAdminDocRow(row) {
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

export function createAdminService({ pool, kv, storage, otpDelivery, config = env }) {
  async function writeAudit(db, { actorId, actorRole, action, targetType, targetId = null, reason = null, metadata = {}, meta = {} }) {
    await db.query(
      `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason, metadata, ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
      [actorId, actorRole, action, targetType, targetId, reason, JSON.stringify(metadata), meta.ipHash || null],
    );
  }

  async function createAdminAuthSession(db, { accountId, role, email, tokenFamilyId = null, meta = {} }) {
    const familyId = tokenFamilyId || crypto.randomUUID();
    const { token: accessToken, jti } = signAdminAccessToken({ accountId, role, email }, config);
    const refresh = createRefreshTokenPair(7);

    await db.query(
      `INSERT INTO auth_sessions (account_id, token_family_id, refresh_token_sha256, access_jti, ip_hash, user_agent, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [accountId, familyId, refresh.hash, jti, meta.ipHash || null, meta.userAgent || null, refresh.expiresAt],
    );

    return { accessToken, refreshToken: refresh.raw, accessJti: jti, expiresAt: refresh.expiresAt };
  }

  // --------------------------------------------------------------------------
  // 1. ADMIN AUTHENTICATION (bcrypt + brute-force lockout + rotated refresh)
  // --------------------------------------------------------------------------
  async function loginAdmin(body = {}, meta = {}) {
    const email = normalizeEmail(body?.email);
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!email || password.length < 8) {
      throw httpError(400, 'VALIDATION_ERROR', 'Valid admin email and password are required.');
    }

    const kvReady = Boolean(kv && kv.isOpen !== false);
    const emailHash = sha256Hex(email);
    const lockKey = `pb:admin:lock:${emailHash}`;
    const failKey = `pb:admin:fail:${emailHash}`;

    if (kvReady) {
      const locked = await kv.get(lockKey);
      if (locked) {
        throw httpError(429, 'ADMIN_LOGIN_LOCKED', 'Too many failed login attempts. Try again in 15 minutes.', {
          retryAfterSec: ADMIN_LOGIN_LOCK_SEC,
        });
      }
    }

    const res = await pool.query(
      `SELECT id, primary_role, email, password_hash, status, last_login_at
       FROM accounts
       WHERE email = $1 AND primary_role IN ('coordinator', 'clinical_reviewer', 'super_admin')
       LIMIT 1`,
      [email],
    );

    const acc = res.rows[0] || null;
    const hashToCheck = acc?.password_hash || DUMMY_BCRYPT_HASH;
    const passwordOk = await bcrypt.compare(password, hashToCheck);

    if (!acc || !acc.password_hash || !passwordOk) {
      if (kvReady) {
        const { count: fails } = await incrWithWindow(kv, failKey, ADMIN_LOGIN_LOCK_SEC);
        if (fails >= ADMIN_LOGIN_MAX_FAILS) {
          await kv.set(lockKey, '1', { EX: ADMIN_LOGIN_LOCK_SEC });
          await kv.del(failKey);
        }
      }
      await writeAudit(pool, {
        actorId: acc?.id || null,
        actorRole: acc?.primary_role || 'anonymous',
        action: 'ADMIN_LOGIN_FAILED',
        targetType: 'account',
        targetId: acc?.id || null,
        metadata: { emailHash },
        meta,
      }).catch(() => {});
      throw httpError(401, 'INVALID_CREDENTIALS', 'Invalid admin email or password.');
    }

    if (acc.status !== 'active') {
      throw httpError(403, 'ACCOUNT_INACTIVE', `Admin account is ${acc.status}.`);
    }

    if (kvReady) {
      await kv.del(failKey);
      await kv.del(lockKey);
    }

    await pool.query('UPDATE accounts SET last_login_at = now() WHERE id = $1', [acc.id]);
    const tokens = await createAdminAuthSession(pool, {
      accountId: acc.id,
      role: acc.primary_role,
      email: acc.email,
      meta,
    });

    await writeAudit(pool, {
      actorId: acc.id,
      actorRole: acc.primary_role,
      action: 'ADMIN_LOGIN_SUCCESS',
      targetType: 'account',
      targetId: acc.id,
      meta,
    });

    const roleMeta = getAdminRoleMeta(acc.primary_role);
    return {
      admin: {
        accountId: acc.id,
        email: acc.email,
        role: acc.primary_role,
        powerLevel: roleMeta.powerLevel,
        permissions: [...roleMeta.permissions],
        status: acc.status,
      },
      tokens,
    };
  }

  async function refreshAdminSession(rawRefreshToken, meta = {}) {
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
      if (!ADMIN_ROLES.has(sess.primary_role)) {
        throw httpError(403, 'FORBIDDEN', 'Account is not authorized for admin access.');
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
          actorRole: sess.primary_role,
          action: 'SECURITY_ADMIN_REFRESH_REUSE_DETECTED',
          targetType: 'auth_session',
          targetId: sess.id,
          meta,
        });
        await client.query('COMMIT');
        committed = true;
        await revokeSessionJtis(kv, revRes.rows, config);
        throw httpError(401, 'SESSION_REVOKED', 'Admin session revoked due to token reuse. Sign in again.');
      }

      if (new Date(sess.expires_at).getTime() <= Date.now() || sess.status !== 'active') {
        throw httpError(401, 'INVALID_REFRESH_TOKEN', 'Session expired or inactive.');
      }

      await client.query(
        `UPDATE auth_sessions SET revoked_at = now(), revoke_reason = 'rotated' WHERE id = $1`,
        [sess.id],
      );

      const tokens = await createAdminAuthSession(client, {
        accountId: sess.account_id,
        role: sess.primary_role,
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

  async function logoutAdminSession(actor, rawRefreshToken, { allDevices = false } = {}) {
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

  async function getAdminProfile(accountId) {
    const res = await pool.query(
      `SELECT id, email, primary_role, status, last_login_at, created_at
       FROM accounts
       WHERE id = $1 AND primary_role IN ('coordinator', 'clinical_reviewer', 'super_admin')`,
      [accountId],
    );
    if (res.rowCount === 0) throw httpError(404, 'ADMIN_NOT_FOUND', 'Admin account not found.');
    const r = res.rows[0];
    const roleMeta = getAdminRoleMeta(r.primary_role);
    return {
      accountId: r.id,
      email: r.email,
      role: r.primary_role,
      powerLevel: roleMeta.powerLevel,
      permissions: [...roleMeta.permissions],
      status: r.status,
      lastLoginAt: r.last_login_at,
      createdAt: r.created_at,
    };
  }

  // --------------------------------------------------------------------------
  // 2. LIST & INSPECT REGISTERED PRACTITIONERS + DOCUMENTS + OTP STATUS
  // --------------------------------------------------------------------------
  async function listRegistrations(query = {}) {
    const allowedStages = new Set([
      'draft',
      'submitted',
      'in_review',
      'onboarding_call',
      'verified',
      'changes_requested',
      'rejected',
      'expired_license',
    ]);
    const allowedGroups = new Set(['NMC', 'RCI', 'NCAHP_OR_ALLIED', 'STUDENT_SUPERVISED']);

    const stage = query.stage && allowedStages.has(String(query.stage)) ? String(query.stage) : null;
    const statutoryGroup =
      query.statutoryGroup && allowedGroups.has(String(query.statutoryGroup)) ? String(query.statutoryGroup) : null;
    const emailVerifiedFilter =
      query.emailVerified === 'true' ? true : query.emailVerified === 'false' ? false : null;
    const search = String(query.q || '').trim().slice(0, 100);
    const page = Math.max(1, Number.parseInt(String(query.page || '1'), 10) || 1);
    const limit = Math.min(100, Math.max(1, Number.parseInt(String(query.limit || '20'), 10) || 20));
    const offset = (page - 1) * limit;

    const where = ["a.primary_role = 'practitioner'"];
    const params = [];
    const pushParam = (val) => {
      params.push(val);
      return `$${params.length}`;
    };

    if (stage) {
      where.push(`p.verification_stage = ${pushParam(stage)}`);
    }
    if (statutoryGroup) {
      where.push(`c.statutory_group = ${pushParam(statutoryGroup)}`);
    }
    if (emailVerifiedFilter === true) {
      where.push('a.email_verified_at IS NOT NULL');
    } else if (emailVerifiedFilter === false) {
      where.push('a.email_verified_at IS NULL');
    }
    if (search) {
      const p = pushParam(`%${search}%`);
      where.push(
        `(p.full_legal_name ILIKE ${p} OR COALESCE(a.email::text, '') ILIKE ${p} OR COALESCE(a.phone_e164, '') ILIKE ${p} OR COALESCE(p.provisional_code, '') ILIKE ${p} OR COALESCE(p.application_code, '') ILIKE ${p} OR COALESCE(c.license_number, '') ILIKE ${p})`,
      );
    }

    const whereSql = where.join(' AND ');

    const [listRes, countRes, summaryRes] = await Promise.all([
      pool.query(
        `SELECT a.id, a.email, a.phone_e164, a.status AS account_status,
                a.email_verified_at, a.phone_verified_at, a.created_at,
                p.application_code, p.provisional_code, p.full_legal_name,
                p.base_state, p.base_city, p.category, p.practitioner_tier, p.service_modes,
                p.verification_stage, p.is_publicly_listed, p.submitted_at, p.verified_at,
                c.statutory_group, c.highest_qualification, c.license_number, c.psv_status,
                (
                  SELECT COUNT(*)::int FROM practitioner_documents d
                  WHERE d.practitioner_id = a.id AND d.deleted_at IS NULL AND d.processing_status = 'stored'
                ) AS stored_docs_count,
                (
                  SELECT COUNT(*)::int FROM practitioner_documents d
                  WHERE d.practitioner_id = a.id AND d.deleted_at IS NULL AND d.review_status = 'approved'
                ) AS approved_docs_count
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         LEFT JOIN practitioner_credentials c ON c.practitioner_id = a.id
         WHERE ${whereSql}
         ORDER BY COALESCE(p.submitted_at, a.created_at) DESC
         LIMIT ${pushParam(limit)} OFFSET ${pushParam(offset)}`,
        params,
      ),
      pool.query(
        `SELECT COUNT(*)::int AS total
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         LEFT JOIN practitioner_credentials c ON c.practitioner_id = a.id
         WHERE ${whereSql}`,
        params.slice(0, params.length - 2),
      ),
      pool.query(
        `SELECT
           COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE p.verification_stage IN ('submitted', 'in_review', 'onboarding_call'))::int AS pending_review,
           COUNT(*) FILTER (WHERE p.verification_stage = 'verified')::int AS verified,
           COUNT(*) FILTER (WHERE p.verification_stage = 'rejected')::int AS rejected,
           COUNT(*) FILTER (WHERE p.verification_stage = 'changes_requested')::int AS changes_requested,
           COUNT(*) FILTER (WHERE p.verification_stage = 'draft')::int AS draft,
           COUNT(*) FILTER (WHERE a.email_verified_at IS NOT NULL)::int AS email_verified_count
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.primary_role = 'practitioner'`,
      ),
    ]);

    const total = Number(countRes.rows[0]?.total || 0);
    const sum = summaryRes.rows[0] || {};

    return {
      items: listRes.rows.map((r) => ({
        accountId: r.id,
        fullLegalName: r.full_legal_name,
        email: r.email,
        phoneE164: r.phone_e164,
        accountStatus: r.account_status,
        emailVerified: Boolean(r.email_verified_at),
        emailVerifiedAt: r.email_verified_at,
        phoneVerified: Boolean(r.phone_verified_at),
        phoneVerifiedAt: r.phone_verified_at,
        applicationId: r.application_code,
        temporaryLoginId: r.provisional_code,
        category: r.category,
        practitionerTier: r.practitioner_tier || 'psychologist',
        tierLabel: getTierMeta(r.practitioner_tier || 'psychologist').label,
        isPremiumEligible: (r.practitioner_tier || 'psychologist') === 'psychologist_gold',
        serviceModes: normalizeProfessionalServiceModes({
          serviceModes: r.service_modes,
          tier: r.practitioner_tier || 'psychologist',
        }),
        statutoryGroup: r.statutory_group || null,
        highestQualification: r.highest_qualification || null,
        licenseNumber: r.license_number || null,
        psvStatus: r.psv_status || null,
        state: r.base_state,
        city: r.base_city,
        verificationStage: r.verification_stage,
        isPubliclyListed: Boolean(r.is_publicly_listed),
        storedDocsCount: Number(r.stored_docs_count || 0),
        approvedDocsCount: Number(r.approved_docs_count || 0),
        folderName: buildPractitionerFolderName(r.full_legal_name, r.id),
        submittedAt: r.submitted_at,
        verifiedAt: r.verified_at,
        createdAt: r.created_at,
      })),
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      },
      summary: {
        total: Number(sum.total || 0),
        pendingReview: Number(sum.pending_review || 0),
        verified: Number(sum.verified || 0),
        rejected: Number(sum.rejected || 0),
        changesRequested: Number(sum.changes_requested || 0),
        draft: Number(sum.draft || 0),
        emailVerifiedCount: Number(sum.email_verified_count || 0),
      },
    };
  }

  async function getRegistrationDetail(actor, accountId, meta = {}) {
    if (!UUID_RE.test(String(accountId || ''))) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }

    const res = await pool.query(
      `SELECT a.id, a.primary_role, a.email, a.phone_e164, a.status AS account_status,
              a.email_verified_at, a.phone_verified_at, a.last_login_at, a.created_at,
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
       WHERE a.id = $1 AND a.primary_role = 'practitioner'`,
      [accountId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }
    const r = res.rows[0];

    const [credRes, addrRes, docRes, consentRes, reviewRes, otpRes] = await Promise.all([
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
        `SELECT id, consent_type, policy_version, accepted, accepted_at
         FROM practitioner_consents
         WHERE practitioner_id = $1
         ORDER BY accepted_at DESC`,
        [accountId],
      ),
      pool.query(
        `SELECT id, reviewer_account_id, decision, applicant_feedback, internal_notes, created_at
         FROM verification_reviews
         WHERE practitioner_id = $1
         ORDER BY created_at DESC
         LIMIT 30`,
        [accountId],
      ),
      pool.query(
        `SELECT id, channel, purpose, target_masked, attempts, max_attempts, status,
                delivery_mode, delivery_provider, expires_at, verified_at, created_at
         FROM otp_verifications
         WHERE account_id = $1
         ORDER BY created_at DESC
         LIMIT 15`,
        [accountId],
      ),
    ]);

    const cred = credRes.rows[0] || null;
    const addresses = {};
    for (const a of addrRes.rows) {
      addresses[a.address_kind] = {
        practiceSetting: a.practice_setting,
        clinicName: a.clinic_name,
        line1: a.line1_encrypted ? unsealField(a.line1_encrypted, config) : null,
        line2: a.line2_encrypted ? unsealField(a.line2_encrypted, config) : null,
        city: a.city,
        state: a.state,
        pincode: a.pincode,
        isPublic: Boolean(a.is_public),
      };
    }

    const documents = docRes.rows.map(formatAdminDocRow);
    const reqDocs = cred?.statutory_group
      ? requiredDocumentsFor(cred.statutory_group)
      : ['govt_id', 'degree', 'signature'];
    const storedKinds = new Set(documents.filter((d) => d.processingStatus === 'stored').map((d) => d.kind));
    const missingRequiredDocs = reqDocs.filter((k) => !storedKinds.has(k));
    const rejectedDocs = documents.filter((d) => d.reviewStatus === 'rejected').map((d) => d.kind);

    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'ADMIN_VIEWED_REGISTRATION_DETAIL',
      targetType: 'practitioner_profile',
      targetId: accountId,
      meta,
    });

    return {
      accountId: r.id,
      accountStatus: r.account_status,
      applicationId: r.application_code,
      temporaryLoginId: r.provisional_code,
      verificationStage: r.verification_stage,
      isPubliclyListed: Boolean(r.is_publicly_listed),
      folderName: buildPractitionerFolderName(r.full_legal_name, r.id),
      contact: {
        email: r.email,
        phoneE164: r.phone_e164,
        emailVerified: Boolean(r.email_verified_at),
        emailVerifiedAt: r.email_verified_at,
        phoneVerified: Boolean(r.phone_verified_at),
        phoneVerifiedAt: r.phone_verified_at,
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
        serviceModes: normalizeProfessionalServiceModes({
          serviceModes: r.service_modes,
          consultationMode: r.consultation_mode,
          tier: r.practitioner_tier || 'psychologist',
        }),
        atHomeSurchargeInr: r.at_home_surcharge_inr ?? DEFAULT_AT_HOME_SURCHARGE_INR,
        sessionFeeInr: r.session_fee_inr,
        optInTalkNow: r.opt_in_talk_now,
        shortBio: r.short_bio,
        payoutUpi: r.payout_upi_encrypted ? unsealField(r.payout_upi_encrypted, config) : null,
        submittedAt: r.submitted_at,
        verifiedAt: r.verified_at,
        createdAt: r.created_at,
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
      documents,
      missingRequiredDocs,
      rejectedDocs,
      consents: consentRes.rows,
      reviews: reviewRes.rows,
      otpHistory: otpRes.rows.map((o) => ({
        id: o.id,
        channel: o.channel,
        purpose: o.purpose,
        maskedTarget: o.target_masked,
        attempts: o.attempts,
        maxAttempts: o.max_attempts,
        status: o.status,
        deliveryMode: o.delivery_mode,
        deliveryProvider: o.delivery_provider,
        expiresAt: o.expires_at,
        verifiedAt: o.verified_at,
        createdAt: o.created_at,
      })),
      canApprove:
        Boolean(r.email_verified_at) &&
        r.verification_stage !== 'draft' &&
        missingRequiredDocs.length === 0 &&
        rejectedDocs.length === 0,
    };
  }

  // --------------------------------------------------------------------------
  // 3. SECURE DOCUMENT ACCESS & PER-DOCUMENT REVIEW
  // --------------------------------------------------------------------------
  async function downloadDocument(actor, docId, meta = {}) {
    if (!UUID_RE.test(String(docId || ''))) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const res = await pool.query(
      `SELECT id, practitioner_id, doc_kind, storage_object_key, original_filename, mime_type, processing_status
       FROM practitioner_documents
       WHERE id = $1 AND deleted_at IS NULL`,
      [docId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const doc = res.rows[0];
    if (doc.processing_status !== 'stored') {
      throw httpError(409, 'DOCUMENT_NOT_READY', `Document status is "${doc.processing_status}" and cannot be accessed yet.`);
    }

    const { stream, sizeBytes } = await storage.getReadStream(doc.storage_object_key);
    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'ADMIN_DOCUMENT_DOWNLOADED',
      targetType: 'practitioner_document',
      targetId: doc.id,
      metadata: { docKind: doc.doc_kind, practitionerId: doc.practitioner_id },
      meta,
    });

    return {
      stream,
      sizeBytes,
      mimeType: doc.mime_type,
      downloadFilename: sanitizeOriginalFilename(doc.original_filename),
    };
  }

  async function reviewDocument(actor, docId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(docId || ''))) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const status = String(body?.status || '').trim().toLowerCase();
    if (status !== 'approved' && status !== 'rejected') {
      throw httpError(400, 'VALIDATION_ERROR', 'Document review status must be "approved" or "rejected".');
    }
    const rawNote = body?.rejectionNote ?? body?.note;
    const rejectionNote = rawNote ? String(rawNote).trim().slice(0, 250) : null;
    if (status === 'rejected' && (!rejectionNote || rejectionNote.length < 3)) {
      throw httpError(400, 'REASON_REQUIRED', 'Provide a brief rejectionNote (at least 3 characters) when rejecting a document.');
    }

    const existingDocRes = await pool.query(
      `SELECT id, practitioner_id, doc_kind, storage_object_key, original_filename, mime_type, processing_status
       FROM practitioner_documents
       WHERE id = $1 AND deleted_at IS NULL`,
      [docId],
    );
    if (existingDocRes.rowCount === 0) {
      throw httpError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }
    const existingDoc = existingDocRes.rows[0];
    if (status === 'approved' && existingDoc.processing_status !== 'stored') {
      throw httpError(
        409,
        'DOCUMENT_NOT_READY',
        `Cannot approve document while processing status is "${existingDoc.processing_status}".`,
      );
    }

    const res = await pool.query(
      `UPDATE practitioner_documents
       SET review_status = $2,
           rejection_note = $3
       WHERE id = $1 AND deleted_at IS NULL
         AND ($2 <> 'approved' OR processing_status = 'stored')
       RETURNING id, practitioner_id, doc_kind, original_filename, review_status, rejection_note`,
      [docId, status, status === 'rejected' ? rejectionNote : null],
    );
    if (res.rowCount === 0) {
      throw httpError(
        status === 'approved' ? 409 : 404,
        status === 'approved' ? 'DOCUMENT_NOT_READY' : 'DOCUMENT_NOT_FOUND',
        status === 'approved'
          ? 'Document is no longer stored and cannot be approved.'
          : 'Document not found.',
      );
    }
    const doc = res.rows[0];

    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'ADMIN_DOCUMENT_REVIEWED',
      targetType: 'practitioner_document',
      targetId: doc.id,
      reason: rejectionNote,
      metadata: { practitionerId: doc.practitioner_id, docKind: doc.doc_kind, reviewStatus: status },
      meta,
    });

    let emailSent = false;
    if (typeof otpDelivery?.sendDocumentReviewEmail === 'function') {
      try {
        const contactRes = await pool.query(
          `SELECT a.email, p.full_legal_name, p.application_code
           FROM accounts a
           JOIN practitioner_profiles p ON p.account_id = a.id
           WHERE a.id = $1`,
          [doc.practitioner_id],
        );
        const applicant = contactRes.rows[0];
        if (applicant?.email) {
          const mailRes = await otpDelivery.sendDocumentReviewEmail({
            email: applicant.email,
            fullLegalName: applicant.full_legal_name,
            applicationCode: applicant.application_code,
            docKind: doc.doc_kind,
            originalFilename: doc.original_filename,
            status,
            rejectionNote: doc.rejection_note,
          });
          emailSent = Boolean(mailRes?.delivered);
        }
      } catch {
        // Best-effort notification: DB review status stays persisted even on transient SMTP error
      }
    }

    return {
      id: doc.id,
      practitionerId: doc.practitioner_id,
      kind: doc.doc_kind,
      reviewStatus: doc.review_status,
      rejectionNote: doc.rejection_note,
      emailSent,
    };
  }

  async function approveAllDocuments(actor, accountId, meta = {}) {
    if (!UUID_RE.test(String(accountId || ''))) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }

    const client = await pool.connect();
    let applicant;
    let docs = [];
    let approvedKinds = [];
    try {
      await client.query('BEGIN');
      const accRes = await client.query(
        `SELECT a.id, a.email, p.full_legal_name, p.application_code
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         FOR UPDATE OF a, p`,
        [accountId],
      );
      if (accRes.rowCount === 0) {
        throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
      }
      applicant = accRes.rows[0];

      const pendingRes = await client.query(
        `SELECT id, doc_kind, original_filename
         FROM practitioner_documents
         WHERE practitioner_id = $1 AND deleted_at IS NULL AND processing_status = 'stored' AND review_status <> 'approved'
         FOR UPDATE`,
        [accountId],
      );
      docs = pendingRes.rows;

      if (docs.length > 0) {
        await client.query(
          `UPDATE practitioner_documents
           SET review_status = 'approved', rejection_note = NULL
           WHERE practitioner_id = $1 AND deleted_at IS NULL AND processing_status = 'stored' AND review_status <> 'approved'`,
          [accountId],
        );
      }

      approvedKinds = docs.map((d) => d.doc_kind);
      await writeAudit(client, {
        actorId: actor.accountId,
        actorRole: actor.role,
        action: 'ADMIN_ALL_DOCUMENTS_APPROVED',
        targetType: 'practitioner_profile',
        targetId: accountId,
        metadata: { count: docs.length, kinds: approvedKinds },
        meta,
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    let emailsSentCount = 0;
    if (applicant.email && typeof otpDelivery?.sendDocumentReviewEmail === 'function') {
      for (const doc of docs) {
        try {
          const mailRes = await otpDelivery.sendDocumentReviewEmail({
            email: applicant.email,
            fullLegalName: applicant.full_legal_name,
            applicationCode: applicant.application_code,
            docKind: doc.doc_kind,
            originalFilename: doc.original_filename,
            status: 'approved',
          });
          if (mailRes?.delivered) emailsSentCount++;
        } catch {
          // Best-effort notification per document
        }
      }
    }

    return {
      accountId,
      approvedCount: docs.length,
      approvedKinds,
      emailSent: emailsSentCount > 0,
    };
  }

  // --------------------------------------------------------------------------
  // 4. ACCEPT / DECLINE / REQUEST CHANGES / MARK IN REVIEW
  // --------------------------------------------------------------------------
  async function decideRegistration(actor, accountId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(accountId || ''))) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }

    const rawDecision = String(body?.decision || '').trim().toLowerCase();
    const decisionMap = {
      approve: 'approved',
      approved: 'approved',
      accept: 'approved',
      decline: 'rejected',
      declined: 'rejected',
      reject: 'rejected',
      rejected: 'rejected',
      request_changes: 'changes_requested',
      changes_requested: 'changes_requested',
      in_review: 'in_review',
      under_review: 'in_review',
      schedule_call: 'call_scheduled',
      call_scheduled: 'call_scheduled',
      onboarding_call: 'call_scheduled',
      suspend: 'suspended',
      suspended: 'suspended',
    };
    const decision = decisionMap[rawDecision];
    if (!decision) {
      throw httpError(
        400,
        'INVALID_DECISION',
        'decision must be one of: approve, decline, request_changes, in_review, call_scheduled, suspend.',
      );
    }

    if (decision === 'suspended' && actor.role !== 'super_admin') {
      throw httpError(
        403,
        'INSUFFICIENT_ADMIN_ROLE',
        'Only super_admin can suspend practitioner accounts.',
      );
    }

    const applicantFeedback = String(body?.applicantFeedback ?? body?.reason ?? '').trim().slice(0, 1000) || null;
    const internalNotes = String(body?.internalNotes ?? '').trim().slice(0, 1000) || null;

    if (
      ['rejected', 'changes_requested', 'call_scheduled', 'suspended'].includes(decision) &&
      (!applicantFeedback || applicantFeedback.length < 5)
    ) {
      throw httpError(
        400,
        'REASON_REQUIRED',
        'Provide applicantFeedback / reason (at least 5 characters) for decline, changes_requested, call_scheduled, or suspend.',
      );
    }

    const client = await pool.connect();
    let emailNotice = null;
    let responsePayload = null;
    let revokedSessionRows = [];
    let committed = false;

    try {
      await client.query('BEGIN');

      const accRes = await client.query(
        `SELECT a.id, a.email, a.status, a.email_verified_at, a.phone_verified_at,
                p.application_code, p.provisional_code, p.full_legal_name, p.verification_stage,
                c.statutory_group
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         LEFT JOIN practitioner_credentials c ON c.practitioner_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         FOR UPDATE OF a, p`,
        [accountId],
      );
      if (accRes.rowCount === 0) {
        throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
      }
      const acc = accRes.rows[0];

      if (decision === 'approved') {
        if (!acc.email_verified_at) {
          throw httpError(
            400,
            'EMAIL_NOT_VERIFIED',
            'Cannot accept this registration until the user verifies their email address.',
          );
        }
        if (acc.verification_stage === 'draft') {
          throw httpError(
            400,
            'APPLICATION_NOT_SUBMITTED',
            'Cannot accept an unsubmitted draft. The applicant must complete and submit registration first.',
          );
        }

        const docsRes = await client.query(
          `SELECT id, doc_kind, processing_status, review_status
           FROM practitioner_documents
           WHERE practitioner_id = $1 AND deleted_at IS NULL AND processing_status <> 'rejected_invalid_file'`,
          [accountId],
        );
        const docByKind = new Map(docsRes.rows.map((d) => [d.doc_kind, d]));
        const reqDocs = requiredDocumentsFor(acc.statutory_group || 'NCAHP_OR_ALLIED');
        const missingDocuments = reqDocs.filter((k) => docByKind.get(k)?.processing_status !== 'stored');
        const rejectedDocuments = docsRes.rows.filter((d) => d.review_status === 'rejected').map((d) => d.doc_kind);

        if (missingDocuments.length > 0 || rejectedDocuments.length > 0) {
          throw httpError(
            400,
            'DOCUMENTS_INCOMPLETE',
            'All required KYC documents must be stored and without unresolved rejections before accepting.',
            { missingDocuments, rejectedDocuments },
          );
        }

        await client.query(
          `UPDATE accounts SET status = 'active' WHERE id = $1`,
          [accountId],
        );
        await client.query(
          `UPDATE practitioner_profiles
           SET verification_stage = 'verified',
               is_publicly_listed = TRUE,
               verified_at = now()
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(
          `UPDATE practitioner_credentials
           SET psv_status = 'matched', psv_checked_at = now()
           WHERE practitioner_id = $1`,
          [accountId],
        );
        await client.query(
          `UPDATE practitioner_documents
           SET review_status = 'approved'
           WHERE practitioner_id = $1 AND deleted_at IS NULL AND processing_status = 'stored' AND review_status = 'pending'`,
          [accountId],
        );
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'approved', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_APPROVED',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: applicantFeedback,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'approved',
          accountStatus: 'active',
          verificationStage: 'verified',
          isPubliclyListed: true,
        };
      } else if (decision === 'rejected') {
        await client.query(
          `UPDATE practitioner_profiles
           SET verification_stage = 'rejected',
               is_publicly_listed = FALSE,
               availability_mode = 'offline'
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(
          `UPDATE accounts SET status = 'suspended' WHERE id = $1`,
          [accountId],
        );
        const revRes = await client.query(
          `UPDATE auth_sessions
           SET revoked_at = now(), revoke_reason = 'registration_rejected'
           WHERE account_id = $1 AND revoked_at IS NULL
           RETURNING access_jti`,
          [accountId],
        );
        revokedSessionRows = revRes.rows || [];
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'rejected', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_REJECTED',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: applicantFeedback,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'rejected',
          accountStatus: 'suspended',
          verificationStage: 'rejected',
          isPubliclyListed: false,
        };
      } else if (decision === 'changes_requested') {
        await client.query(
          `UPDATE practitioner_profiles
           SET verification_stage = 'changes_requested',
               is_publicly_listed = FALSE
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'changes_requested', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_CHANGES_REQUESTED',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: applicantFeedback,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'changes_requested',
          accountStatus: acc.status,
          verificationStage: 'changes_requested',
          isPubliclyListed: false,
        };
      } else if (decision === 'call_scheduled') {
        await client.query(
          `UPDATE practitioner_profiles
           SET verification_stage = 'onboarding_call'
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'call_scheduled', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_CALL_SCHEDULED',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: applicantFeedback,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'call_scheduled',
          accountStatus: acc.status,
          verificationStage: 'onboarding_call',
          isPubliclyListed: false,
        };
      } else if (decision === 'suspended') {
        await client.query(
          `UPDATE practitioner_profiles
           SET is_publicly_listed = FALSE, availability_mode = 'offline'
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(`UPDATE accounts SET status = 'suspended' WHERE id = $1`, [accountId]);
        const revRes = await client.query(
          `UPDATE auth_sessions
           SET revoked_at = now(), revoke_reason = 'account_suspended'
           WHERE account_id = $1 AND revoked_at IS NULL
           RETURNING access_jti`,
          [accountId],
        );
        revokedSessionRows = revRes.rows || [];
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'suspended', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_SUSPENDED',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: applicantFeedback,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'suspended',
          accountStatus: 'suspended',
          verificationStage: acc.verification_stage,
          isPubliclyListed: false,
        };
      } else {
        await client.query(
          `UPDATE practitioner_profiles
           SET verification_stage = 'in_review'
           WHERE account_id = $1`,
          [accountId],
        );
        await client.query(
          `INSERT INTO verification_reviews (practitioner_id, reviewer_account_id, decision, applicant_feedback, internal_notes)
           VALUES ($1, $2, 'in_review', $3, $4)`,
          [accountId, actor.accountId, applicantFeedback, internalNotes],
        );
        await writeAudit(client, {
          actorId: actor.accountId,
          actorRole: actor.role,
          action: 'ADMIN_REGISTRATION_IN_REVIEW',
          targetType: 'practitioner_profile',
          targetId: accountId,
          reason: internalNotes,
          metadata: { applicationCode: acc.application_code },
          meta,
        });

        responsePayload = {
          accountId,
          decision: 'in_review',
          accountStatus: acc.status,
          verificationStage: 'in_review',
          isPubliclyListed: false,
        };
      }

      await client.query('COMMIT');
      committed = true;

      if (acc.email && ['approved', 'rejected', 'changes_requested', 'in_review', 'call_scheduled', 'suspended'].includes(decision)) {
        emailNotice = {
          email: acc.email,
          fullLegalName: acc.full_legal_name,
          applicationCode: acc.application_code,
          decision,
          feedback: applicantFeedback,
        };
      }
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }

    // Best-effort immediate JTI blacklist AFTER DB commit so transient Redis outage never rolls back or masks committed decision
    if (revokedSessionRows.length > 0) {
      await revokeSessionJtis(kv, revokedSessionRows, config).catch(() => {});
    }

    let emailSent = false;
    if (emailNotice && typeof otpDelivery?.sendDecisionEmail === 'function') {
      try {
        const mailRes = await otpDelivery.sendDecisionEmail(emailNotice);
        emailSent = Boolean(mailRes?.delivered);
      } catch {
        // Best-effort email notification
      }
    }
    responsePayload.emailSent = emailSent;

    return responsePayload;
  }

  // --------------------------------------------------------------------------
  // 4B. ASSIGN / UPDATE PRACTITIONER TIER (Psychologist vs Psychologist Gold / Premium)
  // --------------------------------------------------------------------------
  async function updatePractitionerTier(actor, accountId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(accountId || ''))) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }

    const tier = String(body?.practitionerTier ?? body?.tier ?? '').trim().toLowerCase();
    if (!PRACTITIONER_TIER_SET.has(tier)) {
      throw httpError(400, 'VALIDATION_ERROR', 'practitionerTier must be "psychologist" or "psychologist_gold".');
    }

    const client = await pool.connect();
    let nextModes;
    let nextSurcharge;
    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT a.id, p.practitioner_tier, p.service_modes, p.consultation_mode,
                p.at_home_surcharge_inr, p.is_student_intern, p.category
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         FOR UPDATE OF a, p`,
        [accountId],
      );
      if (res.rowCount === 0) {
        throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
      }
      const curr = res.rows[0];
      const isPeerOrIntern =
        Boolean(curr.is_student_intern) ||
        String(curr.category || '').toLowerCase().includes('peer listener');
      if (tier === 'psychologist_gold' && isPeerOrIntern) {
        throw httpError(
          400,
          'VALIDATION_ERROR',
          'Supervised peer listeners and student interns cannot be assigned Psychologist Gold / Premium tier.',
        );
      }
      const currentModes = normalizeProfessionalServiceModes({
        serviceModes: curr.service_modes,
        consultationMode: curr.consultation_mode,
        tier,
      });

      const nextModesSet = new Set(currentModes);
      if (tier === 'psychologist_gold') {
        if (body.enableAtHome !== false) {
          nextModesSet.add('at_home');
        }
      } else {
        nextModesSet.delete('at_home');
      }
      nextModes = normalizeProfessionalServiceModes({
        serviceModes: [...nextModesSet],
        tier,
      });

      nextSurcharge = curr.at_home_surcharge_inr ?? DEFAULT_AT_HOME_SURCHARGE_INR;
      if (body.atHomeSurchargeInr !== undefined && body.atHomeSurchargeInr !== null && body.atHomeSurchargeInr !== '') {
        const parsed = Number.parseInt(String(body.atHomeSurchargeInr), 10);
        if (Number.isNaN(parsed) || parsed < 0 || parsed > 15000) {
          throw httpError(400, 'VALIDATION_ERROR', 'atHomeSurchargeInr must be between 0 and 15000.');
        }
        nextSurcharge = parsed;
      }

      await client.query(
        `UPDATE practitioner_profiles
         SET practitioner_tier = $2,
             service_modes = $3,
             at_home_surcharge_inr = $4
         WHERE account_id = $1`,
        [accountId, tier, nextModes, nextSurcharge],
      );

      await writeAudit(client, {
        actorId: actor.accountId,
        actorRole: actor.role,
        action: 'ADMIN_PRACTITIONER_TIER_UPDATED',
        targetType: 'practitioner_profile',
        targetId: accountId,
        reason: body?.note ? String(body.note).trim().slice(0, 250) : null,
        metadata: {
          previousTier: curr.practitioner_tier || 'psychologist',
          practitionerTier: tier,
          serviceModes: nextModes,
          atHomeSurchargeInr: nextSurcharge,
        },
        meta,
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    return {
      accountId,
      practitionerTier: tier,
      tierLabel: getTierMeta(tier).label,
      isPremiumEligible: tier === 'psychologist_gold',
      serviceModes: nextModes,
      atHomeSurchargeInr: nextSurcharge,
    };
  }

  // --------------------------------------------------------------------------
  // 5. DIRECT ADMIN EMAIL TO PRACTITIONER
  // --------------------------------------------------------------------------
  async function notifyPractitioner(actor, accountId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(accountId || ''))) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }
    const subject = String(body?.subject || '')
      .replace(/[\r\n\x00-\x1f\x7f]+/g, ' ')
      .trim()
      .slice(0, 140);
    const message = String(body?.message || '').trim().slice(0, 2000);
    if (subject.length < 3 || message.length < 5) {
      throw httpError(400, 'VALIDATION_ERROR', 'Subject (min 3 chars) and message (min 5 chars) are required.');
    }

    const res = await pool.query(
      `SELECT a.email, p.full_legal_name, p.application_code
       FROM accounts a
       JOIN practitioner_profiles p ON p.account_id = a.id
       WHERE a.id = $1 AND a.primary_role = 'practitioner'`,
      [accountId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'REGISTRATION_NOT_FOUND', 'Registration record not found.');
    }
    const acc = res.rows[0];
    if (!acc.email) {
      throw httpError(400, 'CONTACT_NOT_PROVIDED', 'Applicant does not have a registered email address.');
    }

    const mailRes =
      typeof otpDelivery?.sendCustomAdminEmail === 'function'
        ? await otpDelivery.sendCustomAdminEmail({
            email: acc.email,
            fullLegalName: acc.full_legal_name,
            applicationCode: acc.application_code,
            subject,
            message,
          })
        : { delivered: false, mode: 'skipped' };

    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'ADMIN_CUSTOM_EMAIL_SENT',
      targetType: 'practitioner_profile',
      targetId: accountId,
      reason: subject,
      metadata: { applicationCode: acc.application_code, deliveryMode: mailRes?.mode || 'skipped' },
      meta,
    });

    return {
      sent: Boolean(mailRes?.delivered),
      deliveryMode: mailRes?.mode || 'skipped',
      email: acc.email,
    };
  }

  // --------------------------------------------------------------------------
  // 6. TALK NOW QUEUE SNAPSHOT & AUDIT TRAIL
  // --------------------------------------------------------------------------
  async function getLiveQueue() {
    const [casesRes, listenersRes, pracRes] = await Promise.all([
      pool.query(
        `SELECT id, seeker_alias, lang, risk_level, status, created_at
         FROM support_cases
         WHERE status IN ('queued', 'in_session', 'stuck')
         ORDER BY created_at ASC
         LIMIT 50`,
      ),
      pool.query(
        `SELECT display_alias
         FROM listener_profiles
         WHERE is_approved = TRUE AND availability_mode = 'available'
         ORDER BY updated_at DESC
         LIMIT 50`,
      ),
      pool.query(
        `SELECT COALESCE(public_alias, full_legal_name) AS display_name
         FROM practitioner_profiles
         WHERE verification_stage = 'verified' AND availability_mode = 'available'
         ORDER BY updated_at DESC
         LIMIT 50`,
      ),
    ]);

    return {
      queue_len: casesRes.rows.filter((c) => c.status === 'queued').length,
      cases: casesRes.rows.map((c) => ({
        id: c.id,
        nickname: c.seeker_alias,
        lang: c.lang,
        risk: c.risk_level,
        status: c.status,
        created_at: c.created_at,
      })),
      online_listeners: listenersRes.rows.map((l) => l.display_alias),
      online_practitioners: pracRes.rows.map((p) => p.display_name),
    };
  }

  async function dismissQueueCase(actor, caseId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(caseId || ''))) {
      throw httpError(404, 'QUEUE_CASE_NOT_FOUND', 'Queue case not found.');
    }
    const reason =
      String(body?.reason || '').trim().slice(0, 240) || 'Dismissed stale or abandoned queue request by admin';

    const updated = await pool.query(
      `UPDATE support_cases
       SET status = 'closed', updated_at = NOW()
       WHERE id = $1 AND status IN ('queued', 'stuck')
       RETURNING id, seeker_alias, status`,
      [caseId],
    );
    if (updated.rowCount === 0) {
      throw httpError(404, 'QUEUE_CASE_NOT_FOUND', 'Active queued case not found or already closed.');
    }

    const row = updated.rows[0];
    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'ADMIN_QUEUE_CASE_DISMISSED',
      targetType: 'support_case',
      targetId: row.id,
      reason,
      metadata: { seekerAlias: row.seeker_alias },
      meta,
    });

    return {
      caseId: row.id,
      seekerAlias: row.seeker_alias,
      status: row.status,
    };
  }

  async function clearStaleQueueCases(actor, body = {}, meta = {}) {
    const parsedMin = Number.parseInt(String(body?.olderThanMinutes ?? '60'), 10);
    const olderThanMinutes = Number.isNaN(parsedMin) ? 60 : Math.min(10080, Math.max(15, parsedMin));
    const reason =
      String(body?.reason || '').trim().slice(0, 240) ||
      `Cleared stale queue entries waiting more than ${olderThanMinutes} minutes`;

    const updated = await pool.query(
      `UPDATE support_cases
       SET status = 'closed', updated_at = NOW()
       WHERE status IN ('queued', 'stuck')
         AND created_at < NOW() - ($1::int * INTERVAL '1 minute')
       RETURNING id, seeker_alias`,
      [olderThanMinutes],
    );

    const dismissedIds = updated.rows.map((r) => r.id);
    if (dismissedIds.length > 0) {
      await writeAudit(pool, {
        actorId: actor.accountId,
        actorRole: actor.role,
        action: 'ADMIN_STALE_QUEUE_CLEARED',
        targetType: 'support_case',
        targetId: dismissedIds[0],
        reason,
        metadata: {
          olderThanMinutes,
          dismissedCount: dismissedIds.length,
          dismissedCaseIds: dismissedIds.slice(0, 25),
        },
        meta,
      });
    }

    return {
      dismissedCount: dismissedIds.length,
      olderThanMinutes,
    };
  }

  async function listBookings(query = {}) {
    const allowedStatuses = new Set([
      'pending_payment',
      'requested',
      'confirmed',
      'in_progress',
      'completed',
      'cancelled',
      'cancelled_by_seeker',
      'cancelled_by_practitioner',
      'expired',
      'no_show',
    ]);
    const allowedModes = new Set(['online', 'offline', 'at_home']);
    const status = query.status && allowedStatuses.has(String(query.status)) ? String(query.status) : null;
    const serviceMode =
      query.serviceMode && allowedModes.has(String(query.serviceMode)) ? String(query.serviceMode) : null;
    const search = String(query.q || '').trim().slice(0, 100);
    const limit = Math.min(100, Math.max(1, Number.parseInt(String(query.limit || '40'), 10) || 40));

    const where = [];
    const params = [];
    const pushParam = (val) => {
      params.push(val);
      return `$${params.length}`;
    };

    if (status === 'cancelled') {
      where.push(`b.status IN ('cancelled_by_seeker', 'cancelled_by_practitioner')`);
    } else if (status) {
      where.push(`b.status = ${pushParam(status)}`);
    }
    if (serviceMode) where.push(`b.service_mode = ${pushParam(serviceMode)}`);
    if (search) {
      const p = pushParam(`%${search}%`);
      where.push(
        `(COALESCE(p.public_alias, p.full_legal_name, '') ILIKE ${p} OR COALESCE(sp.display_alias, '') ILIKE ${p} OR b.id::text ILIKE ${p})`,
      );
    }

    const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const [listRes, summaryRes] = await Promise.all([
      pool.query(
        `SELECT b.id, b.practitioner_id, b.seeker_account_id,
                b.service_mode, b.practitioner_tier,
                b.scheduled_start_at, b.scheduled_end_at,
                b.base_fee_inr, b.service_premium_inr, b.fee_inr,
                b.status, b.payment_status, b.created_at,
                COALESCE(p.public_alias, p.full_legal_name) AS practitioner_name,
                p.category AS practitioner_category,
                COALESCE(sp.display_alias, 'Client') AS seeker_alias
         FROM consultation_bookings b
         JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
         LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
         ${whereSql}
         ORDER BY b.created_at DESC
         LIMIT ${pushParam(limit)}`,
        params,
      ),
      pool.query(
        `SELECT
           COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE status = 'confirmed')::int AS confirmed,
           COUNT(*) FILTER (WHERE status IN ('pending_payment', 'requested'))::int AS pending_payment,
           COUNT(*) FILTER (WHERE status = 'in_progress')::int AS in_progress,
           COUNT(*) FILTER (WHERE status = 'completed')::int AS completed,
           COUNT(*) FILTER (WHERE status IN ('cancelled_by_seeker', 'cancelled_by_practitioner', 'expired', 'no_show'))::int AS cancelled,
           COALESCE(SUM(fee_inr) FILTER (WHERE payment_status = 'paid'), 0)::int AS paid_volume_inr
         FROM consultation_bookings`,
      ),
    ]);

    const sum = summaryRes.rows[0] || {};
    return {
      items: listRes.rows.map((r) => ({
        id: r.id,
        practitionerId: r.practitioner_id,
        practitionerName: r.practitioner_name,
        practitionerCategory: r.practitioner_category || null,
        practitionerTier: r.practitioner_tier || 'psychologist',
        tierLabel: getTierMeta(r.practitioner_tier || 'psychologist').label,
        seekerAlias: r.seeker_alias || 'Client',
        serviceMode: r.service_mode,
        scheduledStartAt: r.scheduled_start_at,
        scheduledEndAt: r.scheduled_end_at,
        baseFeeInr: Number(r.base_fee_inr || 0),
        servicePremiumInr: Number(r.service_premium_inr || 0),
        totalFeeInr: Number(r.fee_inr || 0),
        status: r.status,
        paymentStatus: r.payment_status,
        createdAt: r.created_at,
      })),
      summary: {
        total: Number(sum.total || 0),
        confirmed: Number(sum.confirmed || 0),
        pendingPayment: Number(sum.pending_payment || 0),
        inProgress: Number(sum.in_progress || 0),
        completed: Number(sum.completed || 0),
        cancelled: Number(sum.cancelled || 0),
        paidVolumeInr: Number(sum.paid_volume_inr || 0),
      },
    };
  }

  async function listAuditLogs(query = {}) {
    const limit = Math.min(100, Math.max(1, Number.parseInt(String(query.limit || '40'), 10) || 40));
    const res = await pool.query(
      `SELECT e.id, e.actor_account_id, e.actor_role, e.action, e.target_type, e.target_id,
              e.reason, e.metadata, e.created_at, a.email AS actor_email
       FROM audit_events e
       LEFT JOIN accounts a ON a.id = e.actor_account_id
       ORDER BY e.created_at DESC
       LIMIT $1`,
      [limit],
    );
    return { items: res.rows };
  }

  return {
    loginAdmin,
    refreshAdminSession,
    logoutAdminSession,
    getAdminProfile,
    listRegistrations,
    getRegistrationDetail,
    downloadDocument,
    reviewDocument,
    approveAllDocuments,
    decideRegistration,
    updatePractitionerTier,
    notifyPractitioner,
    getLiveQueue,
    dismissQueueCase,
    clearStaleQueueCases,
    listBookings,
    listAuditLogs,
  };
}
