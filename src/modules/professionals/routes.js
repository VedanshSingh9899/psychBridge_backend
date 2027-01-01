// backend/src/modules/professionals/routes.js
// Express router factory mounted at `/api/v1/professionals`.
// Self-contained: supports cookie-based browser sessions (+ CSRF double-submit)
// AND Authorization: Bearer tokens for standalone CLI / automated API testing.

import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createStorageProvider } from '../../services/storage/index.js';
import logger from '../../utils/logger.js';
import { sanitizeUrlForLog } from '../../utils/logSanitizer.js';
import { enqueueKycDocumentJob } from '../../worker/workers/kycDocument.worker.js';
import { sendConditionalJson } from '../seekers/etag.js';
import {
  createCsrfGuard,
  createKycUploadMiddleware,
  createRequireAuth,
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from './middleware.js';
import { createProfessionalsService, resolveAllowedFrontendOrigin } from './service.js';
import {
  clearAuthCookies,
  COOKIES,
  ensureCsrfCookie,
  isJtiRevoked,
  parseCookies,
  setOnboardingCookies,
  setSessionCookies,
  signOnboardingToken,
  verifyScopedJwt,
} from './tokens.js';

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

async function tryExtractOnboardingAccountId(req, kv, config) {
  const authHeader = req.headers.authorization || '';
  const [scheme, bearer] = authHeader.split(' ');
  const cookies = parseCookies(req.headers.cookie);
  const raw = (scheme === 'Bearer' && bearer) || cookies[COOKIES.ONBOARDING] || cookies[COOKIES.ACCESS];
  if (!raw) return null;
  try {
    const decoded = verifyScopedJwt(raw, ['onboarding', 'session'], config);
    if (decoded.role !== 'practitioner') return null;
    if (await isJtiRevoked(kv, decoded.jti)) return null;
    return decoded.sub;
  } catch {
    return null;
  }
}

export function createProfessionalsRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const storage = deps.storage || createStorageProvider(config);
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config);
  const enqueueDocJob = deps.enqueueDocJob || enqueueKycDocumentJob;

  const service = createProfessionalsService({
    pool,
    kv,
    storage,
    otpDelivery,
    enqueueDocJob,
    config,
  });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const csrfGuard = createCsrfGuard(config);
  const requireOnboardingOrSession = createRequireAuth({
    kv,
    config,
    allowedScopes: ['onboarding', 'session'],
    allowedRoles: ['practitioner'],
  });
  const requireSession = createRequireAuth({
    kv,
    config,
    allowedScopes: ['session'],
    allowedRoles: ['practitioner'],
  });
  const uploadSingleDoc = createKycUploadMiddleware(storage);

  const otpLimiter = createScopedRateLimiter({ kv, bucket: 'pro-otp', max: 15, windowSec: 600, failClosed: true });
  const authLimiter = createScopedRateLimiter({ kv, bucket: 'pro-auth', max: 25, windowSec: 600, failClosed: true });
  const writeLimiter = createScopedRateLimiter({ kv, bucket: 'pro-write', max: 60, windowSec: 600, failClosed: false });

  // ---- Step 1: Personal draft save / resume ----
  router.post(
    '/register/personal',
    writeLimiter,
    asyncHandler(async (req, res) => {
      const existingId = await tryExtractOnboardingAccountId(req, kv, config);
      const result = await service.upsertPersonalDraft(existingId, req.body, requestMeta(req));
      const csrfToken = setOnboardingCookies(res, result.onboardingToken, config);
      return res.status(result.resumed ? 200 : 201).json({
        success: true,
        data: {
          draftId: result.draftId,
          resumed: result.resumed,
          temporary: result.temporary,
          expiresAtIso: result.expiresAtIso || null,
          verification: result.verification,
          folderPreview: result.folderPreview,
          maskedPhone: result.maskedPhone,
          maskedEmail: result.maskedEmail,
          onboardingToken: result.onboardingToken,
          csrfToken,
        },
      });
    }),
  );

  router.get(
    '/register/draft',
    requireOnboardingOrSession,
    asyncHandler(async (req, res) => {
      const data = await service.getDraft(req.actor.accountId);
      const csrfToken = ensureCsrfCookie(req, res, config);
      return sendConditionalJson(
        req,
        res,
        { success: true, data: { ...data, ...(csrfToken ? { csrfToken } : {}) } },
        { hashSource: data, visibility: 'private' },
      );
    }),
  );

  // Auto-save Steps 3-5 progress to temporary Redis draft (ZERO PostgreSQL writes until final submit)
  router.put(
    '/register/draft',
    writeLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.saveDraftProgress(req.actor.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  // Resume a saved temporary draft (after accidental logoff / cookie loss / switching device) via OTP or magic link
  router.post(
    '/register/draft/resume/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendResumeDraftOtp(req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/register/draft/resume/verify',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.verifyResumeDraftOtp(req.body, requestMeta(req));
      const csrfToken = setOnboardingCookies(res, result.onboardingToken, config);
      return res.json({
        success: true,
        data: {
          resumed: result.resumed,
          isDraftResume: true,
          draftId: result.draftId,
          verificationStage: result.verificationStage,
          currentStep: result.currentStep,
          expiresAtIso: result.expiresAtIso,
          user: result.user,
          onboardingToken: result.onboardingToken,
          csrfToken,
        },
      });
    }),
  );

  // ---- Step 2: Email (mandatory for submit — 6-digit OTP + link) & Mobile (optional) OTP ----
  router.post(
    '/otp/send',
    otpLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.sendRegistrationOtp(req.actor.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/otp/verify',
    authLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.verifyRegistrationOtp(req.actor.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  // Single-use Email Verification Link (GET redirects browser back to frontend, POST/format=json returns JSON)
  router.get(
    '/verify-email',
    authLimiter,
    asyncHandler(async (req, res) => {
      const format = String(req.query.format || '').trim().toLowerCase();
      const wantsRedirect =
        format !== 'json' &&
        (format === 'redirect' || String(req.headers.accept || '').includes('text/html'));

      try {
        const result = await service.verifyEmailByLinkToken(req.query.token, requestMeta(req));
        const { _tempDraftId, returnOrigin, mode, ...publicData } = result;

        if (wantsRedirect) {
          if (_tempDraftId) {
            const { token: onboardingToken } = signOnboardingToken({ accountId: _tempDraftId }, config);
            setOnboardingCookies(res, onboardingToken, config);
          }
          const targetOrigin = resolveAllowedFrontendOrigin(returnOrigin, config);
          const params = new URLSearchParams(mode === 'resume' ? { draftResumed: '1' } : { emailVerified: '1' });
          if (publicData.maskedEmail) params.set('email', publicData.maskedEmail);
          return res.redirect(302, `${targetOrigin}/professional/register?${params.toString()}`);
        }
        return res.json({ success: true, data: publicData });
      } catch (err) {
        if (wantsRedirect) {
          const targetOrigin = resolveAllowedFrontendOrigin(err?.returnOrigin, config);
          if (err?.code === 'EMAIL_ALREADY_VERIFIED') {
            const params = new URLSearchParams({ emailVerified: 'already' });
            if (err.maskedEmail) params.set('email', err.maskedEmail);
            return res.redirect(302, `${targetOrigin}/professional/register?${params.toString()}`);
          }
          const params = new URLSearchParams({
            emailVerifyError: err?.code || 'INVALID_VERIFICATION_LINK',
          });
          return res.redirect(302, `${targetOrigin}/professional/register?${params.toString()}`);
        }
        throw err;
      }
    }),
  );

  router.post(
    '/verify-email',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.verifyEmailByLinkToken(req.body?.token, requestMeta(req));
      const { _tempDraftId: _tid, returnOrigin: _ro, ...publicData } = result;
      return res.json({ success: true, data: publicData });
    }),
  );

  // ---- Step 3: Statutory license format + uniqueness pre-check ----
  router.post(
    '/verify-license-precheck',
    writeLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.precheckLicense(req.actor.accountId, req.body);
      return res.json({ success: true, data });
    }),
  );

  // ---- Step 5A: KYC document upload / delete / private download ----
  router.post(
    '/documents/upload',
    writeLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    uploadSingleDoc,
    asyncHandler(async (req, res) => {
      const docKind = req.body?.docKind || req.query?.docKind;
      const data = await service.uploadDocument(
        req.actor.accountId,
        { docKind, file: req.file },
        requestMeta(req),
      );
      return res.status(data.workerMode === 'queue' ? 202 : 201).json({ success: true, data });
    }),
  );

  router.delete(
    '/documents/:docId',
    writeLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.deleteDocument(req.actor.accountId, req.params.docId, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/documents/:docId/download',
    requireOnboardingOrSession,
    asyncHandler(async (req, res, next) => {
      const { stream, sizeBytes, mimeType, downloadFilename } = await service.downloadDocument(
        req.actor,
        req.params.docId,
        requestMeta(req),
      );
      res.setHeader('Content-Type', mimeType);
      res.setHeader('Content-Length', String(sizeBytes));
      res.setHeader('Content-Disposition', `attachment; filename="${downloadFilename.replace(/"/g, '')}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      stream.on('error', (err) => {
        if (!res.headersSent) next(err);
        else res.destroy(err);
      });
      res.on('close', () => {
        if (!res.writableEnded && typeof stream.destroy === 'function') stream.destroy();
      });
      stream.pipe(res);
    }),
  );

  // ---- Step 5B: Submit full application -> issues Temporary Login ID (PB-PROV-XXXXXX) ----
  router.post(
    '/register/submit',
    writeLimiter,
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const { receipt, tokens } = await service.submitApplication(req.actor.accountId, req.body, requestMeta(req));
      const csrfToken = setSessionCookies(res, tokens, config);
      return res.status(201).json({
        success: true,
        data: {
          ...receipt,
          tokens: {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  // ---- Temporary Login ID (PB-PROV-XXXXXX) / Mobile / Email: Password (Default) & OTP Sign-In ----
  router.post(
    '/login/password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const { user, tokens } = await service.loginWithPassword(req.body, requestMeta(req));
      const csrfToken = setSessionCookies(res, tokens, config);
      return res.json({
        success: true,
        data: {
          user,
          tokens: {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  // ---- Forgot / First-Time Set Password via Redis OTP Verification ----
  router.post(
    '/password/forgot/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendForgotPasswordOtp(req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/password/forgot/verify-otp',
    authLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.verifyForgotPasswordOtp(req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/password/forgot/complete',
    authLimiter,
    asyncHandler(async (req, res) => {
      const { passwordSet, hadPassword, user, tokens } = await service.completeForgotPassword(
        req.body,
        requestMeta(req),
      );
      const csrfToken = setSessionCookies(res, tokens, config);
      return res.json({
        success: true,
        data: {
          passwordSet,
          hadPassword,
          user,
          tokens: {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  router.post(
    '/login/send-otp',
    otpLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendLoginOtp(req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/login/verify-otp',
    authLimiter,
    asyncHandler(async (req, res) => {
      const result = await service.verifyLoginOtp(req.body, requestMeta(req));
      if (result.isDraftResume) {
        const csrfToken = setOnboardingCookies(res, result.onboardingToken, config);
        return res.json({
          success: true,
          data: {
            isDraftResume: true,
            draftId: result.draftId,
            currentStep: result.currentStep,
            expiresAtIso: result.expiresAtIso,
            user: result.user,
            onboardingToken: result.onboardingToken,
            csrfToken,
          },
        });
      }
      const csrfToken = setSessionCookies(res, result.tokens, config);
      return res.json({
        success: true,
        data: {
          user: result.user,
          tokens: {
            accessToken: result.tokens.accessToken,
            refreshToken: result.tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  router.post(
    '/refresh',
    authLimiter,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[COOKIES.REFRESH];
      const { tokens } = await service.refreshSession(rawRefresh, requestMeta(req));
      const csrfToken = setSessionCookies(res, tokens, config);
      return res.json({
        success: true,
        data: {
          tokens: {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
          },
          csrfToken,
        },
      });
    }),
  );

  router.post(
    '/logout',
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawRefresh = req.body?.refreshToken || cookies[COOKIES.REFRESH];
      const data = await service.logoutSession(req.actor, rawRefresh, {
        allDevices: Boolean(req.body?.allDevices),
      });
      clearAuthCookies(res, config);
      return res.json({ success: true, data });
    }),
  );

  // ---- Authenticated Profile, Availability, Application Status & DPDP Withdrawal ----
  router.get(
    '/me',
    requireSession,
    asyncHandler(async (req, res) => {
      const data = await service.getMe(req.actor.accountId);
      const csrfToken = ensureCsrfCookie(req, res, config);
      return sendConditionalJson(
        req,
        res,
        { success: true, data: { ...data, ...(csrfToken ? { csrfToken } : {}) } },
        { hashSource: data, visibility: 'private' },
      );
    }),
  );

  router.patch(
    '/me/availability',
    writeLimiter,
    requireSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.updateAvailability(req.actor.accountId, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/me/password',
    writeLimiter,
    requireSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.setMyPassword(req.actor, req.body, requestMeta(req));
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/application/status',
    requireOnboardingOrSession,
    asyncHandler(async (req, res) => {
      const data = await service.getApplicationStatus(req.actor.accountId);
      return res.json({ success: true, data });
    }),
  );

  router.delete(
    '/application',
    requireOnboardingOrSession,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.withdrawApplication(req.actor, requestMeta(req));
      clearAuthCookies(res, config);
      return res.json({ success: true, data });
    }),
  );

  // Scoped structured JSON error serializer (never leaks stack traces)
  router.use((err, req, res, _next) => {
    if (err?.name === 'MulterError') {
      const message = err.code === 'LIMIT_FILE_SIZE' ? 'Uploaded file exceeds the 5 MB limit.' : err.message;
      return res.status(400).json({ success: false, error: { code: err.code || 'UPLOAD_ERROR', message } });
    }
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    if (isServerErr) {
      logger.error(`[professionals] ${req.method} ${sanitizeUrlForLog(req.originalUrl)} -> ${status} (${err?.code || 'INTERNAL_ERROR'}): ${err?.message}\n${err?.stack || ''}`);
    }
    return res.status(status).json({
      success: false,
      error: {
        code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
        message: isServerErr && config.NODE_ENV === 'production' && !err?.statusCode ? 'An unexpected server error occurred.' : err.message,
        ...(err?.fields ? { fields: err.fields } : {}),
        ...(err?.missingDocuments ? { missingDocuments: err.missingDocuments } : {}),
        ...(err?.failedDocuments ? { failedDocuments: err.failedDocuments } : {}),
        ...(err?.processingDocuments ? { processingDocuments: err.processingDocuments } : {}),
        ...(err?.attemptsRemaining !== undefined ? { attemptsRemaining: err.attemptsRemaining } : {}),
        ...(err?.retryAfterSec !== undefined ? { retryAfterSec: err.retryAfterSec } : {}),
        ...(err?.draftResumeAvailable !== undefined ? { draftResumeAvailable: err.draftResumeAvailable } : {}),
        ...(err?.channel ? { channel: err.channel } : {}),
        ...(err?.maskedTarget ? { maskedTarget: err.maskedTarget } : {}),
        ...(err?.expiresInSec !== undefined ? { expiresInSec: err.expiresInSec } : {}),
      },
    });
  });

  return router;
}
