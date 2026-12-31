// backend/src/modules/video/routes.js
// Express router mounted at `/api/v1/video`.
// Thin controller layer — all business logic, state machine validation,
// participant authorization, and provider orchestration live in `video/service.js`.

import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import {
  asyncHandler,
  createModuleErrorHandler,
  createParticipantCsrfGuard,
  createRequireSeekerOrPractitioner,
} from '../bookings/middleware.js';
import { createScopedRateLimiter, securityHeadersMiddleware } from '../professionals/middleware.js';
import { createVideoService } from './service.js';

export function createVideoRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const service =
    deps.service ||
    createVideoService({
      pool,
      config,
      provider: deps.provider || null,
      jobScheduler: deps.jobScheduler || null,
      nowFn: deps.nowFn,
    });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireParticipant = createRequireSeekerOrPractitioner({ kv, config });
  const csrfGuard = createParticipantCsrfGuard(config);
  const writeLimiter = createScopedRateLimiter({
    kv,
    bucket: 'video-write',
    max: 90,
    windowSec: 600,
    failClosed: false,
  });

  // Create (or idempotently retrieve) a video session for a confirmed online booking
  router.post(
    '/sessions',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.createSessionForBooking(req.actor, req.body?.bookingId);
      return res.status(201).json({ success: true, data });
    }),
  );

  // Get authorized video session metadata by roomId
  router.get(
    '/rooms/:roomId',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getSessionByRoomId(req.actor, req.params.roomId);
      return res.json({ success: true, data });
    }),
  );

  // Get authorized video session metadata by sessionId
  router.get(
    '/sessions/:sessionId',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getSessionById(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  // Authorize participant and mint short-lived provider access token (within join window)
  router.post(
    '/sessions/:sessionId/token',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.authorizeAndIssueToken(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  // Join & activate video session (tracks start timestamp, participant presence & issues token)
  router.post(
    '/sessions/:sessionId/join',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.joinSession(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  // Record participant departure event
  router.post(
    '/sessions/:sessionId/leave',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.leaveSession(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  // End video session (tracks end timestamp, computes duration, terminates provider room)
  router.post(
    '/sessions/:sessionId/end',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.endSession(req.actor, req.params.sessionId, req.body || {});
      return res.json({ success: true, data });
    }),
  );

  // Retry failed provider room provisioning
  router.post(
    '/sessions/:sessionId/retry',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.retrySessionProvisioning(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  // List append-only lifecycle events for an authorized session
  router.get(
    '/sessions/:sessionId/events',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.listSessionEvents(req.actor, req.params.sessionId);
      return res.json({ success: true, data });
    }),
  );

  router.use(createModuleErrorHandler(config, 'video'));

  return router;
}
