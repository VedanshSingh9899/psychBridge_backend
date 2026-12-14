// backend/src/modules/talkNow/routes.js
// Express router factory mounted at `/api/v1` for Talk Now, Listener Queue & Ephemeral Chat.

import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createScopedRateLimiter, securityHeadersMiddleware } from '../professionals/middleware.js';
import { tryExtractSeekerAccountId } from '../seekers/tokens.js';
import { createTalkNowService } from './service.js';

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

export function createTalkNowRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const service = createTalkNowService({ pool, kv, config });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const joinLimiter = createScopedRateLimiter({ kv, bucket: 'talk-join', max: 30, windowSec: 600, failClosed: false });
  const msgLimiter = createScopedRateLimiter({ kv, bucket: 'talk-msg', max: 180, windowSec: 600, failClosed: false });

  // Seeker Talk Now entry, triage & polling
  router.post(
    '/talk-now/join',
    joinLimiter,
    asyncHandler(async (req, res) => {
      const seekerAccountId = await tryExtractSeekerAccountId(req, { kv, config });
      const data = await service.join(req.body || {}, { seekerAccountId });
      return res.json(data);
    }),
  );

  router.get(
    '/talk-now/status',
    asyncHandler(async (req, res) => {
      const data = await service.status(req.query.case_id);
      return res.json(data);
    }),
  );

  router.post(
    '/talk-now/triage',
    joinLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.triage(req.body || {});
      return res.json(data);
    }),
  );

  // Listener presence, queue & accept
  router.post(
    '/availability',
    asyncHandler(async (req, res) => {
      const data = await service.heartbeat(req.body || {});
      return res.json(data);
    }),
  );

  router.get(
    '/coordinator/queue',
    asyncHandler(async (_req, res) => {
      const data = await service.queueSnapshot();
      return res.json(data);
    }),
  );

  router.post(
    '/talk-now/accept',
    joinLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.accept(req.body || {});
      return res.json(data);
    }),
  );

  // Session messages & completion
  router.get(
    '/session/:id/messages',
    asyncHandler(async (req, res) => {
      const data = await service.getMessages(req.params.id);
      return res.json(data);
    }),
  );

  router.post(
    '/session/:id/messages',
    msgLimiter,
    asyncHandler(async (req, res) => {
      const data = await service.sendMessage(req.params.id, req.body || {});
      return res.json(data);
    }),
  );

  router.post(
    '/sessions/:id/end',
    asyncHandler(async (req, res) => {
      const data = await service.endSession(req.params.id, req.body || {});
      return res.json(data);
    }),
  );

  // Keep error envelope compatible with web/lib/api.ts (`{ code, message, retry_after_sec }`)
  router.use((err, _req, res, _next) => {
    const status = err?.statusCode || err?.status || 500;
    const isServerErr = status >= 500;
    return res.status(status).json({
      success: false,
      code: err?.code || (isServerErr ? 'INTERNAL_ERROR' : 'BAD_REQUEST'),
      message: isServerErr && config.NODE_ENV === 'production' ? 'An unexpected server error occurred.' : err.message,
      ...(err?.retry_after_sec !== undefined ? { retry_after_sec: err.retry_after_sec } : {}),
    });
  });

  return router;
}
