// backend/src/modules/bookings/routes.js
// Express router mounted at `/api/v1/bookings`.
// Thin controller layer — delegates all business logic, concurrency locking,
// availability rules, state machine validation, and video room authorization to services.

import { Router } from 'express';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import redisClient from '../../db/redis.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import { createPaymentGateway } from '../payments/gateway.js';
import {
  createCsrfGuard,
  createRequireAuth,
  createScopedRateLimiter,
  requestMeta,
  securityHeadersMiddleware,
} from '../professionals/middleware.js';
import { sendConditionalJson } from '../seekers/etag.js';
import {
  asyncHandler,
  createModuleErrorHandler,
  createParticipantCsrfGuard,
  createRequireSeeker,
  createRequireSeekerOrPractitioner,
} from './middleware.js';
import { createBookingsService } from './service.js';

export function createBookingsRouter(deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const kv = deps.kv || redisClient;
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const gateway = deps.gateway || createPaymentGateway(config, { fetchImpl });
  const otpDelivery = deps.otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const service =
    deps.service ||
    createBookingsService({
      pool,
      config,
      gateway,
      otpDelivery,
      videoService: deps.videoService || null,
      jobScheduler: deps.jobScheduler || null,
      fetchImpl,
      nowFn: deps.nowFn,
    });

  const router = Router();
  router.use(securityHeadersMiddleware);

  const requireSeeker = createRequireSeeker({ kv, config });
  const requirePractitioner = createRequireAuth({
    kv,
    config,
    allowedScopes: ['session'],
    allowedRoles: ['practitioner'],
  });
  const requireParticipant = createRequireSeekerOrPractitioner({ kv, config });
  const csrfGuard = createParticipantCsrfGuard(config);
  const proCsrfGuard = createCsrfGuard(config);
  const writeLimiter = createScopedRateLimiter({
    kv,
    bucket: 'bookings-write',
    max: 60,
    windowSec: 600,
    failClosed: false,
  });

  // ---- Public Catalog, Directory & Availability ----

  router.get('/catalog', (req, res) => {
    const data = service.getCatalog();
    return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
  });

  router.get(
    '/practitioners',
    asyncHandler(async (req, res) => {
      const data = await service.listPractitioners(req.query || {});
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'public' });
    }),
  );

  router.get(
    '/practitioners/:practitionerId/availability',
    asyncHandler(async (req, res) => {
      const data = await service.getPractitionerAvailability(req.params.practitionerId, req.query || {}, {
        requirePublicListed: true,
      });
      return res.json({ success: true, data });
    }),
  );

  // ---- Seeker Booking Creation & History ----

  router.post(
    '/',
    writeLimiter,
    requireSeeker,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.createBooking(req.actor.accountId, req.body || {}, requestMeta(req));
      return res.status(201).json({ success: true, data });
    }),
  );

  router.get(
    '/mine',
    requireSeeker,
    asyncHandler(async (req, res) => {
      const data = await service.listSeekerBookings(req.actor.accountId, req.query || {});
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  // ---- Practitioner Booking & Availability Management ----

  router.get(
    '/practitioner',
    requirePractitioner,
    asyncHandler(async (req, res) => {
      const data = await service.listPractitionerBookings(req.actor.accountId, req.query || {});
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  router.get(
    '/practitioner/availability',
    requirePractitioner,
    asyncHandler(async (req, res) => {
      const data = await service.getPractitionerAvailability(req.actor.accountId, req.query || {});
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/practitioner/availability',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.addPractitionerAvailabilitySlot(
        req.actor.accountId,
        req.body || {},
        requestMeta(req),
      );
      return res.status(201).json({ success: true, data });
    }),
  );

  router.delete(
    '/practitioner/availability/:slotId',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.deletePractitionerAvailabilitySlot(
        req.actor.accountId,
        req.params.slotId,
        requestMeta(req),
      );
      return res.json({ success: true, data });
    }),
  );

  // ---- Backward-Compatible Video Room Authorization ----

  router.get(
    '/video-rooms/:roomId',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getVideoRoomAccess(req.actor, req.params.roomId);
      return sendConditionalJson(req, res, { success: true, data }, { hashSource: data, visibility: 'private' });
    }),
  );

  // ---- Booking Detail, Status History & Lifecycle Transitions ----

  router.get(
    '/:bookingId',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getBookingById(req.actor, req.params.bookingId);
      return res.json({ success: true, data });
    }),
  );

  router.get(
    '/:bookingId/history',
    requireParticipant,
    asyncHandler(async (req, res) => {
      const data = await service.getBookingStatusHistory(req.actor, req.params.bookingId);
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/:bookingId/cancel',
    writeLimiter,
    requireParticipant,
    csrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.cancelBooking(req.actor, req.params.bookingId, requestMeta(req), req.body || {});
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/:bookingId/confirm',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.practitionerConfirmBooking(
        req.actor.accountId,
        req.params.bookingId,
        req.body || {},
        requestMeta(req),
      );
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/:bookingId/start',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.practitionerStartBooking(
        req.actor.accountId,
        req.params.bookingId,
        req.body || {},
        requestMeta(req),
      );
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/:bookingId/complete',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.practitionerCompleteBooking(
        req.actor.accountId,
        req.params.bookingId,
        req.body || {},
        requestMeta(req),
      );
      return res.json({ success: true, data });
    }),
  );

  router.post(
    '/:bookingId/no-show',
    writeLimiter,
    requirePractitioner,
    proCsrfGuard,
    asyncHandler(async (req, res) => {
      const data = await service.practitionerMarkNoShow(
        req.actor.accountId,
        req.params.bookingId,
        req.body || {},
        requestMeta(req),
      );
      return res.json({ success: true, data });
    }),
  );

  router.use(createModuleErrorHandler(config, 'bookings'));

  return router;
}
