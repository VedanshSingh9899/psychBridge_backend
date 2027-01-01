// backend/src/worker/workers/bookingVideo.worker.js
// Unified BullMQ worker handling all booking & video session background lifecycle jobs:
//   - booking-expire    : idempotent expiration of unpaid / unconfirmed bookings
//   - session-reminder  : idempotent upcoming session reminder dispatch
//   - session-expire    : idempotent expiration of past-window video sessions
//   - session-cleanup   : idempotent provider resource cleanup for ended/expired sessions
//   - lifecycle-sweep   : periodic & startup reconciliation sweep recovering from downtime/outages
//
// Extends existing `BaseWorker` so it integrates directly with `worker/registry.js`,
// `worker/worker.js`, `src/start.js`, health reporting, and graceful shutdown.

import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import { createBookingsService } from '../../modules/bookings/service.js';
import { VideoProviderConfigurationError } from '../../modules/video/provider.interface.js';
import { createVideoService } from '../../modules/video/service.js';
import logger from '../../utils/logger.js';
import { BaseWorker } from '../base.js';
import {
  BOOKING_VIDEO_JOB_NAMES,
  BOOKING_VIDEO_QUEUE_NAME,
  getDefaultBookingVideoScheduler,
} from '../queues/bookingVideo.queue.js';

export const BOOKING_VIDEO_WORKER_NAME = 'booking-video-worker';

async function wrapUnrecoverableIfNeeded(err) {
  if (err instanceof VideoProviderConfigurationError || err?.retryable === false) {
    try {
      const { UnrecoverableError } = await import('bullmq');
      const unrec = new UnrecoverableError(err.message);
      unrec.code = err.code;
      unrec.cause = err;
      return unrec;
    } catch {
      return err;
    }
  }
  return err;
}

/**
 * Bounded, idempotent retention purge for ephemeral records:
 *   1. 48-hour auto-burn of expired Talk Now encrypted chat messages (`session_messages`)
 *   2. Cleanup of expired/revoked `auth_sessions` older than `retentionDays` (default 30d)
 *   3. Cleanup of expired `otp_verifications` older than `retentionDays` (default 30d)
 * Runs inside the existing periodic `lifecycle-sweep` with zero extra workers or timers.
 */
export async function purgeExpiredEphemeralRecords(
  pool,
  { batchLimit = 500, retentionDays = 30, nowDate = new Date() } = {},
) {
  if (!pool || typeof pool.query !== 'function') {
    return { burnedMessages: 0, prunedAuthSessions: 0, prunedOtpRecords: 0 };
  }
  const limit = Math.max(1, Math.min(2000, Number(batchLimit) || 500));
  const nowIso = nowDate.toISOString();
  const cutoffIso = new Date(nowDate.getTime() - Math.max(1, Number(retentionDays) || 30) * 86400 * 1000).toISOString();

  let burnedMessages = 0;
  let prunedAuthSessions = 0;
  let prunedOtpRecords = 0;

  try {
    const msgDel = await pool.query(
      `DELETE FROM session_messages
       WHERE id IN (
         SELECT id FROM session_messages WHERE expires_at <= $1::timestamptz LIMIT $2
       )`,
      [nowIso, limit],
    );
    burnedMessages = Number(msgDel.rowCount || 0);
  } catch (err) {
    logger.warn(`[booking-video-worker] ephemeral session_messages burn skipped: ${err.message}`);
  }

  try {
    const sessDel = await pool.query(
      `DELETE FROM auth_sessions
       WHERE id IN (
         SELECT id FROM auth_sessions
         WHERE expires_at <= $1::timestamptz
            OR (revoked_at IS NOT NULL AND revoked_at <= $1::timestamptz)
         LIMIT $2
       )`,
      [cutoffIso, limit],
    );
    prunedAuthSessions = Number(sessDel.rowCount || 0);
  } catch (err) {
    logger.warn(`[booking-video-worker] auth_sessions retention prune skipped: ${err.message}`);
  }

  try {
    const otpDel = await pool.query(
      `DELETE FROM otp_verifications
       WHERE id IN (
         SELECT id FROM otp_verifications WHERE expires_at <= $1::timestamptz LIMIT $2
       )`,
      [cutoffIso, limit],
    );
    prunedOtpRecords = Number(otpDel.rowCount || 0);
  } catch (err) {
    logger.warn(`[booking-video-worker] otp_verifications retention prune skipped: ${err.message}`);
  }

  return { burnedMessages, prunedAuthSessions, prunedOtpRecords };
}

/**
 * Pure, dependency-injectable job processor for booking & video lifecycle jobs.
 * Safe to invoke directly in tests or inside BullMQ's worker callback.
 */
export async function processBookingVideoJob(job, deps = {}) {
  const config = deps.config || env;
  const pool = deps.pool || getPool();
  const jobScheduler = deps.jobScheduler || getDefaultBookingVideoScheduler(config);
  const videoService =
    deps.videoService ||
    createVideoService({
      pool,
      config,
      provider: deps.videoProvider || null,
      jobScheduler,
      nowFn: deps.nowFn,
    });
  const bookingsService =
    deps.bookingsService ||
    createBookingsService({
      pool,
      config,
      videoService,
      jobScheduler,
      otpDelivery: deps.otpDelivery || null,
      nowFn: deps.nowFn,
    });

  const name = job?.name;
  const data = job?.data || {};
  const attemptsMade = Number(job?.attemptsMade || 0);
  const maxAttempts = Number(job?.opts?.attempts || 1);
  const isFinalAttempt = attemptsMade + 1 >= maxAttempts;

  try {
    switch (name) {
      case BOOKING_VIDEO_JOB_NAMES.BOOKING_EXPIRE: {
        const res = await bookingsService.expireBooking(data.bookingId, {
          reason: data.reason || 'payment_hold_expired',
          actorRole: 'worker',
        });
        logger.info(
          `[booking-video-worker] booking-expire bookingId=${data.bookingId} expired=${res.expired} skipped=${Boolean(res.skipped)}`,
        );
        return res;
      }

      case BOOKING_VIDEO_JOB_NAMES.SESSION_REMINDER: {
        const res = await bookingsService.sendSessionReminder(data.bookingId, {
          actorRole: 'worker',
        });
        logger.info(
          `[booking-video-worker] session-reminder bookingId=${data.bookingId} sent=${res.sent} skipped=${Boolean(res.skipped)}`,
        );
        return res;
      }

      case BOOKING_VIDEO_JOB_NAMES.SESSION_EXPIRE: {
        const res = await videoService.expireSession(data.videoSessionId, {
          reason: data.reason || 'session_window_expired',
          actorRole: 'worker',
        });
        logger.info(
          `[booking-video-worker] session-expire sessionId=${data.videoSessionId} expired=${res.expired} skipped=${Boolean(res.skipped)}`,
        );
        return res;
      }

      case BOOKING_VIDEO_JOB_NAMES.SESSION_CLEANUP: {
        const res = data.videoSessionId
          ? await videoService.cleanupSession(data.videoSessionId, { actorRole: 'worker' })
          : await videoService.cleanupExpiredSessions({ limit: data.limit || 50, actorRole: 'worker' });
        logger.info(
          `[booking-video-worker] session-cleanup target=${data.videoSessionId || 'batch'} result=${JSON.stringify(res)}`,
        );
        return res;
      }

      case BOOKING_VIDEO_JOB_NAMES.LIFECYCLE_SWEEP: {
        const expiredBookings = await bookingsService.expireStaleBookings({
          limit: data.limit || 50,
          actorRole: 'worker',
        });
        const reminders = await bookingsService.dispatchDueReminders({
          limit: data.limit || 50,
          actorRole: 'worker',
        });
        const expiredSessions = await videoService.expireStaleSessions({
          limit: data.limit || 50,
          actorRole: 'worker',
        });
        const cleanedSessions = await videoService.cleanupExpiredSessions({
          limit: data.limit || 50,
          actorRole: 'worker',
        });
        const nowDate = typeof deps.nowFn === 'function' ? deps.nowFn() : new Date();
        const ephemeralPurge = await purgeExpiredEphemeralRecords(pool, {
          batchLimit: data.purgeLimit || 500,
          nowDate,
        });

        const summary = {
          expiredBookings,
          reminders,
          expiredSessions,
          cleanedSessions,
          ephemeralPurge,
        };
        if (
          expiredBookings.expiredCount > 0 ||
          reminders.sentCount > 0 ||
          expiredSessions.expiredCount > 0 ||
          cleanedSessions.cleanedCount > 0 ||
          ephemeralPurge.burnedMessages > 0 ||
          ephemeralPurge.prunedAuthSessions > 0 ||
          ephemeralPurge.prunedOtpRecords > 0
        ) {
          logger.info(`[booking-video-worker] lifecycle-sweep recovered work: ${JSON.stringify(summary)}`);
        }
        return summary;
      }

      default:
        throw Object.assign(new Error(`Unknown booking-video job type: "${name}"`), {
          code: 'UNKNOWN_JOB_TYPE',
          retryable: false,
        });
    }
  } catch (err) {
    logger.error(
      `[booking-video-worker] job=${name} id=${job?.id} attempt=${attemptsMade + 1}/${maxAttempts} final=${isFinalAttempt} failed: ${err.message}`,
    );

    if (isFinalAttempt && pool && typeof pool.query === 'function') {
      await pool
        .query(
          `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason, metadata)
           VALUES (NULL, 'worker', 'BACKGROUND_JOB_FAILED', 'background_job', $1, $2, $3::jsonb)`,
          [
            data.bookingId || data.videoSessionId || null,
            String(err.message || 'Job failed').slice(0, 480),
            JSON.stringify({
              queue: BOOKING_VIDEO_QUEUE_NAME,
              jobName: name,
              jobId: job?.id || null,
              attemptsMade: attemptsMade + 1,
              maxAttempts,
              code: err.code || null,
            }),
          ],
        )
        .catch(() => {});
    }

    throw await wrapUnrecoverableIfNeeded(err);
  }
}

/**
 * Startup/recovery reconciliation helper — safe to run on boot even before/while
 * delayed BullMQ timers fire so items that expired during downtime recover immediately.
 */
export async function runStartupLifecycleReconciliation(deps = {}) {
  try {
    return await processBookingVideoJob(
      {
        id: 'startup-reconciliation',
        name: BOOKING_VIDEO_JOB_NAMES.LIFECYCLE_SWEEP,
        data: { trigger: 'startup_reconciliation', limit: 100 },
        attemptsMade: 0,
        opts: { attempts: 1 },
      },
      deps,
    );
  } catch (err) {
    logger.warn(`[booking-video-worker] startup reconciliation deferred: ${err.message}`);
    return null;
  }
}

export class BookingVideoWorker extends BaseWorker {
  constructor(deps = {}) {
    super({
      name: BOOKING_VIDEO_WORKER_NAME,
      queueName: BOOKING_VIDEO_QUEUE_NAME,
      concurrency: Math.max(1, Number((deps.config || env).BOOKING_WORKER_CONCURRENCY ?? 5)),
    });
    this.deps = deps;
  }

  async start(connection) {
    const worker = await super.start(connection, {
      lockDuration: 30_000,
      stalledInterval: 15_000,
      maxStalledCount: 2,
    });

    const scheduler = this.deps.jobScheduler || getDefaultBookingVideoScheduler(this.deps.config || env);
    await scheduler.ensureLifecycleSweepScheduled().catch((err) => {
      logger.warn(`[${this.name}] sweep registration deferred: ${err.message}`);
    });

    // Run non-blocking startup reconciliation so bookings/sessions expired during downtime recover promptly
    if (this.deps.runStartupSweep !== false) {
      void runStartupLifecycleReconciliation(this.deps);
    }

    return worker;
  }

  async processJob(job) {
    return processBookingVideoJob(job, this.deps);
  }
}

export const bookingVideoWorkerDef = {
  name: BOOKING_VIDEO_WORKER_NAME,
  queueName: BOOKING_VIDEO_QUEUE_NAME,
  create: (deps = {}) => new BookingVideoWorker(deps),
};
