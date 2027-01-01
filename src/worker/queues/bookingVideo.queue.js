// backend/src/worker/queues/bookingVideo.queue.js
// Single unified BullMQ queue for booking & video session lifecycle jobs:
//   - booking-expire    : expire unpaid / unconfirmed bookings past expires_at
//   - session-reminder  : dispatch upcoming session reminder (at-most-once)
//   - session-expire    : expire video session past scheduled_end_at + grace
//   - session-cleanup   : clean up provider resources for ended/expired/cancelled sessions
//   - lifecycle-sweep   : repeatable reconciliation scan catching downtime / Redis outages
//
// Reuses the shared BullMQ producer Redis connection (zero duplicate queue connections)
// and degrades gracefully when Redis is temporarily unavailable.

import env from '../../config/env.js';
import { isRedisAvailable } from '../../core/redisManager.js';
import logger from '../../utils/logger.js';
import {
  getSharedBullmqProducerConnection,
  registerBullmqClosable,
} from '../bullmqConnection.js';

export const BOOKING_VIDEO_QUEUE_NAME = 'booking-video-lifecycle';

export const BOOKING_VIDEO_JOB_NAMES = Object.freeze({
  BOOKING_EXPIRE: 'booking-expire',
  SESSION_REMINDER: 'session-reminder',
  SESSION_EXPIRE: 'session-expire',
  SESSION_CLEANUP: 'session-cleanup',
  LIFECYCLE_SWEEP: 'lifecycle-sweep',
});

export function buildDefaultJobOptions(config = env) {
  return {
    attempts: Math.max(1, Number(config.BOOKING_JOB_MAX_ATTEMPTS ?? 5)),
    backoff: {
      type: 'exponential',
      delay: Math.max(500, Number(config.BOOKING_JOB_BACKOFF_MS ?? 2000)),
    },
    // Tightly bounded retention to keep 25MB `noeviction` Free-Tier Redis from hitting OOM
    removeOnComplete: { count: 100, age: 86400 },
    removeOnFail: { count: 200, age: 604800 },
  };
}

let cachedDefaultQueue = null;
let inFlightQueuePromise = null;
let cachedDefaultScheduler = null;

export async function getBookingVideoQueue(config = env) {
  if (cachedDefaultQueue) return cachedDefaultQueue;
  if (inFlightQueuePromise) return inFlightQueuePromise;
  inFlightQueuePromise = (async () => {
    const { Queue } = await import('bullmq');
    const connection = await getSharedBullmqProducerConnection(config);
    cachedDefaultQueue = registerBullmqClosable(
      new Queue(BOOKING_VIDEO_QUEUE_NAME, {
        connection,
        defaultJobOptions: buildDefaultJobOptions(config),
      }),
    );
    return cachedDefaultQueue;
  })().finally(() => {
    inFlightQueuePromise = null;
  });
  return inFlightQueuePromise;
}

export async function closeBookingVideoQueue() {
  if (cachedDefaultQueue) {
    const q = cachedDefaultQueue;
    cachedDefaultQueue = null;
    try {
      await q.close();
    } catch (err) {
      logger.warn(`[booking-video-queue] close error: ${err.message}`);
    }
  }
  cachedDefaultScheduler = null;
}

export function createBookingVideoJobScheduler({
  config = env,
  queue = null,
  getQueue = null,
  isRedisReadyFn = null,
  nowFn = () => new Date(),
} = {}) {
  const defaultOpts = buildDefaultJobOptions(config);

  async function resolveQueue() {
    if (queue) return queue;
    if (typeof getQueue === 'function') return getQueue();
    return getBookingVideoQueue(config);
  }

  function checkRedisReady() {
    if (typeof isRedisReadyFn === 'function') return Boolean(isRedisReadyFn());
    if (queue) return true; // explicitly injected queue (e.g. tests)
    return isRedisAvailable();
  }

  async function safeAdd(jobName, data, opts = {}) {
    if (!checkRedisReady()) {
      logger.warn(
        `[booking-video-queue] Redis unavailable — deferring job=${jobName} jobId=${opts.jobId || 'auto'} to periodic reconciliation sweep`,
      );
      return {
        scheduled: false,
        queued: false,
        reason: 'redis_unavailable',
        fallback: 'reconciliation_sweep',
        jobName,
        jobId: opts.jobId || null,
      };
    }

    try {
      const q = await resolveQueue();
      const job = await q.add(jobName, data, {
        ...defaultOpts,
        ...opts,
      });
      return {
        scheduled: true,
        queued: true,
        jobName,
        jobId: String(job?.id || opts.jobId || ''),
        delayMs: opts.delay || 0,
      };
    } catch (err) {
      logger.warn(
        `[booking-video-queue] enqueue failed for job=${jobName} jobId=${opts.jobId || 'auto'} (falling back to sweep): ${err.message}`,
      );
      return {
        scheduled: false,
        queued: false,
        reason: 'enqueue_error',
        error: err.message,
        fallback: 'reconciliation_sweep',
        jobName,
        jobId: opts.jobId || null,
      };
    }
  }

  async function safeRemove(jobId) {
    if (!jobId || !checkRedisReady()) return { removed: false };
    try {
      const q = await resolveQueue();
      if (typeof q.getJob !== 'function') return { removed: false };
      const existing = await q.getJob(jobId);
      if (existing && typeof existing.remove === 'function') {
        await existing.remove();
        return { removed: true, jobId };
      }
      return { removed: false, jobId };
    } catch (err) {
      // Job may already be active/completed — safe to ignore
      logger.info(`[booking-video-queue] cancel jobId=${jobId} skipped: ${err.message}`);
      return { removed: false, jobId };
    }
  }

  async function scheduleBookingExpiration({ bookingId, expiresAt }) {
    const targetMs = new Date(expiresAt).getTime();
    const delay = Number.isFinite(targetMs) ? Math.max(0, targetMs - nowFn().getTime()) : 0;
    return safeAdd(
      BOOKING_VIDEO_JOB_NAMES.BOOKING_EXPIRE,
      { bookingId, expiresAt: new Date(expiresAt).toISOString() },
      {
        jobId: `booking-expire__${bookingId}`,
        delay,
      },
    );
  }

  async function cancelBookingExpiration(bookingId) {
    return safeRemove(`booking-expire__${bookingId}`);
  }

  async function scheduleSessionReminder({ bookingId, scheduledStartAt, leadMinutes = null }) {
    const lead = Math.max(1, Number(leadMinutes ?? config.BOOKING_REMINDER_LEAD_MINUTES ?? 15));
    const startMs = new Date(scheduledStartAt).getTime();
    if (!Number.isFinite(startMs)) {
      return { scheduled: false, reason: 'invalid_start_time' };
    }
    const nowMs = nowFn().getTime();
    if (startMs <= nowMs) {
      return { scheduled: false, reason: 'already_started' };
    }
    const remindAtMs = startMs - lead * 60 * 1000;
    const delay = Math.max(0, remindAtMs - nowMs);
    return safeAdd(
      BOOKING_VIDEO_JOB_NAMES.SESSION_REMINDER,
      {
        bookingId,
        scheduledStartAt: new Date(startMs).toISOString(),
        leadMinutes: lead,
      },
      {
        jobId: `session-reminder__${bookingId}`,
        delay,
      },
    );
  }

  async function cancelSessionReminder(bookingId) {
    return safeRemove(`session-reminder__${bookingId}`);
  }

  async function scheduleSessionExpiration({ videoSessionId, bookingId, expiresAt }) {
    const targetMs = new Date(expiresAt).getTime();
    const delay = Number.isFinite(targetMs) ? Math.max(0, targetMs - nowFn().getTime()) : 0;
    return safeAdd(
      BOOKING_VIDEO_JOB_NAMES.SESSION_EXPIRE,
      {
        videoSessionId,
        bookingId,
        expiresAt: new Date(expiresAt).toISOString(),
      },
      {
        jobId: `session-expire__${videoSessionId}`,
        delay,
      },
    );
  }

  async function scheduleSessionCleanup({ videoSessionId, bookingId, delayMs = null }) {
    const delay = Math.max(0, Number(delayMs ?? config.VIDEO_CLEANUP_DELAY_MS ?? 60_000));
    return safeAdd(
      BOOKING_VIDEO_JOB_NAMES.SESSION_CLEANUP,
      { videoSessionId, bookingId },
      {
        jobId: `session-cleanup__${videoSessionId}`,
        delay,
      },
    );
  }

  /**
   * Registers the idempotent periodic reconciliation sweep in BullMQ so any jobs
   * missed during Redis outages or backend restarts are recovered automatically.
   */
  async function ensureLifecycleSweepScheduled() {
    if (!checkRedisReady()) {
      return { scheduled: false, reason: 'redis_unavailable' };
    }
    const intervalMs = Math.max(15_000, Number(config.LIFECYCLE_SWEEP_INTERVAL_MS ?? 60_000));
    try {
      const q = await resolveQueue();
      if (typeof q.upsertJobScheduler === 'function') {
        await q.upsertJobScheduler(
          'booking-video-lifecycle-sweep',
          { every: intervalMs },
          {
            name: BOOKING_VIDEO_JOB_NAMES.LIFECYCLE_SWEEP,
            data: { trigger: 'scheduled_sweep' },
            opts: {
              attempts: 3,
              backoff: { type: 'exponential', delay: 2000 },
              removeOnComplete: { count: 20, age: 3600 },
              removeOnFail: { count: 50, age: 86400 },
            },
          },
        );
      } else {
        await q.add(
          BOOKING_VIDEO_JOB_NAMES.LIFECYCLE_SWEEP,
          { trigger: 'scheduled_sweep' },
          {
            jobId: 'booking-video-lifecycle-sweep',
            repeat: { every: intervalMs },
          },
        );
      }
      logger.info(`[booking-video-queue] lifecycle reconciliation sweep scheduled every ${intervalMs}ms`);
      return { scheduled: true, intervalMs };
    } catch (err) {
      logger.warn(`[booking-video-queue] failed to register lifecycle sweep: ${err.message}`);
      return { scheduled: false, reason: 'enqueue_error', error: err.message };
    }
  }

  return {
    queueName: BOOKING_VIDEO_QUEUE_NAME,
    scheduleBookingExpiration,
    cancelBookingExpiration,
    scheduleSessionReminder,
    cancelSessionReminder,
    scheduleSessionExpiration,
    scheduleSessionCleanup,
    ensureLifecycleSweepScheduled,
  };
}

export function getDefaultBookingVideoScheduler(config = env) {
  if (!cachedDefaultScheduler) {
    cachedDefaultScheduler = createBookingVideoJobScheduler({ config });
  }
  return cachedDefaultScheduler;
}
