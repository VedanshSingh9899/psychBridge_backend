// backend/src/modules/video/service.js
// Provider-agnostic Video Session Lifecycle Service:
//   - Provisioning / creation tied strictly to confirmed online bookings
//   - Strict participant authorization (anti-IDOR 404 for non-participants)
//   - Lifecycle state machine transitions (created -> ready -> active -> ended/expired/cancelled/failed)
//   - Start/end & participant presence tracking
//   - Lazy + background session expiration & idempotent cleanup
//   - Structured provider failure handling & append-only video_session_events audit log

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { generateOpaqueToken, sha256Hex } from '../../utils/crypto.js';
import logger from '../../utils/logger.js';
import { mapDatabaseError } from '../bookings/middleware.js';
import { getTierMeta } from '../professionals/constants.js';
import { httpError } from '../professionals/validators.js';
import {
  VideoProviderError,
  VideoProviderUnavailableError,
} from './provider.interface.js';
import { createVideoProvider } from './providers/index.js';
import {
  assertVideoSessionTransition,
  canTransitionVideoSession,
  OPEN_VIDEO_SESSION_STATUSES,
  TERMINAL_VIDEO_SESSION_STATUSES,
  VIDEO_EVENT_TYPES,
  VIDEO_SESSION_STATUS,
} from './stateMachine.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROOM_ID_RE = /^pb-call-[a-f0-9]{16}$/i;

function frontendBaseUrl(config = env) {
  return String(config.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, '');
}

export function buildInternalVideoCallLink(roomId, config = env) {
  const videoCallPath = `/video-call/${roomId}`;
  const videoCallUrl = `${frontendBaseUrl(config)}${videoCallPath}`;
  return { videoCallPath, videoCallUrl };
}

export function generateRoomId() {
  return `pb-call-${crypto.randomBytes(8).toString('hex')}`;
}

export function computeSessionWindow(scheduledStartAt, scheduledEndAt, config = env) {
  const startMs = new Date(scheduledStartAt).getTime();
  const endMs = new Date(scheduledEndAt).getTime();
  const earlyMin = Math.max(0, Number(config.VIDEO_JOIN_EARLY_MINUTES ?? 15));
  const graceMin = Math.max(5, Number(config.VIDEO_SESSION_GRACE_MINUTES ?? 30));

  const joinWindowStartsAt = new Date(startMs - earlyMin * 60 * 1000);
  const expiresAt = new Date(endMs + graceMin * 60 * 1000);
  return { joinWindowStartsAt, expiresAt };
}

function formatSessionRow(row, participantRole = null) {
  const tierMeta = row.practitioner_tier ? getTierMeta(row.practitioner_tier) : null;
  return {
    id: row.id,
    bookingId: row.booking_id,
    roomId: row.room_id,
    provider: row.provider,
    providerSessionId: row.provider_session_id || null,
    providerRoomUrl: row.provider_room_url || null,
    internalJoinPath: row.internal_join_path,
    internalJoinUrl: row.internal_join_url,
    videoCallPath: row.internal_join_path,
    videoCallUrl: row.internal_join_url,
    status: row.status,
    scheduledStartAt: row.scheduled_start_at,
    scheduledEndAt: row.scheduled_end_at,
    joinWindowStartsAt: row.join_window_starts_at,
    expiresAt: row.expires_at,
    startedAt: row.started_at || null,
    endedAt: row.ended_at || null,
    durationSec: row.duration_sec !== null && row.duration_sec !== undefined ? Number(row.duration_sec) : null,
    seekerJoinedAt: row.seeker_joined_at || null,
    practitionerJoinedAt: row.practitioner_joined_at || null,
    endReason: row.end_reason || null,
    lastProviderError: row.last_provider_error || null,
    providerRetryCount: Number(row.provider_retry_count || 0),
    cleanedUpAt: row.cleaned_up_at || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ...(participantRole ? { participantRole } : {}),
    ...(row.practitioner_name || row.practitioner_alias
      ? { practitionerName: row.practitioner_alias || row.practitioner_name }
      : {}),
    ...(row.practitioner_category ? { practitionerCategory: row.practitioner_category } : {}),
    ...(row.practitioner_tier ? { practitionerTier: row.practitioner_tier } : {}),
    ...(tierMeta ? { practitionerTierLabel: tierMeta.label } : {}),
    ...(row.seeker_alias ? { seekerAlias: row.seeker_alias } : {}),
    ...(row.booking_status ? { bookingStatus: row.booking_status } : {}),
  };
}

function normalizeProviderFailure(err, providerName) {
  if (err instanceof VideoProviderError) {
    return err;
  }
  return new VideoProviderUnavailableError(
    `Video provider (${providerName}) failed: ${err?.message || 'unexpected error'}`,
    {
      provider: providerName,
      retryable: err?.retryable !== false,
      cause: err,
    },
  );
}

export function createVideoService({
  pool,
  config = env,
  provider = null,
  jobScheduler = null,
  nowFn = () => new Date(),
} = {}) {
  const videoProvider = createVideoProvider(config, { provider });
  const providerName = videoProvider.getProviderName();

  async function recordEvent(db, {
    videoSessionId,
    bookingId,
    eventType,
    actorId = null,
    actorRole = 'system',
    idempotencyKey = null,
    payload = {},
  }) {
    if (idempotencyKey) {
      await db.query(
        `INSERT INTO video_session_events (
           video_session_id, booking_id, event_type, actor_account_id, actor_role, idempotency_key, payload
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
         ON CONFLICT (idempotency_key) DO NOTHING`,
        [videoSessionId, bookingId, eventType, actorId, actorRole, idempotencyKey, JSON.stringify(payload || {})],
      );
      return;
    }

    await db.query(
      `INSERT INTO video_session_events (
         video_session_id, booking_id, event_type, actor_account_id, actor_role, payload
       )
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
      [videoSessionId, bookingId, eventType, actorId, actorRole, JSON.stringify(payload || {})],
    );
  }

  function resolveParticipant(actor, row) {
    if (!actor || !actor.accountId) {
      throw httpError(401, 'NOT_AUTHENTICATED', 'Authentication is required to access a video session.');
    }
    const isSeeker = actor.role === 'seeker' && row.seeker_account_id === actor.accountId;
    const isPractitioner = actor.role === 'practitioner' && row.practitioner_id === actor.accountId;
    if (!isSeeker && !isPractitioner) {
      // VibeSec anti-IDOR: never leak existence of another user's video session
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }
    return {
      role: isPractitioner ? 'practitioner' : 'seeker',
      accountId: actor.accountId,
      displayName: isPractitioner
        ? row.practitioner_alias || row.practitioner_name || 'Psychologist'
        : row.seeker_alias || 'Client',
    };
  }

  async function scheduleExpirationBestEffort(session) {
    if (!jobScheduler || typeof jobScheduler.scheduleSessionExpiration !== 'function') return;
    try {
      await jobScheduler.scheduleSessionExpiration({
        videoSessionId: session.id,
        bookingId: session.bookingId,
        expiresAt: session.expiresAt,
      });
    } catch (err) {
      logger.warn(
        `[video] failed scheduling session-expire job for session=${session.id}: ${err.message}`,
      );
    }
  }

  async function scheduleCleanupBestEffort(session) {
    if (!jobScheduler || typeof jobScheduler.scheduleSessionCleanup !== 'function') return;
    try {
      await jobScheduler.scheduleSessionCleanup({
        videoSessionId: session.id,
        bookingId: session.bookingId,
      });
    } catch (err) {
      logger.warn(
        `[video] failed scheduling session-cleanup job for session=${session.id}: ${err.message}`,
      );
    }
  }

  // --------------------------------------------------------------------------
  // 1. PROVISION VIDEO SESSION INSIDE AN EXISTING BOOKING TRANSACTION
  // --------------------------------------------------------------------------
  async function provisionSessionInTx(client, {
    booking,
    actor = { accountId: null, role: 'system' },
    allowDegraded = true,
  }) {
    if (!booking || booking.service_mode !== 'online') {
      return null;
    }

    // Idempotent check: return existing non-terminal, non-failed video session for this booking
    const existingRes = await client.query(
      `SELECT * FROM video_sessions
       WHERE booking_id = $1
         AND status NOT IN ('failed', 'cancelled', 'expired')
       ORDER BY created_at DESC
       LIMIT 1
       FOR UPDATE`,
      [booking.id],
    );
    if (existingRes.rowCount > 0) {
      return formatSessionRow(existingRes.rows[0]);
    }

    const roomId = booking.video_room_id || generateRoomId();
    const { videoCallPath, videoCallUrl } = buildInternalVideoCallLink(roomId, config);
    const { joinWindowStartsAt, expiresAt } = computeSessionWindow(
      booking.scheduled_start_at,
      booking.scheduled_end_at,
      config,
    );

    const insRes = await client.query(
      `INSERT INTO video_sessions (
         booking_id, seeker_account_id, practitioner_id, room_id, provider,
         internal_join_path, internal_join_url, status,
         scheduled_start_at, scheduled_end_at, join_window_starts_at, expires_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'created', $8, $9, $10, $11)
       RETURNING *`,
      [
        booking.id,
        booking.seeker_account_id,
        booking.practitioner_id,
        roomId,
        providerName,
        videoCallPath,
        videoCallUrl,
        booking.scheduled_start_at,
        booking.scheduled_end_at,
        joinWindowStartsAt.toISOString(),
        expiresAt.toISOString(),
      ],
    );
    let sessionRow = insRes.rows[0];

    await recordEvent(client, {
      videoSessionId: sessionRow.id,
      bookingId: booking.id,
      eventType: VIDEO_EVENT_TYPES.SESSION_CREATED,
      actorId: actor?.accountId || null,
      actorRole: actor?.role || 'system',
      idempotencyKey: `created:${sessionRow.id}`,
      payload: {
        roomId,
        provider: providerName,
        joinWindowStartsAt: joinWindowStartsAt.toISOString(),
        expiresAt: expiresAt.toISOString(),
      },
    });

    try {
      const created = await videoProvider.createRoom({
        bookingId: booking.id,
        roomId,
        scheduledStartAt: booking.scheduled_start_at,
        scheduledEndAt: booking.scheduled_end_at,
        expiresAt,
        metadata: {
          practitionerTier: booking.practitioner_tier || 'psychologist',
          serviceMode: booking.service_mode,
        },
      });

      assertVideoSessionTransition(sessionRow.status, VIDEO_SESSION_STATUS.READY);
      const updRes = await client.query(
        `UPDATE video_sessions
         SET status = 'ready',
             provider = $2,
             provider_session_id = $3,
             provider_room_url = $4,
             provider_metadata = $5::jsonb,
             last_provider_error = NULL
         WHERE id = $1
         RETURNING *`,
        [
          sessionRow.id,
          created.provider || providerName,
          created.providerSessionId || null,
          created.providerRoomUrl || null,
          JSON.stringify(created.providerMetadata || {}),
        ],
      );
      sessionRow = updRes.rows[0];

      await recordEvent(client, {
        videoSessionId: sessionRow.id,
        bookingId: booking.id,
        eventType: VIDEO_EVENT_TYPES.PROVIDER_ROOM_PROVISIONED,
        actorId: actor?.accountId || null,
        actorRole: actor?.role || 'system',
        idempotencyKey: `provisioned:${sessionRow.id}`,
        payload: {
          provider: sessionRow.provider,
          providerSessionId: sessionRow.provider_session_id,
        },
      });

      const rawJoinToken = generateOpaqueToken(24);
      const joinTokenHash = sha256Hex(rawJoinToken);
      await client.query(
        `UPDATE consultation_bookings
         SET video_room_id = COALESCE(video_room_id, $2),
             video_join_token_sha256 = COALESCE(video_join_token_sha256, $3),
             video_call_url = COALESCE(video_call_url, $4),
             video_link_sent_at = COALESCE(video_link_sent_at, now())
         WHERE id = $1`,
        [booking.id, roomId, joinTokenHash, videoCallUrl],
      );

      return formatSessionRow(sessionRow);
    } catch (rawErr) {
      const providerErr = normalizeProviderFailure(rawErr, providerName);
      logger.error(
        `[video] provider createRoom failed bookingId=${booking.id} sessionId=${sessionRow.id}: ${providerErr.message}`,
      );

      const failRes = await client.query(
        `UPDATE video_sessions
         SET status = 'failed',
             last_provider_error = $2,
             provider_retry_count = provider_retry_count + 1
         WHERE id = $1
         RETURNING *`,
        [sessionRow.id, String(providerErr.message).slice(0, 480)],
      );
      sessionRow = failRes.rows[0];

      await recordEvent(client, {
        videoSessionId: sessionRow.id,
        bookingId: booking.id,
        eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
        actorId: actor?.accountId || null,
        actorRole: actor?.role || 'system',
        payload: {
          operation: 'createRoom',
          provider: providerName,
          code: providerErr.code,
          retryable: providerErr.retryable,
          message: String(providerErr.message).slice(0, 480),
        },
      });

      if (!allowDegraded) {
        // Persist failure audit by letting caller commit or throwing with structured error
        providerErr.videoSession = formatSessionRow(sessionRow);
        throw providerErr;
      }

      return formatSessionRow(sessionRow);
    }
  }

  // --------------------------------------------------------------------------
  // 2. EXPLICIT SESSION CREATION / PROVISIONING API FOR CONFIRMED ONLINE BOOKING
  // --------------------------------------------------------------------------
  async function createSessionForBooking(actor, bookingId) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(400, 'VALIDATION_ERROR', 'A valid bookingId is required.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:createSession');
    }

    let createdSession = null;
    let deferredError = null;
    try {
      await client.query('BEGIN');

      const bRes = await client.query(
        `SELECT b.*,
                p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
                p.category AS practitioner_category,
                sp.display_alias AS seeker_alias
         FROM consultation_bookings b
         JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
         LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
         WHERE b.id = $1
         FOR UPDATE OF b`,
        [bookingId],
      );
      if (bRes.rowCount === 0) {
        throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
      }
      const booking = bRes.rows[0];
      const participant = resolveParticipant(actor, booking);

      if (booking.service_mode !== 'online') {
        throw httpError(
          400,
          'VIDEO_NOT_APPLICABLE',
          'Video sessions can only be created for online consultations.',
        );
      }
      if (!['confirmed', 'in_progress'].includes(booking.status)) {
        throw httpError(
          409,
          'BOOKING_NOT_ACTIVE_FOR_VIDEO',
          `Cannot create video session when booking is in status "${booking.status}".`,
        );
      }

      const { expiresAt } = computeSessionWindow(
        booking.scheduled_start_at,
        booking.scheduled_end_at,
        config,
      );
      if (expiresAt.getTime() <= nowFn().getTime()) {
        throw httpError(
          410,
          'VIDEO_SESSION_WINDOW_EXPIRED',
          'The consultation video session window has already expired.',
        );
      }

      try {
        createdSession = await provisionSessionInTx(client, {
          booking,
          actor,
          allowDegraded: false,
        });
        createdSession.participantRole = participant.role;
      } catch (provErr) {
        if (provErr instanceof VideoProviderError) {
          // Commit the failed session row + provider_error event so operators & retry endpoints have durable state
          deferredError = provErr;
        } else {
          throw provErr;
        }
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      // Prevent orphaned remote provider rooms if DB COMMIT failed after createRoom succeeded
      if (createdSession && createdSession.status === VIDEO_SESSION_STATUS.READY && createdSession.providerSessionId) {
        await videoProvider
          .endRoom({
            providerSessionId: createdSession.providerSessionId,
            roomId: createdSession.roomId,
            reason: 'db_commit_failed_rollback',
          })
          .catch((cleanErr) => {
            logger.warn(`[video] rollback endRoom cleanup failed for room=${createdSession.roomId}: ${cleanErr.message}`);
          });
      }
      throw mapDatabaseError(err, 'video:createSession');
    } finally {
      client.release();
    }

    if (deferredError) {
      throw deferredError;
    }

    if (createdSession && createdSession.status === VIDEO_SESSION_STATUS.READY) {
      await scheduleExpirationBestEffort(createdSession);
    }

    return createdSession;
  }

  // --------------------------------------------------------------------------
  // 3. INTERNAL SESSION LOADER WITH LAZY EXPIRATION
  // --------------------------------------------------------------------------
  async function loadSessionWithContext(db, { sessionId = null, roomId = null, lock = false }) {
    const whereClause = sessionId ? 'vs.id = $1' : 'vs.room_id = $1';
    const param = sessionId || roomId;
    const forUpdate = lock ? 'FOR UPDATE OF vs' : '';

    const res = await db.query(
      `SELECT vs.*,
              b.status AS booking_status,
              b.service_mode,
              b.practitioner_tier,
              p.full_legal_name AS practitioner_name,
              p.public_alias AS practitioner_alias,
              p.category AS practitioner_category,
              sp.display_alias AS seeker_alias
       FROM video_sessions vs
       JOIN consultation_bookings b ON b.id = vs.booking_id
       JOIN practitioner_profiles p ON p.account_id = vs.practitioner_id
       LEFT JOIN seeker_profiles sp ON sp.account_id = vs.seeker_account_id
       WHERE ${whereClause}
       LIMIT 1
       ${forUpdate}`,
      [param],
    );
    return res.rowCount > 0 ? res.rows[0] : null;
  }

  async function expireSessionRowInTx(client, row, { reason = 'session_window_expired', actorRole = 'system' } = {}) {
    if (!canTransitionVideoSession(row.status, VIDEO_SESSION_STATUS.EXPIRED)) {
      return { expired: false, row };
    }
    const nowIso = nowFn().toISOString();
    const durationSec = row.started_at
      ? Math.max(0, Math.round((new Date(nowIso).getTime() - new Date(row.started_at).getTime()) / 1000))
      : row.duration_sec;

    const upd = await client.query(
      `UPDATE video_sessions
       SET status = 'expired',
           ended_at = COALESCE(ended_at, $2::timestamptz),
           duration_sec = COALESCE(duration_sec, $3),
           end_reason = COALESCE(end_reason, $4)
       WHERE id = $1
         AND status IN ('created', 'ready', 'active', 'failed')
       RETURNING *`,
      [row.id, nowIso, durationSec ?? null, reason],
    );
    if (upd.rowCount === 0) {
      return { expired: false, row };
    }

    const updated = { ...row, ...upd.rows[0] };
    await recordEvent(client, {
      videoSessionId: row.id,
      bookingId: row.booking_id,
      eventType: VIDEO_EVENT_TYPES.SESSION_EXPIRED,
      actorId: null,
      actorRole,
      idempotencyKey: `expire:${row.id}`,
      payload: {
        previousStatus: row.status,
        reason,
        expiredAt: nowIso,
      },
    });
    return { expired: true, row: updated };
  }

  // --------------------------------------------------------------------------
  // 4. SESSION AUTHORIZATION & METADATA RETRIEVAL
  // --------------------------------------------------------------------------
  async function getAuthorizedSession(actor, { sessionId = null, roomId = null, issueToken = false } = {}) {
    if (sessionId && !UUID_RE.test(String(sessionId))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }
    if (roomId && !ROOM_ID_RE.test(String(roomId))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:authorize');
    }

    let row = null;
    let participant = null;
    let lazilyExpired = false;
    let tokenGrant = null;
    let providerError = null;
    let committed = false;

    try {
      await client.query('BEGIN');
      row = await loadSessionWithContext(client, { sessionId, roomId, lock: true });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }

      participant = resolveParticipant(actor, row);

      // Lazy expiration check guarantees expired sessions can NEVER be accessed even if worker was offline
      const nowMs = nowFn().getTime();
      const expiresMs = new Date(row.expires_at).getTime();
      if (OPEN_VIDEO_SESSION_STATUSES.has(row.status) && expiresMs <= nowMs) {
        const expResult = await expireSessionRowInTx(client, row, {
          reason: 'session_window_expired',
          actorRole: 'system',
        });
        row = expResult.row;
        lazilyExpired = expResult.expired;
      }

      if (row.status === VIDEO_SESSION_STATUS.EXPIRED) {
        await client.query('COMMIT');
        committed = true;
        throw httpError(410, 'VIDEO_SESSION_EXPIRED', 'This video consultation session has expired.');
      }
      if (row.status === VIDEO_SESSION_STATUS.ENDED) {
        await client.query('COMMIT');
        committed = true;
        throw httpError(410, 'VIDEO_SESSION_ENDED', 'This video consultation session has already ended.');
      }
      if (row.status === VIDEO_SESSION_STATUS.CANCELLED) {
        await client.query('COMMIT');
        committed = true;
        throw httpError(410, 'VIDEO_SESSION_CANCELLED', 'This video consultation session was cancelled.');
      }
      if (row.status === VIDEO_SESSION_STATUS.FAILED) {
        await client.query('COMMIT');
        committed = true;
        throw httpError(
          503,
          'VIDEO_SESSION_PROVISIONING_FAILED',
          'Video room provisioning failed for this booking. Please retry session provisioning.',
        );
      }
      if (!['confirmed', 'in_progress'].includes(row.booking_status)) {
        await client.query('COMMIT');
        committed = true;
        throw httpError(
          409,
          'BOOKING_NOT_ACTIVE_FOR_VIDEO',
          `Video session is not accessible while booking is "${row.booking_status}".`,
        );
      }

      if (issueToken) {
        const joinStartMs = new Date(row.join_window_starts_at).getTime();
        if (nowMs < joinStartMs) {
          await client.query('COMMIT');
          committed = true;
          throw httpError(
            403,
            'VIDEO_SESSION_NOT_OPEN_YET',
            'Video room is not open for joining yet.',
            { details: { joinWindowStartsAt: row.join_window_starts_at } },
          );
        }

        const formatted = formatSessionRow(row, participant.role);
        try {
          tokenGrant = await videoProvider.issueParticipantToken({
            session: formatted,
            participant,
            ttlSec: Number(config.VIDEO_TOKEN_TTL_SEC || 900),
          });

          await recordEvent(client, {
            videoSessionId: row.id,
            bookingId: row.booking_id,
            eventType: VIDEO_EVENT_TYPES.PARTICIPANT_AUTHORIZED,
            actorId: participant.accountId,
            actorRole: participant.role,
            payload: { roomId: row.room_id, tokenType: tokenGrant.tokenType },
          });

          await recordEvent(client, {
            videoSessionId: row.id,
            bookingId: row.booking_id,
            eventType: VIDEO_EVENT_TYPES.TOKEN_ISSUED,
            actorId: participant.accountId,
            actorRole: participant.role,
            payload: {
              provider: row.provider,
              tokenType: tokenGrant.tokenType,
              expiresAt: tokenGrant.expiresAt,
            },
          });
        } catch (rawErr) {
          providerError = normalizeProviderFailure(rawErr, row.provider);
          await recordEvent(client, {
            videoSessionId: row.id,
            bookingId: row.booking_id,
            eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
            actorId: participant.accountId,
            actorRole: participant.role,
            payload: {
              operation: 'issueParticipantToken',
              provider: row.provider,
              code: providerError.code,
              message: String(providerError.message).slice(0, 480),
            },
          });
        }
      }

      await client.query('COMMIT');
      committed = true;
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      if (lazilyExpired && row) {
        await scheduleCleanupBestEffort(formatSessionRow(row));
      }
      throw mapDatabaseError(err, 'video:authorize');
    } finally {
      client.release();
    }

    if (lazilyExpired && row) {
      await scheduleCleanupBestEffort(formatSessionRow(row));
    }

    if (providerError) {
      throw providerError;
    }

    const session = formatSessionRow(row, participant.role);
    if (issueToken) {
      return { session, accessToken: tokenGrant };
    }
    return session;
  }

  // --------------------------------------------------------------------------
  // 5. JOIN / START VIDEO SESSION (TRACKS START + PARTICIPANT PRESENCE)
  // --------------------------------------------------------------------------
  async function joinSession(actor, sessionId) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:join');
    }

    let updatedRow = null;
    let participant = null;
    let tokenGrant = null;
    let providerError = null;
    let lazilyExpired = false;
    let committed = false;

    try {
      await client.query('BEGIN');
      let row = await loadSessionWithContext(client, { sessionId, lock: true });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }
      participant = resolveParticipant(actor, row);

      const now = nowFn();
      const nowMs = now.getTime();
      const nowIso = now.toISOString();

      if (OPEN_VIDEO_SESSION_STATUSES.has(row.status) && new Date(row.expires_at).getTime() <= nowMs) {
        const expResult = await expireSessionRowInTx(client, row, {
          reason: 'session_window_expired',
          actorRole: 'system',
        });
        row = expResult.row;
        updatedRow = row;
        lazilyExpired = expResult.expired;
        await client.query('COMMIT');
        committed = true;
        throw httpError(410, 'VIDEO_SESSION_EXPIRED', 'This video consultation session has expired.');
      }

      if (TERMINAL_VIDEO_SESSION_STATUSES.has(row.status)) {
        throw httpError(
          409,
          'INVALID_VIDEO_SESSION_TRANSITION',
          `Cannot join video session in terminal status "${row.status}".`,
        );
      }
      if (row.status === VIDEO_SESSION_STATUS.FAILED || row.status === VIDEO_SESSION_STATUS.CREATED) {
        throw httpError(
          409,
          'VIDEO_SESSION_NOT_READY',
          `Video session is not ready to join (current status: "${row.status}").`,
        );
      }
      if (!['confirmed', 'in_progress'].includes(row.booking_status)) {
        throw httpError(
          409,
          'BOOKING_NOT_ACTIVE_FOR_VIDEO',
          `Cannot join video session while booking is "${row.booking_status}".`,
        );
      }

      if (nowMs < new Date(row.join_window_starts_at).getTime()) {
        throw httpError(
          403,
          'VIDEO_SESSION_NOT_OPEN_YET',
          'Video room is not open for joining yet.',
          { details: { joinWindowStartsAt: row.join_window_starts_at } },
        );
      }

      // Mint provider token before marking session active so provider failure does not falsely activate the session
      try {
        tokenGrant = await videoProvider.issueParticipantToken({
          session: formatSessionRow(row, participant.role),
          participant,
          ttlSec: Number(config.VIDEO_TOKEN_TTL_SEC || 900),
        });
      } catch (rawErr) {
        providerError = normalizeProviderFailure(rawErr, row.provider);
        await recordEvent(client, {
          videoSessionId: row.id,
          bookingId: row.booking_id,
          eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
          actorId: participant.accountId,
          actorRole: participant.role,
          payload: {
            operation: 'issueParticipantToken',
            provider: row.provider,
            code: providerError.code,
            message: String(providerError.message).slice(0, 480),
          },
        });
        await client.query('COMMIT');
        committed = true;
        throw providerError;
      }

      const wasReady = row.status === VIDEO_SESSION_STATUS.READY;
      if (wasReady) {
        assertVideoSessionTransition(row.status, VIDEO_SESSION_STATUS.ACTIVE);
      }

      const joinCol = participant.role === 'practitioner' ? 'practitioner_joined_at' : 'seeker_joined_at';
      const updRes = await client.query(
        `UPDATE video_sessions
         SET status = 'active',
             started_at = COALESCE(started_at, $2::timestamptz),
             ${joinCol} = COALESCE(${joinCol}, $2::timestamptz)
         WHERE id = $1
         RETURNING *`,
        [row.id, nowIso],
      );
      updatedRow = { ...row, ...updRes.rows[0] };

      if (wasReady) {
        await recordEvent(client, {
          videoSessionId: row.id,
          bookingId: row.booking_id,
          eventType: VIDEO_EVENT_TYPES.SESSION_STARTED,
          actorId: participant.accountId,
          actorRole: participant.role,
          idempotencyKey: `started:${row.id}`,
          payload: { startedAt: updatedRow.started_at },
        });

        // Transition parent booking confirmed -> in_progress when first participant starts call
        if (row.booking_status === 'confirmed') {
          const bkUpd = await client.query(
            `UPDATE consultation_bookings
             SET status = 'in_progress',
                 started_at = COALESCE(started_at, $2::timestamptz),
                 version = version + 1
             WHERE id = $1 AND status = 'confirmed'
             RETURNING id`,
            [row.booking_id, nowIso],
          );
          if (bkUpd.rowCount > 0) {
            await client.query(
              `INSERT INTO booking_status_history (booking_id, from_status, to_status, changed_by_id, changed_by_role, reason, metadata)
               VALUES ($1, 'confirmed', 'in_progress', $2, $3, 'Video session started', $4::jsonb)`,
              [
                row.booking_id,
                participant.accountId,
                participant.role,
                JSON.stringify({ videoSessionId: row.id, roomId: row.room_id }),
              ],
            );
            updatedRow.booking_status = 'in_progress';
          }
        }
      }

      await recordEvent(client, {
        videoSessionId: row.id,
        bookingId: row.booking_id,
        eventType: VIDEO_EVENT_TYPES.PARTICIPANT_JOINED,
        actorId: participant.accountId,
        actorRole: participant.role,
        payload: { joinedAt: nowIso, role: participant.role },
      });

      await client.query('COMMIT');
      committed = true;
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      if (lazilyExpired) {
        await scheduleCleanupBestEffort({ id: sessionId, bookingId: updatedRow?.booking_id });
      }
      throw mapDatabaseError(err, 'video:join');
    } finally {
      client.release();
    }

    return {
      session: formatSessionRow(updatedRow, participant.role),
      accessToken: tokenGrant,
    };
  }

  // --------------------------------------------------------------------------
  // 6. RECORD PARTICIPANT LEAVE EVENT
  // --------------------------------------------------------------------------
  async function leaveSession(actor, sessionId) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:leave');
    }

    try {
      await client.query('BEGIN');
      const row = await loadSessionWithContext(client, { sessionId, lock: true });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }
      const participant = resolveParticipant(actor, row);

      if (TERMINAL_VIDEO_SESSION_STATUSES.has(row.status)) {
        throw httpError(
          409,
          'INVALID_VIDEO_SESSION_TRANSITION',
          `Cannot record leave event for video session in terminal status "${row.status}".`,
        );
      }

      await recordEvent(client, {
        videoSessionId: row.id,
        bookingId: row.booking_id,
        eventType: VIDEO_EVENT_TYPES.PARTICIPANT_LEFT,
        actorId: participant.accountId,
        actorRole: participant.role,
        payload: { leftAt: nowFn().toISOString(), status: row.status },
      });
      await client.query('COMMIT');
      return { sessionId: row.id, status: row.status, leftRecorded: true };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'video:leave');
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 7. END VIDEO SESSION (TRACKS END + DURATION + CLOSES PROVIDER ROOM)
  // --------------------------------------------------------------------------
  async function endSession(actor, sessionId, body = {}) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    const endReason = String(body.reason || 'completed_by_participant').trim().slice(0, 160) || 'completed_by_participant';
    const markBookingCompleted = body.markBookingCompleted !== false;

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:end');
    }

    let endedRow = null;
    let participant = null;

    try {
      await client.query('BEGIN');
      const row = await loadSessionWithContext(client, { sessionId, lock: true });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }
      participant = resolveParticipant(actor, row);

      assertVideoSessionTransition(row.status, VIDEO_SESSION_STATUS.ENDED);

      const now = nowFn();
      const nowIso = now.toISOString();
      const durationSec = row.started_at
        ? Math.max(0, Math.round((now.getTime() - new Date(row.started_at).getTime()) / 1000))
        : 0;

      const updRes = await client.query(
        `UPDATE video_sessions
         SET status = 'ended',
             ended_at = $2::timestamptz,
             duration_sec = $3,
             ended_by_account_id = $4,
             end_reason = $5
         WHERE id = $1
         RETURNING *`,
        [row.id, nowIso, durationSec, participant.accountId, endReason],
      );
      endedRow = { ...row, ...updRes.rows[0] };

      await recordEvent(client, {
        videoSessionId: row.id,
        bookingId: row.booking_id,
        eventType: VIDEO_EVENT_TYPES.SESSION_ENDED,
        actorId: participant.accountId,
        actorRole: participant.role,
        idempotencyKey: `ended:${row.id}`,
        payload: {
          endedAt: nowIso,
          durationSec,
          reason: endReason,
        },
      });

      if (markBookingCompleted && participant.role === 'practitioner' && row.booking_status === 'in_progress') {
        const bkUpd = await client.query(
          `UPDATE consultation_bookings
           SET status = 'completed',
               completed_at = COALESCE(completed_at, $2::timestamptz),
               version = version + 1
           WHERE id = $1 AND status = 'in_progress'
           RETURNING id`,
          [row.booking_id, nowIso],
        );
        if (bkUpd.rowCount > 0) {
          await client.query(
            `INSERT INTO booking_status_history (booking_id, from_status, to_status, changed_by_id, changed_by_role, reason, metadata)
             VALUES ($1, 'in_progress', 'completed', $2, 'practitioner', $3, $4::jsonb)`,
            [
              row.booking_id,
              participant.accountId,
              endReason,
              JSON.stringify({ videoSessionId: row.id, durationSec }),
            ],
          );
          endedRow.booking_status = 'completed';
        }
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'video:end');
    } finally {
      client.release();
    }

    // Best-effort remote room termination after DB commit (cleanup job retries if provider is down)
    let providerCloseStatus = 'closed';
    try {
      await videoProvider.endRoom({
        providerSessionId: endedRow.provider_session_id,
        roomId: endedRow.room_id,
        reason: endReason,
      });
      await recordEvent(pool, {
        videoSessionId: endedRow.id,
        bookingId: endedRow.booking_id,
        eventType: VIDEO_EVENT_TYPES.PROVIDER_ROOM_CLOSED,
        actorId: participant.accountId,
        actorRole: participant.role,
        idempotencyKey: `closed:${endedRow.id}`,
        payload: { provider: endedRow.provider, reason: endReason },
      }).catch(() => {});
    } catch (rawErr) {
      providerCloseStatus = 'close_pending_cleanup';
      const provErr = normalizeProviderFailure(rawErr, endedRow.provider);
      logger.warn(`[video] provider endRoom failed for session=${endedRow.id}: ${provErr.message}`);
      await recordEvent(pool, {
        videoSessionId: endedRow.id,
        bookingId: endedRow.booking_id,
        eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
        actorId: participant.accountId,
        actorRole: participant.role,
        payload: {
          operation: 'endRoom',
          provider: endedRow.provider,
          code: provErr.code,
          message: String(provErr.message).slice(0, 480),
        },
      }).catch(() => {});
    }

    const formatted = formatSessionRow(endedRow, participant.role);
    await scheduleCleanupBestEffort(formatted);
    return { session: formatted, providerCloseStatus };
  }

  // --------------------------------------------------------------------------
  // 8. RETRY FAILED PROVIDER PROVISIONING
  // --------------------------------------------------------------------------
  async function retrySessionProvisioning(actor, sessionId) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:retry');
    }

    let updatedRow = null;
    let participant = null;
    let providerErr = null;
    let lazilyExpiredRow = null;
    let newlyProvisionedRoom = null;
    let committed = false;

    try {
      await client.query('BEGIN');
      const row = await loadSessionWithContext(client, { sessionId, lock: true });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }
      participant = resolveParticipant(actor, row);

      if (row.status !== VIDEO_SESSION_STATUS.FAILED) {
        throw httpError(
          409,
          'INVALID_VIDEO_SESSION_TRANSITION',
          `Only failed video sessions can be retried (current status: "${row.status}").`,
        );
      }
      if (!['confirmed', 'in_progress'].includes(row.booking_status)) {
        throw httpError(
          409,
          'BOOKING_NOT_ACTIVE_FOR_VIDEO',
          `Booking is in status "${row.booking_status}" and cannot provision video.`,
        );
      }
      if (new Date(row.expires_at).getTime() <= nowFn().getTime()) {
        const expRes = await expireSessionRowInTx(client, row, { reason: 'session_window_expired', actorRole: 'system' });
        if (expRes.expired) lazilyExpiredRow = expRes.row;
        await client.query('COMMIT');
        committed = true;
        throw httpError(410, 'VIDEO_SESSION_EXPIRED', 'This video consultation session has expired.');
      }

      try {
        const created = await videoProvider.createRoom({
          bookingId: row.booking_id,
          roomId: row.room_id,
          scheduledStartAt: row.scheduled_start_at,
          scheduledEndAt: row.scheduled_end_at,
          expiresAt: row.expires_at,
        });
        if (created?.providerSessionId) {
          newlyProvisionedRoom = { providerSessionId: created.providerSessionId, roomId: row.room_id };
        }
        assertVideoSessionTransition(row.status, VIDEO_SESSION_STATUS.READY);
        const upd = await client.query(
          `UPDATE video_sessions
           SET status = 'ready',
               provider = $2,
               provider_session_id = $3,
               provider_room_url = $4,
               provider_metadata = $5::jsonb,
               last_provider_error = NULL
           WHERE id = $1
           RETURNING *`,
          [
            row.id,
            created.provider || providerName,
            created.providerSessionId || null,
            created.providerRoomUrl || null,
            JSON.stringify(created.providerMetadata || {}),
          ],
        );
        updatedRow = { ...row, ...upd.rows[0] };

        await client.query(
          `UPDATE consultation_bookings
           SET video_room_id = COALESCE(video_room_id, $2),
               video_call_url = COALESCE(video_call_url, $3),
               video_link_sent_at = COALESCE(video_link_sent_at, now())
           WHERE id = $1`,
          [row.booking_id, row.room_id, row.internal_join_url],
        );

        await recordEvent(client, {
          videoSessionId: row.id,
          bookingId: row.booking_id,
          eventType: VIDEO_EVENT_TYPES.PROVIDER_ROOM_PROVISIONED,
          actorId: participant.accountId,
          actorRole: participant.role,
          payload: { retryAttempt: Number(row.provider_retry_count || 0) + 1, providerSessionId: updatedRow.provider_session_id },
        });
      } catch (rawErr) {
        providerErr = normalizeProviderFailure(rawErr, providerName);
        await client.query(
          `UPDATE video_sessions
           SET last_provider_error = $2,
               provider_retry_count = provider_retry_count + 1
           WHERE id = $1`,
          [row.id, String(providerErr.message).slice(0, 480)],
        );
        await recordEvent(client, {
          videoSessionId: row.id,
          bookingId: row.booking_id,
          eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
          actorId: participant.accountId,
          actorRole: participant.role,
          payload: {
            operation: 'retryCreateRoom',
            provider: providerName,
            code: providerErr.code,
            message: String(providerErr.message).slice(0, 480),
          },
        });
      }

      await client.query('COMMIT');
      committed = true;
      newlyProvisionedRoom = null;
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      if (newlyProvisionedRoom) {
        await videoProvider
          .endRoom({
            providerSessionId: newlyProvisionedRoom.providerSessionId,
            roomId: newlyProvisionedRoom.roomId,
            reason: 'db_commit_failed_rollback',
          })
          .catch((cleanErr) => {
            logger.warn(
              `[video] retry rollback endRoom cleanup failed for room=${newlyProvisionedRoom.roomId}: ${cleanErr.message}`,
            );
          });
      }
      if (lazilyExpiredRow) {
        await scheduleCleanupBestEffort(formatSessionRow(lazilyExpiredRow));
      }
      throw mapDatabaseError(err, 'video:retry');
    } finally {
      client.release();
    }

    if (providerErr) {
      throw providerErr;
    }

    const formatted = formatSessionRow(updatedRow, participant.role);
    await scheduleExpirationBestEffort(formatted);
    return formatted;
  }

  // --------------------------------------------------------------------------
  // 9. LIST LIFECYCLE EVENTS FOR AN AUTHORIZED SESSION
  // --------------------------------------------------------------------------
  async function listSessionEvents(actor, sessionId) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
    }

    try {
      const row = await loadSessionWithContext(pool, { sessionId, lock: false });
      if (!row) {
        throw httpError(404, 'VIDEO_SESSION_NOT_FOUND', 'Video consultation session not found.');
      }
      resolveParticipant(actor, row);

      const evRes = await pool.query(
        `SELECT id, video_session_id, booking_id, event_type, actor_account_id, actor_role, payload, created_at
         FROM video_session_events
         WHERE video_session_id = $1
         ORDER BY created_at ASC`,
        [sessionId],
      );
      return {
        sessionId,
        bookingId: row.booking_id,
        status: row.status,
        events: evRes.rows.map((e) => ({
          id: e.id,
          eventType: e.event_type,
          actorAccountId: e.actor_account_id || null,
          actorRole: e.actor_role,
          payload: e.payload || {},
          createdAt: e.created_at,
        })),
      };
    } catch (err) {
      throw mapDatabaseError(err, 'video:listEvents');
    }
  }

  // --------------------------------------------------------------------------
  // 10. TRANSACTIONAL CANCELLATION HOOK (CALLED WHEN BOOKING IS CANCELLED/NO-SHOW)
  // --------------------------------------------------------------------------
  async function cancelSessionsForBookingInTx(client, { bookingId, actor = { accountId: null, role: 'system' }, reason = 'booking_cancelled' }) {
    const res = await client.query(
      `SELECT * FROM video_sessions
       WHERE booking_id = $1
         AND status IN ('created', 'ready', 'active', 'failed')
       FOR UPDATE`,
      [bookingId],
    );
    const cancelled = [];
    const nowIso = nowFn().toISOString();
    for (const row of res.rows) {
      const nextStatus = row.status === VIDEO_SESSION_STATUS.ACTIVE
        ? VIDEO_SESSION_STATUS.ENDED
        : VIDEO_SESSION_STATUS.CANCELLED;
      const durationSec =
        nextStatus === VIDEO_SESSION_STATUS.ENDED && row.started_at
          ? Math.max(0, Math.round((new Date(nowIso).getTime() - new Date(row.started_at).getTime()) / 1000))
          : row.duration_sec;

      await client.query(
        `UPDATE video_sessions
         SET status = $2,
             ended_at = COALESCE(ended_at, $3::timestamptz),
             duration_sec = COALESCE(duration_sec, $4),
             ended_by_account_id = COALESCE(ended_by_account_id, $5),
             end_reason = COALESCE(end_reason, $6)
         WHERE id = $1`,
        [row.id, nextStatus, nowIso, durationSec ?? null, actor?.accountId || null, reason],
      );

      await recordEvent(client, {
        videoSessionId: row.id,
        bookingId,
        eventType: nextStatus === VIDEO_SESSION_STATUS.ENDED ? VIDEO_EVENT_TYPES.SESSION_ENDED : VIDEO_EVENT_TYPES.SESSION_CANCELLED,
        actorId: actor?.accountId || null,
        actorRole: actor?.role || 'system',
        idempotencyKey: `booking-cancel:${row.id}`,
        payload: { reason, previousStatus: row.status, nextStatus },
      });

      cancelled.push({
        id: row.id,
        bookingId,
        roomId: row.room_id,
        provider: row.provider,
        providerSessionId: row.provider_session_id,
        status: nextStatus,
      });
    }
    return cancelled;
  }

  async function closeProviderRoomsBestEffort(sessions = [], reason = 'booking_cancelled') {
    for (const s of sessions) {
      try {
        await videoProvider.endRoom({
          providerSessionId: s.providerSessionId,
          roomId: s.roomId,
          reason,
        });
        await recordEvent(pool, {
          videoSessionId: s.id,
          bookingId: s.bookingId,
          eventType: VIDEO_EVENT_TYPES.PROVIDER_ROOM_CLOSED,
          actorRole: 'system',
          idempotencyKey: `closed:${s.id}`,
          payload: { reason },
        }).catch(() => {});
      } catch (err) {
        logger.warn(`[video] best-effort endRoom failed for session=${s.id}: ${err.message}`);
      }
      await scheduleCleanupBestEffort(s);
    }
  }

  // --------------------------------------------------------------------------
  // 11. BACKGROUND WORKER OPERATIONS (IDEMPOTENT EXPIRATION & CLEANUP)
  // --------------------------------------------------------------------------
  async function expireSession(sessionId, { reason = 'session_window_expired', actorRole = 'worker' } = {}) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      return { expired: false, skipped: true, reason: 'invalid_id' };
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'video:expireSession');
    }

    let result = { expired: false, sessionId };
    let expiredRow = null;

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT * FROM video_sessions WHERE id = $1 FOR UPDATE`,
        [sessionId],
      );
      if (res.rowCount === 0) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: 'not_found' };
      }
      const row = res.rows[0];
      if (!OPEN_VIDEO_SESSION_STATUSES.has(row.status)) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: `already_${row.status}`, status: row.status };
      }
      if (new Date(row.expires_at).getTime() > nowFn().getTime()) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: 'not_due_yet', expiresAt: row.expires_at };
      }

      const exp = await expireSessionRowInTx(client, row, { reason, actorRole });
      await client.query('COMMIT');
      if (exp.expired) {
        expiredRow = exp.row;
        result = { expired: true, sessionId: row.id, bookingId: row.booking_id, previousStatus: row.status };
      }
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'video:expireSession');
    } finally {
      client.release();
    }

    if (expiredRow) {
      await closeProviderRoomsBestEffort(
        [
          {
            id: expiredRow.id,
            bookingId: expiredRow.booking_id,
            roomId: expiredRow.room_id,
            provider: expiredRow.provider,
            providerSessionId: expiredRow.provider_session_id,
          },
        ],
        reason,
      );
    }

    return result;
  }

  async function expireStaleSessions({ limit = 50, actorRole = 'worker' } = {}) {
    try {
      const nowIso = nowFn().toISOString();
      const dueRes = await pool.query(
        `SELECT id FROM video_sessions
         WHERE status IN ('created', 'ready', 'active')
           AND expires_at <= $1::timestamptz
         ORDER BY expires_at ASC
         LIMIT $2`,
        [nowIso, Math.max(1, Math.min(200, Number(limit) || 50))],
      );

      let expiredCount = 0;
      let failedCount = 0;
      const expiredIds = [];
      for (const r of dueRes.rows) {
        try {
          const res = await expireSession(r.id, { reason: 'session_window_expired', actorRole });
          if (res.expired) {
            expiredCount += 1;
            expiredIds.push(r.id);
          }
        } catch (itemErr) {
          failedCount += 1;
          logger.warn(`[video] sweep expireSession failed for session=${r.id}: ${itemErr.message}`);
        }
      }
      return { scanned: dueRes.rowCount, expiredCount, failedCount, expiredIds };
    } catch (err) {
      throw mapDatabaseError(err, 'video:expireStaleSessions');
    }
  }

  async function cleanupSession(sessionId, { actorRole = 'worker', maxRetries = null } = {}) {
    if (!UUID_RE.test(String(sessionId || ''))) {
      return { cleaned: false, skipped: true, reason: 'invalid_id' };
    }

    let row;
    try {
      const res = await pool.query(`SELECT * FROM video_sessions WHERE id = $1 LIMIT 1`, [sessionId]);
      if (res.rowCount === 0) {
        return { cleaned: false, skipped: true, reason: 'not_found' };
      }
      row = res.rows[0];
    } catch (err) {
      throw mapDatabaseError(err, 'video:cleanupSession');
    }

    if (row.cleaned_up_at) {
      return { cleaned: false, skipped: true, reason: 'already_cleaned', cleanedUpAt: row.cleaned_up_at };
    }
    if (!['ended', 'expired', 'cancelled', 'failed'].includes(row.status)) {
      return { cleaned: false, skipped: true, reason: `status_${row.status}_not_cleanable` };
    }
    // Never prematurely clean up a failed session whose join window has not expired yet (still retryable by participant)
    if (
      row.status === VIDEO_SESSION_STATUS.FAILED &&
      row.expires_at &&
      new Date(row.expires_at).getTime() > nowFn().getTime()
    ) {
      return { cleaned: false, skipped: true, reason: 'failed_still_retryable' };
    }
    // Cap sweep retry storms so a permanently failing remote room cannot overflow SMALLINT provider_retry_count
    if (maxRetries !== null && Number(row.provider_retry_count || 0) >= Number(maxRetries)) {
      return { cleaned: false, skipped: true, reason: 'max_cleanup_retries_reached' };
    }

    // Call provider cleanup OUTSIDE DB transaction; if provider fails, record error & rethrow for BullMQ retry!
    let providerCleanupMeta = {};
    try {
      const res = await videoProvider.cleanupRoom({
        providerSessionId: row.provider_session_id,
        roomId: row.room_id,
      });
      providerCleanupMeta = res?.providerMetadata || {};
    } catch (rawErr) {
      const provErr = normalizeProviderFailure(rawErr, row.provider);
      logger.error(`[video] cleanupRoom failed for session=${row.id}: ${provErr.message}`);
      await pool
        .query(
          `UPDATE video_sessions
           SET last_provider_error = $2,
               provider_retry_count = provider_retry_count + 1
           WHERE id = $1`,
          [row.id, String(provErr.message).slice(0, 480)],
        )
        .catch(() => {});
      await recordEvent(pool, {
        videoSessionId: row.id,
        bookingId: row.booking_id,
        eventType: VIDEO_EVENT_TYPES.PROVIDER_ERROR,
        actorRole,
        payload: {
          operation: 'cleanupRoom',
          provider: row.provider,
          code: provErr.code,
          message: String(provErr.message).slice(0, 480),
        },
      }).catch(() => {});
      throw provErr;
    }

    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');
      const nowIso = nowFn().toISOString();
      const upd = await client.query(
        `UPDATE video_sessions
         SET cleaned_up_at = $2::timestamptz
         WHERE id = $1 AND cleaned_up_at IS NULL
         RETURNING id, cleaned_up_at`,
        [row.id, nowIso],
      );
      if (upd.rowCount > 0) {
        await recordEvent(client, {
          videoSessionId: row.id,
          bookingId: row.booking_id,
          eventType: VIDEO_EVENT_TYPES.SESSION_CLEANED_UP,
          actorRole,
          idempotencyKey: `cleanup:${row.id}`,
          payload: {
            cleanedUpAt: nowIso,
            provider: row.provider,
            providerMetadata: providerCleanupMeta,
          },
        });
      }
      await client.query('COMMIT');
      return {
        cleaned: upd.rowCount > 0,
        skipped: upd.rowCount === 0,
        sessionId: row.id,
        cleanedUpAt: upd.rows[0]?.cleaned_up_at || nowIso,
      };
    } catch (err) {
      await client?.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'video:cleanupSession');
    } finally {
      client?.release();
    }
  }

  async function cleanupExpiredSessions({ limit = 50, actorRole = 'worker', maxRetries = null } = {}) {
    const retryCap = Math.max(1, Number(maxRetries ?? config.VIDEO_CLEANUP_MAX_RETRIES ?? 10));
    try {
      const nowIso = nowFn().toISOString();
      const dueRes = await pool.query(
        `SELECT id FROM video_sessions
         WHERE cleaned_up_at IS NULL
           AND status IN ('ended', 'expired', 'cancelled', 'failed')
           AND provider_retry_count < $2
           AND (status <> 'failed' OR expires_at <= $3::timestamptz)
         ORDER BY updated_at ASC
         LIMIT $1`,
        [Math.max(1, Math.min(200, Number(limit) || 50)), retryCap, nowIso],
      );

      let cleanedCount = 0;
      let failedCount = 0;
      const cleanedIds = [];
      for (const r of dueRes.rows) {
        try {
          const res = await cleanupSession(r.id, { actorRole, maxRetries: retryCap });
          if (res.cleaned) {
            cleanedCount += 1;
            cleanedIds.push(r.id);
          }
        } catch (err) {
          failedCount += 1;
          logger.warn(`[video] sweep cleanup failed for session=${r.id}: ${err.message}`);
        }
      }
      return { scanned: dueRes.rowCount, cleanedCount, failedCount, cleanedIds };
    } catch (err) {
      throw mapDatabaseError(err, 'video:cleanupExpiredSessions');
    }
  }

  return {
    provider: videoProvider,
    computeSessionWindow: (s, e) => computeSessionWindow(s, e, config),
    provisionSessionInTx,
    createSessionForBooking,
    getSessionById: (actor, sessionId) => getAuthorizedSession(actor, { sessionId, issueToken: false }),
    getSessionByRoomId: (actor, roomId) => getAuthorizedSession(actor, { roomId, issueToken: false }),
    authorizeAndIssueToken: (actor, sessionId) => getAuthorizedSession(actor, { sessionId, issueToken: true }),
    joinSession,
    leaveSession,
    endSession,
    retrySessionProvisioning,
    listSessionEvents,
    cancelSessionsForBookingInTx,
    closeProviderRoomsBestEffort,
    expireSession,
    expireStaleSessions,
    cleanupSession,
    cleanupExpiredSessions,
  };
}
