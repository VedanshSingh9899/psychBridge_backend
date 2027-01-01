// backend/src/modules/bookings/service.js
// PsycBridge Booking Lifecycle, Practitioner Availability, State Machine & Video Integration Service.
// - Strictly 3 client service modes: 'online', 'offline', 'at_home' (NO 'hybrid')
// - At Home marked as Premium service with extra pricing, exclusive to 'psychologist_gold' tier
// - Transactional concurrency control (advisory xact lock + DB EXCLUDE gist constraint)
// - Booking state machine with append-only `booking_status_history`
// - Practitioner availability slot validation & management
// - Booking hold expiration (lazy + BullMQ background worker)
// - Delegates online video session provisioning & access to provider-agnostic `video/service.js`
// - Preserves 100% compatibility with `payments/service.js` (`confirmBookingInTx`, `dispatchBookingNotifications`).

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { createOtpDeliveryService } from '../../services/notifications/otpDelivery.service.js';
import {
  generateOpaqueToken,
  maskAddressLine,
  sealField,
  sha256Hex,
  unsealField,
} from '../../utils/crypto.js';
import logger from '../../utils/logger.js';
import { createPaymentGateway } from '../payments/gateway.js';
import {
  CLIENT_SERVICE_MODE_META,
  CLIENT_SERVICE_MODE_SET,
  CLIENT_SERVICE_MODES,
  DEFAULT_AT_HOME_SURCHARGE_INR,
  getTierMeta,
  normalizeClientServiceModes,
  PRACTITIONER_TIER_META,
  PRACTITIONER_TIER_SET,
} from '../professionals/constants.js';
import { httpError } from '../professionals/validators.js';
import { buildInternalVideoCallLink, createVideoService } from '../video/service.js';
import {
  computeBookableSlotsForDate,
  istDateMinutesToUtcDate,
  validateAvailabilitySlotInput,
  validatePractitionerAvailabilityForWindow,
} from './availability.js';
import { mapDatabaseError } from './middleware.js';
import {
  assertBookingTransition,
  BOOKING_STATUS,
  BOOKING_STATUS_SET,
  EXPIRABLE_BOOKING_STATUSES,
} from './stateMachine.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROOM_ID_RE = /^pb-call-[a-f0-9]{16}$/i;
const ALLOWED_DURATIONS = new Set([30, 45, 60]);

export { buildInternalVideoCallLink };

export function computeBookingPricing({
  sessionFeeInr,
  practitionerTier,
  atHomeSurchargeInr,
  serviceMode,
  config = env,
}) {
  const tierMeta = getTierMeta(practitionerTier);
  const rawBase = Number(sessionFeeInr || 0);
  const baseFeeInr = rawBase > 0 ? rawBase : tierMeta.defaultBaseFeeInr;
  const configuredSurcharge =
    atHomeSurchargeInr !== null && atHomeSurchargeInr !== undefined
      ? Number(atHomeSurchargeInr)
      : Number(config.AT_HOME_PREMIUM_SURCHARGE_INR) || DEFAULT_AT_HOME_SURCHARGE_INR;
  const servicePremiumInr = serviceMode === 'at_home' ? Math.max(0, configuredSurcharge) : 0;
  const totalFeeInr = baseFeeInr + servicePremiumInr;

  return {
    baseFeeInr,
    servicePremiumInr,
    totalFeeInr,
    isPremiumService: serviceMode === 'at_home',
    currency: 'INR',
  };
}

export function computeBookingExpiresAt(startDate, nowDate = new Date(), config = env) {
  const holdMinutes = Math.max(1, Number(config.BOOKING_PAYMENT_HOLD_MINUTES ?? 15));
  const holdUntilMs = nowDate.getTime() + holdMinutes * 60 * 1000;
  // Never keep an unpaid hold past the scheduled start time itself
  const effectiveMs = Math.min(holdUntilMs, Math.max(nowDate.getTime() + 60 * 1000, startDate.getTime()));
  return new Date(effectiveMs);
}

export function createBookingsService({
  pool,
  config = env,
  gateway = null,
  otpDelivery = null,
  videoService = null,
  jobScheduler = null,
  fetchImpl = globalThis.fetch,
  nowFn = () => new Date(),
}) {
  const paymentGateway = gateway || createPaymentGateway(config, { fetchImpl });
  const deliverySvc = otpDelivery || createOtpDeliveryService(config, { fetchImpl });
  const video =
    videoService ||
    createVideoService({
      pool,
      config,
      jobScheduler,
      nowFn,
    });

  async function writeAudit(db, {
    actorId = null,
    actorRole = 'seeker',
    action,
    targetType,
    targetId = null,
    reason = null,
    metadata = {},
    meta = {},
  }) {
    await db.query(
      `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason, metadata, ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
      [actorId, actorRole, action, targetType, targetId, reason, JSON.stringify(metadata), meta.ipHash || null],
    );
  }

  async function recordStatusHistory(db, {
    bookingId,
    fromStatus = null,
    toStatus,
    changedById = null,
    changedByRole = 'system',
    reason = null,
    metadata = {},
  }) {
    await db.query(
      `INSERT INTO booking_status_history (
         booking_id, from_status, to_status, changed_by_id, changed_by_role, reason, metadata
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
      [bookingId, fromStatus, toStatus, changedById, changedByRole, reason, JSON.stringify(metadata || {})],
    );
  }

  async function schedulePostBookingCreationJobs({ bookingId, expiresAt }) {
    if (!jobScheduler || typeof jobScheduler.scheduleBookingExpiration !== 'function') return;
    try {
      await jobScheduler.scheduleBookingExpiration({ bookingId, expiresAt });
    } catch (err) {
      logger.warn(`[bookings] failed scheduling booking-expire job for booking=${bookingId}: ${err.message}`);
    }
  }

  async function schedulePostConfirmationJobs({ booking, videoSession = null }) {
    if (!jobScheduler) return;
    if (typeof jobScheduler.cancelBookingExpiration === 'function') {
      await jobScheduler.cancelBookingExpiration(booking.id).catch(() => {});
    }
    if (typeof jobScheduler.scheduleSessionReminder === 'function') {
      try {
        await jobScheduler.scheduleSessionReminder({
          bookingId: booking.id,
          scheduledStartAt: booking.scheduledStartAt,
        });
      } catch (err) {
        logger.warn(`[bookings] failed scheduling session-reminder job for booking=${booking.id}: ${err.message}`);
      }
    }
    if (videoSession && typeof jobScheduler.scheduleSessionExpiration === 'function') {
      try {
        await jobScheduler.scheduleSessionExpiration({
          videoSessionId: videoSession.id,
          bookingId: booking.id,
          expiresAt: videoSession.expiresAt,
        });
      } catch (err) {
        logger.warn(`[bookings] failed scheduling session-expire job for session=${videoSession.id}: ${err.message}`);
      }
    }
  }

  async function cancelScheduledBookingJobs(bookingId) {
    if (!jobScheduler) return;
    if (typeof jobScheduler.cancelBookingExpiration === 'function') {
      await jobScheduler.cancelBookingExpiration(bookingId).catch(() => {});
    }
    if (typeof jobScheduler.cancelSessionReminder === 'function') {
      await jobScheduler.cancelSessionReminder(bookingId).catch(() => {});
    }
  }

  function getCatalog() {
    const defaultSurcharge =
      Number(config.AT_HOME_PREMIUM_SURCHARGE_INR) || DEFAULT_AT_HOME_SURCHARGE_INR;
    return {
      serviceModes: CLIENT_SERVICE_MODES.map((id) => ({
        ...CLIENT_SERVICE_MODE_META[id],
        ...(id === 'at_home' ? { defaultSurchargeInr: defaultSurcharge } : {}),
      })),
      tiers: Object.values(PRACTITIONER_TIER_META),
      defaultAtHomeSurchargeInr: defaultSurcharge,
      paymentGateway: paymentGateway.getPublicConfig(),
    };
  }

  // --------------------------------------------------------------------------
  // 1. PUBLIC VERIFIED PRACTITIONER DIRECTORY (CLIENT BOOKING FLOW)
  // --------------------------------------------------------------------------
  async function listPractitioners(query = {}) {
    const rawMode = String(query.serviceMode || query.mode || '').trim().toLowerCase();
    if (rawMode === 'hybrid') {
      throw httpError(
        400,
        'INVALID_SERVICE_MODE',
        'Hybrid is not a client booking option. Choose Online, Offline, or At Home (Premium).',
      );
    }
    const serviceModeFilter = rawMode && CLIENT_SERVICE_MODE_SET.has(rawMode) ? rawMode : null;
    if (rawMode && !serviceModeFilter) {
      throw httpError(
        400,
        'INVALID_SERVICE_MODE',
        'serviceMode must be one of: online, offline, at_home.',
      );
    }

    const rawTier = String(query.tier || '').trim().toLowerCase();
    const tierFilter = rawTier && PRACTITIONER_TIER_SET.has(rawTier) ? rawTier : null;
    const langFilter = String(query.lang || '').trim().toLowerCase();
    const search = String(query.q || '').trim().toLowerCase();

    let res;
    try {
      res = await pool.query(
        `SELECT a.id AS account_id,
                p.full_legal_name, p.public_alias, p.base_city, p.base_state,
                p.category, p.is_student_intern, p.languages, p.focus_areas, p.therapeutic_approaches,
                p.consultation_mode, p.practitioner_tier, p.service_modes,
                p.at_home_surcharge_inr, p.session_fee_inr, p.short_bio,
                p.availability_mode,
                c.highest_qualification, c.experience_years, c.statutory_group,
                addr.clinic_name, addr.city AS clinic_city, addr.state AS clinic_state, addr.pincode AS clinic_pincode
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         LEFT JOIN practitioner_credentials c ON c.practitioner_id = a.id
         LEFT JOIN practitioner_addresses addr
           ON addr.practitioner_id = a.id AND addr.address_kind = 'practice_clinic' AND addr.is_public = TRUE
         WHERE a.primary_role = 'practitioner'
           AND a.status = 'active'
           AND p.verification_stage = 'verified'
           AND p.is_publicly_listed = TRUE
         ORDER BY
           CASE WHEN p.practitioner_tier = 'psychologist_gold' THEN 0 ELSE 1 END,
           COALESCE(c.experience_years, 0) DESC,
           p.full_legal_name ASC`,
      );
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:listPractitioners');
    }

    const items = [];
    for (const row of res.rows) {
      const isPeerOrIntern =
        Boolean(row.is_student_intern) ||
        String(row.category || '').toLowerCase().includes('peer listener');
      const rawTier = PRACTITIONER_TIER_SET.has(row.practitioner_tier)
        ? row.practitioner_tier
        : 'psychologist';
      const tier = isPeerOrIntern ? 'psychologist' : rawTier;
      const tierMeta = getTierMeta(tier);
      const availableServiceModes = normalizeClientServiceModes({
        serviceModes: row.service_modes,
        consultationMode: row.consultation_mode,
        tier,
      });

      if (tierFilter && tier !== tierFilter) continue;
      if (serviceModeFilter && !availableServiceModes.includes(serviceModeFilter)) continue;
      if (serviceModeFilter === 'at_home' && tier !== 'psychologist_gold') continue;

      if (langFilter) {
        const langs = Array.isArray(row.languages) ? row.languages.map((l) => String(l).toLowerCase()) : [];
        if (!langs.some((l) => l.includes(langFilter))) continue;
      }

      if (search) {
        const hay = [
          row.public_alias,
          row.full_legal_name,
          row.category,
          row.base_city,
          row.base_state,
          row.highest_qualification,
          ...(Array.isArray(row.focus_areas) ? row.focus_areas : []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(search)) continue;
      }

      const pricingByMode = {};
      for (const m of availableServiceModes) {
        pricingByMode[m] = computeBookingPricing({
          sessionFeeInr: row.session_fee_inr,
          practitionerTier: tier,
          atHomeSurchargeInr: row.at_home_surcharge_inr,
          serviceMode: m,
          config,
        });
      }

      const basePricing = computeBookingPricing({
        sessionFeeInr: row.session_fee_inr,
        practitionerTier: tier,
        atHomeSurchargeInr: row.at_home_surcharge_inr,
        serviceMode: 'online',
        config,
      });

      items.push({
        practitionerId: row.account_id,
        displayName: row.public_alias || row.full_legal_name,
        fullLegalName: row.full_legal_name,
        category: row.category || 'Psychologist',
        tier,
        tierLabel: tierMeta.label,
        tierShortLabel: tierMeta.shortLabel,
        isPremiumEligible: tier === 'psychologist_gold',
        qualification: row.highest_qualification || null,
        experienceYears: Number(row.experience_years || 0),
        statutoryGroup: row.statutory_group || null,
        city: row.base_city,
        state: row.base_state,
        clinicName: row.clinic_name || null,
        clinicCity: row.clinic_city || row.base_city,
        languages: Array.isArray(row.languages) ? row.languages : [],
        focusAreas: Array.isArray(row.focus_areas) ? row.focus_areas : [],
        therapeuticApproaches: Array.isArray(row.therapeutic_approaches) ? row.therapeutic_approaches : [],
        shortBio: row.short_bio || null,
        availabilityMode: row.availability_mode || 'scheduled_only',
        availableServiceModes,
        baseFeeInr: basePricing.baseFeeInr,
        atHomeSurchargeInr:
          tier === 'psychologist_gold'
            ? Number(row.at_home_surcharge_inr ?? config.AT_HOME_PREMIUM_SURCHARGE_INR ?? DEFAULT_AT_HOME_SURCHARGE_INR)
            : null,
        pricingByMode,
      });
    }

    return {
      items,
      total: items.length,
      catalog: getCatalog(),
    };
  }

  // --------------------------------------------------------------------------
  // 2. PRACTITIONER AVAILABILITY SLOTS (PUBLIC LOOKUP + PRACTITIONER CRUD)
  // --------------------------------------------------------------------------
  async function getPractitionerAvailability(practitionerId, query = {}, { requirePublicListed = false } = {}) {
    if (!UUID_RE.test(String(practitionerId || ''))) {
      throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner not found.');
    }

    try {
      const pracRes = await pool.query(
        `SELECT a.id, a.status, p.verification_stage, p.is_publicly_listed, p.availability_mode,
                p.practitioner_tier, p.service_modes, p.consultation_mode
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         LIMIT 1`,
        [practitionerId],
      );
      if (pracRes.rowCount === 0) {
        throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner not found.');
      }
      const prac = pracRes.rows[0];
      if (
        requirePublicListed &&
        (prac.status !== 'active' || prac.verification_stage !== 'verified' || !prac.is_publicly_listed)
      ) {
        throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner not found.');
      }
      const slotRes = await pool.query(
        `SELECT id, practitioner_id, day_of_week, specific_date, start_time_ist, end_time_ist,
                slot_duration_min, modality, is_blocked, timezone, is_active, created_at
         FROM practitioner_availability_slots
         WHERE practitioner_id = $1 AND is_active = TRUE
         ORDER BY specific_date ASC NULLS FIRST, day_of_week ASC NULLS LAST, start_time_ist ASC`,
        [practitionerId],
      );

      let bookableSlots = null;
      if (query.date) {
        const cleanDateStr = String(query.date).trim();
        const serviceMode = String(query.serviceMode || 'online').trim().toLowerCase();
        if (!CLIENT_SERVICE_MODE_SET.has(serviceMode)) {
          throw httpError(400, 'INVALID_SERVICE_MODE', 'serviceMode must be one of: online, offline, at_home.');
        }

        // Validate calendar date early (blocks impossible dates like 2026-02-31) and compute exact IST day window
        const dayStartUtc = istDateMinutesToUtcDate(cleanDateStr, 0);
        const dayEndUtc = istDateMinutesToUtcDate(cleanDateStr, 24 * 60);

        const availMode = String(prac.availability_mode || 'scheduled_only').toLowerCase();
        const pracTier = PRACTITIONER_TIER_SET.has(prac.practitioner_tier)
          ? prac.practitioner_tier
          : 'psychologist';
        const offeredModes = normalizeClientServiceModes({
          serviceModes: prac.service_modes,
          consultationMode: prac.consultation_mode,
          tier: pracTier,
        });

        if (['paused', 'full'].includes(availMode) || !offeredModes.includes(serviceMode)) {
          bookableSlots = [];
        } else {
          const bookedRes = await pool.query(
            `SELECT scheduled_start_at, scheduled_end_at
             FROM consultation_bookings
             WHERE practitioner_id = $1
               AND status IN ('pending_payment', 'requested', 'confirmed', 'in_progress')
               AND (expires_at IS NULL OR expires_at > $2::timestamptz OR status IN ('confirmed', 'in_progress'))
               AND scheduled_start_at < $4::timestamptz
               AND scheduled_end_at > $3::timestamptz`,
            [practitionerId, nowFn().toISOString(), dayStartUtc.toISOString(), dayEndUtc.toISOString()],
          );
          bookableSlots = computeBookableSlotsForDate({
            dateStr: cleanDateStr,
            serviceMode,
            slots: slotRes.rows,
            bookedWindows: bookedRes.rows,
            nowDate: nowFn(),
          });
        }
      }

      return {
        practitionerId,
        availabilityMode: prac.availability_mode,
        timezone: 'Asia/Kolkata',
        rules: slotRes.rows.map((s) => ({
          id: s.id,
          dayOfWeek: s.day_of_week !== null && s.day_of_week !== undefined ? Number(s.day_of_week) : null,
          specificDate: s.specific_date ? String(s.specific_date).slice(0, 10) : null,
          startTimeIst: String(s.start_time_ist).slice(0, 5),
          endTimeIst: String(s.end_time_ist).slice(0, 5),
          slotDurationMin: Number(s.slot_duration_min),
          modality: s.modality,
          isBlocked: Boolean(s.is_blocked),
          isActive: Boolean(s.is_active),
        })),
        ...(bookableSlots !== null ? { date: String(query.date).trim(), slots: bookableSlots } : {}),
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:getPractitionerAvailability');
    }
  }

  async function addPractitionerAvailabilitySlot(practitionerId, body = {}, meta = {}) {
    const validated = validateAvailabilitySlotInput(body);

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:addAvailabilitySlot');
    }

    try {
      await client.query('BEGIN');
      const pracRes = await client.query(
        `SELECT a.id FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         LIMIT 1`,
        [practitionerId],
      );
      if (pracRes.rowCount === 0) {
        throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Practitioner profile not found.');
      }

      const ins = await client.query(
        `INSERT INTO practitioner_availability_slots (
           practitioner_id, day_of_week, specific_date, start_time_ist, end_time_ist,
           slot_duration_min, modality, is_blocked, timezone, is_active
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id, practitioner_id, day_of_week, specific_date, start_time_ist, end_time_ist,
                   slot_duration_min, modality, is_blocked, timezone, is_active, created_at`,
        [
          practitionerId,
          validated.dayOfWeek,
          validated.specificDate,
          validated.startTimeIst,
          validated.endTimeIst,
          validated.slotDurationMin,
          validated.modality,
          validated.isBlocked,
          validated.timezone,
          validated.isActive,
        ],
      );
      const slot = ins.rows[0];

      await writeAudit(client, {
        actorId: practitionerId,
        actorRole: 'practitioner',
        action: 'PRACTITIONER_AVAILABILITY_SLOT_CREATED',
        targetType: 'practitioner_availability_slot',
        targetId: slot.id,
        metadata: validated,
        meta,
      });

      await client.query('COMMIT');
      return {
        id: slot.id,
        dayOfWeek: slot.day_of_week !== null && slot.day_of_week !== undefined ? Number(slot.day_of_week) : null,
        specificDate: slot.specific_date ? String(slot.specific_date).slice(0, 10) : null,
        startTimeIst: String(slot.start_time_ist).slice(0, 5),
        endTimeIst: String(slot.end_time_ist).slice(0, 5),
        slotDurationMin: Number(slot.slot_duration_min),
        modality: slot.modality,
        isBlocked: Boolean(slot.is_blocked),
        isActive: Boolean(slot.is_active),
        timezone: slot.timezone || 'Asia/Kolkata',
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:addAvailabilitySlot');
    } finally {
      client.release();
    }
  }

  async function deletePractitionerAvailabilitySlot(practitionerId, slotId, meta = {}) {
    if (!UUID_RE.test(String(slotId || ''))) {
      throw httpError(404, 'AVAILABILITY_SLOT_NOT_FOUND', 'Availability slot not found.');
    }
    try {
      const del = await pool.query(
        `DELETE FROM practitioner_availability_slots
         WHERE id = $1 AND practitioner_id = $2
         RETURNING id`,
        [slotId, practitionerId],
      );
      if (del.rowCount === 0) {
        throw httpError(404, 'AVAILABILITY_SLOT_NOT_FOUND', 'Availability slot not found.');
      }
      await writeAudit(pool, {
        actorId: practitionerId,
        actorRole: 'practitioner',
        action: 'PRACTITIONER_AVAILABILITY_SLOT_DELETED',
        targetType: 'practitioner_availability_slot',
        targetId: slotId,
        meta,
      });
      return { deleted: true, id: slotId };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:deleteAvailabilitySlot');
    }
  }

  // --------------------------------------------------------------------------
  // 3. CONFIRM BOOKING IN TX (CALLED BY PAYMENTS & PRACTITIONER CONFIRMATION)
  // --------------------------------------------------------------------------
  async function confirmBookingInTx(client, {
    bookingId,
    paymentOrderId = null,
    providerPaymentId = null,
    actor = null,
    reason = null,
    meta = {},
  }) {
    const bRes = await client.query(
      `SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier,
              b.scheduled_start_at, b.scheduled_end_at, b.base_fee_inr, b.service_premium_inr, b.fee_inr,
              b.status, b.payment_status, b.expires_at, b.video_room_id, b.video_call_url, b.video_link_sent_at,
              b.home_city, b.home_pincode, b.client_notes, b.created_at,
              p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
              pa.email AS practitioner_email,
              sa.email AS seeker_email, sa.phone_e164 AS seeker_phone,
              sp.display_alias AS seeker_alias
       FROM consultation_bookings b
       JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
       JOIN accounts pa ON pa.id = b.practitioner_id
       LEFT JOIN accounts sa ON sa.id = b.seeker_account_id
       LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
       WHERE b.id = $1
       FOR UPDATE OF b`,
      [bookingId],
    );

    if (bRes.rowCount === 0) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    const row = bRes.rows[0];

    // Idempotent return if already confirmed (e.g., concurrent webhook + client verify)
    if (row.status === BOOKING_STATUS.CONFIRMED) {
      const tierMeta = getTierMeta(row.practitioner_tier);
      return {
        booking: {
          id: row.id,
          practitionerId: row.practitioner_id,
          practitionerName: row.practitioner_alias || row.practitioner_name,
          practitionerTier: row.practitioner_tier,
          practitionerTierLabel: tierMeta.label,
          serviceMode: row.service_mode,
          serviceModeLabel: CLIENT_SERVICE_MODE_META[row.service_mode]?.label || row.service_mode,
          isPremiumService: row.service_mode === 'at_home',
          scheduledStartAt: row.scheduled_start_at,
          scheduledEndAt: row.scheduled_end_at,
          baseFeeInr: Number(row.base_fee_inr || 0),
          servicePremiumInr: Number(row.service_premium_inr || 0),
          totalFeeInr: Number(row.fee_inr || 0),
          status: row.status,
          paymentStatus: row.payment_status,
          paymentOrderId: paymentOrderId || null,
          videoRoomId: row.video_room_id || null,
          videoCallPath: row.video_room_id ? `/video-call/${row.video_room_id}` : null,
          videoCallUrl: row.video_call_url || null,
          videoLinkSentAt: row.video_link_sent_at || null,
          homeCity: row.home_city || null,
          homePincode: row.home_pincode || null,
        },
        videoSession: null,
        notificationPayload: null,
      };
    }

    // Enforce expiration before confirming unpaid/unconfirmed bookings
    if (
      EXPIRABLE_BOOKING_STATUSES.has(row.status) &&
      row.expires_at &&
      new Date(row.expires_at).getTime() <= nowFn().getTime()
    ) {
      throw httpError(
        409,
        'BOOKING_EXPIRED',
        'This booking hold has expired and can no longer be confirmed. Please create a new booking.',
      );
    }

    const actorRole = actor?.role || 'system';
    const actorId = actor?.accountId || row.seeker_account_id;
    assertBookingTransition(row.status, BOOKING_STATUS.CONFIRMED, actorRole);

    let videoRoomId = row.video_room_id || null;
    let videoCallUrl = row.video_call_url || null;
    let joinTokenHash = null;
    let provisionedVideoSession = null;

    if (row.service_mode === 'online') {
      // Provision via provider-agnostic video service (gracefully degrades if provider temporarily fails)
      provisionedVideoSession = await video.provisionSessionInTx(client, {
        booking: row,
        actor: { accountId: actorId, role: actorRole },
        allowDegraded: true,
      });

      if (provisionedVideoSession) {
        videoRoomId = provisionedVideoSession.roomId || videoRoomId;
        videoCallUrl = provisionedVideoSession.internalJoinUrl || videoCallUrl;
      }

      if (!videoRoomId) {
        videoRoomId = `pb-call-${crypto.randomBytes(8).toString('hex')}`;
        const rawJoinToken = generateOpaqueToken(24);
        joinTokenHash = sha256Hex(rawJoinToken);
        const links = buildInternalVideoCallLink(videoRoomId, config);
        videoCallUrl = links.videoCallUrl;
      }
    }

    const updRes = await client.query(
      `UPDATE consultation_bookings
       SET status = 'confirmed',
           confirmed_at = COALESCE(confirmed_at, now()),
           expires_at = NULL,
           version = version + 1,
           payment_status = CASE WHEN fee_inr = 0 THEN 'not_required' ELSE 'paid' END,
           payment_order_id = COALESCE($2, payment_order_id),
           payment_reference = COALESCE($3, payment_reference),
           video_room_id = COALESCE(video_room_id, $4),
           video_join_token_sha256 = COALESCE(video_join_token_sha256, $5),
           video_call_url = COALESCE(video_call_url, $6),
           video_link_sent_at = CASE WHEN $4 IS NOT NULL THEN COALESCE(video_link_sent_at, now()) ELSE video_link_sent_at END
       WHERE id = $1
       RETURNING status, payment_status, video_room_id, video_call_url, video_link_sent_at, confirmed_at, updated_at`,
      [bookingId, paymentOrderId, providerPaymentId, videoRoomId, joinTokenHash, videoCallUrl],
    );
    const updated = updRes.rows[0];

    await recordStatusHistory(client, {
      bookingId,
      fromStatus: row.status,
      toStatus: BOOKING_STATUS.CONFIRMED,
      changedById: actorId,
      changedByRole: actorRole,
      reason: reason || (paymentOrderId ? 'Payment verified' : 'Booking confirmed'),
      metadata: {
        paymentOrderId,
        providerPaymentId,
        videoSessionId: provisionedVideoSession?.id || null,
        videoSessionStatus: provisionedVideoSession?.status || null,
      },
    });

    await writeAudit(client, {
      actorId,
      actorRole,
      action: 'BOOKING_CONFIRMED',
      targetType: 'consultation_booking',
      targetId: bookingId,
      metadata: {
        serviceMode: row.service_mode,
        practitionerTier: row.practitioner_tier,
        feeInr: row.fee_inr,
        videoRoomGenerated: Boolean(updated.video_room_id),
        videoSessionId: provisionedVideoSession?.id || null,
        videoSessionStatus: provisionedVideoSession?.status || null,
      },
      meta,
    });

    const tierMeta = getTierMeta(row.practitioner_tier);
    const bookingPayload = {
      id: row.id,
      practitionerId: row.practitioner_id,
      practitionerName: row.practitioner_alias || row.practitioner_name,
      practitionerTier: row.practitioner_tier,
      practitionerTierLabel: tierMeta.label,
      serviceMode: row.service_mode,
      serviceModeLabel: CLIENT_SERVICE_MODE_META[row.service_mode]?.label || row.service_mode,
      isPremiumService: row.service_mode === 'at_home',
      scheduledStartAt: row.scheduled_start_at,
      scheduledEndAt: row.scheduled_end_at,
      baseFeeInr: Number(row.base_fee_inr || 0),
      servicePremiumInr: Number(row.service_premium_inr || 0),
      totalFeeInr: Number(row.fee_inr || 0),
      status: updated.status,
      paymentStatus: updated.payment_status,
      paymentOrderId: paymentOrderId || null,
      videoRoomId: updated.video_room_id || null,
      videoCallPath: updated.video_room_id ? `/video-call/${updated.video_room_id}` : null,
      videoCallUrl: updated.video_call_url || null,
      videoLinkSentAt: updated.video_link_sent_at || null,
      videoSessionId: provisionedVideoSession?.id || null,
      videoSessionStatus: provisionedVideoSession?.status || null,
      confirmedAt: updated.confirmed_at || null,
      homeCity: row.home_city || null,
      homePincode: row.home_pincode || null,
    };

    const notificationPayload = {
      email: row.seeker_email || null,
      phoneE164: row.seeker_phone || null,
      seekerAlias: row.seeker_alias || 'Client',
      practitionerName: row.practitioner_alias || row.practitioner_name,
      practitionerTierLabel: tierMeta.label,
      serviceMode: row.service_mode,
      scheduledStartAt: row.scheduled_start_at,
      totalFeeInr: row.fee_inr,
      videoCallUrl: updated.video_call_url || null,
      bookingId: row.id,
      practitionerEmail: row.practitioner_email || null,
      _bookingForJobs: bookingPayload,
      _videoSessionForJobs: provisionedVideoSession,
    };

    return {
      booking: bookingPayload,
      videoSession: provisionedVideoSession,
      notificationPayload,
    };
  }

  async function dispatchBookingNotifications(notificationPayload) {
    if (notificationPayload?._bookingForJobs) {
      await schedulePostConfirmationJobs({
        booking: notificationPayload._bookingForJobs,
        videoSession: notificationPayload._videoSessionForJobs || null,
      });
    }

    if (!notificationPayload || typeof deliverySvc?.sendBookingConfirmation !== 'function') {
      return { delivered: false, channel: 'in_app', mode: 'in_app_only' };
    }
    try {
      const clientDelivery = await deliverySvc.sendBookingConfirmation(notificationPayload);
      if (notificationPayload.serviceMode === 'online' && notificationPayload.practitionerEmail) {
        await deliverySvc
          .sendBookingConfirmation({
            ...notificationPayload,
            email: notificationPayload.practitionerEmail,
            phoneE164: null,
            seekerAlias: notificationPayload.practitionerName,
          })
          .catch(() => {});
      }
      return clientDelivery;
    } catch {
      return { delivered: false, channel: 'in_app', mode: 'error' };
    }
  }

  // --------------------------------------------------------------------------
  // 4. CREATE BOOKING (CONCURRENCY-SAFE + AVAILABILITY VALIDATED + EXPIRING HOLD)
  // --------------------------------------------------------------------------
  async function createBooking(seekerAccountId, body = {}, meta = {}) {
    const practitionerId = String(body.practitionerId || '').trim();
    if (!UUID_RE.test(practitionerId)) {
      throw httpError(400, 'VALIDATION_ERROR', 'A valid practitionerId is required.');
    }

    const serviceMode = String(body.serviceMode || body.mode || '').trim().toLowerCase();
    if (serviceMode === 'hybrid') {
      throw httpError(
        400,
        'INVALID_SERVICE_MODE',
        'Hybrid is no longer offered as a client option. Please choose Online, Offline, or At Home (Premium).',
      );
    }
    if (!CLIENT_SERVICE_MODE_SET.has(serviceMode)) {
      throw httpError(
        400,
        'INVALID_SERVICE_MODE',
        'serviceMode must be one of: online, offline, at_home.',
      );
    }

    const startDate = new Date(body.scheduledStartAt);
    if (!body.scheduledStartAt || Number.isNaN(startDate.getTime())) {
      throw httpError(400, 'VALIDATION_ERROR', 'A valid scheduledStartAt ISO timestamp is required.');
    }
    const now = nowFn();
    const nowMs = now.getTime();
    if (startDate.getTime() < nowMs - 5 * 60 * 1000) {
      throw httpError(400, 'VALIDATION_ERROR', 'Scheduled consultation time must be in the future.');
    }
    if (startDate.getTime() > nowMs + 90 * 24 * 60 * 60 * 1000) {
      throw httpError(400, 'VALIDATION_ERROR', 'Bookings can be scheduled up to 90 days in advance.');
    }

    const durationMin = Number.parseInt(String(body.durationMin || '45'), 10);
    if (!ALLOWED_DURATIONS.has(durationMin)) {
      throw httpError(400, 'VALIDATION_ERROR', 'durationMin must be 30, 45, or 60 minutes.');
    }
    const endDate = new Date(startDate.getTime() + durationMin * 60 * 1000);

    let homeAddressEncrypted = null;
    let homeCity = null;
    let homePincode = null;
    if (serviceMode === 'at_home') {
      const addr = body.homeAddress && typeof body.homeAddress === 'object' ? body.homeAddress : {};
      const line1 = String(addr.line1 || '').trim().slice(0, 220);
      const line2 = String(addr.line2 || '').trim().slice(0, 160);
      homeCity = String(addr.city || '').trim().slice(0, 80);
      homePincode = String(addr.pincode || '').trim();
      if (line1.length < 6) {
        throw httpError(400, 'VALIDATION_ERROR', 'At Home bookings require a complete home street address (min 6 chars).');
      }
      if (homeCity.length < 2) {
        throw httpError(400, 'VALIDATION_ERROR', 'At Home bookings require your city.');
      }
      if (!/^[1-9]\d{5}$/.test(homePincode)) {
        throw httpError(400, 'VALIDATION_ERROR', 'At Home bookings require a valid 6-digit Indian PIN code.');
      }
      const combinedAddr = line2 ? `${line1}, ${line2}` : line1;
      homeAddressEncrypted = sealField(combinedAddr, config);
    }

    const clientNotes = body.clientNotes ? String(body.clientNotes).trim().slice(0, 500) : null;
    const expiresAt = computeBookingExpiresAt(startDate, now, config);

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:createBooking');
    }

    let resultPayload = null;
    const expiredHoldIds = [];

    try {
      await client.query('BEGIN');

      // Transaction-scoped advisory lock per practitioner serializes concurrent booking attempts
      // alongside the PostgreSQL EXCLUDE USING gist constraint (defense in depth).
      await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`booking:${practitionerId}`]);

      const pracRes = await client.query(
        `SELECT a.id, a.status,
                p.full_legal_name, p.public_alias, p.verification_stage, p.is_publicly_listed,
                p.category, p.is_student_intern,
                p.practitioner_tier, p.service_modes, p.consultation_mode,
                p.session_fee_inr, p.at_home_surcharge_inr, p.base_city, p.availability_mode
         FROM accounts a
         JOIN practitioner_profiles p ON p.account_id = a.id
         WHERE a.id = $1 AND a.primary_role = 'practitioner'
         LIMIT 1`,
        [practitionerId],
      );
      if (pracRes.rowCount === 0) {
        throw httpError(404, 'PRACTITIONER_NOT_FOUND', 'Selected psychologist was not found.');
      }
      const prac = pracRes.rows[0];
      if (prac.status !== 'active' || prac.verification_stage !== 'verified' || !prac.is_publicly_listed) {
        throw httpError(400, 'PRACTITIONER_UNAVAILABLE', 'Selected psychologist is not currently available for booking.');
      }

      const isPeerOrIntern =
        Boolean(prac.is_student_intern) ||
        String(prac.category || '').toLowerCase().includes('peer listener');
      const rawTier = PRACTITIONER_TIER_SET.has(prac.practitioner_tier)
        ? prac.practitioner_tier
        : 'psychologist';
      const tier = isPeerOrIntern ? 'psychologist' : rawTier;
      const availableModes = normalizeClientServiceModes({
        serviceModes: prac.service_modes,
        consultationMode: prac.consultation_mode,
        tier,
      });

      if (serviceMode === 'at_home' && tier !== 'psychologist_gold') {
        throw httpError(
          403,
          'TIER_NOT_ELIGIBLE_FOR_PREMIUM',
          'At Home is a premium service available exclusively with Psychologist Gold / Premium professionals.',
        );
      }

      if (!availableModes.includes(serviceMode)) {
        throw httpError(
          400,
          'SERVICE_MODE_UNAVAILABLE',
          `${prac.public_alias || prac.full_legal_name} does not offer ${CLIENT_SERVICE_MODE_META[serviceMode].label} consultations.`,
        );
      }

      // Fetch practitioner's configured availability slots and validate requested window
      const slotsRes = await client.query(
        `SELECT id, day_of_week, specific_date, start_time_ist, end_time_ist,
                slot_duration_min, modality, is_blocked, is_active
         FROM practitioner_availability_slots
         WHERE practitioner_id = $1 AND is_active = TRUE`,
        [practitionerId],
      );

      validatePractitionerAvailabilityForWindow({
        practitioner: prac,
        slots: slotsRes.rows || [],
        hasAnyConfiguredSlots: (slotsRes.rowCount || 0) > 0,
        serviceMode,
        startDate,
        endDate,
        durationMin,
        requireExplicitSlots: Boolean(config.BOOKING_REQUIRE_EXPLICIT_AVAILABILITY_SLOTS),
      });

      // Lazily expire any stale pending holds overlapping this slot so expired unpaid holds never block valid clients
      const staleRes = await client.query(
        `UPDATE consultation_bookings
         SET status = 'expired',
             expired_at = $4::timestamptz,
             version = version + 1
         WHERE practitioner_id = $1
           AND status IN ('pending_payment', 'requested')
           AND expires_at IS NOT NULL
           AND expires_at <= $4::timestamptz
           AND scheduled_start_at < $3
           AND scheduled_end_at > $2
         RETURNING id, status`,
        [practitionerId, startDate.toISOString(), endDate.toISOString(), now.toISOString()],
      );
      for (const expiredHold of staleRes.rows || []) {
        expiredHoldIds.push(expiredHold.id);
        await client.query(
          `UPDATE payment_orders SET status = 'expired' WHERE booking_id = $1 AND status = 'created'`,
          [expiredHold.id],
        );
        await recordStatusHistory(client, {
          bookingId: expiredHold.id,
          fromStatus: BOOKING_STATUS.PENDING_PAYMENT,
          toStatus: BOOKING_STATUS.EXPIRED,
          changedByRole: 'system',
          reason: 'Expired hold released during slot reservation',
        });
      }

      // Check overlapping active bookings for this practitioner (plus DB EXCLUDE constraint enforces atomically)
      const overlapRes = await client.query(
        `SELECT id FROM consultation_bookings
         WHERE practitioner_id = $1
           AND status IN ('pending_payment', 'requested', 'confirmed', 'in_progress')
           AND scheduled_start_at < $3
           AND scheduled_end_at > $2
         LIMIT 1`,
        [practitionerId, startDate.toISOString(), endDate.toISOString()],
      );
      if (overlapRes.rowCount > 0) {
        throw httpError(409, 'SLOT_UNAVAILABLE', 'This time slot is already reserved. Please pick another slot.');
      }

      const pricing = computeBookingPricing({
        sessionFeeInr: prac.session_fee_inr,
        practitionerTier: tier,
        atHomeSurchargeInr: prac.at_home_surcharge_inr,
        serviceMode,
        config,
      });

      const insBooking = await client.query(
        `INSERT INTO consultation_bookings (
           seeker_account_id, practitioner_id, scheduled_start_at, scheduled_end_at,
           modality, service_mode, practitioner_tier,
           base_fee_inr, service_premium_inr, fee_inr,
           payment_mode, payment_status, status, expires_at,
           home_address_encrypted, home_city, home_pincode, client_notes
         )
         VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, 'gateway_escrow', 'pending', 'pending_payment', $10, $11, $12, $13, $14)
         RETURNING id, scheduled_start_at, scheduled_end_at, status, payment_status, expires_at, created_at`,
        [
          seekerAccountId,
          practitionerId,
          startDate.toISOString(),
          endDate.toISOString(),
          serviceMode,
          tier,
          pricing.baseFeeInr,
          pricing.servicePremiumInr,
          pricing.totalFeeInr,
          expiresAt.toISOString(),
          homeAddressEncrypted,
          homeCity,
          homePincode,
          clientNotes,
        ],
      );
      const bookingRow = insBooking.rows[0];

      await recordStatusHistory(client, {
        bookingId: bookingRow.id,
        fromStatus: null,
        toStatus: BOOKING_STATUS.PENDING_PAYMENT,
        changedById: seekerAccountId,
        changedByRole: 'seeker',
        reason: 'Booking created; awaiting payment',
        metadata: {
          serviceMode,
          practitionerTier: tier,
          expiresAt: expiresAt.toISOString(),
        },
      });

      const gwOrder = await paymentGateway.createOrder({
        amountInr: pricing.totalFeeInr,
        currency: 'INR',
        receipt: `bk_${bookingRow.id.slice(0, 12)}`,
        notes: {
          purpose: 'session_booking',
          bookingId: bookingRow.id,
          serviceMode,
          practitionerTier: tier,
        },
      });

      const insOrder = await client.query(
        `INSERT INTO payment_orders (
           purpose, booking_id, seeker_account_id,
           provider, provider_mode, provider_order_id,
           amount_inr, amount_paise, currency, status, metadata
         )
         VALUES ('session_booking', $1, $2, $3, $4, $5, $6, $7, $8, 'created', $9::jsonb)
         RETURNING id, provider, provider_mode, provider_order_id, amount_inr, amount_paise, currency, status, created_at`,
        [
          bookingRow.id,
          seekerAccountId,
          gwOrder.provider,
          gwOrder.providerMode,
          gwOrder.providerOrderId,
          gwOrder.amountInr,
          gwOrder.amountPaise,
          gwOrder.currency,
          JSON.stringify({
            serviceMode,
            practitionerTier: tier,
            baseFeeInr: pricing.baseFeeInr,
            servicePremiumInr: pricing.servicePremiumInr,
          }),
        ],
      );
      const orderRow = insOrder.rows[0];

      await client.query(
        `UPDATE consultation_bookings SET payment_order_id = $2 WHERE id = $1`,
        [bookingRow.id, orderRow.id],
      );

      await writeAudit(client, {
        actorId: seekerAccountId,
        actorRole: 'seeker',
        action: 'BOOKING_CREATED_PENDING_PAYMENT',
        targetType: 'consultation_booking',
        targetId: bookingRow.id,
        metadata: {
          practitionerId,
          practitionerTier: tier,
          serviceMode,
          baseFeeInr: pricing.baseFeeInr,
          servicePremiumInr: pricing.servicePremiumInr,
          totalFeeInr: pricing.totalFeeInr,
          expiresAt: expiresAt.toISOString(),
          paymentOrderId: orderRow.id,
        },
        meta,
      });

      const tierMeta = getTierMeta(tier);
      resultPayload = {
        booking: {
          id: bookingRow.id,
          practitionerId,
          practitionerName: prac.public_alias || prac.full_legal_name,
          practitionerTier: tier,
          practitionerTierLabel: tierMeta.label,
          serviceMode,
          serviceModeLabel: CLIENT_SERVICE_MODE_META[serviceMode].label,
          isPremiumService: serviceMode === 'at_home',
          scheduledStartAt: bookingRow.scheduled_start_at,
          scheduledEndAt: bookingRow.scheduled_end_at,
          durationMin,
          baseFeeInr: pricing.baseFeeInr,
          servicePremiumInr: pricing.servicePremiumInr,
          totalFeeInr: pricing.totalFeeInr,
          status: bookingRow.status,
          paymentStatus: bookingRow.payment_status,
          paymentOrderId: orderRow.id,
          expiresAt: bookingRow.expires_at || expiresAt.toISOString(),
          videoRoomId: null,
          videoCallPath: null,
          videoCallUrl: null,
          homeCity,
          homePincode,
          createdAt: bookingRow.created_at,
        },
        paymentOrder: {
          id: orderRow.id,
          purpose: 'session_booking',
          bookingId: bookingRow.id,
          provider: orderRow.provider,
          providerMode: orderRow.provider_mode,
          providerOrderId: orderRow.provider_order_id,
          keyId: paymentGateway.getPublicConfig().keyId,
          amountInr: Number(orderRow.amount_inr),
          amountPaise: Number(orderRow.amount_paise),
          currency: orderRow.currency,
          status: orderRow.status,
          createdAt: orderRow.created_at,
        },
      };

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:createBooking');
    } finally {
      client.release();
    }

    for (const staleId of expiredHoldIds) {
      await cancelScheduledBookingJobs(staleId);
    }

    await schedulePostBookingCreationJobs({
      bookingId: resultPayload.booking.id,
      expiresAt: resultPayload.booking.expiresAt,
    });

    return resultPayload;
  }

  // --------------------------------------------------------------------------
  // 5. BOOKING HISTORY, DETAILS & STATUS HISTORY (STRICT OWNERSHIP)
  // --------------------------------------------------------------------------
  async function listSeekerBookings(seekerAccountId, query = {}) {
    const statusFilter = query.status ? String(query.status).trim().toLowerCase() : null;
    if (statusFilter && !BOOKING_STATUS_SET.has(statusFilter)) {
      throw httpError(400, 'VALIDATION_ERROR', `Invalid booking status filter "${statusFilter}".`);
    }
    const modeFilter = query.serviceMode ? String(query.serviceMode).trim().toLowerCase() : null;
    if (modeFilter && !CLIENT_SERVICE_MODE_SET.has(modeFilter)) {
      throw httpError(400, 'INVALID_SERVICE_MODE', 'serviceMode filter must be online, offline, or at_home.');
    }
    const limit = Math.max(1, Math.min(100, Number.parseInt(String(query.limit || '30'), 10) || 30));
    const offset = Math.max(0, Number.parseInt(String(query.offset || '0'), 10) || 0);
    const fromDate = query.from ? new Date(query.from) : null;
    const fromIso = fromDate && !Number.isNaN(fromDate.getTime()) ? fromDate.toISOString() : null;
    const toDate = query.to ? new Date(query.to) : null;
    const toIso = toDate && !Number.isNaN(toDate.getTime()) ? toDate.toISOString() : null;

    const where = ['b.seeker_account_id = $1'];
    const params = [seekerAccountId];
    const pushParam = (val) => {
      params.push(val);
      return `$${params.length}`;
    };
    if (statusFilter) where.push(`b.status = ${pushParam(statusFilter)}`);
    if (modeFilter) where.push(`b.service_mode = ${pushParam(modeFilter)}`);
    if (fromIso) where.push(`b.scheduled_start_at >= ${pushParam(fromIso)}::timestamptz`);
    if (toIso) where.push(`b.scheduled_start_at <= ${pushParam(toIso)}::timestamptz`);

    const limitParam = pushParam(limit);
    const offsetParam = pushParam(offset);

    try {
      const res = await pool.query(
        `SELECT b.id, b.practitioner_id, b.service_mode, b.practitioner_tier,
                b.scheduled_start_at, b.scheduled_end_at,
                b.base_fee_inr, b.service_premium_inr, b.fee_inr,
                b.payment_status, b.payment_order_id, b.payment_reference,
                b.video_room_id, b.video_call_url, b.video_link_sent_at,
                b.home_address_encrypted, b.home_city, b.home_pincode, b.client_notes,
                b.expires_at, b.confirmed_at, b.started_at, b.completed_at,
                b.cancelled_at, b.cancellation_reason, b.expired_at, b.no_show_at,
                b.status, b.created_at,
                p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
                p.category AS practitioner_category, p.base_city AS practitioner_city,
                addr.clinic_name, addr.city AS clinic_city,
                COUNT(*) OVER()::int AS _total_count
         FROM consultation_bookings b
         JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
         LEFT JOIN practitioner_addresses addr
           ON addr.practitioner_id = b.practitioner_id AND addr.address_kind = 'practice_clinic' AND addr.is_public = TRUE
         WHERE ${where.join(' AND ')}
         ORDER BY b.created_at DESC
         LIMIT ${limitParam} OFFSET ${offsetParam}`,
        params,
      );

      let paged;
      let total;
      if (res.rows.length > 0 && res.rows[0]._total_count !== undefined) {
        paged = res.rows;
        total = Number(res.rows[0]._total_count);
      } else if (res.rows.length === 0) {
        paged = [];
        total = 0;
        if (offset > 0) {
          const cntRes = await pool
            .query(
              `SELECT COUNT(*)::int AS total FROM consultation_bookings b WHERE ${where.join(' AND ')}`,
              params.slice(0, params.length - 2),
            )
            .catch(() => null);
          total = Number(cntRes?.rows?.[0]?.total || 0);
        }
      } else {
        // Fallback for minimal test doubles that ignore SQL filters/pagination
        let rows = res.rows;
        if (statusFilter) rows = rows.filter((r) => r.status === statusFilter);
        if (modeFilter) rows = rows.filter((r) => r.service_mode === modeFilter);
        if (fromIso) {
          const fromMs = new Date(fromIso).getTime();
          rows = rows.filter((r) => new Date(r.scheduled_start_at).getTime() >= fromMs);
        }
        if (toIso) {
          const toMs = new Date(toIso).getTime();
          rows = rows.filter((r) => new Date(r.scheduled_start_at).getTime() <= toMs);
        }
        total = rows.length;
        paged = rows.slice(offset, offset + limit);
      }

      return {
        items: paged.map((r) => {
          const tierMeta = getTierMeta(r.practitioner_tier);
          const plainHome = r.home_address_encrypted ? unsealField(r.home_address_encrypted, config) : null;
          return {
            id: r.id,
            practitionerId: r.practitioner_id,
            practitionerName: r.practitioner_alias || r.practitioner_name,
            practitionerCategory: r.practitioner_category,
            practitionerTier: r.practitioner_tier,
            practitionerTierLabel: tierMeta.label,
            serviceMode: r.service_mode,
            serviceModeLabel: CLIENT_SERVICE_MODE_META[r.service_mode]?.label || r.service_mode,
            isPremiumService: r.service_mode === 'at_home',
            scheduledStartAt: r.scheduled_start_at,
            scheduledEndAt: r.scheduled_end_at,
            baseFeeInr: Number(r.base_fee_inr || 0),
            servicePremiumInr: Number(r.service_premium_inr || 0),
            totalFeeInr: Number(r.fee_inr || 0),
            status: r.status,
            paymentStatus: r.payment_status,
            paymentOrderId: r.payment_order_id || null,
            paymentReference: r.payment_reference || null,
            expiresAt: r.expires_at || null,
            confirmedAt: r.confirmed_at || null,
            startedAt: r.started_at || null,
            completedAt: r.completed_at || null,
            cancelledAt: r.cancelled_at || null,
            cancellationReason: r.cancellation_reason || null,
            expiredAt: r.expired_at || null,
            noShowAt: r.no_show_at || null,
            videoRoomId: r.video_room_id || null,
            videoCallPath: r.video_room_id ? `/video-call/${r.video_room_id}` : null,
            videoCallUrl: r.video_call_url || null,
            videoLinkSentAt: r.video_link_sent_at || null,
            clinicName: r.service_mode === 'offline' ? r.clinic_name || null : null,
            clinicCity: r.service_mode === 'offline' ? r.clinic_city || r.practitioner_city : null,
            maskedHomeAddress: plainHome ? maskAddressLine(plainHome) : null,
            homeCity: r.home_city || null,
            homePincode: r.home_pincode || null,
            createdAt: r.created_at,
          };
        }),
        total,
        limit,
        offset,
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:listSeekerBookings');
    }
  }

  async function listPractitionerBookings(practitionerAccountId, query = {}) {
    const statusFilter = query.status ? String(query.status).trim().toLowerCase() : null;
    if (statusFilter && !BOOKING_STATUS_SET.has(statusFilter)) {
      throw httpError(400, 'VALIDATION_ERROR', `Invalid booking status filter "${statusFilter}".`);
    }
    const modeFilter = query.serviceMode ? String(query.serviceMode).trim().toLowerCase() : null;
    if (modeFilter && !CLIENT_SERVICE_MODE_SET.has(modeFilter)) {
      throw httpError(400, 'INVALID_SERVICE_MODE', 'serviceMode filter must be online, offline, or at_home.');
    }
    const limit = Math.max(1, Math.min(100, Number.parseInt(String(query.limit || '30'), 10) || 30));
    const offset = Math.max(0, Number.parseInt(String(query.offset || '0'), 10) || 0);
    const fromDate = query.from ? new Date(query.from) : null;
    const fromIso = fromDate && !Number.isNaN(fromDate.getTime()) ? fromDate.toISOString() : null;
    const toDate = query.to ? new Date(query.to) : null;
    const toIso = toDate && !Number.isNaN(toDate.getTime()) ? toDate.toISOString() : null;

    const where = ['b.practitioner_id = $1'];
    const params = [practitionerAccountId];
    const pushParam = (val) => {
      params.push(val);
      return `$${params.length}`;
    };
    if (statusFilter) where.push(`b.status = ${pushParam(statusFilter)}`);
    if (modeFilter) where.push(`b.service_mode = ${pushParam(modeFilter)}`);
    if (fromIso) where.push(`b.scheduled_start_at >= ${pushParam(fromIso)}::timestamptz`);
    if (toIso) where.push(`b.scheduled_start_at <= ${pushParam(toIso)}::timestamptz`);

    const limitParam = pushParam(limit);
    const offsetParam = pushParam(offset);

    try {
      const res = await pool.query(
        `SELECT b.id, b.seeker_account_id, b.service_mode, b.practitioner_tier,
                b.scheduled_start_at, b.scheduled_end_at,
                b.base_fee_inr, b.service_premium_inr, b.fee_inr,
                b.payment_status, b.video_room_id, b.video_call_url,
                b.home_address_encrypted, b.home_city, b.home_pincode, b.client_notes,
                b.expires_at, b.confirmed_at, b.started_at, b.completed_at,
                b.cancelled_at, b.cancellation_reason, b.expired_at, b.no_show_at,
                b.status, b.created_at,
                sp.display_alias AS seeker_alias,
                COUNT(*) OVER()::int AS _total_count
         FROM consultation_bookings b
         LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
         WHERE ${where.join(' AND ')}
         ORDER BY b.scheduled_start_at ASC
         LIMIT ${limitParam} OFFSET ${offsetParam}`,
        params,
      );

      let paged;
      let total;
      if (res.rows.length > 0 && res.rows[0]._total_count !== undefined) {
        paged = res.rows;
        total = Number(res.rows[0]._total_count);
      } else if (res.rows.length === 0) {
        paged = [];
        total = 0;
        if (offset > 0) {
          const cntRes = await pool
            .query(
              `SELECT COUNT(*)::int AS total FROM consultation_bookings b WHERE ${where.join(' AND ')}`,
              params.slice(0, params.length - 2),
            )
            .catch(() => null);
          total = Number(cntRes?.rows?.[0]?.total || 0);
        }
      } else {
        let rows = res.rows;
        if (statusFilter) rows = rows.filter((r) => r.status === statusFilter);
        if (modeFilter) rows = rows.filter((r) => r.service_mode === modeFilter);
        if (fromIso) {
          const fromMs = new Date(fromIso).getTime();
          rows = rows.filter((r) => new Date(r.scheduled_start_at).getTime() >= fromMs);
        }
        if (toIso) {
          const toMs = new Date(toIso).getTime();
          rows = rows.filter((r) => new Date(r.scheduled_start_at).getTime() <= toMs);
        }
        total = rows.length;
        paged = rows.slice(offset, offset + limit);
      }

      return {
        items: paged.map((r) => {
          const isVideoActive = ['confirmed', 'in_progress'].includes(r.status);
          return {
            id: r.id,
            seekerAlias: r.seeker_alias || 'Client',
            serviceMode: r.service_mode,
            serviceModeLabel: CLIENT_SERVICE_MODE_META[r.service_mode]?.label || r.service_mode,
            isPremiumService: r.service_mode === 'at_home',
            practitionerTier: r.practitioner_tier,
            scheduledStartAt: r.scheduled_start_at,
            scheduledEndAt: r.scheduled_end_at,
            totalFeeInr: Number(r.fee_inr || 0),
            status: r.status,
            paymentStatus: r.payment_status,
            expiresAt: r.expires_at || null,
            confirmedAt: r.confirmed_at || null,
            startedAt: r.started_at || null,
            completedAt: r.completed_at || null,
            cancelledAt: r.cancelled_at || null,
            cancellationReason: r.cancellation_reason || null,
            expiredAt: r.expired_at || null,
            noShowAt: r.no_show_at || null,
            videoRoomId: isVideoActive ? r.video_room_id || null : null,
            videoCallPath: isVideoActive && r.video_room_id ? `/video-call/${r.video_room_id}` : null,
            videoCallUrl: isVideoActive ? r.video_call_url || null : null,
            // Decrypt home visit address ONLY for confirmed/in_progress At Home bookings assigned to this practitioner
            homeVisitAddress:
              r.service_mode === 'at_home' && isVideoActive && r.home_address_encrypted
                ? unsealField(r.home_address_encrypted, config)
                : null,
            homeCity: r.home_city || null,
            homePincode: r.home_pincode || null,
            clientNotes: r.client_notes || null,
            createdAt: r.created_at,
          };
        }),
        total,
        limit,
        offset,
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:listPractitionerBookings');
    }
  }

  async function assertBookingAccess(db, actor, bookingId) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    const res = await db.query(
      `SELECT b.*,
              p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
              p.category AS practitioner_category,
              sp.display_alias AS seeker_alias
       FROM consultation_bookings b
       JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
       LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
       WHERE b.id = $1
       LIMIT 1`,
      [bookingId],
    );
    if (res.rowCount === 0) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    const b = res.rows[0];
    const isSeekerOwner = actor?.role === 'seeker' && b.seeker_account_id === actor.accountId;
    const isPractitionerOwner = actor?.role === 'practitioner' && b.practitioner_id === actor.accountId;
    if (!isSeekerOwner && !isPractitionerOwner) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    return { booking: b, isSeekerOwner, isPractitionerOwner };
  }

  async function getBookingById(actor, bookingId) {
    try {
      const { booking: b, isPractitionerOwner } = await assertBookingAccess(pool, actor, bookingId);
      const tierMeta = getTierMeta(b.practitioner_tier);
      const vsRes = await pool.query(
        `SELECT id, room_id, provider, status, join_window_starts_at, expires_at, started_at, ended_at, duration_sec
         FROM video_sessions
         WHERE booking_id = $1
         ORDER BY created_at DESC
         LIMIT 1`,
        [bookingId],
      );
      const vs = vsRes.rows[0] || null;

      return {
        id: b.id,
        practitionerId: b.practitioner_id,
        practitionerName: b.practitioner_alias || b.practitioner_name,
        practitionerCategory: b.practitioner_category || 'Psychologist',
        practitionerTier: b.practitioner_tier,
        practitionerTierLabel: tierMeta.label,
        seekerAlias: b.seeker_alias || 'Client',
        serviceMode: b.service_mode,
        serviceModeLabel: CLIENT_SERVICE_MODE_META[b.service_mode]?.label || b.service_mode,
        isPremiumService: b.service_mode === 'at_home',
        scheduledStartAt: b.scheduled_start_at,
        scheduledEndAt: b.scheduled_end_at,
        baseFeeInr: Number(b.base_fee_inr || 0),
        servicePremiumInr: Number(b.service_premium_inr || 0),
        totalFeeInr: Number(b.fee_inr || 0),
        status: b.status,
        paymentStatus: b.payment_status,
        paymentOrderId: b.payment_order_id || null,
        expiresAt: b.expires_at || null,
        confirmedAt: b.confirmed_at || null,
        startedAt: b.started_at || null,
        completedAt: b.completed_at || null,
        cancelledAt: b.cancelled_at || null,
        cancellationReason: b.cancellation_reason || null,
        expiredAt: b.expired_at || null,
        noShowAt: b.no_show_at || null,
        reminderSentAt: b.reminder_sent_at || null,
        videoRoomId: b.video_room_id || null,
        videoCallPath: b.video_room_id ? `/video-call/${b.video_room_id}` : null,
        videoCallUrl: b.video_call_url || null,
        videoSession: vs
          ? {
              id: vs.id,
              roomId: vs.room_id,
              provider: vs.provider,
              status: vs.status,
              joinWindowStartsAt: vs.join_window_starts_at,
              expiresAt: vs.expires_at,
              startedAt: vs.started_at || null,
              endedAt: vs.ended_at || null,
              durationSec: vs.duration_sec !== null && vs.duration_sec !== undefined ? Number(vs.duration_sec) : null,
            }
          : null,
        homeCity: b.home_city || null,
        homePincode: b.home_pincode || null,
        ...(isPractitionerOwner && b.service_mode === 'at_home' && ['confirmed', 'in_progress'].includes(b.status) && b.home_address_encrypted
          ? { homeVisitAddress: unsealField(b.home_address_encrypted, config) }
          : {}),
        clientNotes: b.client_notes || null,
        createdAt: b.created_at,
        updatedAt: b.updated_at,
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:getBookingById');
    }
  }

  async function getBookingStatusHistory(actor, bookingId) {
    try {
      const { booking } = await assertBookingAccess(pool, actor, bookingId);
      const histRes = await pool.query(
        `SELECT id, booking_id, from_status, to_status, changed_by_id, changed_by_role, reason, metadata, created_at
         FROM booking_status_history
         WHERE booking_id = $1
         ORDER BY created_at ASC`,
        [bookingId],
      );
      return {
        bookingId: booking.id,
        currentStatus: booking.status,
        history: histRes.rows.map((h) => ({
          id: h.id,
          fromStatus: h.from_status || null,
          toStatus: h.to_status,
          changedById: h.changed_by_id || null,
          changedByRole: h.changed_by_role,
          reason: h.reason || null,
          metadata: h.metadata || {},
          createdAt: h.created_at,
        })),
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:getBookingStatusHistory');
    }
  }

  // --------------------------------------------------------------------------
  // 6. TRANSACTIONAL CANCELLATION (SEEKER OR ASSIGNED PRACTITIONER)
  // --------------------------------------------------------------------------
  async function cancelBooking(actor, bookingId, meta = {}, body = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }

    const reason = body?.reason ? String(body.reason).trim().slice(0, 500) : null;

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:cancelBooking');
    }

    let nextStatus = null;
    let cancelledVideoSessions = [];
    let cancelledAt = null;

    try {
      await client.query('BEGIN');

      const res = await client.query(
        `SELECT id, seeker_account_id, practitioner_id, status, expires_at
         FROM consultation_bookings
         WHERE id = $1
         FOR UPDATE`,
        [bookingId],
      );
      if (res.rowCount === 0) {
        throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
      }
      const b = res.rows[0];
      const isSeekerOwner = actor.role === 'seeker' && b.seeker_account_id === actor.accountId;
      const isPractitionerOwner = actor.role === 'practitioner' && b.practitioner_id === actor.accountId;
      if (!isSeekerOwner && !isPractitionerOwner) {
        // VibeSec anti-IDOR: return 404
        throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
      }

      nextStatus = isSeekerOwner
        ? BOOKING_STATUS.CANCELLED_BY_SEEKER
        : BOOKING_STATUS.CANCELLED_BY_PRACTITIONER;

      assertBookingTransition(b.status, nextStatus, actor.role);

      const nowIso = nowFn().toISOString();
      const upd = await client.query(
        `UPDATE consultation_bookings
         SET status = $2,
             cancelled_at = $3::timestamptz,
             cancelled_by_account_id = $4,
             cancellation_reason = $5,
             expires_at = NULL,
             version = version + 1
         WHERE id = $1
         RETURNING id, status, cancelled_at`,
        [bookingId, nextStatus, nowIso, actor.accountId, reason],
      );
      cancelledAt = upd.rows[0]?.cancelled_at || nowIso;

      await client.query(
        `UPDATE payment_orders SET status = 'expired' WHERE booking_id = $1 AND status = 'created'`,
        [bookingId],
      );

      await recordStatusHistory(client, {
        bookingId,
        fromStatus: b.status,
        toStatus: nextStatus,
        changedById: actor.accountId,
        changedByRole: actor.role,
        reason: reason || `Cancelled by ${actor.role}`,
      });

      cancelledVideoSessions = await video.cancelSessionsForBookingInTx(client, {
        bookingId,
        actor,
        reason: reason || nextStatus,
      });

      await writeAudit(client, {
        actorId: actor.accountId,
        actorRole: actor.role,
        action: 'BOOKING_CANCELLED',
        targetType: 'consultation_booking',
        targetId: bookingId,
        reason,
        metadata: { previousStatus: b.status, nextStatus, cancelledVideoSessions: cancelledVideoSessions.length },
        meta,
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:cancelBooking');
    } finally {
      client.release();
    }

    await cancelScheduledBookingJobs(bookingId);
    if (cancelledVideoSessions.length > 0) {
      await video.closeProviderRoomsBestEffort(cancelledVideoSessions, reason || nextStatus);
    }

    return {
      id: bookingId,
      status: nextStatus,
      cancelledAt,
      cancellationReason: reason,
    };
  }

  // --------------------------------------------------------------------------
  // 7. PRACTITIONER-SIDE BOOKING LIFECYCLE MANAGEMENT
  // --------------------------------------------------------------------------
  async function practitionerConfirmBooking(practitionerAccountId, bookingId, body = {}, meta = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:practitionerConfirm');
    }

    let result = null;
    try {
      await client.query('BEGIN');
      const checkRes = await client.query(
        `SELECT id, practitioner_id, status, fee_inr, payment_status
         FROM consultation_bookings
         WHERE id = $1
         FOR UPDATE`,
        [bookingId],
      );
      if (checkRes.rowCount === 0 || checkRes.rows[0].practitioner_id !== practitionerAccountId) {
        throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
      }
      const row = checkRes.rows[0];
      if (
        EXPIRABLE_BOOKING_STATUSES.has(row.status) &&
        Number(row.fee_inr || 0) > 0 &&
        row.payment_status !== 'paid'
      ) {
        throw httpError(
          409,
          'PAYMENT_REQUIRED_BEFORE_CONFIRMATION',
          'Paid bookings must complete payment verification before confirmation.',
        );
      }

      result = await confirmBookingInTx(client, {
        bookingId,
        actor: { accountId: practitionerAccountId, role: 'practitioner' },
        reason: body?.reason ? String(body.reason).trim().slice(0, 500) : 'Confirmed by practitioner',
        meta,
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:practitionerConfirm');
    } finally {
      client.release();
    }

    if (result?.notificationPayload) {
      await dispatchBookingNotifications(result.notificationPayload);
    }

    return { booking: result.booking, videoSession: result.videoSession };
  }

  async function transitionPractitionerBooking(practitionerAccountId, bookingId, targetStatus, body = {}, meta = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    const reason = body?.reason ? String(body.reason).trim().slice(0, 500) : null;

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:practitionerTransition');
    }

    let updated = null;
    let closedVideoSessions = [];

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT id, practitioner_id, seeker_account_id, status
         FROM consultation_bookings
         WHERE id = $1
         FOR UPDATE`,
        [bookingId],
      );
      if (res.rowCount === 0 || res.rows[0].practitioner_id !== practitionerAccountId) {
        throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
      }
      const b = res.rows[0];
      assertBookingTransition(b.status, targetStatus, 'practitioner');

      const nowIso = nowFn().toISOString();
      const tsColumn =
        targetStatus === BOOKING_STATUS.IN_PROGRESS
          ? 'started_at'
          : targetStatus === BOOKING_STATUS.COMPLETED
            ? 'completed_at'
            : targetStatus === BOOKING_STATUS.NO_SHOW
              ? 'no_show_at'
              : null;

      const updSql = tsColumn
        ? `UPDATE consultation_bookings
           SET status = $2,
               ${tsColumn} = COALESCE(${tsColumn}, $3::timestamptz),
               version = version + 1
           WHERE id = $1
           RETURNING id, status, started_at, completed_at, no_show_at, updated_at`
        : `UPDATE consultation_bookings
           SET status = $2, version = version + 1
           WHERE id = $1
           RETURNING id, status, started_at, completed_at, no_show_at, updated_at`;

      const updRes = await client.query(updSql, tsColumn ? [bookingId, targetStatus, nowIso] : [bookingId, targetStatus]);
      updated = updRes.rows[0];

      await recordStatusHistory(client, {
        bookingId,
        fromStatus: b.status,
        toStatus: targetStatus,
        changedById: practitionerAccountId,
        changedByRole: 'practitioner',
        reason: reason || `Marked ${targetStatus} by practitioner`,
      });

      if (targetStatus === BOOKING_STATUS.COMPLETED || targetStatus === BOOKING_STATUS.NO_SHOW) {
        closedVideoSessions = await video.cancelSessionsForBookingInTx(client, {
          bookingId,
          actor: { accountId: practitionerAccountId, role: 'practitioner' },
          reason: reason || `booking_${targetStatus}`,
        });
      }

      await writeAudit(client, {
        actorId: practitionerAccountId,
        actorRole: 'practitioner',
        action: `BOOKING_${targetStatus.toUpperCase()}`,
        targetType: 'consultation_booking',
        targetId: bookingId,
        reason,
        metadata: { previousStatus: b.status, nextStatus: targetStatus },
        meta,
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:practitionerTransition');
    } finally {
      client.release();
    }

    if (targetStatus === BOOKING_STATUS.COMPLETED || targetStatus === BOOKING_STATUS.NO_SHOW) {
      await cancelScheduledBookingJobs(bookingId);
    }
    if (closedVideoSessions.length > 0) {
      await video.closeProviderRoomsBestEffort(closedVideoSessions, reason || `booking_${targetStatus}`);
    }

    return {
      id: updated.id,
      status: updated.status,
      startedAt: updated.started_at || null,
      completedAt: updated.completed_at || null,
      noShowAt: updated.no_show_at || null,
      updatedAt: updated.updated_at,
    };
  }

  // --------------------------------------------------------------------------
  // 8. BOOKING EXPIRATION & SESSION REMINDERS (IDEMPOTENT WORKER OPERATIONS)
  // --------------------------------------------------------------------------
  async function expireBooking(bookingId, { reason = 'payment_hold_expired', actorRole = 'worker' } = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      return { expired: false, skipped: true, reason: 'invalid_id' };
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:expireBooking');
    }

    let expiredResult = { expired: false, skipped: true, bookingId };
    let cancelledSessions = [];

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT id, status, expires_at
         FROM consultation_bookings
         WHERE id = $1
         FOR UPDATE`,
        [bookingId],
      );
      if (res.rowCount === 0) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: 'not_found' };
      }
      const b = res.rows[0];
      if (!EXPIRABLE_BOOKING_STATUSES.has(b.status)) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: `already_${b.status}`, status: b.status };
      }

      const now = nowFn();
      if (b.expires_at && new Date(b.expires_at).getTime() > now.getTime()) {
        await client.query('COMMIT');
        return { expired: false, skipped: true, reason: 'not_due_yet', expiresAt: b.expires_at };
      }

      assertBookingTransition(b.status, BOOKING_STATUS.EXPIRED, actorRole);
      const nowIso = now.toISOString();

      await client.query(
        `UPDATE consultation_bookings
         SET status = 'expired',
             expired_at = $2::timestamptz,
             version = version + 1
         WHERE id = $1`,
        [bookingId, nowIso],
      );

      await client.query(
        `UPDATE payment_orders SET status = 'expired' WHERE booking_id = $1 AND status = 'created'`,
        [bookingId],
      );

      await recordStatusHistory(client, {
        bookingId,
        fromStatus: b.status,
        toStatus: BOOKING_STATUS.EXPIRED,
        changedByRole: actorRole,
        reason,
        metadata: { expiresAt: b.expires_at || null },
      });

      cancelledSessions = await video.cancelSessionsForBookingInTx(client, {
        bookingId,
        actor: { accountId: null, role: actorRole },
        reason,
      });

      await writeAudit(client, {
        actorId: null,
        actorRole,
        action: 'BOOKING_EXPIRED',
        targetType: 'consultation_booking',
        targetId: bookingId,
        reason,
        metadata: { previousStatus: b.status, expiredAt: nowIso },
      });

      await client.query('COMMIT');
      expiredResult = {
        expired: true,
        skipped: false,
        bookingId,
        previousStatus: b.status,
        expiredAt: nowIso,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw mapDatabaseError(err, 'bookings:expireBooking');
    } finally {
      client.release();
    }

    if (cancelledSessions.length > 0) {
      await video.closeProviderRoomsBestEffort(cancelledSessions, reason);
    }

    return expiredResult;
  }

  async function expireStaleBookings({ limit = 50, actorRole = 'worker' } = {}) {
    try {
      const nowIso = nowFn().toISOString();
      const dueRes = await pool.query(
        `SELECT id FROM consultation_bookings
         WHERE status IN ('pending_payment', 'requested')
           AND expires_at IS NOT NULL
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
          const res = await expireBooking(r.id, { reason: 'payment_hold_expired', actorRole });
          if (res.expired) {
            expiredCount += 1;
            expiredIds.push(r.id);
          }
        } catch (itemErr) {
          failedCount += 1;
          logger.warn(`[bookings] sweep expireBooking failed for booking=${r.id}: ${itemErr.message}`);
        }
      }
      return { scanned: dueRes.rowCount, expiredCount, failedCount, expiredIds };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:expireStaleBookings');
    }
  }

  async function sendSessionReminder(bookingId, { actorRole = 'worker' } = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      return { sent: false, skipped: true, reason: 'invalid_id' };
    }

    let client;
    try {
      client = await pool.connect();
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:sendSessionReminder');
    }

    let notifyPayload = null;
    let claimedAtIso = null;
    let committed = false;

    try {
      await client.query('BEGIN');
      const res = await client.query(
        `SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier,
                b.scheduled_start_at, b.fee_inr, b.status, b.reminder_sent_at, b.video_call_url,
                p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
                pa.email AS practitioner_email,
                sa.email AS seeker_email, sa.phone_e164 AS seeker_phone,
                sp.display_alias AS seeker_alias
         FROM consultation_bookings b
         JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
         JOIN accounts pa ON pa.id = b.practitioner_id
         LEFT JOIN accounts sa ON sa.id = b.seeker_account_id
         LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
         WHERE b.id = $1
         FOR UPDATE OF b`,
        [bookingId],
      );
      if (res.rowCount === 0) {
        await client.query('COMMIT');
        committed = true;
        return { sent: false, skipped: true, reason: 'not_found' };
      }
      const b = res.rows[0];
      if (b.status !== BOOKING_STATUS.CONFIRMED) {
        await client.query('COMMIT');
        committed = true;
        return { sent: false, skipped: true, reason: `status_${b.status}` };
      }
      if (b.reminder_sent_at) {
        await client.query('COMMIT');
        committed = true;
        return { sent: false, skipped: true, reason: 'already_sent', reminderSentAt: b.reminder_sent_at };
      }
      if (new Date(b.scheduled_start_at).getTime() <= nowFn().getTime()) {
        await client.query('COMMIT');
        committed = true;
        return { sent: false, skipped: true, reason: 'already_started' };
      }

      const tierMeta = getTierMeta(b.practitioner_tier);
      notifyPayload = {
        email: b.seeker_email || null,
        phoneE164: b.seeker_phone || null,
        seekerAlias: b.seeker_alias || 'Client',
        practitionerName: b.practitioner_alias || b.practitioner_name,
        practitionerTierLabel: tierMeta.label,
        serviceMode: b.service_mode,
        scheduledStartAt: b.scheduled_start_at,
        totalFeeInr: Number(b.fee_inr || 0),
        videoCallUrl: b.video_call_url || null,
        bookingId: b.id,
        isReminder: true,
      };

      // Atomically claim reminder_sent_at and release the DB lock BEFORE making external email/SMS HTTP calls.
      claimedAtIso = nowFn().toISOString();
      await client.query(
        `UPDATE consultation_bookings SET reminder_sent_at = $2::timestamptz WHERE id = $1`,
        [bookingId, claimedAtIso],
      );
      await client.query('COMMIT');
      committed = true;
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw mapDatabaseError(err, 'bookings:sendSessionReminder');
    } finally {
      client.release();
    }

    const sendFn =
      typeof deliverySvc?.sendBookingReminder === 'function'
        ? deliverySvc.sendBookingReminder.bind(deliverySvc)
        : typeof deliverySvc?.sendBookingConfirmation === 'function'
          ? deliverySvc.sendBookingConfirmation.bind(deliverySvc)
          : null;

    let delivery = { delivered: false, channel: 'in_app', mode: 'in_app_only' };
    if (sendFn) {
      try {
        delivery = await sendFn(notifyPayload);
      } catch (sendErr) {
        // Release claim so BullMQ can cleanly retry transient email/SMS outages
        await pool
          .query(`UPDATE consultation_bookings SET reminder_sent_at = $2::timestamptz WHERE id = $1`, [
            bookingId,
            null,
          ])
          .catch(() => {});
        throw sendErr;
      }
    }

    await writeAudit(pool, {
      actorId: null,
      actorRole,
      action: 'BOOKING_REMINDER_SENT',
      targetType: 'consultation_booking',
      targetId: bookingId,
      metadata: { channel: delivery?.channel || 'in_app', mode: delivery?.mode || 'unknown' },
    }).catch(() => {});

    return { sent: true, skipped: false, bookingId, reminderSentAt: claimedAtIso, delivery };
  }

  async function dispatchDueReminders({ leadMinutes = null, limit = 50, actorRole = 'worker' } = {}) {
    try {
      const lead = Math.max(1, Number(leadMinutes ?? config.BOOKING_REMINDER_LEAD_MINUTES ?? 15));
      const now = nowFn();
      const windowEnd = new Date(now.getTime() + lead * 60 * 1000);
      const dueRes = await pool.query(
        `SELECT id FROM consultation_bookings
         WHERE status = 'confirmed'
           AND reminder_sent_at IS NULL
           AND scheduled_start_at > $1::timestamptz
           AND scheduled_start_at <= $2::timestamptz
         ORDER BY scheduled_start_at ASC
         LIMIT $3`,
        [now.toISOString(), windowEnd.toISOString(), Math.max(1, Math.min(200, Number(limit) || 50))],
      );

      let sentCount = 0;
      let failedCount = 0;
      const sentIds = [];
      for (const r of dueRes.rows) {
        try {
          const res = await sendSessionReminder(r.id, { actorRole });
          if (res.sent) {
            sentCount += 1;
            sentIds.push(r.id);
          }
        } catch (itemErr) {
          failedCount += 1;
          logger.warn(`[bookings] sweep sendSessionReminder failed for booking=${r.id}: ${itemErr.message}`);
        }
      }
      return { scanned: dueRes.rowCount, sentCount, failedCount, sentIds };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:dispatchDueReminders');
    }
  }

  // --------------------------------------------------------------------------
  // 9. INTERNAL VIDEO CALL ROOM ACCESS CHECK (DELEGATES TO VIDEO SERVICE + LEGACY FALLBACK)
  // --------------------------------------------------------------------------
  async function getVideoRoomAccess(actor, roomId) {
    const cleanRoomId = String(roomId || '').trim();
    if (!ROOM_ID_RE.test(cleanRoomId)) {
      throw httpError(404, 'VIDEO_ROOM_NOT_FOUND', 'Video consultation room not found.');
    }

    try {
      // First consult dedicated `video_sessions` table via VideoService
      try {
        const session = await video.getSessionByRoomId(actor, cleanRoomId);
        return {
          videoSessionId: session.id,
          roomId: session.roomId,
          bookingId: session.bookingId,
          participantRole: session.participantRole,
          practitionerName: session.practitionerName,
          practitionerCategory: session.practitionerCategory || 'Psychologist',
          practitionerTier: session.practitionerTier,
          practitionerTierLabel: session.practitionerTierLabel,
          seekerAlias: session.seekerAlias || 'Client',
          scheduledStartAt: session.scheduledStartAt,
          scheduledEndAt: session.scheduledEndAt,
          joinWindowStartsAt: session.joinWindowStartsAt,
          expiresAt: session.expiresAt,
          status: session.bookingStatus || 'confirmed',
          videoSessionStatus: session.status,
          provider: session.provider,
          videoCallPath: session.internalJoinPath,
          videoCallUrl: session.internalJoinUrl,
        };
      } catch (vsErr) {
        // Propagate explicit lifecycle rejections (expired / ended / cancelled / failed / auth)
        if (vsErr?.statusCode && vsErr.statusCode !== 404) {
          throw vsErr;
        }
      }

      // Legacy fallback for bookings confirmed before `video_sessions` existed
      const res = await pool.query(
        `SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier,
                b.scheduled_start_at, b.scheduled_end_at, b.status, b.payment_status,
                b.video_room_id, b.video_call_url,
                p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
                p.category AS practitioner_category,
                sp.display_alias AS seeker_alias
         FROM consultation_bookings b
         JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
         LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
         WHERE b.video_room_id = $1
         LIMIT 1`,
        [cleanRoomId],
      );

      if (res.rowCount === 0) {
        throw httpError(404, 'VIDEO_ROOM_NOT_FOUND', 'Video consultation room not found.');
      }
      const row = res.rows[0];
      if (row.service_mode !== 'online' || !['confirmed', 'in_progress'].includes(row.status)) {
        throw httpError(404, 'VIDEO_ROOM_NOT_FOUND', 'Video consultation room is not active.');
      }

      const isSeekerOwner = actor?.role === 'seeker' && row.seeker_account_id === actor.accountId;
      const isPractitionerOwner = actor?.role === 'practitioner' && row.practitioner_id === actor.accountId;
      if (!isSeekerOwner && !isPractitionerOwner) {
        // VibeSec anti-IDOR: never leak existence of another user's video room
        throw httpError(404, 'VIDEO_ROOM_NOT_FOUND', 'Video consultation room not found.');
      }

      const tierMeta = getTierMeta(row.practitioner_tier);
      return {
        roomId: row.video_room_id,
        bookingId: row.id,
        participantRole: isPractitionerOwner ? 'practitioner' : 'seeker',
        practitionerName: row.practitioner_alias || row.practitioner_name,
        practitionerCategory: row.practitioner_category || 'Psychologist',
        practitionerTier: row.practitioner_tier,
        practitionerTierLabel: tierMeta.label,
        seekerAlias: row.seeker_alias || 'Client',
        scheduledStartAt: row.scheduled_start_at,
        scheduledEndAt: row.scheduled_end_at,
        status: row.status,
        videoCallPath: `/video-call/${row.video_room_id}`,
        videoCallUrl: row.video_call_url || buildInternalVideoCallLink(row.video_room_id, config).videoCallUrl,
      };
    } catch (err) {
      throw mapDatabaseError(err, 'bookings:getVideoRoomAccess');
    }
  }

  return {
    videoService: video,
    getCatalog,
    listPractitioners,
    getPractitionerAvailability,
    addPractitionerAvailabilitySlot,
    deletePractitionerAvailabilitySlot,
    createBooking,
    confirmBookingInTx,
    dispatchBookingNotifications,
    listSeekerBookings,
    listPractitionerBookings,
    getBookingById,
    getBookingStatusHistory,
    cancelBooking,
    practitionerConfirmBooking,
    practitionerStartBooking: (pracId, bookingId, body, meta) =>
      transitionPractitionerBooking(pracId, bookingId, BOOKING_STATUS.IN_PROGRESS, body, meta),
    practitionerCompleteBooking: (pracId, bookingId, body, meta) =>
      transitionPractitionerBooking(pracId, bookingId, BOOKING_STATUS.COMPLETED, body, meta),
    practitionerMarkNoShow: (pracId, bookingId, body, meta) =>
      transitionPractitionerBooking(pracId, bookingId, BOOKING_STATUS.NO_SHOW, body, meta),
    expireBooking,
    expireStaleBookings,
    sendSessionReminder,
    dispatchDueReminders,
    getVideoRoomAccess,
  };
}
