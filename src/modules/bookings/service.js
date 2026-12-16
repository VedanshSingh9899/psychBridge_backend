// backend/src/modules/bookings/service.js
// Client Session Booking Flow, Psychologist Tier Directory & Internal Video Call Room Access.
// - Strictly 3 client service modes: 'online', 'offline', 'at_home' (NO 'hybrid')
// - At Home marked as Premium service with extra pricing, exclusive to 'psychologist_gold' tier
// - Two psychologist tiers: 'psychologist' (standard) and 'psychologist_gold' (experienced, standard + premium)
// - Online bookings generate & dispatch an internal video call route (`/video-call/<roomId>`)
// - VibeSec hardened: server-side pricing, AES-256-GCM encrypted home addresses, strict anti-IDOR ownership checks.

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
import { createPaymentGateway } from '../payments/gateway.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROOM_ID_RE = /^pb-call-[a-f0-9]{16}$/i;
const ALLOWED_DURATIONS = new Set([30, 45, 60]);

function frontendBaseUrl(config = env) {
  return String(config.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, '');
}

export function computeBookingPricing({ sessionFeeInr, practitionerTier, atHomeSurchargeInr, serviceMode, config = env }) {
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

export function buildInternalVideoCallLink(roomId, config = env) {
  const videoCallPath = `/video-call/${roomId}`;
  const videoCallUrl = `${frontendBaseUrl(config)}${videoCallPath}`;
  return { videoCallPath, videoCallUrl };
}

export function createBookingsService({
  pool,
  config = env,
  gateway = null,
  otpDelivery = null,
  fetchImpl = globalThis.fetch,
}) {
  const paymentGateway = gateway || createPaymentGateway(config, { fetchImpl });
  const deliverySvc = otpDelivery || createOtpDeliveryService(config, { fetchImpl });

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

    const res = await pool.query(
      `SELECT a.id AS account_id,
              p.full_legal_name, p.public_alias, p.base_city, p.base_state,
              p.category, p.languages, p.focus_areas, p.therapeutic_approaches,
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

    const items = [];
    for (const row of res.rows) {
      const tier = PRACTITIONER_TIER_SET.has(row.practitioner_tier)
        ? row.practitioner_tier
        : 'psychologist';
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
  // 2. CONFIRM BOOKING & GENERATE / SEND INTERNAL VIDEO CALL LINK (ONLINE)
  // --------------------------------------------------------------------------
  async function confirmBookingInTx(client, { bookingId, paymentOrderId = null, providerPaymentId = null, meta = {} }) {
    const bRes = await client.query(
      `SELECT b.id, b.seeker_account_id, b.practitioner_id, b.service_mode, b.practitioner_tier,
              b.scheduled_start_at, b.scheduled_end_at, b.base_fee_inr, b.service_premium_inr, b.fee_inr,
              b.status, b.payment_status, b.video_room_id, b.video_call_url, b.video_link_sent_at,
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

    let videoRoomId = row.video_room_id || null;
    let videoCallUrl = row.video_call_url || null;
    let videoCallPath = videoRoomId ? `/video-call/${videoRoomId}` : null;
    let joinTokenHash = null;

    if (row.service_mode === 'online' && !videoRoomId) {
      videoRoomId = `pb-call-${crypto.randomBytes(8).toString('hex')}`;
      const rawJoinToken = generateOpaqueToken(24);
      joinTokenHash = sha256Hex(rawJoinToken);
      const links = buildInternalVideoCallLink(videoRoomId, config);
      videoCallPath = links.videoCallPath;
      videoCallUrl = links.videoCallUrl;
    }

    const updRes = await client.query(
      `UPDATE consultation_bookings
       SET status = 'confirmed',
           payment_status = CASE WHEN fee_inr = 0 THEN 'not_required' ELSE 'paid' END,
           payment_order_id = COALESCE($2, payment_order_id),
           payment_reference = COALESCE($3, payment_reference),
           video_room_id = COALESCE(video_room_id, $4),
           video_join_token_sha256 = COALESCE(video_join_token_sha256, $5),
           video_call_url = COALESCE(video_call_url, $6),
           video_link_sent_at = CASE WHEN $4 IS NOT NULL THEN COALESCE(video_link_sent_at, now()) ELSE video_link_sent_at END
       WHERE id = $1
       RETURNING status, payment_status, video_room_id, video_call_url, video_link_sent_at, updated_at`,
      [bookingId, paymentOrderId, providerPaymentId, videoRoomId, joinTokenHash, videoCallUrl],
    );
    const updated = updRes.rows[0];

    await writeAudit(client, {
      actorId: row.seeker_account_id,
      actorRole: 'seeker',
      action: 'BOOKING_CONFIRMED',
      targetType: 'consultation_booking',
      targetId: bookingId,
      metadata: {
        serviceMode: row.service_mode,
        practitionerTier: row.practitioner_tier,
        feeInr: row.fee_inr,
        videoRoomGenerated: Boolean(updated.video_room_id),
      },
      meta,
    });

    const tierMeta = getTierMeta(row.practitioner_tier);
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
    };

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
        status: updated.status,
        paymentStatus: updated.payment_status,
        paymentOrderId: paymentOrderId || null,
        videoRoomId: updated.video_room_id || null,
        videoCallPath: updated.video_room_id ? `/video-call/${updated.video_room_id}` : null,
        videoCallUrl: updated.video_call_url || null,
        videoLinkSentAt: updated.video_link_sent_at || null,
        homeCity: row.home_city || null,
        homePincode: row.home_pincode || null,
      },
      notificationPayload,
    };
  }

  async function dispatchBookingNotifications(notificationPayload) {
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
  // 3. CREATE BOOKING + SERVER-PRICED PAYMENT ORDER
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
    const nowMs = Date.now();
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

    const client = await pool.connect();
    let notificationPayload = null;
    let resultPayload = null;

    try {
      await client.query('BEGIN');

      const pracRes = await client.query(
        `SELECT a.id, a.status,
                p.full_legal_name, p.public_alias, p.verification_stage, p.is_publicly_listed,
                p.practitioner_tier, p.service_modes, p.consultation_mode,
                p.session_fee_inr, p.at_home_surcharge_inr, p.base_city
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

      const tier = PRACTITIONER_TIER_SET.has(prac.practitioner_tier)
        ? prac.practitioner_tier
        : 'psychologist';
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

      // Check overlapping active bookings for this practitioner
      const overlapRes = await client.query(
        `SELECT id FROM consultation_bookings
         WHERE practitioner_id = $1
           AND status IN ('pending_payment', 'requested', 'confirmed')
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
           payment_mode, payment_status, status,
           home_address_encrypted, home_city, home_pincode, client_notes
         )
         VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, 'gateway_escrow', 'pending', 'pending_payment', $10, $11, $12, $13)
         RETURNING id, scheduled_start_at, scheduled_end_at, status, payment_status, created_at`,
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
          homeAddressEncrypted,
          homeCity,
          homePincode,
          clientNotes,
        ],
      );
      const bookingRow = insBooking.rows[0];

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
      throw err;
    } finally {
      client.release();
    }

    if (notificationPayload) {
      await dispatchBookingNotifications(notificationPayload);
    }

    return resultPayload;
  }

  // --------------------------------------------------------------------------
  // 4. LIST SEEKER BOOKINGS & PRACTITIONER BOOKINGS (STRICT OWNER FILTER)
  // --------------------------------------------------------------------------
  async function listSeekerBookings(seekerAccountId) {
    const res = await pool.query(
      `SELECT b.id, b.practitioner_id, b.service_mode, b.practitioner_tier,
              b.scheduled_start_at, b.scheduled_end_at,
              b.base_fee_inr, b.service_premium_inr, b.fee_inr,
              b.payment_status, b.payment_order_id, b.payment_reference,
              b.video_room_id, b.video_call_url, b.video_link_sent_at,
              b.home_address_encrypted, b.home_city, b.home_pincode, b.client_notes,
              b.status, b.created_at,
              p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias,
              p.category AS practitioner_category, p.base_city AS practitioner_city,
              addr.clinic_name, addr.city AS clinic_city
       FROM consultation_bookings b
       JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
       LEFT JOIN practitioner_addresses addr
         ON addr.practitioner_id = b.practitioner_id AND addr.address_kind = 'practice_clinic' AND addr.is_public = TRUE
       WHERE b.seeker_account_id = $1
       ORDER BY b.created_at DESC
       LIMIT 30`,
      [seekerAccountId],
    );

    return {
      items: res.rows.map((r) => {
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
    };
  }

  async function listPractitionerBookings(practitionerAccountId) {
    const res = await pool.query(
      `SELECT b.id, b.seeker_account_id, b.service_mode, b.practitioner_tier,
              b.scheduled_start_at, b.scheduled_end_at,
              b.base_fee_inr, b.service_premium_inr, b.fee_inr,
              b.payment_status, b.video_room_id, b.video_call_url,
              b.home_address_encrypted, b.home_city, b.home_pincode, b.client_notes,
              b.status, b.created_at,
              sp.display_alias AS seeker_alias
       FROM consultation_bookings b
       LEFT JOIN seeker_profiles sp ON sp.account_id = b.seeker_account_id
       WHERE b.practitioner_id = $1
       ORDER BY b.scheduled_start_at ASC
       LIMIT 30`,
      [practitionerAccountId],
    );

    return {
      items: res.rows.map((r) => ({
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
        videoRoomId: r.status === 'confirmed' ? r.video_room_id || null : null,
        videoCallPath: r.status === 'confirmed' && r.video_room_id ? `/video-call/${r.video_room_id}` : null,
        videoCallUrl: r.status === 'confirmed' ? r.video_call_url || null : null,
        // Decrypt home visit address ONLY for confirmed At Home bookings assigned to this practitioner
        homeVisitAddress:
          r.service_mode === 'at_home' && r.status === 'confirmed' && r.home_address_encrypted
            ? unsealField(r.home_address_encrypted, config)
            : null,
        homeCity: r.home_city || null,
        homePincode: r.home_pincode || null,
        clientNotes: r.client_notes || null,
        createdAt: r.created_at,
      })),
    };
  }

  async function cancelBooking(actor, bookingId, meta = {}) {
    if (!UUID_RE.test(String(bookingId || ''))) {
      throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
    }
    const res = await pool.query(
      `SELECT id, seeker_account_id, practitioner_id, status
       FROM consultation_bookings
       WHERE id = $1`,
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
    if (!['pending_payment', 'requested', 'confirmed'].includes(b.status)) {
      throw httpError(409, 'BOOKING_NOT_CANCELLABLE', `Booking cannot be cancelled in status "${b.status}".`);
    }

    const nextStatus = isSeekerOwner ? 'cancelled_by_seeker' : 'cancelled_by_practitioner';
    await pool.query(`UPDATE consultation_bookings SET status = $2 WHERE id = $1`, [bookingId, nextStatus]);
    await writeAudit(pool, {
      actorId: actor.accountId,
      actorRole: actor.role,
      action: 'BOOKING_CANCELLED',
      targetType: 'consultation_booking',
      targetId: bookingId,
      metadata: { nextStatus },
      meta,
    });

    return { id: bookingId, status: nextStatus };
  }

  // --------------------------------------------------------------------------
  // 5. INTERNAL VIDEO CALL ROOM ACCESS CHECK (STRICT PARTICIPANT ANTI-IDOR)
  // --------------------------------------------------------------------------
  async function getVideoRoomAccess(actor, roomId) {
    const cleanRoomId = String(roomId || '').trim();
    if (!ROOM_ID_RE.test(cleanRoomId)) {
      throw httpError(404, 'VIDEO_ROOM_NOT_FOUND', 'Video consultation room not found.');
    }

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
    if (row.service_mode !== 'online' || row.status !== 'confirmed') {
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
  }

  return {
    getCatalog,
    listPractitioners,
    createBooking,
    confirmBookingInTx,
    dispatchBookingNotifications,
    listSeekerBookings,
    listPractitionerBookings,
    cancelBooking,
    getVideoRoomAccess,
  };
}
