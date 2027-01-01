// backend/src/modules/payments/service.js
// Unified Payment Gateway Service for:
//   1. Session Bookings (Online, Offline, At Home Premium) -> confirms booking + dispatches internal video call link
//   2. Talk Anonymously (Paid Extended / Priority Anonymous Sessions) -> unlocks verified pass for Talk Now queue
// VibeSec hardened: server-side pricing, strict ownership checks (anti-IDOR 404), HMAC-SHA256 verification, idempotency.

import env from '../../config/env.js';
import { sha256Hex } from '../../utils/crypto.js';
import { httpError } from '../professionals/validators.js';
import { createBookingsService } from '../bookings/service.js';
import { createPaymentGateway, getTalkAnonymouslyPlan } from './gateway.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_METHODS = new Set(['upi', 'card', 'netbanking', 'wallet']);

export function createPaymentsService({
  pool,
  config = env,
  gateway = null,
  bookingsService = null,
  otpDelivery = null,
  fetchImpl = globalThis.fetch,
}) {
  const paymentGateway = gateway || createPaymentGateway(config, { fetchImpl });
  const bookings =
    bookingsService ||
    createBookingsService({ pool, config, gateway: paymentGateway, otpDelivery, fetchImpl });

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

  function getConfig() {
    return paymentGateway.getPublicConfig();
  }

  async function resolveSeekerDevice(db, rawDeviceUuid, { seekerAccountId = null, lang = 'hi' } = {}) {
    const clean = typeof rawDeviceUuid === 'string' ? rawDeviceUuid.trim().slice(0, 128) : '';
    if (!clean) return null;
    const fingerprint = sha256Hex(clean);

    const existing = await db.query(
      `SELECT id, claimed_account_id FROM seeker_devices WHERE device_fingerprint_sha256 = $1 LIMIT 1`,
      [fingerprint],
    );
    if (existing.rowCount > 0) {
      return existing.rows[0].id;
    }

    const ins = await db.query(
      `INSERT INTO seeker_devices (device_fingerprint_sha256, current_alias, preferred_lang, claimed_account_id)
       VALUES ($1, 'QuietGuest', $2, $3)
       ON CONFLICT (device_fingerprint_sha256) DO UPDATE SET
         claimed_account_id = COALESCE(seeker_devices.claimed_account_id, EXCLUDED.claimed_account_id)
       RETURNING id`,
      [fingerprint, ['hi', 'en'].includes(lang) ? lang : 'hi', seekerAccountId],
    );
    return ins.rows[0].id;
  }

  function assertOrderOwnership(orderRow, { seekerAccountId = null, deviceId = null } = {}) {
    if (orderRow.seeker_account_id && seekerAccountId && orderRow.seeker_account_id === seekerAccountId) {
      return true;
    }
    if (orderRow.seeker_device_id && deviceId && orderRow.seeker_device_id === deviceId) {
      return true;
    }
    throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
  }

  function formatOrder(row) {
    return {
      id: row.id,
      purpose: row.purpose,
      bookingId: row.booking_id || null,
      supportCaseId: row.support_case_id || null,
      planCode: row.plan_code || null,
      provider: row.provider,
      providerMode: row.provider_mode,
      providerOrderId: row.provider_order_id,
      providerPaymentId: row.provider_payment_id || null,
      keyId: paymentGateway.getPublicConfig().keyId,
      amountInr: Number(row.amount_inr),
      amountPaise: Number(row.amount_paise),
      currency: row.currency,
      status: row.status,
      paymentMethod: row.payment_method || null,
      signatureVerified: Boolean(row.signature_verified),
      paidAt: row.paid_at || null,
      createdAt: row.created_at,
    };
  }

  // --------------------------------------------------------------------------
  // 1. CREATE PAYMENT ORDER (session_booking OR talk_anonymously)
  // --------------------------------------------------------------------------
  async function createOrder({ seekerAccountId = null, body = {}, meta = {} }) {
    const purpose = String(body.purpose || '').trim().toLowerCase();
    if (purpose !== 'session_booking' && purpose !== 'talk_anonymously') {
      throw httpError(400, 'VALIDATION_ERROR', 'purpose must be "session_booking" or "talk_anonymously".');
    }

    if (purpose === 'session_booking') {
      if (!seekerAccountId) {
        throw httpError(401, 'NOT_AUTHENTICATED', 'Sign in with Phone Number or Google to pay for a session booking.');
      }
      const bookingId = String(body.bookingId || '').trim();
      if (!UUID_RE.test(bookingId)) {
        throw httpError(400, 'VALIDATION_ERROR', 'A valid bookingId is required.');
      }

      const client = await pool.connect();
      let committed = false;
      try {
        await client.query('BEGIN');
        const bRes = await client.query(
          `SELECT id, seeker_account_id, service_mode, practitioner_tier, base_fee_inr, service_premium_inr,
                  fee_inr, status, payment_status, payment_order_id, expires_at
           FROM consultation_bookings
           WHERE id = $1 AND seeker_account_id = $2
           FOR UPDATE`,
          [bookingId, seekerAccountId],
        );
        if (bRes.rowCount === 0) {
          throw httpError(404, 'BOOKING_NOT_FOUND', 'Booking not found.');
        }
        const booking = bRes.rows[0];
        if (booking.payment_status === 'paid' || booking.status === 'confirmed' || booking.status === 'in_progress' || booking.status === 'completed') {
          throw httpError(409, 'ALREADY_PAID', 'This booking has already been paid and confirmed.');
        }
        if (booking.status.startsWith('cancelled')) {
          throw httpError(409, 'BOOKING_CANCELLED', 'Cancelled bookings cannot be paid.');
        }
        if (booking.status === 'expired' || booking.status === 'no_show' || (booking.expires_at && new Date(booking.expires_at).getTime() <= Date.now())) {
          throw httpError(409, 'BOOKING_EXPIRED', 'This booking hold has expired and can no longer be paid. Please create a new booking.');
        }

        if (booking.payment_order_id) {
          const existingOrder = await client.query(
            `SELECT * FROM payment_orders WHERE id = $1 AND status = 'created' LIMIT 1`,
            [booking.payment_order_id],
          );
          if (existingOrder.rowCount > 0) {
            await client.query('COMMIT');
            committed = true;
            return { paymentOrder: formatOrder(existingOrder.rows[0]) };
          }
        }

        const gwOrder = await paymentGateway.createOrder({
          amountInr: booking.fee_inr,
          currency: 'INR',
          receipt: `bk_${booking.id.slice(0, 12)}`,
          notes: { purpose: 'session_booking', bookingId: booking.id, serviceMode: booking.service_mode },
        });

        const insOrder = await client.query(
          `INSERT INTO payment_orders (
             purpose, booking_id, seeker_account_id,
             provider, provider_mode, provider_order_id,
             amount_inr, amount_paise, currency, status, metadata
           )
           VALUES ('session_booking', $1, $2, $3, $4, $5, $6, $7, $8, 'created', $9::jsonb)
           RETURNING *`,
          [
            booking.id,
            seekerAccountId,
            gwOrder.provider,
            gwOrder.providerMode,
            gwOrder.providerOrderId,
            gwOrder.amountInr,
            gwOrder.amountPaise,
            gwOrder.currency,
            JSON.stringify({
              serviceMode: booking.service_mode,
              practitionerTier: booking.practitioner_tier,
              baseFeeInr: booking.base_fee_inr,
              servicePremiumInr: booking.service_premium_inr,
            }),
          ],
        );

        await client.query(
          `UPDATE consultation_bookings SET payment_order_id = $2 WHERE id = $1`,
          [booking.id, insOrder.rows[0].id],
        );

        await client.query('COMMIT');
        committed = true;
        return { paymentOrder: formatOrder(insOrder.rows[0]) };
      } catch (err) {
        if (!committed) {
          await client.query('ROLLBACK').catch(() => {});
        }
        throw err;
      } finally {
        client.release();
      }
    }

    // ---- Talk Anonymously paid pass (works for BOTH anonymous deviceUuid & signed-in seekers) ----
    const plan = getTalkAnonymouslyPlan(body.planId || body.planCode || 'talk_anon_30m');
    if (!plan) {
      throw httpError(
        400,
        'INVALID_PLAN',
        'Select a valid Talk Anonymously plan (talk_anon_30m or talk_anon_priority_45m).',
      );
    }

    const deviceUuid = String(body.deviceUuid || body.device_uuid || '').trim();
    if (!seekerAccountId && !deviceUuid) {
      throw httpError(400, 'VALIDATION_ERROR', 'deviceUuid is required for anonymous Talk Anonymously checkout.');
    }

    const client = await pool.connect();
    let committed = false;
    try {
      await client.query('BEGIN');
      const deviceId = deviceUuid
        ? await resolveSeekerDevice(client, deviceUuid, { seekerAccountId, lang: body.lang })
        : null;

      const gwOrder = await paymentGateway.createOrder({
        amountInr: plan.amountInr,
        currency: 'INR',
        receipt: `ta_${Date.now().toString(36)}`,
        notes: { purpose: 'talk_anonymously', planCode: plan.id, durationMin: plan.durationMin },
      });

      const insOrder = await client.query(
        `INSERT INTO payment_orders (
           purpose, seeker_account_id, seeker_device_id, plan_code,
           provider, provider_mode, provider_order_id,
           amount_inr, amount_paise, currency, status, metadata
         )
         VALUES ('talk_anonymously', $1, $2, $3, $4, $5, $6, $7, $8, $9, 'created', $10::jsonb)
         RETURNING *`,
        [
          seekerAccountId,
          deviceId,
          plan.id,
          gwOrder.provider,
          gwOrder.providerMode,
          gwOrder.providerOrderId,
          gwOrder.amountInr,
          gwOrder.amountPaise,
          gwOrder.currency,
          JSON.stringify({
            planLabel: plan.label,
            durationMin: plan.durationMin,
            wrapAtSec: plan.wrapAtSec,
            hardCloseAtSec: plan.hardCloseAtSec,
          }),
        ],
      );

      await writeAudit(client, {
        actorId: seekerAccountId,
        actorRole: 'seeker',
        action: 'PAYMENT_ORDER_CREATED',
        targetType: 'payment_order',
        targetId: insOrder.rows[0].id,
        metadata: { purpose: 'talk_anonymously', planCode: plan.id, amountInr: plan.amountInr },
        meta,
      });

      await client.query('COMMIT');
      committed = true;
      return {
        paymentOrder: formatOrder(insOrder.rows[0]),
        plan,
      };
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // --------------------------------------------------------------------------
  // 2. VERIFY PAYMENT SIGNATURE & FULFILL BOOKING / TALK ANONYMOUSLY PASS
  // --------------------------------------------------------------------------
  async function verifyPayment({ seekerAccountId = null, body = {}, meta = {} }) {
    const orderId = String(body.orderId || '').trim();
    const providerPaymentId = String(body.providerPaymentId || '').trim();
    const providerSignature = String(body.providerSignature || '').trim();
    const rawMethod = String(body.paymentMethod || 'upi').trim().toLowerCase();
    const paymentMethod = ALLOWED_METHODS.has(rawMethod) ? rawMethod : 'upi';
    const deviceUuid = String(body.deviceUuid || body.device_uuid || '').trim();

    if (!UUID_RE.test(orderId)) {
      throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
    }
    if (!providerPaymentId || !providerSignature) {
      throw httpError(400, 'VALIDATION_ERROR', 'providerPaymentId and providerSignature are required.');
    }

    const client = await pool.connect();
    let notificationPayload = null;
    let verifiedResult = null;
    let committed = false;

    try {
      await client.query('BEGIN');

      const deviceId = deviceUuid
        ? await resolveSeekerDevice(client, deviceUuid, { seekerAccountId })
        : null;

      const res = await client.query(
        `SELECT * FROM payment_orders WHERE id = $1 FOR UPDATE`,
        [orderId],
      );
      if (res.rowCount === 0) {
        throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
      }
      const order = res.rows[0];
      assertOrderOwnership(order, { seekerAccountId, deviceId });

      // Idempotent re-verification when already captured
      if (order.status === 'captured') {
        let bookingSummary = null;
        if (order.purpose === 'session_booking' && order.booking_id) {
          const bRes = await client.query(
            `SELECT b.id, b.service_mode, b.practitioner_tier, b.scheduled_start_at, b.scheduled_end_at,
                    b.base_fee_inr, b.service_premium_inr, b.fee_inr, b.status, b.payment_status,
                    b.video_room_id, b.video_call_url, b.video_link_sent_at,
                    p.full_legal_name AS practitioner_name, p.public_alias AS practitioner_alias
             FROM consultation_bookings b
             JOIN practitioner_profiles p ON p.account_id = b.practitioner_id
             WHERE b.id = $1`,
            [order.booking_id],
          );
          if (bRes.rowCount > 0) {
            const b = bRes.rows[0];
            bookingSummary = {
              id: b.id,
              practitionerName: b.practitioner_alias || b.practitioner_name,
              serviceMode: b.service_mode,
              practitionerTier: b.practitioner_tier,
              scheduledStartAt: b.scheduled_start_at,
              scheduledEndAt: b.scheduled_end_at,
              baseFeeInr: Number(b.base_fee_inr || 0),
              servicePremiumInr: Number(b.service_premium_inr || 0),
              totalFeeInr: Number(b.fee_inr || 0),
              status: b.status,
              paymentStatus: b.payment_status,
              videoRoomId: b.video_room_id || null,
              videoCallPath: b.video_room_id ? `/video-call/${b.video_room_id}` : null,
              videoCallUrl: b.video_call_url || null,
              videoLinkSentAt: b.video_link_sent_at || null,
            };
          }
        }
        await client.query('COMMIT');
        committed = true;
        return {
          verified: true,
          idempotent: true,
          paymentOrder: formatOrder(order),
          ...(bookingSummary ? { booking: bookingSummary } : {}),
          ...(order.purpose === 'talk_anonymously'
            ? {
                talkPass: {
                  paymentOrderId: order.id,
                  planCode: order.plan_code,
                  plan: getTalkAnonymouslyPlan(order.plan_code),
                  readyToJoin: true,
                },
              }
            : {}),
        };
      }

      if (!['created', 'authorized'].includes(order.status)) {
        throw httpError(
          409,
          'PAYMENT_ORDER_NOT_PAYABLE',
          `Payment order in status "${order.status}" cannot be verified.`,
        );
      }

      const validSig = paymentGateway.verifyPaymentSignature({
        providerOrderId: order.provider_order_id,
        providerPaymentId,
        providerSignature,
      });

      if (!validSig) {
        await writeAudit(client, {
          actorId: seekerAccountId,
          actorRole: 'seeker',
          action: 'PAYMENT_SIGNATURE_FAILED',
          targetType: 'payment_order',
          targetId: order.id,
          metadata: { purpose: order.purpose, provider: order.provider },
          meta,
        });
        await client.query('COMMIT');
        committed = true;
        throw httpError(400, 'PAYMENT_SIGNATURE_INVALID', 'Payment verification signature is invalid.');
      }

      const updOrder = await client.query(
        `UPDATE payment_orders
         SET status = 'captured',
             provider_payment_id = $2,
             payment_method = $3,
             signature_verified = TRUE,
             paid_at = now()
         WHERE id = $1 AND status IN ('created', 'authorized')
         RETURNING *`,
        [order.id, providerPaymentId, paymentMethod],
      );
      if (updOrder.rowCount === 0) {
        throw httpError(409, 'PAYMENT_ORDER_NOT_PAYABLE', 'Payment order state changed concurrently.');
      }
      const capturedOrder = updOrder.rows[0];

      await writeAudit(client, {
        actorId: seekerAccountId,
        actorRole: 'seeker',
        action: 'PAYMENT_CAPTURED',
        targetType: 'payment_order',
        targetId: capturedOrder.id,
        metadata: {
          purpose: capturedOrder.purpose,
          amountInr: capturedOrder.amount_inr,
          provider: capturedOrder.provider,
          paymentMethod,
        },
        meta,
      });

      let confirmedBooking = null;
      if (capturedOrder.purpose === 'session_booking' && capturedOrder.booking_id) {
        const confirmed = await bookings.confirmBookingInTx(client, {
          bookingId: capturedOrder.booking_id,
          paymentOrderId: capturedOrder.id,
          providerPaymentId,
          meta,
        });
        confirmedBooking = confirmed.booking;
        notificationPayload = confirmed.notificationPayload;
      }

      await client.query('COMMIT');
      committed = true;

      verifiedResult = {
        verified: true,
        idempotent: false,
        paymentOrder: formatOrder(capturedOrder),
        ...(confirmedBooking ? { booking: confirmedBooking } : {}),
        ...(capturedOrder.purpose === 'talk_anonymously'
          ? {
              talkPass: {
                paymentOrderId: capturedOrder.id,
                planCode: capturedOrder.plan_code,
                plan: getTalkAnonymouslyPlan(capturedOrder.plan_code),
                readyToJoin: true,
              },
            }
          : {}),
      };
    } catch (err) {
      if (!committed) {
        await client.query('ROLLBACK').catch(() => {});
      }
      if (err?.code === '23505') {
        throw httpError(
          409,
          'DUPLICATE_PAYMENT_ID',
          'This payment reference has already been used for another order.',
        );
      }
      throw err;
    } finally {
      client.release();
    }

    if (notificationPayload) {
      const delivery = await bookings.dispatchBookingNotifications(notificationPayload);
      if (verifiedResult?.booking) {
        verifiedResult.notification = delivery;
      }
    }

    return verifiedResult;
  }

  // --------------------------------------------------------------------------
  // 3. PLACEHOLDER / SANDBOX CHECKOUT COMPLETION (ONLY IN PLACEHOLDER MODE)
  // --------------------------------------------------------------------------
  async function completePlaceholderCheckout({ seekerAccountId = null, orderId, body = {}, meta = {} }) {
    if (paymentGateway.mode !== 'placeholder') {
      throw httpError(
        403,
        'PLACEHOLDER_DISABLED',
        'Placeholder checkout is disabled because a live payment gateway is configured.',
      );
    }
    if (!UUID_RE.test(String(orderId || ''))) {
      throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
    }

    const deviceUuid = String(body.deviceUuid || body.device_uuid || '').trim();
    const deviceId = deviceUuid
      ? await resolveSeekerDevice(pool, deviceUuid, { seekerAccountId })
      : null;

    const res = await pool.query(`SELECT * FROM payment_orders WHERE id = $1 LIMIT 1`, [orderId]);
    if (res.rowCount === 0) {
      throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
    }
    const order = res.rows[0];
    assertOrderOwnership(order, { seekerAccountId, deviceId });

    if (order.status === 'captured') {
      return verifyPayment({
        seekerAccountId,
        body: {
          orderId: order.id,
          providerPaymentId: order.provider_payment_id,
          providerSignature: paymentGateway.signPaymentPayload({
            providerOrderId: order.provider_order_id,
            providerPaymentId: order.provider_payment_id,
          }),
          paymentMethod: order.payment_method || body.paymentMethod || 'upi',
          deviceUuid,
        },
        meta,
      });
    }

    const proof = paymentGateway.createPlaceholderPaymentProof({
      providerOrderId: order.provider_order_id,
    });

    if (body.autoVerify === false) {
      return {
        orderId: order.id,
        providerOrderId: order.provider_order_id,
        providerPaymentId: proof.providerPaymentId,
        providerSignature: proof.providerSignature,
      };
    }

    return verifyPayment({
      seekerAccountId,
      body: {
        orderId: order.id,
        providerPaymentId: proof.providerPaymentId,
        providerSignature: proof.providerSignature,
        paymentMethod: body.paymentMethod || 'upi',
        deviceUuid,
      },
      meta,
    });
  }

  async function getOrder({ seekerAccountId = null, orderId, deviceUuid = '' }) {
    if (!UUID_RE.test(String(orderId || ''))) {
      throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
    }
    const deviceId = deviceUuid
      ? await resolveSeekerDevice(pool, deviceUuid, { seekerAccountId })
      : null;
    const res = await pool.query(`SELECT * FROM payment_orders WHERE id = $1 LIMIT 1`, [orderId]);
    if (res.rowCount === 0) {
      throw httpError(404, 'PAYMENT_ORDER_NOT_FOUND', 'Payment order not found.');
    }
    const order = res.rows[0];
    assertOrderOwnership(order, { seekerAccountId, deviceId });
    return { paymentOrder: formatOrder(order) };
  }

  async function handleWebhook({ rawBody, body = {}, signatureHeader, meta = {} }) {
    const payloadToVerify = rawBody ?? JSON.stringify(body || {});
    if (!paymentGateway.verifyWebhookSignature(payloadToVerify, signatureHeader)) {
      throw httpError(401, 'WEBHOOK_SIGNATURE_INVALID', 'Invalid payment webhook signature.');
    }

    const eventType = String(body.event || '').trim().toLowerCase();
    const providerOrderId = String(body.providerOrderId || body.payload?.payment?.entity?.order_id || '').trim();
    const providerPaymentId = String(body.providerPaymentId || body.payload?.payment?.entity?.id || '').trim();
    const rawWebhookAmount = body.amountPaise ?? body.payload?.payment?.entity?.amount;
    const webhookAmountPaise =
      rawWebhookAmount !== undefined && rawWebhookAmount !== null && rawWebhookAmount !== ''
        ? Number(rawWebhookAmount)
        : null;
    const rawWebhookCurrency = body.currency ?? body.payload?.payment?.entity?.currency;
    const webhookCurrency =
      typeof rawWebhookCurrency === 'string' && rawWebhookCurrency.trim()
        ? rawWebhookCurrency.trim().toUpperCase()
        : null;

    if (!providerOrderId) {
      throw httpError(400, 'VALIDATION_ERROR', 'Missing providerOrderId in webhook payload.');
    }

    if (eventType === 'payment.captured') {
      const client = await pool.connect();
      let notificationPayload = null;
      let webhookResult = null;
      let committed = false;
      try {
        await client.query('BEGIN');
        // Lock the payment_orders row inside the transaction to prevent concurrent webhook/verify TOCTOU races
        const lockedRes = await client.query(
          `SELECT id, seeker_account_id, seeker_device_id, status FROM payment_orders WHERE provider_order_id = $1 FOR UPDATE`,
          [providerOrderId],
        );
        if (lockedRes.rowCount === 0) {
          await client.query('COMMIT');
          committed = true;
          return { received: true, matched: false };
        }
        const lockedOrder = lockedRes.rows[0];
        if (lockedOrder.status === 'captured') {
          await client.query('COMMIT');
          committed = true;
          return { received: true, matched: true, status: 'captured', idempotent: true };
        }
        if (!['created', 'authorized'].includes(lockedOrder.status)) {
          await client.query('COMMIT');
          committed = true;
          return { received: true, matched: true, status: lockedOrder.status, ignored: true };
        }

        const upd = await client.query(
          `UPDATE payment_orders
           SET status = 'captured',
               provider_payment_id = COALESCE($2, provider_payment_id),
               signature_verified = TRUE,
               paid_at = COALESCE(paid_at, now())
           WHERE id = $1 AND status IN ('created', 'authorized')
           RETURNING *`,
          [lockedOrder.id, providerPaymentId || null],
        );
        if (upd.rowCount === 0) {
          await client.query('COMMIT');
          committed = true;
          return { received: true, matched: true, status: lockedOrder.status, idempotent: true };
        }
        const cap = upd.rows[0];
        // Guard against underpayment or currency tampering in live gateway webhooks (rolls back UPDATE atomically)
        if (
          webhookAmountPaise !== null &&
          cap.amount_paise !== undefined &&
          cap.amount_paise !== null &&
          (!Number.isFinite(webhookAmountPaise) || webhookAmountPaise !== Number(cap.amount_paise))
        ) {
          throw httpError(
            400,
            'PAYMENT_AMOUNT_MISMATCH',
            'Captured webhook amount does not match the server-priced payment order.',
          );
        }
        if (
          webhookCurrency !== null &&
          cap.currency &&
          webhookCurrency !== String(cap.currency).trim().toUpperCase()
        ) {
          throw httpError(
            400,
            'PAYMENT_CURRENCY_MISMATCH',
            'Captured webhook currency does not match the payment order.',
          );
        }
        if (cap.purpose === 'session_booking' && cap.booking_id) {
          const confirmed = await bookings.confirmBookingInTx(client, {
            bookingId: cap.booking_id,
            paymentOrderId: cap.id,
            providerPaymentId: cap.provider_payment_id,
            meta,
          });
          notificationPayload = confirmed.notificationPayload;
        }
        await client.query('COMMIT');
        committed = true;
        webhookResult = { received: true, matched: true, status: 'captured' };
      } catch (err) {
        if (!committed) {
          await client.query('ROLLBACK').catch(() => {});
        }
        if (err?.code === '23505') {
          throw httpError(
            409,
            'DUPLICATE_PAYMENT_ID',
            'This payment reference has already been used for another order.',
          );
        }
        throw err;
      } finally {
        client.release();
      }
      if (notificationPayload) {
        await bookings.dispatchBookingNotifications(notificationPayload);
      }
      return webhookResult;
    }

    const orderRes = await pool.query(
      `SELECT id, seeker_account_id, seeker_device_id, status FROM payment_orders WHERE provider_order_id = $1 LIMIT 1`,
      [providerOrderId],
    );
    if (orderRes.rowCount === 0) {
      return { received: true, matched: false };
    }
    const order = orderRes.rows[0];

    if (eventType === 'payment.failed') {
      await pool.query(
        `UPDATE payment_orders SET status = 'failed' WHERE id = $1 AND status IN ('created', 'authorized')`,
        [order.id],
      );
      return { received: true, matched: true, status: 'failed' };
    }

    return { received: true, matched: true, ignored: true };
  }

  return {
    getConfig,
    createOrder,
    verifyPayment,
    completePlaceholderCheckout,
    getOrder,
    handleWebhook,
  };
}
