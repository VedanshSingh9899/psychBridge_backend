// backend/src/modules/payments/gateway.js
// Pluggable Payment Gateway Adapter for psycBridge.
// - Supports 'placeholder' mode out-of-the-box (clean sandbox orders + real HMAC-SHA256 verification)
// - Ready for live Razorpay / Stripe by setting PAYMENT_GATEWAY_PROVIDER + keys in env
// - NEVER exposes secret keys in public config payloads (VibeSec).

import crypto from 'node:crypto';
import env from '../../config/env.js';
import { hmacSha256Hex, timingSafeEqualHex } from '../../utils/crypto.js';
import { DEFAULT_AT_HOME_SURCHARGE_INR } from '../professionals/constants.js';
import { httpError } from '../professionals/validators.js';

export const TALK_ANONYMOUSLY_PLANS = Object.freeze({
  talk_anon_30m: Object.freeze({
    id: 'talk_anon_30m',
    label: 'Talk Anonymously · Extended (30 min)',
    shortLabel: '30 min Private Chat',
    description:
      'Private 30-minute anonymous chat with priority matching. Bypasses the 24-hour free chat cooldown; auto-purged in 48h.',
    amountInr: 199,
    durationMin: 30,
    wrapAtSec: 1500,
    hardCloseAtSec: 1800,
    badge: 'Popular',
  }),
  talk_anon_priority_45m: Object.freeze({
    id: 'talk_anon_priority_45m',
    label: 'Talk Anonymously · Priority Care (45 min)',
    shortLabel: '45 min Priority Care',
    description:
      'Extended 45-minute priority anonymous session with senior supervised responder support and zero PII required.',
    amountInr: 399,
    durationMin: 45,
    wrapAtSec: 2400,
    hardCloseAtSec: 2700,
    badge: 'Priority',
  }),
});

export function getTalkAnonymouslyPlan(planId) {
  const key = String(planId || '').trim();
  return TALK_ANONYMOUSLY_PLANS[key] || null;
}

function resolveSigningSecret(config = env) {
  if (config.PAYMENT_GATEWAY_KEY_SECRET) {
    return String(config.PAYMENT_GATEWAY_KEY_SECRET);
  }
  const seed = String(config.OTP_HMAC_SECRET || config.JWT_SECRET || 'psycbridge-placeholder-gateway-secret');
  return crypto.createHash('sha256').update(`pb-payment-secret:${seed}`).digest('hex');
}

function resolveWebhookSecret(config = env) {
  if (config.PAYMENT_WEBHOOK_SECRET) {
    return String(config.PAYMENT_WEBHOOK_SECRET);
  }
  return resolveSigningSecret(config);
}

export function createPaymentGateway(config = env, deps = {}) {
  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const requestedProvider = String(config.PAYMENT_GATEWAY_PROVIDER || 'placeholder').trim().toLowerCase();

  const hasRazorpayKeys = Boolean(config.PAYMENT_GATEWAY_KEY_ID && config.PAYMENT_GATEWAY_KEY_SECRET);
  const hasStripeKeys = Boolean(config.PAYMENT_GATEWAY_KEY_SECRET);

  let provider = 'placeholder';
  let mode = 'placeholder';

  if (requestedProvider === 'razorpay' && hasRazorpayKeys) {
    provider = 'razorpay';
    mode = 'live';
  } else if (requestedProvider === 'stripe' && hasStripeKeys) {
    provider = 'stripe';
    mode = 'live';
  }

  const signingSecret = resolveSigningSecret(config);
  const webhookSecret = resolveWebhookSecret(config);

  function getPublicConfig() {
    return {
      provider,
      mode,
      isPlaceholder: mode === 'placeholder',
      keyId: mode === 'live' ? String(config.PAYMENT_GATEWAY_KEY_ID || '') : 'pk_placeholder_psycbridge',
      currency: 'INR',
      supportedMethods: ['upi', 'card', 'netbanking'],
      atHomePremiumSurchargeInr:
        Number(config.AT_HOME_PREMIUM_SURCHARGE_INR) || DEFAULT_AT_HOME_SURCHARGE_INR,
      talkAnonymouslyPlans: Object.values(TALK_ANONYMOUSLY_PLANS),
    };
  }

  async function createOrder({ amountInr, currency = 'INR', receipt, notes = {} }) {
    const cleanInr = Math.max(0, Math.round(Number(amountInr) || 0));
    const amountPaise = cleanInr * 100;

    if (provider === 'razorpay' && mode === 'live') {
      const auth = Buffer.from(
        `${config.PAYMENT_GATEWAY_KEY_ID}:${config.PAYMENT_GATEWAY_KEY_SECRET}`,
      ).toString('base64');
      const res = await fetchImpl('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: `Basic ${auth}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: amountPaise,
          currency,
          receipt: String(receipt || '').slice(0, 40),
          notes,
        }),
        signal: AbortSignal.timeout(10_000),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body?.id) {
        throw httpError(502, 'PAYMENT_GATEWAY_ERROR', 'Unable to initialize Razorpay payment order.');
      }
      return {
        provider: 'razorpay',
        providerMode: 'live',
        providerOrderId: body.id,
        amountInr: cleanInr,
        amountPaise,
        currency,
      };
    }

    // Placeholder / Sandbox gateway order (identical contract to live gateway)
    const providerOrderId = `order_pb_${crypto.randomBytes(10).toString('hex')}`;
    return {
      provider: 'placeholder',
      providerMode: 'placeholder',
      providerOrderId,
      amountInr: cleanInr,
      amountPaise,
      currency,
    };
  }

  function signPaymentPayload({ providerOrderId, providerPaymentId }) {
    return hmacSha256Hex(`${providerOrderId}|${providerPaymentId}`, signingSecret);
  }

  function verifyPaymentSignature({ providerOrderId, providerPaymentId, providerSignature }) {
    if (!providerOrderId || !providerPaymentId || !providerSignature) {
      return false;
    }
    const expected = signPaymentPayload({ providerOrderId, providerPaymentId });
    return timingSafeEqualHex(expected, String(providerSignature).trim().toLowerCase());
  }

  function createPlaceholderPaymentProof({ providerOrderId }) {
    if (mode !== 'placeholder') {
      throw httpError(403, 'PLACEHOLDER_DISABLED', 'Placeholder payment completion is disabled in live gateway mode.');
    }
    const providerPaymentId = `pay_pb_${crypto.randomBytes(10).toString('hex')}`;
    const providerSignature = signPaymentPayload({ providerOrderId, providerPaymentId });
    return { providerPaymentId, providerSignature };
  }

  function signWebhookBody(rawPayload) {
    const str = typeof rawPayload === 'string' ? rawPayload : JSON.stringify(rawPayload || {});
    return hmacSha256Hex(str, webhookSecret);
  }

  function verifyWebhookSignature(rawPayload, signatureHeader) {
    if (!signatureHeader || typeof signatureHeader !== 'string') return false;
    const expected = signWebhookBody(rawPayload);
    return timingSafeEqualHex(expected, signatureHeader.trim().toLowerCase());
  }

  return {
    provider,
    mode,
    getPublicConfig,
    createOrder,
    signPaymentPayload,
    verifyPaymentSignature,
    createPlaceholderPaymentProof,
    signWebhookBody,
    verifyWebhookSignature,
  };
}
