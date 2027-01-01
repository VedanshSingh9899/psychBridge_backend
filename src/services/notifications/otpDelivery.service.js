// backend/src/services/notifications/otpDelivery.service.js
// Pluggable Mobile SMS & Email OTP + Notification delivery.
// - Email uses Gmail HTTPS REST API (port 443 — works on Render free tier where SMTP ports are blocked),
//   with optional SMTP fallback only when EMAIL_PROVIDER=smtp.
// - When credentials are NOT provided:
//     * In development/test -> safely falls back to `dev_console` mode (never crashes).
//       Optionally returns `devOtp` in payload ONLY when OTP_DEV_ECHO=true & non-production.
//     * In production -> fails closed with 503 OTP_PROVIDER_NOT_CONFIGURED.

import env from '../../config/env.js';
import { createEmailClient } from '../email/transporter.js';
import { maskEmail, maskPhone } from '../../utils/crypto.js';
import logger from '../../utils/logger.js';

const DOC_KIND_LABELS = {
  govt_id: 'Government-Issued Photo ID',
  degree: 'Highest Qualifying Degree Certificate',
  license: 'Statutory Council Registration / License',
  signature: 'Digital Signature',
  clinic_proof: 'Clinic / OPD Establishment Proof',
  supporting_doc: 'Supporting Credential / Supervisor Letter',
};

function resolveFromAddress(config) {
  if (config.EMAIL_FROM) return config.EMAIL_FROM;
  const sender = String(config.GMAIL_USER || config.SMTP_USER || 'psycbridge@gmail.com').trim();
  return sender.includes('@') ? `"psycBridge" <${sender}>` : '"psycBridge" <psycbridge@gmail.com>';
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHeaderValue(str) {
  return String(str || '')
    .replace(/[\r\n\x00-\x1f\x7f]+/g, ' ')
    .trim();
}

function buildEmailHtml({ recipientName, otp, purpose, ttlMinutes, verificationUrl = null, portalLabel = 'psycBridge Practitioner Portal' }) {
  const label =
    purpose === 'password_reset'
      ? 'password setup or reset'
      : purpose === 'login'
        ? 'sign-in'
        : 'practitioner registration';
  const linkBlock = verificationUrl
    ? `
      <div style="text-align: center; margin: 20px 0;">
        <a href="${escapeHtml(verificationUrl)}" style="display: inline-block; background: #0F5257; color: #FFFFFF; text-decoration: none; font-size: 14px; font-weight: 600; padding: 11px 22px; border-radius: 8px;">
          Verify Email Address
        </a>
      </div>
      <p style="font-size: 12px; color: #64748B; word-break: break-all; margin: 0 0 14px;">
        Or open this one-time verification link:<br />
        <a href="${escapeHtml(verificationUrl)}" style="color: #0F5257;">${escapeHtml(verificationUrl)}</a>
      </p>`
    : '';

  return `
    <div style="font-family: Inter, Arial, sans-serif; max-width: 480px; margin: 0 auto; color: #0A2540; padding: 24px; border: 1px solid #E2E8F0; border-radius: 10px;">
      <p style="font-size: 13px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">${escapeHtml(portalLabel)}</p>
      <h2 style="font-size: 20px; margin: 0 0 12px;">Your verification code</h2>
      <p style="font-size: 14px; color: #334155; line-height: 1.5;">
        Hi ${escapeHtml(recipientName || 'Practitioner')}, use the one-time code below${verificationUrl ? ' or click the verification button' : ''} to complete your ${escapeHtml(label)}.
      </p>
      <div style="font-family: monospace; font-size: 28px; font-weight: 700; letter-spacing: 6px; background: #F6F8FA; border: 1px solid #CBD5E1; border-radius: 8px; padding: 14px; text-align: center; margin: 20px 0;">
        ${escapeHtml(otp)}
      </div>
      ${linkBlock}
      <p style="font-size: 12px; color: #64748B; margin: 0;">
        This code expires in ${ttlMinutes} minutes. Never share it with anyone — psycBridge staff will never ask for your OTP.
      </p>
    </div>
  `;
}

export function createOtpDeliveryService(config = env, deps = {}) {
  const emailClient = deps.emailClient || createEmailClient(config, { fetchImpl: deps.fetchImpl });

  function handleUnconfigured(channel, target, otp, purpose, reason, extra = {}) {
    const isProd = (config.NODE_ENV || process.env.NODE_ENV) === 'production';
    const masked = channel === 'phone' ? maskPhone(target) : maskEmail(target);
    if (isProd) {
      logger.error(`[otp-delivery] ${channel} provider not configured in production (${reason})`);
      throw Object.assign(
        new Error(`${channel === 'phone' ? 'SMS' : 'Email'} OTP service is not configured.`),
        { statusCode: 503, code: 'OTP_PROVIDER_NOT_CONFIGURED' },
      );
    }
    const echoEnabled = Boolean(config.OTP_DEV_ECHO) && (config.NODE_ENV || process.env.NODE_ENV) !== 'production';
    logger.warn(
      `[otp-delivery:dev_console] channel=${channel} purpose=${purpose} target=${masked} (${reason})${echoEnabled ? ` otp=${otp}` : ''}`,
    );
    return {
      delivered: true,
      mode: 'dev_console',
      provider: 'dev_console',
      maskedTarget: masked,
      note: `${channel === 'phone' ? 'SMS' : 'Email'} provider not configured; running in local dev console mode.`,
      ...(echoEnabled ? { devOtp: otp } : {}),
      ...(echoEnabled && extra.verificationUrl ? { devVerificationUrl: extra.verificationUrl } : {}),
    };
  }

  async function sendEmailOtp({ email, otp, purpose, recipientName, ttlSec = 600, verificationUrl = null, portalLabel }) {
    if (!emailClient.isConfigured()) {
      return handleUnconfigured('email', email, otp, purpose, `${emailClient.provider} credentials missing`, {
        verificationUrl,
      });
    }
    const ttlMinutes = Math.max(1, Math.round(ttlSec / 60));
    const textLink = verificationUrl ? `\nOr click to verify your email directly: ${verificationUrl}\n` : '';
    const info = await emailClient.sendMail({
      from: resolveFromAddress(config),
      to: email,
      subject:
        purpose === 'password_reset'
          ? 'psycBridge Password Setup / Reset OTP'
          : purpose === 'login'
            ? 'psycBridge Sign-In OTP'
            : 'Verify your psycBridge email address',
      text: `Your psycBridge verification code is ${otp}.${textLink}\nIt expires in ${ttlMinutes} minutes. Do not share this code.`,
      html: buildEmailHtml({ recipientName, otp, purpose, ttlMinutes, verificationUrl, ...(portalLabel ? { portalLabel } : {}) }),
    });
    return {
      delivered: true,
      mode: 'live',
      provider: info?.provider || emailClient.provider,
      maskedTarget: maskEmail(email),
    };
  }

  async function sendSmsOtp({ phoneE164, otp, purpose, ttlSec = 600 }) {
    const provider = (config.SMS_PROVIDER || 'none').toLowerCase();
    const masked = maskPhone(phoneE164);
    const fetchFn = deps.fetchImpl || globalThis.fetch;

    if (provider === 'msg91' && config.MSG91_AUTH_KEY && config.MSG91_TEMPLATE_ID) {
      const mobileDigits = phoneE164.replace(/^\+/, '');
      const res = await fetchFn('https://control.msg91.com/api/v5/otp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          authkey: config.MSG91_AUTH_KEY,
        },
        body: JSON.stringify({
          template_id: config.MSG91_TEMPLATE_ID,
          mobile: mobileDigits,
          otp,
          otp_expiry: Math.max(1, Math.round(ttlSec / 60)),
        }),
        signal: AbortSignal.timeout(8000),
      });
      await res.body?.cancel?.().catch(() => {});
      if (!res.ok) {
        throw Object.assign(new Error('Failed to send SMS OTP via MSG91'), {
          statusCode: 502,
          code: 'SMS_DELIVERY_FAILED',
        });
      }
      return { delivered: true, mode: 'live', provider: 'msg91', maskedTarget: masked };
    }

    if (provider === 'twilio' && config.TWILIO_ACCOUNT_SID && config.TWILIO_AUTH_TOKEN && config.TWILIO_FROM_NUMBER) {
      const ttlMinutes = Math.max(1, Math.round(ttlSec / 60));
      const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(config.TWILIO_ACCOUNT_SID)}/Messages.json`;
      const body = new URLSearchParams({
        To: phoneE164,
        From: config.TWILIO_FROM_NUMBER,
        Body: `Your psycBridge verification code is ${otp}. Valid for ${ttlMinutes} min. Do not share it.`,
      });
      const auth = Buffer.from(`${config.TWILIO_ACCOUNT_SID}:${config.TWILIO_AUTH_TOKEN}`).toString('base64');
      const res = await fetchFn(url, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${auth}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: body.toString(),
        signal: AbortSignal.timeout(8000),
      });
      await res.body?.cancel?.().catch(() => {});
      if (!res.ok) {
        throw Object.assign(new Error('Failed to send SMS OTP via Twilio'), {
          statusCode: 502,
          code: 'SMS_DELIVERY_FAILED',
        });
      }
      return { delivered: true, mode: 'live', provider: 'twilio', maskedTarget: masked };
    }

    return handleUnconfigured('phone', phoneE164, otp, purpose, `SMS_PROVIDER=${provider} not configured`);
  }

  async function sendApplicationSubmittedEmail({ email, fullLegalName, applicationCode, provisionalCode }) {
    if (!email || !emailClient.isConfigured()) {
      return { delivered: false, mode: 'skipped' };
    }
    const info = await emailClient.sendMail({
      from: resolveFromAddress(config),
      to: email,
      subject: `psycBridge Application Received (${applicationCode})`,
      text: `Hi ${fullLegalName},\n\nYour practitioner application (${applicationCode}) has been received.\nTemporary Login / Provisional Workspace ID: ${provisionalCode}\n\nYou can sign in using your Temporary Login ID, mobile number, or email while our Clinical Quality Board reviews your credentials (24-48 business hours).`,
    });
    return { delivered: true, mode: 'live', provider: info?.provider || emailClient.provider };
  }

  async function sendDecisionEmail({ email, fullLegalName, applicationCode, decision, feedback = null }) {
    if (!email || !emailClient.isConfigured()) {
      return { delivered: false, mode: 'skipped' };
    }
    const subjectMap = {
      approved: `psycBridge Application Approved (${applicationCode || 'Verified'})`,
      rejected: `psycBridge Application Update (${applicationCode || 'Declined'})`,
      changes_requested: `Action Required on Your psycBridge Application (${applicationCode || 'Update'})`,
      in_review: `psycBridge Application Under Clinical Review (${applicationCode || 'In Review'})`,
      call_scheduled: `psycBridge Clinical Onboarding Call Scheduled (${applicationCode || 'Onboarding Call'})`,
      suspended: `psycBridge Practitioner Account Suspended (${applicationCode || 'Notice'})`,
    };
    const headlineMap = {
      approved: 'Your practitioner account is now verified and active',
      rejected: 'Your practitioner registration request was declined',
      changes_requested: 'Additional changes are required to verify your account',
      in_review: 'Your practitioner application is now under clinical review',
      call_scheduled: 'Your 15-minute clinical onboarding call has been scheduled',
      suspended: 'Your psycBridge practitioner account has been suspended',
    };
    const safeName = escapeHtml(fullLegalName || 'Practitioner');
    const safeFeedback = feedback ? escapeHtml(feedback) : '';
    const subject = subjectMap[decision] || `psycBridge Application Update (${applicationCode || ''})`;
    const headline = headlineMap[decision] || 'Update on your application';

    const info = await emailClient.sendMail({
      from: resolveFromAddress(config),
      to: email,
      subject,
      text: `Hi ${fullLegalName || 'Practitioner'},\n\n${headline}.${feedback ? `\n\nReviewer notes: ${feedback}` : ''}\n\n— psycBridge Clinical Quality Board`,
      html: `
        <div style="font-family: Inter, Arial, sans-serif; max-width: 520px; margin: 0 auto; color: #0A2540; padding: 24px; border: 1px solid #E2E8F0; border-radius: 10px;">
          <p style="font-size: 13px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">psycBridge Clinical Quality Board</p>
          <h2 style="font-size: 19px; margin: 0 0 12px;">${escapeHtml(headline)}</h2>
          <p style="font-size: 14px; color: #334155; line-height: 1.5;">Hi ${safeName},</p>
          ${safeFeedback ? `<div style="background: #F6F8FA; border: 1px solid #CBD5E1; border-radius: 8px; padding: 12px 14px; margin: 14px 0; font-size: 13px; color: #0A2540;"><strong>Reviewer note:</strong> ${safeFeedback}</div>` : ''}
          <p style="font-size: 12px; color: #64748B; margin: 16px 0 0;">Application ID: ${escapeHtml(applicationCode || 'N/A')}</p>
        </div>
      `,
    });
    return { delivered: true, mode: 'live', provider: info?.provider || emailClient.provider };
  }

  async function sendDocumentReviewEmail({
    email,
    fullLegalName,
    applicationCode,
    docKind,
    originalFilename,
    status,
    rejectionNote = null,
  }) {
    if (!email || !emailClient.isConfigured()) {
      return { delivered: false, mode: 'skipped' };
    }
    const docLabel = DOC_KIND_LABELS[docKind] || docKind;
    const isRejected = status === 'rejected';
    const appUrl = (config.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, '');
    const dashboardUrl = `${appUrl}/professional/dashboard`;
    const subject = isRejected
      ? `Action Required — psycBridge Document Rejected: ${docLabel} (${applicationCode || 'KYC Review'})`
      : `psycBridge Document Approved: ${docLabel} (${applicationCode || 'KYC Review'})`;
    const headline = isRejected
      ? `Your ${docLabel} requires re-upload`
      : `Your ${docLabel} has been verified`;
    const safeName = escapeHtml(fullLegalName || 'Practitioner');
    const safeFile = escapeHtml(originalFilename || docLabel);
    const safeNote = rejectionNote ? escapeHtml(rejectionNote) : '';

    const info = await emailClient.sendMail({
      from: resolveFromAddress(config),
      to: email,
      subject,
      text: `Hi ${fullLegalName || 'Practitioner'},\n\n${headline}\nDocument: ${docLabel} (${originalFilename || ''})${
        isRejected && rejectionNote ? `\nReason: ${rejectionNote}\n\nSign in to replace your document: ${dashboardUrl}` : ''
      }\n\nApplication ID: ${applicationCode || 'N/A'}\n— psycBridge Clinical Quality Board`,
      html: `
        <div style="font-family: Inter, Arial, sans-serif; max-width: 520px; margin: 0 auto; color: #0A2540; padding: 24px; border: 1px solid #E2E8F0; border-radius: 10px;">
          <p style="font-size: 13px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">psycBridge Clinical Quality Board</p>
          <h2 style="font-size: 19px; margin: 0 0 12px; color: ${isRejected ? '#B91C1C' : '#065F46'};">${escapeHtml(headline)}</h2>
          <p style="font-size: 14px; color: #334155; line-height: 1.5;">
            Hi ${safeName}, an administrator has reviewed your submitted document: <strong>${escapeHtml(docLabel)}</strong> (${safeFile}).
          </p>
          ${
            isRejected && safeNote
              ? `<div style="background: #FEF2F2; border: 1px solid #FECACA; border-radius: 8px; padding: 12px 14px; margin: 14px 0; font-size: 13px; color: #991B1B;"><strong>Rejection reason:</strong> ${safeNote}</div>`
              : ''
          }
          ${
            isRejected
              ? `<div style="margin: 18px 0;"><a href="${escapeHtml(dashboardUrl)}" style="display: inline-block; background: #0F5257; color: #FFFFFF; text-decoration: none; font-size: 13px; font-weight: 600; padding: 10px 18px; border-radius: 8px;">Sign In &amp; Re-upload Document</a></div>`
              : ''
          }
          <p style="font-size: 12px; color: #64748B; margin: 16px 0 0;">Application ID: ${escapeHtml(applicationCode || 'N/A')}</p>
        </div>
      `,
    });
    return { delivered: true, mode: 'live', provider: info?.provider || emailClient.provider };
  }

  async function sendCustomAdminEmail({ email, fullLegalName, applicationCode, subject, message }) {
    if (!email || !emailClient.isConfigured()) {
      return { delivered: false, mode: 'skipped' };
    }
    const safeName = escapeHtml(fullLegalName || 'Practitioner');
    const safeMsg = escapeHtml(message).replace(/\r?\n/g, '<br />');
    const info = await emailClient.sendMail({
      from: resolveFromAddress(config),
      to: email,
      subject: sanitizeHeaderValue(`[psycBridge] ${subject}`),
      text: `Hi ${fullLegalName || 'Practitioner'},\n\n${message}\n\nApplication ID: ${applicationCode || 'N/A'}\n— psycBridge Clinical Quality Board`,
      html: `
        <div style="font-family: Inter, Arial, sans-serif; max-width: 520px; margin: 0 auto; color: #0A2540; padding: 24px; border: 1px solid #E2E8F0; border-radius: 10px;">
          <p style="font-size: 13px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">psycBridge Clinical Quality Board</p>
          <h2 style="font-size: 18px; margin: 0 0 12px;">${escapeHtml(subject)}</h2>
          <p style="font-size: 14px; color: #334155; line-height: 1.5;">Hi ${safeName},</p>
          <div style="background: #F6F8FA; border: 1px solid #CBD5E1; border-radius: 8px; padding: 14px; margin: 14px 0; font-size: 13px; color: #0A2540; line-height: 1.6;">
            ${safeMsg}
          </div>
          <p style="font-size: 12px; color: #64748B; margin: 16px 0 0;">Application ID: ${escapeHtml(applicationCode || 'N/A')}</p>
        </div>
      `,
    });
    return { delivered: true, mode: 'live', provider: info?.provider || emailClient.provider };
  }

  async function sendBookingConfirmation({
    email = null,
    phoneE164 = null,
    seekerAlias = 'Client',
    practitionerName = 'Your Psychologist',
    practitionerTierLabel = 'Psychologist',
    serviceMode = 'online',
    scheduledStartAt = null,
    totalFeeInr = 0,
    videoCallUrl = null,
    bookingId = '',
    isReminder = false,
  }) {
    const modeLabel =
      serviceMode === 'online'
        ? 'Online Video Consultation'
        : serviceMode === 'at_home'
          ? 'At Home Consultation (Premium)'
          : 'Offline In-Person Consultation';
    const timeLabel = scheduledStartAt
      ? new Date(scheduledStartAt).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'short' }) + ' IST'
      : 'Scheduled Slot';

    if (email && emailClient.isConfigured()) {
      const safeAlias = escapeHtml(seekerAlias);
      const safePrac = escapeHtml(practitionerName);
      const safeTier = escapeHtml(practitionerTierLabel);
      const safeMode = escapeHtml(modeLabel);
      const safeTime = escapeHtml(timeLabel);
      const safeVideoUrl = videoCallUrl ? escapeHtml(videoCallUrl) : null;

      const videoBlock = safeVideoUrl
        ? `
          <div style="background: #F0FDFA; border: 1px solid #99F6E4; border-radius: 8px; padding: 14px; margin: 16px 0;">
            <p style="font-size: 12px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">INTERNAL VIDEO CONSULTATION LINK</p>
            <a href="${safeVideoUrl}" style="display: inline-block; background: #0F5257; color: #FFFFFF; text-decoration: none; font-size: 13px; font-weight: 600; padding: 10px 18px; border-radius: 8px;">
              Join Video Call
            </a>
            <p style="font-size: 11px; color: #475569; word-break: break-all; margin: 10px 0 0;">
              Direct link: <a href="${safeVideoUrl}" style="color: #0F5257;">${safeVideoUrl}</a>
            </p>
          </div>`
        : '';

      const emailSubject = sanitizeHeaderValue(
        isReminder
          ? `psycBridge Session Reminder — ${modeLabel} with ${practitionerName} starts soon`
          : `psycBridge Booking Confirmed — ${modeLabel} with ${practitionerName}`,
      );
      const emailHeadline = isReminder
        ? 'Your consultation starts soon'
        : 'Your consultation is confirmed';
      const emailText = isReminder
        ? `Hi ${seekerAlias},\n\nReminder: Your ${modeLabel} with ${practitionerName} (${practitionerTierLabel}) is scheduled for ${timeLabel}.${videoCallUrl ? `\n\nJoin your internal psycBridge video call here:\n${videoCallUrl}` : ''}\n\nBooking Ref: ${bookingId}\n— psycBridge`
        : `Hi ${seekerAlias},\n\nYour ${modeLabel} with ${practitionerName} (${practitionerTierLabel}) is confirmed for ${timeLabel}.\nTotal Paid: ₹${totalFeeInr}${videoCallUrl ? `\n\nJoin your internal psycBridge video call here:\n${videoCallUrl}` : ''}\n\nBooking Ref: ${bookingId}\n— psycBridge`;
      const bodyCopy = isReminder
        ? `Hi ${safeAlias}, this is a quick reminder that your <strong>${safeMode}</strong> with <strong>${safePrac}</strong> (${safeTier}) begins at <strong>${safeTime}</strong>.`
        : `Hi ${safeAlias}, your <strong>${safeMode}</strong> with <strong>${safePrac}</strong> (${safeTier}) is booked for <strong>${safeTime}</strong>.`;
      const feeLine = isReminder
        ? ''
        : `<p style="font-size: 13px; color: #475569; margin: 8px 0;">Total Fee: <strong>₹${escapeHtml(String(totalFeeInr))}</strong></p>`;

      const info = await emailClient.sendMail({
        from: resolveFromAddress(config),
        to: email,
        subject: emailSubject,
        text: emailText,
        html: `
          <div style="font-family: Inter, Arial, sans-serif; max-width: 520px; margin: 0 auto; color: #0A2540; padding: 24px; border: 1px solid #E2E8F0; border-radius: 10px;">
            <p style="font-size: 13px; font-weight: 700; color: #0F5257; margin: 0 0 8px;">${isReminder ? 'psycBridge Session Reminder' : 'psycBridge Care Booking'}</p>
            <h2 style="font-size: 19px; margin: 0 0 12px;">${emailHeadline}</h2>
            <p style="font-size: 14px; color: #334155; line-height: 1.5;">
              ${bodyCopy}
            </p>
            ${feeLine}
            ${videoBlock}
            <p style="font-size: 12px; color: #64748B; margin: 16px 0 0;">Booking Reference: ${escapeHtml(bookingId)}</p>
          </div>
        `,
      });
      return {
        delivered: true,
        channel: 'email',
        mode: 'live',
        provider: info?.provider || emailClient.provider,
        maskedTarget: maskEmail(email),
      };
    }

    if (phoneE164) {
      const provider = (config.SMS_PROVIDER || 'none').toLowerCase();
      const fetchFn = deps.fetchImpl || globalThis.fetch;
      const smsText = isReminder
        ? `Reminder: Your psycBridge ${modeLabel} with ${practitionerName} starts at ${timeLabel}.${videoCallUrl ? ` Join link: ${videoCallUrl}` : ''}`
        : `psycBridge booking confirmed (${modeLabel} with ${practitionerName} on ${timeLabel}).${videoCallUrl ? ` Video link: ${videoCallUrl}` : ''}`;

      if (provider === 'twilio' && config.TWILIO_ACCOUNT_SID && config.TWILIO_AUTH_TOKEN && config.TWILIO_FROM_NUMBER) {
        const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(config.TWILIO_ACCOUNT_SID)}/Messages.json`;
        const form = new URLSearchParams({ To: phoneE164, From: config.TWILIO_FROM_NUMBER, Body: smsText });
        const auth = Buffer.from(`${config.TWILIO_ACCOUNT_SID}:${config.TWILIO_AUTH_TOKEN}`).toString('base64');
        const res = await fetchFn(url, {
          method: 'POST',
          headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
          signal: AbortSignal.timeout(8000),
        });
        await res.body?.cancel?.().catch(() => {});
        if (!res.ok) {
          logger.error(`[booking-notification:twilio] SMS delivery failed [status=${res.status}] target=${maskPhone(phoneE164)} booking=${bookingId}`);
          throw Object.assign(new Error(`Failed to send booking SMS via Twilio (${res.status})`), {
            statusCode: 502,
            code: 'SMS_DELIVERY_FAILED',
          });
        }
        return { delivered: true, channel: 'phone', mode: 'live', provider: 'twilio', maskedTarget: maskPhone(phoneE164) };
      }

      logger.info(
        `[booking-notification:dev_console] kind=${isReminder ? 'reminder' : 'confirmation'} channel=phone target=${maskPhone(phoneE164)} mode=${serviceMode} booking=${bookingId}${videoCallUrl ? ` videoCallUrl=${videoCallUrl}` : ''}`,
      );
      return {
        delivered: true,
        channel: 'phone',
        mode: 'dev_console',
        provider: 'dev_console',
        maskedTarget: maskPhone(phoneE164),
      };
    }

    if (email) {
      logger.info(
        `[booking-notification:dev_console] kind=${isReminder ? 'reminder' : 'confirmation'} channel=email target=${maskEmail(email)} mode=${serviceMode} booking=${bookingId}${videoCallUrl ? ` videoCallUrl=${videoCallUrl}` : ''}`,
      );
      return {
        delivered: true,
        channel: 'email',
        mode: 'dev_console',
        provider: 'dev_console',
        maskedTarget: maskEmail(email),
      };
    }

    return { delivered: false, channel: 'in_app', mode: 'in_app_only', provider: 'in_app', maskedTarget: null };
  }

  async function sendBookingReminder(params = {}) {
    return sendBookingConfirmation({ ...params, isReminder: true });
  }

  return {
    sendOtp({ channel, target, otp, purpose, recipientName, ttlSec, verificationUrl = null, portalLabel }) {
      if (channel === 'phone') {
        return sendSmsOtp({ phoneE164: target, otp, purpose, ttlSec });
      }
      return sendEmailOtp({ email: target, otp, purpose, recipientName, ttlSec, verificationUrl, portalLabel });
    },
    sendApplicationSubmittedEmail,
    sendDecisionEmail,
    sendDocumentReviewEmail,
    sendCustomAdminEmail,
    sendBookingConfirmation,
    sendBookingReminder,
  };
}
