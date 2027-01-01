import transporter, { createEmailClient } from './transporter.js';
import { otpTemplate } from './templetes/otp.templete.js';
import env from '../../config/env.js';
import { maskEmail } from '../../utils/crypto.js';
import logger from '../../utils/logger.js';

export function createMailerService(config = env, deps = {}) {
  const client = deps.emailClient || (config === env && !deps.fetchImpl ? transporter : createEmailClient(config, deps));

  async function sendOtpToEmail(email, otp, username) {
    const recipientName = String(username || String(email || '').split('@')[0] || 'User').trim();
    const maskedTarget = maskEmail(email) || '•••';
    logger.info(`Sending OTP email to: ${maskedTarget}`);

    if (!client.isConfigured()) {
      const isProd = (config.NODE_ENV || process.env.NODE_ENV) === 'production';
      if (isProd) {
        logger.error(`[mailer] Email provider (${client.provider}) is not configured in production`);
        throw Object.assign(new Error('Email OTP service is not configured.'), {
          statusCode: 503,
          code: 'OTP_PROVIDER_NOT_CONFIGURED',
        });
      }
      const echo = Boolean(config.OTP_DEV_ECHO) && !isProd;
      logger.warn(
        `[mailer:dev_console] Email provider (${client.provider}) not configured; skipping live send for ${maskedTarget}${echo ? ` (otp=${otp})` : ''}`,
      );
      return {
        delivered: true,
        mode: 'dev_console',
        provider: 'dev_console',
      };
    }

    const info = await client.sendMail({
      from: config.EMAIL_FROM || '"psycBridge" <psycbridge@gmail.com>',
      to: email,
      subject: 'Your psycBridge OTP Code',
      html: otpTemplate(recipientName, otp),
      text: `Hi ${recipientName},\n\nYour email verification OTP is: ${otp}\n\nIf you did not request this code, please ignore this email.`,
    });

    logger.info(`OTP email sent via ${info.provider} [messageId=${info.messageId || 'n/a'}]`);
    return {
      delivered: true,
      mode: 'live',
      provider: info.provider,
      messageId: info.messageId || null,
    };
  }

  return {
    sendOtpToEmail,
    sendOtpEmail: sendOtpToEmail,
  };
}

const defaultMailer = createMailerService(env);

export const sendOtpToEmail = defaultMailer.sendOtpToEmail;
export const sendOtpEmail = defaultMailer.sendOtpEmail;
