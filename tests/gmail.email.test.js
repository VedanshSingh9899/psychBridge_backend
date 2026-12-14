import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createEmailClient, isEmailConfigured } from '../src/services/email/transporter.js';
import { createMailerService } from '../src/services/email/mailer.services.js';
import { createOtpDeliveryService } from '../src/services/notifications/otpDelivery.service.js';

describe('Gmail HTTPS REST API Email Transport', () => {
  it('ignores lingering SMTP_HOST vars when EMAIL_PROVIDER defaults to gmail_api', () => {
    const renderLikeConfig = {
      NODE_ENV: 'production',
      SMTP_HOST: 'smtp.gmail.com',
      SMTP_PORT: 465,
      SMTP_AUTH: 'true',
      SMTP_USER: 'psycbridge@gmail.com',
      SMTP_PASS: 'legacy-app-password',
      GMAIL_CLIENT_ID: '',
      GMAIL_CLIENT_SECRET: '',
      GMAIL_REFRESH_TOKEN: '',
    };
    assert.equal(isEmailConfigured(renderLikeConfig), false);
  });

  it('exchanges refresh token over HTTPS, caches access token, and sends RFC 2822 base64url MIME via Gmail API', async () => {
    const calls = [];
    const mockFetch = async (url, options = {}) => {
      calls.push({ url, options });
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({
            access_token: 'ya29.mock-access-token-1',
            expires_in: 3600,
            token_type: 'Bearer',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        return new Response(
          JSON.stringify({
            id: `gmail-msg-${calls.length}`,
            threadId: 'gmail-thread-1',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const config = {
      NODE_ENV: 'production',
      EMAIL_PROVIDER: 'gmail_api',
      GMAIL_CLIENT_ID: '123456-test.apps.googleusercontent.com',
      GMAIL_CLIENT_SECRET: 'GOCSPX-test-secret',
      GMAIL_REFRESH_TOKEN: '1//04-test-refresh-token',
      GMAIL_USER: 'psycbridge@gmail.com',
      EMAIL_FROM: '"psycBridge" <psycbridge@gmail.com>',
      APP_PUBLIC_URL: 'https://psycbridge.vercel.app',
    };

    const otpDelivery = createOtpDeliveryService(config, { fetchImpl: mockFetch });

    // 1. Send Practitioner Email OTP
    const otpRes = await otpDelivery.sendOtp({
      channel: 'email',
      target: 'dr.asha@example.com',
      otp: '482910',
      purpose: 'register',
      recipientName: 'Dr. Asha',
      ttlSec: 600,
      verificationUrl: 'https://api.psycbridge.in/api/v1/professionals/verify-email?token=abc123',
    });

    assert.equal(otpRes.delivered, true);
    assert.equal(otpRes.mode, 'live');
    assert.equal(otpRes.provider, 'gmail_api');

    // 2. Send Document Review Email (should reuse cached OAuth access token!)
    const docRes = await otpDelivery.sendDocumentReviewEmail({
      email: 'dr.asha@example.com',
      fullLegalName: 'Dr. Asha Rao',
      applicationCode: 'PB-2026-0042',
      docKind: 'license',
      originalFilename: 'rci-license.pdf',
      status: 'rejected',
      rejectionNote: 'Scan is blurry, please upload high-res PDF.',
    });

    assert.equal(docRes.delivered, true);
    assert.equal(docRes.provider, 'gmail_api');

    // Verify 1 OAuth token request + 2 Gmail messages.send requests
    const tokenCalls = calls.filter((c) => c.url === 'https://oauth2.googleapis.com/token');
    const sendCalls = calls.filter((c) => c.url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send');
    assert.equal(tokenCalls.length, 1);
    assert.equal(sendCalls.length, 2);

    // Inspect OAuth token request payload
    const tokenParams = new URLSearchParams(tokenCalls[0].options.body);
    assert.equal(tokenParams.get('grant_type'), 'refresh_token');
    assert.equal(tokenParams.get('client_id'), config.GMAIL_CLIENT_ID);
    assert.equal(tokenParams.get('refresh_token'), config.GMAIL_REFRESH_TOKEN);

    // Decode first MIME message and verify headers + content
    assert.equal(sendCalls[0].options.headers.Authorization, 'Bearer ya29.mock-access-token-1');
    const parsedSendBody = JSON.parse(sendCalls[0].options.body);
    const decodedMime = Buffer.from(parsedSendBody.raw, 'base64url').toString('utf8');
    assert.match(decodedMime, /From: psycBridge <psycbridge@gmail\.com>/);
    assert.match(decodedMime, /To: dr\.asha@example\.com/);
    assert.match(decodedMime, /Subject: Verify your psycBridge email address/);
    assert.match(decodedMime, /482910/);
  });

  it('automatically refreshes access token and retries once if Gmail API returns 401', async () => {
    let tokenSeq = 0;
    let sendAttempts = 0;

    const mockFetch = async (url, options = {}) => {
      if (url === 'https://oauth2.googleapis.com/token') {
        tokenSeq += 1;
        return new Response(
          JSON.stringify({
            access_token: `ya29.token-${tokenSeq}`,
            expires_in: 3600,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        sendAttempts += 1;
        if (sendAttempts === 1) {
          return new Response(JSON.stringify({ error: { code: 401, message: 'Invalid Credentials' } }), {
            status: 401,
          });
        }
        assert.equal(options.headers.Authorization, 'Bearer ya29.token-2');
        return new Response(JSON.stringify({ id: 'retried-msg-id', threadId: 't-2' }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const config = {
      NODE_ENV: 'production',
      EMAIL_PROVIDER: 'gmail_api',
      GMAIL_CLIENT_ID: 'client-id',
      GMAIL_CLIENT_SECRET: 'client-secret',
      GMAIL_REFRESH_TOKEN: 'refresh-token',
    };

    const mailer = createMailerService(config, { fetchImpl: mockFetch });
    const result = await mailer.sendOtpToEmail('student@example.com', '991122', 'Vedansh');

    assert.equal(result.delivered, true);
    assert.equal(result.provider, 'gmail_api');
    assert.equal(result.messageId, 'retried-msg-id');
    assert.equal(tokenSeq, 2);
    assert.equal(sendAttempts, 2);
  });

  it('surfaces 502 EMAIL_DELIVERY_FAILED when OAuth refresh token is invalid', async () => {
    const mockFetch = async () =>
      new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been expired or revoked.' }), {
        status: 400,
      });

    const client = createEmailClient(
      {
        EMAIL_PROVIDER: 'gmail_api',
        GMAIL_CLIENT_ID: 'client-id',
        GMAIL_CLIENT_SECRET: 'client-secret',
        GMAIL_REFRESH_TOKEN: 'expired-refresh-token',
      },
      { fetchImpl: mockFetch },
    );

    await assert.rejects(
      () => client.sendMail({ to: 'user@example.com', subject: 'Test', text: 'Hello' }),
      (err) => err.statusCode === 502 && err.code === 'EMAIL_DELIVERY_FAILED',
    );
  });
});
