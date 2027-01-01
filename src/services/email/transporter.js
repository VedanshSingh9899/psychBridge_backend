import env from '../../config/env.js';
import logger from '../../utils/logger.js';

const GOOGLE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GMAIL_SEND_URL = 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send';

let nodemailerPromise = null;
let mimeCompilerPromise = null;

async function getNodemailer() {
  if (!nodemailerPromise) {
    nodemailerPromise = import('nodemailer')
      .then((m) => m.default || m)
      .catch((err) => {
        nodemailerPromise = null;
        throw err;
      });
  }
  return nodemailerPromise;
}

// Pure in-memory RFC 2822 MIME compiler — lazily created on first email send, opens ZERO sockets.
async function getMimeCompiler() {
  if (!mimeCompilerPromise) {
    mimeCompilerPromise = getNodemailer()
      .then((nodemailer) =>
        nodemailer.createTransport({
          streamTransport: true,
          buffer: true,
          newline: 'windows',
        }),
      )
      .catch((err) => {
        mimeCompilerPromise = null;
        throw err;
      });
  }
  return mimeCompilerPromise;
}

function isRealValue(val) {
  const s = String(val || '').trim();
  if (!s || s.startsWith('#')) return false;
  if (/^(replace_with_|your_|<)/i.test(s)) return false;
  return true;
}

export function resolveEmailProvider(config = env) {
  const raw = String(config.EMAIL_PROVIDER || 'gmail_api').trim().toLowerCase();
  return raw === 'smtp' ? 'smtp' : 'gmail_api';
}

export function isGmailApiConfigured(config = env) {
  const clientId = config.GMAIL_CLIENT_ID || config.GOOGLE_CLIENT_ID;
  const clientSecret = config.GMAIL_CLIENT_SECRET || config.GOOGLE_CLIENT_SECRET;
  const refreshToken = config.GMAIL_REFRESH_TOKEN;
  return isRealValue(clientId) && isRealValue(clientSecret) && isRealValue(refreshToken);
}

export function isSmtpConfigured(config = env) {
  const host = String(config.SMTP_HOST || '').trim();
  const user = String(config.SMTP_USER || '').trim();
  const pass = String(config.SMTP_PASS || '').trim();
  if (!isRealValue(host) || host.includes('example.com')) return false;
  if (
    String(config.SMTP_AUTH).toLowerCase() === 'true' &&
    (!isRealValue(user) || !isRealValue(pass) || user === 'username' || pass === 'password')
  ) {
    return false;
  }
  return true;
}

export function isEmailConfigured(config = env) {
  const provider = resolveEmailProvider(config);
  if (provider === 'smtp') {
    return isSmtpConfigured(config);
  }
  return isGmailApiConfigured(config);
}

export async function buildRawMimeBase64Url(mailOptions, config = env) {
  const fallbackUser = String(config.GMAIL_USER || config.SMTP_USER || 'psycbridge@gmail.com').trim();
  const defaultFrom = fallbackUser.includes('@')
    ? `"psycBridge" <${fallbackUser}>`
    : '"psycBridge" <psycbridge@gmail.com>';
  const from = mailOptions.from || config.EMAIL_FROM || defaultFrom;

  const mimeCompiler = await getMimeCompiler();
  const compiled = await mimeCompiler.sendMail({
    ...mailOptions,
    from,
  });
  return compiled.message.toString('base64url');
}

export function createEmailClient(config = env, { fetchImpl = globalThis.fetch } = {}) {
  let cachedAccessToken = null;
  let cachedExpiresAtMs = 0;
  let inFlightTokenPromise = null;
  let cachedSmtpTransporter = null;

  async function getSmtpTransporter() {
    if (!cachedSmtpTransporter) {
      const nodemailer = await getNodemailer();
      const smtpPort = Number(config.SMTP_PORT) || 465;
      const useAuth =
        String(config.SMTP_AUTH).toLowerCase() === 'true' ||
        Boolean(config.SMTP_USER && config.SMTP_PASS);
      cachedSmtpTransporter = nodemailer.createTransport({
        host: config.SMTP_HOST,
        port: smtpPort,
        secure: smtpPort === 465,
        connectionTimeout: 8000,
        greetingTimeout: 8000,
        socketTimeout: 10000,
        auth: useAuth
          ? {
              user: config.SMTP_USER,
              pass: config.SMTP_PASS,
            }
          : undefined,
      });
    }
    return cachedSmtpTransporter;
  }

  async function requestNewAccessToken() {
    const clientId = String(config.GMAIL_CLIENT_ID || config.GOOGLE_CLIENT_ID || '').trim();
    const clientSecret = String(config.GMAIL_CLIENT_SECRET || config.GOOGLE_CLIENT_SECRET || '').trim();
    const refreshToken = String(config.GMAIL_REFRESH_TOKEN || '').trim();

    const body = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    });

    const res = await fetchImpl(GOOGLE_OAUTH_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
      signal: AbortSignal.timeout(10000),
    });

    const rawText = await res.text();
    let data = {};
    try {
      data = rawText ? JSON.parse(rawText) : {};
    } catch {
      data = {};
    }

    if (!res.ok || !data.access_token) {
      const errCode = data.error || 'token_exchange_failed';
      const errDesc = data.error_description ? ` (${data.error_description})` : '';
      const hint =
        errCode === 'invalid_grant'
          ? ' Hint: ensure GMAIL_REFRESH_TOKEN was issued for scope https://www.googleapis.com/auth/gmail.send and your Google Cloud OAuth Consent Screen is set to "In production" (Testing tokens expire after 7 days).'
          : '';
      logger.error(`[gmail-api] OAuth2 token refresh failed [status=${res.status}]: ${errCode}${errDesc}.${hint}`);
      throw Object.assign(new Error(`Gmail OAuth2 token refresh failed (${errCode})`), {
        statusCode: 502,
        code: 'EMAIL_DELIVERY_FAILED',
      });
    }

    const ttlSec = Math.max(0, (Number(data.expires_in) || 3600) - 60);
    cachedAccessToken = data.access_token;
    cachedExpiresAtMs = Date.now() + ttlSec * 1000;
    return cachedAccessToken;
  }

  async function getAccessToken({ forceRefresh = false } = {}) {
    if (!forceRefresh && cachedAccessToken && Date.now() < cachedExpiresAtMs) {
      return cachedAccessToken;
    }
    if (!forceRefresh && inFlightTokenPromise) {
      return inFlightTokenPromise;
    }
    const reqPromise = requestNewAccessToken();
    const tracked = reqPromise.finally(() => {
      if (inFlightTokenPromise === tracked) {
        inFlightTokenPromise = null;
      }
    });
    inFlightTokenPromise = tracked;
    return tracked;
  }

  async function postGmailMessage(accessToken, raw) {
    return fetchImpl(GMAIL_SEND_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ raw }),
      signal: AbortSignal.timeout(12000),
    });
  }

  async function sendViaGmailApi(mailOptions) {
    if (!isGmailApiConfigured(config)) {
      throw Object.assign(
        new Error('Gmail REST API credentials (GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, GMAIL_REFRESH_TOKEN) are not configured.'),
        { statusCode: 503, code: 'EMAIL_PROVIDER_NOT_CONFIGURED' },
      );
    }

    const raw = await buildRawMimeBase64Url(mailOptions, config);
    let accessToken = await getAccessToken();
    let res = await postGmailMessage(accessToken, raw);

    // Retry once on 401 in case access token was revoked early (cancel unread body to release socket)
    if (res.status === 401) {
      await res.body?.cancel?.().catch(() => {});
      cachedAccessToken = null;
      cachedExpiresAtMs = 0;
      accessToken = await getAccessToken({ forceRefresh: true });
      res = await postGmailMessage(accessToken, raw);
    }

    const rawText = await res.text();
    let data = {};
    try {
      data = rawText ? JSON.parse(rawText) : {};
    } catch {
      data = {};
    }

    if (!res.ok) {
      const apiMsg = data?.error?.message || rawText.slice(0, 300) || 'Unknown Gmail API error';
      logger.error(`[gmail-api] messages.send failed [status=${res.status}]: ${apiMsg}`);
      throw Object.assign(new Error(`Gmail API send failed (${res.status})`), {
        statusCode: 502,
        code: 'EMAIL_DELIVERY_FAILED',
      });
    }

    return {
      messageId: data.id || null,
      threadId: data.threadId || null,
      provider: 'gmail_api',
    };
  }

  async function sendMail(mailOptions) {
    const provider = resolveEmailProvider(config);
    if (provider === 'smtp') {
      const smtpTransporter = await getSmtpTransporter();
      const info = await smtpTransporter.sendMail(mailOptions);
      return {
        messageId: info.messageId || null,
        provider: 'smtp',
      };
    }
    return sendViaGmailApi(mailOptions);
  }

  return {
    get provider() {
      return resolveEmailProvider(config);
    },
    isConfigured() {
      return isEmailConfigured(config);
    },
    sendMail,
  };
}

const transporter = createEmailClient(env);

export default transporter;
