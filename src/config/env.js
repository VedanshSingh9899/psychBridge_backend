import dotenv from "dotenv";
import path from "path";

dotenv.config({
  path: path.join(import.meta.dirname, ".env"),
});

// Also allow root .env fallback when src/config/.env is not present (e.g. Docker Compose)
dotenv.config({
  path: path.resolve(import.meta.dirname, "..", "..", ".env"),
});

const nodeEnv = process.env.NODE_ENV || 'development';
const isCloudOrProd = nodeEnv === 'production' || Boolean(process.env.RENDER) || Boolean(process.env.DOCKER);
const defaultHost = process.env.HOST || (isCloudOrProd ? '0.0.0.0' : 'localhost');
const defaultPort = Number(process.env.PORT) || 3000;

const databaseUrl = (process.env.DATABASE_URL || '').trim();
const urlRequiresSsl = /sslmode=(require|verify-ca|verify-full)|ssl=true/i.test(databaseUrl);
const pgSsl =
  process.env.PG_SSL !== undefined
    ? process.env.PG_SSL === 'true'
    : urlRequiresSsl;

const rawSameSite = (process.env.COOKIE_SAMESITE || 'strict').trim().toLowerCase();
const cookieSameSite = ['strict', 'lax', 'none'].includes(rawSameSite) ? rawSameSite : 'strict';

const corsAllowedOrigins = (process.env.CORS_ALLOWED_ORIGINS || 'http://localhost:3001,http://localhost:3000,http://localhost:5173')
  .split(',')
  .map((s) => s.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const explicitAppPublicUrl = (process.env.APP_PUBLIC_URL || '').trim().replace(/\/+$/, '');
const fallbackAppPublicUrl =
  (isCloudOrProd && corsAllowedOrigins.find((o) => /^https:\/\//i.test(o))) ||
  corsAllowedOrigins[0] ||
  'http://localhost:3001';

export default {
  NODE_ENV: nodeEnv,
  START_MODE: (process.env.START_MODE || 'all').trim().toLowerCase(), // all | api | worker

  PORT: defaultPort,
  SERVER_PORT: defaultPort,
  HOST: defaultHost,
  TRUST_PROXY:
    process.env.TRUST_PROXY !== undefined
      ? (process.env.TRUST_PROXY === 'true' ? 1 : process.env.TRUST_PROXY === 'false' ? false : Number(process.env.TRUST_PROXY) || 1)
      : (isCloudOrProd ? 1 : false),
  API_PREFIX: process.env.API_PREFIX || '',
  API_PUBLIC_URL: (
    process.env.API_PUBLIC_URL ||
    process.env.RENDER_EXTERNAL_URL ||
    `http://${defaultHost === '0.0.0.0' ? 'localhost' : defaultHost}:${defaultPort}`
  ).replace(/\/+$/, ''),
  APP_PUBLIC_URL: explicitAppPublicUrl || fallbackAppPublicUrl,

  DATABASE_URL: databaseUrl,
  PG_HOST: process.env.PG_HOST || 'localhost',
  PG_PORT: Number(process.env.PG_PORT) || 5432,
  PG_USER: process.env.PG_USER || 'postgres',
  PG_PASSWORD: process.env.PG_PASSWORD || 'postgres',
  PG_DATABASE: process.env.PG_DATABASE || 'psycbridge',
  PG_SSL: pgSsl,
  PG_SSL_REJECT_UNAUTHORIZED: process.env.PG_SSL_REJECT_UNAUTHORIZED === 'true',
  PG_POOL_MAX: Number(process.env.PG_POOL_MAX) || 10,
  PG_IDLE_TIMEOUT_MS: Number(process.env.PG_IDLE_TIMEOUT_MS) || 30000,
  PG_CONN_TIMEOUT_MS: Number(process.env.PG_CONN_TIMEOUT_MS) || 10000,
  PG_QUERY_TIMEOUT_MS: Number(process.env.PG_QUERY_TIMEOUT_MS) || 15000,
  PG_STATEMENT_TIMEOUT_MS: Number(process.env.PG_STATEMENT_TIMEOUT_MS) || 15000,

  REDIS_URL: process.env.REDIS_URL || 'redis://localhost:6379',

  // Email delivery transport: 'gmail_api' (HTTPS port 443, works on Render free tier) | 'smtp'
  EMAIL_PROVIDER: (process.env.EMAIL_PROVIDER || 'gmail_api').trim().toLowerCase(),
  GMAIL_CLIENT_ID: (process.env.GMAIL_CLIENT_ID || process.env.GOOGLE_CLIENT_ID || '').trim(),
  GMAIL_CLIENT_SECRET: (process.env.GMAIL_CLIENT_SECRET || process.env.GOOGLE_CLIENT_SECRET || '').trim(),
  GMAIL_REFRESH_TOKEN: (process.env.GMAIL_REFRESH_TOKEN || '').trim(),
  GMAIL_USER: (process.env.GMAIL_USER || 'psycbridge@gmail.com').trim(),

  // Legacy SMTP fallback (only used if EMAIL_PROVIDER=smtp)
  SMTP_HOST: process.env.SMTP_HOST,
  SMTP_AUTH: process.env.SMTP_AUTH || 'false',
  SMTP_USER: process.env.SMTP_USER,
  SMTP_PASS: process.env.SMTP_PASS,
  SMTP_PORT: Number(process.env.SMTP_PORT) || 465,

  JWT_SECRET: process.env.JWT_SECRET || 'your_jwt_secret_key',
  JWT_EXPIRES_IN: process.env.JWT_EXPIRES_IN || '15m',
  JWT_REFRESH_EXPIRES_IN: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
  ONBOARDING_TOKEN_EXPIRES_IN: process.env.ONBOARDING_TOKEN_EXPIRES_IN || '48h',
  // Temporary practitioner registration draft retention (clamped to 1-2 days: 86400s-172800s, default 48h)
  PRO_DRAFT_TTL_SEC: Math.min(172800, Math.max(86400, Number(process.env.PRO_DRAFT_TTL_SEC) || 172800)),

  // Cryptography & cookie security (REQUIRED in production)
  OTP_HMAC_SECRET: process.env.OTP_HMAC_SECRET || '',
  PII_ENCRYPTION_KEY: process.env.PII_ENCRYPTION_KEY || '',
  COOKIE_DOMAIN: (process.env.COOKIE_DOMAIN || '').trim(),
  COOKIE_SAMESITE: cookieSameSite,
  COOKIE_SECURE: cookieSameSite === 'none' || process.env.COOKIE_SECURE === 'true' || nodeEnv === 'production',
  CORS_ALLOWED_ORIGINS: corsAllowedOrigins,

  // OTP rules & delivery providers
  OTP_EXPIRATION: Number(process.env.OTP_EXPIRATION) || 600,
  OTP_MAX_ATTEMPTS: Number(process.env.OTP_MAX_ATTEMPTS) || 5,
  OTP_MAX_SENDS_PER_HOUR: Number(process.env.OTP_MAX_SENDS_PER_HOUR) || 5,
  OTP_RESEND_COOLDOWN_SEC: Number(process.env.OTP_RESEND_COOLDOWN_SEC) || 30,
  // Echo dev OTP in response ONLY in non-production when explicitly enabled
  OTP_DEV_ECHO: process.env.NODE_ENV !== 'production' && process.env.OTP_DEV_ECHO === 'true',
  EMAIL_FROM: process.env.EMAIL_FROM || '"psycBridge" <psycbridge@gmail.com>',
  SMS_PROVIDER: (process.env.SMS_PROVIDER || 'none').toLowerCase(), // none | msg91 | twilio
  MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY || '',
  MSG91_TEMPLATE_ID: process.env.MSG91_TEMPLATE_ID || '',
  TWILIO_ACCOUNT_SID: process.env.TWILIO_ACCOUNT_SID || '',
  TWILIO_AUTH_TOKEN: process.env.TWILIO_AUTH_TOKEN || '',
  TWILIO_FROM_NUMBER: process.env.TWILIO_FROM_NUMBER || '',

  // KYC document storage: local disk (dev) or Cloudflare R2 bucket (STORAGE_PROVIDER=r2)
  STORAGE_PROVIDER: (process.env.STORAGE_PROVIDER || 'local').toLowerCase(), // local | r2
  R2_ACCOUNT_ID: (process.env.R2_ACCOUNT_ID || '').trim(),
  R2_ENDPOINT: (process.env.R2_ENDPOINT || '').trim(),
  R2_ACCESS_KEY_ID: (process.env.R2_ACCESS_KEY_ID || '').trim(),
  R2_SECRET_ACCESS_KEY: (process.env.R2_SECRET_ACCESS_KEY || '').trim(),
  R2_BUCKET: (process.env.R2_BUCKET || '').trim(),
  R2_PUBLIC_BASE_URL: (process.env.R2_PUBLIC_BASE_URL || '').trim().replace(/\/+$/, ''),
  KYC_STORAGE_DIR: process.env.KYC_STORAGE_DIR
    ? path.resolve(import.meta.dirname, '..', '..', process.env.KYC_STORAGE_DIR)
    : path.resolve(import.meta.dirname, '..', '..', 'storage', 'kyc'),
  KYC_WORKER_MODE: (process.env.KYC_WORKER_MODE || 'inline').toLowerCase(), // inline | queue
  S3_BUCKET: process.env.S3_BUCKET || 'local-kyc-vault',
  S3_REGION: process.env.S3_REGION || 'ap-south-1',
  S3_KMS_KEY_ID: process.env.S3_KMS_KEY_ID || '',
  POLICY_VERSION: process.env.POLICY_VERSION || '2026-01',

  // ---- Google OAuth (Regular Users / Seekers ONLY — never admins or professionals) ----
  // Set GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET to enable one-click Google sign-in
  // at GET /api/v1/seekers/auth/google (and legacy alias GET /auth/google).
  GOOGLE_CLIENT_ID: (process.env.GOOGLE_CLIENT_ID || '').trim(),
  GOOGLE_CLIENT_SECRET: (process.env.GOOGLE_CLIENT_SECRET || '').trim(),
  GOOGLE_REDIRECT_URI: (process.env.GOOGLE_REDIRECT_URI || '').trim(),
  GOOGLE_AUTH_SCOPES: (process.env.GOOGLE_AUTH_SCOPES || 'openid email profile').trim(),
  GOOGLE_AUTH_PROMPT: (process.env.GOOGLE_AUTH_PROMPT || 'select_account').trim(),
  GOOGLE_STATE_TTL_SEC: Number(process.env.GOOGLE_STATE_TTL_SEC) || 600,

  // ---- Payment Gateway & Booking Pricing ----
  // PAYMENT_GATEWAY_PROVIDER: 'placeholder' (built-in sandbox with real HMAC verification) | 'razorpay' | 'stripe'
  PAYMENT_GATEWAY_PROVIDER: (process.env.PAYMENT_GATEWAY_PROVIDER || 'placeholder').trim().toLowerCase(),
  PAYMENT_GATEWAY_KEY_ID: (process.env.PAYMENT_GATEWAY_KEY_ID || '').trim(),
  PAYMENT_GATEWAY_KEY_SECRET: (process.env.PAYMENT_GATEWAY_KEY_SECRET || '').trim(),
  PAYMENT_WEBHOOK_SECRET: (process.env.PAYMENT_WEBHOOK_SECRET || '').trim(),
  AT_HOME_PREMIUM_SURCHARGE_INR: Number(process.env.AT_HOME_PREMIUM_SURCHARGE_INR) || 1000,
  GOLD_TIER_MIN_EXPERIENCE_YEARS: Number(process.env.GOLD_TIER_MIN_EXPERIENCE_YEARS) || 5,

  // ---- Booking Lifecycle, Video Session Abstraction & Background Worker ----
  BOOKING_PAYMENT_HOLD_MINUTES: Number(process.env.BOOKING_PAYMENT_HOLD_MINUTES) || 15,
  BOOKING_REMINDER_LEAD_MINUTES: Number(process.env.BOOKING_REMINDER_LEAD_MINUTES) || 15,
  BOOKING_REQUIRE_EXPLICIT_AVAILABILITY_SLOTS:
    process.env.BOOKING_REQUIRE_EXPLICIT_AVAILABILITY_SLOTS === 'true',
  BOOKING_WORKER_ENABLED:
    process.env.BOOKING_WORKER_ENABLED !== undefined
      ? process.env.BOOKING_WORKER_ENABLED === 'true'
      : nodeEnv !== 'test',
  BOOKING_WORKER_CONCURRENCY: Number(process.env.BOOKING_WORKER_CONCURRENCY) || 5,
  BOOKING_JOB_MAX_ATTEMPTS: Number(process.env.BOOKING_JOB_MAX_ATTEMPTS) || 5,
  BOOKING_JOB_BACKOFF_MS: Number(process.env.BOOKING_JOB_BACKOFF_MS) || 2000,
  LIFECYCLE_SWEEP_INTERVAL_MS: Number(process.env.LIFECYCLE_SWEEP_INTERVAL_MS) || 60000,

  // Video Provider Abstraction ('placeholder' until external SDK adapter is implemented)
  VIDEO_PROVIDER: (process.env.VIDEO_PROVIDER || 'placeholder').trim().toLowerCase(),
  VIDEO_JOIN_EARLY_MINUTES: Number(process.env.VIDEO_JOIN_EARLY_MINUTES) || 15,
  VIDEO_SESSION_GRACE_MINUTES: Number(process.env.VIDEO_SESSION_GRACE_MINUTES) || 30,
  VIDEO_TOKEN_TTL_SEC: Number(process.env.VIDEO_TOKEN_TTL_SEC) || 900,
  VIDEO_CLEANUP_DELAY_MS: Number(process.env.VIDEO_CLEANUP_DELAY_MS) || 60000,

  // Worker socket
  WORKER_SOCKET_HOST: process.env.WORKER_SOCKET_HOST || '127.0.0.1',
  WORKER_SOCKET_PORT: Number(process.env.WORKER_SOCKET_PORT) || 4500,

  // Heartbeat
  HEARTBEAT_INTERVAL_MS: Number(process.env.HEARTBEAT_INTERVAL_MS) || 15000,
  HEARTBEAT_TIMEOUT_MS: Number(process.env.HEARTBEAT_TIMEOUT_MS) || 45000,

  // Retry backoff
  REDIS_RETRY_MIN_MS: Number(process.env.REDIS_RETRY_MIN_MS) || 1000,
  REDIS_RETRY_MAX_MS: Number(process.env.REDIS_RETRY_MAX_MS) || 30000,
  REDIS_RETRY_FACTOR: Number(process.env.REDIS_RETRY_FACTOR) || 2,
  PG_RETRY_MIN_MS: Number(process.env.PG_RETRY_MIN_MS) || 1000,
  PG_RETRY_MAX_MS: Number(process.env.PG_RETRY_MAX_MS) || 30000,
  PG_RETRY_FACTOR: Number(process.env.PG_RETRY_FACTOR) || 2,
  SOCKET_RETRY_MIN_MS: Number(process.env.SOCKET_RETRY_MIN_MS) || 1000,
  SOCKET_RETRY_MAX_MS: Number(process.env.SOCKET_RETRY_MAX_MS) || 30000,

  // Worker restart
  WORKER_MAX_RESTARTS: Number(process.env.WORKER_MAX_RESTARTS) || 5,
  WORKER_RESTART_WINDOW_MS: Number(process.env.WORKER_RESTART_WINDOW_MS) || 60000,
};