import dotenv from "dotenv";
import path from "path";

dotenv.config({
  path: path.join(import.meta.dirname, ".env"),
});

export default {
  PORT: process.env.PORT || 3000,
  SERVER_PORT: process.env.PORT || 3000,
  HOST: process.env.HOST || 'localhost',
  API_PREFIX: process.env.API_PREFIX || '',
  API_PUBLIC_URL: (process.env.API_PUBLIC_URL || `http://${process.env.HOST || 'localhost'}:${process.env.PORT || 3000}`).replace(/\/+$/, ''),
  APP_PUBLIC_URL: (process.env.APP_PUBLIC_URL || 'http://localhost:3001').replace(/\/+$/, ''),
  NODE_ENV: process.env.NODE_ENV || 'development',
  
  PG_HOST: process.env.PG_HOST || 'localhost',
  PG_PORT: Number(process.env.PG_PORT) || 5432,
  PG_USER: process.env.PG_USER || 'postgres',
  PG_PASSWORD: process.env.PG_PASSWORD || 'vedansh',
  PG_DATABASE: process.env.PG_DATABASE || 'psycbridge',
  PG_SSL: process.env.PG_SSL === 'true',
  PG_POOL_MAX: Number(process.env.PG_POOL_MAX) || 10,
  PG_IDLE_TIMEOUT_MS: Number(process.env.PG_IDLE_TIMEOUT_MS) || 30000,
  PG_CONN_TIMEOUT_MS: Number(process.env.PG_CONN_TIMEOUT_MS) || 2000,

  REDIS_URL: process.env.REDIS_URL || 'redis://localhost:6379',

  SMTP_HOST: process.env.SMTP_HOST ,
  SMTP_AUTH: process.env.SMTP_AUTH || 'false',
  SMTP_USER: process.env.SMTP_USER,
  SMTP_PASS: process.env.SMTP_PASS ,
  SMTP_PORT: Number(process.env.SMTP_PORT) || 465,

  JWT_SECRET: process.env.JWT_SECRET || 'your_jwt_secret_key',
  JWT_EXPIRES_IN: process.env.JWT_EXPIRES_IN || '15m',
  JWT_REFRESH_EXPIRES_IN: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
  ONBOARDING_TOKEN_EXPIRES_IN: process.env.ONBOARDING_TOKEN_EXPIRES_IN || '2h',

  // Cryptography & cookie security (REQUIRED in production)
  OTP_HMAC_SECRET: process.env.OTP_HMAC_SECRET || '',
  PII_ENCRYPTION_KEY: process.env.PII_ENCRYPTION_KEY || '',
  COOKIE_SECURE: process.env.COOKIE_SECURE === 'true' || process.env.NODE_ENV === 'production',
  CORS_ALLOWED_ORIGINS: (process.env.CORS_ALLOWED_ORIGINS || 'http://localhost:3001,http://localhost:5173')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),

  // OTP rules & delivery providers
  OTP_EXPIRATION: Number(process.env.OTP_EXPIRATION) || 600,
  OTP_MAX_ATTEMPTS: Number(process.env.OTP_MAX_ATTEMPTS) || 5,
  OTP_MAX_SENDS_PER_HOUR: Number(process.env.OTP_MAX_SENDS_PER_HOUR) || 5,
  OTP_RESEND_COOLDOWN_SEC: Number(process.env.OTP_RESEND_COOLDOWN_SEC) || 30,
  // Echo dev OTP in response ONLY in non-production when explicitly enabled
  OTP_DEV_ECHO: process.env.NODE_ENV !== 'production' && process.env.OTP_DEV_ECHO === 'true',
  EMAIL_FROM: process.env.EMAIL_FROM || '"psycBridge" <no-reply@psycbridge.in>',
  SMS_PROVIDER: (process.env.SMS_PROVIDER || 'none').toLowerCase(), // none | msg91 | twilio
  MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY || '',
  MSG91_TEMPLATE_ID: process.env.MSG91_TEMPLATE_ID || '',
  TWILIO_ACCOUNT_SID: process.env.TWILIO_ACCOUNT_SID || '',
  TWILIO_AUTH_TOKEN: process.env.TWILIO_AUTH_TOKEN || '',
  TWILIO_FROM_NUMBER: process.env.TWILIO_FROM_NUMBER || '',

  // KYC document storage & worker (local disk now, swap STORAGE_PROVIDER=s3 for cloud)
  STORAGE_PROVIDER: (process.env.STORAGE_PROVIDER || 'local').toLowerCase(), // local | s3
  KYC_STORAGE_DIR: process.env.KYC_STORAGE_DIR
    ? path.resolve(import.meta.dirname, '..', '..', process.env.KYC_STORAGE_DIR)
    : path.resolve(import.meta.dirname, '..', '..', 'storage', 'kyc'),
  KYC_WORKER_MODE: (process.env.KYC_WORKER_MODE || 'inline').toLowerCase(), // inline | queue
  S3_BUCKET: process.env.S3_BUCKET || 'local-kyc-vault',
  S3_REGION: process.env.S3_REGION || 'ap-south-1',
  S3_KMS_KEY_ID: process.env.S3_KMS_KEY_ID || '',
  POLICY_VERSION: process.env.POLICY_VERSION || '2026-01',

  // ---- Google OAuth (space reserved) ----
  // Set CLIENT_ID/CLIENT_SECRET + REDIRECT_URI to enable GET /auth/google.
  // While empty, the endpoints answer with GOOGLE_NOT_CONFIGURED (501).
  GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || '',
  GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || '',
  GOOGLE_REDIRECT_URI: process.env.GOOGLE_REDIRECT_URI || 'http://localhost:3000/auth/google/callback',
  GOOGLE_AUTH_SCOPES: process.env.GOOGLE_AUTH_SCOPES || 'openid email profile',
  GOOGLE_STATE_TTL_SEC: Number(process.env.GOOGLE_STATE_TTL_SEC) || 600,
  // Roles the OAuth callback may assign via state hint (KISS: first matching role wins).
  GOOGLE_DEFAULT_INSTITUTE_ID: process.env.GOOGLE_DEFAULT_INSTITUTE_ID || '',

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