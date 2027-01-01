// backend/src/utils/crypto.js
// Node built-in cryptographic primitives for VibeSec compliance:
// - AES-256-GCM authenticated encryption for PII/KYC fields stored in PostgreSQL
// - HMAC-SHA256 hashing + constant-time comparison for OTP verification
// - SHA-256 hashing for refresh tokens, IP hashes, and KYC document checksums
// - CSPRNG OTP and temporary provisional ID generation

import crypto from 'node:crypto';
import fs from 'node:fs';
import env from '../config/env.js';

const INSECURE_PLACEHOLDERS = new Set([
  '',
  'your_jwt_secret_key',
  'replace_with_strong_secret',
  'replace_with_at_least_32_byte_random_hex_secret',
  'replace_with_64_char_hex_secret',
]);

function isProd(config = env) {
  return (config.NODE_ENV || process.env.NODE_ENV) === 'production';
}

export function resolveJwtSecret(config = env) {
  const secret = String(config.JWT_SECRET || '');
  if (isProd(config) && (INSECURE_PLACEHOLDERS.has(secret) || secret.length < 32)) {
    throw new Error('FATAL: JWT_SECRET must be set to at least 32 random characters in production.');
  }
  return secret || 'dev-only-insecure-jwt-secret-change-me-32chars';
}

export function resolveOtpSecret(config = env) {
  const secret = String(config.OTP_HMAC_SECRET || '');
  if (isProd(config) && (INSECURE_PLACEHOLDERS.has(secret) || secret.length < 32)) {
    throw new Error('FATAL: OTP_HMAC_SECRET must be set to at least 32 random characters in production.');
  }
  // In non-production dev/test, derive deterministically from JWT_SECRET when omitted
  return secret || crypto.createHash('sha256').update(`otp:${resolveJwtSecret(config)}`).digest('hex');
}

export function resolvePiiKey(config = env) {
  const raw = String(config.PII_ENCRYPTION_KEY || '').trim();
  if (isProd(config) && INSECURE_PLACEHOLDERS.has(raw)) {
    throw new Error('FATAL: PII_ENCRYPTION_KEY (64 hex chars / 32 bytes) is required in production.');
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, 'hex');
  }
  if (raw && !INSECURE_PLACEHOLDERS.has(raw)) {
    const asBase64 = Buffer.from(raw, 'base64');
    if (asBase64.length === 32) return asBase64;
    if (isProd(config)) {
      throw new Error('FATAL: PII_ENCRYPTION_KEY must decode to exactly 32 bytes.');
    }
    return crypto.createHash('sha256').update(raw).digest();
  }
  return crypto.createHash('sha256').update(`pii:${resolveJwtSecret(config)}`).digest();
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

export function hmacSha256Hex(value, secret) {
  return crypto.createHmac('sha256', secret).update(String(value)).digest('hex');
}

export function timingSafeEqualHex(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') return false;
  if (hexA.length !== hexB.length || hexA.length === 0 || hexA.length % 2 !== 0) return false;
  if (!/^[0-9a-fA-F]+$/.test(hexA) || !/^[0-9a-fA-F]+$/.test(hexB)) return false;
  const bufA = Buffer.from(hexA, 'hex');
  const bufB = Buffer.from(hexB, 'hex');
  if (bufA.length !== bufB.length || bufA.length !== hexA.length / 2) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Encrypts sensitive string with AES-256-GCM.
 * Returns compact versioned envelope: "v1:<ivHex>:<authTagHex>:<ciphertextHex>"
 */
export function sealField(plaintext, config = env) {
  if (plaintext == null || plaintext === '') return null;
  const key = resolvePiiKey(config);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts a "v1:<ivHex>:<authTagHex>:<ciphertextHex>" envelope produced by sealField().
 */
export function unsealField(envelope, config = env) {
  if (envelope == null || envelope === '') return null;
  const parts = String(envelope).split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted field envelope');
  }
  const [, ivHex, tagHex, dataHex] = parts;
  const key = resolvePiiKey(config);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
  return decrypted.toString('utf8');
}

export function generateNumericOtp(digits = 6) {
  const max = 10 ** digits;
  return String(crypto.randomInt(0, max)).padStart(digits, '0');
}

/**
 * Generates collision-resistant temporary login & application IDs.
 * Format:
 *   - applicationCode : PB-APP-2026-481920
 *   - provisionalCode : PB-PROV-481920
 */
export function generateProvisionalCodes(year = new Date().getFullYear()) {
  const code = String(crypto.randomInt(100000, 1000000));
  return {
    applicationCode: `PB-APP-${year}-${code}`,
    provisionalCode: `PB-PROV-${code}`,
  };
}

export function generateOpaqueToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function maskPhone(phoneE164) {
  if (!phoneE164) return null;
  const s = String(phoneE164);
  if (s.length <= 6) return '••••';
  return `${s.slice(0, 5)}•••••${s.slice(-2)}`;
}

export function maskEmail(email) {
  if (!email) return null;
  const [local, domain] = String(email).split('@');
  if (!domain) return '•••';
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}•••@${domain}`;
}

export function maskUpi(upi) {
  if (!upi) return null;
  const [handle, provider] = String(upi).split('@');
  if (!provider) return '•••';
  return `${handle.slice(0, Math.min(3, handle.length))}•••@${provider}`;
}

export function maskAddressLine(line) {
  if (!line) return null;
  const trimmed = String(line).trim();
  if (trimmed.length <= 6) return '••••••';
  return `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
}
