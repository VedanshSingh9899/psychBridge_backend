import bcrypt from 'bcryptjs';
import redisClient from '../../db/redis.js';
import { pool } from '../../db/postgress.js';
import { generateOTP } from '../../utils/otp.js';
import { sendOtpToEmail } from '../email/mailer.services.js';
import logger from '../../utils/logger.js';
import { authError, requireField } from '../../utils/validator.js';

const OTP_EXPIRATION = Number(process.env.OTP_EXPIRATION) || 300;
const SALT_ROUNDS = 12;
const MIN_PASSWORD_LENGTH = 8;

function resetKey(email) {
  return `pwreset:${email}`;
}

async function ensureStores() {
  if (process.env.NODE_ENV === 'test') return;
  try {
    if (!redisClient.isOpen) {
      throw new Error('Redis client not open');
    }
  } catch (e) {
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Service temporarily unavailable (Redis). Please try again shortly.');
  }
}

async function requestPasswordReset(body) {
  await ensureStores();

  const { email } = body;
  requireField(email, 'email');

  let user;
  try {
    const result = await pool.query(
      'SELECT user_id, email FROM users WHERE email = $1',
      [email]
    );
    user = result.rows[0];
  } catch (err) {
    if (err.statusCode) throw err;
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
  }

  if (!user) {
    throw authError(404, 'ACCOUNT_NOT_FOUND', 'No account found for this email');
  }

  const otp = generateOTP();
  const expireAt = String(Date.now() + OTP_EXPIRATION * 1000);

  try {
    await redisClient.hSet(resetKey(email), {
      otp: String(otp),
      otpType: 'forgot-password',
      expire_at: expireAt,
      verified: 'false',
    });
    await redisClient.expire(resetKey(email), OTP_EXPIRATION);
  } catch (err) {
    logger.error(`[password-reset] failed to store reset OTP: ${err.message}`);
    throw authError(500, 'OTP_STORAGE_ERROR', 'Error occurred while storing OTP');
  }

  const displayName = String(user.email || email).split('@')[0];
  try {
    await sendOtpToEmail(email, otp, displayName);
  } catch (mailErr) {
    try {
      await redisClient.del(resetKey(email));
    } catch {}
    throw mailErr;
  }

  return {
    email,
    expires_in_sec: OTP_EXPIRATION,
  };
}

async function verifyPasswordResetOtp(body) {
  await ensureStores();

  const { email, otp } = body;
  requireField(email, 'email');
  requireField(otp, 'otp');
  requireField(body.password, 'password');

  const newPassword = String(body.password);
  if (newPassword.length < MIN_PASSWORD_LENGTH) {
    throw authError(400, 'WEAK_PASSWORD', `Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }

  const stored = await redisClient.hGetAll(resetKey(email));
  if (Object.keys(stored).length === 0) {
    throw authError(404, 'OTP_NOT_FOUND', 'No reset OTP found for the provided email');
  }
  if (!stored.expire_at || Date.now() > parseInt(stored.expire_at)) {
    await redisClient.del(resetKey(email));
    throw authError(410, 'OTP_EXPIRED', 'The reset OTP has expired');
  }
  if (stored.otpType !== 'forgot-password') {
    throw authError(400, 'OTP_TYPE_MISMATCH', 'OTP type does not match the request');
  }
  if (stored.otp !== String(otp)) {
    throw authError(401, 'INVALID_OTP', 'Incorrect OTP');
  }

  const passwordHash = await bcrypt.hash(newPassword, SALT_ROUNDS);

  try {
    const result = await pool.query(
      `
        UPDATE users
        SET password_hash = $1, refresh_token = NULL
        WHERE email = $2
        RETURNING user_id, email
      `,
      [passwordHash, email]
    );

    if (result.rowCount === 0) {
      throw authError(404, 'ACCOUNT_NOT_FOUND', 'No account found for this email');
    }

    await redisClient.del(resetKey(email));
    logger.info(`[password-reset] password reset completed for ${email}`);

    return {
      user: result.rows[0],
      nextStep: 'All active sessions were logged out. Sign in again with the new password.',
    };
  } catch (err) {
    if (err.statusCode) throw err;
    logger.error(`[password-reset] failed to update password: ${err.message}`);
    throw authError(500, 'PASSWORD_RESET_FAILED', err.message);
  }
}

export { requestPasswordReset, verifyPasswordResetOtp };
