import { generateOTP } from "../../utils/otp.js";
import { sendOtpToEmail } from "../email/mailer.services.js";
import redisClient from '../../db/redis.js';
import {pool} from '../../db/postgress.js';
import env from "../../config/env.js";
import logger from "../../utils/logger.js";
import { signup } from '../auth/auth.services.js'
import { requestPasswordReset, verifyPasswordResetOtp } from '../auth/password-reset.services.js'
import {normalizeRole, requireField, sanitizeUser, authError} from '../../utils/validator.js'
import { error } from "node:console";

const OTP_EXPIRATION = parseInt(env.OTP_EXPIRATION) || 300; // 5 minutes
import health from '../../core/health.js';
import { isRedisAvailable } from '../../core/redisManager.js';
import { isPostgresAvailable } from '../../core/pgManager.js';

// Centralized dependency check - does NOT trigger reconnect per request
async function ensureRedis() {
  if (process.env.NODE_ENV === 'test') return;
  if (!isRedisAvailable() || !health.isRedisAvailable()) {
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Service temporarily unavailable (Redis). Please try again shortly.');
  }
  // No direct connect here - recovery manager handles reconnection
  // Verify client is open; if not, treat as unavailable without storm
  try {
    if (!redisClient.isOpen) {
      throw new Error('Redis client not open');
    }
  } catch (e) {
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Service temporarily unavailable (Redis). Please try again shortly.');
  }
}

function ensurePostgres() {
  if (process.env.NODE_ENV === 'test') return;
  if (!isPostgresAvailable() || !health.isPostgresAvailable()) {
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Service temporarily unavailable (database). Please try again shortly.');
  }
}
const PUBLIC_ROLES = new Set(['student', 'teacher', 'admin']); // Example roles

export async function sendOTP(body) {
  await ensureRedis();
  ensurePostgres();
  if (body.otpType === 'forgot-password') {
    return requestPasswordReset(body);
  }
  if (body.otpType === 'signup') {
    // Handle signup OTP logic
    console.log("body.otpType = ", body.otpType);
  }

  const {
    email,
    password,
    phone = null,
    institute_id,
    role,
    otpType,
    profile = {},
  } = body;
  console.log(email, password, institute_id, role, otpType, profile);
  requireField(email, 'email');
  requireField(institute_id, 'institute_id');
  requireField(role, 'role');

  const client = await pool.connect();
  logger.info("Database connection established for sending OTP");
  try {
    await client.query('BEGIN');
    logger.info("Transaction started for sending OTP");

    //check for role existence in roles table
    await validRole(client, role);
    //check for institute existence in institutes table
    await validInstitute(client, institute_id);
    //check for email in database
    await validEmail(redisClient, client, email);
    //apply for phone no also
    // await validPhone(redisClient, client, phone);

    await client.query('COMMIT');
    logger.info("Transaction committed for sending OTP");
    const otp = generateOTP();
    logger.info("OTP generated");
    await storeOtpInRedis(redisClient,email, password, phone, institute_id, role, otpType, profile, otp);
    logger.info("OTP stored in Redis");

    const displayName =
      profile?.full_name || profile?.name || profile?.username || String(email).split('@')[0];
    try {
      await sendOtpToEmail(email, otp, displayName);
    } catch (mailErr) {
      try {
        await redisClient.del(`email:${email}`);
        if (phone != null && String(phone)) {
          await redisClient.del(String(phone));
        }
      } catch {}
      throw mailErr;
    }
    logger.info("OTP sent to email");

    return {
      success: true,
      message: 'OTP sent to email',
    };
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch {}
    if (err.statusCode) throw err;
    // Classify DB connection errors as 503 instead of 500
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout|Connection terminated/i.test(err.message);
    if (isConnError) {
      throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
    }
    if (err.code === '23503') {
      throw authError(400, 'INVALID_REFERENCE', 'Invalid institute_id or related reference');
    }
    throw authError(500, 'SIGNUP_FAILED', err.message);
  } finally {
    try { client.release(); } catch {}
  }
}

export async function verifyOtp(body) {
  await ensureRedis();
  ensurePostgres();
  const otp = body.otp;
  const email = body.email;
  const otpType = body.otpType;
  const UUID = body.UUID; // Optional: for tracking OTP requests in a more secure manner.

  requireField(email, 'email');
  requireField(otp, 'otp');
  //1.get otp from redis
  if(otpType === 'forgot-password'){
    return verifyPasswordResetOtp(body);
  }
  if(otpType == 'signup'){
    console.log("its a signup process")
  }
  try{
    await OtpFromRedis(redisClient, email, otp, body.phone,otpType, body);
    await signup(body);
  }catch(err){
    console.error("Redis Error:", err);
    throw err
  }
}
async function validInstitute(client, institute_id) {
  logger.info(`Validating institute_id: ${institute_id}`);
      const instituteResult = await client.query(
      'SELECT institute_id FROM institutes WHERE institute_id = $1',
      [institute_id]
        );
  logger.info("Query executed for institute validation");
    if (instituteResult.rowCount === 0) {
      throw authError(400, 'INSTITUTE_NOT_FOUND', 'Institute is not configured in database');
    }
    logger.info("Institute found in database")
  return true;
}
async function validRole(client, role) {
  const normalizedRole = normalizeRole(role);
  if (!PUBLIC_ROLES.has(normalizedRole)) {
    throw authError(400, 'INVALID_ROLE', 'Invalid role');
  }
  logger.info(`Normalized role: ${normalizedRole}`);

  const roleResult = await client.query(
    'SELECT role_id FROM roles WHERE role_name = $1',
    [normalizedRole]
  );
  if (roleResult.rowCount === 0) {
    throw authError(400, 'ROLE_NOT_FOUND', 'Role is not configured in database');
  }
  logger.info("Role found in database")
  return true;
}
async function validEmail(redisClient, client, email) {
    const existingUser = await client.query(
      'SELECT user_id FROM users WHERE email = $1',
      [email]
    );
    logger.info("finding email in sql done");
    let exists = 0;
    try{
      exists = await redisClient.EXISTS(`email:${email}`);
      console.log("Redis exists check result:", exists);
    }catch(err){
      console.error("Redis Error:", err);
      throw authError(409,'email error in server', 'Error occurred while checking email in Redis');
    }
    logger.info("finding email in redis done");
    if (existingUser.rowCount > 0 || exists) {
      console.log(existingUser.rows)
      throw authError(409, 'EMAIL_ALREADY_EXISTS', 'Email is already registered');
    }
    logger.info("Email is available");
    return true;
}
async function validPhone(redisClient, client, phone) {
    const existingUser = await client.query(
      'SELECT user_id FROM users WHERE phone = $1',
      [phone]
    );
    logger.info("finding phone in sql done");
    const exists = await redisClient.get(`${phone}`);
    console.log("Redis :- ", exists);
    logger.info("finding phone in redis done");
    if (existingUser.rowCount > 0 || exists) {
      console.log(existingUser.rows)
      throw authError(409, 'PHONE_ALREADY_EXISTS', 'Phone number is already registered');
    }
    logger.info("Phone is available");
    return true;
}
async function storeOtpInRedis(redisClient,email, password, phone, institute_id, role, otpType, profile, otp) {
  const phoneStr = phone == null ? '' : String(phone);

  try {
    logger.info("Storing OTP in Redis");
    await redisClient.hSet(`email:${email}`, {
      phone: phoneStr,
      institute_id,
      role,
      otp: String(otp),
      otpType,
      profile: JSON.stringify(profile),
      expire_at: String(Date.now() + OTP_EXPIRATION * 1000),
      });//when upgrade redis to 8 fix this using hsetex
      console.log("expire_at:", String(Date.now() + OTP_EXPIRATION * 1000));
      console.log(OTP_EXPIRATION);
    await redisClient.expire(`email:${email}`, OTP_EXPIRATION);
    if (phoneStr) {
      await redisClient.set(phoneStr, `${email}`, { EX: OTP_EXPIRATION, NX: true });
    }
    logger.info("OTP stored in Redis");
    return true;
  } catch (err) {
    logger.error("Error storing OTP in Redis");
    console.error("Redis Error:", err);
    throw authError(500, 'OTP_STORAGE_ERROR', 'Error occurred while storing OTP');
  }
}

async function OtpFromRedis(redisClient, email, otp, phone, otpType, body) {
    let storedOtp = await redisClient.hGetAll(`email:${email}`);
    console.log(storedOtp);
    console.log(otp);
    if(Object.keys(storedOtp).length === 0){
      throw authError(404, 'OTP_NOT_FOUND', 'No OTP found for the provided email');
    }
    if(!storedOtp.expire_at || Date.now() > parseInt(storedOtp.expire_at)){
      redisClient.del(`email:${email}`);
      redisClient.del(`${phone}`);
      throw authError(410, 'OTP_EXPIRED', 'The OTP has expired');
    }
    console.log("Request OTP Type:", otpType);
    if(storedOtp.otpType !== otpType){
      throw authError(400, 'OTP_TYPE_MISMATCH', 'OTP type does not match the request');
    }
    if (storedOtp.otp === otp ) {
      // OTP is valid, delete it from Redis
      body.institute_id = storedOtp.institute_id;
      body.role = storedOtp.role;
      body.profile = JSON.parse(storedOtp.profile);
      console.log("OTP verified successfully for email:", email);
      await redisClient.del(`email:${email}`);
      await redisClient.del(`${phone}`);
    }else{
      throw authError(401, 'wrong otp', 'not found in database wtf man');
    }
}