import * as authService from '../services/auth/auth.services.js';
import logger from '../utils/logger.js'
import * as otpService from '../services/auth/otp.services.js'
import {sendSuccess, sendError} from '../utils/response.js'
import { createSeekerOAuthHandlers } from '../modules/seekers/routes.js';

export async function signup(req, res) {
  logger.info("process of signup started")
  try {
    const result = await authService.signup(req.body);
    return sendSuccess(res, 201, 'Signup successful', result);
  } catch (err) {
    return sendError(res, err);
  }
}

export async function sendOTP(req, res) {
  try {
    logger.info("process of sending otp started")
    const result = await otpService.sendOTP(req.body);
    return sendSuccess(res, 200, 'OTP sent successfully', result);
  }catch(err){
    return sendError(res, err);
  }
}

export async function verifyOtp(req, res) {
  try{
    logger.info("process of verifying otp started")
    const result = await otpService.verifyOtp(req.body);
    return sendSuccess(res, 200, 'verified successfully', result);
  }catch(err){
    console.log("error in verifiying otp:-",err);
    return sendError(res, err);
  }
}

export async function login(req, res) {
  console.log(req.body)
  logger.info("login process started")
  try {
    const result = await authService.login(req.body);
    return sendSuccess(res, 200, 'Login successful', result);
  } catch (err) {
    return sendError(res, err);
  }
}

export async function refresh(req, res) {
  try {
    const result = await authService.refresh(req.body);
    return sendSuccess(res, 200, 'Token refreshed', result);
  } catch (err) {
    return sendError(res, err);
  }
}

export async function logout(req, res) {
  try {
    await authService.logout({
      userId: req.user.user_id,
      accessToken: req.token,
    });

    // Frontend: after this response, remove stored access/refresh tokens from
    // local app state/storage and redirect the user to the login screen.
    return sendSuccess(res, 200, 'Logout successful');
  } catch (err) {
    return sendError(res, err);
  }
}

export async function getMe(req, res) {
  try {
    const result = await authService.getMe(req.user.user_id);
    return sendSuccess(res, 200, 'User profile fetched', result);
  } catch (err) {
    return sendError(res, err);
  }
}

export async function forgotPassword(req, res) {
  try {
    const result = await authService.forgotPassword(req.body);
    return sendSuccess(res, 200, 'Password reset flow started', result);
  } catch (err) {
    return sendError(res, err);
  }
}

export async function resetPassword(req, res) {
  try {
    const result = await authService.resetPassword(req.body);
    return sendSuccess(res, 200, 'Password reset completed', result);
  } catch (err) {
    return sendError(res, err);
  }
}

// ---------------------------------------------------------------------------
// Google OAuth — Regular Users (Seekers) ONLY
// Delegates to the hardened seeker OAuth handlers (PKCE + double-bound state +
// strict non-seeker rejection for admins, practitioners, and listeners).
// ---------------------------------------------------------------------------

let seekerOAuthHandlers = null;

function getSeekerOAuthHandlers() {
  if (!seekerOAuthHandlers) {
    seekerOAuthHandlers = createSeekerOAuthHandlers();
  }
  return seekerOAuthHandlers;
}

export function googleStatus(_req, res) {
  return res.json({ success: true, data: getSeekerOAuthHandlers().service.getGoogleStatus() });
}

export function googleAuth(req, res, next) {
  return getSeekerOAuthHandlers().startHandler(req, res, next);
}

export function googleCallback(req, res, next) {
  return getSeekerOAuthHandlers().callbackHandler(req, res, next);
}