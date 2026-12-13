import * as authService from '../services/auth/auth.services.js';
import * as googleService from '../services/auth/google.auth.services.js';
import logger from '../utils/logger.js'
import * as otpService from '../services/auth/otp.services.js'
import {sendSuccess, sendError} from '../utils/response.js'
import { errorToJSON } from 'bullmq';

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
// Google OAuth — space reserved (see src/services/auth/google.auth.services.js)
// ---------------------------------------------------------------------------

export async function googleAuth(req, res) {
  try {
    if (!googleService.isGoogleConfigured()) {
      return sendSuccess(res, 200, 'Google OAuth is reserved but not configured', {
        authUrl: null,
        nextStep: 'Set GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_REDIRECT_URI in backend/src/config/.env to enable',
      });
    }
    const result = await googleService.buildGoogleAuthUrl();
    return sendSuccess(res, 200, 'Google OAuth consent URL', { authUrl: result });
  } catch (err) {
    return sendError(res, err);
  }
}

export async function googleCallback(req, res) {
  try {
    const result = await googleService.exchangeGoogleCode(req.query?.code);
    return sendSuccess(res, 200, 'Google sign-in successful', result);
  } catch (err) {
    return sendError(res, err);
  }
}