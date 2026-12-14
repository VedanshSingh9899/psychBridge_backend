import { Router } from 'express';
import {
  forgotPassword,
  getMe,
  login,
  logout,
  refresh,
  resetPassword,
  signup,
  sendOTP,
  verifyOtp,
  googleAuth,
  googleCallback,
  googleStatus,
} from '../controllers/auth.controller.js';
import { authenticate } from '../middlewares/auth.middleware.js';
import redisClient from '../db/redis.js';
import { createScopedRateLimiter } from '../modules/professionals/middleware.js';

const router = Router();
//use to ofset otp
function otpType(type) {
    console.log("Setting OTP type:", type);
    return (req, res, next) => {
        req.body.otpType = type;
        next();
    };
}

router.post('/signup/send-otp',otpType('signup'), sendOTP);
router.post('/signup/verify-otp', otpType('signup'), verifyOtp);

router.post('/forgot-password/send-otp', otpType('forgot-password'), sendOTP);
router.post('/forgot-password/verify-otp', otpType('forgot-password'), verifyOtp);
router.post('/login', login);
router.post('/refresh', refresh);
router.post('/logout', authenticate, logout);
router.get('/me', authenticate, getMe);

// Future password recovery routes. These are intentionally stubbed in the
// controller/service until OTP + mailer behavior is finalized.
router.post('/forgot-password', forgotPassword);
router.post('/reset-password', resetPassword);

// Google OAuth — Regular Users (Seekers) ONLY (blocked for admins & professionals).
// Canonical routes live at /api/v1/seekers/auth/google*; these aliases share the exact same handlers.
const googleOAuthLimiter = createScopedRateLimiter({
  kv: redisClient,
  bucket: 'seeker-oauth',
  max: 30,
  windowSec: 600,
  failClosed: true,
});
router.get('/google/status', googleStatus);
router.get('/google', googleOAuthLimiter, googleAuth);
router.get('/google/start', googleOAuthLimiter, googleAuth);
router.get('/google/callback', googleOAuthLimiter, googleCallback);

export default router;