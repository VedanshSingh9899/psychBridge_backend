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
} from '../controllers/auth.controller.js';
import { authenticate } from '../middlewares/auth.middleware.js';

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

// Google OAuth — space reserved. Endpoints answer 501 GOOGLE_NOT_CONFIGURED /
// GOOGLE_NOT_IMPLEMENTED until the env + service stubs are filled in.
router.get('/google', googleAuth);
router.get('/google/callback', googleCallback);

export default router;