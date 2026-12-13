export function generateOTP() {
  let otp = String(Math.floor(100000 + Math.random() * 900000));
  return otp;
}

export function hashOtp(otp) {
  // TODO: Implement OTP hashing logic (e.g., using bcrypt or crypto).
}