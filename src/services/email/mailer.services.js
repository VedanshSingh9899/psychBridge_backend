import transporter from "./transporter.js";
import { otpTemplate } from "./templetes/otp.templete.js";
import logger from "../../utils/logger.js";

async function sendOtpToEmail(email, otp, username) {
  logger.info(`Sending OTP to email: ${email}`);
  try {
    const info = await transporter.sendMail({
      from: `"Takshshila" <${process.env.SMTP_USER}>`,
      to: email,
      subject: "Your OTP Code",
      html: otpTemplate(username, otp),
      text: `Your email verification OTP is: ${otp}`,
    });

    console.log("Email sent:", info.messageId);

    return true;
  } catch (err) {
    console.error("Mail Error:", err);
    return false;
  }
}

export { sendOtpToEmail };