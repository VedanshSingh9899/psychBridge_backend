import nodemailer from "nodemailer";
import env from "../../config/env.js";

const smtpPort = Number(env.SMTP_PORT) || 465;
const useAuth = String(env.SMTP_AUTH).toLowerCase() === "true" || Boolean(env.SMTP_USER && env.SMTP_PASS);

const transporter = env.SMTP_HOST
  ? nodemailer.createTransport({
      host: env.SMTP_HOST,
      port: smtpPort,
      secure: smtpPort === 465,
      auth: useAuth
        ? {
            user: env.SMTP_USER,
            pass: env.SMTP_PASS,
          }
        : undefined,
    })
  : nodemailer.createTransport({
      service: "Gmail",
      auth: {
        user: env.SMTP_USER,
        pass: env.SMTP_PASS,
      },
    });

export default transporter;