import env from '../../config/env.js';
import { isEmailConfigured, resolveEmailProvider } from './transporter.js';
import { sendOtpToEmail } from './mailer.services.js';

const recipient = process.argv[2] || env.GMAIL_USER || '';
const name = process.argv[3] || 'psycBridge Test';
const testOtp = String(Math.floor(100000 + Math.random() * 900000));

if (!recipient || !recipient.includes('@')) {
  console.error('Usage: npm run email:test -- <recipient@example.com> [RecipientName]');
  process.exit(1);
}

console.log(`Provider       : ${resolveEmailProvider(env)}`);
console.log(`Configured     : ${isEmailConfigured(env)}`);
console.log(`From           : ${env.EMAIL_FROM}`);
console.log(`To             : ${recipient}`);

if (!isEmailConfigured(env)) {
  console.error(
    '\nMissing Gmail REST API credentials! Set GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, and GMAIL_REFRESH_TOKEN in src/config/.env first.\nTip: Run `npm run gmail:token` after setting GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET to generate your refresh token.',
  );
  process.exit(1);
}

try {
  const res = await sendOtpToEmail(recipient, testOtp, name);
  console.log('\nEmail delivered successfully:', res);
} catch (err) {
  console.error('\nEmail test failed:', err.message);
  process.exit(1);
}
