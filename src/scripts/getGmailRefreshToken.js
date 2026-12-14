// One-time local helper to generate GMAIL_REFRESH_TOKEN for psycbridge@gmail.com
// Usage:
//   1. Put GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET in src/config/.env
//   2. Add http://localhost:3456/oauth2callback to Authorized redirect URIs in Google Cloud Console
//   3. Run: npm run gmail:token

import http from 'node:http';
import env from '../config/env.js';

const PORT = Number(process.env.GMAIL_OAUTH_CALLBACK_PORT) || 3456;
const REDIRECT_URI = `http://localhost:${PORT}/oauth2callback`;
const GMAIL_SEND_SCOPE = 'https://www.googleapis.com/auth/gmail.send';

const clientId = env.GMAIL_CLIENT_ID || env.GOOGLE_CLIENT_ID;
const clientSecret = env.GMAIL_CLIENT_SECRET || env.GOOGLE_CLIENT_SECRET;

if (!clientId || !clientSecret || clientId.startsWith('replace_with_')) {
  console.error(
    'Error: Set GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET in src/config/.env first, then re-run `npm run gmail:token`.',
  );
  process.exit(1);
}

const authParams = new URLSearchParams({
  client_id: clientId,
  redirect_uri: REDIRECT_URI,
  response_type: 'code',
  scope: GMAIL_SEND_SCOPE,
  access_type: 'offline',
  prompt: 'consent',
});

const consentUrl = `https://accounts.google.com/o/oauth2/v2/auth?${authParams.toString()}`;

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://localhost:${PORT}`);
  if (reqUrl.pathname !== '/oauth2callback') {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
    return;
  }

  const error = reqUrl.searchParams.get('error');
  const code = reqUrl.searchParams.get('code');

  if (error || !code) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    res.end(`Authorization failed: ${error || 'missing code'}`);
    console.error('Authorization failed:', error || 'missing code');
    server.close();
    return;
  }

  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: REDIRECT_URI,
        grant_type: 'authorization_code',
      }).toString(),
    });
    const data = await tokenRes.json();

    if (!tokenRes.ok || !data.refresh_token) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('Token exchange failed. Check terminal output.');
      console.error('Token exchange response:', data);
      server.close();
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<h2>Gmail Refresh Token generated!</h2><p>Copy it from your terminal. You can close this tab.</p>');

    console.log('\n============================================================');
    console.log('Add these to src/config/.env AND Render -> Environment:');
    console.log('============================================================');
    console.log(`EMAIL_PROVIDER=gmail_api`);
    console.log(`GMAIL_CLIENT_ID=${clientId}`);
    console.log(`GMAIL_CLIENT_SECRET=<your_client_secret>`);
    console.log(`GMAIL_REFRESH_TOKEN=${data.refresh_token}`);
    console.log(`GMAIL_USER=${env.GMAIL_USER || 'psycbridge@gmail.com'}`);
    console.log(`EMAIL_FROM="psycBridge" <${env.GMAIL_USER || 'psycbridge@gmail.com'}>`);
    console.log('============================================================\n');
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end(`Error: ${err.message}`);
    console.error('Token exchange error:', err);
  } finally {
    server.close();
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('\n1. Ensure this Authorized Redirect URI is added to your Google Cloud OAuth Client:');
  console.log(`   ${REDIRECT_URI}\n`);
  console.log('2. Sign in as psycbridge@gmail.com at this URL to authorize gmail.send:');
  console.log(`\n   ${consentUrl}\n`);
  console.log('Waiting for Google OAuth callback...');
});
