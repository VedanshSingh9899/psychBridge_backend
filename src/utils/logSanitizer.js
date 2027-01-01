// backend/src/utils/logSanitizer.js
// Redacts sensitive query string parameters (OAuth codes/states, magic link tokens,
// OTPs, device UUIDs) before emitting URLs in access or error logs.

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'code',
  'state',
  'otp',
  'password',
  'device_uuid',
  'deviceuuid',
  'refreshtoken',
  'refresh_token',
  'accesstoken',
  'access_token',
  'resettoken',
  'reset_token',
  'key',
  'secret',
]);

export function sanitizeUrlForLog(rawUrl) {
  const str = String(rawUrl || '/');
  const qIdx = str.indexOf('?');
  if (qIdx === -1) return str;
  const pathPart = str.slice(0, qIdx);
  const queryPart = str.slice(qIdx + 1);
  if (!queryPart) return pathPart;
  const params = new URLSearchParams(queryPart);
  let mutated = false;
  for (const key of [...new Set(params.keys())]) {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      params.set(key, '[REDACTED]');
      mutated = true;
    }
  }
  return mutated ? `${pathPart}?${params.toString()}` : str;
}
