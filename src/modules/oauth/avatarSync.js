// backend/src/modules/oauth/avatarSync.js
// VibeSec-hardened Google OAuth profile picture sync -> Cloudflare R2 / local bucket.
// - Strict HTTPS host allowlist (Google user-content hosts only) + per-hop redirect validation (anti-SSRF)
// - Bounded 2 MB streaming download with 5s timeout
// - Magic-byte verification (JPEG/PNG/WebP only; blocks SVG/HTML/polyglots)
// - Sharp 256x256 WebP re-encoding (strips all EXIF/GPS metadata for DPDP privacy)
// - Content-addressed object key under `avatars/seekers/<accountId>/<sha256>.webp`

import env from '../../config/env.js';
import { sha256Hex } from '../../utils/crypto.js';
import logger from '../../utils/logger.js';
import { resolveApiBaseUrl } from './config.js';

let sharpPromise = null;
async function getSharp() {
  if (!sharpPromise) {
    sharpPromise = import('sharp')
      .then((m) => m.default || m)
      .catch((err) => {
        sharpPromise = null;
        throw err;
      });
  }
  return sharpPromise;
}

export const MAX_AVATAR_BYTES = 2 * 1024 * 1024; // 2 MB
const AVATAR_FETCH_TIMEOUT_MS = 5_000;
const MAX_REDIRECT_HOPS = 2;

const ALLOWED_GOOGLE_AVATAR_HOST_PATTERNS = [
  /^lh[1-6]\.googleusercontent\.com$/i,
  /^[a-z0-9-]+\.ggpht\.com$/i,
];

/**
 * Validates that a profile picture URL is a safe HTTPS URL on a trusted Google
 * avatar CDN host. Returns normalized URL string or null.
 */
export function sanitizeGooglePictureUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 1024) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.port) return null;

  const host = parsed.hostname.toLowerCase();
  const hostAllowed = ALLOWED_GOOGLE_AVATAR_HOST_PATTERNS.some((re) => re.test(host));
  if (!hostAllowed) return null;

  return parsed.toString();
}

/**
 * Inspects leading magic bytes of an image buffer (never trusts Content-Type alone).
 */
export function inspectImageMagicBytes(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { ext: 'png', mime: 'image/png' };
  }
  // WebP: RIFF....WEBP
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  return null;
}

async function readBoundedBuffer(res, maxBytes = MAX_AVATAR_BYTES) {
  const rawLen = res.headers?.get?.('content-length');
  if (rawLen !== null && rawLen !== undefined) {
    const declared = Number(rawLen);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error(`Avatar response exceeds max allowed size (${maxBytes} bytes).`);
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`Avatar response exceeded max size (${maxBytes} bytes).`);
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total);
  }

  const ab = await res.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw new Error(`Avatar response exceeded max size (${maxBytes} bytes).`);
  }
  return Buffer.from(ab);
}

/**
 * Fetches a Google profile picture with SSRF host allowlisting at every redirect hop,
 * verifies image magic bytes, and re-encodes to a clean metadata-free 256x256 WebP.
 */
export async function fetchAndProcessGoogleAvatar(
  pictureUrl,
  { fetchImpl = globalThis.fetch, maxBytes = MAX_AVATAR_BYTES, timeoutMs = AVATAR_FETCH_TIMEOUT_MS } = {},
) {
  const safeInitialUrl = sanitizeGooglePictureUrl(pictureUrl);
  if (!safeInitialUrl) {
    return null;
  }

  let currentUrl = safeInitialUrl;
  let res = null;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
    res = await fetchImpl(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'image/webp,image/png,image/jpeg,*/*;q=0.8' },
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers?.get?.('location');
      await res.body?.cancel?.().catch(() => {});
      if (!location || hop === MAX_REDIRECT_HOPS) {
        throw new Error('Avatar redirect rejected.');
      }
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl).toString();
      } catch {
        throw new Error('Malformed avatar redirect target.');
      }
      const safeNext = sanitizeGooglePictureUrl(nextUrl);
      if (!safeNext) {
        throw new Error('Avatar redirect pointed to disallowed host.');
      }
      currentUrl = safeNext;
      continue;
    }
    break;
  }

  if (!res || !res.ok) {
    await res?.body?.cancel?.().catch(() => {});
    throw new Error(`Google avatar fetch failed with status ${res?.status ?? 'unknown'}.`);
  }

  const rawBuffer = await readBoundedBuffer(res, maxBytes);
  const magic = inspectImageMagicBytes(rawBuffer);
  if (!magic) {
    throw new Error('Downloaded avatar failed magic-byte image validation.');
  }

  // Re-encode with sharp: strips EXIF/GPS metadata, neutralizes polyglot payloads,
  // and normalizes size/format to compact 256x256 WebP.
  const sharp = await getSharp();
  const processedBuffer = await sharp(rawBuffer, { failOn: 'error', limitInputPixels: 16_000_000 })
    .rotate()
    .resize(256, 256, { fit: 'cover', withoutEnlargement: true })
    .webp({ quality: 85 })
    .toBuffer();

  if (processedBuffer.length === 0 || processedBuffer.length > maxBytes) {
    throw new Error('Processed avatar buffer is empty or exceeds maximum allowed size.');
  }

  const sha256 = sha256Hex(processedBuffer);

  return {
    buffer: processedBuffer,
    mimeType: 'image/webp',
    sizeBytes: processedBuffer.length,
    sha256,
    sourceUrl: safeInitialUrl,
  };
}

/**
 * Downloads a seeker's Google profile picture and uploads it to the configured
 * storage bucket (Cloudflare R2 or local dev vault).
 * Skips redundant downloads when the source URL matches and an object key is already stored.
 */
export async function syncSeekerGoogleAvatar({
  accountId,
  pictureUrl,
  existingAvatarObjectKey = null,
  existingAvatarSourceUrl = null,
  storage,
  fetchImpl = globalThis.fetch,
}) {
  const safeUrl = sanitizeGooglePictureUrl(pictureUrl);
  if (!safeUrl) return null;

  if (existingAvatarObjectKey && existingAvatarSourceUrl === safeUrl) {
    return { skipped: true };
  }

  if (!storage || typeof storage.putBuffer !== 'function') {
    logger.warn(`[oauth:avatar] storage provider lacks putBuffer(); skipping avatar upload for account=${accountId}`);
    return null;
  }

  const processed = await fetchAndProcessGoogleAvatar(safeUrl, { fetchImpl });
  if (!processed) return null;

  const objectKey = `avatars/seekers/${accountId}/${processed.sha256.slice(0, 16)}.webp`;
  const stored = await storage.putBuffer({
    objectKey,
    buffer: processed.buffer,
    contentType: processed.mimeType,
    cacheControl: 'private, max-age=86400',
  });

  if (existingAvatarObjectKey && existingAvatarObjectKey !== stored.objectKey && typeof storage.deleteObject === 'function') {
    await storage.deleteObject(existingAvatarObjectKey).catch((err) => {
      logger.warn(`[oauth:avatar] cleanup of previous avatar failed (${existingAvatarObjectKey}): ${err.message}`);
    });
  }

  return {
    skipped: false,
    storageProvider: stored.provider,
    storageBucket: stored.bucket,
    objectKey: stored.objectKey,
    mimeType: processed.mimeType,
    sizeBytes: processed.sizeBytes,
    sha256: processed.sha256,
    sourceUrl: safeUrl,
  };
}

/**
 * Formats safe client-facing avatar URL fields from a seeker_profiles DB row.
 * Never exposes internal bucket credentials or raw private object paths.
 */
export function buildSeekerAvatarFields(profile, config = env) {
  const objectKey = profile?.avatar_object_key || null;
  if (!objectKey) {
    return {
      hasAvatar: false,
      avatarUrl: null,
      avatarPath: null,
    };
  }

  const version = String(profile.avatar_sha256 || '').slice(0, 12) || '1';
  const publicBase = String(config.R2_PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (publicBase && profile.avatar_storage_provider === 's3') {
    return {
      hasAvatar: true,
      avatarUrl: `${publicBase}/${objectKey.replace(/^\/+/, '')}`,
      avatarPath: null,
    };
  }

  const avatarPath = `/seekers/me/avatar?v=${version}`;
  const apiBase = resolveApiBaseUrl(config);
  const apiPrefix = String(config.API_PREFIX || '');
  return {
    hasAvatar: true,
    avatarUrl: `${apiBase}${apiPrefix}/api/v1${avatarPath}`,
    avatarPath,
  };
}
