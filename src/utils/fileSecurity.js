// backend/src/utils/fileSecurity.js
// VibeSec upload hardening:
// - Strict single-extension allowlist (blocks null bytes & shell.php.jpg bypasses)
// - Magic-byte content inspection (rejects spoofed MIME types / SVGs / HTML)
// - Path canonicalization & traversal containment check (safeJoin)
// - Human-readable, collision-free folder & file naming for local vault & cloud keys

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const ALLOWED_EXTENSIONS = new Set(['.pdf', '.jpg', '.jpeg', '.png']);
const SIGNATURE_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png']);

export const MAX_DOC_BYTES = 5 * 1024 * 1024; // 5 MB
export const MAX_SIGNATURE_BYTES = 2 * 1024 * 1024; // 2 MB

/**
 * Strips untrusted filename characters and produces a clean ASCII slug
 * safe for Windows, Linux, and S3 object keys.
 */
export function safeSlug(raw, fallback = 'practitioner', maxLen = 40) {
  const cleaned = String(raw || '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, maxLen)
    .replace(/-+$/g, '');
  return cleaned || fallback;
}

/**
 * Strips path separators and control chars from display-only original filename.
 */
export function sanitizeOriginalFilename(raw) {
  const base = path.basename(String(raw || 'document')).replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, '_').trim();
  return (base || 'document').slice(0, 180);
}

/**
 * Blocks null bytes, traversal characters, and dangerous double extensions
 * (e.g. "license.php.pdf" or "avatar.svg").
 */
export function validateSingleExtension(originalFilename, { isSignature = false } = {}) {
  const raw = String(originalFilename || '');
  if (!raw || raw.includes('\0') || raw.includes('/') || raw.includes('\\')) {
    return { valid: false, reason: 'Filename contains disallowed path characters.' };
  }
  const base = path.basename(raw);
  const dotParts = base.split('.').filter(Boolean);
  if (dotParts.length < 2) {
    return { valid: false, reason: 'File must have a valid extension (.pdf, .jpg, or .png).' };
  }
  const ext = `.${dotParts[dotParts.length - 1].toLowerCase()}`;
  const blockedInner = new Set(['php', 'phtml', 'js', 'mjs', 'cjs', 'exe', 'bat', 'cmd', 'sh', 'ps1', 'html', 'htm', 'svg']);
  for (let i = 1; i < dotParts.length - 1; i++) {
    if (blockedInner.has(dotParts[i].toLowerCase())) {
      return { valid: false, reason: 'Disallowed double file extension detected.' };
    }
  }
  const allow = isSignature ? SIGNATURE_EXTENSIONS : ALLOWED_EXTENSIONS;
  if (!allow.has(ext)) {
    return {
      valid: false,
      reason: isSignature
        ? 'Signature must be a JPG or PNG image.'
        : 'Only PDF, JPG, and PNG documents are allowed.',
    };
  }
  return { valid: true, ext: ext === '.jpeg' ? '.jpg' : ext };
}

/**
 * Reads leading magic bytes from disk to determine actual file format.
 * Never trusts HTTP Content-Type header alone.
 */
export async function inspectMagicBytes(filePath) {
  let handle;
  try {
    handle = await fs.open(filePath, 'r');
    const header = Buffer.alloc(12);
    const { bytesRead } = await handle.read(header, 0, 12, 0);
    if (bytesRead < 4) return null;

    // PDF: 25 50 44 46 ("%PDF")
    if (header[0] === 0x25 && header[1] === 0x50 && header[2] === 0x44 && header[3] === 0x46) {
      return { ext: 'pdf', mime: 'application/pdf' };
    }
    // JPEG: FF D8 FF
    if (header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff) {
      return { ext: 'jpg', mime: 'image/jpeg' };
    }
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if (
      bytesRead >= 8 &&
      header[0] === 0x89 &&
      header[1] === 0x50 &&
      header[2] === 0x4e &&
      header[3] === 0x47 &&
      header[4] === 0x0d &&
      header[5] === 0x0a &&
      header[6] === 0x1a &&
      header[7] === 0x0a
    ) {
      return { ext: 'png', mime: 'image/png' };
    }
    return null;
  } finally {
    if (handle) await handle.close();
  }
}

/**
 * Canonicalizes and ensures target path stays strictly inside baseDir.
 * Throws if path traversal is attempted.
 */
export function safeJoin(baseDir, ...segments) {
  const base = path.resolve(baseDir);
  for (const seg of segments) {
    if (typeof seg !== 'string' || seg.includes('\0') || seg.includes(':') || seg.trim() === '') {
      throw Object.assign(new Error('Invalid path segment'), { statusCode: 400, code: 'INVALID_PATH' });
    }
  }
  const normalizedSegments = segments.flatMap((s) => s.split(/[\\/]+/).filter(Boolean));
  if (normalizedSegments.length === 0) {
    throw Object.assign(new Error('Empty target path'), { statusCode: 400, code: 'INVALID_PATH' });
  }
  const target = path.resolve(base, ...normalizedSegments);
  const rel = path.relative(base, target);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw Object.assign(new Error('Path traversal blocked'), { statusCode: 403, code: 'PATH_TRAVERSAL_BLOCKED' });
  }
  return target;
}

/**
 * Folder named with sanitized practitioner name + short UUID prefix so two
 * practitioners with the same legal name never overwrite each other's files.
 * Example: "dr-maya-sen_8f3a2c10"
 */
export function buildPractitionerFolderName(fullLegalName, accountId) {
  const nameSlug = safeSlug(fullLegalName, 'practitioner', 36);
  const shortId = String(accountId || crypto.randomUUID()).replace(/-/g, '').slice(0, 8).toLowerCase();
  return `${nameSlug}_${shortId}`;
}

/**
 * Deterministic, clean, injection-free KYC filename generated by the worker.
 * Example: "dr-maya-sen_license_2026_a4f91b2c.pdf"
 */
export function buildKycFileName({ fullLegalName, docKind, ext, year = new Date().getFullYear() }) {
  const nameSlug = safeSlug(fullLegalName, 'practitioner', 28);
  const kindSlug = safeSlug(docKind, 'doc', 20);
  const extClean = safeSlug(ext, 'bin', 8);
  const rand = crypto.randomBytes(4).toString('hex');
  return `${nameSlug}_${kindSlug}_${year}_${rand}.${extClean}`;
}
