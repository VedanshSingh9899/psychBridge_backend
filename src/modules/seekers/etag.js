// backend/src/modules/seekers/etag.js
// Deterministic ETag computation and RFC 9110 conditional GET (`If-None-Match` -> `304 Not Modified`)
// helper scoped to Client/Seeker read endpoints.

import crypto from 'node:crypto';

/**
 * Canonical JSON stringifier with sorted object keys so semantically identical
 * payloads always hash to the exact same ETag regardless of key insertion order.
 */
export function stableStringify(value) {
  if (value === null || value === undefined) return 'null';
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  const t = typeof value;
  if (t === 'number' || t === 'boolean' || t === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : stableStringify(item))).join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
  }
  return 'null';
}

/**
 * Computes a quoted strong ETag (`"<24-hex>"`) from a JSON-serializable value.
 */
export function computeEntityTag(value) {
  const canonical = stableStringify(value);
  const hash = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 24);
  return `"${hash}"`;
}

function normalizeWeakTag(tag) {
  return String(tag || '')
    .trim()
    .replace(/^W\//i, '')
    .trim();
}

/**
 * Evaluates RFC 9110 §8.8.3.2 weak comparison for an `If-None-Match` header against an ETag.
 * Supports `*` and comma-separated candidate lists (including `W/` weak tags added by proxies).
 */
export function matchesIfNoneMatch(ifNoneMatchHeader, etag) {
  if (!ifNoneMatchHeader || !etag) return false;
  const raw = String(ifNoneMatchHeader).trim();
  if (!raw) return false;
  if (raw === '*') return true;

  const target = normalizeWeakTag(etag);
  // Split comma-separated entity tags safely (tags are hex quoted strings)
  const candidates = raw.split(',').map((part) => normalizeWeakTag(part));
  return candidates.some((candidate) => candidate === '*' || candidate === target);
}

/**
 * Sends a conditional JSON response with `ETag`, appropriate `Cache-Control`, and `Vary` headers.
 * Returns `304 Not Modified` with an empty body when `If-None-Match` matches `etag`.
 *
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {unknown} body - Full response envelope (e.g. `{ success: true, data }`)
 * @param {object} [opts]
 * @param {unknown} [opts.hashSource] - Stable subset to hash (defaults to `body`)
 * @param {'private' | 'public'} [opts.visibility='private']
 * @param {string} [opts.vary]
 * @param {number} [opts.status=200]
 */
export function sendConditionalJson(req, res, body, opts = {}) {
  const {
    hashSource = body,
    visibility = 'private',
    vary = visibility === 'private' ? 'Cookie, Authorization, Origin' : 'Origin',
    status = 200,
  } = opts;

  const etag = computeEntityTag(hashSource);
  res.setHeader('ETag', etag);
  res.setHeader(
    'Cache-Control',
    visibility === 'private' ? 'private, no-cache' : 'public, max-age=0, must-revalidate',
  );
  if (vary) {
    res.vary(vary);
  }

  const ifNoneMatch = req.headers['if-none-match'];
  if (status === 200 && matchesIfNoneMatch(ifNoneMatch, etag)) {
    return res.status(304).end();
  }

  return res.status(status).json(body);
}
