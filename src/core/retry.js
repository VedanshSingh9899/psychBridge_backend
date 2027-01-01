// src/core/retry.js
// Exponential backoff helper - single utility for all managers.

export function computeBackoff(attempt, minMs, maxMs, factor = 2) {
  const safeMin = Math.max(100, Number(minMs) || 1000);
  const safeMax = Math.max(safeMin, Number(maxMs) || 30000);
  const safeFactor = Number(factor) > 1 ? Number(factor) : 2;
  const safeAttempt = Math.max(0, Math.min(Number(attempt) || 0, 30));
  // attempt 0 => safeMin, then * safeFactor, capped at safeMax
  const delay = Math.min(safeMin * Math.pow(safeFactor, safeAttempt), safeMax);
  // Add jitter +/- 10% to avoid thundering herd
  const jitter = delay * 0.1 * (Math.random() * 2 - 1);
  return Math.max(100, Math.round(delay + jitter));
}

export function nextDelay(attempt, minMs, maxMs, factor = 2) {
  return computeBackoff(attempt, minMs, maxMs, factor);
}
