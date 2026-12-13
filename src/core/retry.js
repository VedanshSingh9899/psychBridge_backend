// src/core/retry.js
// Exponential backoff helper - single utility for all managers.

export function computeBackoff(attempt, minMs, maxMs, factor = 2) {
  // attempt 0 => minMs, then * factor
  const delay = Math.min(minMs * Math.pow(factor, attempt), maxMs);
  // Add jitter +/- 10% to avoid thundering herd
  const jitter = delay * 0.1 * (Math.random() * 2 - 1);
  return Math.round(delay + jitter);
}

export function nextDelay(attempt, minMs, maxMs, factor = 2) {
  return computeBackoff(attempt, minMs, maxMs, factor);
}
