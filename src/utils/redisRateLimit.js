// backend/src/utils/redisRateLimit.js
// Self-healing Redis counter increment with window TTL.
// Prevents permanent lockouts and unbounded key leaks on `noeviction` Redis
// if a network blip drops the initial EXPIRE right after INCR returns 1.

export async function incrWithWindow(kv, key, windowSec) {
  const ttlSec = Math.max(1, Math.ceil(Number(windowSec) || 60));
  const count = await kv.incr(key);
  let remainingTtlSec = ttlSec;

  if (count === 1) {
    await kv.expire(key, ttlSec);
  } else if (typeof kv.ttl === 'function') {
    try {
      const curTtl = await kv.ttl(key);
      if (curTtl === -1) {
        // Key exists without expiration — heal it immediately
        await kv.expire(key, ttlSec);
        remainingTtlSec = ttlSec;
      } else if (curTtl > 0) {
        remainingTtlSec = curTtl;
      }
    } catch {
      // Non-fatal: keep count & default windowSec
    }
  }

  return { count, remainingTtlSec };
}
