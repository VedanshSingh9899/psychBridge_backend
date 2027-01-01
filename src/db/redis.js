import env from "../config/env.js";
import { getRedisClient, isRedisAvailable } from "../core/redisManager.js";

// Re-export managed client for backward compat
// Under new architecture, lifecycle is managed by redisManager.js
// This file keeps `redisClient` export so existing imports (otp.services, rateLimiter) continue to work.

let _fallbackClient = null;
function getFallbackClient() {
  if (env.NODE_ENV === 'test') {
    // In test, return mock-like object if manager not initialized
    if (!_fallbackClient) {
      _fallbackClient = {
        isOpen: false,
        connect: async () => {},
        ping: async () => 'PONG',
        hSet: async () => {},
        hGetAll: async () => ({}),
        expire: async () => {},
        exists: async () => 0,
        EXISTS: async () => 0,
        get: async () => null,
        set: async () => {},
        del: async () => {},
        incr: async () => 1,
        ttl: async () => -2,
        on: () => {},
      };
    }
    return _fallbackClient;
  }
  // If manager has client, use it
  const managed = getRedisClient();
  if (managed) return managed;
  // In production, don't create duplicate client - return dummy that signals unavailable
  // The redisManager owns the single retry loop
  if (!_fallbackClient) {
    _fallbackClient = {
      isOpen: false,
      connect: async () => { throw new Error('Redis unavailable - managed by redisManager'); },
      ping: async () => { throw new Error('Redis unavailable'); },
      hSet: async () => { throw new Error('Redis unavailable'); },
      hGetAll: async () => { throw new Error('Redis unavailable'); },
      expire: async () => { throw new Error('Redis unavailable'); },
      exists: async () => { throw new Error('Redis unavailable'); },
      EXISTS: async () => { throw new Error('Redis unavailable'); },
      get: async () => { throw new Error('Redis unavailable'); },
      set: async () => { throw new Error('Redis unavailable'); },
      del: async () => { throw new Error('Redis unavailable'); },
      incr: async () => { throw new Error('Redis unavailable'); },
      ttl: async () => { throw new Error('Redis unavailable'); },
      quit: async () => {},
      disconnect: async () => {},
      on: () => {},
    };
  }
  return _fallbackClient;
}

// Export a proxy that delegates to managed client
const redisClient = new Proxy({}, {
  get(_target, prop) {
    const client = getFallbackClient();
    const val = client[prop];
    if (typeof val === 'function') return val.bind(client);
    return val;
  },
});

if (process.argv[1] && process.argv[1].endsWith('redis.js')){
  (async () => {
    try {
      const c = getFallbackClient();
      if (!c.isOpen) await c.connect();
      console.log("✅ Redis connected");
      const pong = await c.ping();
      console.log("PING:", pong);
    } catch (err) {
      console.error(err);
    }
  })();
}

export default redisClient;
export { isRedisAvailable };
