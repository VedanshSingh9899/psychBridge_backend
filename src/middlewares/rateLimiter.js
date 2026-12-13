// src/middlewares/rateLimiter.js
import redisClient from '../db/redis.js';

async function rateLimiter(req, res, next) {
  const ip = req.ip;
  const key = `rate:${ip}`;

  try {
    const requests = await redisClient.incr(key);

    if (requests === 1) {
      await redisClient.expire(key, 60); // 1 min window
    }

    if (requests > 10) {
      return res.status(429).json({ message: 'Too many requests' });
    }

    return next();
  } catch (_err) {
    // If Redis is unavailable, allow the request through
    return next();
  }
}

export default rateLimiter;
export { rateLimiter };