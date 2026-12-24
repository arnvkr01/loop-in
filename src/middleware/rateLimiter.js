const redis = require('../config/redis');

/**
 * Fixed-window Redis rate limiter middleware.
 * @param {object} options
 * @param {string} options.prefix - Key namespace (e.g., "auth", "write")
 * @param {number} options.windowSeconds - Window duration in seconds
 * @param {number} options.maxRequests - Max allowed requests per window
 */
function rateLimit({ prefix, windowSeconds, maxRequests }) {
  return async (req, res, next) => {
    try {
      // Use authenticated user ID if available, otherwise fall back to client IP
      const identifier = req.user?.id || req.ip || 'unknown';
      const currentWindow = Math.floor(Date.now() / 1000 / windowSeconds);
      const key = `ratelimit:${prefix}:${identifier}:${currentWindow}`;

      const count = await redis.incr(key);

      // Set expiration only when the counter is first created
      if (count === 1) {
        await redis.expire(key, windowSeconds);
      }

      const remaining = Math.max(maxRequests - count, 0);
      res.setHeader('X-RateLimit-Limit', maxRequests);
      res.setHeader('X-RateLimit-Remaining', remaining);

      if (count > maxRequests) {
        const ttl = await redis.ttl(key);
        res.setHeader('Retry-After', ttl > 0 ? ttl : windowSeconds);
        return res.status(429).json({
          error: 'Too many requests. Please slow down and try again shortly.',
          retryAfterSeconds: ttl > 0 ? ttl : windowSeconds,
        });
      }

      return next();
    } catch (err) {
      // Fail-open if Redis has a momentary hiccup so users aren't locked out
      console.error('Rate limiter Redis error:', err);
      return next();
    }
  };
}

module.exports = { rateLimit };