const AppError = require('../utils/AppError');

function getClientKey(req) {
  return req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
}

function pruneExpiredBuckets(buckets, now) {
  if (buckets.size <= 1000) {
    return;
  }
  for (const [key, bucket] of buckets.entries()) {
    if (bucket.resetAt <= now) {
      buckets.delete(key);
    }
  }
}

/**
 * In-memory fixed-window rate limiter for authentication endpoints.
 */
function createRateLimiter({ windowMs, maxRequests }) {
  const buckets = new Map();

  return (req, res, next) => {
    const now = Date.now();
    pruneExpiredBuckets(buckets, now);

    const key = getClientKey(req);
    const current = buckets.get(key);

    if (!current || current.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (current.count >= maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((current.resetAt - now) / 1000));
      res.set('Retry-After', String(retryAfterSeconds));
      return next(
        new AppError('Too many authentication attempts. Please try again later.', 429, 'RATE_LIMITED')
      );
    }

    current.count += 1;
    next();
  };
}

module.exports = {
  createRateLimiter,
};
