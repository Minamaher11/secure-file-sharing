const AppError = require('../utils/AppError');
const { logSecurityEvent } = require('../services/securityLogService');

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

function evaluateBucket(buckets, key, now, windowMs, maxRequests) {
  const current = buckets.get(key);
  if (!current || current.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfterSeconds: 0 };
  }
  if (current.count >= maxRequests) {
    const retryAfterSeconds = Math.max(1, Math.ceil((current.resetAt - now) / 1000));
    return { allowed: false, retryAfterSeconds };
  }
  current.count += 1;
  return { allowed: true, retryAfterSeconds: 0 };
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
    const { allowed, retryAfterSeconds } = evaluateBucket(
      buckets,
      key,
      now,
      windowMs,
      maxRequests
    );

    if (!allowed) {
      res.set('Retry-After', String(retryAfterSeconds));
      logSecurityEvent({
        eventType: 'RATE_LIMIT_EXCEEDED',
        severity: 'WARN',
        req,
        statusCode: 429,
        details: `Rate limit exceeded; retryAfter=${retryAfterSeconds}s`,
      });
      return next(
        new AppError('Too many authentication attempts. Please try again later.', 429, 'RATE_LIMITED')
      );
    }

    return next();
  };
}

module.exports = {
  createRateLimiter,
};
