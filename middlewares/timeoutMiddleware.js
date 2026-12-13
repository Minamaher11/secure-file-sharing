const env = require('../config/env');
const AppError = require('../utils/AppError');
const { logSecurityEvent } = require('../services/securityLogService');

/**
 * Enforces a bounded per-request timeout and cleans up timers on response end.
 */
function createTimeoutMiddleware(timeoutMs = env.requestTimeoutMs) {
  return (req, res, next) => {
    let finished = false;
    const timer = setTimeout(() => {
      if (finished || res.headersSent) {
        return;
      }
      finished = true;
      logSecurityEvent({
        eventType: 'REQUEST_TIMEOUT',
        severity: 'WARN',
        actor: req.user,
        req,
        statusCode: 408,
        details: `Request exceeded ${timeoutMs}ms timeout`,
      });
      next(new AppError('Request timed out', 408, 'REQUEST_TIMEOUT'));
    }, timeoutMs);

    const cleanup = () => {
      finished = true;
      clearTimeout(timer);
    };

    res.on('finish', cleanup);
    res.on('close', cleanup);
    next();
  };
}

module.exports = {
  createTimeoutMiddleware,
};
