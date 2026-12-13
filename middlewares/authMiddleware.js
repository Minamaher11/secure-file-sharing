const AppError = require('../utils/AppError');
const asyncHandler = require('../utils/asyncHandler');
const authService = require('../services/authService');
const { logSecurityEvent } = require('../services/securityLogService');

function extractBearerToken(req) {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice(7).trim();
  return token || null;
}

const requireAuth = asyncHandler(async (req, res, next) => {
  const token = extractBearerToken(req);
  try {
    const { user, tokenHash } = authService.authenticateToken(token);
    req.user = user;
    req.sessionTokenHash = tokenHash;
    next();
  } catch (err) {
    logSecurityEvent({
      eventType: 'AUTH_UNAUTHORIZED',
      severity: 'WARN',
      req,
      statusCode: 401,
      details: err && err.message ? err.message : 'Authentication failed',
    });
    throw err;
  }
});

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      logSecurityEvent({
        eventType: 'ACCESS_DENIED',
        severity: 'HIGH',
        actor: req.user,
        req,
        statusCode: 403,
        details: `Required role: ${allowedRoles.join(',')}`,
      });
      throw new AppError('Insufficient permissions', 403, 'FORBIDDEN');
    }
    next();
  };
}

module.exports = {
  requireAuth,
  requireRole,
};
