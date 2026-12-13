const AppError = require('../utils/AppError');
const asyncHandler = require('../utils/asyncHandler');
const authService = require('../services/authService');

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
  const { user, tokenHash } = authService.authenticateToken(token);
  req.user = user;
  req.sessionTokenHash = tokenHash;
  next();
});

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      throw new AppError('Insufficient permissions', 403, 'FORBIDDEN');
    }
    next();
  };
}

module.exports = {
  requireAuth,
  requireRole,
};
