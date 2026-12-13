const AppError = require('../utils/AppError');

/**
 * Forwards unmatched requests to the centralized error handler as 404.
 */
function notFoundHandler(req, res, next) {
  next(new AppError('Route not found', 404, 'NOT_FOUND'));
}

module.exports = notFoundHandler;
