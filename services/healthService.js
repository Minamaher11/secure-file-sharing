const AppError = require('../utils/AppError');
const healthRepository = require('../repositories/healthRepository');

/**
 * Checks application and database health status.
 */
function checkHealth() {
  const isHealthy = healthRepository.ping();
  if (!isHealthy) {
    throw new AppError('Database unavailable', 503, 'DB_UNAVAILABLE');
  }
  return { status: 'ok', database: 'connected' };
}

module.exports = {
  checkHealth,
};
