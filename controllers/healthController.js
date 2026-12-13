const healthService = require('../services/healthService');

/**
 * Returns HTTP 200 with service and database health status.
 */
function getHealth(req, res) {
  const result = healthService.checkHealth();
  res.status(200).json(result);
}

module.exports = {
  getHealth,
};
