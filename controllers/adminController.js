const securityLogService = require('../services/securityLogService');

function listSecurityLogs(req, res) {
  const logs = securityLogService.listSecurityLogs(req.query);
  res.status(200).json({ logs });
}

module.exports = {
  listSecurityLogs,
};
