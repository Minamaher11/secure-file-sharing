const express = require('express');
const asyncHandler = require('../utils/asyncHandler');
const { requireAuth, requireRole } = require('../middlewares/authMiddleware');
const { validateQuery } = require('../middlewares/validateRequest');
const { validateSecurityLogQuery } = require('../utils/validation');
const adminController = require('../controllers/adminController');

const router = express.Router();

router.use(requireAuth, requireRole('ADMIN'));

router.get(
  '/security-logs',
  validateQuery(validateSecurityLogQuery),
  asyncHandler(adminController.listSecurityLogs)
);

module.exports = router;
