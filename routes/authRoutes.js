const express = require('express');
const env = require('../config/env');
const asyncHandler = require('../utils/asyncHandler');
const { validateBody } = require('../middlewares/validateRequest');
const { requireAuth, requireRole } = require('../middlewares/authMiddleware');
const { createRateLimiter } = require('../middlewares/rateLimitMiddleware');
const {
  validateRegisterInput,
  validateLoginInput,
  validateMfaInput,
} = require('../utils/validation');
const authController = require('../controllers/authController');

const router = express.Router();

const authRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  maxRequests: env.authRateLimitMax,
});

router.post(
  '/register',
  authRateLimiter,
  validateBody(validateRegisterInput),
  asyncHandler(authController.register)
);

router.post(
  '/login',
  authRateLimiter,
  validateBody(validateLoginInput),
  asyncHandler(authController.login)
);

router.post(
  '/mfa/verify',
  authRateLimiter,
  validateBody(validateMfaInput),
  asyncHandler(authController.verifyMfa)
);

router.post('/logout', requireAuth, asyncHandler(authController.logout));
router.get('/me', requireAuth, asyncHandler(authController.getMe));
router.get('/users', requireAuth, requireRole('ADMIN'), asyncHandler(authController.listUsers));

module.exports = router;
