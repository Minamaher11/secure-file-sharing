const express = require('express');
const asyncHandler = require('../utils/asyncHandler');
const { requireAuth } = require('../middlewares/authMiddleware');
const { safeParsingMiddleware } = require('../middlewares/safeParsing');
const { uploadSingleFile } = require('../middlewares/uploadMiddleware');
const {
  validateBody,
  validateParams,
  validateQuery,
} = require('../middlewares/validateRequest');
const {
  validateFileIdParam,
  validateUpdateFileInput,
  validateFileSearchQuery,
} = require('../utils/validation');
const fileController = require('../controllers/fileController');

const router = express.Router();

router.use(requireAuth);

router.post('/', uploadSingleFile, safeParsingMiddleware, asyncHandler(fileController.upload));
router.get('/', asyncHandler(fileController.list));
router.get('/search', validateQuery(validateFileSearchQuery), asyncHandler(fileController.search));
router.get('/:id', validateParams(validateFileIdParam), asyncHandler(fileController.getById));
router.get(
  '/:id/download',
  validateParams(validateFileIdParam),
  asyncHandler(fileController.download)
);
router.patch(
  '/:id',
  validateParams(validateFileIdParam),
  validateBody(validateUpdateFileInput),
  asyncHandler(fileController.update)
);
router.delete('/:id', validateParams(validateFileIdParam), asyncHandler(fileController.remove));

module.exports = router;
