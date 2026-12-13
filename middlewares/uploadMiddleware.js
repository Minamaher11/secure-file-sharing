const multer = require('multer');
const env = require('../config/env');
const AppError = require('../utils/AppError');

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: env.maxUploadBytes,
    files: 1,
  },
});

function mapUploadError(err) {
  if (err instanceof AppError) {
    return err;
  }
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return new AppError('Uploaded file exceeds maximum allowed size', 413, 'FILE_TOO_LARGE');
    }
    return new AppError('Invalid file upload request', 400, 'UPLOAD_ERROR');
  }
  return new AppError('Invalid multipart upload payload', 400, 'UPLOAD_ERROR');
}

function uploadSingleFile(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err) {
      return next(mapUploadError(err));
    }
    return next();
  });
}

module.exports = {
  uploadSingleFile,
};
