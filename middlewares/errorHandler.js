const AppError = require('../utils/AppError');

function isMalformedJsonError(err) {
  return err instanceof SyntaxError && err.status === 400 && 'body' in err;
}

function isPayloadTooLargeError(err) {
  return Boolean(err && (err.type === 'entity.too.large' || err.status === 413));
}

function normalizeError(err) {
  if (err instanceof AppError) {
    return {
      statusCode: err.statusCode,
      code: err.code,
      message: err.message,
      isOperational: true,
    };
  }

  if (isPayloadTooLargeError(err)) {
    return {
      statusCode: 413,
      code: 'PAYLOAD_TOO_LARGE',
      message: 'Request payload exceeds maximum allowed size',
      isOperational: true,
    };
  }

  if (isMalformedJsonError(err)) {
    return {
      statusCode: 400,
      code: 'INVALID_JSON',
      message: 'Malformed JSON payload',
      isOperational: true,
    };
  }

  return {
    statusCode: 500,
    code: 'INTERNAL_ERROR',
    message: 'Internal server error',
    isOperational: false,
  };
}

function logUnexpectedError(err) {
  console.error('[ERROR]', err && err.stack ? err.stack : err);
}

/**
 * Centralized Express error handler. Never leaks stack traces or internal details.
 */
function errorHandler(err, req, res, next) {
  const { statusCode, code, message, isOperational } = normalizeError(err);

  if (!isOperational) {
    logUnexpectedError(err);
  }

  if (res.headersSent) {
    return next(err);
  }

  res.status(statusCode).json({ error: { code, message } });
}

module.exports = errorHandler;
