const AppError = require('../utils/AppError');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_OBJECT_DEPTH = 5;

function hasForbiddenKey(obj) {
  return Object.getOwnPropertyNames(obj).some((key) => FORBIDDEN_KEYS.has(key));
}

function assertSafeValue(value, depth = 0) {
  if (depth > MAX_OBJECT_DEPTH) {
    throw new AppError('Request payload nesting depth exceeded', 400, 'INVALID_PAYLOAD');
  }
  if (!value || typeof value !== 'object') {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertSafeValue(item, depth + 1);
    }
    return;
  }
  if (hasForbiddenKey(value)) {
    throw new AppError('Forbidden property name in request payload', 400, 'INVALID_PAYLOAD');
  }
  for (const key of Object.keys(value)) {
    assertSafeValue(value[key], depth + 1);
  }
}

/**
 * Rejects prototype-pollution keys and excessively nested request bodies or queries.
 */
function safeParsingMiddleware(req, res, next) {
  assertSafeValue(req.body);
  assertSafeValue(req.query);
  next();
}

module.exports = {
  assertSafeValue,
  safeParsingMiddleware,
};
