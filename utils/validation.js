const AppError = require('./AppError');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_REGEX = /^\d{6}$/;

function assertPlainObject(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AppError('Request body must be a JSON object', 400, 'VALIDATION_ERROR');
  }
}

function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

function validateEmail(email) {
  const normalized = normalizeEmail(email);
  if (!normalized || normalized.length > 254 || !EMAIL_REGEX.test(normalized)) {
    throw new AppError('Valid email is required', 400, 'VALIDATION_ERROR');
  }
  return normalized;
}

function validatePasswordPolicy(password) {
  if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
    throw new AppError('Password must be between 10 and 128 characters', 400, 'VALIDATION_ERROR');
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);
  if (!hasUpper || !hasLower || !hasDigit || !hasSpecial) {
    throw new AppError(
      'Password must include uppercase, lowercase, number, and special character',
      400,
      'VALIDATION_ERROR'
    );
  }
  return password;
}

function validateNonEmptyString(value, fieldName) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new AppError(`${fieldName} is required`, 400, 'VALIDATION_ERROR');
  }
  return value.trim();
}

function validateOtpCode(code) {
  if (typeof code !== 'string' || !OTP_REGEX.test(code.trim())) {
    throw new AppError('MFA code must be a 6-digit number', 400, 'VALIDATION_ERROR');
  }
  return code.trim();
}

function validateRegisterInput(body) {
  assertPlainObject(body);
  validateEmail(body.email);
  validatePasswordPolicy(body.password);
}

function validateLoginInput(body) {
  assertPlainObject(body);
  validateEmail(body.email);
  validateNonEmptyString(body.password, 'password');
}

function validateMfaInput(body) {
  assertPlainObject(body);
  validateNonEmptyString(body.challengeId, 'challengeId');
  validateOtpCode(body.code);
}

module.exports = {
  normalizeEmail,
  validateEmail,
  validatePasswordPolicy,
  validateNonEmptyString,
  validateOtpCode,
  validateRegisterInput,
  validateLoginInput,
  validateMfaInput,
};
