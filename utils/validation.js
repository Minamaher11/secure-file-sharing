const AppError = require('./AppError');
const {
  isAllowedExtension,
  normalizeExtension,
  normalizeMimeType,
  sanitizeDisplayName,
} = require('./fileSafety');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_REGEX = /^\d{6}$/;
const POSITIVE_INT_REGEX = /^\d+$/;
const EVENT_TYPE_REGEX = /^[A-Z0-9_]{2,64}$/;
const ALLOWED_LOG_SEVERITIES = new Set(['INFO', 'WARN', 'HIGH']);
const DESCRIPTION_CONTROL_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;
const MAX_DESCRIPTION_LENGTH = 500;
const MAX_SEARCH_TERM_LENGTH = 100;
const REPEATED_CHAR_REGEX = /(.)\1{2,}/i;
const SEQUENTIAL_RUN_LENGTH = 4;
const KEYBOARD_ROWS = Object.freeze(['qwertyuiop', 'asdfghjkl', 'zxcvbnm']);
const COMMON_PASSWORDS = new Set([
  'password1!',
  'password123!',
  'p@ssw0rd1!',
  'p@ssword1!',
  'passw0rd1!',
  'qwerty123!',
  'welcome123!',
  'admin1234!',
  'letmein123!',
  'changeme1!',
  'iloveyou1!',
  'abc123456!',
]);
const COMMON_PASSWORD_BASES = new Set([
  'password',
  'qwerty',
  'letmein',
  'welcome',
  'admin',
  'changeme',
  'iloveyou',
  'football',
  'monkey',
  'dragon',
  'master',
  'shadow',
  'superman',
  'trustno',
  'default',
  'secret',
  'passcode',
]);
const LEET_MAP = Object.freeze({
  '@': 'a',
  4: 'a',
  3: 'e',
  1: 'i',
  '!': 'i',
  0: 'o',
  $: 's',
  5: 's',
  7: 't',
});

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

function normalizePasswordCore(lowerPassword) {
  const trimmedCore = lowerPassword.replace(/^[^a-z@$]+|[\d\W_]+$/g, '');
  return trimmedCore.replace(/[@431!0$57]/g, (ch) => LEET_MAP[ch] || ch);
}

function isCommonPassword(password) {
  const lower = password.toLowerCase();
  return COMMON_PASSWORDS.has(lower) || COMMON_PASSWORD_BASES.has(normalizePasswordCore(lower));
}

function hasRepeatedChars(password) {
  return REPEATED_CHAR_REGEX.test(password);
}

function isAlphanumericStep(prevCode, currCode, step) {
  const isDigitPair = prevCode >= 48 && prevCode <= 57 && currCode >= 48 && currCode <= 57;
  const isLetterPair = prevCode >= 97 && prevCode <= 122 && currCode >= 97 && currCode <= 122;
  return (isDigitPair || isLetterPair) && currCode - prevCode === step;
}

function hasAlphanumericSequence(lowerPassword) {
  let ascRun = 1;
  let descRun = 1;
  for (let i = 1; i < lowerPassword.length; i += 1) {
    const prev = lowerPassword.charCodeAt(i - 1);
    const curr = lowerPassword.charCodeAt(i);
    ascRun = isAlphanumericStep(prev, curr, 1) ? ascRun + 1 : 1;
    descRun = isAlphanumericStep(prev, curr, -1) ? descRun + 1 : 1;
    if (ascRun >= SEQUENTIAL_RUN_LENGTH || descRun >= SEQUENTIAL_RUN_LENGTH) {
      return true;
    }
  }
  return false;
}

function hasKeyboardSequence(lowerPassword) {
  for (let i = 0; i <= lowerPassword.length - SEQUENTIAL_RUN_LENGTH; i += 1) {
    const slice = lowerPassword.slice(i, i + SEQUENTIAL_RUN_LENGTH);
    const reversed = slice.split('').reverse().join('');
    if (KEYBOARD_ROWS.some((row) => row.includes(slice) || row.includes(reversed))) {
      return true;
    }
  }
  return false;
}

function hasSequentialChars(password) {
  const lower = password.toLowerCase();
  return hasAlphanumericSequence(lower) || hasKeyboardSequence(lower);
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
  if (isCommonPassword(password)) {
    throw new AppError('Password is too common; choose a more unique password', 400, 'VALIDATION_ERROR');
  }
  if (hasRepeatedChars(password) || hasSequentialChars(password)) {
    throw new AppError(
      'Password must not contain repeated or sequential character patterns',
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

function validatePositiveIntId(rawId, fieldName = 'id') {
  const str = typeof rawId === 'string' ? rawId.trim() : String(rawId || '');
  if (!POSITIVE_INT_REGEX.test(str)) {
    throw new AppError(`Invalid ${fieldName}`, 400, 'VALIDATION_ERROR');
  }
  const parsed = Number(str);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new AppError(`Invalid ${fieldName}`, 400, 'VALIDATION_ERROR');
  }
  return parsed;
}

function validateFileIdParam(params) {
  validatePositiveIntId(params && params.id, 'file id');
}

function validateFileDescription(value) {
  if (value === undefined || value === null) {
    return '';
  }
  if (typeof value !== 'string') {
    throw new AppError('description must be a string', 400, 'VALIDATION_ERROR');
  }
  const trimmed = value.trim();
  if (trimmed.length > MAX_DESCRIPTION_LENGTH || DESCRIPTION_CONTROL_REGEX.test(trimmed)) {
    throw new AppError(`description must be at most ${MAX_DESCRIPTION_LENGTH} characters`, 400, 'VALIDATION_ERROR');
  }
  return trimmed;
}

function validateUpdateFileInput(body) {
  assertPlainObject(body);
  const hasName = body.originalName !== undefined;
  const hasDescription = body.description !== undefined;
  if (!hasName && !hasDescription) {
    throw new AppError('Provide originalName or description to update', 400, 'VALIDATION_ERROR');
  }
  if (hasName) {
    sanitizeDisplayName(body.originalName);
  }
  if (hasDescription) {
    validateFileDescription(body.description);
  }
}

function parseOptionalQueryInt(rawValue, { min, max, fieldName }) {
  if (rawValue === undefined || rawValue === '') {
    return undefined;
  }
  const str = typeof rawValue === 'string' ? rawValue.trim() : String(rawValue);
  if (!POSITIVE_INT_REGEX.test(str)) {
    throw new AppError(`${fieldName} must be an integer`, 400, 'VALIDATION_ERROR');
  }
  const parsed = Number(str);
  if (!Number.isSafeInteger(parsed) || parsed < min || (max !== undefined && parsed > max)) {
    throw new AppError(`Invalid ${fieldName} range`, 400, 'VALIDATION_ERROR');
  }
  return parsed;
}

function validateSearchTerm(rawQ) {
  if (rawQ === undefined) {
    return;
  }
  if (typeof rawQ !== 'string' || rawQ.trim().length > MAX_SEARCH_TERM_LENGTH) {
    throw new AppError(`q must be at most ${MAX_SEARCH_TERM_LENGTH} characters`, 400, 'VALIDATION_ERROR');
  }
}

function validateExtensionFilter(rawExt) {
  if (rawExt === undefined || rawExt === '') {
    return;
  }
  const ext = normalizeExtension(rawExt);
  if (!isAllowedExtension(ext)) {
    throw new AppError('Unsupported file extension filter', 400, 'VALIDATION_ERROR');
  }
}

function validateMimeFilter(rawMime) {
  if (rawMime === undefined || rawMime === '') {
    return;
  }
  const mime = normalizeMimeType(rawMime);
  if (!mime || mime.length > MAX_SEARCH_TERM_LENGTH) {
    throw new AppError('Invalid mimeType filter', 400, 'VALIDATION_ERROR');
  }
}

function validateFileSearchQuery(query) {
  const safeQuery = query || {};
  validateSearchTerm(safeQuery.q);
  validateExtensionFilter(safeQuery.extension);
  validateMimeFilter(safeQuery.mimeType);
  parseOptionalQueryInt(safeQuery.limit, { min: 1, max: 100, fieldName: 'limit' });
  parseOptionalQueryInt(safeQuery.offset, { min: 0, fieldName: 'offset' });
}

function validateSecurityLogQuery(query) {
  const safeQuery = query || {};
  if (safeQuery.eventType !== undefined && safeQuery.eventType !== '') {
    const normalized = String(safeQuery.eventType).trim().toUpperCase();
    if (!EVENT_TYPE_REGEX.test(normalized)) {
      throw new AppError('Invalid eventType filter', 400, 'VALIDATION_ERROR');
    }
  }
  if (safeQuery.severity !== undefined && safeQuery.severity !== '') {
    const normalized = String(safeQuery.severity).trim().toUpperCase();
    if (!ALLOWED_LOG_SEVERITIES.has(normalized)) {
      throw new AppError('Invalid severity filter', 400, 'VALIDATION_ERROR');
    }
  }
  parseOptionalQueryInt(safeQuery.limit, { min: 1, max: 100, fieldName: 'limit' });
  parseOptionalQueryInt(safeQuery.offset, { min: 0, fieldName: 'offset' });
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
  validatePositiveIntId,
  validateFileIdParam,
  validateFileDescription,
  validateUpdateFileInput,
  validateFileSearchQuery,
  validateSecurityLogQuery,
};
