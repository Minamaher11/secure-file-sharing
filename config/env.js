const crypto = require('node:crypto');
const path = require('path');
const dotenv = require('dotenv');

dotenv.config();

const PROJECT_ROOT = path.resolve(__dirname, '..');
const HEX_KEY_REGEX = /^[a-fA-F0-9]{64}$/;
const SIZE_LIMIT_REGEX = /^\d+(b|kb|mb)?$/i;

function parsePort(rawPort) {
  if (!rawPort) {
    return 3000;
  }
  const parsed = Number(rawPort);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`Invalid PORT value: ${rawPort}`);
  }
  return parsed;
}

function parsePositiveInt(rawValue, fallback, name) {
  if (rawValue === undefined || rawValue === '') {
    return fallback;
  }
  const parsed = Number(rawValue);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${name} value: ${rawValue}`);
  }
  return parsed;
}

function parseSizeLimit(rawValue, fallback, name) {
  if (!rawValue) {
    return fallback;
  }
  const trimmed = String(rawValue).trim();
  if (!SIZE_LIMIT_REGEX.test(trimmed)) {
    throw new Error(`Invalid ${name} value: ${rawValue}`);
  }
  return trimmed;
}

function parseEncryptionKey(rawKey, nodeEnv) {
  const trimmed = typeof rawKey === 'string' ? rawKey.trim() : '';
  if (trimmed) {
    if (!HEX_KEY_REGEX.test(trimmed)) {
      throw new Error('FIELD_ENCRYPTION_KEY must be a 64-character hex string');
    }
    return Buffer.from(trimmed, 'hex');
  }
  if (nodeEnv === 'production') {
    throw new Error('FIELD_ENCRYPTION_KEY is required in production');
  }
  return crypto.createHash('sha256').update('css404-dev-field-encryption-key').digest();
}

function resolveProjectPath(rawPath, fallback) {
  const target = rawPath || fallback;
  return path.isAbsolute(target) ? target : path.resolve(PROJECT_ROOT, target);
}

const nodeEnv = process.env.NODE_ENV || 'development';

const env = Object.freeze({
  nodeEnv,
  port: parsePort(process.env.PORT),
  dbPath: resolveProjectPath(process.env.DB_PATH, './data/app.db'),
  uploadDir: resolveProjectPath(process.env.UPLOAD_DIR, './data/uploads'),
  maxUploadBytes: parsePositiveInt(process.env.MAX_UPLOAD_BYTES, 5 * 1024 * 1024, 'MAX_UPLOAD_BYTES'),
  sessionTtlMinutes: parsePositiveInt(process.env.SESSION_TTL_MINUTES, 30, 'SESSION_TTL_MINUTES'),
  mfaTtlMinutes: parsePositiveInt(process.env.MFA_TTL_MINUTES, 5, 'MFA_TTL_MINUTES'),
  authRateLimitWindowMs: parsePositiveInt(
    process.env.AUTH_RATE_LIMIT_WINDOW_MS,
    900000,
    'AUTH_RATE_LIMIT_WINDOW_MS'
  ),
  authRateLimitMax: parsePositiveInt(process.env.AUTH_RATE_LIMIT_MAX, 10, 'AUTH_RATE_LIMIT_MAX'),
  adminEmail: (process.env.ADMIN_EMAIL || '').trim().toLowerCase(),
  adminPassword: process.env.ADMIN_PASSWORD || '',
  fieldEncryptionKey: parseEncryptionKey(process.env.FIELD_ENCRYPTION_KEY, nodeEnv),
  jsonBodyLimit: parseSizeLimit(process.env.JSON_BODY_LIMIT, '16kb', 'JSON_BODY_LIMIT'),
  requestTimeoutMs: parsePositiveInt(process.env.REQUEST_TIMEOUT_MS, 15000, 'REQUEST_TIMEOUT_MS'),
  headersTimeoutMs: parsePositiveInt(process.env.HEADERS_TIMEOUT_MS, 10000, 'HEADERS_TIMEOUT_MS'),
  keepAliveTimeoutMs: parsePositiveInt(
    process.env.KEEP_ALIVE_TIMEOUT_MS,
    5000,
    'KEEP_ALIVE_TIMEOUT_MS'
  ),
  cleanupIntervalMs: parsePositiveInt(
    process.env.CLEANUP_INTERVAL_MS,
    900000,
    'CLEANUP_INTERVAL_MS'
  ),
  logRetentionDays: parsePositiveInt(process.env.LOG_RETENTION_DAYS, 30, 'LOG_RETENTION_DAYS'),
});

module.exports = env;
