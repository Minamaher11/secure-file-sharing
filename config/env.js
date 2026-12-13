const path = require('path');
const dotenv = require('dotenv');

dotenv.config();

const PROJECT_ROOT = path.resolve(__dirname, '..');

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

function resolveProjectPath(rawPath, fallback) {
  const target = rawPath || fallback;
  return path.isAbsolute(target) ? target : path.resolve(PROJECT_ROOT, target);
}

const env = Object.freeze({
  nodeEnv: process.env.NODE_ENV || 'development',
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
});

module.exports = env;
