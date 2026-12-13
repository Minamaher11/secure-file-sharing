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

function resolveDbPath(rawPath) {
  const target = rawPath || './data/app.db';
  return path.isAbsolute(target) ? target : path.resolve(PROJECT_ROOT, target);
}

const env = Object.freeze({
  nodeEnv: process.env.NODE_ENV || 'development',
  port: parsePort(process.env.PORT),
  dbPath: resolveDbPath(process.env.DB_PATH),
});

module.exports = env;
