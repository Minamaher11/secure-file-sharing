const crypto = require('node:crypto');
const { promisify } = require('node:util');
const AppError = require('./AppError');

const scryptAsync = promisify(crypto.scrypt);
const KEY_LENGTH = 64;
const SALT_BYTES = 16;
const ENC_PREFIX = 'enc:v1:';
const GCM_ALGORITHM = 'aes-256-gcm';
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const GCM_KEY_BYTES = 32;

function safeEqualHex(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') {
    return false;
  }
  const bufA = Buffer.from(hexA, 'hex');
  const bufB = Buffer.from(hexB, 'hex');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Hashes a password with a per-user random salt using scrypt.
 */
async function hashPassword(password) {
  const salt = crypto.randomBytes(SALT_BYTES).toString('hex');
  const derived = await scryptAsync(password, salt, KEY_LENGTH);
  return `${salt}:${derived.toString('hex')}`;
}

/**
 * Verifies a password against a stored "salt:hash" string in constant time.
 */
async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') {
    return false;
  }
  const parts = storedHash.split(':');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return false;
  }
  const [salt, expectedHex] = parts;
  const derived = await scryptAsync(password, salt, KEY_LENGTH);
  return safeEqualHex(derived.toString('hex'), expectedHex);
}

function generateToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashToken(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function assertEncryptionKey(keyBuffer) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== GCM_KEY_BYTES) {
    throw new AppError('Encryption configuration error', 500, 'CRYPTO_CONFIG_ERROR');
  }
}

function parseEncryptedPayload(storedValue) {
  const parts = storedValue.slice(ENC_PREFIX.length).split(':');
  if (parts.length !== 3) {
    throw new AppError('Stored field integrity check failed', 500, 'DECRYPTION_ERROR');
  }
  const iv = Buffer.from(parts[0], 'hex');
  const authTag = Buffer.from(parts[1], 'hex');
  const ciphertext = Buffer.from(parts[2], 'hex');
  if (iv.length !== GCM_IV_BYTES || authTag.length !== GCM_TAG_BYTES) {
    throw new AppError('Stored field integrity check failed', 500, 'DECRYPTION_ERROR');
  }
  return { iv, authTag, ciphertext };
}

/**
 * Encrypts a sensitive string using AES-256-GCM with a random 12-byte IV.
 */
function encryptField(plaintext, keyBuffer) {
  if (plaintext === null || plaintext === undefined || plaintext === '') {
    return '';
  }
  assertEncryptionKey(keyBuffer);
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv(GCM_ALGORITHM, keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts an AES-256-GCM encrypted field value (or returns legacy plaintext safely).
 */
function decryptField(storedValue, keyBuffer) {
  if (!storedValue || typeof storedValue !== 'string') {
    return '';
  }
  if (!storedValue.startsWith(ENC_PREFIX)) {
    return storedValue;
  }
  assertEncryptionKey(keyBuffer);
  const { iv, authTag, ciphertext } = parseEncryptedPayload(storedValue);
  try {
    const decipher = crypto.createDecipheriv(GCM_ALGORITHM, keyBuffer, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new AppError('Stored field integrity check failed', 500, 'DECRYPTION_ERROR');
  }
}

module.exports = {
  hashPassword,
  verifyPassword,
  generateToken,
  generateOtpCode,
  hashToken,
  safeEqualHex,
  encryptField,
  decryptField,
};
