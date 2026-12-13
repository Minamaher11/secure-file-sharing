const fs = require('node:fs');
const path = require('node:path');
const AppError = require('./AppError');
const { generateToken } = require('./crypto');

const ALLOWED_MIME_BY_EXT = Object.freeze({
  '.txt': 'text/plain',
  '.csv': 'text/csv',
  '.json': 'application/json',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
});

const MAX_FILENAME_LENGTH = 150;
const CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]/;
const STORED_NAME_REGEX = /^[a-f0-9]{32}\.[a-z0-9]{2,5}$/;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
const PDF_MAGIC = Buffer.from('%PDF-');
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

function normalizeMimeType(rawMime) {
  if (typeof rawMime !== 'string') {
    return '';
  }
  return rawMime.split(';')[0].trim().toLowerCase();
}

function normalizeExtension(rawExt) {
  if (typeof rawExt !== 'string') {
    return '';
  }
  const cleaned = rawExt.trim().toLowerCase();
  if (!cleaned) {
    return '';
  }
  return cleaned.startsWith('.') ? cleaned : `.${cleaned}`;
}

function isAllowedExtension(ext) {
  return Object.prototype.hasOwnProperty.call(ALLOWED_MIME_BY_EXT, ext);
}

/**
 * Validates and sanitizes a user-supplied display filename without path segments.
 */
function sanitizeDisplayName(rawName) {
  const trimmed = typeof rawName === 'string' ? rawName.trim() : '';
  const hasUnsafePathChars =
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('..') ||
    CONTROL_CHARS_REGEX.test(trimmed);

  if (!trimmed || trimmed.length > MAX_FILENAME_LENGTH || hasUnsafePathChars || path.basename(trimmed) !== trimmed) {
    throw new AppError('Invalid file name', 400, 'VALIDATION_ERROR');
  }
  return trimmed;
}

function extractValidatedExtension(fileName) {
  const ext = path.extname(fileName).toLowerCase();
  if (!isAllowedExtension(ext)) {
    throw new AppError('Unsupported file extension', 400, 'INVALID_FILE_TYPE');
  }
  return ext;
}

function assertMatchingMimeType(ext, rawMime) {
  const mimeType = normalizeMimeType(rawMime);
  if (!mimeType || ALLOWED_MIME_BY_EXT[ext] !== mimeType) {
    throw new AppError('File MIME type does not match extension', 400, 'INVALID_FILE_TYPE');
  }
  return mimeType;
}

function hasPdfSignature(buf) {
  return buf.length >= PDF_MAGIC.length && buf.subarray(0, PDF_MAGIC.length).equals(PDF_MAGIC);
}

function hasPngSignature(buf) {
  return buf.length >= PNG_MAGIC.length && buf.subarray(0, PNG_MAGIC.length).equals(PNG_MAGIC);
}

function hasJpegSignature(buf) {
  return buf.length >= JPEG_MAGIC.length && buf.subarray(0, JPEG_MAGIC.length).equals(JPEG_MAGIC);
}

function isSafeTextBuffer(buf) {
  if (buf.includes(0)) {
    return false;
  }
  try {
    utf8Decoder.decode(buf);
    return true;
  } catch {
    return false;
  }
}

function isValidJsonBuffer(buf) {
  if (!isSafeTextBuffer(buf)) {
    return false;
  }
  try {
    JSON.parse(buf.toString('utf8'));
    return true;
  } catch {
    return false;
  }
}

const CONTENT_VALIDATORS = Object.freeze({
  '.pdf': hasPdfSignature,
  '.png': hasPngSignature,
  '.jpg': hasJpegSignature,
  '.jpeg': hasJpegSignature,
  '.txt': isSafeTextBuffer,
  '.csv': isSafeTextBuffer,
  '.json': isValidJsonBuffer,
});

function assertValidContentSignature(ext, buf) {
  const validator = CONTENT_VALIDATORS[ext];
  if (!validator || !validator(buf)) {
    throw new AppError('File content does not match declared file type', 400, 'INVALID_FILE_CONTENT');
  }
}

function assertValidFileBuffer(file, maxBytes) {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    throw new AppError('File upload is required', 400, 'VALIDATION_ERROR');
  }
  if (file.size <= 0) {
    throw new AppError('Uploaded file cannot be empty', 400, 'EMPTY_FILE');
  }
  if (file.size > maxBytes) {
    throw new AppError('Uploaded file exceeds maximum allowed size', 413, 'FILE_TOO_LARGE');
  }
}

/**
 * Validates size, name, extension, MIME type, and content signature for an uploaded file.
 */
function validateUploadedFile(file, maxBytes) {
  assertValidFileBuffer(file, maxBytes);

  const originalName = sanitizeDisplayName(file.originalname);
  const extension = extractValidatedExtension(originalName);
  const mimeType = assertMatchingMimeType(extension, file.mimetype);
  assertValidContentSignature(extension, file.buffer);

  return {
    originalName,
    extension,
    mimeType,
    sizeBytes: file.size,
    buffer: file.buffer,
  };
}

function generateSafeStorageName(extension) {
  if (!isAllowedExtension(extension)) {
    throw new AppError('Unsupported file extension', 400, 'INVALID_FILE_TYPE');
  }
  return `${generateToken(16)}${extension}`;
}

/**
 * Resolves a random stored filename strictly inside the configured upload root.
 */
function resolveSafeFilePath(uploadDir, storedName) {
  if (typeof storedName !== 'string' || !STORED_NAME_REGEX.test(storedName)) {
    throw new AppError('Invalid file path', 400, 'INVALID_FILE_PATH');
  }
  const baseDir = path.resolve(uploadDir);
  const targetPath = path.resolve(baseDir, storedName);
  if (!targetPath.startsWith(`${baseDir}${path.sep}`)) {
    throw new AppError('Invalid file path', 400, 'INVALID_FILE_PATH');
  }
  return targetPath;
}

async function writeFileSafely(uploadDir, storedName, buffer) {
  await fs.promises.mkdir(path.resolve(uploadDir), { recursive: true });
  const targetPath = resolveSafeFilePath(uploadDir, storedName);
  await fs.promises.writeFile(targetPath, buffer, { flag: 'wx' });
  return targetPath;
}

async function deleteFileSafely(uploadDir, storedName) {
  const targetPath = resolveSafeFilePath(uploadDir, storedName);
  try {
    await fs.promises.unlink(targetPath);
  } catch (err) {
    if (err.code !== 'ENOENT') {
      throw err;
    }
  }
}

function buildContentDisposition(originalName) {
  const safeName = originalName.replace(/["\\;\r\n]|[^\x20-\x7E]/g, '_');
  return `attachment; filename="${safeName}"`;
}

module.exports = {
  ALLOWED_MIME_BY_EXT,
  normalizeMimeType,
  normalizeExtension,
  isAllowedExtension,
  sanitizeDisplayName,
  validateUploadedFile,
  generateSafeStorageName,
  resolveSafeFilePath,
  writeFileSafely,
  deleteFileSafely,
  buildContentDisposition,
};
