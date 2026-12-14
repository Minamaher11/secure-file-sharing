const fs = require('node:fs');
const path = require('node:path');
const AppError = require('./AppError');
const { generateToken } = require('./crypto');

const ALLOWED_MIME_BY_EXT = Object.freeze({
  '.txt': Object.freeze(['text/plain']),
  '.csv': Object.freeze(['text/csv']),
  '.json': Object.freeze(['application/json']),
  '.pdf': Object.freeze(['application/pdf']),
  '.png': Object.freeze(['image/png']),
  '.jpg': Object.freeze(['image/jpeg']),
  '.jpeg': Object.freeze(['image/jpeg']),
  '.docx': Object.freeze([
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  ]),
  '.xlsx': Object.freeze([
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ]),
  '.pptx': Object.freeze([
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  ]),
  '.webp': Object.freeze(['image/webp']),
  '.gif': Object.freeze(['image/gif']),
  '.mp3': Object.freeze(['audio/mpeg']),
  '.wav': Object.freeze(['audio/wav', 'audio/x-wav', 'audio/wave']),
  '.mp4': Object.freeze(['video/mp4']),
});

const MAX_FILENAME_LENGTH = 150;
const CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]/;
const STORED_NAME_REGEX = /^[a-f0-9]{32}\.[a-z0-9]{2,5}$/;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
const PDF_MAGIC = Buffer.from('%PDF-');
const ZIP_LOCAL_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const OOXML_CONTENT_TYPES = Buffer.from('[Content_Types].xml');
const RIFF_MAGIC = Buffer.from('RIFF');
const WEBP_MAGIC = Buffer.from('WEBP');
const WAVE_MAGIC = Buffer.from('WAVE');
const GIF87A_MAGIC = Buffer.from('GIF87a');
const GIF89A_MAGIC = Buffer.from('GIF89a');
const ID3_MAGIC = Buffer.from('ID3');
const FTYP_MAGIC = Buffer.from('ftyp');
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
  const allowedMimes = ALLOWED_MIME_BY_EXT[ext];
  if (!mimeType || !allowedMimes || !allowedMimes.includes(mimeType)) {
    throw new AppError('File MIME type does not match extension', 400, 'INVALID_FILE_TYPE');
  }
  return mimeType;
}

function hasMagicAt(buf, magic, offset = 0) {
  return (
    buf.length >= offset + magic.length &&
    buf.subarray(offset, offset + magic.length).equals(magic)
  );
}

function hasPdfSignature(buf) {
  return hasMagicAt(buf, PDF_MAGIC);
}

function hasPngSignature(buf) {
  return hasMagicAt(buf, PNG_MAGIC);
}

function hasJpegSignature(buf) {
  return hasMagicAt(buf, JPEG_MAGIC);
}

function hasOoxmlSignature(buf, requiredEntry) {
  return (
    hasMagicAt(buf, ZIP_LOCAL_MAGIC) &&
    buf.includes(OOXML_CONTENT_TYPES) &&
    buf.includes(requiredEntry)
  );
}

function hasRiffFormatSignature(buf, formatMagic) {
  return buf.length >= 12 && hasMagicAt(buf, RIFF_MAGIC, 0) && hasMagicAt(buf, formatMagic, 8);
}

function hasWebpSignature(buf) {
  return hasRiffFormatSignature(buf, WEBP_MAGIC);
}

function hasWavSignature(buf) {
  return hasRiffFormatSignature(buf, WAVE_MAGIC);
}

function hasGifSignature(buf) {
  return hasMagicAt(buf, GIF87A_MAGIC) || hasMagicAt(buf, GIF89A_MAGIC);
}

function hasMpegLayer3Sync(buf) {
  if (buf.length < 2 || buf[0] !== 0xff) {
    return false;
  }
  const secondByte = buf[1];
  const hasSyncBits = (secondByte & 0xe0) === 0xe0;
  const isValidVersion = (secondByte & 0x18) !== 0x08;
  const isLayer3 = (secondByte & 0x06) === 0x02;
  return hasSyncBits && isValidVersion && isLayer3;
}

function hasMp3Signature(buf) {
  return hasMagicAt(buf, ID3_MAGIC) || hasMpegLayer3Sync(buf);
}

function isPrintableAsciiSlice(buf, start, end) {
  for (let i = start; i < end; i += 1) {
    if (buf[i] < 0x20 || buf[i] > 0x7e) {
      return false;
    }
  }
  return true;
}

function hasMp4Signature(buf) {
  return buf.length >= 12 && hasMagicAt(buf, FTYP_MAGIC, 4) && isPrintableAsciiSlice(buf, 8, 12);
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
  '.docx': (buf) => hasOoxmlSignature(buf, 'word/'),
  '.xlsx': (buf) => hasOoxmlSignature(buf, 'xl/'),
  '.pptx': (buf) => hasOoxmlSignature(buf, 'ppt/'),
  '.webp': hasWebpSignature,
  '.gif': hasGifSignature,
  '.mp3': hasMp3Signature,
  '.wav': hasWavSignature,
  '.mp4': hasMp4Signature,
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
