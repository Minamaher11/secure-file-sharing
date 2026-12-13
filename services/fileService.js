const fs = require('node:fs');
const path = require('node:path');
const env = require('../config/env');
const AppError = require('../utils/AppError');
const { encryptField, decryptField } = require('../utils/crypto');
const {
  normalizeExtension,
  normalizeMimeType,
  sanitizeDisplayName,
  validateUploadedFile,
  generateSafeStorageName,
  resolveSafeFilePath,
  writeFileSafely,
  deleteFileSafely,
} = require('../utils/fileSafety');
const { validateFileDescription } = require('../utils/validation');
const fileRepository = require('../repositories/fileRepository');
const { logSecurityEvent } = require('./securityLogService');

const DEFAULT_SEARCH_LIMIT = 20;

function toPublicFile(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    originalName: row.original_name,
    mimeType: row.mime_type,
    extension: row.extension,
    sizeBytes: row.size_bytes,
    description: decryptField(row.description, env.fieldEncryptionKey),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function assertCanAccessFile(file, actor, context) {
  if (!actor || (actor.role !== 'ADMIN' && file.owner_id !== actor.id)) {
    logSecurityEvent({
      eventType: 'ACCESS_DENIED',
      severity: 'HIGH',
      actor,
      context,
      statusCode: 403,
      details: `Unauthorized access attempt to fileId=${file.id}`,
    });
    throw new AppError('Insufficient permissions', 403, 'FORBIDDEN');
  }
}

function getAuthorizedFileOrThrow(fileId, actor, context) {
  const file = fileRepository.findById(fileId);
  if (!file) {
    throw new AppError('File not found', 404, 'FILE_NOT_FOUND');
  }
  assertCanAccessFile(file, actor, context);
  return file;
}

function resolveUpdatedName(existingFile, rawOriginalName) {
  if (rawOriginalName === undefined) {
    return existingFile.original_name;
  }
  const sanitized = sanitizeDisplayName(rawOriginalName);
  if (path.extname(sanitized).toLowerCase() !== existingFile.extension) {
    throw new AppError('File extension cannot be changed during rename', 400, 'VALIDATION_ERROR');
  }
  return sanitized;
}

function parseSearchFilters(rawQuery, actor) {
  const queryText = typeof rawQuery.q === 'string' ? rawQuery.q.trim() : '';
  const extension = rawQuery.extension ? normalizeExtension(rawQuery.extension) : '';
  const mimeType = rawQuery.mimeType ? normalizeMimeType(rawQuery.mimeType) : '';
  const limit = rawQuery.limit ? Number(rawQuery.limit) : DEFAULT_SEARCH_LIMIT;
  const offset = rawQuery.offset ? Number(rawQuery.offset) : 0;

  return {
    ownerId: actor.role === 'ADMIN' ? null : actor.id,
    query: queryText,
    extension,
    mimeType,
    limit,
    offset,
  };
}

function matchesSearchTerm(publicFile, lowerTerm) {
  return (
    publicFile.originalName.toLowerCase().includes(lowerTerm) ||
    publicFile.description.toLowerCase().includes(lowerTerm)
  );
}

/**
 * Validates, stores, and records an uploaded file in metadata storage.
 */
async function uploadFile({ file, description, actor, context }) {
  const validated = validateUploadedFile(file, env.maxUploadBytes);
  const safeDescription = validateFileDescription(description);
  const encryptedDescription = encryptField(safeDescription, env.fieldEncryptionKey);
  const storedName = generateSafeStorageName(validated.extension);

  await writeFileSafely(env.uploadDir, storedName, validated.buffer);
  try {
    const created = fileRepository.createFile({
      ownerId: actor.id,
      originalName: validated.originalName,
      storedName,
      mimeType: validated.mimeType,
      extension: validated.extension,
      sizeBytes: validated.sizeBytes,
      description: encryptedDescription,
    });
    const publicFile = toPublicFile(created);
    logSecurityEvent({
      eventType: 'FILE_UPLOAD',
      severity: 'INFO',
      actor,
      context,
      statusCode: 201,
      details: `fileId=${publicFile.id} ext=${publicFile.extension} size=${publicFile.sizeBytes}`,
    });
    return publicFile;
  } catch (err) {
    await deleteFileSafely(env.uploadDir, storedName);
    throw err;
  }
}

function listFiles(actor) {
  const rows = actor.role === 'ADMIN' ? fileRepository.listAll() : fileRepository.listByOwner(actor.id);
  return rows.map(toPublicFile);
}

function searchFiles(rawQuery, actor) {
  const filters = parseSearchFilters(rawQuery || {}, actor);
  if (!filters.query) {
    return fileRepository.searchFiles(filters).map(toPublicFile);
  }
  const lowerTerm = filters.query.toLowerCase();
  const matched = fileRepository
    .listFiltered(filters)
    .map(toPublicFile)
    .filter((item) => matchesSearchTerm(item, lowerTerm));
  return matched.slice(filters.offset, filters.offset + filters.limit);
}

function getFileMetadata(fileId, actor, context) {
  return toPublicFile(getAuthorizedFileOrThrow(fileId, actor, context));
}

async function getFileDownload(fileId, actor, context) {
  const file = getAuthorizedFileOrThrow(fileId, actor, context);
  const filePath = resolveSafeFilePath(env.uploadDir, file.stored_name);
  try {
    await fs.promises.access(filePath, fs.constants.R_OK);
  } catch {
    throw new AppError('Stored file not found', 404, 'FILE_NOT_FOUND');
  }
  logSecurityEvent({
    eventType: 'FILE_DOWNLOAD',
    severity: 'INFO',
    actor,
    context,
    statusCode: 200,
    details: `fileId=${file.id}`,
  });
  return {
    filePath,
    originalName: file.original_name,
    mimeType: file.mime_type,
  };
}

function updateFileMetadata(fileId, updates, actor, context) {
  const existing = getAuthorizedFileOrThrow(fileId, actor, context);
  const nextName = resolveUpdatedName(existing, updates.originalName);
  const nextDescription =
    updates.description !== undefined
      ? encryptField(validateFileDescription(updates.description), env.fieldEncryptionKey)
      : existing.description;

  const updated = fileRepository.updateMetadata(existing.id, {
    originalName: nextName,
    description: nextDescription,
  });
  logSecurityEvent({
    eventType: 'FILE_UPDATE',
    severity: 'INFO',
    actor,
    context,
    statusCode: 200,
    details: `fileId=${existing.id}`,
  });
  return toPublicFile(updated);
}

async function deleteFile(fileId, actor, context) {
  const existing = getAuthorizedFileOrThrow(fileId, actor, context);
  fileRepository.deleteById(existing.id);
  await deleteFileSafely(env.uploadDir, existing.stored_name);
  logSecurityEvent({
    eventType: 'FILE_DELETE',
    severity: 'INFO',
    actor,
    context,
    statusCode: 200,
    details: `fileId=${existing.id}`,
  });
}

module.exports = {
  uploadFile,
  listFiles,
  searchFiles,
  getFileMetadata,
  getFileDownload,
  updateFileMetadata,
  deleteFile,
};
