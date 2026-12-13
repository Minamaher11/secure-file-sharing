const fs = require('node:fs');
const path = require('node:path');
const env = require('../config/env');
const AppError = require('../utils/AppError');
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

const DEFAULT_SEARCH_LIMIT = 20;

function toPublicFile(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    originalName: row.original_name,
    mimeType: row.mime_type,
    extension: row.extension,
    sizeBytes: row.size_bytes,
    description: row.description,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function assertCanAccessFile(file, actor) {
  if (!actor || (actor.role !== 'ADMIN' && file.owner_id !== actor.id)) {
    throw new AppError('Insufficient permissions', 403, 'FORBIDDEN');
  }
}

function getAuthorizedFileOrThrow(fileId, actor) {
  const file = fileRepository.findById(fileId);
  if (!file) {
    throw new AppError('File not found', 404, 'FILE_NOT_FOUND');
  }
  assertCanAccessFile(file, actor);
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

/**
 * Validates, stores, and records an uploaded file in metadata storage.
 */
async function uploadFile({ file, description, actor }) {
  const validated = validateUploadedFile(file, env.maxUploadBytes);
  const safeDescription = validateFileDescription(description);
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
      description: safeDescription,
    });
    return toPublicFile(created);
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
  return fileRepository.searchFiles(filters).map(toPublicFile);
}

function getFileMetadata(fileId, actor) {
  return toPublicFile(getAuthorizedFileOrThrow(fileId, actor));
}

async function getFileDownload(fileId, actor) {
  const file = getAuthorizedFileOrThrow(fileId, actor);
  const filePath = resolveSafeFilePath(env.uploadDir, file.stored_name);
  try {
    await fs.promises.access(filePath, fs.constants.R_OK);
  } catch {
    throw new AppError('Stored file not found', 404, 'FILE_NOT_FOUND');
  }
  return {
    filePath,
    originalName: file.original_name,
    mimeType: file.mime_type,
  };
}

function updateFileMetadata(fileId, updates, actor) {
  const existing = getAuthorizedFileOrThrow(fileId, actor);
  const nextName = resolveUpdatedName(existing, updates.originalName);
  const nextDescription =
    updates.description !== undefined
      ? validateFileDescription(updates.description)
      : existing.description;

  const updated = fileRepository.updateMetadata(existing.id, {
    originalName: nextName,
    description: nextDescription,
  });
  return toPublicFile(updated);
}

async function deleteFile(fileId, actor) {
  const existing = getAuthorizedFileOrThrow(fileId, actor);
  fileRepository.deleteById(existing.id);
  await deleteFileSafely(env.uploadDir, existing.stored_name);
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
