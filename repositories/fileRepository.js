const { getDb } = require('../config/db');

const PUBLIC_COLUMNS =
  'id, owner_id, original_name, mime_type, extension, size_bytes, description, created_at, updated_at';

function escapeLikePattern(term) {
  return term.replace(/[\\%_]/g, '\\$&');
}

function buildSearchQuery({ ownerId, query, extension, mimeType, limit, offset }) {
  const conditions = [];
  const params = [];

  if (ownerId !== null && ownerId !== undefined) {
    conditions.push('owner_id = ?');
    params.push(ownerId);
  }
  if (query) {
    const pattern = `%${escapeLikePattern(query)}%`;
    conditions.push("(original_name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')");
    params.push(pattern, pattern);
  }
  if (extension) {
    conditions.push('extension = ?');
    params.push(extension);
  }
  if (mimeType) {
    conditions.push('mime_type = ?');
    params.push(mimeType);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const sql = `SELECT ${PUBLIC_COLUMNS} FROM files ${whereClause} ORDER BY id DESC LIMIT ? OFFSET ?`;
  params.push(limit, offset);

  return { sql, params };
}

function findById(id) {
  return getDb()
    .prepare(`SELECT ${PUBLIC_COLUMNS}, stored_name FROM files WHERE id = ?`)
    .get(id);
}

function createFile({
  ownerId,
  originalName,
  storedName,
  mimeType,
  extension,
  sizeBytes,
  description,
}) {
  const result = getDb()
    .prepare(
      `INSERT INTO files (owner_id, original_name, stored_name, mime_type, extension, size_bytes, description)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(ownerId, originalName, storedName, mimeType, extension, sizeBytes, description);
  return findById(Number(result.lastInsertRowid));
}

function listByOwner(ownerId) {
  return getDb()
    .prepare(`SELECT ${PUBLIC_COLUMNS} FROM files WHERE owner_id = ? ORDER BY id DESC`)
    .all(ownerId);
}

function listAll() {
  return getDb()
    .prepare(`SELECT ${PUBLIC_COLUMNS} FROM files ORDER BY id DESC`)
    .all();
}

function searchFiles(filters) {
  const { sql, params } = buildSearchQuery(filters);
  return getDb().prepare(sql).all(...params);
}

function updateMetadata(id, { originalName, description }) {
  getDb()
    .prepare(
      `UPDATE files
       SET original_name = ?, description = ?, updated_at = datetime('now')
       WHERE id = ?`
    )
    .run(originalName, description, id);
  return findById(id);
}

function deleteById(id) {
  return getDb().prepare('DELETE FROM files WHERE id = ?').run(id);
}

module.exports = {
  createFile,
  findById,
  listByOwner,
  listAll,
  searchFiles,
  updateMetadata,
  deleteById,
};
