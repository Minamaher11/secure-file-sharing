const { getDb } = require('../config/db');

function createSession({ userId, tokenHash, expiresAt, createdAt }) {
  getDb()
    .prepare('INSERT INTO sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .run(userId, tokenHash, expiresAt, createdAt);
}

function findActiveByTokenHash(tokenHash, now) {
  return getDb()
    .prepare(
      `SELECT
         s.id AS sessionId,
         u.id AS userId,
         u.email AS email,
         u.role AS role,
         s.expires_at AS expiresAt
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?`
    )
    .get(tokenHash, now);
}

function revokeByTokenHash(tokenHash, revokedAt) {
  getDb()
    .prepare('UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL')
    .run(revokedAt, tokenHash);
}

function deleteExpiredSessions(now) {
  getDb()
    .prepare('DELETE FROM sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL')
    .run(now);
}

module.exports = {
  createSession,
  findActiveByTokenHash,
  revokeByTokenHash,
  deleteExpiredSessions,
};
