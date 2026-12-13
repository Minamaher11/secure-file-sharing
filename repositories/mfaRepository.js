const { getDb } = require('../config/db');

function createChallenge({ id, userId, codeHash, expiresAt }) {
  getDb()
    .prepare('INSERT INTO mfa_challenges (id, user_id, code_hash, expires_at) VALUES (?, ?, ?, ?)')
    .run(id, userId, codeHash, expiresAt);
}

function findById(id) {
  return getDb()
    .prepare(
      'SELECT id, user_id, code_hash, attempts, expires_at, used_at FROM mfa_challenges WHERE id = ?'
    )
    .get(id);
}

function incrementAttempts(id) {
  getDb()
    .prepare('UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?')
    .run(id);
}

function markUsed(id, usedAt) {
  getDb()
    .prepare('UPDATE mfa_challenges SET used_at = ? WHERE id = ?')
    .run(usedAt, id);
}

function deleteExpiredChallenges(now) {
  return getDb()
    .prepare('DELETE FROM mfa_challenges WHERE expires_at <= ? OR used_at IS NOT NULL')
    .run(now);
}

module.exports = {
  createChallenge,
  findById,
  incrementAttempts,
  markUsed,
  deleteExpiredChallenges,
};
