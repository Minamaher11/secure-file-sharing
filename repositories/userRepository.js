const { getDb } = require('../config/db');

function findByEmail(email) {
  return getDb()
    .prepare('SELECT id, email, password_hash, role, created_at FROM users WHERE email = ?')
    .get(email);
}

function findById(id) {
  return getDb()
    .prepare('SELECT id, email, role, created_at FROM users WHERE id = ?')
    .get(id);
}

function createUser({ email, passwordHash, role }) {
  const result = getDb()
    .prepare('INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)')
    .run(email, passwordHash, role);
  return {
    id: Number(result.lastInsertRowid),
    email,
    role,
  };
}

function listUsers() {
  return getDb()
    .prepare('SELECT id, email, role, created_at FROM users ORDER BY id ASC')
    .all();
}

module.exports = {
  findByEmail,
  findById,
  createUser,
  listUsers,
};
