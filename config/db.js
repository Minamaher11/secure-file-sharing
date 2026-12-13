const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const env = require('./env');
const { initializeSchema } = require('./schema');

let dbInstance = null;

function ensureDbDirectory(dbPath) {
  const dir = path.dirname(dbPath);
  fs.mkdirSync(dir, { recursive: true });
}

/**
 * Initializes the singleton SQLite database connection.
 */
function initDb() {
  if (dbInstance) {
    return dbInstance;
  }
  ensureDbDirectory(env.dbPath);
  const db = new DatabaseSync(env.dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  initializeSchema(db);
  dbInstance = db;
  return dbInstance;
}

function getDb() {
  return dbInstance || initDb();
}

function closeDb() {
  if (!dbInstance) {
    return;
  }
  dbInstance.close();
  dbInstance = null;
}

module.exports = {
  initDb,
  getDb,
  closeDb,
};
