const { getDb } = require('../config/db');

/**
 * Verifies SQLite database connectivity using a minimal parameterized-safe query.
 */
function ping() {
  const row = getDb().prepare('SELECT 1 AS ok').get();
  return Boolean(row && row.ok === 1);
}

module.exports = {
  ping,
};
