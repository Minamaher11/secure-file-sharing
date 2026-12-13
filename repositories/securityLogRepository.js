const { getDb } = require('../config/db');

const LOG_COLUMNS =
  'id, event_type, severity, actor_id, actor_email, ip_address, method, path, status_code, details, created_at';

function buildLogConditions({ eventType, severity }) {
  const conditions = [];
  const params = [];

  if (eventType) {
    conditions.push('event_type = ?');
    params.push(eventType);
  }
  if (severity) {
    conditions.push('severity = ?');
    params.push(severity);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  return { whereClause, params };
}

function insertLog({
  eventType,
  severity,
  actorId,
  actorEmail,
  ipAddress,
  method,
  path,
  statusCode,
  details,
}) {
  const result = getDb()
    .prepare(
      `INSERT INTO security_logs
         (event_type, severity, actor_id, actor_email, ip_address, method, path, status_code, details)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      eventType,
      severity,
      actorId ?? null,
      actorEmail ?? null,
      ipAddress,
      method,
      path,
      statusCode ?? null,
      details
    );
  return Number(result.lastInsertRowid);
}

function listLogs({ eventType, severity, limit, offset }) {
  const { whereClause, params } = buildLogConditions({ eventType, severity });
  const sql = `SELECT ${LOG_COLUMNS} FROM security_logs ${whereClause} ORDER BY id DESC LIMIT ? OFFSET ?`;
  return getDb()
    .prepare(sql)
    .all(...params, limit, offset);
}

function deleteLogsOlderThan(cutoffUtc) {
  return getDb()
    .prepare('DELETE FROM security_logs WHERE created_at < ?')
    .run(cutoffUtc);
}

module.exports = {
  insertLog,
  listLogs,
  deleteLogsOlderThan,
};
