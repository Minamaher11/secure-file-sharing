const env = require('../config/env');
const { encryptField, decryptField } = require('../utils/crypto');
const securityLogRepository = require('../repositories/securityLogRepository');

const DEFAULT_LOG_LIMIT = 50;
const LOG_CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;

function sanitizeLogText(value, maxLen = 250) {
  if (value === null || value === undefined) {
    return '';
  }
  return String(value).replace(LOG_CONTROL_CHARS_REGEX, ' ').trim().slice(0, maxLen);
}

function extractRequestContext(req) {
  if (!req) {
    return { ipAddress: 'internal', method: 'SYSTEM', path: '/' };
  }
  const rawIp = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
  const rawPath = req.originalUrl ? req.originalUrl.split('?')[0] : req.path || '/';
  return {
    ipAddress: sanitizeLogText(rawIp, 64) || 'unknown',
    method: sanitizeLogText(req.method || 'UNKNOWN', 16).toUpperCase(),
    path: sanitizeLogText(rawPath, 200) || '/',
  };
}

function buildLogRecord({ eventType, severity = 'INFO', actor, req, context, statusCode, details }) {
  const reqCtx = context || extractRequestContext(req);
  const safeDetails = sanitizeLogText(details, 500);
  const encryptedDetails = safeDetails ? encryptField(safeDetails, env.fieldEncryptionKey) : '';

  return {
    eventType: sanitizeLogText(eventType, 64).toUpperCase(),
    severity,
    actorId: actor && actor.id ? actor.id : null,
    actorEmail: actor && actor.email ? sanitizeLogText(actor.email, 254) : null,
    ipAddress: sanitizeLogText(reqCtx.ipAddress, 64) || 'unknown',
    method: sanitizeLogText(reqCtx.method, 16).toUpperCase() || 'UNKNOWN',
    path: sanitizeLogText(reqCtx.path, 200) || '/',
    statusCode: Number.isInteger(statusCode) ? statusCode : null,
    details: encryptedDetails,
  };
}

/**
 * Records a security audit event without ever crashing the calling request.
 */
function logSecurityEvent(params) {
  try {
    const record = buildLogRecord(params);
    securityLogRepository.insertLog(record);
  } catch (err) {
    console.error('[SECURITY_LOG_ERROR]', err && err.message ? err.message : err);
  }
}

function toPublicLog(row) {
  return {
    id: row.id,
    eventType: row.event_type,
    severity: row.severity,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    ipAddress: row.ip_address,
    method: row.method,
    path: row.path,
    statusCode: row.status_code,
    details: decryptField(row.details, env.fieldEncryptionKey),
    createdAt: row.created_at,
  };
}

function parseLogFilters(rawQuery) {
  const query = rawQuery || {};
  return {
    eventType: query.eventType ? String(query.eventType).trim().toUpperCase() : '',
    severity: query.severity ? String(query.severity).trim().toUpperCase() : '',
    limit: query.limit ? Number(query.limit) : DEFAULT_LOG_LIMIT,
    offset: query.offset ? Number(query.offset) : 0,
  };
}

function listSecurityLogs(rawQuery) {
  const filters = parseLogFilters(rawQuery);
  return securityLogRepository.listLogs(filters).map(toPublicLog);
}

module.exports = {
  extractRequestContext,
  logSecurityEvent,
  listSecurityLogs,
};
