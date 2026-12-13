const fs = require('node:fs');
const path = require('node:path');
const env = require('../config/env');
const { deleteFileSafely } = require('../utils/fileSafety');
const sessionRepository = require('../repositories/sessionRepository');
const mfaRepository = require('../repositories/mfaRepository');
const fileRepository = require('../repositories/fileRepository');
const securityLogRepository = require('../repositories/securityLogRepository');

const ORPHAN_GRACE_MS = 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const STORED_NAME_REGEX = /^[a-f0-9]{32}\.[a-z0-9]{2,5}$/;
let cleanupTimer = null;

function formatSqliteUtc(timestampMs) {
  return new Date(timestampMs).toISOString().replace('T', ' ').slice(0, 19);
}

async function listUploadEntries(uploadDir) {
  try {
    return await fs.promises.readdir(uploadDir);
  } catch (err) {
    if (err.code === 'ENOENT') {
      return [];
    }
    throw err;
  }
}

async function isStaleOrphan(uploadDir, fileName, graceCutoffMs) {
  const fullPath = path.join(path.resolve(uploadDir), fileName);
  const stats = await fs.promises.stat(fullPath);
  return stats.isFile() && stats.mtimeMs < graceCutoffMs;
}

async function removeOrphanedUploads(uploadDir = env.uploadDir, graceMs = ORPHAN_GRACE_MS) {
  const diskFiles = await listUploadEntries(uploadDir);
  if (diskFiles.length === 0) {
    return 0;
  }

  const tracked = new Set(fileRepository.listStoredNames());
  const graceCutoffMs = Date.now() - graceMs;
  let removed = 0;

  for (const name of diskFiles) {
    if (tracked.has(name) || !STORED_NAME_REGEX.test(name)) {
      continue;
    }
    if (await isStaleOrphan(uploadDir, name, graceCutoffMs)) {
      await deleteFileSafely(uploadDir, name);
      removed += 1;
    }
  }

  return removed;
}

/**
 * Purges expired sessions, expired MFA challenges, stale logs, and orphaned uploads.
 */
async function runCleanup({ orphanGraceMs = ORPHAN_GRACE_MS } = {}) {
  const now = Date.now();
  const logCutoffUtc = formatSqliteUtc(now - env.logRetentionDays * DAY_MS);

  sessionRepository.deleteExpiredSessions(now);
  mfaRepository.deleteExpiredChallenges(now);
  securityLogRepository.deleteLogsOlderThan(logCutoffUtc);
  const removedOrphans = await removeOrphanedUploads(env.uploadDir, orphanGraceMs);

  return { removedOrphans };
}

function startCleanupSchedule(intervalMs = env.cleanupIntervalMs) {
  if (cleanupTimer) {
    return;
  }
  const safeRun = () => {
    runCleanup().catch((err) => {
      console.error('[CLEANUP_ERROR]', err && err.message ? err.message : err);
    });
  };
  safeRun();
  cleanupTimer = setInterval(safeRun, intervalMs);
  cleanupTimer.unref();
}

function stopCleanupSchedule() {
  if (!cleanupTimer) {
    return;
  }
  clearInterval(cleanupTimer);
  cleanupTimer = null;
}

module.exports = {
  runCleanup,
  removeOrphanedUploads,
  startCleanupSchedule,
  stopCleanupSchedule,
};
