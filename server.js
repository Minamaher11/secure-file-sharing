const env = require('./config/env');
const { initDb, closeDb } = require('./config/db');
const authService = require('./services/authService');
const { startCleanupSchedule, stopCleanupSchedule } = require('./services/cleanupService');
const createApp = require('./app');

function applyServerTimeouts(server) {
  server.requestTimeout = env.requestTimeoutMs;
  server.headersTimeout = env.headersTimeoutMs;
  server.keepAliveTimeout = env.keepAliveTimeoutMs;
}

function registerShutdown(server) {
  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    stopCleanupSchedule();
    const forceTimer = setTimeout(() => process.exit(1), 5000);
    forceTimer.unref();

    server.close(() => {
      closeDb();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

async function startServer() {
  initDb();
  await authService.seedInitialAdmin();
  startCleanupSchedule();

  const app = createApp();
  const server = app.listen(env.port, () => {
    console.log(`Server listening on port ${env.port} (${env.nodeEnv})`);
  });
  applyServerTimeouts(server);
  registerShutdown(server);
  return server;
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error('[FATAL]', err && err.stack ? err.stack : err);
    process.exit(1);
  });
}

module.exports = {
  startServer,
};
