const env = require('./config/env');
const { initDb, closeDb } = require('./config/db');
const authService = require('./services/authService');
const createApp = require('./app');

function registerShutdown(server) {
  const shutdown = () => {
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
  const app = createApp();
  const server = app.listen(env.port, () => {
    console.log(`Server listening on port ${env.port} (${env.nodeEnv})`);
  });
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
