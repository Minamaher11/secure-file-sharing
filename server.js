const env = require('./config/env');
const { initDb, closeDb } = require('./config/db');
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

function startServer() {
  initDb();
  const app = createApp();
  const server = app.listen(env.port, () => {
    console.log(`Server listening on port ${env.port} (${env.nodeEnv})`);
  });
  registerShutdown(server);
  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = {
  startServer,
};
