const express = require('express');
const healthRoutes = require('./routes/healthRoutes');
const authRoutes = require('./routes/authRoutes');
const fileRoutes = require('./routes/fileRoutes');
const notFoundHandler = require('./middlewares/notFoundHandler');
const errorHandler = require('./middlewares/errorHandler');

/**
 * Builds and configures the Express application instance.
 */
function createApp() {
  const app = express();

  app.use(express.json());
  app.use('/health', healthRoutes);
  app.use('/auth', authRoutes);
  app.use('/files', fileRoutes);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}

module.exports = createApp;
