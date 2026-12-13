const path = require('node:path');
const express = require('express');
const env = require('./config/env');
const healthRoutes = require('./routes/healthRoutes');
const authRoutes = require('./routes/authRoutes');
const fileRoutes = require('./routes/fileRoutes');
const adminRoutes = require('./routes/adminRoutes');
const securityHeaders = require('./middlewares/securityHeaders');
const { createTimeoutMiddleware } = require('./middlewares/timeoutMiddleware');
const { safeParsingMiddleware } = require('./middlewares/safeParsing');
const notFoundHandler = require('./middlewares/notFoundHandler');
const errorHandler = require('./middlewares/errorHandler');

const PUBLIC_DIR = path.join(__dirname, 'public');

/**
 * Builds and configures the Express application instance.
 */
function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.set('query parser', 'simple');

  app.use(securityHeaders);
  app.use(createTimeoutMiddleware(env.requestTimeoutMs));
  app.use(express.json({ limit: env.jsonBodyLimit, strict: true }));
  app.use(safeParsingMiddleware);
  app.use(express.static(PUBLIC_DIR, { dotfiles: 'deny', index: 'index.html' }));

  app.use('/health', healthRoutes);
  app.use('/auth', authRoutes);
  app.use('/files', fileRoutes);
  app.use('/admin', adminRoutes);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}

module.exports = createApp;
