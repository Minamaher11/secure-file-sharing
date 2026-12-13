const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function createTempWorkspace() {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sfs-test-'));
  return {
    rootDir,
    dbPath: path.join(rootDir, 'test.db'),
    uploadDir: path.join(rootDir, 'uploads'),
  };
}

function applyTestEnv(workspace, overrides = {}) {
  const defaults = {
    NODE_ENV: 'test',
    DB_PATH: workspace.dbPath,
    UPLOAD_DIR: workspace.uploadDir,
    AUTH_RATE_LIMIT_MAX: '100',
    AUTH_RATE_LIMIT_WINDOW_MS: '60000',
    MAX_UPLOAD_BYTES: String(5 * 1024 * 1024),
    JSON_BODY_LIMIT: '16kb',
    REQUEST_TIMEOUT_MS: '15000',
    FIELD_ENCRYPTION_KEY: 'a'.repeat(64),
  };

  for (const [key, value] of Object.entries({ ...defaults, ...overrides })) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = String(value);
    }
  }
}

function listenOnEphemeralPort(app) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
    server.on('error', reject);
  });
}

function closeHttpServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

async function startTestContext(envOverrides = {}) {
  const workspace = createTempWorkspace();
  applyTestEnv(workspace, envOverrides);

  const { initDb, getDb, closeDb } = require('../../config/db');
  const authService = require('../../services/authService');
  const createApp = require('../../app');

  initDb();
  await authService.seedInitialAdmin();

  const app = createApp();
  const server = await listenOnEphemeralPort(app);
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const close = async () => {
    await closeHttpServer(server);
    closeDb();
    fs.rmSync(workspace.rootDir, { recursive: true, force: true });
  };

  return { baseUrl, server, workspace, getDb, close };
}

async function parseResponseBody(res) {
  const rawText = await res.text();
  try {
    return { body: JSON.parse(rawText), rawText };
  } catch {
    return { body: null, rawText };
  }
}

async function requestJson(baseUrl, urlPath, { method = 'GET', token, body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) {
    reqHeaders.Authorization = `Bearer ${token}`;
  }
  let payload;
  if (body !== undefined) {
    reqHeaders['Content-Type'] = reqHeaders['Content-Type'] || 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }

  const res = await fetch(`${baseUrl}${urlPath}`, { method, headers: reqHeaders, body: payload });
  const parsed = await parseResponseBody(res);
  return { status: res.status, headers: res.headers, ...parsed };
}

async function uploadMultipartFile(
  baseUrl,
  token,
  { filename = 'note.txt', mimeType = 'text/plain', content = 'hello world', description, extraFields = {} } = {}
) {
  const form = new FormData();
  const blob = new Blob([content], { type: mimeType });
  form.append('file', blob, filename);
  if (description !== undefined) {
    form.append('description', description);
  }
  for (const [key, val] of Object.entries(extraFields)) {
    form.append(key, val);
  }

  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(`${baseUrl}/files`, { method: 'POST', headers, body: form });
  const parsed = await parseResponseBody(res);
  return { status: res.status, headers: res.headers, ...parsed };
}

async function loginAndAuthenticate(baseUrl, { email, password }) {
  const loginRes = await requestJson(baseUrl, '/auth/login', {
    method: 'POST',
    body: { email, password },
  });
  const mfaRes = await requestJson(baseUrl, '/auth/mfa/verify', {
    method: 'POST',
    body: { challengeId: loginRes.body.challengeId, code: loginRes.body.devOtp },
  });
  return {
    token: mfaRes.body.token,
    user: mfaRes.body.user,
    challengeId: loginRes.body.challengeId,
    devOtp: loginRes.body.devOtp,
  };
}

async function registerAndAuthenticate(baseUrl, { email, password }) {
  await requestJson(baseUrl, '/auth/register', {
    method: 'POST',
    body: { email, password },
  });
  return loginAndAuthenticate(baseUrl, { email, password });
}

module.exports = {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  loginAndAuthenticate,
  registerAndAuthenticate,
};
