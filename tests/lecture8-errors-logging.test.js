const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const errorHandler = require('../middlewares/errorHandler');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  loginAndAuthenticate,
  registerAndAuthenticate,
} = require('./helpers/testApp');

describe('Lecture 8 - Error Handling & Security Audit Logging', () => {
  let ctx;
  let adminAuth;
  let userAuth;

  before(async () => {
    ctx = await startTestContext({
      ADMIN_EMAIL: 'secadmin@example.com',
      ADMIN_PASSWORD: 'SecAdminPass1!',
    });

    adminAuth = await loginAndAuthenticate(ctx.baseUrl, {
      email: 'secadmin@example.com',
      password: 'SecAdminPass1!',
    });
    userAuth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'audituser@example.com',
      password: 'AuditUserPass1!',
    });
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L8-01: returns sanitized error JSON without leaking stack traces or internal paths', async () => {
    const notFound = await requestJson(ctx.baseUrl, '/non-existent-route');
    assert.equal(notFound.status, 404);
    assert.deepEqual(Object.keys(notFound.body), ['error']);
    assert.equal(notFound.body.error.code, 'NOT_FOUND');

    const crashApp = express();
    crashApp.get('/boom', () => {
      throw new Error('SQLITE_ERROR at /secret/internal/path/db.sqlite');
    });
    crashApp.use(errorHandler);

    const server = await new Promise((resolve) => {
      const s = crashApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const { port } = server.address();
      const crashRes = await requestJson(`http://127.0.0.1:${port}`, '/boom');
      assert.equal(crashRes.status, 500);
      assert.deepEqual(crashRes.body, {
        error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
      });
      assert.ok(!crashRes.rawText.includes('SQLITE_ERROR'));
      assert.ok(!crashRes.rawText.includes('/secret/internal/path'));
      assert.ok(!crashRes.rawText.includes('stack'));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('TC-L8-02: records security audit events and lets ADMIN filter logs by eventType and severity', async () => {
    await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: 'audituser@example.com', password: 'WrongPassword9!' },
    });

    await requestJson(ctx.baseUrl, '/auth/users', { token: userAuth.token });

    const uploaded = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'audit.txt',
      content: 'audited payload',
    });
    await requestJson(ctx.baseUrl, `/files/${uploaded.body.file.id}/download`, {
      token: userAuth.token,
    });

    const highLogs = await requestJson(ctx.baseUrl, '/admin/security-logs?severity=HIGH', {
      token: adminAuth.token,
    });
    assert.equal(highLogs.status, 200);
    assert.ok(highLogs.body.logs.some((log) => log.eventType === 'ACCESS_DENIED'));

    const failedLogins = await requestJson(
      ctx.baseUrl,
      '/admin/security-logs?eventType=AUTH_LOGIN_FAILED',
      { token: adminAuth.token }
    );
    assert.equal(failedLogins.status, 200);
    assert.ok(failedLogins.body.logs.length >= 1);

    const uploadLogs = await requestJson(
      ctx.baseUrl,
      '/admin/security-logs?eventType=FILE_UPLOAD',
      { token: adminAuth.token }
    );
    assert.equal(uploadLogs.status, 200);
    assert.ok(uploadLogs.body.logs.length >= 1);
  });

  it('TC-L8-03: strips control characters and newlines to prevent log injection', async () => {
    const { logSecurityEvent } = require('../services/securityLogService');

    logSecurityEvent({
      eventType: 'AUTH_LOGIN_FAILED',
      severity: 'WARN',
      actor: { id: userAuth.user.id, email: 'attacker@example.com\r\nFAKE_ADMIN' },
      context: { ipAddress: '127.0.0.1\n', method: 'POST', path: '/auth/login\r\n/admin' },
      statusCode: 401,
      details: 'line1\r\nINJECTED_LOG_ENTRY\x00',
    });

    const logsRes = await requestJson(
      ctx.baseUrl,
      '/admin/security-logs?eventType=AUTH_LOGIN_FAILED&limit=5',
      { token: adminAuth.token }
    );
    assert.equal(logsRes.status, 200);
    const latest = logsRes.body.logs[0];
    assert.ok(!/[\r\n\x00]/.test(latest.details));
    assert.ok(!/[\r\n\x00]/.test(latest.path));
    assert.ok(!/[\r\n\x00]/.test(latest.actorEmail));
  });
});
