const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const errorHandler = require('../middlewares/errorHandler');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  registerAndAuthenticate,
} = require('./helpers/testApp');

const PROJECT_ROOT = path.resolve(__dirname, '..');

describe('Lecture 9 - Web Hardening, Headers, DoS Resilience & Cleanup', () => {
  let ctx;
  let userAuth;

  before(async () => {
    ctx = await startTestContext({
      JSON_BODY_LIMIT: '1kb',
      LOG_RETENTION_DAYS: '1',
    });
    userAuth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'hardening@example.com',
      password: 'HardeningPass1!',
    });
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L9-01: sets strict security headers and CSP while hiding X-Powered-By', async () => {
    const pageRes = await requestJson(ctx.baseUrl, '/');
    assert.equal(pageRes.status, 200);
    assert.equal(pageRes.headers.get('x-powered-by'), null);
    assert.equal(pageRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(pageRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(pageRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(pageRes.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(pageRes.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.match(pageRes.headers.get('content-security-policy'), /default-src 'self'/);
    assert.match(pageRes.headers.get('content-security-policy'), /object-src 'none'/);

    const apiRes = await requestJson(ctx.baseUrl, '/auth/me', { token: userAuth.token });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.headers.get('cache-control'), 'no-store');
    assert.equal(apiRes.headers.get('pragma'), 'no-cache');
  });

  it('TC-L9-02: enforces JSON body size limits (413) and prevents client-side XSS sinks', async () => {
    const hugeBody = { email: 'a@b.com', password: 'X'.repeat(2048) };
    const limitRes = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: hugeBody,
    });
    assert.equal(limitRes.status, 413);
    assert.equal(limitRes.body.error.code, 'PAYLOAD_TOO_LARGE');

    const xssPayload = '<script>alert(1)</script>';
    const uploadRes = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'xss-note.txt',
      content: 'benign text',
      description: xssPayload,
    });
    assert.equal(uploadRes.status, 201);
    assert.equal(uploadRes.body.file.description, xssPayload);

    const clientJs = fs.readFileSync(path.join(PROJECT_ROOT, 'public', 'app.js'), 'utf8');
    assert.ok(!clientJs.includes('innerHTML'));
    assert.ok(!clientJs.includes('outerHTML'));
    assert.ok(!clientJs.includes('insertAdjacentHTML'));
    assert.ok(!clientJs.includes('document.write'));
  });

  it('TC-L9-03: enforces per-request timeouts with 408 REQUEST_TIMEOUT', async () => {
    const { createTimeoutMiddleware } = require('../middlewares/timeoutMiddleware');
    const slowApp = express();
    slowApp.use(createTimeoutMiddleware(50));
    slowApp.get('/slow', (req, res) => {
      const t = setTimeout(() => {
        if (!res.headersSent) {
          res.status(200).json({ ok: true });
        }
      }, 200);
      t.unref();
    });
    slowApp.use(errorHandler);

    const server = await new Promise((resolve) => {
      const s = slowApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const { port } = server.address();
      const res = await requestJson(`http://127.0.0.1:${port}`, '/slow');
      assert.equal(res.status, 408);
      assert.equal(res.body.error.code, 'REQUEST_TIMEOUT');
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('TC-L9-04: purges expired sessions, MFA challenges, stale logs, and orphaned uploads safely', async () => {
    const { runCleanup } = require('../services/cleanupService');

    const uploaded = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'keep-me.txt',
      content: 'active tracked file',
    });
    assert.equal(uploaded.status, 201);
    const trackedRow = ctx
      .getDb()
      .prepare('SELECT stored_name FROM files WHERE id = ?')
      .get(uploaded.body.file.id);

    const orphanName = `${'f'.repeat(32)}.txt`;
    const orphanPath = path.join(ctx.workspace.uploadDir, orphanName);
    fs.writeFileSync(orphanPath, 'orphaned upload');
    const oldTime = new Date(Date.now() - 120000);
    fs.utimesSync(orphanPath, oldTime, oldTime);

    const db = ctx.getDb();
    db.prepare(
      'INSERT INTO sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)'
    ).run(userAuth.user.id, 'expired_hash_1', Date.now() - 5000, Date.now() - 10000);
    db.prepare(
      'INSERT INTO mfa_challenges (id, user_id, code_hash, expires_at) VALUES (?, ?, ?, ?)'
    ).run('expired_challenge_1', userAuth.user.id, 'hash_1', Date.now() - 5000);
    db.prepare(
      `INSERT INTO security_logs (event_type, severity, ip_address, method, path, details, created_at)
       VALUES ('OLD_EVENT', 'INFO', '127.0.0.1', 'GET', '/', '', '2020-01-01 00:00:00')`
    ).run();

    const result = await runCleanup({ orphanGraceMs: 1000 });
    assert.equal(result.removedOrphans, 1);
    assert.equal(fs.existsSync(orphanPath), false);
    assert.equal(fs.existsSync(path.join(ctx.workspace.uploadDir, trackedRow.stored_name)), true);

    const expiredSession = db
      .prepare("SELECT id FROM sessions WHERE token_hash = 'expired_hash_1'")
      .get();
    const expiredMfa = db
      .prepare("SELECT id FROM mfa_challenges WHERE id = 'expired_challenge_1'")
      .get();
    const oldLog = db
      .prepare("SELECT id FROM security_logs WHERE event_type = 'OLD_EVENT'")
      .get();

    assert.equal(expiredSession, undefined);
    assert.equal(expiredMfa, undefined);
    assert.equal(oldLog, undefined);
  });

  it('TC-L9-05: serves CSP-safe 3-stage dashboard HTML without inline scripts, styles, or handlers', async () => {
    const html = fs.readFileSync(path.join(PROJECT_ROOT, 'public', 'index.html'), 'utf8');
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'must not contain inline <script>');
    assert.ok(!/<style[\s>]/i.test(html), 'must not contain inline <style>');
    assert.ok(!/\sstyle\s*=/i.test(html), 'must not contain inline style attributes');
    assert.ok(!/\son[a-z]+\s*=/i.test(html), 'must not contain inline event handlers');
    assert.ok(html.includes('id="stageAuth"'));
    assert.ok(html.includes('id="stageMfa"'));
    assert.ok(html.includes('id="stageDashboard"'));
    assert.ok(html.includes('id="backToAuthBtn"'));
    assert.ok(html.includes('id="clearUploadBtn"'));
    assert.match(html, /id="uploadFileInput"[^>]*\bmultiple\b/);
    assertStreamlinedAuthUi(html);
  });
});

function assertStreamlinedAuthUi(html) {
  const clientJs = fs.readFileSync(path.join(PROJECT_ROOT, 'public', 'app.js'), 'utf8');
  assert.ok(!html.includes('id="authStepper"'), 'stepper bar must be removed');
  assert.ok(!html.includes('id="mfaChallengeId"'), 'challenge ID must not be a visible input');
  assert.match(html, /id="regPassword"[^>]*autocomplete="new-password"/);
  assert.match(html, /id="loginPassword"[^>]*autocomplete="current-password"/);
  assert.match(html, /<button type="button"[^>]*data-password-target="regPassword"[^>]*>Show<\/button>/);
  assert.match(html, /<button type="button"[^>]*data-password-target="loginPassword"[^>]*>Show<\/button>/);
  assert.match(clientJs, /challengeId: pendingMfaChallengeId/);
  assert.ok(!clientJs.includes("byId('mfaChallengeId')"));
}
