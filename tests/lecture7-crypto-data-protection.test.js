const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  registerAndAuthenticate,
} = require('./helpers/testApp');

const PROJECT_ROOT = path.resolve(__dirname, '..');

describe('Lecture 7 - Cryptography & Sensitive Data Protection', () => {
  let ctx;
  let userAuth;

  before(async () => {
    ctx = await startTestContext();
    userAuth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'crypto@example.com',
      password: 'CryptoPassword1!',
    });
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L7-01: encrypts sensitive descriptions and log details with AES-256-GCM and unique IVs', async () => {
    const secretText = 'Top-secret quarterly financial memo';
    const first = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'doc1.txt',
      content: 'payload 1',
      description: secretText,
    });
    const second = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'doc2.txt',
      content: 'payload 2',
      description: secretText,
    });
    assert.equal(first.status, 201);
    assert.equal(second.status, 201);
    assert.equal(first.body.file.description, secretText);

    const rows = ctx
      .getDb()
      .prepare('SELECT description FROM files WHERE id IN (?, ?) ORDER BY id ASC')
      .all(first.body.file.id, second.body.file.id);
    assert.equal(rows.length, 2);
    assert.ok(rows[0].description.startsWith('enc:v1:'));
    assert.ok(rows[1].description.startsWith('enc:v1:'));
    assert.notEqual(rows[0].description, rows[1].description);
    assert.ok(!rows[0].description.includes(secretText));

    const logRow = ctx
      .getDb()
      .prepare("SELECT details FROM security_logs WHERE event_type = 'FILE_UPLOAD' ORDER BY id DESC LIMIT 1")
      .get();
    assert.ok(logRow.details.startsWith('enc:v1:'));
  });

  it('TC-L7-02: detects tampered AES-256-GCM ciphertext in database storage', async () => {
    const uploaded = await uploadMultipartFile(ctx.baseUrl, userAuth.token, {
      filename: 'tamper.txt',
      content: 'integrity check',
      description: 'unmodified description',
    });
    const fileId = uploaded.body.file.id;

    const row = ctx.getDb().prepare('SELECT description FROM files WHERE id = ?').get(fileId);
    const parts = row.description.split(':');
    const lastChar = parts[4].slice(-1);
    const flippedChar = lastChar === '0' ? '1' : '0';
    parts[4] = `${parts[4].slice(0, -1)}${flippedChar}`;
    ctx.getDb().prepare('UPDATE files SET description = ? WHERE id = ?').run(parts.join(':'), fileId);

    const readRes = await requestJson(ctx.baseUrl, `/files/${fileId}`, { token: userAuth.token });
    assert.equal(readRes.status, 500);
    assert.equal(readRes.body.error.code, 'DECRYPTION_ERROR');
  });

  it('TC-L7-03: stores only hashed session/MFA tokens, hides password hashes, and enforces prod settings', async () => {
    const sessionRow = ctx
      .getDb()
      .prepare('SELECT token_hash FROM sessions ORDER BY id DESC LIMIT 1')
      .get();
    assert.notEqual(sessionRow.token_hash, userAuth.token);
    assert.match(sessionRow.token_hash, /^[a-f0-9]{64}$/);

    const mfaRow = ctx
      .getDb()
      .prepare('SELECT code_hash FROM mfa_challenges WHERE id = ?')
      .get(userAuth.challengeId);
    assert.notEqual(mfaRow.code_hash, userAuth.devOtp);
    assert.match(mfaRow.code_hash, /^[a-f0-9]{64}$/);

    const meRes = await requestJson(ctx.baseUrl, '/auth/me', { token: userAuth.token });
    assert.equal(meRes.status, 200);
    assert.equal(meRes.body.user.password_hash, undefined);
    assert.equal(meRes.body.user.passwordHash, undefined);

    assert.throws(() => {
      execFileSync(process.execPath, ['-e', "require('./config/env')"], {
        cwd: PROJECT_ROOT,
        env: { ...process.env, NODE_ENV: 'production', FIELD_ENCRYPTION_KEY: '' },
        stdio: 'pipe',
      });
    });

    const prodOtpOutput = execFileSync(
      process.execPath,
      [
        '-e',
        `const { initDb, closeDb } = require('./config/db');
         const auth = require('./services/authService');
         (async () => {
           initDb();
           const res = await auth.loginUser({ email: 'crypto@example.com', password: 'CryptoPassword1!' });
           console.log(JSON.stringify({ hasDevOtp: 'devOtp' in res, mfaRequired: res.mfaRequired }));
           closeDb();
         })();`,
      ],
      {
        cwd: PROJECT_ROOT,
        env: {
          ...process.env,
          NODE_ENV: 'production',
          DB_PATH: ctx.workspace.dbPath,
          FIELD_ENCRYPTION_KEY: 'b'.repeat(64),
        },
        encoding: 'utf8',
      }
    );
    const parsed = JSON.parse(prodOtpOutput.trim());
    assert.equal(parsed.mfaRequired, true);
    assert.equal(parsed.hasDevOtp, false);
  });
});
