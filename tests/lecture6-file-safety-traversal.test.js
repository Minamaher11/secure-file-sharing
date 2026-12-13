const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  registerAndAuthenticate,
} = require('./helpers/testApp');

describe('Lecture 6 - Secure File Handling & Path Safety', () => {
  let ctx;
  let userToken;

  before(async () => {
    ctx = await startTestContext({
      MAX_UPLOAD_BYTES: '1024',
    });
    const auth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'files@example.com',
      password: 'FilesPassword1!',
    });
    userToken = auth.token;
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L6-01: rejects disallowed extensions and extension/MIME mismatches', async () => {
    const exeRes = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'malware.exe',
      mimeType: 'application/octet-stream',
      content: 'MZfakebinary',
    });
    assert.equal(exeRes.status, 400);
    assert.equal(exeRes.body.error.code, 'INVALID_FILE_TYPE');

    const mismatchRes = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'report.pdf',
      mimeType: 'text/plain',
      content: '%PDF-1.7 sample',
    });
    assert.equal(mismatchRes.status, 400);
    assert.equal(mismatchRes.body.error.code, 'INVALID_FILE_TYPE');
  });

  it('TC-L6-02: rejects spoofed file content that fails magic-byte or JSON signature checks', async () => {
    const fakePng = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'spoof.png',
      mimeType: 'image/png',
      content: 'not-a-real-png-header',
    });
    assert.equal(fakePng.status, 400);
    assert.equal(fakePng.body.error.code, 'INVALID_FILE_CONTENT');

    const fakePdf = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'spoof.pdf',
      mimeType: 'application/pdf',
      content: 'plain text disguised as pdf',
    });
    assert.equal(fakePdf.status, 400);
    assert.equal(fakePdf.body.error.code, 'INVALID_FILE_CONTENT');

    const badJsonFile = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'broken.json',
      mimeType: 'application/json',
      content: '{invalid-json',
    });
    assert.equal(badJsonFile.status, 400);
    assert.equal(badJsonFile.body.error.code, 'INVALID_FILE_CONTENT');
  });

  it('TC-L6-03: prevents path traversal, stores random filenames, and sets safe download headers', async () => {
    const { resolveSafeFilePath, buildContentDisposition } = require('../utils/fileSafety');

    assert.throws(() => resolveSafeFilePath(ctx.workspace.uploadDir, '../secret.txt'), {
      code: 'INVALID_FILE_PATH',
    });
    assert.throws(() => resolveSafeFilePath(ctx.workspace.uploadDir, '..\\secret.txt'), {
      code: 'INVALID_FILE_PATH',
    });
    assert.equal(
      buildContentDisposition('bad"; name=evil.txt'),
      'attachment; filename="bad__ name=evil.txt"'
    );

    const validUpload = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'report;v1.txt',
      mimeType: 'text/plain',
      content: 'safe file payload',
    });
    assert.equal(validUpload.status, 201);

    const renameTraversal = await requestJson(ctx.baseUrl, `/files/${validUpload.body.file.id}`, {
      method: 'PATCH',
      token: userToken,
      body: { originalName: '../escape.txt' },
    });
    assert.equal(renameTraversal.status, 400);

    const dbRow = ctx
      .getDb()
      .prepare('SELECT stored_name FROM files WHERE id = ?')
      .get(validUpload.body.file.id);
    assert.match(dbRow.stored_name, /^[a-f0-9]{32}\.txt$/);
    assert.ok(fs.existsSync(path.join(ctx.workspace.uploadDir, dbRow.stored_name)));

    const dlRes = await requestJson(ctx.baseUrl, `/files/${validUpload.body.file.id}/download`, {
      token: userToken,
    });
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.rawText, 'safe file payload');
    assert.equal(dlRes.headers.get('content-disposition'), 'attachment; filename="report_v1.txt"');
    assert.equal(dlRes.headers.get('x-content-type-options'), 'nosniff');
  });

  it('TC-L6-04: rejects empty and oversized uploads without persisting files on disk', async () => {
    const beforeFiles = fs.existsSync(ctx.workspace.uploadDir)
      ? fs.readdirSync(ctx.workspace.uploadDir).length
      : 0;

    const emptyRes = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'empty.txt',
      mimeType: 'text/plain',
      content: '',
    });
    assert.equal(emptyRes.status, 400);
    assert.equal(emptyRes.body.error.code, 'EMPTY_FILE');

    const oversizedRes = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'large.txt',
      mimeType: 'text/plain',
      content: 'A'.repeat(2048),
    });
    assert.equal(oversizedRes.status, 413);
    assert.equal(oversizedRes.body.error.code, 'FILE_TOO_LARGE');

    const afterFiles = fs.existsSync(ctx.workspace.uploadDir)
      ? fs.readdirSync(ctx.workspace.uploadDir).length
      : 0;
    assert.equal(afterFiles, beforeFiles);
  });
});
