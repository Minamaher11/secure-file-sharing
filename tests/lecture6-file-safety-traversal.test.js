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

  it('TC-L6-05: accepts expanded safe document, image, audio, and video allowlist with valid signatures', async () => {
    const buildOoxmlSample = (entry) =>
      Buffer.concat([
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]),
        Buffer.from(`[Content_Types].xml${entry}document.xml`),
      ]);

    const validUploads = [
      {
        filename: 'report.docx',
        mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        content: buildOoxmlSample('word/'),
      },
      {
        filename: 'sheet.xlsx',
        mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        content: buildOoxmlSample('xl/'),
      },
      {
        filename: 'deck.pptx',
        mimeType: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        content: buildOoxmlSample('ppt/'),
      },
      {
        filename: 'photo.webp',
        mimeType: 'image/webp',
        content: Buffer.from('RIFF\x24\x00\x00\x00WEBPVP8 '),
      },
      {
        filename: 'anim.gif',
        mimeType: 'image/gif',
        content: Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;'),
      },
      {
        filename: 'clip-id3.mp3',
        mimeType: 'audio/mpeg',
        content: Buffer.from('ID3\x03\x00\x00\x00\x00\x00\x00'),
      },
      {
        filename: 'clip-sync.mp3',
        mimeType: 'audio/mpeg',
        content: Buffer.from([0xff, 0xfb, 0x90, 0x64, 0x00, 0x00]),
      },
      {
        filename: 'sound.wav',
        mimeType: 'audio/wav',
        content: Buffer.from('RIFF\x24\x00\x00\x00WAVEfmt '),
      },
      {
        filename: 'sound-alt.wav',
        mimeType: 'audio/x-wav',
        content: Buffer.from('RIFF\x24\x00\x00\x00WAVEfmt '),
      },
      {
        filename: 'video.mp4',
        mimeType: 'video/mp4',
        content: Buffer.from([
          0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d,
        ]),
      },
    ];

    for (const sample of validUploads) {
      const res = await uploadMultipartFile(ctx.baseUrl, userToken, sample);
      assert.equal(res.status, 201, `Expected 201 for ${sample.filename}`);
    }
  });

  it('TC-L6-06: rejects spoofed media/office signatures, MIME mismatches, and executable/script types', async () => {
    const spoofedUploads = [
      {
        filename: 'fake.docx',
        mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        content: Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x65, 0x76, 0x69, 0x6c]),
      },
      {
        filename: 'wrong-office.xlsx',
        mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        content: Buffer.concat([
          Buffer.from([0x50, 0x4b, 0x03, 0x04]),
          Buffer.from('[Content_Types].xmlword/document.xml'),
        ]),
      },
      {
        filename: 'fake.webp',
        mimeType: 'image/webp',
        content: Buffer.from('RIFF\x24\x00\x00\x00AVI '),
      },
      {
        filename: 'fake.gif',
        mimeType: 'image/gif',
        content: Buffer.from('GIF99a123456'),
      },
      {
        filename: 'fake.mp3',
        mimeType: 'audio/mpeg',
        content: Buffer.from('not-an-mp3-stream'),
      },
      {
        filename: 'fake.wav',
        mimeType: 'audio/wav',
        content: Buffer.from('RIFF\x24\x00\x00\x00WEBP'),
      },
      {
        filename: 'fake.mp4',
        mimeType: 'video/mp4',
        content: Buffer.from('0000notmp4header'),
      },
    ];

    for (const sample of spoofedUploads) {
      const res = await uploadMultipartFile(ctx.baseUrl, userToken, sample);
      assert.equal(res.status, 400, `Expected 400 for ${sample.filename}`);
      assert.equal(res.body.error.code, 'INVALID_FILE_CONTENT');
    }

    const mimeMismatch = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'clip.mp4',
      mimeType: 'audio/mpeg',
      content: Buffer.from([
        0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d,
      ]),
    });
    assert.equal(mimeMismatch.status, 400);
    assert.equal(mimeMismatch.body.error.code, 'INVALID_FILE_TYPE');

    const blockedScripts = [
      { filename: 'xss.html', mimeType: 'text/html', content: '<script>alert(1)</script>' },
      { filename: 'payload.js', mimeType: 'application/javascript', content: 'alert(1);' },
      { filename: 'vector.svg', mimeType: 'image/svg+xml', content: '<svg onload="alert(1)"/>' },
      { filename: 'run.sh', mimeType: 'application/x-sh', content: '#!/bin/sh\nid' },
    ];

    for (const sample of blockedScripts) {
      const res = await uploadMultipartFile(ctx.baseUrl, userToken, sample);
      assert.equal(res.status, 400, `Expected 400 for blocked ${sample.filename}`);
      assert.equal(res.body.error.code, 'INVALID_FILE_TYPE');
    }
  });
});
