const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  registerAndAuthenticate,
} = require('./helpers/testApp');

describe('Lecture 3 - Input Validation & Injection Prevention', () => {
  let ctx;
  let userToken;

  before(async () => {
    ctx = await startTestContext();
    const auth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'alice@example.com',
      password: 'ValidPassword1!',
    });
    userToken = auth.token;

    await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'quarterly.txt',
      content: 'safe report content',
      description: 'normal quarterly summary',
    });
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L3-01: neutralizes SQL injection payloads in login and file search', async () => {
    const sqliLogin = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: "' OR 1=1 --@example.com", password: "' OR '1'='1" },
    });
    assert.equal(sqliLogin.status, 400);

    const sqliSearch = await requestJson(
      ctx.baseUrl,
      `/files/search?q=${encodeURIComponent("' OR 1=1; DROP TABLE files; --")}`,
      { token: userToken }
    );
    assert.equal(sqliSearch.status, 200);
    assert.deepEqual(sqliSearch.body.files, []);

    const listAfter = await requestJson(ctx.baseUrl, '/files', { token: userToken });
    assert.equal(listAfter.status, 200);
    assert.equal(listAfter.body.files.length, 1);
  });

  it('TC-L3-02: rejects prototype pollution keys and deeply nested payloads on JSON and multipart', async () => {
    const protoJson = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: '{"email":"alice@example.com","password":"ValidPassword1!","__proto__":{"role":"ADMIN"}}',
    });
    assert.equal(protoJson.status, 400);
    assert.equal(protoJson.body.error.code, 'INVALID_PAYLOAD');

    const deepObj = { a: { b: { c: { d: { e: { f: 'too-deep' } } } } } };
    const deepRes = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: deepObj,
    });
    assert.equal(deepRes.status, 400);
    assert.equal(deepRes.body.error.code, 'INVALID_PAYLOAD');

    const protoMultipart = await uploadMultipartFile(ctx.baseUrl, userToken, {
      filename: 'clean.txt',
      content: 'clean',
      extraFields: { constructor: 'pollute' },
    });
    assert.equal(protoMultipart.status, 400);
    assert.equal(protoMultipart.body.error.code, 'INVALID_PAYLOAD');
  });

  it('TC-L3-03: rejects malformed JSON and invalid route/query inputs cleanly', async () => {
    const badJson = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: '{"email":"alice@example.com",',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.body.error.code, 'INVALID_JSON');

    const badId = await requestJson(ctx.baseUrl, '/files/not-a-number', { token: userToken });
    assert.equal(badId.status, 400);
    assert.equal(badId.body.error.code, 'VALIDATION_ERROR');

    const badExtFilter = await requestJson(ctx.baseUrl, '/files/search?extension=.exe', {
      token: userToken,
    });
    assert.equal(badExtFilter.status, 400);
    assert.equal(badExtFilter.body.error.code, 'VALIDATION_ERROR');
  });
});
