const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  startTestContext,
  requestJson,
  uploadMultipartFile,
  loginAndAuthenticate,
  registerAndAuthenticate,
} = require('./helpers/testApp');

describe('Lecture 5 - Authorization, Ownership & RBAC', () => {
  let ctx;
  let adminAuth;
  let userAAuth;
  let userBAuth;
  let userAFileId;

  before(async () => {
    ctx = await startTestContext({
      ADMIN_EMAIL: 'admin@example.com',
      ADMIN_PASSWORD: 'AdminPassword1!',
    });

    adminAuth = await loginAndAuthenticate(ctx.baseUrl, {
      email: 'admin@example.com',
      password: 'AdminPassword1!',
    });
    userAAuth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'usera@example.com',
      password: 'UserAPassword1!',
    });
    userBAuth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'userb@example.com',
      password: 'UserBPassword1!',
    });

    const uploaded = await uploadMultipartFile(ctx.baseUrl, userAAuth.token, {
      filename: 'private-a.txt',
      content: 'confidential user A data',
      description: 'owned by user A',
    });
    userAFileId = uploaded.body.file.id;
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L5-01: denies unauthenticated access to protected user and admin endpoints', async () => {
    const endpoints = ['/auth/me', '/auth/users', '/files', '/admin/security-logs'];
    for (const endpoint of endpoints) {
      const res = await requestJson(ctx.baseUrl, endpoint);
      assert.equal(res.status, 401, `Expected 401 on ${endpoint}`);
      assert.equal(res.body.error.code, 'UNAUTHORIZED');
    }
  });

  it('TC-L5-02: blocks horizontal privilege escalation (IDOR) across file operations', async () => {
    const getRes = await requestJson(ctx.baseUrl, `/files/${userAFileId}`, {
      token: userBAuth.token,
    });
    assert.equal(getRes.status, 403);

    const dlRes = await requestJson(ctx.baseUrl, `/files/${userAFileId}/download`, {
      token: userBAuth.token,
    });
    assert.equal(dlRes.status, 403);

    const patchRes = await requestJson(ctx.baseUrl, `/files/${userAFileId}`, {
      method: 'PATCH',
      token: userBAuth.token,
      body: { description: 'hijacked' },
    });
    assert.equal(patchRes.status, 403);

    const delRes = await requestJson(ctx.baseUrl, `/files/${userAFileId}`, {
      method: 'DELETE',
      token: userBAuth.token,
    });
    assert.equal(delRes.status, 403);

    const listRes = await requestJson(ctx.baseUrl, '/files', { token: userBAuth.token });
    assert.equal(listRes.status, 200);
    assert.equal(listRes.body.files.length, 0);
  });

  it('TC-L5-03: blocks vertical privilege escalation and permits ADMIN access', async () => {
    const userOnUsers = await requestJson(ctx.baseUrl, '/auth/users', { token: userAAuth.token });
    assert.equal(userOnUsers.status, 403);
    assert.equal(userOnUsers.body.error.code, 'FORBIDDEN');

    const userOnLogs = await requestJson(ctx.baseUrl, '/admin/security-logs', {
      token: userAAuth.token,
    });
    assert.equal(userOnLogs.status, 403);

    const adminOnUsers = await requestJson(ctx.baseUrl, '/auth/users', { token: adminAuth.token });
    assert.equal(adminOnUsers.status, 200);
    assert.ok(adminOnUsers.body.users.length >= 3);

    const adminOnLogs = await requestJson(ctx.baseUrl, '/admin/security-logs', {
      token: adminAuth.token,
    });
    assert.equal(adminOnLogs.status, 200);
    assert.ok(Array.isArray(adminOnLogs.body.logs));
  });
});
