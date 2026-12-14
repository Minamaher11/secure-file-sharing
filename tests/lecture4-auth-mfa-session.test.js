const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  startTestContext,
  requestJson,
  registerAndAuthenticate,
} = require('./helpers/testApp');

describe('Lecture 4 - Authentication, MFA & Session Management', () => {
  let ctx;

  before(async () => {
    ctx = await startTestContext({
      AUTH_RATE_LIMIT_MAX: '30',
      AUTH_RATE_LIMIT_WINDOW_MS: '60000',
    });
  });

  after(async () => {
    await ctx.close();
  });

  it('TC-L4-01: enforces password policy and stores salted scrypt password hashes', async () => {
    const weakRes = await requestJson(ctx.baseUrl, '/auth/register', {
      method: 'POST',
      body: { email: 'weak@example.com', password: 'short' },
    });
    assert.equal(weakRes.status, 400);
    assert.equal(weakRes.body.error.code, 'VALIDATION_ERROR');

    const strongPassword = 'StrongPassword9!';
    const okRes = await requestJson(ctx.baseUrl, '/auth/register', {
      method: 'POST',
      body: { email: 'strong@example.com', password: strongPassword },
    });
    assert.equal(okRes.status, 201);

    const row = ctx
      .getDb()
      .prepare('SELECT password_hash FROM users WHERE email = ?')
      .get('strong@example.com');
    assert.ok(row && row.password_hash);
    assert.notEqual(row.password_hash, strongPassword);
    assert.match(row.password_hash, /^[a-f0-9]{32}:[a-f0-9]{128}$/);
  });

  it('TC-L4-02: rejects invalid MFA codes, locks after 5 failed attempts, and blocks OTP replay', async () => {
    const loginRes = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: 'strong@example.com', password: 'StrongPassword9!' },
    });
    assert.equal(loginRes.status, 200);
    const { challengeId, devOtp } = loginRes.body;
    const wrongOtp = devOtp === '000000' ? '111111' : '000000';

    for (let i = 0; i < 5; i += 1) {
      const failRes = await requestJson(ctx.baseUrl, '/auth/mfa/verify', {
        method: 'POST',
        body: { challengeId, code: wrongOtp },
      });
      assert.equal(failRes.status, 401);
    }

    const lockedRes = await requestJson(ctx.baseUrl, '/auth/mfa/verify', {
      method: 'POST',
      body: { challengeId, code: devOtp },
    });
    assert.equal(lockedRes.status, 401);
    assert.equal(lockedRes.body.error.code, 'INVALID_MFA');

    const freshLogin = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: 'strong@example.com', password: 'StrongPassword9!' },
    });
    const firstVerify = await requestJson(ctx.baseUrl, '/auth/mfa/verify', {
      method: 'POST',
      body: { challengeId: freshLogin.body.challengeId, code: freshLogin.body.devOtp },
    });
    assert.equal(firstVerify.status, 200);

    const replayVerify = await requestJson(ctx.baseUrl, '/auth/mfa/verify', {
      method: 'POST',
      body: { challengeId: freshLogin.body.challengeId, code: freshLogin.body.devOtp },
    });
    assert.equal(replayVerify.status, 401);
  });

  it('TC-L4-03: rejects revoked sessions after logout and expired sessions', async () => {
    const auth = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'session@example.com',
      password: 'SessionPass1!',
    });

    const beforeLogout = await requestJson(ctx.baseUrl, '/auth/me', { token: auth.token });
    assert.equal(beforeLogout.status, 200);

    const logoutRes = await requestJson(ctx.baseUrl, '/auth/logout', {
      method: 'POST',
      token: auth.token,
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await requestJson(ctx.baseUrl, '/auth/me', { token: auth.token });
    assert.equal(afterLogout.status, 401);

    const auth2 = await registerAndAuthenticate(ctx.baseUrl, {
      email: 'expired@example.com',
      password: 'ExpiredPass1!',
    });
    ctx.getDb().prepare('UPDATE sessions SET expires_at = ?').run(Date.now() - 1000);
    const expiredRes = await requestJson(ctx.baseUrl, '/auth/me', { token: auth2.token });
    assert.equal(expiredRes.status, 401);
  });

  it('TC-L4-05: rejects common, repeated, and sequential passwords on register while keeping login generic', async () => {
    const { validatePasswordPolicy } = require('../utils/validation');

    const rejectedRegisterPasswords = [
      'Password1!',
      'P@ssw0rd99!',
      'MyPaaaass9!',
      'MyPass1234!',
      'MyQwerPass9!',
    ];

    for (const badPassword of rejectedRegisterPasswords) {
      const res = await requestJson(ctx.baseUrl, '/auth/register', {
        method: 'POST',
        body: { email: 'policy-check@example.com', password: badPassword },
      });
      assert.equal(res.status, 400, `Expected 400 for weak password ${badPassword}`);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }

    const extraWeakUnitCases = ['Welcome123!', 'Strong1111!', 'AbcdStrong9!', 'MyPass9876!', 'MyFdsaPass9!'];
    for (const weak of extraWeakUnitCases) {
      assert.throws(() => validatePasswordPolicy(weak), { code: 'VALIDATION_ERROR' });
    }
    assert.equal(validatePasswordPolicy('Bughunters@1122@'), 'Bughunters@1122@');
    assert.equal(validatePasswordPolicy('FirstPass9!'), 'FirstPass9!');

    const loginWeakRes = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: 'strong@example.com', password: 'Password1!' },
    });
    assert.equal(loginWeakRes.status, 401);
    assert.equal(loginWeakRes.body.error.code, 'INVALID_CREDENTIALS');

    const loginShortRes = await requestJson(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      body: { email: 'strong@example.com', password: 'short' },
    });
    assert.equal(loginShortRes.status, 401);
    assert.equal(loginShortRes.body.error.code, 'INVALID_CREDENTIALS');
  });

  it('TC-L4-04: enforces authentication rate limiting with 429 and Retry-After header', async () => {
    let rateLimitedRes = null;
    for (let i = 0; i < 20; i += 1) {
      const res = await requestJson(ctx.baseUrl, '/auth/login', {
        method: 'POST',
        body: { email: 'strong@example.com', password: 'WrongPassword1!' },
      });
      if (res.status === 429) {
        rateLimitedRes = res;
        break;
      }
    }

    assert.ok(rateLimitedRes, 'Expected 429 rate-limit response');
    assert.equal(rateLimitedRes.body.error.code, 'RATE_LIMITED');
    assert.ok(Number(rateLimitedRes.headers.get('retry-after')) >= 1);
  });
});
