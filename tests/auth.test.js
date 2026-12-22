'use strict';

// Integration tests: need MariaDB. Set TEST_DB_* in .env (database name must end in "_test").

const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const {
  createTestApp,
  dbSkipReason,
  extractSessionCookie,
  fetchCsrfToken,
} = require('./helpers');

const PASSWORD = 'correct horse battery';

async function register(agent, username, password = PASSWORD, overrides = {}) {
  const csrf = await fetchCsrfToken(agent, '/register');
  return agent
    .post('/register')
    .type('form')
    .send({ _csrf: csrf, username, password, passwordConfirm: password, ...overrides });
}

async function login(agent, username, password = PASSWORD) {
  const csrf = await fetchCsrfToken(agent, '/login');
  return agent.post('/login').type('form').send({ _csrf: csrf, username, password });
}

test('auth flow', { skip: dbSkipReason }, async (t) => {
  const ctx = await createTestApp();
  t.after(() => ctx.stop());

  await t.test('GET / redirects to /login when not logged in', async () => {
    const response = await request(ctx.app).get('/');
    assert.equal(response.status, 302);
    assert.equal(response.headers.location, '/login');
  });

  await t.test('login page renders a form with a CSRF token', async () => {
    const response = await request(ctx.app).get('/login');
    assert.equal(response.status, 200);
    assert.match(response.text, /name="_csrf" value="[0-9a-f]{64}"/);
  });

  await t.test('responses carry security headers and no X-Powered-By', async () => {
    const response = await request(ctx.app).get('/login');
    assert.match(response.headers['content-security-policy'], /default-src 'self'/);
    assert.equal(response.headers['x-content-type-options'], 'nosniff');
    assert.equal(response.headers['x-powered-by'], undefined);
  });

  await t.test('register logs the new user in and stores a bcrypt hash', async () => {
    const agent = request.agent(ctx.app);
    const response = await register(agent, 'alice');
    assert.equal(response.status, 302);
    assert.equal(response.headers.location, '/');

    const home = await agent.get('/');
    assert.equal(home.status, 200);
    assert.match(home.text, /Welcome, alice/);

    const [row] = await ctx.db.query('SELECT password_hash FROM users WHERE username = ?', ['alice']);
    assert.match(row.password_hash, /^\$2[aby]\$/);
    assert.notEqual(row.password_hash, PASSWORD);
  });

  await t.test('cookie is httpOnly and sameSite=lax', async () => {
    const agent = request.agent(ctx.app);
    const response = await register(agent, 'cookie_user');
    const cookie = response.headers['set-cookie'].find((value) => value.startsWith('sid='));
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Lax/i);
  });

  await t.test('register rejects duplicate usernames, case-insensitively', async () => {
    const response = await register(request.agent(ctx.app), 'ALICE');
    assert.equal(response.status, 409);
    assert.match(response.text, /already taken/);
  });

  await t.test('register enforces the password policy', async () => {
    const tooShort = await register(request.agent(ctx.app), 'shorty', 'short');
    assert.equal(tooShort.status, 400);
    assert.match(tooShort.text, /at least 8 characters/);

    const tooLong = await register(request.agent(ctx.app), 'longy', 'a'.repeat(73));
    assert.equal(tooLong.status, 400);
    assert.match(tooLong.text, /at most 72 bytes/);

    const mismatch = await register(request.agent(ctx.app), 'mismatch', PASSWORD, {
      passwordConfirm: 'something else',
    });
    assert.equal(mismatch.status, 400);
    assert.match(mismatch.text, /do not match/);

    const rows = await ctx.db.query(
      "SELECT id FROM users WHERE username IN ('shorty', 'longy', 'mismatch')",
    );
    assert.equal(rows.length, 0);
  });

  await t.test('registration form escapes echoed input', async () => {
    const response = await register(request.agent(ctx.app), '<script>alert(1)</script>');
    assert.equal(response.status, 400);
    assert.ok(!response.text.includes('<script>alert(1)</script>'));
    assert.match(response.text, /&lt;script&gt;/);
  });

  await t.test('login with correct credentials opens the protected page', async () => {
    const agent = request.agent(ctx.app);
    const response = await login(agent, 'alice');
    assert.equal(response.status, 302);
    assert.equal(response.headers.location, '/');
    assert.equal((await agent.get('/')).status, 200);
  });

  await t.test('login rejects a wrong password and an unknown user with the same message', async () => {
    const wrongPassword = await login(request.agent(ctx.app), 'alice', 'not the password');
    const unknownUser = await login(request.agent(ctx.app), 'nobody_here', PASSWORD);
    assert.equal(wrongPassword.status, 401);
    assert.equal(unknownUser.status, 401);
    assert.match(wrongPassword.text, /Invalid username or password/);
    assert.match(unknownUser.text, /Invalid username or password/);
  });

  await t.test('login regenerates the session id (no session fixation)', async () => {
    const agent = request.agent(ctx.app);
    const loginPage = await agent.get('/login');
    const sidBefore = extractSessionCookie(loginPage);
    assert.ok(sidBefore, 'anonymous login page should have started a session for the CSRF token');

    const csrf = loginPage.text.match(/name="_csrf" value="([^"]+)"/)[1];
    const response = await agent.post('/login').type('form').send({ _csrf: csrf, username: 'alice', password: PASSWORD });
    const sidAfter = extractSessionCookie(response);
    assert.ok(sidAfter);
    assert.notEqual(sidAfter, sidBefore);

    const [oldSession] = await ctx.db.query('SELECT sid FROM sessions WHERE sid = ?', [
      decodeURIComponent(sidBefore).slice(2).split('.')[0],
    ]);
    assert.equal(oldSession, undefined);
  });

  await t.test('logout destroys the session', async () => {
    const agent = request.agent(ctx.app);
    await login(agent, 'alice');
    const home = await agent.get('/');
    const csrf = home.text.match(/name="_csrf" value="([^"]+)"/)[1];

    const response = await agent.post('/logout').type('form').send({ _csrf: csrf });
    assert.equal(response.status, 302);
    assert.equal(response.headers.location, '/login');

    const after = await agent.get('/');
    assert.equal(after.status, 302);
    assert.equal(after.headers.location, '/login');
  });

  await t.test('POST /logout without a CSRF token is rejected with 403', async () => {
    const response = await request(ctx.app).post('/logout').type('form').send({});
    assert.equal(response.status, 403);
  });

  await t.test('POST /login without a CSRF token is rejected with 403', async () => {
    const response = await request(ctx.app)
      .post('/login')
      .type('form')
      .send({ username: 'alice', password: PASSWORD });
    assert.equal(response.status, 403);
  });

  await t.test('POST /login with a CSRF token from another session is rejected', async () => {
    const tokenFromOtherSession = await fetchCsrfToken(request.agent(ctx.app), '/login');
    const agent = request.agent(ctx.app);
    await agent.get('/login'); // own session, own token
    const response = await agent
      .post('/login')
      .type('form')
      .send({ _csrf: tokenFromOtherSession, username: 'alice', password: PASSWORD });
    assert.equal(response.status, 403);
  });

  await t.test('POST /register without a CSRF token is rejected with 403', async () => {
    const response = await request(ctx.app)
      .post('/register')
      .type('form')
      .send({ username: 'mallory', password: PASSWORD, passwordConfirm: PASSWORD });
    assert.equal(response.status, 403);
    const rows = await ctx.db.query("SELECT id FROM users WHERE username = 'mallory'");
    assert.equal(rows.length, 0);
  });

  await t.test('logged-in users are redirected away from /login and /register', async () => {
    const agent = request.agent(ctx.app);
    await login(agent, 'alice');
    assert.equal((await agent.get('/login')).headers.location, '/');
    assert.equal((await agent.get('/register')).headers.location, '/');
  });

  await t.test('unknown routes return a 404 page', async () => {
    const response = await request(ctx.app).get('/does-not-exist');
    assert.equal(response.status, 404);
    assert.match(response.text, /Page not found/);
  });

  await t.test('session survives only in the database: row is created with the user id', async () => {
    const agent = request.agent(ctx.app);
    await login(agent, 'alice');
    const [user] = await ctx.db.query("SELECT id FROM users WHERE username = 'alice'");
    const rows = await ctx.db.query('SELECT sid FROM sessions WHERE user_id = ?', [user.id]);
    assert.ok(rows.length >= 1);
  });
});

test('rate limiting', { skip: dbSkipReason }, async (t) => {
  const ctx = await createTestApp({ RATE_LIMIT_LOGIN_MAX: '3', RATE_LIMIT_REGISTER_MAX: '2' });
  t.after(() => ctx.stop());

  await t.test('login returns 429 after too many attempts', async () => {
    const agent = request.agent(ctx.app);
    const statuses = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await login(agent, 'nobody', 'wrong password');
      statuses.push(response.status);
    }
    assert.deepEqual(statuses, [401, 401, 401, 429, 429]);
  });

  await t.test('register returns 429 after too many attempts', async () => {
    const agent = request.agent(ctx.app);
    const statuses = [];
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const response = await register(agent, `user_${attempt}`, 'short');
      statuses.push(response.status);
    }
    assert.deepEqual(statuses, [400, 400, 429]);
  });
});
