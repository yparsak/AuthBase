'use strict';

// Integration tests: need MariaDB (TEST_DB_* in .env). The Okta service itself is faked.

const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createTestApp, dbSkipReason } = require('./helpers');

const OKTA_ENV = {
  AUTH_PROVIDER: 'okta',
  OKTA_ISSUER_URL: 'https://example.okta.com/oauth2/default',
  OKTA_CLIENT_ID: 'client-id',
  OKTA_CLIENT_SECRET: 'client-secret',
  OKTA_REDIRECT_URI: 'http://localhost:3000/auth/callback',
};

const AUTHORIZE_URL = 'https://example.okta.com/oauth2/default/v1/authorize?client_id=client-id';

function createFakeOidcClient() {
  return {
    claims: { sub: 'okta-user-1', preferred_username: 'jane@example.com' },
    failWith: null,
    async createAuthorizationRequest() {
      return { url: AUTHORIZE_URL, state: 'state-1', nonce: 'nonce-1', codeVerifier: 'verifier-1' };
    },
    async completeAuthorization(callbackUrl, expected) {
      if (this.failWith) throw this.failWith;
      const received = new URL(callbackUrl).searchParams.get('state');
      if (received !== expected.state) throw new Error('state mismatch');
      return this.claims;
    },
  };
}

test('okta auth flow', { skip: dbSkipReason }, async (t) => {
  const oidcClient = createFakeOidcClient();
  const ctx = await createTestApp(OKTA_ENV, { authDependencies: { oidcClient } });
  t.after(() => ctx.stop());

  await t.test('GET / sends a logged-out user to /login, which redirects to Okta', async () => {
    const agent = request.agent(ctx.app);
    const home = await agent.get('/');
    assert.equal(home.status, 302);
    assert.equal(home.headers.location, '/login');

    const login = await agent.get('/login');
    assert.equal(login.status, 302);
    assert.equal(login.headers.location, AUTHORIZE_URL);
  });

  await t.test('a full login creates a local user row with no password, then shows the protected page', async () => {
    const agent = request.agent(ctx.app);
    await agent.get('/login');

    const callback = await agent.get('/auth/callback?code=abc&state=state-1');
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.location, '/');

    const home = await agent.get('/');
    assert.equal(home.status, 200);
    assert.match(home.text, /jane@example\.com/);

    const rows = await ctx.db.query(
      "SELECT username, password_hash, auth_provider, external_id FROM users WHERE external_id = 'okta-user-1'",
    );
    assert.equal(rows.length, 1);
    assert.equal(rows[0].password_hash, null);
    assert.equal(rows[0].auth_provider, 'okta');
    assert.equal(rows[0].username, 'jane@example.com');
  });

  await t.test('logging in again reuses the same row', async () => {
    const agent = request.agent(ctx.app);
    await agent.get('/login');
    await agent.get('/auth/callback?code=abc&state=state-1');

    const rows = await ctx.db.query("SELECT id FROM users WHERE external_id = 'okta-user-1'");
    assert.equal(rows.length, 1);
  });

  await t.test('a callback with a mismatched state is rejected and nothing is created', async () => {
    const agent = request.agent(ctx.app);
    await agent.get('/login');
    const callback = await agent.get('/auth/callback?code=abc&state=forged');
    assert.equal(callback.status, 401);

    const home = await agent.get('/');
    assert.equal(home.status, 302);
    assert.equal(home.headers.location, '/login');
  });

  await t.test('a callback without starting a login first is rejected', async () => {
    const response = await request(ctx.app).get('/auth/callback?code=abc&state=state-1');
    assert.equal(response.status, 401);
  });

  await t.test('local registration and password login are not available', async () => {
    const agent = request.agent(ctx.app);
    await agent.get('/login');
    await agent.get('/auth/callback?code=abc&state=state-1'); // logged in, so a CSRF token exists

    const home = await agent.get('/');
    const csrf = home.text.match(/name="_csrf" value="([^"]+)"/)[1];

    const register = await agent.get('/register');
    assert.equal(register.status, 404);

    const registerPost = await agent
      .post('/register')
      .type('form')
      .send({ _csrf: csrf, username: 'mallory', password: 'correct horse', passwordConfirm: 'correct horse' });
    assert.equal(registerPost.status, 404);

    const loginPost = await agent
      .post('/login')
      .type('form')
      .send({ _csrf: csrf, username: 'jane@example.com', password: 'anything at all' });
    assert.equal(loginPost.status, 404);

    const rows = await ctx.db.query("SELECT id FROM users WHERE username = 'mallory'");
    assert.equal(rows.length, 0);
  });

  await t.test('logout ends the session and lands on /signed-out', async () => {
    const agent = request.agent(ctx.app);
    await agent.get('/login');
    await agent.get('/auth/callback?code=abc&state=state-1');
    const home = await agent.get('/');
    const csrf = home.text.match(/name="_csrf" value="([^"]+)"/)[1];

    const logout = await agent.post('/logout').type('form').send({ _csrf: csrf });
    assert.equal(logout.status, 302);
    assert.equal(logout.headers.location, '/signed-out');

    assert.equal((await agent.get('/signed-out')).status, 200);
    assert.equal((await agent.get('/')).headers.location, '/login');
  });

  await t.test('rows inserted without a provider default to local, and several may have no external id', async () => {
    await ctx.db.query("INSERT INTO users (username, password_hash) VALUES ('local_a', 'hash-a')");
    await ctx.db.query("INSERT INTO users (username, password_hash) VALUES ('local_b', 'hash-b')");
    const rows = await ctx.db.query(
      "SELECT auth_provider, external_id FROM users WHERE username IN ('local_a', 'local_b')",
    );
    assert.equal(rows.length, 2);
    for (const row of rows) {
      assert.equal(row.auth_provider, 'local');
      assert.equal(row.external_id, null);
    }
  });
});
