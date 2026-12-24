'use strict';

// Unit tests for the Okta provider with a fake OIDC client, fake user store and
// fake request/response objects. No Okta tenant, database or HTTP server needed.

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildConfig } = require('./buildConfig');
const { createOktaProvider } = require('../app/lib/auth/oktaProvider');

const OKTA_ENV = {
  AUTH_PROVIDER: 'okta',
  OKTA_ISSUER_URL: 'https://example.okta.com/oauth2/default',
  OKTA_CLIENT_ID: 'client-id',
  OKTA_CLIENT_SECRET: 'client-secret',
  OKTA_REDIRECT_URI: 'https://app.example.com/auth/callback',
};

function createFakeUsers() {
  const rows = [];
  return {
    rows,
    failNextCreateWith: null,
    async findByExternalId(authProvider, externalId) {
      const row = rows.find((r) => r.authProvider === authProvider && r.externalId === externalId);
      return row ? { id: row.id, username: row.username } : null;
    },
    async createExternal({ authProvider, externalId, username }) {
      if (this.failNextCreateWith) {
        const error = this.failNextCreateWith;
        this.failNextCreateWith = null;
        if (error.alsoInsert) rows.push({ id: rows.length + 1, authProvider, externalId, username: 'raced' });
        throw error;
      }
      const row = { id: rows.length + 1, authProvider, externalId, username };
      rows.push(row);
      return { id: row.id, username };
    },
  };
}

function createFakeOidcClient(claims = { sub: 'okta-sub-1', preferred_username: 'jane@example.com' }) {
  return {
    authorizationCalls: 0,
    completionCalls: [],
    rejectWith: null,
    claims,
    authorizationOptions: [],
    async createAuthorizationRequest(options) {
      this.authorizationCalls += 1;
      this.authorizationOptions.push(options);
      return { url: 'https://example.okta.com/authorize?x=1', state: 's1', nonce: 'n1', codeVerifier: 'v1' };
    },
    async completeAuthorization(callbackUrl, expected) {
      this.completionCalls.push({ callbackUrl, expected });
      if (this.rejectWith) throw this.rejectWith;
      return this.claims;
    },
  };
}

function createRequest({ session = {}, query = {}, originalUrl = '/auth/callback?code=abc&state=s1' } = {}) {
  const data = { ...session };
  Object.defineProperties(data, {
    regenerate: {
      value(done) {
        for (const key of Object.keys(data)) delete data[key];
        done();
      },
    },
    save: { value: (done) => done() },
    destroy: {
      value(done) {
        for (const key of Object.keys(data)) delete data[key];
        done();
      },
    },
  });
  return { session: data, query, originalUrl, ip: '203.0.113.9' };
}

function createResponse() {
  return {
    statusCode: 200,
    redirectedTo: null,
    rendered: null,
    clearedCookie: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    redirect(location) {
      this.redirectedTo = location;
    },
    render(view, locals) {
      this.rendered = { view, locals };
    },
    clearCookie(name) {
      this.clearedCookie = name;
    },
  };
}

function setup({ claims, users = createFakeUsers() } = {}) {
  const config = buildConfig(OKTA_ENV);
  const oidcClient = createFakeOidcClient(claims);
  const provider = createOktaProvider(config, { users, oidcClient });

  const routes = {};
  provider.registerRoutes({
    get: (path, ...handlers) => { routes[`GET ${path}`] = handlers; },
    post: (path, ...handlers) => { routes[`POST ${path}`] = handlers; },
  });
  const handler = (key) => routes[key].at(-1);

  return { config, oidcClient, users, routes, handler, provider };
}

test('registers Okta routes only: no local login or registration', () => {
  const { routes } = setup();
  assert.deepEqual(Object.keys(routes).sort(), [
    'GET /auth/callback',
    'GET /login',
    'GET /signed-out',
    'POST /logout',
  ]);
  assert.equal(routes['POST /login'], undefined);
  assert.equal(routes['GET /register'], undefined);
  assert.equal(routes['POST /register'], undefined);
});

test('callback route path comes from OKTA_REDIRECT_URI', () => {
  const config = buildConfig({ ...OKTA_ENV, OKTA_REDIRECT_URI: 'https://app.example.com/sso/okta/return' });
  const routes = {};
  createOktaProvider(config, { users: createFakeUsers(), oidcClient: createFakeOidcClient() }).registerRoutes({
    get: (path) => { routes[`GET ${path}`] = true; },
    post: () => {},
  });
  assert.ok(routes['GET /sso/okta/return']);
});

test('GET /login stores state, nonce and verifier in the session and redirects to Okta', async () => {
  const { handler } = setup();
  const req = createRequest();
  const res = createResponse();

  await handler('GET /login')(req, res);

  assert.equal(res.redirectedTo, 'https://example.okta.com/authorize?x=1');
  assert.deepEqual(req.session.oidc, { state: 's1', nonce: 'n1', codeVerifier: 'v1' });
});

test('callback: valid response creates the user on first login and logs in', async () => {
  const { handler, users, oidcClient } = setup();
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
  const res = createResponse();

  await handler('GET /auth/callback')(req, res);

  assert.equal(res.redirectedTo, '/');
  assert.equal(users.rows.length, 1);
  assert.deepEqual(users.rows[0], {
    id: 1,
    authProvider: 'okta',
    externalId: 'okta-sub-1',
    username: 'jane@example.com',
  });
  assert.deepEqual(req.session.user, { id: 1, username: 'jane@example.com' });
  assert.equal(req.session.oidc, undefined);
  assert.deepEqual(oidcClient.completionCalls[0].expected, { state: 's1', nonce: 'n1', codeVerifier: 'v1' });
});

test('callback: the URL given to the library uses the configured redirect URI plus the received query', async () => {
  const { handler, oidcClient } = setup();
  const req = createRequest({
    session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } },
    originalUrl: '/auth/callback?code=abc&state=s1',
  });
  await handler('GET /auth/callback')(req, createResponse());

  assert.equal(oidcClient.completionCalls[0].callbackUrl, 'https://app.example.com/auth/callback?code=abc&state=s1');
});

test('callback: a second login by the same Okta user reuses the row', async () => {
  const { handler, users } = setup();
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
    const res = createResponse();
    await handler('GET /auth/callback')(req, res);
    assert.equal(res.redirectedTo, '/');
    assert.equal(req.session.user.id, 1);
  }
  assert.equal(users.rows.length, 1);
});

test('callback: state/nonce/PKCE/token failure from the library is rejected with 401 and no login', async () => {
  const { handler, users, oidcClient } = setup();
  oidcClient.rejectWith = new Error('state mismatch');
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
  const res = createResponse();

  await handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 401);
  assert.equal(res.rendered.view, 'error');
  assert.equal(res.redirectedTo, null);
  assert.equal(req.session.user, undefined);
  assert.equal(users.rows.length, 0);
});

test('callback: a pending login can be used only once', async () => {
  const { handler, oidcClient } = setup();
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });

  await handler('GET /auth/callback')(req, createResponse());
  const replayRes = createResponse();
  await handler('GET /auth/callback')(createRequest({ session: { ...req.session } }), replayRes);

  // The second call has the session after login: no pending state, so it is refused.
  assert.equal(replayRes.statusCode, 401);
  assert.equal(oidcClient.completionCalls.length, 1);
});

test('callback: without a pending login in the session it is refused without calling Okta', async () => {
  const { handler, oidcClient } = setup();
  const res = createResponse();
  await handler('GET /auth/callback')(createRequest(), res);

  assert.equal(res.statusCode, 401);
  assert.equal(oidcClient.completionCalls.length, 0);
});

test('callback: an error returned by Okta (e.g. access_denied) is refused', async () => {
  const { handler, oidcClient } = setup();
  const req = createRequest({
    session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } },
    query: { error: 'access_denied' },
    originalUrl: '/auth/callback?error=access_denied&state=s1',
  });
  const res = createResponse();
  await handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 401);
  assert.equal(oidcClient.completionCalls.length, 0);
  assert.equal(req.session.oidc, undefined);
});

test('callback: claims without a subject are refused', async () => {
  for (const claims of [{}, { sub: '' }, { sub: 42 }, null]) {
    const { handler, users } = setup({ claims });
    const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
    const res = createResponse();
    await handler('GET /auth/callback')(req, res);
    assert.equal(res.statusCode, 401);
    assert.equal(users.rows.length, 0);
  }
});

test('username falls back from preferred_username to email to sub', async () => {
  const cases = [
    [{ sub: 'a1', preferred_username: 'pu', email: 'e@example.com' }, 'pu'],
    [{ sub: 'a2', email: 'e@example.com' }, 'e@example.com'],
    [{ sub: 'a3' }, 'a3'],
    [{ sub: 'a4', preferred_username: 'x'.repeat(256), email: 'e4@example.com' }, 'e4@example.com'],
  ];
  for (const [claims, expected] of cases) {
    const { handler, users } = setup({ claims });
    const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
    await handler('GET /auth/callback')(req, createResponse());
    assert.equal(users.rows[0].username, expected);
  }
});

test('a username already taken by another account is a 409 and does not log in or link accounts', async () => {
  const users = createFakeUsers();
  users.failNextCreateWith = Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY' });
  const { handler } = setup({ users });
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
  const res = createResponse();

  await handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 409);
  assert.equal(req.session.user, undefined);
});

test('two simultaneous first logins: the loser reuses the winner\'s row', async () => {
  const users = createFakeUsers();
  users.failNextCreateWith = Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY', alsoInsert: true });
  const { handler } = setup({ users });
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
  const res = createResponse();

  await handler('GET /auth/callback')(req, res);

  assert.equal(res.redirectedTo, '/');
  assert.equal(req.session.user.id, 1);
  assert.equal(users.rows.length, 1);
});

test('database errors other than duplicates propagate (they become a 500, not a login)', async () => {
  const users = createFakeUsers();
  users.failNextCreateWith = Object.assign(new Error('connection lost'), { code: 'ECONNRESET' });
  const { handler } = setup({ users });
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });

  await assert.rejects(() => handler('GET /auth/callback')(req, createResponse()), /connection lost/);
  assert.equal(req.session.user, undefined);
});

// ---- re-authentication (PIN reset, Phase 4) --------------------------------

const SIGNED_IN = { id: 1, username: 'jane@example.com' };

async function signUpJane(ctx) {
  const req = createRequest({ session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1' } } });
  await ctx.handler('GET /auth/callback')(req, createResponse());
}

test('re-authentication: asks Okta for a fresh login and keeps the session user', async () => {
  const ctx = setup();
  const req = createRequest({ session: { user: SIGNED_IN } });
  const res = createResponse();

  await ctx.provider.reauth.start(req, res);

  assert.deepEqual(ctx.oidcClient.authorizationOptions.at(-1), { forceLogin: true });
  assert.equal(res.redirectedTo, 'https://example.okta.com/authorize?x=1');
  assert.equal(req.session.oidc.purpose, 'pin-reset');
  assert.equal(req.session.oidc.maxAgeSeconds, 120);
  assert.deepEqual(req.session.user, SIGNED_IN);
  assert.equal(ctx.provider.reauth.mode, 'redirect');
});

test('re-authentication: the callback records it, does not log in again, and returns to /pin/reset', async () => {
  const ctx = setup();
  await signUpJane(ctx);
  const req = createRequest({ session: { user: SIGNED_IN } });
  await ctx.provider.reauth.start(req, createResponse());
  const res = createResponse();

  await ctx.handler('GET /auth/callback')(req, res);

  assert.equal(res.redirectedTo, '/pin/reset');
  assert.equal(typeof req.session.reauthAt, 'number');
  assert.deepEqual(req.session.user, SIGNED_IN);
  assert.equal(req.session.oidc, undefined);
  assert.equal(ctx.oidcClient.completionCalls.at(-1).expected.maxAgeSeconds, 120);
});

test('re-authentication: a sign-in as a different Okta user is refused', async () => {
  const ctx = setup({ claims: { sub: 'someone-else', preferred_username: 'mallory@example.com' } });
  ctx.users.rows.push({ id: 1, authProvider: 'okta', externalId: 'okta-sub-1', username: SIGNED_IN.username });
  const req = createRequest({ session: { user: SIGNED_IN } });
  await ctx.provider.reauth.start(req, createResponse());
  const res = createResponse();

  await ctx.handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 403);
  assert.equal(req.session.reauthAt, undefined);
  assert.deepEqual(req.session.user, SIGNED_IN);
});

test('re-authentication: without a signed-in session the callback is refused', async () => {
  const ctx = setup();
  await signUpJane(ctx);
  const req = createRequest({
    session: { oidc: { state: 's1', nonce: 'n1', codeVerifier: 'v1', purpose: 'pin-reset', maxAgeSeconds: 120 } },
  });
  const res = createResponse();

  await ctx.handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 403);
  assert.equal(req.session.reauthAt, undefined);
});

test('re-authentication: a rejected Okta response (state, nonce, auth_time) records nothing', async () => {
  const ctx = setup();
  const req = createRequest({ session: { user: SIGNED_IN } });
  await ctx.provider.reauth.start(req, createResponse());
  ctx.oidcClient.rejectWith = new Error('auth_time too old');
  const res = createResponse();

  await ctx.handler('GET /auth/callback')(req, res);

  assert.equal(res.statusCode, 401);
  assert.equal(req.session.reauthAt, undefined);
});

test('logout destroys the session and goes to /signed-out, not /login', async () => {
  const { handler, config } = setup();
  const req = createRequest({ session: { user: { id: 1, username: 'jane' } } });
  const res = createResponse();

  await handler('POST /logout')(req, res);

  assert.equal(res.redirectedTo, '/signed-out');
  assert.equal(res.clearedCookie, config.session.cookieName);
  assert.equal(req.session.user, undefined);
});
