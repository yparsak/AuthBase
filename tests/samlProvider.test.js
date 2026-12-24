'use strict';

// Unit tests for the SAML provider with a fake SAML client, fake user store and
// fake request/response objects. No IdP, database, HTTP server or SAML library needed.

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildConfig } = require('./buildConfig');
const { createSamlProvider } = require('../app/lib/auth/samlProvider');
const { createHandoffStore } = require('../app/lib/auth/handoffStore');
const { createCsrfProtection } = require('../app/lib/csrf');

const SAML_ENV = {
  AUTH_PROVIDER: 'saml',
  SAML_ENTRY_POINT: 'https://idp.example.com/sso',
  SAML_ISSUER: 'https://app.example.com/saml',
  SAML_CALLBACK_URL: 'https://app.example.com/auth/saml/callback',
  SAML_IDP_CERT: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
};
const ACS = '/auth/saml/callback';
const RELAY = 'a'.repeat(64);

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
        throw error;
      }
      const row = { id: rows.length + 1, authProvider, externalId, username };
      rows.push(row);
      return { id: row.id, username };
    },
  };
}

function createFakeSamlClient() {
  return {
    urlRequests: [],
    validations: [],
    rejectWith: null,
    assertion: { nameId: 'persistent-id-1', attributes: { email: 'jane@example.com' } },
    urlOptions: [],
    async createAuthorizationUrl(relayState, options) {
      this.urlRequests.push(relayState);
      this.urlOptions.push(options);
      return `https://idp.example.com/sso?RelayState=${relayState}`;
    },
    async validateResponse(body) {
      this.validations.push(body);
      if (this.rejectWith) throw this.rejectWith;
      return this.assertion;
    },
    async generateMetadata() {
      return '<EntityDescriptor/>';
    },
  };
}

function createRequest({ session = {}, body } = {}) {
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
  return { session: data, body, ip: '203.0.113.9' };
}

function createResponse() {
  return {
    statusCode: 200,
    redirectedTo: null,
    redirectStatus: null,
    rendered: null,
    sent: null,
    clearedCookie: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    redirect(statusOrUrl, maybeUrl) {
      this.redirectStatus = maybeUrl === undefined ? 302 : statusOrUrl;
      this.redirectedTo = maybeUrl === undefined ? statusOrUrl : maybeUrl;
    },
    render(view, locals) {
      this.rendered = { view, locals };
    },
    type() {},
    send(payload) {
      this.sent = payload;
    },
    clearCookie(name) {
      this.clearedCookie = name;
    },
  };
}

function setup({ env = {}, users = createFakeUsers(), assertion } = {}) {
  const config = buildConfig({ ...SAML_ENV, ...env });
  const samlClient = createFakeSamlClient();
  if (assertion) samlClient.assertion = assertion;
  const handoffStore = createHandoffStore();
  const provider = createSamlProvider(config, { users, samlClient, handoffStore });

  const routes = {};
  provider.registerRoutes({
    get: (path, ...handlers) => { routes[`GET ${path}`] = handlers; },
    post: (path, ...handlers) => { routes[`POST ${path}`] = handlers; },
  });
  const handler = (key) => routes[key].at(-1);

  return { config, provider, samlClient, handoffStore, users, routes, handler };
}

/** Runs the ACS (no session, as the IdP's cross-site POST has none) and returns the response. */
async function postAcs(ctx, body = { SAMLResponse: 'base64xml', RelayState: RELAY }) {
  const res = createResponse();
  await ctx.handler(`POST ${ACS}`)(createRequest({ body }), res);
  return res;
}

test('registers SAML routes only: no local login or registration', () => {
  const { routes } = setup();
  assert.deepEqual(Object.keys(routes).sort(), [
    'GET /auth/saml/complete',
    'GET /auth/saml/metadata',
    'GET /login',
    'GET /signed-out',
    'POST /auth/saml/callback',
    'POST /logout',
  ]);
  assert.equal(routes['POST /login'], undefined);
  assert.equal(routes['GET /register'], undefined);
  assert.equal(routes['POST /register'], undefined);
});

test('the ACS path comes from SAML_CALLBACK_URL and is the only CSRF-exempt, large-body path', () => {
  const { provider } = setup({ env: { SAML_CALLBACK_URL: 'https://app.example.com/sso/saml/acs' } });
  assert.deepEqual(provider.externalPostPaths, ['/sso/saml/acs']);
  assert.equal(provider.externalPostBodyLimit, '256kb');
});

test('GET /login stores a random RelayState in the session and redirects to the IdP', async () => {
  const { handler, samlClient } = setup();
  const req = createRequest();
  const res = createResponse();

  await handler('GET /login')(req, res);

  assert.match(req.session.saml.relayState, /^[0-9a-f]{64}$/);
  assert.deepEqual(samlClient.urlRequests, [req.session.saml.relayState]);
  assert.equal(res.redirectedTo, `https://idp.example.com/sso?RelayState=${req.session.saml.relayState}`);
});

// ---- re-authentication (PIN reset, Phase 4) --------------------------------

const JANE = { id: 1, username: 'jane@example.com' };

function addJane(ctx) {
  ctx.users.rows.push({ id: 1, authProvider: 'saml', externalId: 'persistent-id-1', username: JANE.username });
}

/** Starts a re-authentication for a signed-in user and has the IdP answer for `relayState`. */
async function reauthenticate(ctx, session = { user: JANE }) {
  const req = createRequest({ session });
  await ctx.provider.reauth.start(req, createResponse());
  const relayState = req.session.saml.relayState;
  await postAcs(ctx, { SAMLResponse: 'base64xml', RelayState: relayState });
  const res = createResponse();
  await ctx.handler('GET /auth/saml/complete')(req, res);
  return { req, res };
}

test('re-authentication: asks the IdP to force a fresh login and keeps the session user', async () => {
  const ctx = setup();
  const req = createRequest({ session: { user: JANE } });
  const res = createResponse();

  await ctx.provider.reauth.start(req, res);

  assert.deepEqual(ctx.samlClient.urlOptions.at(-1), { forceAuthn: true });
  assert.match(req.session.saml.relayState, /^[0-9a-f]{64}$/);
  assert.equal(req.session.saml.purpose, 'pin-reset');
  assert.deepEqual(req.session.user, JANE);
  assert.equal(ctx.provider.reauth.mode, 'redirect');
  assert.ok(res.redirectedTo.startsWith('https://idp.example.com/sso'));
});

test('re-authentication: completing it records it, does not log in again, and returns to /pin/reset', async () => {
  const ctx = setup();
  addJane(ctx);
  const { req, res } = await reauthenticate(ctx);

  assert.equal(res.redirectedTo, '/pin/reset');
  assert.equal(typeof req.session.reauthAt, 'number');
  assert.deepEqual(req.session.user, JANE);
  assert.equal(req.session.saml, undefined);
});

test('re-authentication: an assertion for a different person is refused', async () => {
  const ctx = setup({ assertion: { nameId: 'someone-else', attributes: { email: 'mallory@example.com' } } });
  addJane(ctx);
  const { req, res } = await reauthenticate(ctx);

  assert.equal(res.statusCode, 403);
  assert.equal(req.session.reauthAt, undefined);
  assert.deepEqual(req.session.user, JANE);
});

test('re-authentication: a rejected assertion records nothing', async () => {
  const ctx = setup();
  addJane(ctx);
  ctx.samlClient.rejectWith = new Error('Invalid signature');
  const { req, res } = await reauthenticate(ctx);

  assert.equal(res.statusCode, 401);
  assert.equal(req.session.reauthAt, undefined);
});

test('re-authentication: without a signed-in session the completion is refused', async () => {
  const ctx = setup();
  addJane(ctx);
  const { req, res } = await reauthenticate(ctx, {});

  assert.equal(res.statusCode, 403);
  assert.equal(req.session.reauthAt, undefined);
});

test('each login gets a different RelayState', async () => {
  const { handler } = setup();
  const first = createRequest();
  const second = createRequest();
  await handler('GET /login')(first, createResponse());
  await handler('GET /login')(second, createResponse());
  assert.notEqual(first.session.saml.relayState, second.session.saml.relayState);
});

test('ACS: a valid assertion is parked and the browser is sent to /auth/saml/complete with a 303', async () => {
  const ctx = setup();
  const res = await postAcs(ctx);

  assert.equal(res.redirectStatus, 303);
  assert.equal(res.redirectedTo, '/auth/saml/complete');
  assert.deepEqual(ctx.samlClient.validations, [{ SAMLResponse: 'base64xml', RelayState: RELAY }]);
  assert.equal(ctx.handoffStore.size, 1);
  assert.equal(ctx.users.rows.length, 0, 'no account is created before the browser completes the login');
});

test('ACS: a rejected assertion (signature, audience, replay, ...) is a 401 and parks nothing', async () => {
  const ctx = setup();
  ctx.samlClient.rejectWith = new Error('Invalid signature');
  const res = await postAcs(ctx);

  assert.equal(res.statusCode, 401);
  assert.equal(res.rendered.view, 'error');
  assert.equal(res.redirectedTo, null);
  assert.equal(ctx.handoffStore.size, 0);
});

test('ACS: missing SAMLResponse or a malformed RelayState is refused without calling the library', async () => {
  const bodies = [
    null, // (undefined would select postAcs's default body)
    {},
    { SAMLResponse: '', RelayState: RELAY },
    { SAMLResponse: ['x'], RelayState: RELAY },
    { SAMLResponse: 'x' },
    { SAMLResponse: 'x', RelayState: 'short' },
    { SAMLResponse: 'x', RelayState: 'G'.repeat(64) },
  ];
  for (const body of bodies) {
    const ctx = setup();
    const res = await postAcs(ctx, body);
    assert.equal(res.statusCode, 401);
    assert.equal(ctx.samlClient.validations.length, 0);
  }
});

test('ACS: an assertion without a usable identifier is refused', async () => {
  for (const assertion of [
    { nameId: undefined, attributes: {} },
    { nameId: '', attributes: {} },
    { nameId: 'x'.repeat(256), attributes: {} },
  ]) {
    const ctx = setup({ assertion });
    const res = await postAcs(ctx);
    assert.equal(res.statusCode, 401);
    assert.equal(ctx.handoffStore.size, 0);
  }
});

test('complete: the same browser that started the login is logged in and the account is created', async () => {
  const ctx = setup();
  await postAcs(ctx);

  const req = createRequest({ session: { saml: { relayState: RELAY } } });
  const res = createResponse();
  await ctx.handler('GET /auth/saml/complete')(req, res);

  assert.equal(res.redirectedTo, '/');
  assert.deepEqual(ctx.users.rows, [
    { id: 1, authProvider: 'saml', externalId: 'persistent-id-1', username: 'persistent-id-1' },
  ]);
  assert.deepEqual(req.session.user, { id: 1, username: 'persistent-id-1' });
  assert.equal(req.session.saml, undefined);
});

test('complete: a second login by the same person reuses the row', async () => {
  const ctx = setup();
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await postAcs(ctx);
    const req = createRequest({ session: { saml: { relayState: RELAY } } });
    const res = createResponse();
    await ctx.handler('GET /auth/saml/complete')(req, res);
    assert.equal(res.redirectedTo, '/');
    assert.equal(req.session.user.id, 1);
  }
  assert.equal(ctx.users.rows.length, 1);
});

test('complete: login CSRF - an assertion posted into a victim browser is not accepted there', async () => {
  const ctx = setup();
  await postAcs(ctx); // attacker's assertion, bound to the attacker's RelayState

  const victim = createRequest({ session: { saml: { relayState: 'b'.repeat(64) } } });
  const res = createResponse();
  await ctx.handler('GET /auth/saml/complete')(victim, res);
  assert.equal(res.statusCode, 401);
  assert.equal(victim.session.user, undefined);

  const victimWithoutLogin = createRequest();
  const res2 = createResponse();
  await ctx.handler('GET /auth/saml/complete')(victimWithoutLogin, res2);
  assert.equal(res2.statusCode, 401);
  assert.equal(victimWithoutLogin.session.user, undefined);
  assert.equal(ctx.users.rows.length, 0);
});

test('complete: a parked assertion can be collected only once', async () => {
  const ctx = setup();
  await postAcs(ctx);

  const first = createResponse();
  await ctx.handler('GET /auth/saml/complete')(createRequest({ session: { saml: { relayState: RELAY } } }), first);
  assert.equal(first.redirectedTo, '/');

  const replay = createResponse();
  await ctx.handler('GET /auth/saml/complete')(createRequest({ session: { saml: { relayState: RELAY } } }), replay);
  assert.equal(replay.statusCode, 401);
});

test('complete: a malformed RelayState in the session is refused', async () => {
  const ctx = setup();
  const res = createResponse();
  await ctx.handler('GET /auth/saml/complete')(createRequest({ session: { saml: { relayState: '__proto__' } } }), res);
  assert.equal(res.statusCode, 401);
});

test('SAML_ID_ATTRIBUTE, when set, is the stable id instead of the NameID', async () => {
  const ctx = setup({
    env: { SAML_ID_ATTRIBUTE: 'employeeId' },
    assertion: { nameId: 'jane@example.com', attributes: { employeeId: 'E-1001' } },
  });
  await postAcs(ctx);
  const req = createRequest({ session: { saml: { relayState: RELAY } } });
  await ctx.handler('GET /auth/saml/complete')(req, createResponse());

  assert.equal(ctx.users.rows[0].externalId, 'E-1001');
  assert.equal(ctx.users.rows[0].username, 'jane@example.com');
});

test('SAML_ID_ATTRIBUTE set but missing from the assertion is refused, not silently replaced by the NameID', async () => {
  const ctx = setup({
    env: { SAML_ID_ATTRIBUTE: 'employeeId' },
    assertion: { nameId: 'jane@example.com', attributes: {} },
  });
  const res = await postAcs(ctx);
  assert.equal(res.statusCode, 401);
});

test('SAML_USERNAME_ATTRIBUTE sets the username on first login; otherwise the NameID', async () => {
  const withAttribute = setup({
    env: { SAML_USERNAME_ATTRIBUTE: 'email' },
    assertion: { nameId: 'opaque-1', attributes: { email: 'jane@example.com' } },
  });
  await postAcs(withAttribute);
  await withAttribute.handler('GET /auth/saml/complete')(
    createRequest({ session: { saml: { relayState: RELAY } } }),
    createResponse(),
  );
  assert.equal(withAttribute.users.rows[0].username, 'jane@example.com');
  assert.equal(withAttribute.users.rows[0].externalId, 'opaque-1');

  const without = setup({ assertion: { nameId: 'opaque-2', attributes: { email: 'x@example.com' } } });
  await postAcs(without);
  await without.handler('GET /auth/saml/complete')(
    createRequest({ session: { saml: { relayState: RELAY } } }),
    createResponse(),
  );
  assert.equal(without.users.rows[0].username, 'opaque-2');
});

test('a username already taken by another account is a 409 and does not log in or link accounts', async () => {
  const users = createFakeUsers();
  users.failNextCreateWith = Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY' });
  const ctx = setup({ users });
  await postAcs(ctx);

  const req = createRequest({ session: { saml: { relayState: RELAY } } });
  const res = createResponse();
  await ctx.handler('GET /auth/saml/complete')(req, res);

  assert.equal(res.statusCode, 409);
  assert.equal(req.session.user, undefined);
});

test('database errors other than duplicates propagate (they become a 500, not a login)', async () => {
  const users = createFakeUsers();
  users.failNextCreateWith = Object.assign(new Error('connection lost'), { code: 'ECONNRESET' });
  const ctx = setup({ users });
  await postAcs(ctx);

  const req = createRequest({ session: { saml: { relayState: RELAY } } });
  await assert.rejects(() => ctx.handler('GET /auth/saml/complete')(req, createResponse()), /connection lost/);
  assert.equal(req.session.user, undefined);
});

test('metadata is served as XML', async () => {
  const { handler } = setup();
  const res = createResponse();
  await handler('GET /auth/saml/metadata')(createRequest(), res);
  assert.equal(res.sent, '<EntityDescriptor/>');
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

// --- CSRF exemption is limited to the ACS ---------------------------------

function runCsrf(middleware, req) {
  let nextArgument = 'not called';
  middleware({ session: {}, get: () => undefined, ...req }, { locals: {} }, (error) => {
    nextArgument = error;
  });
  return nextArgument;
}

test('csrf: only a POST to the exact ACS path skips the token check', () => {
  const middleware = createCsrfProtection({ exemptPostPaths: [ACS] });

  assert.equal(runCsrf(middleware, { method: 'POST', path: ACS, body: {} }), undefined);
  for (const path of ['/logout', '/login', '/auth/saml/callback/', '/AUTH/SAML/CALLBACK', '/auth/saml/complete']) {
    assert.equal(runCsrf(middleware, { method: 'POST', path, body: {} }).status, 403, path);
  }
  assert.equal(runCsrf(middleware, { method: 'PUT', path: ACS, body: {} }).status, 403);
});

test('csrf: without exemptions every POST is checked (default middleware)', () => {
  assert.equal(runCsrf(createCsrfProtection(), { method: 'POST', path: ACS, body: {} }).status, 403);
});
