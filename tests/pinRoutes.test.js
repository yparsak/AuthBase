'use strict';

// Unit tests for the PIN routes and the requirePin guard with a fake PIN
// service and fake request/response objects. No database or HTTP server needed.

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildConfig } = require('./buildConfig');
const { createPinRouter } = require('../app/routes/pin');
const { createRequirePin } = require('../app/lib/auth/guards');
const { REAUTH_WINDOW_MS } = require('../app/lib/auth/sessionLifecycle');
const { STATUS, REASON } = require('../app/lib/pin');

const PIN_ENV = { PIN_ENABLED: 'true', PIN_PEPPER: 'p'.repeat(40) };
const USER = { id: 7, username: 'jane' };

function createFakePinService() {
  return {
    status: STATUS.OK,
    verifyResult: { ok: true },
    changeResult: { ok: true },
    calls: [],
    async getStatus() {
      return this.status;
    },
    async verify(userId, pin) {
      this.calls.push(['verify', userId, pin]);
      return this.verifyResult;
    },
    async change(userId, input) {
      this.calls.push(['change', userId, input]);
      return this.changeResult;
    },
    async reset(userId, newPin) {
      this.calls.push(['reset', userId, newPin]);
      return { ok: true };
    },
  };
}

function createRequest({ session = { user: USER }, body = {} } = {}) {
  return { session: { ...session }, body };
}

function createResponse() {
  return {
    statusCode: 200,
    redirectedTo: null,
    rendered: null,
    json_: null,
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
    json(payload) {
      this.json_ = payload;
    },
  };
}

function setup({ reauth, env = {} } = {}) {
  const config = buildConfig({ ...PIN_ENV, ...env });
  const pinService = createFakePinService();
  const authProvider = {
    reauth: reauth || { mode: 'password', verify: async (req) => req.body.password === 'right-password' },
  };
  const router = createPinRouter(config, { pinService, authProvider });

  const routes = {};
  for (const layer of router.stack) {
    if (!layer.route) continue;
    for (const method of Object.keys(layer.route.methods)) {
      routes[`${method.toUpperCase()} ${layer.route.path}`] = layer.route.stack.map((l) => l.handle);
    }
  }
  const handler = (key) => routes[key].at(-1);
  return { pinService, routes, handler, authProvider };
}

test('registers exactly the PIN routes, each behind requireAuth', () => {
  const { routes } = setup();
  assert.deepEqual(Object.keys(routes).sort(), [
    'GET /pin/change',
    'GET /pin/reset',
    'GET /pin/reset/reauth',
    'POST /pin/change',
    'POST /pin/demo-sign',
    'POST /pin/reset',
    'POST /pin/verify',
  ]);

  for (const handlers of Object.values(routes)) {
    const res = createResponse();
    let nextCalled = false;
    handlers[0]({ session: {} }, res, () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(res.redirectedTo, '/login');
  }
});

test('POST /pin/verify: success uses the JSON envelope', async () => {
  const { handler, pinService } = setup();
  const res = createResponse();
  await handler('POST /pin/verify')(createRequest({ body: { pin: '13579' } }), res);

  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json_, { success: true, message: 'PIN verified.', data: {} });
  assert.deepEqual(pinService.calls[0], ['verify', 7, '13579']);
});

test('POST /pin/verify: failures use the error envelope and a 400/403 status', async () => {
  const { handler, pinService } = setup();

  pinService.verifyResult = { ok: false, reason: REASON.INCORRECT, message: 'Incorrect PIN.', attemptsRemaining: 2 };
  let res = createResponse();
  await handler('POST /pin/verify')(createRequest({ body: { pin: '24680' } }), res);
  assert.equal(res.statusCode, 403);
  assert.deepEqual(res.json_, {
    success: false,
    message: 'Incorrect PIN.',
    error: { code: 'incorrect', attemptsRemaining: 2 },
  });

  pinService.verifyResult = { ok: false, reason: REASON.INVALID_FORMAT, message: 'PIN must be exactly 5 digits.' };
  res = createResponse();
  await handler('POST /pin/verify')(createRequest({ body: { pin: 'x' } }), res);
  assert.equal(res.statusCode, 400);
  assert.equal(res.json_.success, false);
});

test('POST /pin/verify: the PIN is not stored in the session', async () => {
  const { handler } = setup();
  const req = createRequest({ body: { pin: '13579' } });
  await handler('POST /pin/verify')(req, createResponse());
  assert.equal(JSON.stringify(req.session).includes('13579'), false);
});

test('GET /pin/change: asks for the current PIN unless the user is on the default', async () => {
  const { handler, pinService } = setup();

  let res = createResponse();
  await handler('GET /pin/change')(createRequest(), res);
  assert.equal(res.rendered.view, 'pin-change');
  assert.equal(res.rendered.locals.requiresCurrentPin, true);

  pinService.status = STATUS.DEFAULT;
  res = createResponse();
  await handler('GET /pin/change')(createRequest(), res);
  assert.equal(res.rendered.locals.requiresCurrentPin, false);
});

test('GET /pin/change: a locked PIN goes to the reset page', async () => {
  const { handler, pinService } = setup();
  pinService.status = STATUS.LOCKED;
  const res = createResponse();
  await handler('GET /pin/change')(createRequest(), res);
  assert.equal(res.redirectedTo, '/pin/reset');
});

test('POST /pin/change: success; mismatched confirmation never reaches the service', async () => {
  const { handler, pinService } = setup();

  let res = createResponse();
  await handler('POST /pin/change')(
    createRequest({ body: { currentPin: '13579', newPin: '97531', newPinConfirm: '97532' } }),
    res,
  );
  assert.equal(res.statusCode, 400);
  assert.equal(pinService.calls.length, 0);

  res = createResponse();
  await handler('POST /pin/change')(
    createRequest({ body: { currentPin: '13579', newPin: '97531', newPinConfirm: '97531' } }),
    res,
  );
  assert.equal(res.rendered.view, 'pin-done');
  assert.deepEqual(pinService.calls[0], ['change', 7, { currentPin: '13579', newPin: '97531' }]);
});

test('POST /pin/change: a wrong current PIN is 403 on that field; a weak new PIN is 400 on its field', async () => {
  const { handler, pinService } = setup();
  const body = { currentPin: '24680', newPin: '97531', newPinConfirm: '97531' };

  pinService.changeResult = { ok: false, reason: REASON.INCORRECT, message: 'Incorrect PIN.' };
  let res = createResponse();
  await handler('POST /pin/change')(createRequest({ body }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.rendered.locals.errors.currentPin, 'Incorrect PIN.');

  pinService.changeResult = { ok: false, reason: REASON.INVALID_NEW_PIN, message: 'Too easy.' };
  res = createResponse();
  await handler('POST /pin/change')(createRequest({ body }), res);
  assert.equal(res.statusCode, 400);
  assert.equal(res.rendered.locals.errors.newPin, 'Too easy.');
});

test('POST /pin/change: locking during the attempt redirects to reset', async () => {
  const { handler, pinService } = setup();
  pinService.changeResult = { ok: false, reason: REASON.LOCKED, message: 'locked' };
  const res = createResponse();
  await handler('POST /pin/change')(
    createRequest({ body: { currentPin: '24680', newPin: '97531', newPinConfirm: '97531' } }),
    res,
  );
  assert.equal(res.redirectedTo, '/pin/reset');
});

test('reset (local): the account password is required', async () => {
  const { handler, pinService } = setup();
  const body = { password: 'wrong', newPin: '97531', newPinConfirm: '97531' };

  let res = createResponse();
  await handler('POST /pin/reset')(createRequest({ body }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.rendered.locals.errors.password, 'Password is incorrect.');
  assert.equal(pinService.calls.length, 0);

  res = createResponse();
  await handler('POST /pin/reset')(createRequest({ body: { ...body, password: 'right-password' } }), res);
  assert.equal(res.rendered.view, 'pin-done');
  assert.deepEqual(pinService.calls[0], ['reset', 7, '97531']);
});

test('reset: weak PIN or mismatch is refused before the password is even checked', async () => {
  let verifyCalls = 0;
  const { handler, pinService } = setup({
    reauth: { mode: 'password', verify: async () => { verifyCalls += 1; return true; } },
  });

  for (const [newPin, newPinConfirm] of [['12345', '12345'], ['00000', '00000'], ['97531', '97532']]) {
    const res = createResponse();
    await handler('POST /pin/reset')(createRequest({ body: { password: 'x', newPin, newPinConfirm } }), res);
    assert.equal(res.statusCode, 400, newPin + newPinConfirm);
  }
  assert.equal(verifyCalls, 0);
  assert.equal(pinService.calls.length, 0);
});

test('reset (okta/saml): needs a fresh re-authentication, and it works once', async () => {
  const start = async (req, res) => res.redirect('https://idp.example.com/login');
  const { handler, pinService } = setup({ reauth: { mode: 'redirect', start } });
  const body = { newPin: '97531', newPinConfirm: '97531' };

  // Page shows the "sign in again" step until the user has re-authenticated.
  let res = createResponse();
  await handler('GET /pin/reset')(createRequest(), res);
  assert.equal(res.rendered.locals.isReauthenticated, false);

  // No re-authentication: refused.
  res = createResponse();
  await handler('POST /pin/reset')(createRequest({ body }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(pinService.calls.length, 0);

  // Re-authenticated just now: accepted, and the proof is used up.
  const session = { user: USER, reauthAt: Date.now() };
  res = createResponse();
  const req = createRequest({ session, body });
  await handler('POST /pin/reset')(req, res);
  assert.equal(res.rendered.view, 'pin-done');
  assert.equal(req.session.reauthAt, undefined);

  res = createResponse();
  await handler('POST /pin/reset')(createRequest({ session: { user: USER }, body }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(pinService.calls.filter(([name]) => name === 'reset').length, 1);
});

test('reset (okta/saml): a re-authentication older than the window is refused', async () => {
  const { handler, pinService } = setup({ reauth: { mode: 'redirect', start: async () => {} } });
  const session = { user: USER, reauthAt: Date.now() - REAUTH_WINDOW_MS - 1000 };
  const res = createResponse();
  await handler('POST /pin/reset')(
    createRequest({ session, body: { newPin: '97531', newPinConfirm: '97531' } }),
    res,
  );
  assert.equal(res.statusCode, 403);
  assert.equal(pinService.calls.length, 0);
});

test('reset: a typo in the new PIN does not use up the re-authentication', async () => {
  const { handler } = setup({ reauth: { mode: 'redirect', start: async () => {} } });
  const req = createRequest({
    session: { user: USER, reauthAt: Date.now() },
    body: { newPin: '12345', newPinConfirm: '12345' },
  });
  await handler('POST /pin/reset')(req, createResponse());
  assert.equal(typeof req.session.reauthAt, 'number');
});

test('GET /pin/reset/reauth: starts the provider sign-in for okta/saml, 404 for local', async () => {
  let started = 0;
  const redirect = setup({
    reauth: { mode: 'redirect', start: async (req, res) => { started += 1; res.redirect('https://idp'); } },
  });
  const res = createResponse();
  await redirect.handler('GET /pin/reset/reauth')(createRequest(), res, () => assert.fail('next called'));
  assert.equal(started, 1);
  assert.equal(res.redirectedTo, 'https://idp');

  const local = setup();
  let nextCalled = false;
  await local.handler('GET /pin/reset/reauth')(createRequest(), createResponse(), () => { nextCalled = true; });
  assert.equal(nextCalled, true, 'falls through to the 404 handler');
});

test('requirePin: passes straight through when PINs are disabled', async () => {
  const requirePin = createRequirePin(null);
  let nextCalled = false;
  await requirePin(createRequest(), createResponse(), () => { nextCalled = true; });
  assert.equal(nextCalled, true);
});

test('requirePin: checks the PIN in the body every time', async () => {
  const pinService = createFakePinService();
  const requirePin = createRequirePin(pinService);

  for (let i = 0; i < 2; i += 1) {
    let nextCalled = false;
    await requirePin(createRequest({ body: { pin: '13579' } }), createResponse(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);
  }
  assert.equal(pinService.calls.length, 2, 'no caching between actions');
});

test('requirePin: wrong PIN is a 403 and does not continue', async () => {
  const pinService = createFakePinService();
  pinService.verifyResult = { ok: false, reason: REASON.INCORRECT, message: 'Incorrect PIN.' };
  const res = createResponse();
  let nextCalled = false;
  await createRequirePin(pinService)(createRequest({ body: { pin: '24680' } }), res, () => { nextCalled = true; });

  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 403);
  assert.equal(res.rendered.locals.message, 'Incorrect PIN.');
});

test('requirePin: must-change goes to /pin/change, locked goes to /pin/reset', async () => {
  const pinService = createFakePinService();
  const requirePin = createRequirePin(pinService);

  pinService.verifyResult = { ok: false, reason: REASON.MUST_CHANGE };
  let res = createResponse();
  await requirePin(createRequest(), res, () => assert.fail('next called'));
  assert.equal(res.redirectedTo, '/pin/change');

  pinService.verifyResult = { ok: false, reason: REASON.LOCKED };
  res = createResponse();
  await requirePin(createRequest(), res, () => assert.fail('next called'));
  assert.equal(res.redirectedTo, '/pin/reset');
});

test('requirePin: a service error goes to next(error), never to a pass', async () => {
  const pinService = createFakePinService();
  pinService.verify = async () => { throw new Error('db down'); };
  let received = null;
  await createRequirePin(pinService)(createRequest(), createResponse(), (error) => { received = error; });
  assert.match(received.message, /db down/);
});
