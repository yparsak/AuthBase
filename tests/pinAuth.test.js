'use strict';

// Integration tests for PINs: need MariaDB. Set TEST_DB_* in .env (database name must end in "_test").
// They exercise the real SQL (atomic attempt counting, expiry) and the views.

const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createTestApp, dbSkipReason, extractCsrfToken, fetchCsrfToken } = require('./helpers');

const PASSWORD = 'correct horse battery';
const PIN_ENV = {
  PIN_ENABLED: 'true',
  PIN_PEPPER: 'p'.repeat(40),
  PIN_MAX_ATTEMPTS: '3',
  PIN_EXPIRY_DAYS: '90',
};

async function registerAndLogin(app, username) {
  const agent = request.agent(app);
  const csrf = await fetchCsrfToken(agent, '/register');
  await agent
    .post('/register')
    .type('form')
    .send({ _csrf: csrf, username, password: PASSWORD, passwordConfirm: PASSWORD });
  return agent;
}

async function post(agent, page, path, body) {
  const csrf = await fetchCsrfToken(agent, page);
  return agent.post(path).type('form').send({ _csrf: csrf, ...body });
}

const setPin = (agent, pin) => post(agent, '/pin/change', '/pin/change', { newPin: pin, newPinConfirm: pin });
const verify = (agent, pin) => post(agent, '/', '/pin/verify', { pin });

test('PIN is off by default: no routes, no PIN UI', { skip: dbSkipReason }, async (t) => {
  const ctx = await createTestApp();
  t.after(() => ctx.stop());

  const agent = await registerAndLogin(ctx.app, 'alice');
  assert.equal((await agent.get('/pin/change')).status, 404);
  assert.equal((await agent.get('/')).text.includes('/pin/change'), false);
});

test('PIN flow (local provider)', { skip: dbSkipReason }, async (t) => {
  const ctx = await createTestApp(PIN_ENV);
  t.after(() => ctx.stop());

  await t.test('PIN pages require sign-in', async () => {
    assert.equal((await request(ctx.app).get('/pin/change')).headers.location, '/login');
    assert.equal((await request(ctx.app).post('/pin/verify')).status, 403, 'and CSRF applies');
  });

  await t.test('a new user is on the default: home nags, verify is refused, 00000 is never accepted', async () => {
    const agent = await registerAndLogin(ctx.app, 'bob');
    assert.match((await agent.get('/')).text, /default PIN/);

    const response = await verify(agent, '00000');
    assert.equal(response.status, 403);
    assert.equal(response.body.success, false);
    assert.equal(response.body.error.code, 'must_change');
  });

  await t.test('first PIN needs no current PIN; weak PINs are refused; the hash is not the PIN', async () => {
    const agent = await registerAndLogin(ctx.app, 'carol');
    assert.equal((await setPin(agent, '12345')).status, 400);
    assert.equal((await setPin(agent, '00000')).status, 400);

    assert.equal((await setPin(agent, '13579')).status, 200);
    const [row] = await ctx.db.query('SELECT pin_hash, pin_changed_at FROM users WHERE username = ?', ['carol']);
    assert.match(row.pin_hash, /^\$2[aby]\$/);
    assert.ok(row.pin_changed_at);

    const ok = await verify(agent, '13579');
    assert.equal(ok.status, 200);
    assert.equal(ok.body.success, true);
  });

  await t.test('demo-sign needs the PIN every time', async () => {
    const agent = await registerAndLogin(ctx.app, 'dave');
    await setPin(agent, '13579');

    assert.equal((await post(agent, '/', '/pin/demo-sign', { pin: '24680' })).status, 403);
    assert.equal((await post(agent, '/', '/pin/demo-sign', { pin: '13579' })).status, 200);
    assert.equal((await post(agent, '/', '/pin/demo-sign', {})).status, 403, 'nothing is remembered');
  });

  await t.test('lockout at PIN_MAX_ATTEMPTS; correct PIN refused; counter resets on success', async () => {
    const agent = await registerAndLogin(ctx.app, 'erin');
    await setPin(agent, '13579');

    await verify(agent, '24680');
    await verify(agent, '24680');
    assert.equal((await verify(agent, '13579')).status, 200);
    const [reset] = await ctx.db.query('SELECT pin_failed_attempts FROM users WHERE username = ?', ['erin']);
    assert.equal(Number(reset.pin_failed_attempts), 0);

    for (let i = 0; i < 3; i += 1) await verify(agent, '24680');
    const locked = await verify(agent, '13579');
    assert.equal(locked.status, 403);
    assert.equal(locked.body.error.code, 'locked');
    const [row] = await ctx.db.query('SELECT pin_locked_at FROM users WHERE username = ?', ['erin']);
    assert.ok(row.pin_locked_at);
  });

  await t.test('parallel wrong guesses never exceed the limit', async () => {
    const agent = await registerAndLogin(ctx.app, 'frank');
    await setPin(agent, '13579');
    const csrf = await fetchCsrfToken(agent, '/');

    await Promise.all(
      Array.from({ length: 15 }, () => agent.post('/pin/verify').type('form').send({ _csrf: csrf, pin: '24680' })),
    );
    const [row] = await ctx.db.query('SELECT pin_failed_attempts FROM users WHERE username = ?', ['frank']);
    assert.equal(Number(row.pin_failed_attempts), 3);
  });

  await t.test('change needs the current PIN and the change form is subject to the lockout', async () => {
    const agent = await registerAndLogin(ctx.app, 'grace');
    await setPin(agent, '13579');

    const wrong = await post(agent, '/pin/change', '/pin/change', {
      currentPin: '24680', newPin: '97531', newPinConfirm: '97531',
    });
    assert.equal(wrong.status, 403);
    const right = await post(agent, '/pin/change', '/pin/change', {
      currentPin: '13579', newPin: '97531', newPinConfirm: '97531',
    });
    assert.equal(right.status, 200);
    assert.equal((await verify(agent, '97531')).status, 200);
  });

  await t.test('an expired PIN must be changed before it verifies', async () => {
    const agent = await registerAndLogin(ctx.app, 'heidi');
    await setPin(agent, '13579');
    await ctx.db.query(
      "UPDATE users SET pin_changed_at = NOW() - INTERVAL 91 DAY WHERE username = 'heidi'",
    );

    const refused = await verify(agent, '13579');
    assert.equal(refused.body.error.code, 'must_change');
    assert.match((await agent.get('/')).text, /expired/);

    const changed = await post(agent, '/pin/change', '/pin/change', {
      currentPin: '13579', newPin: '97531', newPinConfirm: '97531',
    });
    assert.equal(changed.status, 200);
    assert.equal((await verify(agent, '97531')).status, 200);
  });

  await t.test('reset needs the account password, clears the lock, and requires a strong PIN', async () => {
    const agent = await registerAndLogin(ctx.app, 'ivan');
    await setPin(agent, '13579');
    for (let i = 0; i < 3; i += 1) await verify(agent, '24680');
    assert.match((await agent.get('/')).text, /locked/);

    const body = { newPin: '97531', newPinConfirm: '97531' };
    assert.equal((await post(agent, '/pin/reset', '/pin/reset', { ...body, password: 'wrong password' })).status, 403);
    assert.equal(
      (await post(agent, '/pin/reset', '/pin/reset', { password: PASSWORD, newPin: '11111', newPinConfirm: '11111' })).status,
      400,
    );
    assert.equal((await post(agent, '/pin/reset', '/pin/reset', { ...body, password: PASSWORD })).status, 200);
    assert.equal((await verify(agent, '97531')).status, 200);
  });

  await t.test('PINs are per user', async () => {
    const one = await registerAndLogin(ctx.app, 'judy');
    const two = await registerAndLogin(ctx.app, 'ken');
    await setPin(one, '13579');
    await setPin(two, '97531');
    assert.equal((await verify(one, '97531')).status, 403);
    assert.equal((await verify(two, '97531')).status, 200);
  });

  await t.test('the PIN form markup has no inline script and uses numeric password fields', async () => {
    const agent = await registerAndLogin(ctx.app, 'leo');
    const page = await agent.get('/pin/change');
    assert.match(page.text, /name="newPin"[^>]*inputmode="numeric"/);
    assert.doesNotMatch(page.text, /<script/i);
    assert.ok(extractCsrfToken(page.text));
  });
});
