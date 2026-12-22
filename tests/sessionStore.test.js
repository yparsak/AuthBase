'use strict';

// Integration tests: need MariaDB. Set TEST_DB_* in .env (database name must end in "_test").

const test = require('node:test');
const assert = require('node:assert/strict');
const { promisify } = require('node:util');
const { createTestApp, dbSkipReason } = require('./helpers');
const { MariaDbSessionStore, destroyUserSessions } = require('../app/lib/sessionStore');

function promisifyStore(store) {
  return {
    get: promisify(store.get.bind(store)),
    set: promisify(store.set.bind(store)),
    touch: promisify(store.touch.bind(store)),
    destroy: promisify(store.destroy.bind(store)),
  };
}

const HOUR_MS = 60 * 60 * 1000;

test('MariaDbSessionStore', { skip: dbSkipReason }, async (t) => {
  const ctx = await createTestApp();
  const store = new MariaDbSessionStore(ctx.db, { defaultMaxAgeMs: HOUR_MS, cleanupIntervalMs: HOUR_MS });
  const sessions = promisifyStore(store);
  t.after(async () => {
    store.close();
    await ctx.stop();
  });

  await t.test('set then get returns the stored session', async () => {
    await sessions.set('sid-a', { cookie: { expires: new Date(Date.now() + HOUR_MS) }, user: { id: 7 } });
    const found = await sessions.get('sid-a');
    assert.equal(found.user.id, 7);
  });

  await t.test('get on an unknown id returns null', async () => {
    assert.equal(await sessions.get('sid-missing'), null);
  });

  await t.test('set overwrites an existing session', async () => {
    const cookie = { expires: new Date(Date.now() + HOUR_MS) };
    await sessions.set('sid-b', { cookie, value: 1 });
    await sessions.set('sid-b', { cookie, value: 2 });
    assert.equal((await sessions.get('sid-b')).value, 2);
  });

  await t.test('expired sessions are not returned', async () => {
    await sessions.set('sid-expired', { cookie: { expires: new Date(Date.now() - 1000) } });
    assert.equal(await sessions.get('sid-expired'), null);
  });

  await t.test('sessions without a cookie expiry fall back to the default max age', async () => {
    await sessions.set('sid-default', { cookie: {} });
    const [row] = await ctx.db.query('SELECT expires_at FROM sessions WHERE sid = ?', ['sid-default']);
    const remaining = row.expires_at - Date.now();
    assert.ok(remaining > HOUR_MS - 5000 && remaining <= HOUR_MS);
  });

  await t.test('touch extends the expiry', async () => {
    await sessions.set('sid-touch', { cookie: { expires: new Date(Date.now() + 1000) } });
    await sessions.touch('sid-touch', { cookie: { expires: new Date(Date.now() + HOUR_MS) } });
    const [row] = await ctx.db.query('SELECT expires_at FROM sessions WHERE sid = ?', ['sid-touch']);
    assert.ok(row.expires_at - Date.now() > HOUR_MS - 5000);
  });

  await t.test('destroy removes the session', async () => {
    await sessions.set('sid-gone', { cookie: { expires: new Date(Date.now() + HOUR_MS) } });
    await sessions.destroy('sid-gone');
    assert.equal(await sessions.get('sid-gone'), null);
  });

  await t.test('deleteExpired removes only expired rows', async () => {
    await sessions.set('sid-old', { cookie: { expires: new Date(Date.now() - 1000) } });
    await sessions.set('sid-live', { cookie: { expires: new Date(Date.now() + HOUR_MS) } });
    await store.deleteExpired();
    const rows = await ctx.db.query("SELECT sid FROM sessions WHERE sid IN ('sid-old', 'sid-live')");
    assert.deepEqual(rows.map((row) => row.sid), ['sid-live']);
  });

  await t.test('unreadable session data is discarded, not thrown', async () => {
    await ctx.db.query(
      "INSERT INTO sessions (sid, data, expires_at) VALUES ('sid-corrupt', '{not json', ?)",
      [Date.now() + HOUR_MS],
    );
    assert.equal(await sessions.get('sid-corrupt'), null);
    const rows = await ctx.db.query("SELECT sid FROM sessions WHERE sid = 'sid-corrupt'");
    assert.equal(rows.length, 0);
  });

  await t.test('session ids are compared case-sensitively', async () => {
    await sessions.set('AbC', { cookie: { expires: new Date(Date.now() + HOUR_MS) }, value: 'upper' });
    assert.equal(await sessions.get('abc'), null);
    assert.equal((await sessions.get('AbC')).value, 'upper');
  });

  await t.test('destroyUserSessions ends every session of that user only', async () => {
    const cookie = { expires: new Date(Date.now() + HOUR_MS) };
    await sessions.set('sid-u1a', { cookie, user: { id: 101 } });
    await sessions.set('sid-u1b', { cookie, user: { id: 101 } });
    await sessions.set('sid-u2', { cookie, user: { id: 102 } });

    await destroyUserSessions(ctx.db, 101);

    assert.equal(await sessions.get('sid-u1a'), null);
    assert.equal(await sessions.get('sid-u1b'), null);
    assert.ok(await sessions.get('sid-u2'));
  });
});
