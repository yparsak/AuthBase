'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHandoffStore } = require('../app/lib/auth/handoffStore');

test('take returns the value once, then nothing', () => {
  const store = createHandoffStore();
  store.put('k', { a: 1 });
  assert.deepEqual(store.take('k'), { a: 1 });
  assert.equal(store.take('k'), null);
});

test('an unknown key returns null', () => {
  assert.equal(createHandoffStore().take('missing'), null);
});

test('an expired entry is not returned and is removed', () => {
  let time = 1000;
  const store = createHandoffStore({ ttlMs: 60000, now: () => time });
  store.put('k', 'v');
  time += 60000;
  assert.equal(store.take('k'), null);
  assert.equal(store.size, 0);
});

test('expired entries are swept when a new one is stored', () => {
  let time = 0;
  const store = createHandoffStore({ ttlMs: 10, now: () => time });
  store.put('old', 1);
  time = 11;
  store.put('new', 2);
  assert.equal(store.size, 1);
  assert.equal(store.take('new'), 2);
});
