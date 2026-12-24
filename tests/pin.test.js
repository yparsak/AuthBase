'use strict';

// Unit tests for the PIN service with a fake user store and a fake hasher.
// No database or bcrypt needed.

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildConfig } = require('./buildConfig');
const { createPinService, STATUS, REASON } = require('../app/lib/pin');

const PIN_ENV = { PIN_ENABLED: 'true', PIN_PEPPER: 'p'.repeat(40), PIN_MAX_ATTEMPTS: '3', PIN_EXPIRY_DAYS: '90' };

// Same observable behaviour as the SQL in userRepository.js.
function createFakeUsers(initial = {}) {
  const row = {
    pinHash: null,
    failedAttempts: 0,
    isLocked: false,
    isExpired: false,
    ...initial,
  };
  return {
    row,
    async findPinState(id, expiryDays) {
      if (id !== 1) return null;
      return { ...row, isExpired: expiryDays > 0 && row.isExpired };
    },
    async setPinHash(id, pinHash) {
      Object.assign(row, { pinHash, failedAttempts: 0, isLocked: false, isExpired: false });
    },
    async reservePinAttempt(id, max) {
      if (row.isLocked || row.failedAttempts >= max) return false;
      row.failedAttempts += 1;
      return true;
    },
    async clearPinFailures() {
      if (!row.isLocked) row.failedAttempts = 0;
    },
    async lockPinIfExhausted(id, max) {
      if (row.failedAttempts >= max) row.isLocked = true;
    },
  };
}

const fakeHasher = {
  async hash(value) {
    return `hash(${value})`;
  },
  async compare(value, hash) {
    return hash === `hash(${value})`;
  },
};

function setup({ env = {}, row } = {}) {
  const config = buildConfig({ ...PIN_ENV, ...env });
  const users = createFakeUsers(row);
  const pin = createPinService(config, { users, hasher: fakeHasher });
  return { pin, users, config };
}

/** A user whose PIN is already set to `value`. */
async function setupWithPin(value = '13579', options) {
  const ctx = setup(options);
  assert.equal((await ctx.pin.reset(1, value)).ok, true);
  return ctx;
}

test('a user who never set a PIN is on the default and cannot verify, even with 00000', async () => {
  const { pin, users } = setup();
  assert.equal(await pin.getStatus(1), STATUS.DEFAULT);

  for (const attempt of ['00000', '12345', undefined]) {
    const result = await pin.verify(1, attempt);
    assert.equal(result.ok, false);
    assert.equal(result.reason, REASON.MUST_CHANGE);
  }
  assert.equal(users.row.failedAttempts, 0, 'no attempt is consumed while on the default');
});

test('the stored value is a keyed digest, never the PIN itself', async () => {
  const { users } = await setupWithPin('13579');
  assert.doesNotMatch(users.row.pinHash, /13579/);
  assert.match(users.row.pinHash, /^hash\([0-9a-f]{64}\)$/);
});

test('verify: correct PIN passes and is not remembered (every call needs the PIN)', async () => {
  const { pin } = await setupWithPin('13579');
  assert.deepEqual(await pin.verify(1, '13579'), { ok: true });
  assert.deepEqual(await pin.verify(1, '13579'), { ok: true });
  assert.equal((await pin.verify(1, undefined)).reason, REASON.INVALID_FORMAT);
});

test('verify: malformed input is rejected without using an attempt', async () => {
  const { pin, users } = await setupWithPin('13579');
  for (const bad of ['1357', '135790', 'abcde', '1357a', ' 13579', 13579, null, '']) {
    assert.equal((await pin.verify(1, bad)).reason, REASON.INVALID_FORMAT, String(bad));
  }
  assert.equal(users.row.failedAttempts, 0);
});

test('verify: wrong PINs count down and lock at exactly PIN_MAX_ATTEMPTS', async () => {
  const { pin, users } = await setupWithPin('13579');

  const first = await pin.verify(1, '24680');
  assert.equal(first.reason, REASON.INCORRECT);
  assert.equal(first.attemptsRemaining, 2);

  const second = await pin.verify(1, '24680');
  assert.equal(second.attemptsRemaining, 1);

  const third = await pin.verify(1, '24680');
  assert.equal(third.reason, REASON.LOCKED);
  assert.equal(users.row.isLocked, true);
  assert.equal(await pin.getStatus(1), STATUS.LOCKED);
});

test('verify: once locked, even the correct PIN is refused', async () => {
  const { pin } = await setupWithPin('13579');
  for (let i = 0; i < 3; i += 1) await pin.verify(1, '24680');

  const result = await pin.verify(1, '13579');
  assert.equal(result.ok, false);
  assert.equal(result.reason, REASON.LOCKED);
});

test('verify: a correct PIN resets the failure counter', async () => {
  const { pin, users } = await setupWithPin('13579');
  await pin.verify(1, '24680');
  await pin.verify(1, '24680');
  assert.equal(users.row.failedAttempts, 2);

  assert.equal((await pin.verify(1, '13579')).ok, true);
  assert.equal(users.row.failedAttempts, 0);
  assert.equal((await pin.verify(1, '24680')).attemptsRemaining, 2);
});

test('verify: parallel guesses cannot exceed the limit', async () => {
  const { pin, users } = await setupWithPin('13579');
  const results = await Promise.all(Array.from({ length: 20 }, () => pin.verify(1, '24680')));

  assert.equal(users.row.failedAttempts, 3, 'only PIN_MAX_ATTEMPTS attempts are ever reserved');
  assert.equal(results.filter((r) => r.reason === REASON.INCORRECT || r.reason === REASON.LOCKED).length, 20);
  assert.equal(users.row.isLocked, true);
});

test('expired PIN: verify is refused until it is changed', async () => {
  const { pin, users } = await setupWithPin('13579');
  users.row.isExpired = true;

  assert.equal(await pin.getStatus(1), STATUS.EXPIRED);
  assert.equal((await pin.verify(1, '13579')).reason, REASON.MUST_CHANGE);
});

test('PIN_EXPIRY_DAYS=0 means a PIN never expires', async () => {
  const { pin, users } = await setupWithPin('13579', { env: { PIN_EXPIRY_DAYS: '0' } });
  users.row.isExpired = true;
  assert.equal(await pin.getStatus(1), STATUS.OK);
});

test('change: a user on the default sets a first PIN without a current PIN', async () => {
  const { pin } = setup();
  const result = await pin.change(1, { newPin: '13579' });
  assert.equal(result.ok, true);
  assert.equal(await pin.getStatus(1), STATUS.OK);
  assert.equal((await pin.verify(1, '13579')).ok, true);
});

test('change: needs the correct current PIN, and a wrong one counts toward the lockout', async () => {
  const { pin, users } = await setupWithPin('13579');

  const wrong = await pin.change(1, { currentPin: '24680', newPin: '97531' });
  assert.equal(wrong.ok, false);
  assert.equal(wrong.reason, REASON.INCORRECT);
  assert.equal(users.row.failedAttempts, 1);
  assert.equal((await pin.verify(1, '97531')).ok, false, 'the PIN did not change');

  const right = await pin.change(1, { currentPin: '13579', newPin: '97531' });
  assert.equal(right.ok, true);
  assert.equal((await pin.verify(1, '97531')).ok, true);
});

test('change: the change form cannot be used to brute-force past the lockout', async () => {
  const { pin } = await setupWithPin('13579');
  for (let i = 0; i < 3; i += 1) await pin.change(1, { currentPin: '24680', newPin: '97531' });

  assert.equal((await pin.change(1, { currentPin: '13579', newPin: '97531' })).reason, REASON.LOCKED);
  assert.equal((await pin.verify(1, '13579')).reason, REASON.LOCKED);
});

test('change: an expired PIN can be changed with the current PIN', async () => {
  const { pin, users } = await setupWithPin('13579');
  users.row.isExpired = true;

  assert.equal((await pin.change(1, { currentPin: '13579', newPin: '97531' })).ok, true);
  assert.equal(await pin.getStatus(1), STATUS.OK);
});

test('change: weak or invalid new PINs are refused and use no attempt', async () => {
  const { pin, users } = await setupWithPin('13579');

  for (const newPin of ['00000', '11111', '12345', '54321', '1234', 'abcde', undefined]) {
    const result = await pin.change(1, { currentPin: '13579', newPin });
    assert.equal(result.reason, REASON.INVALID_NEW_PIN, String(newPin));
    assert.ok(result.message);
  }
  const same = await pin.change(1, { currentPin: '13579', newPin: '13579' });
  assert.equal(same.reason, REASON.INVALID_NEW_PIN);
  assert.equal((await pin.verify(1, '13579')).ok, true);
  assert.equal(users.row.failedAttempts, 0);
});

test('PIN_DEFAULT is the refused default, whatever its value', async () => {
  const { pin } = setup({ env: { PIN_DEFAULT: '24680' } });
  assert.equal((await pin.change(1, { newPin: '24680' })).reason, REASON.INVALID_NEW_PIN);
  assert.equal((await pin.change(1, { newPin: '00000' })).ok, false, '00000 is a straight run, so still weak');
});

test('reset: sets a new PIN without the old one and clears a lock', async () => {
  const { pin, users } = await setupWithPin('13579');
  for (let i = 0; i < 3; i += 1) await pin.verify(1, '24680');
  assert.equal(await pin.getStatus(1), STATUS.LOCKED);

  assert.equal((await pin.reset(1, '97531')).ok, true);
  assert.equal(users.row.isLocked, false);
  assert.equal(users.row.failedAttempts, 0);
  assert.equal((await pin.verify(1, '97531')).ok, true);
});

test('reset: weak PINs are refused', async () => {
  const { pin } = setup();
  assert.equal((await pin.reset(1, '00000')).reason, REASON.INVALID_NEW_PIN);
  assert.equal((await pin.reset(1, '12345')).reason, REASON.INVALID_NEW_PIN);
});

test('an unknown user is an error, not a pass', async () => {
  const { pin } = setup();
  await assert.rejects(() => pin.verify(2, '13579'), /Unknown user/);
});

test('a different pepper does not accept the same PIN (rotating the pepper invalidates PINs)', async () => {
  const first = await setupWithPin('13579');
  const config = buildConfig({ ...PIN_ENV, PIN_PEPPER: 'q'.repeat(40) });
  const rotated = createPinService(config, { users: first.users, hasher: fakeHasher });

  assert.equal((await rotated.verify(1, '13579')).ok, false);
});
