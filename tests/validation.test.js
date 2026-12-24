'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateUsername,
  validatePassword,
  validateRegistration,
  validateLogin,
  PASSWORD_MIN_LENGTH,
  PASSWORD_MAX_BYTES,
} = require('../app/lib/validation');

test('username: accepts letters, digits, dot, dash, underscore', () => {
  assert.equal(validateUsername('Alice_01.x-y'), null);
});

test('username: rejects missing, short, long, and odd characters', () => {
  assert.ok(validateUsername(''));
  assert.ok(validateUsername(undefined));
  assert.ok(validateUsername('ab'));
  assert.ok(validateUsername('a'.repeat(31)));
  assert.ok(validateUsername('bad name'));
  assert.ok(validateUsername('<script>'));
  assert.ok(validateUsername(['alice']));
});

test('password: enforces minimum length', () => {
  assert.ok(validatePassword('a'.repeat(PASSWORD_MIN_LENGTH - 1)));
  assert.equal(validatePassword('a'.repeat(PASSWORD_MIN_LENGTH)), null);
});

test('password: enforces the 72 byte bcrypt limit in bytes, not characters', () => {
  assert.equal(validatePassword('a'.repeat(PASSWORD_MAX_BYTES)), null);
  assert.ok(validatePassword('a'.repeat(PASSWORD_MAX_BYTES + 1)));
  // 37 two-byte characters = 74 bytes but only 37 characters.
  assert.ok(validatePassword('é'.repeat(37)));
});

test('password: rejects non-strings', () => {
  assert.ok(validatePassword(undefined));
  assert.ok(validatePassword(12345678));
  assert.ok(validatePassword(['password1', 'password2']));
});

test('registration: valid input passes and trims the username', () => {
  const result = validateRegistration({
    username: '  alice ',
    password: 'correct horse',
    passwordConfirm: 'correct horse',
  });
  assert.equal(result.isValid, true);
  assert.equal(result.values.username, 'alice');
});

test('registration: reports every failing field', () => {
  const result = validateRegistration({ username: 'a', password: 'short', passwordConfirm: 'other' });
  assert.equal(result.isValid, false);
  assert.ok(result.errors.username);
  assert.ok(result.errors.password);
  assert.ok(result.errors.passwordConfirm);
});

test('registration: mismatched confirmation is rejected', () => {
  const result = validateRegistration({
    username: 'alice',
    password: 'correct horse',
    passwordConfirm: 'correct horsf',
  });
  assert.equal(result.isValid, false);
  assert.ok(result.errors.passwordConfirm);
});

test('registration: tolerates a missing body', () => {
  assert.equal(validateRegistration(undefined).isValid, false);
});

test('login: requires both fields, only checks shape', () => {
  assert.equal(validateLogin({ username: 'alice', password: 'x' }).isValid, true);
  assert.equal(validateLogin({ username: '', password: 'x' }).isValid, false);
  assert.equal(validateLogin({ username: 'alice', password: '' }).isValid, false);
  assert.equal(validateLogin({ username: ['alice'], password: 'x' }).isValid, false);
  assert.equal(validateLogin({ username: 'alice', password: 'a'.repeat(PASSWORD_MAX_BYTES + 1) }).isValid, false);
  assert.equal(validateLogin(undefined).isValid, false);
});

const { isPinFormat, validatePinFormat, validateNewPin } = require('../app/lib/validation');

test('pin: format is exactly 5 digits, as a string', () => {
  assert.equal(isPinFormat('00000'), true);
  assert.equal(isPinFormat('01234'), true);
  for (const bad of ['1234', '123456', 'abcde', '12 45', ' 1234', '1234\n', 12345, null, undefined, '']) {
    assert.equal(isPinFormat(bad), false, String(bad));
  }
  assert.equal(validatePinFormat('12345'), null);
  assert.match(validatePinFormat('1234'), /exactly 5 digits/);
  assert.match(validatePinFormat(''), /required/);
});

test('pin: a new PIN may not be the default, repeated digits, or a straight run', () => {
  const rules = { defaultPin: '24680' };
  assert.equal(validateNewPin('13579', rules), null);
  assert.equal(validateNewPin('10293', rules), null);
  assert.equal(validateNewPin('12354', rules), null);
  for (const weak of ['24680', '00000', '99999', '12345', '23456', '56789', '54321', '98765', '43210']) {
    assert.ok(validateNewPin(weak, rules), weak);
  }
  assert.match(validateNewPin('1234', rules), /exactly 5 digits/);
});
