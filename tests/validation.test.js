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
