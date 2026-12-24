'use strict';

const USERNAME_PATTERN = /^[A-Za-z0-9_.-]+$/;
const USERNAME_MIN_LENGTH = 3;
const USERNAME_MAX_LENGTH = 30;
const PASSWORD_MIN_LENGTH = 8;
// bcrypt silently ignores everything past 72 bytes, so longer input is rejected.
const PASSWORD_MAX_BYTES = 72;
const PIN_LENGTH = 5;
const PIN_PATTERN = /^\d{5}$/;

function isString(value) {
  return typeof value === 'string';
}

function validateUsername(value) {
  if (!isString(value) || value === '') return 'Username is required.';
  if (value.length < USERNAME_MIN_LENGTH || value.length > USERNAME_MAX_LENGTH) {
    return `Username must be ${USERNAME_MIN_LENGTH}-${USERNAME_MAX_LENGTH} characters.`;
  }
  if (!USERNAME_PATTERN.test(value)) {
    return 'Username may only contain letters, numbers, dots, dashes and underscores.';
  }
  return null;
}

function validatePassword(value) {
  if (!isString(value) || value === '') return 'Password is required.';
  if (value.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`;
  }
  if (Buffer.byteLength(value, 'utf8') > PASSWORD_MAX_BYTES) {
    return `Password must be at most ${PASSWORD_MAX_BYTES} bytes.`;
  }
  return null;
}

/** A PIN is exactly 5 digits and is always handled as a string (leading zeros matter). */
function isPinFormat(value) {
  return isString(value) && PIN_PATTERN.test(value);
}

function validatePinFormat(value, label = 'PIN') {
  if (!isString(value) || value === '') return `${label} is required.`;
  if (!PIN_PATTERN.test(value)) return `${label} must be exactly ${PIN_LENGTH} digits.`;
  return null;
}

/** Digits that all repeat (11111) or run in a straight line (12345, 54321). */
function isTrivialPin(pin) {
  const digits = [...pin].map(Number);
  const steps = digits.slice(1).map((digit, index) => digit - digits[index]);
  return steps.every((step) => step === 0) || steps.every((step) => step === 1) || steps.every((step) => step === -1);
}

/** Rules for a PIN being chosen (not for one being entered): format, not the default, not trivial. */
function validateNewPin(value, { defaultPin }) {
  const formatError = validatePinFormat(value, 'New PIN');
  if (formatError) return formatError;
  if (value === defaultPin) return 'New PIN must not be the default PIN.';
  if (isTrivialPin(value)) return 'New PIN is too easy to guess (repeated or sequential digits).';
  return null;
}

function normalizeUsername(value) {
  return isString(value) ? value.trim() : '';
}

function collectErrors(checks) {
  const errors = {};
  for (const [field, message] of checks) {
    if (message) errors[field] = message;
  }
  return errors;
}

function validateRegistration(body = {}) {
  const username = normalizeUsername(body.username);
  const { password, passwordConfirm } = body;

  const errors = collectErrors([
    ['username', validateUsername(username)],
    ['password', validatePassword(password)],
    ['passwordConfirm', password !== passwordConfirm ? 'Passwords do not match.' : null],
  ]);

  return { isValid: Object.keys(errors).length === 0, values: { username, password }, errors };
}

/**
 * Login only checks shape, not policy: the message to the user is always the
 * same generic "invalid credentials", so rules are not revealed.
 */
function validateLogin(body = {}) {
  const username = normalizeUsername(body.username);
  const { password } = body;

  const isValid =
    username !== '' &&
    username.length <= USERNAME_MAX_LENGTH &&
    isString(password) &&
    password !== '' &&
    Buffer.byteLength(password, 'utf8') <= PASSWORD_MAX_BYTES;

  return { isValid, values: { username, password } };
}

module.exports = {
  validateUsername,
  validatePassword,
  validateRegistration,
  validateLogin,
  isPinFormat,
  validatePinFormat,
  validateNewPin,
  PASSWORD_MIN_LENGTH,
  PASSWORD_MAX_BYTES,
  PIN_LENGTH,
  PIN_PATTERN,
};
