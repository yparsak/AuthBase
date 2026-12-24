'use strict';

const crypto = require('node:crypto');
const logger = require('./logger');
const { isPinFormat, validateNewPin } = require('./validation');

const STATUS = Object.freeze({
  OK: 'ok',
  /** Never set: the user is still on PIN_DEFAULT, which is never accepted. */
  DEFAULT: 'default',
  EXPIRED: 'expired',
  LOCKED: 'locked',
});

const REASON = Object.freeze({
  INVALID_FORMAT: 'invalid_format',
  MUST_CHANGE: 'must_change',
  LOCKED: 'locked',
  INCORRECT: 'incorrect',
  INVALID_NEW_PIN: 'invalid_new_pin',
});

const FAILURE_MESSAGES = {
  [REASON.INVALID_FORMAT]: 'PIN must be exactly 5 digits.',
  [REASON.MUST_CHANGE]: 'You must change your PIN before it can be used.',
  [REASON.LOCKED]: 'Your PIN is locked. Reset it to continue.',
  [REASON.INCORRECT]: 'Incorrect PIN.',
};

function createBcryptHasher(rounds) {
  // Loaded here, not at the top, so the module can be used with a fake hasher in tests.
  const bcrypt = require('bcrypt');
  return {
    hash: (value) => bcrypt.hash(value, rounds),
    compare: (value, hash) => bcrypt.compare(value, hash),
  };
}

function failure(reason, extra = {}) {
  return { ok: false, reason, message: FAILURE_MESSAGES[reason], ...extra };
}

/**
 * PIN rules in one place (PIN_ENABLED=true only; the caller builds this only then).
 *
 * Storage: bcrypt over HMAC-SHA256(PIN_PEPPER, userId:pin). Only 100,000 PINs
 * exist, so without the server-side pepper a leaked hash column falls in seconds.
 *
 * Brute force: every check of a PIN (verify or the "current PIN" of a change)
 * first reserves an attempt with one atomic UPDATE, so parallel requests cannot
 * exceed PIN_MAX_ATTEMPTS. A locked PIN is cleared only by reset().
 */
function createPinService(config, { users, hasher = createBcryptHasher(config.bcryptRounds) }) {
  const pinConfig = config.pin;

  function pinSecret(userId, pin) {
    return crypto.createHmac('sha256', pinConfig.pepper).update(`${userId}:${pin}`).digest('hex');
  }

  async function loadState(userId) {
    const state = await users.findPinState(userId, pinConfig.expiryDays);
    if (!state) throw new Error(`Unknown user ${userId}`);
    return state;
  }

  function statusOf(state) {
    if (state.isLocked) return STATUS.LOCKED;
    if (state.pinHash === null) return STATUS.DEFAULT;
    if (state.isExpired) return STATUS.EXPIRED;
    return STATUS.OK;
  }

  async function getStatus(userId) {
    return statusOf(await loadState(userId));
  }

  /** Checks an entered PIN against the stored hash, counting a failed attempt. */
  async function checkPin(userId, pin, state) {
    if (!isPinFormat(pin)) return failure(REASON.INVALID_FORMAT);

    const reserved = await users.reservePinAttempt(userId, pinConfig.maxAttempts);
    if (!reserved) {
      logger.warn('PIN check refused: locked', { userId });
      return failure(REASON.LOCKED);
    }

    if (await hasher.compare(pinSecret(userId, pin), state.pinHash)) {
      await users.clearPinFailures(userId);
      return { ok: true };
    }

    await users.lockPinIfExhausted(userId, pinConfig.maxAttempts);
    const attemptsRemaining = Math.max(0, pinConfig.maxAttempts - (state.failedAttempts + 1));
    if (attemptsRemaining === 0) {
      logger.warn('PIN locked after too many failures', { userId });
      return failure(REASON.LOCKED);
    }
    logger.warn('PIN check failed', { userId, attemptsRemaining });
    return failure(REASON.INCORRECT, { attemptsRemaining });
  }

  /**
   * Checks a PIN for one action. Nothing is remembered afterwards: the next
   * action needs a fresh entry. Resolves to { ok: true } or { ok: false, reason, message }.
   */
  async function verify(userId, pin) {
    const state = await loadState(userId);
    const status = statusOf(state);

    if (status === STATUS.LOCKED) return failure(REASON.LOCKED);
    if (status !== STATUS.OK) return failure(REASON.MUST_CHANGE);

    const result = await checkPin(userId, pin, state);
    if (result.ok) logger.info('PIN verified', { userId });
    return result;
  }

  async function store(userId, newPin) {
    await users.setPinHash(userId, await hasher.hash(pinSecret(userId, newPin)));
  }

  /**
   * Changes the PIN. Users still on the default PIN have no "current PIN" to
   * give; everyone else must enter it, and that entry counts toward the lockout.
   */
  async function change(userId, { currentPin, newPin }) {
    const state = await loadState(userId);
    const status = statusOf(state);
    if (status === STATUS.LOCKED) return failure(REASON.LOCKED);

    const newPinError = validateNewPin(newPin, { defaultPin: pinConfig.defaultPin });
    if (newPinError) return failure(REASON.INVALID_NEW_PIN, { message: newPinError });

    if (status !== STATUS.DEFAULT) {
      const current = await checkPin(userId, currentPin, state);
      if (!current.ok) return current;
      if (currentPin === newPin) {
        return failure(REASON.INVALID_NEW_PIN, { message: 'New PIN must differ from the current PIN.' });
      }
    }

    await store(userId, newPin);
    logger.info('PIN changed', { userId });
    return { ok: true };
  }

  /**
   * Sets a new PIN without the old one and clears any lock. The caller MUST have
   * just re-authenticated the user; this function does not check that.
   */
  async function reset(userId, newPin) {
    const newPinError = validateNewPin(newPin, { defaultPin: pinConfig.defaultPin });
    if (newPinError) return failure(REASON.INVALID_NEW_PIN, { message: newPinError });

    await store(userId, newPin);
    logger.info('PIN reset', { userId });
    return { ok: true };
  }

  return { getStatus, verify, change, reset };
}

module.exports = { createPinService, STATUS, REASON };
