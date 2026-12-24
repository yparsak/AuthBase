'use strict';

const express = require('express');
const { requireAuth, createRequirePin } = require('../lib/auth/guards');
const { consumeReauthentication, hasFreshReauthentication } = require('../lib/auth/sessionLifecycle');
const { createRateLimiter } = require('../lib/rateLimiter');
const { STATUS, REASON } = require('../lib/pin');
const { validateNewPin } = require('../lib/validation');

const LOCKED_REDIRECT = '/pin/reset';

function envelopeSuccess(message, data = {}) {
  return { success: true, message, data };
}

function envelopeFailure(message, error = {}) {
  return { success: false, message, error };
}

function statusForFailure(reason) {
  return reason === REASON.INVALID_FORMAT || reason === REASON.INVALID_NEW_PIN ? 400 : 403;
}

/**
 * PIN pages and the verify endpoint. Mounted only when PIN_ENABLED=true; with
 * the feature off these URLs do not exist (404).
 *
 *   GET/POST /pin/change        change the PIN (current PIN needed unless still on the default)
 *   GET/POST /pin/reset         forgotten or locked PIN: re-authenticate, then set a new one
 *   GET      /pin/reset/reauth  (okta, saml) start the fresh sign-in
 *   POST     /pin/verify        JSON: check a PIN for one action
 *   POST     /pin/demo-sign     example of a route protected by requirePin
 */
function createPinRouter(config, { pinService, authProvider }) {
  const router = express.Router();
  const reauth = authProvider.reauth;
  const requirePin = createRequirePin(pinService);

  const limiter = createRateLimiter({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.loginMax,
    message: 'Too many PIN attempts. Try again later.',
  });

  function renderPinError(res, status, message) {
    return res.status(status).render('error', { title: 'PIN', status, message });
  }

  // ---- change -------------------------------------------------------------

  async function renderChange(req, res, { status = 200, errors = {} } = {}) {
    const pinStatus = await pinService.getStatus(req.session.user.id);
    if (pinStatus === STATUS.LOCKED) return res.redirect(LOCKED_REDIRECT);
    return res.status(status).render('pin-change', {
      title: 'Change PIN',
      requiresCurrentPin: pinStatus !== STATUS.DEFAULT,
      pinStatus,
      errors,
    });
  }

  async function handleChange(req, res) {
    const { currentPin, newPin, newPinConfirm } = req.body || {};

    if (newPin !== newPinConfirm) {
      return renderChange(req, res, { status: 400, errors: { newPinConfirm: 'PINs do not match.' } });
    }

    const result = await pinService.change(req.session.user.id, { currentPin, newPin });
    if (result.ok) return res.render('pin-done', { title: 'PIN changed', message: 'Your PIN was changed.' });

    if (result.reason === REASON.LOCKED) return res.redirect(LOCKED_REDIRECT);
    const field = result.reason === REASON.INVALID_NEW_PIN ? 'newPin' : 'currentPin';
    return renderChange(req, res, { status: statusForFailure(result.reason), errors: { [field]: result.message } });
  }

  // ---- reset (after re-authentication) ------------------------------------

  function renderReset(req, res, { status = 200, errors = {} } = {}) {
    return res.status(status).render('pin-reset', {
      title: 'Reset PIN',
      reauthMode: reauth.mode,
      isReauthenticated: reauth.mode === 'redirect' && hasFreshReauthentication(req),
      errors,
    });
  }

  async function handleReset(req, res) {
    const { newPin, newPinConfirm } = req.body || {};

    // Checked before the re-authentication is used up, so a typo does not cost a sign-in.
    const newPinError = validateNewPin(newPin, { defaultPin: config.pin.defaultPin });
    if (newPinError) return renderReset(req, res, { status: 400, errors: { newPin: newPinError } });
    if (newPin !== newPinConfirm) {
      return renderReset(req, res, { status: 400, errors: { newPinConfirm: 'PINs do not match.' } });
    }

    if (reauth.mode === 'password') {
      if (!(await reauth.verify(req))) {
        return renderReset(req, res, { status: 403, errors: { password: 'Password is incorrect.' } });
      }
    } else if (!consumeReauthentication(req)) {
      return renderReset(req, res, { status: 403, errors: { form: 'Sign in again to continue.' } });
    }

    await pinService.reset(req.session.user.id, newPin);
    return res.render('pin-done', { title: 'PIN reset', message: 'Your PIN was reset.' });
  }

  async function handleReauthStart(req, res, next) {
    if (reauth.mode !== 'redirect') return next();
    return reauth.start(req, res);
  }

  // ---- verify (JSON) and demo ----------------------------------------------

  async function handleVerify(req, res) {
    const result = await pinService.verify(req.session.user.id, req.body && req.body.pin);
    if (result.ok) return res.json(envelopeSuccess('PIN verified.'));

    return res.status(statusForFailure(result.reason)).json(
      envelopeFailure(result.message, { code: result.reason, attemptsRemaining: result.attemptsRemaining }),
    );
  }

  router.get('/pin/change', requireAuth, (req, res) => renderChange(req, res));
  router.post('/pin/change', requireAuth, limiter, handleChange);

  router.get('/pin/reset', requireAuth, (req, res) => renderReset(req, res));
  router.post('/pin/reset', requireAuth, limiter, handleReset);
  router.get('/pin/reset/reauth', requireAuth, limiter, handleReauthStart);

  router.post('/pin/verify', requireAuth, limiter, handleVerify);
  router.post('/pin/demo-sign', requireAuth, limiter, requirePin, (req, res) => {
    res.render('pin-done', { title: 'Signed', message: 'PIN accepted. The action was signed (demo).' });
  });

  return router;
}

module.exports = { createPinRouter };
