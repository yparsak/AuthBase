'use strict';

/** Call sites protect pages with this and read `req.session.user`; nothing else. */
function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  return res.redirect('/login');
}

function redirectIfAuthenticated(req, res, next) {
  if (req.session && req.session.user) return res.redirect('/');
  return next();
}

const PIN_FAILURE_STATUS = 403;

/**
 * Per-action PIN check for routes behind `requireAuth`. The PIN comes from
 * `req.body.pin` on every request; nothing is remembered between actions.
 *   - PIN_ENABLED=false (`pinService` is null): passes straight through.
 *   - PIN must be changed (default or expired) or is locked: redirects to the page that fixes it.
 *   - Wrong or malformed PIN: 403 error page.
 */
function createRequirePin(pinService) {
  return async function requirePin(req, res, next) {
    if (!pinService) return next();

    try {
      const result = await pinService.verify(req.session.user.id, req.body && req.body.pin);
      if (result.ok) return next();
      if (result.reason === 'must_change') return res.redirect('/pin/change');
      if (result.reason === 'locked') return res.redirect('/pin/reset');
      return res.status(PIN_FAILURE_STATUS).render('error', {
        title: 'PIN not accepted',
        status: PIN_FAILURE_STATUS,
        message: result.message,
      });
    } catch (error) {
      return next(error);
    }
  };
}

module.exports = { requireAuth, redirectIfAuthenticated, createRequirePin };
