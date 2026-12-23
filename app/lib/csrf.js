'use strict';

const crypto = require('node:crypto');

const SESSION_KEY = 'csrfToken';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const TOKEN_BYTES = 32;

function getToken(req) {
  if (!req.session[SESSION_KEY]) {
    req.session[SESSION_KEY] = crypto.randomBytes(TOKEN_BYTES).toString('hex');
  }
  return req.session[SESSION_KEY];
}

function tokensMatch(expected, provided) {
  if (typeof expected !== 'string' || typeof provided !== 'string') return false;
  const expectedBuffer = Buffer.from(expected);
  const providedBuffer = Buffer.from(provided);
  return (
    expectedBuffer.length === providedBuffer.length &&
    crypto.timingSafeEqual(expectedBuffer, providedBuffer)
  );
}

/**
 * Synchronizer-token CSRF protection. The token lives in the session and must
 * come back in the `_csrf` form field or the `x-csrf-token` header on every
 * non-safe request. Must run after the session and body-parser middleware.
 *
 * Templates call `csrfToken()`. The token (and so the session) is created only
 * when a page actually renders a form.
 */
function createCsrfProtection({ exemptPostPaths = [] } = {}) {
  const exempt = new Set(exemptPostPaths);

  return function csrfProtection(req, res, next) {
    res.locals.csrfToken = () => getToken(req);

    if (SAFE_METHODS.has(req.method)) return next();

    // Only for endpoints another site must POST to (the SAML assertion consumer
    // service). Exact, case-sensitive match: any other spelling is still checked.
    if (req.method === 'POST' && exempt.has(req.path)) return next();

    const provided = (req.body && req.body._csrf) || req.get('x-csrf-token');
    if (tokensMatch(req.session[SESSION_KEY], provided)) return next();

    const error = new Error('Invalid CSRF token');
    error.code = 'EBADCSRFTOKEN';
    error.status = 403;
    return next(error);
  };
}

const csrfProtection = createCsrfProtection();

module.exports = { csrfProtection, createCsrfProtection, SESSION_KEY };
