'use strict';

const logger = require('../logger');
const { createRateLimiter } = require('../rateLimiter');
const { createOidcClient } = require('./oidcClient');
const { requireAuth, redirectIfAuthenticated } = require('./guards');
const { loginUser, logoutUser, saveSession } = require('./sessionLifecycle');

const PROVIDER_NAME = 'okta';
const DUPLICATE_ENTRY_CODE = 'ER_DUP_ENTRY';
const MAX_USERNAME_LENGTH = 255;
const SIGN_IN_FAILED_MESSAGE = 'Sign-in failed. Please try again.';

/** A failure with a message that is safe to show the user. */
class SignInError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function firstUsableString(candidates) {
  return candidates.find(
    (value) => typeof value === 'string' && value !== '' && value.length <= MAX_USERNAME_LENGTH,
  );
}

/**
 * authProvider implementation for Okta using OpenID Connect (authorization
 * code flow with PKCE). Same contract as the local provider:
 *   authenticate(req)      -> Promise<{ id, username } | null>   (completes the OIDC callback)
 *   registerRoutes(router) -> adds /login, the callback, /logout and /signed-out
 *
 * There are no local passwords here: /register and POST /login are not registered.
 */
function createOktaProvider(config, { users, oidcClient = createOidcClient(config.okta) }) {
  const callbackPath = new URL(config.okta.redirectUri).pathname;

  const limiter = createRateLimiter({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.loginMax,
    message: 'Too many login attempts. Try again later.',
  });

  // The callback URL is rebuilt from the configured redirect URI plus the
  // received query string, never from the Host header.
  function buildCallbackUrl(req) {
    const url = new URL(config.okta.redirectUri);
    const queryStart = req.originalUrl.indexOf('?');
    url.search = queryStart === -1 ? '' : req.originalUrl.slice(queryStart);
    return url.href;
  }

  // Accounts are matched on Okta's stable `sub`, never on username: linking by
  // a mutable, user-influenced name could hand one person another's account.
  async function findOrCreateUser(claims) {
    const existing = await users.findByExternalId(PROVIDER_NAME, claims.sub);
    if (existing) return existing;

    const username = firstUsableString([claims.preferred_username, claims.email, claims.sub]);
    try {
      return await users.createExternal({
        authProvider: PROVIDER_NAME,
        externalId: claims.sub,
        username: username || claims.sub,
      });
    } catch (error) {
      if (error.code !== DUPLICATE_ENTRY_CODE) throw error;

      // Two first logins raced and the other one won: use its row.
      const createdMeanwhile = await users.findByExternalId(PROVIDER_NAME, claims.sub);
      if (createdMeanwhile) return createdMeanwhile;

      throw new SignInError(409, 'An account with this username already exists. Contact an administrator.');
    }
  }

  async function authenticate(req) {
    const pending = req.session.oidc;
    delete req.session.oidc; // single use, whatever the outcome

    if (!pending) {
      logger.warn('Okta callback without a pending login', { ip: req.ip });
      return null;
    }
    if (req.query.error) {
      logger.warn('Okta returned an error', { error: String(req.query.error), ip: req.ip });
      return null;
    }

    let claims;
    try {
      claims = await oidcClient.completeAuthorization(buildCallbackUrl(req), pending);
    } catch (error) {
      logger.warn('Okta authorization rejected', { error, ip: req.ip });
      return null;
    }

    if (!claims || typeof claims.sub !== 'string' || claims.sub === '') {
      logger.warn('Okta ID token has no subject');
      return null;
    }

    return findOrCreateUser(claims);
  }

  function renderFailure(res, status, message) {
    return res.status(status).render('error', { title: 'Sign-in failed', status, message });
  }

  async function handleLogin(req, res) {
    const authorization = await oidcClient.createAuthorizationRequest();
    req.session.oidc = {
      state: authorization.state,
      nonce: authorization.nonce,
      codeVerifier: authorization.codeVerifier,
    };
    await saveSession(req);
    return res.redirect(authorization.url);
  }

  async function handleCallback(req, res) {
    let user;
    try {
      user = await authenticate(req);
    } catch (error) {
      if (error instanceof SignInError) return renderFailure(res, error.status, error.message);
      throw error;
    }
    if (!user) return renderFailure(res, 401, SIGN_IN_FAILED_MESSAGE);

    await loginUser(req, user);
    logger.info('Login succeeded', { userId: user.id, provider: PROVIDER_NAME });
    return res.redirect('/');
  }

  async function handleLogout(req, res) {
    await logoutUser(req);
    res.clearCookie(config.session.cookieName);
    // Not /login: that would send the browser straight back to Okta, whose own
    // session is still active, and silently sign the user in again.
    return res.redirect('/signed-out');
  }

  function registerRoutes(router) {
    router.get('/login', redirectIfAuthenticated, limiter, handleLogin);
    router.get(callbackPath, limiter, handleCallback);
    router.post('/logout', requireAuth, handleLogout);
    router.get('/signed-out', (req, res) => {
      res.render('signed-out', { title: 'Signed out' });
    });
  }

  return { authenticate, registerRoutes };
}

module.exports = { createOktaProvider };
