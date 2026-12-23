'use strict';

const logger = require('../logger');
const { createRateLimiter } = require('../rateLimiter');
const { createOidcClient } = require('./oidcClient');
const { requireAuth, redirectIfAuthenticated } = require('./guards');
const { loginUser, logoutUser, saveSession } = require('./sessionLifecycle');
const { createExternalAccountResolver, SignInError } = require('./externalAccounts');

const PROVIDER_NAME = 'okta';
const SIGN_IN_FAILED_MESSAGE = 'Sign-in failed. Please try again.';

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

  const accounts = createExternalAccountResolver(users, PROVIDER_NAME);

  // Matched on Okta's stable `sub`, never on username (see externalAccounts.js).
  function findOrCreateUser(claims) {
    return accounts.findOrCreate({
      externalId: claims.sub,
      usernameCandidates: [claims.preferred_username, claims.email, claims.sub],
    });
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
