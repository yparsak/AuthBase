'use strict';

const crypto = require('node:crypto');
const logger = require('../logger');
const { createRateLimiter } = require('../rateLimiter');
const { createSamlClient } = require('./samlClient');
const { createHandoffStore } = require('./handoffStore');
const { createExternalAccountResolver, SignInError, MAX_USERNAME_LENGTH } = require('./externalAccounts');
const { requireAuth, redirectIfAuthenticated } = require('./guards');
const { loginUser, logoutUser, saveSession, markReauthenticated } = require('./sessionLifecycle');

const PROVIDER_NAME = 'saml';
const REAUTH_PURPOSE = 'pin-reset';
const COMPLETE_PATH = '/auth/saml/complete';
const METADATA_PATH = '/auth/saml/metadata';
const RELAY_STATE_PATTERN = /^[0-9a-f]{64}$/;
const SIGN_IN_FAILED_MESSAGE = 'Sign-in failed. Please try again.';

// A signed assertion is far larger than the app-wide 10 KB form limit.
const ACS_BODY_LIMIT = '256kb';

function isUsableId(value) {
  return typeof value === 'string' && value !== '' && value.length <= MAX_USERNAME_LENGTH;
}

/**
 * authProvider implementation for SAML 2.0 (SP-initiated, HTTP-Redirect request,
 * HTTP-POST response). Same contract as the other providers:
 *   authenticate(req)      -> Promise<{ id, username } | null>   (completes the sign-in)
 *   registerRoutes(router) -> adds /login, the ACS, /complete, /metadata, /logout, /signed-out
 *
 * Sign-in is two steps because the IdP's POST to the ACS is cross-site, so the
 * sameSite=lax session cookie is not sent with it:
 *   1. ACS (POST, no session): validate the assertion, park the identity under
 *      the RelayState, redirect (303) to /auth/saml/complete.
 *   2. /complete (GET, same-site navigation, session cookie present): log in only
 *      if this browser's own session holds that RelayState. An assertion an
 *      attacker posts into a victim's browser finds no match (login CSRF).
 *
 * There are no local passwords here: /register and POST /login are not registered.
 */
function createSamlProvider(
  config,
  { users, samlClient = createSamlClient(config.saml), handoffStore = createHandoffStore() },
) {
  const samlConfig = config.saml;
  const acsPath = new URL(samlConfig.callbackUrl).pathname;
  const accounts = createExternalAccountResolver(users, PROVIDER_NAME);

  const limiter = createRateLimiter({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.loginMax,
    message: 'Too many login attempts. Try again later.',
  });

  // Stable id: the configured attribute, otherwise the NameID. Never the username.
  function pickExternalId({ nameId, attributes }) {
    const candidate = samlConfig.idAttribute ? attributes[samlConfig.idAttribute] : nameId;
    return isUsableId(candidate) ? candidate : null;
  }

  function usernameCandidates({ nameId, attributes }, externalId) {
    const configured = samlConfig.usernameAttribute ? attributes[samlConfig.usernameAttribute] : undefined;
    return [configured, nameId, externalId];
  }

  /** Completes the sign-in for a browser that holds a validated, parked identity. */
  async function authenticate(req) {
    const pending = req.session.saml;
    delete req.session.saml; // single use, whatever the outcome

    if (!pending || !RELAY_STATE_PATTERN.test(pending.relayState)) {
      logger.warn('SAML completion without a pending login', { ip: req.ip });
      return null;
    }

    const identity = handoffStore.take(pending.relayState);
    if (!identity) {
      logger.warn('SAML completion without a validated assertion', { ip: req.ip });
      return null;
    }

    return accounts.findOrCreate(identity);
  }

  function renderFailure(res, status, message) {
    return res.status(status).render('error', { title: 'Sign-in failed', status, message });
  }

  async function handleLogin(req, res) {
    const relayState = crypto.randomBytes(32).toString('hex');
    const url = await samlClient.createAuthorizationUrl(relayState);
    req.session.saml = { relayState };
    await saveSession(req);
    return res.redirect(url);
  }

  async function handleAcs(req, res) {
    const { SAMLResponse, RelayState } = req.body || {};
    if (typeof SAMLResponse !== 'string' || SAMLResponse === '' || !RELAY_STATE_PATTERN.test(RelayState)) {
      logger.warn('SAML response without SAMLResponse or a valid RelayState', { ip: req.ip });
      return renderFailure(res, 401, SIGN_IN_FAILED_MESSAGE);
    }

    let assertion;
    try {
      assertion = await samlClient.validateResponse({ SAMLResponse, RelayState });
    } catch (error) {
      logger.warn('SAML response rejected', { error, ip: req.ip });
      return renderFailure(res, 401, SIGN_IN_FAILED_MESSAGE);
    }

    const externalId = pickExternalId(assertion);
    if (!externalId) {
      logger.warn('SAML assertion has no usable subject identifier');
      return renderFailure(res, 401, SIGN_IN_FAILED_MESSAGE);
    }

    handoffStore.put(RelayState, {
      externalId,
      usernameCandidates: usernameCandidates(assertion, externalId),
    });
    return res.redirect(303, COMPLETE_PATH);
  }

  // Re-authentication for a PIN reset: a new sign-in with ForceAuthn, so the IdP
  // must ask for credentials again. Same RelayState handoff as a login.
  async function startReauth(req, res) {
    const relayState = crypto.randomBytes(32).toString('hex');
    const url = await samlClient.createAuthorizationUrl(relayState, { forceAuthn: true });
    req.session.saml = { relayState, purpose: REAUTH_PURPOSE };
    await saveSession(req);
    return res.redirect(url);
  }

  async function handleComplete(req, res) {
    const isReauth = Boolean(req.session.saml && req.session.saml.purpose === REAUTH_PURPOSE);

    let user;
    try {
      user = await authenticate(req);
    } catch (error) {
      if (error instanceof SignInError) return renderFailure(res, error.status, error.message);
      throw error;
    }
    if (!user) return renderFailure(res, 401, SIGN_IN_FAILED_MESSAGE);

    if (isReauth) {
      // The session stays as it is. The sign-in only counts if it is the same person.
      if (!req.session.user || req.session.user.id !== user.id) {
        logger.warn('SAML re-authentication for a different user refused', { userId: user.id });
        return renderFailure(res, 403, SIGN_IN_FAILED_MESSAGE);
      }
      await markReauthenticated(req);
      return res.redirect('/pin/reset');
    }

    await loginUser(req, user);
    logger.info('Login succeeded', { userId: user.id, provider: PROVIDER_NAME });
    return res.redirect('/');
  }

  async function handleMetadata(req, res) {
    res.type('application/xml');
    return res.send(await samlClient.generateMetadata());
  }

  async function handleLogout(req, res) {
    await logoutUser(req);
    res.clearCookie(config.session.cookieName);
    // Not /login: the IdP session is still active and would sign the user straight back in.
    return res.redirect('/signed-out');
  }

  function registerRoutes(router) {
    router.get('/login', redirectIfAuthenticated, limiter, handleLogin);
    router.post(acsPath, limiter, handleAcs);
    router.get(COMPLETE_PATH, limiter, handleComplete);
    router.get(METADATA_PATH, handleMetadata);
    router.post('/logout', requireAuth, handleLogout);
    router.get('/signed-out', (req, res) => {
      res.render('signed-out', { title: 'Signed out' });
    });
  }

  return {
    authenticate,
    registerRoutes,
    reauth: { mode: 'redirect', start: startReauth },
    // Cross-site POST endpoints: no CSRF token (the IdP cannot have one) and a larger body limit.
    externalPostPaths: [acsPath],
    externalPostBodyLimit: ACS_BODY_LIMIT,
  };
}

module.exports = { createSamlProvider };
