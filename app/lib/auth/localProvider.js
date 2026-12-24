'use strict';

const crypto = require('node:crypto');
const bcrypt = require('bcrypt');
const logger = require('../logger');
const { createRateLimiter } = require('../rateLimiter');
const { validateLogin, validateRegistration } = require('../validation');
const { requireAuth, redirectIfAuthenticated } = require('./guards');
const { loginUser, logoutUser } = require('./sessionLifecycle');

const DUPLICATE_ENTRY_CODE = 'ER_DUP_ENTRY';
const INVALID_CREDENTIALS_MESSAGE = 'Invalid username or password.';

/**
 * authProvider implementation using the local `users` table and bcrypt.
 *
 * Provider contract (shared by every provider):
 *   authenticate(req)      -> Promise<{ id, username } | null>
 *   registerRoutes(router) -> adds the provider's own routes (login, logout, ...)
 */
function createLocalProvider(config, { users }) {
  const loginLimiter = createRateLimiter({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.loginMax,
    message: 'Too many login attempts. Try again later.',
  });
  const registerLimiter = createRateLimiter({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.registerMax,
    message: 'Too many registration attempts. Try again later.',
  });

  // Compared against when the username does not exist, so response time does
  // not reveal which usernames are registered.
  const decoyHash = bcrypt.hash(crypto.randomBytes(16).toString('hex'), config.bcryptRounds);

  async function authenticate(req) {
    const { isValid, values } = validateLogin(req.body);
    if (!isValid) return null;

    const found = await users.findByUsername(values.username);
    // Accounts managed by an external provider have no password hash and cannot log in here.
    const user = found && found.password_hash ? found : null;
    const hash = user ? user.password_hash : await decoyHash;
    const passwordMatches = await bcrypt.compare(values.password, hash);

    return user && passwordMatches ? { id: user.id, username: user.username } : null;
  }

  function submittedUsername(req) {
    const raw = req.body && req.body.username;
    return typeof raw === 'string' ? raw.trim().slice(0, 100) : '';
  }

  async function handleLogin(req, res) {
    const user = await authenticate(req);
    if (!user) {
      logger.warn('Login failed', { ip: req.ip });
      return res.status(401).render('login', {
        title: 'Sign in',
        error: INVALID_CREDENTIALS_MESSAGE,
        values: { username: submittedUsername(req) },
      });
    }

    await loginUser(req, user);
    logger.info('Login succeeded', { userId: user.id });
    return res.redirect('/');
  }

  async function handleRegister(req, res) {
    const { isValid, values, errors } = validateRegistration(req.body);
    if (!isValid) {
      return res.status(400).render('register', {
        title: 'Create account',
        errors,
        values: { username: values.username },
      });
    }

    const passwordHash = await bcrypt.hash(values.password, config.bcryptRounds);

    let user;
    try {
      user = await users.create({ username: values.username, passwordHash });
    } catch (error) {
      if (error.code !== DUPLICATE_ENTRY_CODE) throw error;
      return res.status(409).render('register', {
        title: 'Create account',
        errors: { username: 'That username is already taken.' },
        values: { username: values.username },
      });
    }

    await loginUser(req, user);
    logger.info('Account registered', { userId: user.id });
    return res.redirect('/');
  }

  async function handleLogout(req, res) {
    await logoutUser(req);
    res.clearCookie(config.session.cookieName);
    return res.redirect('/login');
  }

  function registerRoutes(router) {
    router.get('/login', redirectIfAuthenticated, (req, res) => {
      res.render('login', { title: 'Sign in', error: null, values: { username: '' } });
    });
    router.post('/login', loginLimiter, handleLogin);

    router.get('/register', redirectIfAuthenticated, (req, res) => {
      res.render('register', { title: 'Create account', errors: {}, values: { username: '' } });
    });
    router.post('/register', registerLimiter, handleRegister);

    router.post('/logout', requireAuth, handleLogout);
  }

  // Re-authentication for sensitive actions (PIN reset): the signed-in user
  // types their password again. Used by app/routes/pin.js.
  async function verifyPassword(req) {
    const password = req.body && req.body.password;
    if (typeof password !== 'string' || password === '') return false;
    if (Buffer.byteLength(password, 'utf8') > 72) return false;

    const user = await users.findById(req.session.user.id);
    if (!user || !user.password_hash) return false;
    return bcrypt.compare(password, user.password_hash);
  }

  return { authenticate, registerRoutes, reauth: { mode: 'password', verify: verifyPassword } };
}

module.exports = { createLocalProvider };
