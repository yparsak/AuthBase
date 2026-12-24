'use strict';

const path = require('node:path');
const dotenv = require('dotenv');
const express = require('express');
const session = require('express-session');

const { loadConfig } = require('./lib/config');
const { createDb } = require('./lib/db');
const logger = require('./lib/logger');
const { createCsrfProtection } = require('./lib/csrf');
const { MariaDbSessionStore } = require('./lib/sessionStore');
const { createUserRepository } = require('./lib/userRepository');
const { createAuthProvider } = require('./lib/auth');
const { createPinService } = require('./lib/pin');
const { createIndexRouter } = require('./routes');
const { createPinRouter } = require('./routes/pin');

const BOOTSTRAP_DIST = path.join(__dirname, '..', 'node_modules', 'bootstrap', 'dist');

const ERROR_MESSAGES = {
  400: 'The request was not valid.',
  403: 'Your session expired or the form was invalid. Reload the page and try again.',
  404: 'Page not found.',
  413: 'The request was too large.',
};

// The app has no inline scripts or styles, so a strict policy costs nothing.
const CONTENT_SECURITY_POLICY =
  "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function setSecurityHeaders(req, res, next) {
  res.set({
    'Content-Security-Policy': CONTENT_SECURITY_POLICY,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  });
  next();
}

function notFound(req, res, next) {
  const error = new Error('Not found');
  error.status = 404;
  next(error);
}

function errorHandler(error, req, res, next) {
  if (res.headersSent) return next(error);

  const status = error.status || error.statusCode || 500;
  if (status >= 500) logger.error('Unhandled request error', { error, url: req.originalUrl });

  const message = status === 429 ? error.message : ERROR_MESSAGES[status];
  return res.status(status).render('error', {
    title: `Error ${status}`,
    status,
    message: message || 'Something went wrong.',
  });
}

/**
 * Builds the Express app. Dependencies are passed in (not imported) so tests
 * can supply their own config and database.
 */
function createApp(config, { db, authDependencies = {}, pinHasher } = {}) {
  const users = createUserRepository(db);
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  // Defaults for templates rendered before the session middleware runs (e.g. body-parser errors).
  app.locals.currentUser = null;
  app.locals.csrfToken = () => '';

  app.use(setSecurityHeaders);
  app.use('/vendor/bootstrap', express.static(BOOTSTRAP_DIST));
  app.use(express.static(path.join(__dirname, 'public')));

  // Created before the body parser and CSRF middleware: a provider may declare
  // POST endpoints that another site submits to (the SAML ACS).
  const authProvider = createAuthProvider(config, { users, ...authDependencies });
  const externalPostPaths = new Set(authProvider.externalPostPaths || []);

  const formParser = express.urlencoded({ extended: false, limit: '10kb' });
  const externalFormParser = express.urlencoded({
    extended: false,
    limit: authProvider.externalPostBodyLimit || '10kb',
  });
  app.use((req, res, next) => {
    const isExternalPost = req.method === 'POST' && externalPostPaths.has(req.path);
    return (isExternalPost ? externalFormParser : formParser)(req, res, next);
  });

  const sessionStore = new MariaDbSessionStore(db, { defaultMaxAgeMs: config.session.maxAgeMs });
  app.use(
    session({
      name: config.session.cookieName,
      secret: config.session.secret,
      store: sessionStore,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        secure: config.session.cookieSecure,
        sameSite: 'lax',
        maxAge: config.session.maxAgeMs,
      },
    }),
  );
  app.use((req, res, next) => {
    res.locals.currentUser = req.session.user || null;
    next();
  });
  app.use(createCsrfProtection({ exemptPostPaths: [...externalPostPaths] }));

  // PINs are off unless PIN_ENABLED=true: no service, no routes.
  const pinService = config.pin.enabled ? createPinService(config, { users, hasher: pinHasher }) : null;

  app.use(createIndexRouter({ pinService }));

  const authRouter = express.Router();
  authProvider.registerRoutes(authRouter);
  app.use(authRouter);

  if (pinService) app.use(createPinRouter(config, { pinService, authProvider }));

  app.use(notFound);
  app.use(errorHandler);

  return { app, close: () => sessionStore.close() };
}

async function start() {
  dotenv.config({ path: path.join(__dirname, '..', '.env') });
  const config = loadConfig(process.env);

  if (!config.pin.enabled) {
    logger.warn('PINs are disabled (PIN_ENABLED=false): requirePin lets every request through');
  }

  const db = createDb(config.db);
  const { app, close } = createApp(config, { db });
  const server = app.listen(config.port, () => {
    logger.info('Server listening', { port: config.port, authProvider: config.authProvider });
  });

  async function shutdown(signal) {
    logger.info('Shutting down', { signal });
    server.close(async () => {
      close();
      await db.close();
      process.exit(0);
    });
  }
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (require.main === module) {
  start().catch((error) => {
    logger.error('Failed to start', { error });
    process.exit(1);
  });
}

module.exports = { createApp };
