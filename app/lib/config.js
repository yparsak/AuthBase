'use strict';

const { PIN_PATTERN } = require('./validation');

const AUTH_PROVIDERS = ['local', 'okta', 'saml'];
const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1']);
const MIN_SESSION_SECRET_LENGTH = 32;
const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

function readString(env, name, { defaultValue, allowEmpty = false }, errors) {
  const raw = env[name];
  const isMissing = raw === undefined || (raw === '' && !allowEmpty);
  if (!isMissing) return raw;
  if (defaultValue !== undefined) return defaultValue;
  errors.push(`${name} is required`);
  return undefined;
}

function readInteger(env, name, { defaultValue, min = 1, max = Number.MAX_SAFE_INTEGER }, errors) {
  const raw = env[name];
  if (raw === undefined || raw === '') {
    if (defaultValue !== undefined) return defaultValue;
    errors.push(`${name} is required`);
    return undefined;
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    errors.push(`${name} must be an integer between ${min} and ${max}`);
    return undefined;
  }
  return value;
}

function readBoolean(env, name, defaultValue, errors) {
  const raw = env[name];
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  errors.push(`${name} must be "true" or "false"`);
  return defaultValue;
}

function readTrustProxy(raw) {
  if (raw === undefined || raw === '' || raw === 'false') return false;
  if (raw === 'true') return true;
  const hops = Number(raw);
  return Number.isInteger(hops) && hops >= 0 ? hops : raw;
}

function readUrl(env, name, { allowLoopbackHttp = false }, errors) {
  const raw = readString(env, name, {}, errors);
  if (raw === undefined) return undefined;

  let url;
  try {
    url = new URL(raw);
  } catch {
    errors.push(`${name} must be a valid URL`);
    return undefined;
  }

  const isSecure = url.protocol === 'https:';
  const isLoopbackHttp = allowLoopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTNAMES.has(url.hostname);
  if (!isSecure && !isLoopbackHttp) {
    errors.push(`${name} must use https${allowLoopbackHttp ? ' (http is allowed only for localhost)' : ''}`);
    return undefined;
  }
  return raw;
}

/** Okta settings are required, and only read, when AUTH_PROVIDER=okta. */
function readOktaConfig(env, errors) {
  return {
    issuerUrl: readUrl(env, 'OKTA_ISSUER_URL', {}, errors),
    clientId: readString(env, 'OKTA_CLIENT_ID', {}, errors),
    clientSecret: readString(env, 'OKTA_CLIENT_SECRET', {}, errors),
    redirectUri: readUrl(env, 'OKTA_REDIRECT_URI', { allowLoopbackHttp: true }, errors),
  };
}

function readOptionalString(env, name) {
  const raw = env[name];
  return raw === undefined || raw.trim() === '' ? null : raw.trim();
}

const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

/**
 * Accepts one or more PEM certificates (several allow a new IdP signing
 * certificate to be added before the old one expires). A literal "\n" is
 * turned into a newline so a certificate fits on one .env line.
 */
function readCertificates(env, name, errors) {
  const raw = readString(env, name, {}, errors);
  if (raw === undefined) return undefined;

  const text = raw.replace(/\\n/g, '\n');
  const pemBlocks = text.match(PEM_CERTIFICATE);
  if (pemBlocks) return pemBlocks;

  // Bare base64, as some IdPs export it.
  if (/^[A-Za-z0-9+/=\s]+$/.test(text)) return [text.replace(/\s+/g, '')];

  errors.push(`${name} must contain a PEM certificate`);
  return undefined;
}

/** SAML settings are required, and only read, when AUTH_PROVIDER=saml. */
function readSamlConfig(env, errors) {
  const spPrivateKey = readOptionalString(env, 'SAML_SP_PRIVATE_KEY');
  return {
    entryPoint: readUrl(env, 'SAML_ENTRY_POINT', {}, errors),
    issuer: readString(env, 'SAML_ISSUER', {}, errors),
    callbackUrl: readUrl(env, 'SAML_CALLBACK_URL', { allowLoopbackHttp: true }, errors),
    idpCerts: readCertificates(env, 'SAML_IDP_CERT', errors),
    idpIssuer: readOptionalString(env, 'SAML_IDP_ISSUER'),
    idAttribute: readOptionalString(env, 'SAML_ID_ATTRIBUTE'),
    usernameAttribute: readOptionalString(env, 'SAML_USERNAME_ATTRIBUTE'),
    nameIdFormat: readOptionalString(env, 'SAML_NAME_ID_FORMAT'),
    spPrivateKey: spPrivateKey === null ? null : spPrivateKey.replace(/\\n/g, '\n'),
  };
}

const MIN_PIN_PEPPER_LENGTH = 32;

/**
 * PIN settings are required, and only read, when PIN_ENABLED=true. A disabled
 * feature is just `{ enabled: false }` so nothing can accidentally use a PIN setting.
 */
function readPinConfig(env, errors) {
  const defaultPin = readString(env, 'PIN_DEFAULT', { defaultValue: '00000' }, errors);
  if (defaultPin !== undefined && !PIN_PATTERN.test(defaultPin)) {
    errors.push('PIN_DEFAULT must be exactly 5 digits');
  }

  const pepper = readString(env, 'PIN_PEPPER', {}, errors);
  if (pepper !== undefined && pepper.length < MIN_PIN_PEPPER_LENGTH) {
    errors.push(`PIN_PEPPER must be at least ${MIN_PIN_PEPPER_LENGTH} characters`);
  }

  return {
    enabled: true,
    defaultPin,
    pepper,
    expiryDays: readInteger(env, 'PIN_EXPIRY_DAYS', { defaultValue: 90, min: 0, max: 3650 }, errors),
    maxAttempts: readInteger(env, 'PIN_MAX_ATTEMPTS', { defaultValue: 5, min: 1, max: 100 }, errors),
  };
}

/**
 * Builds a validated, frozen config object from an environment map.
 * Throws one error listing every problem so a bad .env is fixed in one pass.
 */
function loadConfig(env = process.env) {
  const errors = [];

  const nodeEnv = readString(env, 'NODE_ENV', { defaultValue: 'development' }, errors);
  const isProduction = nodeEnv === 'production';

  const authProvider = readString(env, 'AUTH_PROVIDER', { defaultValue: 'local' }, errors);
  if (!AUTH_PROVIDERS.includes(authProvider)) {
    errors.push(`AUTH_PROVIDER must be one of: ${AUTH_PROVIDERS.join(', ')} (got "${authProvider}")`);
  }

  const sessionSecret = readString(env, 'SESSION_SECRET', {}, errors);
  if (sessionSecret !== undefined && sessionSecret.length < MIN_SESSION_SECRET_LENGTH) {
    errors.push(`SESSION_SECRET must be at least ${MIN_SESSION_SECRET_LENGTH} characters`);
  }

  const pinEnabled = readBoolean(env, 'PIN_ENABLED', false, errors);

  const config = {
    nodeEnv,
    isProduction,
    port: readInteger(env, 'PORT', { min: 1, max: 65535 }, errors),
    trustProxy: readTrustProxy(env.TRUST_PROXY),
    authProvider,
    okta: authProvider === 'okta' ? readOktaConfig(env, errors) : null,
    saml: authProvider === 'saml' ? readSamlConfig(env, errors) : null,
    pin: pinEnabled ? readPinConfig(env, errors) : { enabled: false },
    bcryptRounds: readInteger(env, 'BCRYPT_ROUNDS', { defaultValue: 12, min: 4, max: 31 }, errors),
    db: {
      host: readString(env, 'DB_HOST', {}, errors),
      port: readInteger(env, 'DB_PORT', { min: 1, max: 65535 }, errors),
      user: readString(env, 'DB_USER', {}, errors),
      // May be empty, but the variable must be present on purpose.
      password: readString(env, 'DB_PASSWORD', { allowEmpty: true }, errors),
      database: readString(env, 'DB_NAME', {}, errors),
      connectionLimit: readInteger(env, 'DB_CONNECTION_LIMIT', { defaultValue: 10 }, errors),
    },
    session: {
      secret: sessionSecret,
      cookieName: readString(env, 'SESSION_COOKIE_NAME', { defaultValue: 'sid' }, errors),
      maxAgeMs: readInteger(env, 'SESSION_MAX_AGE_HOURS', { defaultValue: 8 }, errors) * HOUR_MS,
      cookieSecure: readBoolean(env, 'COOKIE_SECURE', isProduction, errors),
    },
    rateLimit: {
      windowMs: readInteger(env, 'RATE_LIMIT_WINDOW_MINUTES', { defaultValue: 15 }, errors) * MINUTE_MS,
      loginMax: readInteger(env, 'RATE_LIMIT_LOGIN_MAX', { defaultValue: 20 }, errors),
      registerMax: readInteger(env, 'RATE_LIMIT_REGISTER_MAX', { defaultValue: 10 }, errors),
    },
  };

  if (errors.length > 0) {
    throw new Error(`Invalid configuration:\n- ${errors.join('\n- ')}`);
  }

  return Object.freeze(config);
}

module.exports = { loadConfig, AUTH_PROVIDERS };
