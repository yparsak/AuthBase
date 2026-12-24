'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../app/lib/config');

const VALID_ENV = {
  PORT: '3000',
  DB_HOST: 'localhost',
  DB_PORT: '3306',
  DB_USER: 'app',
  DB_PASSWORD: '',
  DB_NAME: 'app',
  SESSION_SECRET: 'x'.repeat(32),
};

test('loads a valid environment and applies defaults', () => {
  const config = loadConfig(VALID_ENV);
  assert.equal(config.port, 3000);
  assert.equal(config.authProvider, 'local');
  assert.equal(config.bcryptRounds, 12);
  assert.equal(config.db.password, '');
  assert.equal(config.session.cookieName, 'sid');
  assert.equal(config.session.maxAgeMs, 8 * 60 * 60 * 1000);
  assert.equal(config.trustProxy, false);
  assert.ok(Object.isFrozen(config));
});

test('reports every problem in one error', () => {
  assert.throws(() => loadConfig({}), (error) => {
    for (const name of ['PORT', 'DB_HOST', 'DB_PORT', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'SESSION_SECRET']) {
      assert.match(error.message, new RegExp(name));
    }
    return true;
  });
});

test('fails fast on an unknown AUTH_PROVIDER', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, AUTH_PROVIDER: 'ldap' }), /AUTH_PROVIDER/);
});

test('rejects a short SESSION_SECRET', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, SESSION_SECRET: 'short' }), /SESSION_SECRET/);
});

test('rejects non-numeric and out-of-range numbers', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, PORT: 'abc' }), /PORT/);
  assert.throws(() => loadConfig({ ...VALID_ENV, PORT: '70000' }), /PORT/);
  assert.throws(() => loadConfig({ ...VALID_ENV, BCRYPT_ROUNDS: '2' }), /BCRYPT_ROUNDS/);
});

test('cookies are secure by default only in production, and COOKIE_SECURE overrides', () => {
  assert.equal(loadConfig(VALID_ENV).session.cookieSecure, false);
  assert.equal(loadConfig({ ...VALID_ENV, NODE_ENV: 'production' }).session.cookieSecure, true);
  assert.equal(
    loadConfig({ ...VALID_ENV, NODE_ENV: 'production', COOKIE_SECURE: 'false' }).session.cookieSecure,
    false,
  );
  assert.throws(() => loadConfig({ ...VALID_ENV, COOKIE_SECURE: 'yes' }), /COOKIE_SECURE/);
});

const OKTA_ENV = {
  AUTH_PROVIDER: 'okta',
  OKTA_ISSUER_URL: 'https://example.okta.com/oauth2/default',
  OKTA_CLIENT_ID: 'client-id',
  OKTA_CLIENT_SECRET: 'client-secret',
  OKTA_REDIRECT_URI: 'https://app.example.com/auth/callback',
};

test('okta: loads when every Okta variable is present', () => {
  const config = loadConfig({ ...VALID_ENV, ...OKTA_ENV });
  assert.equal(config.authProvider, 'okta');
  assert.equal(config.okta.clientId, 'client-id');
  assert.equal(config.okta.redirectUri, 'https://app.example.com/auth/callback');
});

test('okta: each missing variable is reported', () => {
  for (const name of ['OKTA_ISSUER_URL', 'OKTA_CLIENT_ID', 'OKTA_CLIENT_SECRET', 'OKTA_REDIRECT_URI']) {
    const env = { ...VALID_ENV, ...OKTA_ENV };
    delete env[name];
    assert.throws(() => loadConfig(env), new RegExp(name), `${name} should be required`);
  }
});

test('okta: empty values count as missing', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_CLIENT_SECRET: '' }), /OKTA_CLIENT_SECRET/);
});

test('okta: variables are not required, and config.okta is null, when AUTH_PROVIDER=local', () => {
  const config = loadConfig(VALID_ENV);
  assert.equal(config.okta, null);
  assert.equal(loadConfig({ ...VALID_ENV, AUTH_PROVIDER: 'local' }).okta, null);
});

test('okta: issuer and redirect URIs must be valid https URLs', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_ISSUER_URL: 'not a url' }), /OKTA_ISSUER_URL/);
  assert.throws(
    () => loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_ISSUER_URL: 'http://example.okta.com' }),
    /OKTA_ISSUER_URL must use https/,
  );
  assert.throws(
    () => loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_REDIRECT_URI: 'http://app.example.com/cb' }),
    /OKTA_REDIRECT_URI must use https/,
  );
});

test('okta: the redirect URI may use http only for localhost', () => {
  assert.doesNotThrow(() =>
    loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_REDIRECT_URI: 'http://localhost:3000/auth/callback' }),
  );
  assert.throws(
    () => loadConfig({ ...VALID_ENV, ...OKTA_ENV, OKTA_ISSUER_URL: 'http://localhost:9000' }),
    /OKTA_ISSUER_URL must use https/,
  );
});

const CERT_A = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';
const CERT_B = '-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----';
const SAML_ENV = {
  AUTH_PROVIDER: 'saml',
  SAML_ENTRY_POINT: 'https://idp.example.com/sso',
  SAML_ISSUER: 'https://app.example.com/saml',
  SAML_CALLBACK_URL: 'https://app.example.com/auth/saml/callback',
  SAML_IDP_CERT: CERT_A,
};

test('saml: loads when every required variable is present; optional ones default to null', () => {
  const config = loadConfig({ ...VALID_ENV, ...SAML_ENV });
  assert.equal(config.authProvider, 'saml');
  assert.equal(config.okta, null);
  assert.equal(config.saml.entryPoint, 'https://idp.example.com/sso');
  assert.equal(config.saml.issuer, 'https://app.example.com/saml');
  assert.deepEqual(config.saml.idpCerts, [CERT_A]);
  for (const key of ['idpIssuer', 'idAttribute', 'usernameAttribute', 'nameIdFormat', 'spPrivateKey']) {
    assert.equal(config.saml[key], null, key);
  }
});

test('saml: each missing required variable is reported', () => {
  for (const name of ['SAML_ENTRY_POINT', 'SAML_ISSUER', 'SAML_CALLBACK_URL', 'SAML_IDP_CERT']) {
    const env = { ...VALID_ENV, ...SAML_ENV };
    delete env[name];
    assert.throws(() => loadConfig(env), new RegExp(name), `${name} should be required`);
    assert.throws(() => loadConfig({ ...env, [name]: '' }), new RegExp(name), `${name} empty should be missing`);
  }
});

test('saml: variables are not required, and config.saml is null, for other providers', () => {
  assert.equal(loadConfig(VALID_ENV).saml, null);
  assert.equal(loadConfig({ ...VALID_ENV, ...OKTA_ENV }).saml, null);
});

test('saml: entry point must be https; the callback URL may use http only for localhost', () => {
  assert.throws(
    () => loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_ENTRY_POINT: 'http://idp.example.com/sso' }),
    /SAML_ENTRY_POINT must use https/,
  );
  assert.throws(
    () => loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_CALLBACK_URL: 'http://app.example.com/cb' }),
    /SAML_CALLBACK_URL must use https/,
  );
  assert.doesNotThrow(() =>
    loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_CALLBACK_URL: 'http://localhost:3000/auth/saml/callback' }),
  );
});

test('saml: several certificates may be listed, and \\n works on one .env line', () => {
  assert.deepEqual(
    loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_IDP_CERT: `${CERT_A}\n${CERT_B}` }).saml.idpCerts,
    [CERT_A, CERT_B],
  );
  assert.deepEqual(
    loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_IDP_CERT: CERT_A.replace(/\n/g, '\\n') }).saml.idpCerts,
    [CERT_A],
  );
});

test('saml: a bare base64 certificate is accepted, garbage is not', () => {
  assert.deepEqual(
    loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_IDP_CERT: 'MIIB abc+/=' }).saml.idpCerts,
    ['MIIBabc+/='],
  );
  assert.throws(() => loadConfig({ ...VALID_ENV, ...SAML_ENV, SAML_IDP_CERT: 'not a cert!' }), /SAML_IDP_CERT/);
});

test('saml: optional settings are read when present', () => {
  const config = loadConfig({
    ...VALID_ENV,
    ...SAML_ENV,
    SAML_IDP_ISSUER: 'https://idp.example.com/entity',
    SAML_ID_ATTRIBUTE: 'employeeId',
    SAML_USERNAME_ATTRIBUTE: 'email',
    SAML_NAME_ID_FORMAT: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    SAML_SP_PRIVATE_KEY: 'line1\\nline2',
  });
  assert.equal(config.saml.idpIssuer, 'https://idp.example.com/entity');
  assert.equal(config.saml.idAttribute, 'employeeId');
  assert.equal(config.saml.usernameAttribute, 'email');
  assert.equal(config.saml.nameIdFormat, 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent');
  assert.equal(config.saml.spPrivateKey, 'line1\nline2');
});

const PIN_ENV = { PIN_ENABLED: 'true', PIN_PEPPER: 'p'.repeat(32) };

test('pin: disabled by default, and no PIN variable is required or read', () => {
  assert.deepEqual(loadConfig(VALID_ENV).pin, { enabled: false });
  assert.deepEqual(loadConfig({ ...VALID_ENV, PIN_ENABLED: '' }).pin, { enabled: false });
  assert.deepEqual(loadConfig({ ...VALID_ENV, PIN_ENABLED: 'false', PIN_DEFAULT: 'bad' }).pin, { enabled: false });
});

test('pin: enabled loads with defaults (00000, 90 days, 5 attempts)', () => {
  const { pin } = loadConfig({ ...VALID_ENV, ...PIN_ENV });
  assert.deepEqual(pin, {
    enabled: true,
    defaultPin: '00000',
    pepper: 'p'.repeat(32),
    expiryDays: 90,
    maxAttempts: 5,
  });
});

test('pin: settings are read when present, and 0 days means never expire', () => {
  const { pin } = loadConfig({
    ...VALID_ENV,
    ...PIN_ENV,
    PIN_DEFAULT: '24680',
    PIN_EXPIRY_DAYS: '0',
    PIN_MAX_ATTEMPTS: '3',
  });
  assert.equal(pin.defaultPin, '24680');
  assert.equal(pin.expiryDays, 0);
  assert.equal(pin.maxAttempts, 3);
});

test('pin: enabled needs a pepper of at least 32 characters', () => {
  assert.throws(() => loadConfig({ ...VALID_ENV, PIN_ENABLED: 'true' }), /PIN_PEPPER is required/);
  assert.throws(() => loadConfig({ ...VALID_ENV, PIN_ENABLED: 'true', PIN_PEPPER: '' }), /PIN_PEPPER/);
  assert.throws(() => loadConfig({ ...VALID_ENV, PIN_ENABLED: 'true', PIN_PEPPER: 'short' }), /PIN_PEPPER must be at least/);
});

test('pin: rejects bad values when enabled', () => {
  for (const [name, value] of [
    ['PIN_DEFAULT', '1234'],
    ['PIN_DEFAULT', '123456'],
    ['PIN_DEFAULT', 'abcde'],
    ['PIN_EXPIRY_DAYS', '-1'],
    ['PIN_EXPIRY_DAYS', 'soon'],
    ['PIN_MAX_ATTEMPTS', '0'],
    ['PIN_MAX_ATTEMPTS', '1.5'],
  ]) {
    assert.throws(() => loadConfig({ ...VALID_ENV, ...PIN_ENV, [name]: value }), new RegExp(name), `${name}=${value}`);
  }
  assert.throws(() => loadConfig({ ...VALID_ENV, PIN_ENABLED: 'yes' }), /PIN_ENABLED/);
});

test('pin: works with every auth provider', () => {
  assert.equal(loadConfig({ ...VALID_ENV, ...PIN_ENV, ...OKTA_ENV }).pin.enabled, true);
  assert.equal(loadConfig({ ...VALID_ENV, ...PIN_ENV, ...SAML_ENV }).pin.enabled, true);
});

test('TRUST_PROXY accepts a hop count', () => {
  assert.equal(loadConfig({ ...VALID_ENV, TRUST_PROXY: '1' }).trustProxy, 1);
  assert.equal(loadConfig({ ...VALID_ENV, TRUST_PROXY: '' }).trustProxy, false);
});
