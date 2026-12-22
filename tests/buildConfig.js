'use strict';

// Config builder for tests that need no database or third-party packages.

process.env.LOG_LEVEL = 'silent';

const { loadConfig } = require('../app/lib/config');

const BASE_ENV = {
  NODE_ENV: 'test',
  PORT: '3000',
  DB_HOST: 'localhost',
  DB_PORT: '3306',
  DB_USER: 'unused',
  DB_PASSWORD: '',
  DB_NAME: 'unused',
  SESSION_SECRET: 'x'.repeat(48),
  COOKIE_SECURE: 'false',
  BCRYPT_ROUNDS: '4',
  RATE_LIMIT_LOGIN_MAX: '1000',
  RATE_LIMIT_REGISTER_MAX: '1000',
};

function buildConfig(overrides = {}) {
  return loadConfig({ ...BASE_ENV, ...overrides });
}

module.exports = { BASE_ENV, buildConfig };
