'use strict';

const fs = require('node:fs');
const path = require('node:path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '..', '.env'), quiet: true });

const { loadConfig } = require('../app/lib/config');
const { createDb } = require('../app/lib/db');
const { BASE_ENV, buildConfig } = require('./buildConfig');

const SCHEMA_FILE = path.join(__dirname, '..', 'schema.sql');

function getTestDbEnv() {
  const name = process.env.TEST_DB_NAME;
  if (!name) return null;
  if (!name.endsWith('_test')) {
    throw new Error('TEST_DB_NAME must end with "_test": its tables are dropped on every run.');
  }
  return {
    DB_HOST: process.env.TEST_DB_HOST || 'localhost',
    DB_PORT: process.env.TEST_DB_PORT || '3306',
    DB_USER: process.env.TEST_DB_USER,
    DB_PASSWORD: process.env.TEST_DB_PASSWORD || '',
    DB_NAME: name,
  };
}

/** Pass to `test(..., { skip })` so database tests are skipped when no test DB is configured. */
const dbSkipReason = process.env.TEST_DB_NAME ? false : 'TEST_DB_NAME is not set';

/** Drops every table in the test database and recreates it from schema.sql. */
async function resetTestDatabase(dbEnv) {
  const config = loadConfig({ ...BASE_ENV, ...dbEnv });
  const db = createDb({ ...config.db, connectionLimit: 1 }, { multipleStatements: true });
  try {
    const rows = await db.query('SHOW TABLES');
    for (const row of rows) {
      await db.query(`DROP TABLE IF EXISTS \`${Object.values(row)[0]}\``);
    }
    await db.query(fs.readFileSync(SCHEMA_FILE, 'utf8'));
  } finally {
    await db.close();
  }
}

/**
 * Creates the app against the (freshly reset) test database.
 * `authDependencies` replaces provider collaborators, e.g. a fake `oidcClient`.
 */
async function createTestApp(envOverrides = {}, { authDependencies } = {}) {
  const dbEnv = getTestDbEnv();
  await resetTestDatabase(dbEnv);

  const config = buildConfig({ ...dbEnv, ...envOverrides });
  const db = createDb(config.db);
  const { createApp } = require('../app/app');
  const { app, close } = createApp(config, { db, authDependencies });

  return {
    app,
    db,
    config,
    async stop() {
      close();
      await db.close();
    },
  };
}

function extractCsrfToken(html) {
  const match = html.match(/name="_csrf" value="([^"]+)"/);
  if (!match) throw new Error('No CSRF token found in the page');
  return match[1];
}

function extractSessionCookie(response, cookieName = 'sid') {
  const cookies = response.headers['set-cookie'] || [];
  const match = cookies.map((cookie) => cookie.split(';')[0]).find((pair) => pair.startsWith(`${cookieName}=`));
  return match ? match.slice(cookieName.length + 1) : null;
}

/** Loads a form page with a supertest agent and returns its CSRF token. */
async function fetchCsrfToken(agent, pagePath) {
  const response = await agent.get(pagePath);
  return extractCsrfToken(response.text);
}

module.exports = {
  buildConfig,
  createTestApp,
  dbSkipReason,
  extractCsrfToken,
  extractSessionCookie,
  fetchCsrfToken,
};
