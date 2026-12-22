'use strict';

/**
 * Drops EVERY table in the database named by .env and recreates them from
 * schema.sql. All data is lost. Usage: npm run db:reset -- --confirm
 */

const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { createDb } = require('../app/lib/db');
const { PROJECT_ROOT, loadScriptConfig, print, printError } = require('./lib/cli');

const SCHEMA_FILE = path.join(PROJECT_ROOT, 'schema.sql');

function quoteIdentifier(name) {
  return `\`${name.replace(/`/g, '``')}\``;
}

async function dropAllTables(db) {
  const rows = await db.query('SHOW TABLES');
  const tableNames = rows.map((row) => Object.values(row)[0]);
  if (tableNames.length === 0) return tableNames;

  await db.query('SET FOREIGN_KEY_CHECKS = 0');
  await db.query(`DROP TABLE IF EXISTS ${tableNames.map(quoteIdentifier).join(', ')}`);
  await db.query('SET FOREIGN_KEY_CHECKS = 1');
  return tableNames;
}

async function main() {
  const { values } = parseArgs({ options: { confirm: { type: 'boolean', default: false } } });
  const config = loadScriptConfig();

  if (config.isProduction) {
    printError('Refusing to run: NODE_ENV=production.');
    return 1;
  }

  const { host, port, database } = config.db;
  print(`Target database: ${database} on ${host}:${port}`);

  if (!values.confirm) {
    printError('Nothing changed. Re-run with --confirm to drop all tables and recreate them.');
    return 1;
  }

  const schemaSql = fs.readFileSync(SCHEMA_FILE, 'utf8');
  // One connection pool that allows the multiple statements in schema.sql.
  const db = createDb({ ...config.db, connectionLimit: 1 }, { multipleStatements: true });
  try {
    const dropped = await dropAllTables(db);
    await db.query(schemaSql);
    print(`Dropped ${dropped.length} table(s) and recreated the schema from schema.sql.`);
    return 0;
  } finally {
    await db.close();
  }
}

main()
  .then((exitCode) => process.exit(exitCode))
  .catch((error) => {
    printError(`Reset failed: ${error.message}`);
    process.exit(1);
  });
