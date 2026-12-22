'use strict';

const mysql = require('mysql2/promise');

/**
 * Pooled MariaDB access with raw SQL. Always pass values through `params`
 * (`?` placeholders); never build SQL from user input.
 */
function createDb(dbConfig, extraOptions = {}) {
  const pool = mysql.createPool({
    host: dbConfig.host,
    port: dbConfig.port,
    user: dbConfig.user,
    password: dbConfig.password,
    database: dbConfig.database,
    connectionLimit: dbConfig.connectionLimit,
    waitForConnections: true,
    charset: 'utf8mb4',
    ...extraOptions,
  });

  return {
    async query(sql, params = []) {
      const [result] = await pool.query(sql, params);
      return result;
    },
    close() {
      return pool.end();
    },
  };
}

module.exports = { createDb };
