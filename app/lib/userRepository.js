'use strict';

function createUserRepository(db) {
  return {
    async findByUsername(username) {
      const rows = await db.query(
        'SELECT id, username, password_hash FROM users WHERE username = ? LIMIT 1',
        [username],
      );
      return rows[0] || null;
    },

    async create({ username, passwordHash }) {
      const result = await db.query(
        'INSERT INTO users (username, password_hash) VALUES (?, ?)',
        [username, passwordHash],
      );
      return { id: Number(result.insertId), username };
    },

    async findByExternalId(authProvider, externalId) {
      const rows = await db.query(
        'SELECT id, username FROM users WHERE auth_provider = ? AND external_id = ? LIMIT 1',
        [authProvider, externalId],
      );
      return rows[0] || null;
    },

    /** Creates an account managed by an external provider: it has no local password. */
    async createExternal({ authProvider, externalId, username }) {
      const result = await db.query(
        'INSERT INTO users (username, auth_provider, external_id) VALUES (?, ?, ?)',
        [username, authProvider, externalId],
      );
      return { id: Number(result.insertId), username };
    },

    /** Returns the user id, or null when the username does not exist. */
    async updatePasswordHash(username, passwordHash) {
      const user = await this.findByUsername(username);
      if (!user) return null;
      if (user.password_hash === null) {
        throw new Error(`${username} is managed by an external provider and has no local password`);
      }
      await db.query('UPDATE users SET password_hash = ? WHERE id = ?', [passwordHash, user.id]);
      return user.id;
    },
  };
}

module.exports = { createUserRepository };
