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

    async findById(id) {
      const rows = await db.query('SELECT id, username, password_hash FROM users WHERE id = ? LIMIT 1', [id]);
      return rows[0] || null;
    },

    /**
     * PIN columns for one user. `pin_expired` is computed by the database so the
     * comparison does not depend on the Node and database time zones agreeing.
     * `expiryDays` 0 means PINs never expire.
     */
    async findPinState(id, expiryDays) {
      const rows = await db.query(
        `SELECT pin_hash, pin_failed_attempts, pin_locked_at,
                (pin_changed_at IS NULL OR pin_changed_at < (NOW() - INTERVAL ? DAY)) AS pin_expired
           FROM users WHERE id = ? LIMIT 1`,
        [expiryDays, id],
      );
      if (!rows[0]) return null;
      return {
        pinHash: rows[0].pin_hash,
        failedAttempts: Number(rows[0].pin_failed_attempts),
        isLocked: rows[0].pin_locked_at !== null,
        isExpired: expiryDays > 0 && Number(rows[0].pin_expired) === 1,
      };
    },

    /** Stores a new PIN hash, restarts the expiry clock, and clears any lock. */
    async setPinHash(id, pinHash) {
      await db.query(
        `UPDATE users SET pin_hash = ?, pin_changed_at = NOW(), pin_failed_attempts = 0, pin_locked_at = NULL
          WHERE id = ?`,
        [pinHash, id],
      );
    },

    /**
     * Atomically uses up one PIN attempt before the PIN is checked, so parallel
     * guesses cannot get past the limit. Returns false when the PIN is locked or
     * the attempts are already used up.
     */
    async reservePinAttempt(id, maxAttempts) {
      const result = await db.query(
        `UPDATE users SET pin_failed_attempts = pin_failed_attempts + 1
          WHERE id = ? AND pin_locked_at IS NULL AND pin_failed_attempts < ?`,
        [id, maxAttempts],
      );
      return result.affectedRows === 1;
    },

    /** A correct PIN gives its reserved attempt back. A locked PIN stays locked. */
    async clearPinFailures(id) {
      await db.query('UPDATE users SET pin_failed_attempts = 0 WHERE id = ? AND pin_locked_at IS NULL', [id]);
    },

    /** After a wrong PIN: lock once the reserved attempts reach the maximum. */
    async lockPinIfExhausted(id, maxAttempts) {
      await db.query(
        `UPDATE users SET pin_locked_at = COALESCE(pin_locked_at, NOW())
          WHERE id = ? AND pin_failed_attempts >= ?`,
        [id, maxAttempts],
      );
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
