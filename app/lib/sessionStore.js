'use strict';

const session = require('express-session');
const logger = require('./logger');

const DEFAULT_CLEANUP_INTERVAL_MS = 15 * 60 * 1000;

function getExpiryMs(sess, defaultMaxAgeMs) {
  const expires = sess.cookie && sess.cookie.expires;
  return expires ? new Date(expires).getTime() : Date.now() + defaultMaxAgeMs;
}

/** express-session store backed by the `sessions` table (raw SQL, no extra dependency). */
class MariaDbSessionStore extends session.Store {
  constructor(db, { defaultMaxAgeMs, cleanupIntervalMs = DEFAULT_CLEANUP_INTERVAL_MS }) {
    super();
    this.db = db;
    this.defaultMaxAgeMs = defaultMaxAgeMs;
    this.cleanupTimer = setInterval(() => this.deleteExpired(), cleanupIntervalMs);
    this.cleanupTimer.unref();
  }

  get(sid, callback) {
    this.#find(sid).then((sess) => callback(null, sess), callback);
  }

  set(sid, sess, callback) {
    const userId = sess.user ? sess.user.id : null;
    this.db
      .query(
        `INSERT INTO sessions (sid, data, expires_at, user_id) VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           data = VALUES(data), expires_at = VALUES(expires_at), user_id = VALUES(user_id)`,
        [sid, JSON.stringify(sess), getExpiryMs(sess, this.defaultMaxAgeMs), userId],
      )
      .then(() => callback(null), callback);
  }

  touch(sid, sess, callback) {
    this.db
      .query('UPDATE sessions SET expires_at = ? WHERE sid = ?', [
        getExpiryMs(sess, this.defaultMaxAgeMs),
        sid,
      ])
      .then(() => callback(null), callback);
  }

  destroy(sid, callback) {
    this.db.query('DELETE FROM sessions WHERE sid = ?', [sid]).then(() => callback(null), callback);
  }

  async deleteExpired() {
    try {
      await this.db.query('DELETE FROM sessions WHERE expires_at <= ?', [Date.now()]);
    } catch (error) {
      logger.error('Session cleanup failed', { error });
    }
  }

  close() {
    clearInterval(this.cleanupTimer);
  }

  async #find(sid) {
    const rows = await this.db.query(
      'SELECT data FROM sessions WHERE sid = ? AND expires_at > ? LIMIT 1',
      [sid, Date.now()],
    );
    if (rows.length === 0) return null;

    try {
      return JSON.parse(rows[0].data);
    } catch (error) {
      logger.warn('Discarding unreadable session', { error });
      await this.db.query('DELETE FROM sessions WHERE sid = ?', [sid]);
      return null;
    }
  }
}

/** Ends every session of a user, e.g. after an administrator resets their password. */
async function destroyUserSessions(db, userId) {
  await db.query('DELETE FROM sessions WHERE user_id = ?', [userId]);
}

module.exports = { MariaDbSessionStore, destroyUserSessions };
