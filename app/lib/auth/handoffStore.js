'use strict';

const DEFAULT_TTL_MS = 60 * 1000;

/**
 * Short-lived, single-use, in-memory store. Holds an identity that has been
 * validated at the SAML assertion consumer service until the same browser
 * collects it at /auth/saml/complete. Single process only.
 */
function createHandoffStore({ ttlMs = DEFAULT_TTL_MS, now = Date.now } = {}) {
  const entries = new Map();

  function sweep() {
    const current = now();
    for (const [key, entry] of entries) {
      if (entry.expiresAt <= current) entries.delete(key);
    }
  }

  return {
    put(key, value) {
      sweep();
      entries.set(key, { value, expiresAt: now() + ttlMs });
    },

    /** Returns the value and removes it, or null when absent or expired. */
    take(key) {
      const entry = entries.get(key);
      entries.delete(key);
      if (!entry || entry.expiresAt <= now()) return null;
      return entry.value;
    },

    get size() {
      return entries.size;
    },
  };
}

module.exports = { createHandoffStore };
