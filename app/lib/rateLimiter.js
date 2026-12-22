'use strict';

/**
 * Fixed-window, in-memory rate limiter keyed by client IP (`req.ip`).
 * State lives in this process only: it is lost on restart and not shared
 * between multiple processes. Behind a proxy, set TRUST_PROXY so `req.ip`
 * is the real client and not the proxy.
 */
function createRateLimiter({ windowMs, max, message = 'Too many requests. Try again later.' }) {
  const windows = new Map();

  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of windows) {
      if (entry.resetAt <= now) windows.delete(key);
    }
  }, windowMs);
  sweeper.unref();

  function middleware(req, res, next) {
    const now = Date.now();
    const key = req.ip;

    let entry = windows.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      windows.set(key, entry);
    }

    entry.count += 1;
    if (entry.count <= max) return next();

    res.set('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
    const error = new Error(message);
    error.status = 429;
    return next(error);
  }

  middleware.reset = () => windows.clear();
  middleware.stop = () => clearInterval(sweeper);
  return middleware;
}

module.exports = { createRateLimiter };
