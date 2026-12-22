'use strict';

/** Call sites protect pages with this and read `req.session.user`; nothing else. */
function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  return res.redirect('/login');
}

function redirectIfAuthenticated(req, res, next) {
  if (req.session && req.session.user) return res.redirect('/');
  return next();
}

module.exports = { requireAuth, redirectIfAuthenticated };
