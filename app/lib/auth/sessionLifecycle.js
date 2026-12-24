'use strict';

function callbackToPromise(operation) {
  return new Promise((resolve, reject) => {
    operation((error) => (error ? reject(error) : resolve()));
  });
}

/** Writes the session to the store now, so a redirect cannot outrun the save. */
function saveSession(req) {
  return callbackToPromise((done) => req.session.save(done));
}

/**
 * Starts an authenticated session. The session id is regenerated first so an
 * id planted before login (session fixation) is never promoted to a logged-in one.
 */
async function loginUser(req, user) {
  await callbackToPromise((done) => req.session.regenerate(done));
  req.session.user = { id: user.id, username: user.username };
  await saveSession(req);
}

function logoutUser(req) {
  return callbackToPromise((done) => req.session.destroy(done));
}

// Re-authentication (PIN reset) is accepted for this long, once.
const REAUTH_WINDOW_MS = 5 * 60 * 1000;

/** Records that the signed-in user has just proved who they are again. */
async function markReauthenticated(req) {
  req.session.reauthAt = Date.now();
  await saveSession(req);
}

/** Same check as consumeReauthentication, without using it up (to decide what a page shows). */
function hasFreshReauthentication(req) {
  const { reauthAt } = req.session;
  return typeof reauthAt === 'number' && Date.now() - reauthAt <= REAUTH_WINDOW_MS;
}

/** True once per re-authentication, and only within the window. */
function consumeReauthentication(req) {
  const { reauthAt } = req.session;
  delete req.session.reauthAt;
  return typeof reauthAt === 'number' && Date.now() - reauthAt <= REAUTH_WINDOW_MS;
}

module.exports = {
  loginUser,
  logoutUser,
  saveSession,
  markReauthenticated,
  hasFreshReauthentication,
  consumeReauthentication,
  REAUTH_WINDOW_MS,
};
