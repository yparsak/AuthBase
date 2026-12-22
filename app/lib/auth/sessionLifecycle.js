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

module.exports = { loginUser, logoutUser, saveSession };
