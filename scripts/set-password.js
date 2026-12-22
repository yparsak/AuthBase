'use strict';

/**
 * Resets a user's password and ends their active sessions. This is the only
 * password reset path in Phase 1; run it by someone with server access.
 * Usage: npm run user:set-password -- <username>
 */

const bcrypt = require('bcrypt');
const { createDb } = require('../app/lib/db');
const { createUserRepository } = require('../app/lib/userRepository');
const { destroyUserSessions } = require('../app/lib/sessionStore');
const { validatePassword } = require('../app/lib/validation');
const { loadScriptConfig, print, printError, promptHidden } = require('./lib/cli');

async function main() {
  const username = process.argv[2];
  if (!username) {
    printError('Usage: npm run user:set-password -- <username>');
    return 1;
  }

  const config = loadScriptConfig();

  const password = await promptHidden('New password: ');
  const policyError = validatePassword(password);
  if (policyError) {
    printError(policyError);
    return 1;
  }
  const confirmation = await promptHidden('Repeat password: ');
  if (confirmation !== password) {
    printError('Passwords do not match.');
    return 1;
  }

  const db = createDb({ ...config.db, connectionLimit: 1 });
  try {
    const passwordHash = await bcrypt.hash(password, config.bcryptRounds);
    const userId = await createUserRepository(db).updatePasswordHash(username, passwordHash);
    if (userId === null) {
      printError(`No such user: ${username}`);
      return 1;
    }
    await destroyUserSessions(db, userId);
    print(`Password updated for ${username}. Their active sessions were ended.`);
    return 0;
  } finally {
    await db.close();
  }
}

main()
  .then((exitCode) => process.exit(exitCode))
  .catch((error) => {
    printError(`Password reset failed: ${error.message}`);
    process.exit(1);
  });
