'use strict';

const DUPLICATE_ENTRY_CODE = 'ER_DUP_ENTRY';
const MAX_USERNAME_LENGTH = 255;

/** A failure with a message that is safe to show the user. */
class SignInError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function firstUsableString(candidates) {
  return candidates.find(
    (value) => typeof value === 'string' && value !== '' && value.length <= MAX_USERNAME_LENGTH,
  );
}

/**
 * First-login handling shared by the external providers (Okta, SAML).
 *
 * Accounts are matched on the provider's stable id (`externalId`), never on
 * username: linking by a mutable, user-influenced name could hand one person
 * another's account.
 */
function createExternalAccountResolver(users, providerName) {
  return {
    async findOrCreate({ externalId, usernameCandidates }) {
      const existing = await users.findByExternalId(providerName, externalId);
      if (existing) return existing;

      const username = firstUsableString(usernameCandidates);
      try {
        return await users.createExternal({
          authProvider: providerName,
          externalId,
          username: username || externalId,
        });
      } catch (error) {
        if (error.code !== DUPLICATE_ENTRY_CODE) throw error;

        // Two first logins raced and the other one won: use its row.
        const createdMeanwhile = await users.findByExternalId(providerName, externalId);
        if (createdMeanwhile) return createdMeanwhile;

        throw new SignInError(409, 'An account with this username already exists. Contact an administrator.');
      }
    },
  };
}

module.exports = { createExternalAccountResolver, SignInError, firstUsableString, MAX_USERNAME_LENGTH };
