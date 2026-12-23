'use strict';

const { createLocalProvider } = require('./localProvider');
const { createOktaProvider } = require('./oktaProvider');
const { createSamlProvider } = require('./samlProvider');
const { requireAuth } = require('./guards');

const PROVIDER_FACTORIES = {
  local: createLocalProvider,
  okta: createOktaProvider,
  saml: createSamlProvider,
};

/** Picks the provider named by AUTH_PROVIDER. Fails fast on an unknown name. */
function createAuthProvider(config, dependencies) {
  const factory = PROVIDER_FACTORIES[config.authProvider];
  if (!factory) {
    throw new Error(`Unknown AUTH_PROVIDER "${config.authProvider}"`);
  }
  return factory(config, dependencies);
}

module.exports = { createAuthProvider, requireAuth };
