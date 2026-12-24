'use strict';

const ACCEPTED_CLOCK_SKEW_MS = 30 * 1000;
const REQUEST_ID_LIFETIME_MS = 10 * 60 * 1000;

function firstValue(value) {
  const first = Array.isArray(value) ? value[0] : value;
  return typeof first === 'string' ? first : undefined;
}

/**
 * Thin adapter around `@node-saml/node-saml`, loaded lazily so the library is
 * never touched when AUTH_PROVIDER is not "saml". Keeping every library call
 * here means the provider can be tested with a fake.
 *
 * Security settings are fixed here, not configurable:
 *   - the assertion (or the whole response) must carry a valid signature from a pinned IdP certificate
 *   - validateInResponseTo=always: the response must answer a request this server issued,
 *     exactly once. IdP-initiated sign-in is therefore refused.
 *   - the audience must be SAML_ISSUER; conditions (NotBefore/NotOnOrAfter) are checked
 *
 * Contract used by samlProvider:
 *   createAuthorizationUrl(relayState, { forceAuthn }) -> Promise<string>
 *   validateResponse({ SAMLResponse, RelayState }) -> Promise<{ nameId, attributes }>
 *     (rejects when any check fails; attributes maps name -> first string value)
 *   generateMetadata()                   -> string (SP metadata XML)
 *
 * Not run against a real IdP yet; see roadmap, Phase 3.
 */
function createSamlClient(samlConfig) {
  let samlPromise = null;

  function getSaml() {
    if (!samlPromise) {
      samlPromise = Promise.resolve().then(() => {
        const { SAML, InMemoryCacheProvider } = require('@node-saml/node-saml');
        const options = {
          callbackUrl: samlConfig.callbackUrl,
          entryPoint: samlConfig.entryPoint,
          issuer: samlConfig.issuer,
          audience: samlConfig.issuer,
          idpCert: samlConfig.idpCerts,
          idpIssuer: samlConfig.idpIssuer || undefined,
          identifierFormat: samlConfig.nameIdFormat || null,
          wantAssertionsSigned: true,
          validateInResponseTo: 'always',
          requestIdExpirationPeriodMs: REQUEST_ID_LIFETIME_MS,
          acceptedClockSkewMs: ACCEPTED_CLOCK_SKEW_MS,
          signatureAlgorithm: 'sha256',
          digestAlgorithm: 'sha256',
          privateKey: samlConfig.spPrivateKey || undefined,
        };

        // ForceAuthn is an instance-wide setting in node-saml, so re-authentication
        // requests use a second instance. Both share one request-ID cache so either
        // instance can validate the response to a request the other issued.
        const cacheProvider = new InMemoryCacheProvider({ keyExpirationPeriodMs: REQUEST_ID_LIFETIME_MS });
        return {
          standard: new SAML({ ...options, cacheProvider }),
          forceAuthn: new SAML({ ...options, cacheProvider, forceAuthn: true }),
        };
      });
      samlPromise.catch(() => {
        samlPromise = null;
      });
    }
    return samlPromise;
  }

  return {
    async createAuthorizationUrl(relayState, { forceAuthn = false } = {}) {
      const instances = await getSaml();
      const saml = forceAuthn ? instances.forceAuthn : instances.standard;
      return saml.getAuthorizeUrlAsync(relayState, undefined, {});
    },

    async validateResponse({ SAMLResponse, RelayState }) {
      const { standard: saml } = await getSaml();
      const { profile } = await saml.validatePostResponseAsync({ SAMLResponse, RelayState });
      if (!profile) throw new Error('SAML response has no profile');

      const attributes = {};
      for (const [name, value] of Object.entries(profile.attributes || {})) {
        const text = firstValue(value);
        if (text !== undefined) attributes[name] = text;
      }
      return { nameId: profile.nameID, attributes };
    },

    async generateMetadata() {
      const { standard: saml } = await getSaml();
      return saml.generateServiceProviderMetadata(null, null);
    },
  };
}

module.exports = { createSamlClient };
