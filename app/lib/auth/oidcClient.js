'use strict';

const SCOPE = 'openid profile email';

/**
 * Thin adapter around `openid-client` (v6, ESM-only, loaded lazily with
 * dynamic import so the library is never touched when AUTH_PROVIDER=local).
 * Keeping every library call here means the provider can be tested with a fake.
 *
 * Contract used by oktaProvider:
 *   createAuthorizationRequest() -> { url, state, nonce, codeVerifier }
 *   completeAuthorization(callbackUrl, { state, nonce, codeVerifier }) -> ID token claims
 *     (rejects when state, nonce, PKCE, signature, issuer, audience or expiry checks fail)
 */
function createOidcClient(oktaConfig) {
  let configurationPromise = null;

  // Provider metadata and signing keys are discovered once and reused. A failed
  // discovery is not cached, so the next request retries.
  function getConfiguration(client) {
    if (!configurationPromise) {
      configurationPromise = client.discovery(
        new URL(oktaConfig.issuerUrl),
        oktaConfig.clientId,
        undefined,
        client.ClientSecretBasic(oktaConfig.clientSecret),
      );
      configurationPromise.catch(() => {
        configurationPromise = null;
      });
    }
    return configurationPromise;
  }

  return {
    // forceLogin: ask Okta to show a fresh login even if a session exists (re-authentication).
    async createAuthorizationRequest({ forceLogin = false } = {}) {
      const client = await import('openid-client');
      const configuration = await getConfiguration(client);

      const codeVerifier = client.randomPKCECodeVerifier();
      const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
      const state = client.randomState();
      const nonce = client.randomNonce();

      const url = client.buildAuthorizationUrl(configuration, {
        redirect_uri: oktaConfig.redirectUri,
        scope: SCOPE,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        state,
        nonce,
        ...(forceLogin ? { prompt: 'login', max_age: '0' } : {}),
      });

      return { url: url.href, state, nonce, codeVerifier };
    },

    // maxAgeSeconds (re-authentication only): the ID token must carry a recent auth_time.
    async completeAuthorization(callbackUrl, { state, nonce, codeVerifier, maxAgeSeconds }) {
      const client = await import('openid-client');
      const configuration = await getConfiguration(client);

      const tokens = await client.authorizationCodeGrant(configuration, new URL(callbackUrl), {
        pkceCodeVerifier: codeVerifier,
        expectedState: state,
        expectedNonce: nonce,
        idTokenExpected: true,
        ...(maxAgeSeconds === undefined ? {} : { maxAge: maxAgeSeconds }),
      });

      return tokens.claims();
    },
  };
}

module.exports = { createOidcClient };
