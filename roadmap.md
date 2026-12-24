# AuthBase

## Stack decisions
- **Backend:** Node.js + Express, EJS views.
- **Sessions:** `express-session`, backed by a MariaDB-backed session store (no Redis).
- **DB:** MariaDB.
- **Auth:** username/password, bcrypt, behind an `authProvider` interface
  (`app/lib/auth/`) so SSO can be added later without touching call sites.

## Phase 1 - Accounts and auth

Scope: self-registration, login, logout. No email, no roles, no admin UI.

### Scaffold
- [x] Align structure to `app/{lib,routes,public,views,views/partials}` and `scripts/lib/`; remove the empty `app/src/`.
- [x] `app/app.js` entry point; config loaded from `.env` via dotenv (port, DB credentials, session secret). Provide `.env.example`.
- [x] `app/lib/logger.js`; no `console.log` in production code.
- [x] Layout and shared partials (EJS + Bootstrap). All JS and CSS in external files; no inline scripts or handlers.

### Database
- [x] MariaDB connection module in `app/lib/` (pooled, raw SQL).
- [x] `schema.sql`: `CREATE TABLE` statements only: `users` (unique username, bcrypt hash, timestamps) and `sessions`. No drops in this file.
- [x] `scripts/reset-db.js`: drops and recreates all tables from `schema.sql`. Guards:
  - Refuses to run when `NODE_ENV=production`.
  - Prints the target host and database name (from `.env`) before doing anything.
  - Requires an explicit confirmation flag (e.g. `--confirm`); otherwise exits without changes.
- Until the first release, `schema.sql` is the single schema source and the database is rebuilt (drop and recreate) for every phase. Existing data is not preserved. After the first release, switch to numbered migrations.

### Sessions
- [x] Custom `express-session` store in `app/lib/` using the DB module and raw SQL, with expired-session cleanup.
- [x] Cookie hardening: `httpOnly`, `secure` (production), `sameSite`; secret from `.env`.
- [x] Regenerate the session on login (prevents fixation); destroy it on logout.

### Auth
- [x] `authProvider` interface in `app/lib/auth/`: `authenticate(req)` and `registerRoutes(router)`. Call sites use only `req.session.user` and `requireAuth`.
- [x] Provider selected at startup by `AUTH_PROVIDER` in `.env` (default `local`); fail fast on an unknown value.
- [x] Local provider (username/password, bcrypt) implementing the interface; adds `POST /login`.
- [x] `requireAuth` middleware.
- [x] `GET /` (index): if the user is not logged in, redirect to the login page immediately; if logged in, show the protected page.
- [x] Routes and views: register, login, logout, one protected example page. Forms use GET/POST only.
- [x] Validation on all inputs (required, type, length); escape output.
- [x] Password policy: minimum length, and maximum length of 72 bytes (bcrypt truncation).

### Abuse protection
- [x] CSRF protection on all state-changing forms.
- [x] Rate limiting on login and register (in-memory store; single process only).

### Operations
- [x] `scripts/`: reset a user's password (CLI, run by whoever has server access). This is the only reset path in Phase 1.

### Tests
- [ ] `node:test` + `supertest`: register, login, logout, session regeneration, CSRF rejection, rate limiting, session store, password policy. Written; unit tests pass, database-backed tests not yet run (needs `TEST_DB_*` in `.env`, then `npm test`).

### Out of scope (later phases)
- Email-based password reset and email verification (open registration without verification allows junk accounts).
- Roles, authorization, admin UI.
- Okta provider (Phase 2) and SAML provider (Phase 3).
- Schema migrations.

## Phase 2 - Okta authentication

Goal: an administrator chooses local or Okta authentication by editing `.env`. No code changes at call sites.

- [x] `.env`: `AUTH_PROVIDER=local|okta`; for Okta: `OKTA_ISSUER_URL`, `OKTA_CLIENT_ID`, `OKTA_CLIENT_SECRET`, `OKTA_REDIRECT_URI`. Add to `.env.example`.
- [x] Startup validation: when `AUTH_PROVIDER=okta`, fail fast if any Okta variable is missing.
- [x] Okta provider in `app/lib/auth/` implementing the `authProvider` interface, using OIDC authorization code flow with PKCE (`openid-client`).
- [x] Provider routes: login redirect to Okta, callback (validate `state`, `nonce` and ID token), logout.
- [x] Session regenerated after a successful callback (same rule as local login).
- [x] `schema.sql`: `users.password_hash` nullable; add `auth_provider` and `external_id` (Okta `sub`), unique together.
- [x] First Okta login auto-creates a local `users` row (no password hash); later logins match on `external_id`.
- [x] When `AUTH_PROVIDER=okta`, the local login and register routes and views are disabled, so local passwords can't bypass Okta.
- [ ] Tests: provider selection, startup validation, callback `state` mismatch rejected, first-login user creation, repeat login reuses the row, local routes disabled under Okta. The Okta service is mocked. Written; the provider and config unit tests pass, the database-backed tests (`tests/oktaAuth.test.js`) have not been run.
- `AUTH_PROVIDER` is chosen once, at first install. Switching providers on a populated database is unsupported; the administrator handles any migration of existing users manually.
- `users.username` for Okta accounts is the `preferred_username` claim, falling back to `email`, then `sub`. It is set on first login only and not refreshed. Accounts are matched on `sub`, never on username, and are never linked to an existing local account by name. A username already taken by another account gives a 409 for an administrator to resolve.
- Logout ends the local session only and lands on `/signed-out`. The Okta session stays active, so "Sign in again" signs the user back in without a password prompt. Ending the Okta session too (RP-initiated logout) needs a registered post-logout redirect URI and is not built.
- `app/lib/auth/oidcClient.js` is the only code that calls `openid-client` (v6, ESM-only, loaded with dynamic `import()`). It has not been run against a real Okta tenant; the tests fake it.

## Phase 3 - SAML authentication

Goal: a third deploy-time option, `AUTH_PROVIDER=saml`, for projects started from this template whose identity provider cannot do OIDC. Same model as Phase 2: one provider per install, chosen in `.env`, no change at call sites. Prefer Okta/OIDC when the IdP supports it; it is the smaller attack surface.

- [x] `.env`: `AUTH_PROVIDER=local|okta|saml`; for SAML: `SAML_ENTRY_POINT`, `SAML_ISSUER`, `SAML_CALLBACK_URL`, `SAML_IDP_CERT`; optional `SAML_IDP_ISSUER`, `SAML_ID_ATTRIBUTE`, `SAML_USERNAME_ATTRIBUTE`, `SAML_NAME_ID_FORMAT`, `SAML_SP_PRIVATE_KEY`. Add to `.env.example`.
- [x] Startup validation: when `AUTH_PROVIDER=saml`, fail fast if a required variable is missing or a URL is not https (http allowed for localhost).
- [x] `app/lib/auth/samlClient.js` is the only code that calls `@node-saml/node-saml`. Fixed settings: signed assertions required, `validateInResponseTo=always` (so IdP-initiated sign-in is refused), audience check against `SAML_ISSUER`, 30 s clock skew.
- [x] `app/lib/auth/samlProvider.js` implements the `authProvider` interface: `GET /login` (redirect binding), `POST <SAML_CALLBACK_URL path>` (assertion consumer service), `GET /auth/saml/complete`, `GET /auth/saml/metadata`, `POST /logout`, `GET /signed-out`. No local login or register routes.
- [x] Login-CSRF defence without weakening cookies: the ACS POST is cross-site, so the `sameSite=lax` session cookie is not sent with it. The ACS validates the assertion and parks the identity under a random `RelayState` (one-time, 60 s). It then redirects (303) to `/auth/saml/complete`, a same-site GET that carries the session cookie. That route logs in only if the session's own `RelayState` matches. An assertion posted by an attacker into a victim's browser finds no match.
- [x] The ACS path is exempt from CSRF tokens and gets a 256 KB body limit (the global limit is 10 KB, too small for a signed assertion). Providers declare this with `externalPostPaths`; no other route is exempt.
- [x] Accounts match on a stable identifier, never on username: `SAML_ID_ATTRIBUTE` if set, otherwise the NameID. Configure the IdP to send a persistent/immutable value. `auth_provider='saml'`, `external_id` = that value. No schema change.
- [x] Shared first-login logic (find by `external_id`, create, duplicate-race handling) moved from the Okta provider into `app/lib/auth/externalAccounts.js`; Okta and SAML both use it.
- [ ] Tests: config validation, routes registered, login redirect stores `RelayState`, ACS parks identity and redirects, complete logs in / creates / reuses the row, replay and cross-session `RelayState` refused, ACS rejection paths, CSRF exemption limited to the ACS path. Written (fake SAML client); not yet run, see below.
- `@node-saml/node-saml` has not been installed or run in the environment where this was written (no npm access), and `samlClient.js` has never been run against a real IdP. First step in a real project: `npm install`, then `npm test`, then one sign-in against the IdP (or a test IdP such as samltest.id or Keycloak).
- Pending-request state (node-saml's request-ID cache and the RelayState handoff) is in memory: single process only, like the rate limiter. Behind several instances, replace both with a shared store or login fails intermittently.
- Logout ends the local session only and lands on `/signed-out`. SAML Single Logout is not built. The IdP session stays active.
- The IdP signing certificate is pinned in `SAML_IDP_CERT`. It may hold several PEM blocks, so a new certificate can be added before the old one expires. Certificate expiry is an outage; put the date in the project's operations notes.
- Not built: encrypted assertions, SP-signed metadata, multiple IdPs, IdP-initiated sign-in.

## Phase 4 - PIN number (second factor for signing actions)

Goal: after a user authenticates (any provider: local, Okta, SAML), they can be asked for a 5-digit PIN to confirm a sensitive action. Example: an electronic work order system where users log in with their password (or SSO) but sign each work order with their PIN. The PIN is stored on the `users` row, so it is independent of `AUTH_PROVIDER`. It does not replace authentication; `requireAuth` always runs first.

Decisions (agreed):
- Default PIN is `00000`, but it is never accepted for verification. A user on the default must change it first.
- Verification is per action, every time. No "unlocked for N minutes" window and no caching of a successful entry.
- A PIN locks after N consecutive failures. A locked or forgotten PIN is recovered by user self-service after re-authentication (no CLI path).

### Configuration (`.env`, add to `.env.example`)
- [x] `PIN_ENABLED=true|false` (default `false`, so existing installs do not change behaviour). Admin enables or disables the feature here.
- [x] `PIN_EXPIRY_DAYS` (default `90`; `0` = never expires). Days after the last change before a change is forced.
- [x] `PIN_MAX_ATTEMPTS` (default `5`). Consecutive failures before the PIN locks.
- [x] `PIN_PEPPER`: server-side secret, required when `PIN_ENABLED=true` (see Storage).
- [x] `PIN_DEFAULT` (default `00000`): must be exactly 5 digits.
- [x] Startup validation (fail fast): when enabled, `PIN_PEPPER` present (minimum length), `PIN_DEFAULT` is 5 digits, `PIN_EXPIRY_DAYS` and `PIN_MAX_ATTEMPTS` are non-negative integers (attempts at least 1). Log a warning at startup when `PIN_ENABLED=false`.

### Database (`schema.sql`; DB is rebuilt, no migration)
- [x] `users`: `pin_hash` (nullable), `pin_changed_at` (nullable), `pin_failed_attempts` (default 0), `pin_locked_at` (nullable).
- [x] Lazy provisioning: `pin_hash IS NULL` means "still on the default PIN". No hash of `00000` is stored, and enabling PINs later needs no backfill. Existing and new users are treated the same way.

### Storage and rules
- [x] Hash with bcrypt over `HMAC-SHA256(PIN_PEPPER, userId + ":" + pin)`. Reuses the existing bcrypt dependency. The pepper is needed because only 100,000 PINs exist: a leaked `pin_hash` column alone could be brute-forced in seconds without it. The pepper lives in `.env`, not in the database.
- [x] Format: exactly 5 digits, string type end to end (never a JS number; leading zeros matter). Validated in `app/lib/validation.js`.
- [x] On change, reject: the default, the current PIN, all-same digits (`11111`), and straight sequences (`12345`, `54321`). Confirmation field must match.
- [x] Expired means `now - pin_changed_at > PIN_EXPIRY_DAYS`. A user on the default is treated as expired.

### Module and flow
- [x] `app/lib/pin.js` (one cohesive domain module, per the architect rule): `createPinService(config, { users })` returns `getStatus`, `verify`, `change`, `reset`. All SQL goes through `userRepository.js`. Routes are in `app/routes/pin.js`.
- [x] `createRequirePin(pinService)` in `app/lib/auth/guards.js` returns the `requirePin` middleware, used after `requireAuth`. It checks `req.body.pin` on every request. Default or expired PIN: redirect to `/pin/change`. Locked: redirect to `/pin/reset`. Wrong PIN: 403. When `PIN_ENABLED=false` it passes through (see risks).
- [x] `POST /pin/verify`, returning the standard JSON envelope. Consuming apps call `pinService.verify` directly or use the middleware. The result is never stored in the session. `POST /pin/demo-sign` and a form on the home page show `requirePin` in use; delete them in a real project.
- [x] Routes and views: change PIN (current + new + confirm), forgot/locked PIN reset. Forms are GET/POST only, CSRF-protected. Input is `type="password"`, `inputmode="numeric"`, `autocomplete="off"`. No inline scripts.
- [x] Failure handling: each wrong PIN increments `pin_failed_attempts` in the database (not in memory, so a restart does not clear it). At `PIN_MAX_ATTEMPTS` the PIN locks (`pin_locked_at`) and `verifyPin` refuses even the correct PIN until reset. A correct PIN zeroes the counter. Update the counter with a single atomic `UPDATE ... SET pin_failed_attempts = pin_failed_attempts + 1` so concurrent guesses cannot race past the limit.
- [x] The existing in-memory rate limiter is also applied to PIN routes as a second layer.
- [x] Self-service reset (built; not run against a real Okta or IdP) requires fresh re-authentication, then sets a new PIN without needing the old one, clearing the lock and the counter:
  - Local: re-enter the account password.
  - Okta: new authorization request with `prompt=login` and `max_age=0`.
  - SAML: new AuthnRequest with `ForceAuthn=true`.
- [x] Logging via `app/lib/logger.js`: verify success, failure, lock, change and reset, with user id. The PIN value is never logged and never put in a URL or query string.

### Tests
- [ ] Config validation (enabled/disabled, missing pepper, bad values). Format and weak-PIN rules. Default PIN refused for verification. Lazy provisioning (null hash). Expiry boundary. Lockout at exactly N failures, correct PIN refused while locked, counter reset on success. Concurrent failures do not exceed the limit. Change requires the correct current PIN. Reset requires fresh re-authentication for each provider (providers mocked). `requirePin` redirect and pass-through behaviour. CSRF rejection on PIN forms. Works under `AUTH_PROVIDER=local|okta|saml`.

### Risks and limits
- Entropy is low by design: 100,000 values. Security rests on the lockout and the pepper, not on the PIN itself. A 5-digit PIN is a convenience confirmation, not strong authentication.
- A locked PIN with no CLI path means recovery depends on re-authentication working. If the IdP is down or misconfigured, locked users cannot sign. Add `scripts/reset-pin.js` later if this becomes an operations issue.
- Setting the first PIN (leaving the default) is protected only by the authenticated session. A hijacked session can set the PIN and sign as that user. Idle session timeout (not built) is the mitigation.
- `PIN_ENABLED=false` makes `requirePin` pass through, so a consuming app that depends on it silently loses its signature check. Consuming apps must treat `PIN_ENABLED=false` as a deliberate deployment choice.
- Rotating `PIN_PEPPER` invalidates every stored PIN. It is not supported without resetting all PINs.
- The PIN confirms identity at the moment of signing. It does not make a regulated electronic signature by itself. Signature records (who, what, when, meaning) are the consuming app's job, and FDA 21 CFR Part 11 style requirements, if they apply, need a separate review.

### Out of scope
- PIN history (reuse of older PINs), admin UI, CLI reset, per-role PIN policy, idle session timeout, signature record storage.

### Implementation notes
- Expiry is computed in SQL (`pin_changed_at < NOW() - INTERVAL n DAY`), so Node and database time zones cannot disagree.
- Attempts are reserved before the PIN is compared (one atomic `UPDATE ... WHERE pin_failed_attempts < max`), and a correct PIN gives the attempt back. The lock is set only after a wrong PIN, so a correct fifth entry is not punished. Entering the current PIN on the change form uses the same counter, so it is not a way around the lockout.
- A reset requires proof that the sign-in belongs to the same account: the provider callback compares the account to the session user, and stores `req.session.reauthAt`. The proof is single use and valid for 5 minutes. The new PIN is validated before the proof is used up.
- Okta: the request adds `prompt=login` and `max_age=0`, and the ID token's `auth_time` must be within 120 seconds (`openid-client` `maxAge`).
- SAML: `node-saml` sets `ForceAuthn` per instance, so `samlClient.js` keeps a second instance with `forceAuthn: true`. Both share one `InMemoryCacheProvider` for request IDs. The assertion's `AuthnInstant` is not checked; an IdP that ignores `ForceAuthn` would not force a new login.
- `PIN_DEFAULT` is configurable but must be 5 digits. It is only ever the refused starting value.

### Test status
- Unit tests (`tests/pin.test.js`, `tests/pinRoutes.test.js`, PIN cases in `config`, `validation`, `oktaProvider` and `samlProvider` tests) pass. They use fakes: no database, bcrypt or Express app.
- `tests/pinAuth.test.js` needs `TEST_DB_*` and `npm install`. It has not been run, so the SQL, the EJS views and the end-to-end flow are unverified. Run `npm test` first.
- Not verified: the `@node-saml/node-saml` second-instance and shared-cache approach, and the Okta `max_age`/`auth_time` check, against real services.
