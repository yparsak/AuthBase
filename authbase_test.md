# AuthBase: install, configure and test on a remote server

One codebase serves all three phases. A phase is selected by `AUTH_PROVIDER` in `.env`:

| Phase | `AUTH_PROVIDER` | What is tested |
|-------|-----------------|----------------|
| 1 | `local` | Register, login, logout, sessions, CSRF, rate limiting, password reset CLI |
| 2 | `okta`  | OpenID Connect sign-in with Okta |
| 3 | `saml`  | SAML 2.0 sign-in with a SAML IdP |

**Every phase is tested from a fresh install**: new directory, new database, new `.env`. Do not switch providers on a populated database (unsupported). Section 1 is done once per server. Sections 2 to 4 are repeated for each phase. Section 6 is the teardown to run between phases.

Placeholders used below: `authbase.example.com` (your hostname), `/opt/authbase` (install directory), `authbase` (OS user), `authbase_p1` (database for the phase under test).

Known gaps to watch for in the first run:

- The database-backed tests (`tests/auth.test.js`, `tests/oktaAuth.test.js`) have never been run. Expect that a failure there may be a test or code defect, not a server problem.
- `@node-saml/node-saml` and `samlClient.js` have never run against a real IdP. Phase 3 is the first real exercise of the signature checks.
- No `package-lock.json` exists yet. The first `npm install` creates one; commit it so later installs are reproducible.

---

## 1. One-time server preparation

### 1.1 Packages

Ubuntu/Debian example. Node must be **22 or newer** (`engines` in `package.json`).

```bash
sudo apt update
sudo apt install -y git build-essential python3 mariadb-server nginx certbot python3-certbot-nginx curl
node -v    # must print v22.x or newer; install via NodeSource or nvm if not
```

`build-essential` and `python3` are needed in case `bcrypt` has no prebuilt binary for the platform.

### 1.2 Dedicated OS user

```bash
sudo adduser --system --group --home /opt/authbase authbase
```

### 1.3 HTTPS reverse proxy

Okta and SAML require `https` redirect/callback URLs, and secure cookies are only sent over HTTPS, so test behind TLS even for Phase 1.

```bash
sudo certbot --nginx -d authbase.example.com
```

Replace the `location /` block of the generated server config (`/etc/nginx/sites-available/...`):

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
client_max_body_size 1m;   # a signed SAML assertion is well above the app's 10 KB form limit
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

The firewall should expose 80 and 443 only. Port 3000 and the database port stay closed to the outside.

### 1.4 Secrets you will need per phase

Generate a new session secret for every install:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

---

## 2. Fresh install (repeat for every phase)

### 2.1 Database

Use a new database per phase so nothing carries over. Phase 1 shown; use `authbase_p2` and `authbase_p3` later.

```bash
sudo mariadb <<'SQL'
CREATE DATABASE authbase_p1 CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE authbase_test CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'authbase'@'localhost' IDENTIFIED BY 'CHANGE-ME-DB-PASSWORD';
GRANT ALL PRIVILEGES ON authbase_p1.*   TO 'authbase'@'localhost';
GRANT ALL PRIVILEGES ON authbase_test.* TO 'authbase'@'localhost';
FLUSH PRIVILEGES;
SQL
```

`authbase_test` is for the automated tests only. **Its tables are dropped on every test run.** The name must end in `_test`.

### 2.2 Code

```bash
sudo rm -rf /opt/authbase/app-src
sudo -u authbase git clone <your-repo-url> /opt/authbase/app-src
#   or: rsync -a --exclude node_modules --exclude .env --exclude .git ./ server:/opt/authbase/app-src/
cd /opt/authbase/app-src
sudo -u authbase npm install
```

### 2.3 Configuration

```bash
cd /opt/authbase/app-src
sudo -u authbase cp .env.example .env
sudo -u authbase chmod 600 .env
sudo -u authbase nano .env
```

Settings common to all phases:

```ini
NODE_ENV=development        # NOT production: db:reset refuses to run in production (see 2.4)
PORT=3000
TRUST_PROXY=1               # one proxy (nginx) in front
COOKIE_SECURE=true          # we are on HTTPS; the default is false outside production
LOG_LEVEL=debug

DB_HOST=localhost
DB_PORT=3306
DB_USER=authbase
DB_PASSWORD=CHANGE-ME-DB-PASSWORD
DB_NAME=authbase_p1
DB_CONNECTION_LIMIT=10

SESSION_SECRET=<generated in 1.4>
SESSION_COOKIE_NAME=sid
SESSION_MAX_AGE_HOURS=8

# Phase-specific block: see sections 3, 4, 5
AUTH_PROVIDER=local

# Automated tests
TEST_DB_HOST=localhost
TEST_DB_PORT=3306
TEST_DB_USER=authbase
TEST_DB_PASSWORD=CHANGE-ME-DB-PASSWORD
TEST_DB_NAME=authbase_test
```

`NODE_ENV=development` here is a deliberate test-server compromise so `db:reset` works. A real production deployment sets `NODE_ENV=production` and builds the schema once from `schema.sql`.

### 2.4 Create the schema

```bash
cd /opt/authbase/app-src
sudo -u authbase npm run db:reset -- --confirm
```

Expected: `Target database: authbase_p1 on localhost:3306` then `Dropped 0 table(s) and recreated the schema from schema.sql.` Confirm:

```bash
sudo mariadb authbase_p1 -e "SHOW TABLES; DESCRIBE users;"
# tables: sessions, users. users has auth_provider and external_id columns.
```

### 2.5 Automated tests (gate before manual testing)

```bash
cd /opt/authbase/app-src
sudo -u authbase npm test
```

Pass criteria: 0 failures, and **no database test reported as skipped** (a skip means `TEST_DB_NAME` was not picked up from `.env`). Record any failure with its test name before going further; do not start manual testing on a red suite.

### 2.6 Run the app

Quick foreground run:

```bash
cd /opt/authbase/app-src && sudo -u authbase npm start
```

Or as a service (`/etc/systemd/system/authbase.service`):

```ini
[Unit]
Description=AuthBase
After=network.target mariadb.service

[Service]
User=authbase
WorkingDirectory=/opt/authbase/app-src
ExecStart=/usr/bin/node app/app.js
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now authbase
journalctl -u authbase -f          # live output
tail -f /opt/authbase/app-src/app/logs/app.log
```

### 2.7 Smoke check (all phases)

```bash
curl -sI https://authbase.example.com/ | head -5
```

Expected: `302` with `Location: /login`, plus the headers `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`. The log line `Server listening` shows the provider in use.

**Fail-fast checks** (stop the app, edit `.env`, start it, confirm a clear error and exit; then restore):

- Remove `SESSION_SECRET` -> startup error naming `SESSION_SECRET`.
- `AUTH_PROVIDER=ldap` -> error `AUTH_PROVIDER must be one of: local, okta, saml`.

---

## 3. Phase 1: local authentication

`.env`: `AUTH_PROVIDER=local`, `DB_NAME=authbase_p1`. For the rate-limit test also set `RATE_LIMIT_LOGIN_MAX=5`.

Use a normal browser for B-tests and `curl` where shown. Password policy: minimum length per `validation.js`, maximum 72 bytes.

| # | Test | Steps | Expected |
|---|------|-------|----------|
| 1.1 | Protected page redirects | Open `/` signed out | Redirect to `/login` |
| 1.2 | Register | `/register`, new username and a valid password | Account created; login works |
| 1.3 | Policy | Register with a too-short password, a mismatched confirmation, a username under 3 or over 30 characters, a 73-byte password | Each rejected with a field error; no row created |
| 1.4 | Duplicate / case | Register `Alice` then `alice` | Second refused (case-insensitive unique) |
| 1.5 | Login | Sign in with correct credentials | Redirect to `/`; protected page shows the username |
| 1.6 | Bad login | Wrong password; unknown user | Same generic error for both; no session |
| 1.7 | Session fixation | DevTools > Application > Cookies: note `sid` before login and after | Value **changes** at login |
| 1.8 | Session row | `SELECT sid, user_id, expires_at FROM sessions;` | A row with your `user_id` after login |
| 1.9 | Cookie flags | Inspect `sid` | `HttpOnly`, `Secure`, `SameSite=Lax` |
| 1.10 | Logout | Use the Sign out button; then press Back / open `/` | Session row gone; `/` redirects to `/login` |
| 1.11 | CSRF | `curl -i -X POST https://authbase.example.com/login -d 'username=a&password=b'` | `403` |
| 1.12 | CSRF, wrong token | Log in on browser A, POST `/logout` from `curl` without the token | `403`; still logged in |
| 1.13 | Rate limit | Submit wrong logins 6 times in 15 minutes (limit set to 5) | `429` "Too many login attempts" |
| 1.14 | Password reset CLI | `sudo -u authbase npm run user:set-password -- alice`, follow prompts | Old password refused, new one works, old sessions ended (`sessions` rows for that user are gone) |
| 1.15 | Hashing | `SELECT username, LEFT(password_hash,7) FROM users;` | Hash starts `$2b$12$`; no plaintext anywhere |
| 1.16 | Output escaping | Register username `<b>x</b>` if policy allows, or inspect error pages | Rendered as text, not markup |
| 1.17 | Local-only routes | `GET /register`, `POST /login` | Both exist under `local` |
| 1.18 | Session expiry | Set `SESSION_MAX_AGE_HOURS=1`... or delete the row in `sessions` while logged in, then reload | Redirect to `/login` |

Restart check: restart the service while logged in, reload `/`. Expected: still logged in (sessions are in MariaDB, not memory).

---

## 4. Phase 2: Okta (OIDC)

Start from a **fresh install** (section 6, then section 2 with `DB_NAME=authbase_p2`).

### 4.1 Okta side

1. Okta Admin > Applications > Create App Integration > **OIDC - OpenID Connect** > **Web Application**.
2. Sign-in redirect URI: `https://authbase.example.com/auth/callback`
3. Assignments: assign your test user (and a second test user for 4.9).
4. Copy the Client ID, Client Secret, and the issuer (for the default authorization server: `https://<org>.okta.com/oauth2/default`).

### 4.2 `.env`

```ini
AUTH_PROVIDER=okta
DB_NAME=authbase_p2
OKTA_ISSUER_URL=https://<org>.okta.com/oauth2/default
OKTA_CLIENT_ID=<client id>
OKTA_CLIENT_SECRET=<client secret>
OKTA_REDIRECT_URI=https://authbase.example.com/auth/callback
```

Then 2.4 (schema), 2.5 (automated tests), 2.6 (run).

### 4.3 Tests

| # | Test | Steps | Expected |
|---|------|-------|----------|
| 2.1 | Startup validation | Remove each `OKTA_*` variable in turn, start | Error naming that variable; app exits |
| 2.2 | Startup log | Start normally | `Server listening` with `authProvider: okta` |
| 2.3 | Sign-in | Open `/` | Redirect to `/login`, then to Okta; sign in; land on `/` |
| 2.4 | Row created | `SELECT id, username, auth_provider, external_id, password_hash IS NULL AS no_pw FROM users;` | One row: `auth_provider=okta`, `external_id` = Okta `sub`, `no_pw=1` |
| 2.5 | Repeat login | Sign out, sign in again | Same row reused; user count unchanged |
| 2.6 | Session regeneration | Compare `sid` before and after the callback | Value changes |
| 2.7 | Local routes disabled | `curl -i https://authbase.example.com/register` and `curl -i -X POST https://authbase.example.com/login` | Both `404` |
| 2.8 | Callback without login | `curl -i "https://authbase.example.com/auth/callback?code=x&state=y"` | `401` "Sign-in failed" |
| 2.9 | State mismatch | `curl -c jar -s -o /dev/null https://authbase.example.com/login` then `curl -b jar -i "https://authbase.example.com/auth/callback?code=bad&state=bad"` | `401`; no `users` row added |
| 2.10 | Denied at Okta | Unassign the test user, try sign-in | Okta error or `401`; no session |
| 2.11 | Logout | Sign out | Lands on `/signed-out`; `sid` cleared; session row gone |
| 2.12 | IdP session persists | Click "Sign in again" right after | Signs in without a password prompt (documented behavior: local logout only) |
| 2.13 | Second user | Sign in as a second Okta user | A second row; the first user is unaffected |
| 2.14 | Username collision | In `users`, insert a row with another account's future username, or create two Okta users with the same `preferred_username` | `409` "An account with this username already exists"; no login |
| 2.15 | Wrong secret | Set a bad `OKTA_CLIENT_SECRET`, restart, sign in | Sign-in fails with `401`; log shows `Okta authorization rejected` |
| 2.16 | CSRF still on | `curl -i -X POST https://authbase.example.com/logout` | `403` |

---

## 5. Phase 3: SAML

Start from a **fresh install** (section 6, then section 2 with `DB_NAME=authbase_p3`).

### 5.1 Identity provider side

Use any SAML 2.0 IdP: an Okta **SAML 2.0** app, Keycloak, or the test IdP at samltest.id. Settings to enter:

| IdP field | Value |
|-----------|-------|
| ACS / Single sign-on / Reply URL | `https://authbase.example.com/auth/saml/callback` |
| Entity ID / Audience URI | `https://authbase.example.com/saml/metadata` (must equal `SAML_ISSUER`) |
| Binding | HTTP-POST for the response |
| Assertion signature | **Signed** (required by the app) |
| NameID | A persistent/immutable value, **not** a reassignable email. Or send an attribute (e.g. `employeeId`) and set `SAML_ID_ATTRIBUTE` |
| Attribute statements | `email` -> user email (used for `SAML_USERNAME_ATTRIBUTE`) |

SP metadata for import is served at `https://authbase.example.com/auth/saml/metadata` once the app runs.

From the IdP, download its **signing certificate** (PEM) and note its SSO URL and entity ID.

### 5.2 `.env`

```ini
AUTH_PROVIDER=saml
DB_NAME=authbase_p3
SAML_ENTRY_POINT=https://idp.example.com/sso/saml
SAML_ISSUER=https://authbase.example.com/saml/metadata
SAML_CALLBACK_URL=https://authbase.example.com/auth/saml/callback
SAML_IDP_CERT=-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----
SAML_IDP_ISSUER=<IdP entity ID>
SAML_ID_ATTRIBUTE=            # leave empty to use the NameID
SAML_USERNAME_ATTRIBUTE=email
```

The certificate goes on one line with literal `\n` between lines. Several PEM blocks may be concatenated for rotation.

Then 2.4 (schema), 2.5 (automated tests), 2.6 (run). Check `https://authbase.example.com/auth/saml/metadata` returns XML (`curl -i`); a `500` here means a mistake in the library options in `samlClient.js`, which is the first sign of the untested-library risk.

### 5.3 Functional tests

| # | Test | Steps | Expected |
|---|------|-------|----------|
| 3.1 | Startup validation | Remove each required `SAML_*` variable in turn; also set an `http://` entry point or ACS (non-localhost) | Error naming the variable |
| 3.2 | Startup log | Start | `Server listening` with `authProvider: saml` |
| 3.3 | Sign-in | Open `/` | Redirect to `/login`, then to the IdP; sign in; return to `/` |
| 3.4 | Row created | `SELECT id, username, auth_provider, external_id, password_hash IS NULL AS no_pw FROM users;` | `auth_provider=saml`, `external_id` = NameID (or id attribute), `username` = email attribute, `no_pw=1` |
| 3.5 | Repeat login | Sign out, sign in again | Same row reused |
| 3.6 | Session regeneration | Compare `sid` before the ACS POST and after landing on `/` | Value changes |
| 3.7 | No leftover state | After login, check the `sessions.data` of your row | No `saml` key |
| 3.8 | Local routes disabled | `GET /register`, `POST /login` | Both `404` |
| 3.9 | Logout | Sign out | `/signed-out`; session row gone; IdP session still active (Single Logout is not built) |
| 3.10 | Second user | Second IdP user signs in | Second row |
| 3.11 | Unassigned user | Remove the user at the IdP, try sign-in | IdP error or `401`; no session |
| 3.12 | Large assertion | Add many group/attribute statements at the IdP so the assertion exceeds 10 KB, sign in | Still works (ACS limit 256 KB; nginx 1 MB) |
| 3.13 | Id attribute | Set `SAML_ID_ATTRIBUTE=employeeId`, restart on a fresh DB, sign in | `external_id` = that attribute's value |
| 3.14 | Missing id attribute | Set `SAML_ID_ATTRIBUTE=doesNotExist`, restart, sign in | `401`; no row (never falls back to NameID silently) |

### 5.4 Security tests (the important ones)

Use `curl` with a cookie jar, and for 3.19 to 3.21 a way to capture the browser's `SAMLResponse` (the SAML-tracer browser extension, or an intercepting proxy such as ZAP or mitmproxy).

| # | Test | Steps | Expected |
|---|------|-------|----------|
| 3.15 | ACS is CSRF-exempt, nothing else is | `curl -i -X POST https://authbase.example.com/auth/saml/callback -d "SAMLResponse=x&RelayState=$(printf 'a%.0s' {1..64})"` then `curl -i -X POST https://authbase.example.com/logout` | First: `401` (reached the handler, **not** `403`). Second: `403` |
| 3.16 | ACS path variants | POST the same body to `/auth/saml/callback/` and `/AUTH/SAML/CALLBACK` | `403` (fail closed) |
| 3.17 | Garbage response | POST `SAMLResponse=notxml` with a valid-format RelayState | `401`; no row; log shows `SAML response rejected` |
| 3.18 | IdP-initiated refused | From the IdP dashboard, launch the app tile (IdP-initiated), if the IdP offers it | Rejected (`401`): the response answers no request this server issued |
| 3.19 | Replay | Capture a valid `SAMLResponse` + `RelayState` during a real login. After login completes, re-POST them with `curl` | `401` (request ID already used) |
| 3.20 | Tampering | Capture a response, base64-decode, change the NameID, re-encode, POST | `401` (signature invalid) |
| 3.21 | Login CSRF | Browser A starts sign-in and the proxy **holds** the ACS POST. With a fresh `curl -c jar2`, POST that response to the ACS, then `curl -b jar2 -i https://authbase.example.com/auth/saml/complete` | ACS answers `303`; `/complete` answers `401` and `jar2` has no logged-in session. Release the held request in A: A logs in normally |
| 3.22 | Complete without ACS | `curl -b jar -i .../auth/saml/complete` after `curl -c jar .../login` | `401` |
| 3.23 | Wrong IdP certificate | Put a different certificate in `SAML_IDP_CERT`, restart, sign in | `401`; log shows rejection |
| 3.24 | Wrong audience | Change the IdP's Audience URI to something else, sign in | `401` |
| 3.25 | Unsigned assertion | Turn off assertion signing at the IdP (and response signing if separate), sign in | `401`. If login succeeds, stop: the signature requirement is not being enforced |
| 3.26 | Clock skew | Set the server clock ahead 5 minutes (`sudo timedatectl set-ntp false; sudo date -s ...`), sign in; then restore NTP | `401` (conditions outside the 30 s tolerance) |
| 3.27 | Certificate rotation | Put two PEM blocks (old + new) in `SAML_IDP_CERT`, restart, sign in signed with either | Works with both |
| 3.28 | Multi-process warning | Start a second instance on another port behind the same proxy and alternate | Intermittent `401` after the IdP redirect: this is the documented single-process limit, not a bug in this test |

Any security test that passes where "Expected" says refuse (3.19 to 3.21, 3.25) is a release blocker.

---

## 6. Teardown between phases

Run this before every new fresh install.

```bash
sudo systemctl stop authbase 2>/dev/null; pkill -u authbase node 2>/dev/null
sudo rm -rf /opt/authbase/app-src
sudo mariadb -e "DROP DATABASE IF EXISTS authbase_p1; DROP DATABASE IF EXISTS authbase_p2; DROP DATABASE IF EXISTS authbase_p3;"
# then recreate only the database for the next phase (section 2.1)
```

Also remove the redirect/ACS registration in the IdP if the hostname changes. Keep the TLS certificate and nginx config.

---

## 7. Result log

Copy this per phase.

```
Phase:            (1 local | 2 okta | 3 saml)
Date / commit:
Server / Node:
npm test:         pass / fail (names of failures, number skipped)
Manual tests:     list failed test numbers
Blockers:
Notes:
```
