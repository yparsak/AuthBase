<p align="center">
  <img src="AuthBase.png" alt="AuthBase" width="420">
</p>

# AuthBase

A starter template for Node.js web applications that need user accounts and sign-in. Start a new project from it instead of rebuilding authentication each time.

Built with Node.js, Express, EJS and Bootstrap, with MariaDB for users and sessions. It is a template: it is not meant to be deployed as is.

## What it provides

- **Three sign-in options, chosen at install time** with one setting (`AUTH_PROVIDER` in `.env`):
  - `local`: username and password (bcrypt), with self-registration
  - `okta`: OpenID Connect (authorization code flow with PKCE)
  - `saml`: SAML 2.0 (signed assertions required, SP-initiated only)
- Database-backed sessions, with the session id regenerated at login and destroyed at logout
- CSRF protection, rate limiting on login and registration, security headers, strict input validation
- One `authProvider` interface, so pages only use `requireAuth` and `req.session.user`, whichever provider is active
- An optional 5-digit PIN (`PIN_ENABLED=true`, off by default) that users enter after signing in to confirm a sensitive action, such as signing a work order. It works with every provider. Routes use `requirePin`, or call `pinService.verify`, and the PIN is checked on every action
- Command-line tools to rebuild the database and reset a user's password
- Automated tests (`node:test` and `supertest`)

Switching providers on a database that already has users is not supported. Pick one per install.

## Requirements

- Linux or macOS with `git`, Node.js 22 or newer, and npm
- MariaDB (or MySQL-compatible) server
- HTTPS in front of the app when using Okta or SAML

## Install

The install script finds the latest release tag of this repository and installs that version into `~/src/AuthBase`:

```bash
curl -fsSL https://raw.githubusercontent.com/yparsak/AuthBase/main/install.sh | bash
```

To read the script before running it:

```bash
curl -fsSLO https://raw.githubusercontent.com/yparsak/AuthBase/main/install.sh
less install.sh
bash install.sh
```

The script:

1. checks that git, Node.js 22+ and npm are available
2. looks up the newest tag of the form `v1.2.3` (pre-releases are ignored)
3. clones the repository into `~/src/AuthBase` and checks out that tag
4. runs `npm install`
5. creates `.env` from `.env.example` if it does not exist yet

Run it again later to move to a newer tag. It leaves your `.env` alone, and stops if tracked files in `~/src/AuthBase` have local changes.

## Configure and run

```bash
cd ~/src/AuthBase
nano .env                          # database, SESSION_SECRET, AUTH_PROVIDER, provider settings
npm run db:reset -- --confirm      # creates the tables (drops existing ones; refuses when NODE_ENV=production)
npm test                           # optional
npm start
```

`.env.example` documents every setting, including the `OKTA_*` and `SAML_*` blocks. Generate `SESSION_SECRET` with:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Reset a user's password (local provider):

```bash
npm run user:set-password -- <username>
```

## More documentation

- [`roadmap.md`](roadmap.md): scope and status of each phase, and known limitations
- [`authbase_test.md`](authbase_test.md): installing and testing each phase on a remote server
- [`schema.sql`](schema.sql): the database schema
