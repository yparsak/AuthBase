#!/usr/bin/env bash
#
# Installs (or updates to) the latest tagged release of AuthBase.
#
#   Repository:  https://github.com/yparsak/AuthBase
#   Install dir: ~/src/AuthBase
#
# Run again at any time to move to a newer tag. Your .env, node_modules and
# logs are not touched. The script refuses to run if the install directory has
# local changes to tracked files.
#
# Overrides (mainly for testing):
#   AUTHBASE_REPO_URL   repository to install from
#   AUTHBASE_DIR        install directory

set -euo pipefail

REPO_URL="${AUTHBASE_REPO_URL:-https://github.com/yparsak/AuthBase}"
INSTALL_DIR="${AUTHBASE_DIR:-$HOME/src/AuthBase}"
MIN_NODE_MAJOR=22

# Release tags look like 1.2.3 or v1.2.3. Pre-releases (v1.2.3-rc1) are ignored.
TAG_PATTERN='^v?[0-9]+\.[0-9]+\.[0-9]+$'

info() { printf '==> %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "'$1' is required but not installed. $2"
}

check_prerequisites() {
  require_command git "Install git first."
  require_command node "Install Node.js ${MIN_NODE_MAJOR} or newer (https://nodejs.org)."
  require_command npm "npm normally ships with Node.js."

  local node_major
  node_major="$(node -p 'process.versions.node.split(".")[0]')"
  if [ "$node_major" -lt "$MIN_NODE_MAJOR" ]; then
    fail "Node.js ${MIN_NODE_MAJOR} or newer is required (found $(node -v))."
  fi
}

latest_tag() {
  local tags
  tags="$(git ls-remote --tags --refs "$REPO_URL")" \
    || fail "Could not read tags from ${REPO_URL}. Check network access and, for a private repository, your git credentials."

  printf '%s\n' "$tags" \
    | sed 's|.*refs/tags/||' \
    | { grep -E "$TAG_PATTERN" || true; } \
    | sort -V \
    | tail -n 1
}

git_in_install_dir() {
  git -C "$INSTALL_DIR" "$@"
}

install_or_update() {
  local tag="$1"

  if [ ! -e "$INSTALL_DIR" ]; then
    info "Cloning ${REPO_URL} into ${INSTALL_DIR}"
    mkdir -p "$(dirname "$INSTALL_DIR")"
    git -c advice.detachedHead=false clone --quiet --branch "$tag" "$REPO_URL" "$INSTALL_DIR"
    return
  fi

  [ -d "$INSTALL_DIR/.git" ] \
    || fail "${INSTALL_DIR} exists but is not a git checkout. Move it away or set AUTHBASE_DIR."

  local origin
  origin="$(git_in_install_dir remote get-url origin 2>/dev/null || true)"
  [ "$origin" = "$REPO_URL" ] || [ "$origin" = "${REPO_URL}.git" ] \
    || fail "${INSTALL_DIR} was cloned from a different repository (${origin##*@}). Refusing to touch it."

  if [ -n "$(git_in_install_dir status --porcelain --untracked-files=no)" ]; then
    fail "${INSTALL_DIR} has uncommitted changes to tracked files. Commit, stash or discard them first."
  fi

  git_in_install_dir fetch --quiet --tags --force origin

  local current_commit tag_commit
  current_commit="$(git_in_install_dir rev-parse HEAD)"
  tag_commit="$(git_in_install_dir rev-parse "tags/${tag}^{commit}")"
  if [ "$current_commit" = "$tag_commit" ]; then
    info "Already at the latest tag (${tag})"
    return
  fi

  local current
  current="$(git_in_install_dir describe --tags --always)"
  info "Updating ${current} to ${tag}"
  git -c advice.detachedHead=false -C "$INSTALL_DIR" checkout --quiet "tags/${tag}"
}

install_dependencies() {
  info "Installing npm dependencies"
  (cd "$INSTALL_DIR" && npm install --no-fund --no-audit)
}

create_env_file() {
  if [ -f "$INSTALL_DIR/.env" ]; then
    info ".env already exists; leaving it unchanged"
    return
  fi
  cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env"
  chmod 600 "$INSTALL_DIR/.env"
  info "Created ${INSTALL_DIR}/.env from .env.example"
}

main() {
  check_prerequisites

  info "Looking for the latest tag of ${REPO_URL}"
  local tag
  tag="$(latest_tag)"
  [ -n "$tag" ] || fail "${REPO_URL} has no release tags matching ${TAG_PATTERN} (for example v1.0.0)."
  info "Latest tag: ${tag}"

  install_or_update "$tag"
  install_dependencies
  create_env_file

  cat <<EOF

AuthBase ${tag} is installed in ${INSTALL_DIR}

Next steps:
  1. Edit ${INSTALL_DIR}/.env (database, SESSION_SECRET, AUTH_PROVIDER).
  2. Create the database schema:   cd ${INSTALL_DIR} && npm run db:reset -- --confirm
  3. Run the tests:                npm test
  4. Start the app:                npm start

See README.md and authbase_test.md for details.
EOF
}

main "$@"
