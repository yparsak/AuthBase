-- Single schema source until the first release. CREATE statements only.
-- Rebuild a database with: npm run db:reset -- --confirm  (see scripts/reset-db.js)

CREATE TABLE users (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- Local accounts: 3-30 chars, enforced by app validation. Okta and SAML
  -- accounts: an email address or similar, so the column is wider.
  username      VARCHAR(255) NOT NULL,
  -- NULL for accounts managed by an external provider (they have no local password).
  password_hash VARCHAR(255) NULL,
  auth_provider VARCHAR(20)  NOT NULL DEFAULT 'local',
  -- The provider's stable user id (Okta `sub`, SAML NameID or id attribute). NULL for local accounts.
  external_id   VARCHAR(255) NULL,
  -- PIN (Phase 4, used only when PIN_ENABLED=true). NULL pin_hash means the user is
  -- still on the default PIN, so enabling PINs later needs no backfill.
  pin_hash            VARCHAR(255) NULL,
  pin_changed_at      TIMESTAMP NULL,
  pin_failed_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  -- Set when pin_failed_attempts reaches PIN_MAX_ATTEMPTS; cleared by a PIN reset.
  pin_locked_at       TIMESTAMP NULL,
  created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  -- Case-insensitive collation: "Alice" and "alice" are the same username.
  UNIQUE KEY uq_users_username (username),
  -- Multiple NULL external_id values (local accounts) are allowed by UNIQUE.
  UNIQUE KEY uq_users_provider_external_id (auth_provider, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE sessions (
  -- Session ids are case-sensitive; compare them byte for byte.
  sid        VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  data       MEDIUMTEXT NOT NULL,
  expires_at BIGINT UNSIGNED NOT NULL COMMENT 'Unix epoch, milliseconds',
  user_id    BIGINT UNSIGNED NULL COMMENT 'Set once logged in; lets a password reset end that user''s sessions',
  PRIMARY KEY (sid),
  KEY idx_sessions_expires_at (expires_at),
  KEY idx_sessions_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
