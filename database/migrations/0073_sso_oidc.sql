-- 0073_sso_oidc (roadmap security.sso)
--
-- OpenID Connect sign-in (inc/sso_oidc.php, sso_login.php, sso_callback.php, sso_settings.php, docs/SSO.md).
--   users.oidc_issuer      the identity provider (issuer URL) this account is linked to, NULL = not linked
--   users.oidc_subject     the provider's stable subject identifier (the ID token sub claim), compared byte for byte
--   users.oidc_link_key    SHA-256 of issuer, a newline and subject: one account per provider identity (unique key)
--   users.oidc_linked_at   when the link was recorded
--   sso_oidc_replay        SHA-256 of every ID token accepted, kept until the token expires, so the same token is
--                          never accepted twice (not even in another browser session)
-- Single sign-on is off until an administrator enables it (setting sso_oidc_enabled = 1, no row = off), so this
-- migration changes no behaviour on its own.
-- Idempotent: safe to re-run.

ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_issuer VARCHAR(255) NULL DEFAULT NULL COMMENT 'OIDC provider (issuer) this account is linked to, NULL = not linked';
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL DEFAULT NULL COMMENT 'OIDC sub claim of the linked identity';
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_link_key CHAR(64) NULL DEFAULT NULL COMMENT 'SHA-256 of issuer and subject, unique per provider identity';
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_linked_at DATETIME NULL DEFAULT NULL COMMENT 'When the OIDC link was recorded';
ALTER TABLE users ADD UNIQUE KEY IF NOT EXISTS uq_users_oidc_link (oidc_link_key);

CREATE TABLE IF NOT EXISTS sso_oidc_replay (
    token_sha256    CHAR(64) NOT NULL PRIMARY KEY COMMENT 'SHA-256 of an accepted ID token',
    expires_at      DATETIME NOT NULL COMMENT 'The token exp claim, after which the row is purged',
    KEY idx_sso_replay_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
