-- 0090_sso_saml_ldap (roadmap security.sso_saml_ldap)
--
-- LDAP / Active Directory password sign-in and SAML 2.0 sign-in (inc/sso_accounts.php, inc/sso_ldap.php,
-- inc/sso_saml.php, saml_login.php, saml_acs.php, saml_metadata.php, sso_settings.php, docs/SSO.md).
--   sso_identities      one row per account linked to a directory or SAML identity: the method (ldap or saml), the
--                       provider (the LDAP base DN, the SAML IdP entity ID) and the stable subject (the directory's
--                       unique id attribute or entry DN, the SAML NameID). link_key = SHA-256 of method, provider and
--                       subject: one account per identity, and one identity per method per account. Deleting the
--                       account deletes its links. OpenID Connect keeps its own columns on users (0073).
--   sso_saml_replay     SHA-256 of every accepted SAML Response ID and Assertion ID, kept until the assertion expires
--                       (NotOnOrAfter), so the same response or assertion is never accepted twice.
-- Both methods are off until an administrator enables them (settings sso_ldap_enabled / sso_saml_enabled = 1, no row =
-- off), so this migration changes no behaviour on its own.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS sso_identities (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    method          VARCHAR(8) NOT NULL COMMENT 'ldap or saml',
    provider        VARCHAR(255) NOT NULL COMMENT 'LDAP base DN or SAML IdP entity ID',
    subject         VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT 'Directory unique id or DN, or SAML NameID',
    link_key        CHAR(64) NOT NULL COMMENT 'SHA-256 of method, provider and subject',
    linked_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at   DATETIME NULL DEFAULT NULL,
    UNIQUE KEY uq_sso_identity_link (link_key),
    UNIQUE KEY uq_sso_identity_user_method (user_id, method),
    CONSTRAINT fk_sso_identity_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sso_saml_replay (
    id_sha256       CHAR(64) NOT NULL PRIMARY KEY COMMENT 'SHA-256 of an accepted Response or Assertion ID (prefixed by its kind)',
    expires_at      DATETIME NOT NULL COMMENT 'The assertion NotOnOrAfter, after which the row is purged',
    KEY idx_sso_saml_replay_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
