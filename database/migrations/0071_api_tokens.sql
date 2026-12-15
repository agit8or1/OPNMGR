-- 0071_api_tokens (roadmap api.public)
--
-- Personal access tokens for the read-only public REST API (api/v1/index.php, inc/public_api.php, docs/API.md).
--   api_tokens        one row per token. Only the SHA-256 of the token is stored (token_sha256); the token itself is
--                     shown once when it is created. token_prefix is its first characters, for recognising it in lists.
--                     A token acts as its user: the user's current role, active flag and customer scope are read on
--                     every request, so deactivating the user, changing the role or narrowing the scope applies at
--                     once. revoked_at set = revoked for good. Deleting the user deletes the tokens.
--   api_rate_limits   fixed one-minute windows: requests per token and failed authentications per source address
-- The API answers only when the setting public_api_enabled is 1 (no row = off).
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS api_tokens (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    name            VARCHAR(100) NOT NULL,
    token_prefix    VARCHAR(16) NOT NULL COMMENT 'First characters of the token, shown in lists to recognise it',
    token_sha256    CHAR(64) NOT NULL COMMENT 'SHA-256 of the whole token, the token itself is never stored',
    scopes          VARCHAR(255) NOT NULL DEFAULT 'read' COMMENT 'Comma-separated, v1 knows only read',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by      INT NULL DEFAULT NULL,
    expires_at      DATETIME NULL DEFAULT NULL COMMENT 'NULL = does not expire',
    last_used_at    DATETIME NULL DEFAULT NULL,
    last_used_ip    VARCHAR(45) NULL DEFAULT NULL,
    revoked_at      DATETIME NULL DEFAULT NULL,
    revoked_by      INT NULL DEFAULT NULL,
    UNIQUE KEY uq_api_token_sha256 (token_sha256),
    KEY idx_api_token_user (user_id),
    CONSTRAINT fk_api_token_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS api_rate_limits (
    bucket          VARCHAR(80) NOT NULL COMMENT 'tok:<token id> or fail:<source address>',
    window_start    INT UNSIGNED NOT NULL COMMENT 'Unix time of the start of the one-minute window',
    hits            INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, window_start),
    KEY idx_api_rate_window (window_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
