-- 0074_api_write (roadmap api.public)
--
-- Public REST API v1 writes (inc/public_api.php, docs/API.md).
--   api_tokens.scopes        now read or read,write. Tokens made before this migration keep read.
--   api_idempotency_keys     one row per (token, Idempotency-Key) for 24 hours: the hash of the request it was first
--                            used with and the response that request got, so a retried write is answered from here
--                            instead of being done twice. status_code NULL = the first request is still running.
-- Idempotent: safe to re-run.

ALTER TABLE api_tokens
    MODIFY scopes VARCHAR(255) NOT NULL DEFAULT 'read' COMMENT 'Comma-separated: read, or read,write';

CREATE TABLE IF NOT EXISTS api_idempotency_keys (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    token_id        INT NOT NULL,
    idem_key        VARCHAR(100) NOT NULL COMMENT 'The client Idempotency-Key header',
    request_sha256  CHAR(64) NOT NULL COMMENT 'SHA-256 of method, path and canonical JSON body',
    status_code     SMALLINT NULL DEFAULT NULL COMMENT 'NULL while the first request runs',
    response_body   MEDIUMTEXT NULL DEFAULT NULL COMMENT 'JSON body returned to the first request',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_api_idem_token_key (token_id, idem_key),
    KEY idx_api_idem_created (created_at),
    CONSTRAINT fk_api_idem_token FOREIGN KEY (token_id) REFERENCES api_tokens(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
