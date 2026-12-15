-- 0062_connect_qc_responder
--
-- Agit8or Connect Quick Connect (qc-bootstrap/1 + qc-source-binding/1) with OPNManager as the RESPONDER
-- (QUICK_CONNECT_SPECIFICATION.md §5.3-§5.7, §7.2). The grant itself (SHA-256 of the authorisation code, the
-- accept, the verified invitation) lives in connect_pairing with kind = 'qc_responder' (0038); these tables add:
--
--   connect_qc_reviews       an invitation an administrator opened at connect_qc_authorize.php, verified once and
--                            bound to that administrator and session, so re-displaying it does not re-verify (the
--                            invitation jti is single use) and a decision is taken at most once.
--   connect_qc_source_rules  the temporary source rule: the initiator's declared egress networks, admitted to
--                            qc_exchange and bound to the connection's pairing_status, token and API calls, for at
--                            most TEMPORARY_RULE_TTL (900 s). An application-level allowlist entry, not a
--                            firewall rule; it expires by its expires_at and is removed when the attempt fails.
--
-- Nothing secret is stored here: no code, verifier, DPoP proof or private key.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS connect_qc_reviews (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    review_hash     CHAR(64) NOT NULL COMMENT 'SHA-256 of the review id put in the form',
    invitation_hash CHAR(64) NOT NULL COMMENT 'SHA-256 of the invitation JWS (re-display without re-verifying)',
    user_id         INT NOT NULL COMMENT 'The administrator who opened it',
    session_binding CHAR(64) NOT NULL COMMENT 'Keyed hash of that administrator''s session token',
    invitation      TEXT NOT NULL COMMENT 'The invitation JWS as received (public: signed by the initiator key)',
    initiator_jwk   VARCHAR(500) NOT NULL,
    browser_state   VARCHAR(128) NOT NULL COMMENT 'The initiator''s state, returned on the redirect',
    expires_at      INT NOT NULL COMMENT 'Invitation exp + skew',
    decision        ENUM('approved','denied') NULL,
    decided_at      DATETIME NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_review (review_hash),
    KEY idx_invitation (invitation_hash, user_id),
    KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS connect_qc_source_rules (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    connection_id   INT NOT NULL,
    pairing_id      INT NOT NULL COMMENT 'connect_pairing row (kind qc_responder) of the attempt',
    purpose         ENUM('pairing') NOT NULL DEFAULT 'pairing',
    nets            VARCHAR(1000) NOT NULL COMMENT 'JSON list of canonical networks from the signed invitation egress',
    expires_at      INT NOT NULL COMMENT 'At most authorisation + 900 s',
    removed_at      DATETIME NULL COMMENT 'Set when the attempt failed, was rejected or revoked',
    observed_source VARCHAR(45) NULL COMMENT 'Source address of the successful exchange',
    first_seen_at   DATETIME NULL,
    last_seen_at    DATETIME NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_conn (connection_id, expires_at),
    KEY idx_pairing (pairing_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
