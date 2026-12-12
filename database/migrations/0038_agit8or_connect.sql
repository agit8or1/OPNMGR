-- 0038_agit8or_connect (3.86.0)
--
-- Agit8or Connect (agit8or-connect/1, revision 1.1) connections to other applications, first Clientst0r over
-- the opnmgr-clientst0r/1 profile. OFF by default (setting connect_enabled = 0) and nothing is reachable until
-- an administrator enables it and pairs. See docs/AGIT8OR_CONNECT.md.
--
-- Secrets: private keys are stored only as a8ck1 envelopes (AES-256-GCM, row-bound associated data) with the
-- master key outside the database; pairing codes only as HMAC; authorisation codes only as SHA-256. Tokens,
-- assertions, DPoP proofs and signatures are never stored.
--
-- Idempotent: safe to re-run.

-- One row per connection to a peer installation.
CREATE TABLE IF NOT EXISTS connect_connections (
    id                    INT AUTO_INCREMENT PRIMARY KEY,
    uuid                  CHAR(36) NOT NULL COMMENT 'Our connection id (the peer''s client_id when it calls us)',
    peer_connection_id    CHAR(36) NULL COMMENT 'The peer''s connection id (our client_id when we call it)',
    role                  ENUM('initiator','responder') NOT NULL,
    flow                  ENUM('code','qc-bootstrap/1') NOT NULL DEFAULT 'code',
    state                 ENUM('pending_pairing','awaiting_peer_approval','awaiting_local_approval','active','suspended','revoked','rejected','expired')
                          NOT NULL DEFAULT 'pending_pairing',
    peer_app_type         VARCHAR(40) NOT NULL DEFAULT '',
    peer_display_name     VARCHAR(120) NOT NULL DEFAULT '',
    peer_app_version      VARCHAR(40) NOT NULL DEFAULT '',
    peer_installation_id  CHAR(36) NULL,
    peer_origin           VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'https://host[:port] verified at pairing; links are built only from this',
    peer_discovery_url    VARCHAR(512) NOT NULL DEFAULT '',
    peer_endpoints        TEXT NULL COMMENT 'JSON endpoints from the peer discovery document',
    negotiated_extensions VARCHAR(500) NOT NULL DEFAULT '{}' COMMENT 'JSON {name: version}, fixed at pairing',
    sas                   CHAR(9) NULL COMMENT 'Short authentication string both administrators compared',
    transcript_hash       CHAR(64) NULL,
    request_id            VARCHAR(64) NULL,
    request_jti           VARCHAR(128) NULL,
    local_scopes_granted  VARCHAR(1000) NOT NULL DEFAULT '' COMMENT 'What the peer may do here (space separated)',
    peer_scopes_granted   VARCHAR(1000) NOT NULL DEFAULT '' COMMENT 'What we may do at the peer',
    scopes_requested      VARCHAR(1000) NOT NULL DEFAULT '' COMMENT 'What we asked the peer for',
    peer_requested_scopes VARCHAR(1000) NOT NULL DEFAULT '' COMMENT 'What the peer asked us for',
    private_network       TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Administrator allowed a private-range peer address',
    tokens_not_before     INT NULL COMMENT 'Tokens issued before this unix time are refused (suspend/rotate)',
    created_by            VARCHAR(100) NULL,
    approved_by           VARCHAR(100) NULL,
    approved_at           DATETIME NULL,
    last_success_at       DATETIME NULL,
    last_error            VARCHAR(255) NULL,
    last_error_at         DATETIME NULL,
    last_event_in_at      DATETIME NULL,
    last_event_out_at     DATETIME NULL,
    created_at            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_uuid (uuid),
    KEY idx_peer (peer_installation_id),
    KEY idx_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Our own per-connection keys (only the encrypted private half) and the peer's public keys.
CREATE TABLE IF NOT EXISTS connect_keys (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    connection_id   INT NOT NULL,
    owner           ENUM('local','peer') NOT NULL,
    kid             VARCHAR(64) NOT NULL,
    state           ENUM('staged','active','retiring','retired','failed') NOT NULL,
    public_jwk      VARCHAR(500) NOT NULL,
    private_key_enc VARCHAR(255) NULL COMMENT 'a8ck1 envelope; NULL for peer keys and once retired (wiped)',
    activated_at    INT NULL,
    retire_after    INT NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_conn_kid (connection_id, owner, kid),
    KEY idx_conn (connection_id, owner, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tenant grants. direction=local: one of OUR customers made reachable to the peer under the peer's id for it
-- (remote_tenant_id is what the peer sends in Agit8or-Tenant / the event tenant). direction=peer: one of the
-- PEER's tenants granted to us; peer_tenant_id is what we put in the tenant of events we send it.
CREATE TABLE IF NOT EXISTS connect_tenant_grants (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    connection_id     INT NOT NULL,
    direction         ENUM('local','peer') NOT NULL,
    customer_id       INT NULL COMMENT 'Our customer (both directions, when mapped)',
    remote_tenant_id  VARCHAR(128) NOT NULL COMMENT 'The other side''s tenant id',
    remote_label      VARCHAR(200) NOT NULL DEFAULT '',
    scopes            VARCHAR(500) NOT NULL DEFAULT '',
    active            TINYINT(1) NOT NULL DEFAULT 1,
    granted_by        VARCHAR(100) NULL,
    created_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_grant (connection_id, direction, remote_tenant_id),
    KEY idx_customer (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Single-use values (jti, nonces, event ids, codes). UNIQUE so two workers cannot both accept one.
CREATE TABLE IF NOT EXISTS connect_replay (
    namespace   VARCHAR(32) NOT NULL,
    value_hash  CHAR(64) NOT NULL COMMENT 'sha256 of the key: no raw value stored',
    expires_at  INT NOT NULL,
    PRIMARY KEY (namespace, value_hash),
    KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Pairing invitations we issued as responder (code flow) and Quick Connect attempts in both roles.
CREATE TABLE IF NOT EXISTS connect_pairing (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
    kind               ENUM('code_invitation','qc_initiator','qc_responder') NOT NULL,
    code_hash          CHAR(64) NULL COMMENT 'HMAC of the pairing code (code_invitation) or SHA-256 of the authorisation code (qc_responder)',
    attempt            CHAR(36) NULL COMMENT 'Quick Connect attempt id',
    state_hash         CHAR(64) NULL COMMENT 'SHA-256 of the browser state (qc_initiator)',
    connection_id      INT NULL,
    data               TEXT NULL COMMENT 'Non-secret attempt data (JSON); PKCE verifier stored encrypted',
    created_by         VARCHAR(100) NULL,
    expires_at         INT NOT NULL,
    used_at            DATETIME NULL,
    failed_attempts    INT NOT NULL DEFAULT 0,
    created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_kind (kind, expires_at),
    KEY idx_attempt (attempt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Inbound events: recorded after verification, then processed durably (never lost after a 2xx).
CREATE TABLE IF NOT EXISTS connect_inbound_events (
    id                 BIGINT AUTO_INCREMENT PRIMARY KEY,
    connection_id      INT NOT NULL,
    event_id           CHAR(36) NOT NULL,
    event_type         VARCHAR(64) NOT NULL,
    tenant             VARCHAR(128) NOT NULL DEFAULT '',
    customer_id        INT NULL,
    correlation_id     VARCHAR(128) NOT NULL DEFAULT '',
    causation_id       VARCHAR(128) NOT NULL DEFAULT '',
    data               MEDIUMTEXT NULL COMMENT 'Event data after unknown members were dropped (PROTOCOL.md 3)',
    subject_key        VARCHAR(128) NULL,
    revision           BIGINT NULL,
    state              ENUM('received','processed','ignored','failed') NOT NULL DEFAULT 'received',
    attempts           INT NOT NULL DEFAULT 0,
    last_error         VARCHAR(255) NULL,
    received_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at       DATETIME NULL,
    UNIQUE KEY uniq_event (connection_id, event_id),
    KEY idx_state (state, received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Highest applied revision per subject (ordering: older or equal revisions are recorded but not applied).
CREATE TABLE IF NOT EXISTS connect_subject_revisions (
    connection_id  INT NOT NULL,
    subject_key    VARCHAR(128) NOT NULL,
    revision       BIGINT NOT NULL,
    updated_at     TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (connection_id, subject_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Per-firewall sync selection and the mapping history administrators see.
CREATE TABLE IF NOT EXISTS connect_mapping_history (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    connection_id  INT NOT NULL,
    customer_id    INT NULL,
    action         VARCHAR(32) NOT NULL,
    detail         VARCHAR(500) NOT NULL DEFAULT '',
    actor          VARCHAR(100) NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_conn (connection_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS connect_sync_exclusions (
    connection_id  INT NOT NULL,
    firewall_id    INT NOT NULL,
    excluded_by    VARCHAR(100) NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (connection_id, firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Settings: off by default. connect_installation_id is generated on first enable, not here.
INSERT IGNORE INTO settings (`name`, `value`) VALUES
    ('connect_enabled', '0'),
    ('connect_kill_switch', '0'),
    ('connect_public_base_url', '');

-- The native connector is a destination type; existing values are kept.
ALTER TABLE integration_destinations
    MODIFY COLUMN type ENUM('email','webhook','slack','teams','ticket_webhook','agit8or_connect') NOT NULL;

-- Housekeeping job (inbound retries, key retirement, replay pruning).
INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('connect_process_inbound', 'Agit8or Connect: retries failed inbound events, retires rotated keys, prunes single-use records.',
        'Every 5 minutes', 'cron/connect_process_inbound.php', 5, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
