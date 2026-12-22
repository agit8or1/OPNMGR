-- 0084_connect_customer_directory (3.138.0)
--
-- Agit8or Connect customer-directory/1 (catalog 0.4.0, ClientSt0r as the hub). Customers can be imported from the hub
-- into OPNManager's own customers table, or offered to it, one reviewed decision at a time. Importing a company never
-- grants the peer any access: operational tenant grants stay in connect_tenant_grants and are approved separately.
-- Idempotent: safe to re-run.

-- One stable link per (owner, connection, peer installation, remote customer id). link_key is the SDK's digest of
-- exactly those four values (Agit8or\Connect\Directory::preview), so a retry or a concurrent import of the same remote
-- customer hits the unique key instead of creating a second company. A local customer is linked at most once per
-- connection. last_label is the name last synchronised, so a local edit since then is detected as a conflict.
CREATE TABLE IF NOT EXISTS connect_directory_links (
    id                   BIGINT AUTO_INCREMENT PRIMARY KEY,
    link_key             CHAR(64) NOT NULL,
    connection_id        INT NOT NULL,
    owner_id             VARCHAR(64) NOT NULL COMMENT 'The operator: this installation (OPNManager serves one MSP)',
    peer_installation_id CHAR(36) NOT NULL,
    remote_id            VARCHAR(128) NOT NULL COMMENT 'The peer''s stable customer id',
    customer_id          INT NOT NULL,
    last_label           VARCHAR(200) NOT NULL COMMENT 'Name at the last synchronisation',
    authority            ENUM('hub', 'local') NOT NULL DEFAULT 'hub'
                         COMMENT 'Which side owns the name: hub = the peer''s renames are proposed; local = OPNManager keeps it',
    origin               ENUM('import', 'link') NOT NULL COMMENT 'created here from the peer, or linked to an existing customer',
    created_by           VARCHAR(100) NULL,
    created_at           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_synced_at       DATETIME NULL,
    last_seen_at         DATETIME NULL COMMENT 'Last time the peer''s directory still listed it (absence never deletes)',
    UNIQUE KEY uniq_link_key (link_key),
    UNIQUE KEY uniq_conn_customer (connection_id, customer_id),
    KEY idx_conn (connection_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- What this installation offers the peer through GET /connect/v1/customer-directory: empty by default, chosen per
-- connection by an administrator, at most 500 customers (the contract's limit).
CREATE TABLE IF NOT EXISTS connect_directory_exports (
    connection_id  INT NOT NULL,
    customer_id    INT NOT NULL,
    selected_by    VARCHAR(100) NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (connection_id, customer_id),
    KEY idx_customer (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Previews (manual or scheduled), commits and served exports: counts only, never company names.
CREATE TABLE IF NOT EXISTS connect_directory_runs (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    connection_id  INT NOT NULL,
    kind           ENUM('preview', 'scheduled', 'commit', 'export') NOT NULL,
    counts         VARCHAR(500) NOT NULL DEFAULT '{}' COMMENT 'JSON counts by action or outcome',
    error          VARCHAR(255) NULL,
    actor          VARCHAR(100) NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_conn (connection_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE connect_connections
    ADD COLUMN IF NOT EXISTS directory_schedule ENUM('off', 'daily', 'weekly') NOT NULL DEFAULT 'off'
        COMMENT 'Scheduled customer directory preview; previews never apply anything',
    ADD COLUMN IF NOT EXISTS directory_last_preview_at DATETIME NULL;

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('connect_directory_preview', 'Agit8or Connect: scheduled customer directory previews (counts only; nothing is imported without an administrator).',
        'Hourly at :35', 'cron/connect_directory_preview.php', 60, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);

-- Upstream integration/sync.sql (agit8or-connect, transactional tables for Agit8or\Connect\Sync::apply): durable
-- inbound receipts and per-subject revision cursors. Neither table stores event bodies or keys.
CREATE TABLE IF NOT EXISTS connect_sync_receipt (
    event_key CHAR(64) PRIMARY KEY,
    subject_key CHAR(64) NOT NULL,
    payload_hash CHAR(64) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    received_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS connect_sync_cursor (
    subject_key CHAR(64) PRIMARY KEY,
    revision BIGINT NOT NULL,
    payload_hash CHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Connection health and per-connection synchronisation timing (Connected Applications, 3.138.0).
ALTER TABLE connect_connections
    ADD COLUMN IF NOT EXISTS peer_cert_expires_at DATETIME NULL COMMENT 'Peer TLS certificate expiry seen at the last Test connection',
    ADD COLUMN IF NOT EXISTS sync_health_seconds INT NOT NULL DEFAULT 300 COMMENT 'Health and VPN: at most this often unless connectivity changes',
    ADD COLUMN IF NOT EXISTS sync_reconcile_seconds INT NOT NULL DEFAULT 86400 COMMENT 'Full reconciliation snapshot interval';
