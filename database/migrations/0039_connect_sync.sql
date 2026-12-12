-- 0039_connect_sync (3.87.0)
--
-- Firewall inventory, health, VPN status, security posture and configuration drift synchronisation to a
-- connected application (opnmgr-clientst0r/1). Every kind is OFF per connection until an administrator enables
-- it; hardware model and serial are shared only with an explicit opt-in. connect_sync_state holds the last
-- state sent per (connection, firewall, kind): the latest snapshot is re-sent until accepted, so no separate
-- queue is needed and a newer state always supersedes an older one.
--
-- Idempotent: safe to re-run.

ALTER TABLE connect_connections
    ADD COLUMN IF NOT EXISTS peer_events      TEXT NULL COMMENT 'JSON event types the peer accepts (its discovery `events`)',
    ADD COLUMN IF NOT EXISTS sync_inventory   TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sync_health      TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sync_vpn         TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sync_posture     TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sync_drift       TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS share_hardware   TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Send model and serial number in inventory',
    ADD COLUMN IF NOT EXISTS last_sync_at     DATETIME NULL;

CREATE TABLE IF NOT EXISTS connect_sync_state (
    connection_id  INT NOT NULL,
    firewall_id    INT NOT NULL,
    kind           ENUM('inventory','health','vpn','posture','drift') NOT NULL,
    revision       BIGINT NOT NULL DEFAULT 0,
    state_hash     CHAR(64) NULL COMMENT 'sha256 of the last data accepted by the peer (without volatile members)',
    sent_at        DATETIME NULL,
    pending_hash   CHAR(64) NULL COMMENT 'State that failed to send; retried next run',
    last_error     VARCHAR(255) NULL,
    removed        TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'removed=true already sent for this firewall',
    marker         VARCHAR(32) NULL COMMENT 'health: connectivity|stale last sent (a change bypasses the 5-minute limit)',
    customer_id    INT NULL COMMENT 'Customer the state was last sent under (tenant of a later removal)',
    PRIMARY KEY (connection_id, firewall_id, kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('connect_sync', 'Agit8or Connect: sends changed firewall inventory, health, VPN, posture and drift state to connected applications (only kinds enabled per connection).',
        'Every 5 minutes', 'cron/connect_sync.php', 5, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
