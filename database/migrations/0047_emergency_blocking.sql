-- 0047_emergency_blocking (3.98.0)
--
-- Security Center: emergency blocking. An authorised user blocks an IP address or network on one firewall, a
-- customer, several customers or their whole fleet, for a set time or (administrators) permanently.
--
-- Enforcement is a pf table on each firewall (the alias OPNMGR_EMERGENCY of type "external", plus inbound and
-- outbound block rules, deployed once through a security profile). A block adds the entry with an agent command; the
-- firewall keeps the entry in /var/db/opnmgr/emergency.list and removes it itself when it expires, also after a
-- reboot and while OPNManager is unreachable. Each firewall's result is recorded: a block is only "enforced" there
-- once the firewall reports that the table contains it.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS emergency_blocks (
    id                INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    value             VARCHAR(64) NOT NULL COMMENT 'Canonical IP or CIDR',
    scope_type        ENUM('firewall','customer','customers','fleet') NOT NULL,
    scope_ids         TEXT NULL COMMENT 'JSON list of firewall or customer ids, as chosen',
    reason            VARCHAR(500) NOT NULL,
    ticket            VARCHAR(128) NULL,
    duration_seconds  INT NULL COMMENT 'NULL = permanent',
    expires_at        DATETIME NULL,
    status            ENUM('active','expired','removed') NOT NULL DEFAULT 'active',
    created_by        VARCHAR(64) NULL,
    created_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    removed_by        VARCHAR(64) NULL,
    removed_at        DATETIME NULL,
    KEY idx_status (status, expires_at),
    KEY idx_value (value)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS emergency_block_targets (
    id                 INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    block_id           INT NOT NULL,
    firewall_id        INT NOT NULL,
    status             ENUM('queued','enforced','failed','not_ready','refused','removing','removed','expired') NOT NULL DEFAULT 'queued',
    command_id         INT NULL,
    remove_command_id  INT NULL,
    detail             VARCHAR(500) NULL,
    confirmed_at       DATETIME NULL,
    updated_at         TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_block_fw (block_id, firewall_id),
    KEY idx_fw (firewall_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Security profiles: a shipped profile's first draft follows the shipped definition until someone edits it.
ALTER TABLE security_profile_revisions
    ADD COLUMN IF NOT EXISTS edited TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Set when a person saves the draft';

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('emergency_reconcile', 'Security Center: records which firewalls confirmed each emergency block or its removal, and marks expired blocks (the firewalls remove expired entries themselves).',
        'Every minute', 'cron/emergency_reconcile.php', 1, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
