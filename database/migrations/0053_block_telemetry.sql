-- 0053_block_telemetry (3.107.0)
--
-- Blocked-connection telemetry from agent 1.9.0. The agent reports, for the block rules OPNManager manages only
-- (description marker [opnmgr:tpl=N:obj=KEY]), pf's cumulative packet and byte counters and, from new filter-log
-- lines, the remote addresses and ports those rules blocked.
--
--   firewall_block_counters  last raw counter per rule, to turn cumulative counters into increases (pf resets them
--                            when the rules are reloaded, which the ingest detects)
--   firewall_block_daily     packets, bytes and logged hits per firewall, day and rule
--   firewall_block_sources   blocked remote addresses per firewall, day and rule (top 100 per check-in); country is
--                            filled later from the DB-IP dataset by cron/security_feed_refresh.php ('--' when unknown)
--   firewall_block_ports     blocked destination ports per firewall, day and rule (inbound rules)
--   firewalls.block_telemetry_at  when the agent last reported block telemetry (NULL: it never has)
--
-- Daily, source and port rows follow telemetry_retention_days (cron/prune_telemetry.php).
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_block_counters (
    firewall_id  INT NOT NULL,
    template_id  INT NOT NULL,
    obj_key      VARCHAR(64) NOT NULL,
    raw_packets  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    raw_bytes    BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at   DATETIME NOT NULL,
    PRIMARY KEY (firewall_id, template_id, obj_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS firewall_block_daily (
    firewall_id  INT NOT NULL,
    day          DATE NOT NULL,
    template_id  INT NOT NULL,
    obj_key      VARCHAR(64) NOT NULL,
    packets      BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes        BIGINT UNSIGNED NOT NULL DEFAULT 0,
    log_hits     INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (firewall_id, day, template_id, obj_key),
    KEY idx_block_daily_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS firewall_block_sources (
    firewall_id  INT NOT NULL,
    day          DATE NOT NULL,
    address      VARCHAR(45) NOT NULL,
    direction    ENUM('in','out') NOT NULL DEFAULT 'in',
    template_id  INT NOT NULL,
    obj_key      VARCHAR(64) NOT NULL,
    hits         INT UNSIGNED NOT NULL DEFAULT 0,
    last_seen_at DATETIME NOT NULL,
    country      CHAR(2) NULL DEFAULT NULL,
    PRIMARY KEY (firewall_id, day, address, template_id, obj_key),
    KEY idx_block_sources_country (country),
    KEY idx_block_sources_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS firewall_block_ports (
    firewall_id  INT NOT NULL,
    day          DATE NOT NULL,
    proto        VARCHAR(8) NOT NULL,
    port         SMALLINT UNSIGNED NOT NULL,
    template_id  INT NOT NULL,
    obj_key      VARCHAR(64) NOT NULL,
    hits         INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (firewall_id, day, proto, port, template_id, obj_key),
    KEY idx_block_ports_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS block_telemetry_at DATETIME NULL DEFAULT NULL;
