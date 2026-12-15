-- 0056_dashboard_telemetry (3.111.0)
--
-- Telemetry from agent 1.9.3 for the dashboard widgets that were waiting for it (roadmap ui.dashboard_telemetry):
--   firewalls.cpu_percent / cpu_cores / cpu_at      CPU utilisation since the previous check-in (kern.cp_time), not load
--   firewall_system_stats.cpu_percent               the same, kept in the time series next to the load averages
--   firewall_dns_health                             can the firewall's own resolver (Unbound, 127.0.0.1) answer, and how fast
--   firewall_package_updates                        packages with an update (pkg upgrade -n, at most every six hours)
-- Idempotent: safe to re-run.

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS cpu_percent DECIMAL(5,1) NULL DEFAULT NULL;
ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS cpu_cores SMALLINT NULL DEFAULT NULL;
ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS cpu_at DATETIME NULL DEFAULT NULL;
ALTER TABLE firewall_system_stats ADD COLUMN IF NOT EXISTS cpu_percent DECIMAL(5,1) NULL DEFAULT NULL;

CREATE TABLE IF NOT EXISTS firewall_dns_health (
    firewall_id   INT NOT NULL PRIMARY KEY,
    ok            TINYINT(1) NOT NULL DEFAULT 0,
    response_ms   INT NULL,
    checks        TEXT NULL,
    failing_since DATETIME NULL,
    checked_at    DATETIME NOT NULL,
    CONSTRAINT fk_dns_health_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS firewall_package_updates (
    firewall_id     INT NOT NULL,
    name            VARCHAR(80) NOT NULL,
    current_version VARCHAR(40) NOT NULL DEFAULT '',
    new_version     VARCHAR(40) NOT NULL DEFAULT '',
    checked_at      DATETIME NOT NULL,
    PRIMARY KEY (firewall_id, name),
    CONSTRAINT fk_pkg_updates_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS packages_checked_at DATETIME NULL DEFAULT NULL;
