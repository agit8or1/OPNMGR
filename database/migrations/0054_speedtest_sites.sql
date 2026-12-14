-- 0054_speedtest_sites (3.109.0)
--
-- Speed test sites per firewall. "Find sites" asks the firewall for the Ookla servers nearest to it (read-only agent
-- action speedtest_servers) and keeps them here; an operator ticks the sites the firewall tests against. Scheduled
-- tests then rotate through the selected sites (least recently used first), and any site can be tested on demand.
-- With no site selected, the single pinned firewalls.speedtest_ookla_server_id (or the nearest server) is used as before.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_speedtest_sites (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    firewall_id   INT NOT NULL,
    engine        VARCHAR(16) NOT NULL DEFAULT 'ookla',
    server_id     INT NOT NULL,
    name          VARCHAR(80) NOT NULL DEFAULT '',
    location      VARCHAR(80) NOT NULL DEFAULT '',
    country       VARCHAR(40) NOT NULL DEFAULT '',
    host          VARCHAR(120) NOT NULL DEFAULT '',
    selected      TINYINT(1) NOT NULL DEFAULT 0,
    discovered_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at  DATETIME NULL,
    UNIQUE KEY uq_fw_site (firewall_id, engine, server_id),
    KEY idx_fw_selected (firewall_id, selected),
    CONSTRAINT fk_speedtest_sites_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
