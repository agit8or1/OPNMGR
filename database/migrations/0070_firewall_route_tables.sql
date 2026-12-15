-- 0070_firewall_route_tables (roadmap vpn.ipv6_routes)
--
-- The live kernel routing table (IPv4 and IPv6) reported by agent 1.9.6 (`netstat -rn -W --libxo json`, plain
-- `netstat -rnW` as the fallback), at most every ten minutes or when the table changes. One row per firewall, replaced
-- on every well-formed report; the Routes page (vpn_routes.php) compares it with the routes the configuration implies.
--   routes            JSON list of validated entries (inc/vpn/routes_live.php): at most 2000, canonical prefixes
--   total_reported    how many entries the agent saw; truncated = 1 when it or the manager cut the list
--   rejected_count    entries the manager refused (invalid prefix, gateway, flags or interface)
-- No row = never reported (agent older than 1.9.6, or the pfSense agent). Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_route_tables (
    firewall_id     INT NOT NULL PRIMARY KEY,
    collected_at    DATETIME NOT NULL,
    received_at     DATETIME NOT NULL,
    source          VARCHAR(16) NOT NULL,
    table_hash      CHAR(64) NULL,
    total_reported  INT NOT NULL DEFAULT 0,
    stored_count    INT NOT NULL DEFAULT 0,
    truncated       TINYINT(1) NOT NULL DEFAULT 0,
    rejected_count  INT NOT NULL DEFAULT 0,
    routes          MEDIUMTEXT NOT NULL,
    CONSTRAINT fk_route_tables_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
