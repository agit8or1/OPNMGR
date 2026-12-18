-- 0082_cve_intel (3.131.0)
--
-- Exploitation data for the CVEs that firewalls report (vulnerable packages, migration 0067). See inc/cve_intel.php.
--
--   cve_kev     the whole CISA Known Exploited Vulnerabilities catalog (about 1,900 rows): CVEs exploited in the wild.
--   cve_epss    FIRST EPSS scores (probability of exploitation in the next 30 days, and its percentile), kept only for
--               the CVEs that some firewall reports: the published file covers every CVE (about 430,000 rows).
--   cve_intel_sources  one row per source: when it was fetched, what version it holds, the last error.
--
-- Both sources are public and free, downloaded whole over HTTPS by cron/security_feed_refresh.php at most once a day.
-- Nothing about the fleet is sent: no CVE list or query leaves the server. A failed or malformed download keeps the
-- previous data. Turn it off with the setting cve_intel_enabled = 0.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS cve_kev (
    cve          VARCHAR(20)  NOT NULL,
    vendor       VARCHAR(120) NOT NULL DEFAULT '',
    product      VARCHAR(160) NOT NULL DEFAULT '',
    name         VARCHAR(255) NOT NULL DEFAULT '',
    date_added   DATE NULL,
    due_date     DATE NULL,
    ransomware   TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'CISA: known use in ransomware campaigns',
    PRIMARY KEY (cve)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cve_epss (
    cve          VARCHAR(20)  NOT NULL,
    epss         DECIMAL(6,5) NOT NULL COMMENT 'probability of exploitation in the next 30 days (0-1)',
    percentile   DECIMAL(6,5) NOT NULL COMMENT 'share of all scored CVEs at or below this score (0-1)',
    score_date   DATE NULL,
    PRIMARY KEY (cve)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cve_intel_sources (
    source               VARCHAR(16)  NOT NULL,
    version              VARCHAR(64)  NULL COMMENT 'KEV catalogVersion, or the EPSS score date',
    entries              INT          NOT NULL DEFAULT 0,
    etag                 VARCHAR(255) NULL,
    last_modified        VARCHAR(64)  NULL,
    last_attempt_at      DATETIME     NULL,
    last_success_at      DATETIME     NULL,
    next_refresh_at      DATETIME     NULL,
    consecutive_failures INT          NOT NULL DEFAULT 0,
    last_error           VARCHAR(500) NULL,
    PRIMARY KEY (source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO cve_intel_sources (source) VALUES ('kev'), ('epss');

INSERT IGNORE INTO settings (`name`, `value`) VALUES
    ('cve_intel_enabled', '1');
