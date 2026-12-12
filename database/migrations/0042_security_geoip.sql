-- 0042_security_geoip (3.90.0)
--
-- Security Center, part 3: geographic restrictions. The DB-IP "IP to Country Lite" dataset (CC BY 4.0) is kept as
-- compressed range versions (one active = last-known-good); per-country CIDR lists are cached per dataset and
-- selection. Enforcement is the geo_restriction policy-template component (URL-table alias + rule).
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS security_geo_datasets (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    provider_id   INT NOT NULL,
    version       INT NOT NULL,
    status        ENUM('active','held','superseded') NOT NULL,
    ranges        INT NOT NULL DEFAULT 0,
    ipv4_ranges   INT NOT NULL DEFAULT 0,
    ipv6_ranges   INT NOT NULL DEFAULT 0,
    unresolved    INT NOT NULL DEFAULT 0 COMMENT 'Ranges without a country (reserved / unassigned), not stored',
    countries     TEXT NULL COMMENT 'JSON country => range count',
    sha256        CHAR(64) NOT NULL,
    data          LONGBLOB NULL COMMENT 'zlib-compressed "first,last,CC" lines',
    source_month  CHAR(7) NOT NULL DEFAULT '',
    reason        VARCHAR(255) NULL,
    fetched_at    DATETIME NOT NULL,
    activated_at  DATETIME NULL,
    activated_by  VARCHAR(100) NULL,
    UNIQUE KEY uq_geo_version (version),
    KEY idx_geo_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS security_geo_cache (
    dataset_id  INT NOT NULL,
    cache_key   CHAR(64) NOT NULL COMMENT 'sha256 of the sorted country selection',
    entries     INT NOT NULL DEFAULT 0,
    data        MEDIUMBLOB NULL,
    created_at  DATETIME NOT NULL,
    PRIMARY KEY (dataset_id, cache_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO settings (name, value) VALUES ('security_geo_min_ranges', '100000');
