-- 0040_security_feeds (3.88.0)
--
-- Security Center, part 1: the threat-intelligence feed framework.
--
-- A provider is a feed source (built-in catalog entry, administrator-defined custom feed, or a customer-specific
-- feed). Every successful refresh produces a VERSION: the normalised, de-duplicated, sorted dataset stored
-- compressed. Exactly one version per provider is `active` (the last-known-good dataset). A refresh that is empty,
-- malformed or changes far more than expected never replaces the active version: it is `rejected` or `held` for an
-- administrator. Any earlier version can be re-activated (rollback). Nothing in this migration touches a firewall.
--
-- Built-in providers are inserted disabled. Credentials are stored encrypted (opnmgr_encrypt), never in plaintext.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS security_feed_providers (
    id                    INT AUTO_INCREMENT PRIMARY KEY,
    slug                  VARCHAR(64) NOT NULL,
    name                  VARCHAR(120) NOT NULL,
    description           VARCHAR(500) NOT NULL DEFAULT '',
    builtin               TINYINT(1) NOT NULL DEFAULT 0,
    customer_id           INT NULL COMMENT 'Customer-specific feed; NULL = global',
    list_kind             ENUM('block','allow') NOT NULL DEFAULT 'block',
    category              VARCHAR(32) NOT NULL DEFAULT 'reputation' COMMENT 'reputation|c2|botnet|abuse|anonymity|malware_url|geo|custom',
    risk                  ENUM('high','medium','low') NOT NULL DEFAULT 'medium',
    data_types            VARCHAR(64) NOT NULL DEFAULT 'ipv4' COMMENT 'Comma list of ipv4,ipv6,domain,url,geo',
    format                VARCHAR(32) NOT NULL DEFAULT 'plain',
    source_url            VARCHAR(500) NOT NULL DEFAULT '',
    enabled               TINYINT(1) NOT NULL DEFAULT 0,
    auth_type             ENUM('none','header','query') NOT NULL DEFAULT 'none',
    auth_name             VARCHAR(64) NOT NULL DEFAULT '' COMMENT 'Header or query parameter carrying the credential',
    credential_enc        TEXT NULL COMMENT 'opnmgr_encrypt()ed API key; never returned to the browser',
    refresh_minutes       INT NOT NULL DEFAULT 1440,
    min_refresh_minutes   INT NOT NULL DEFAULT 60 COMMENT 'Provider-imposed lower bound',
    confidence_threshold  INT NULL COMMENT '0-100 where the provider reports confidence',
    max_entries           INT NOT NULL DEFAULT 200000,
    max_bytes             INT NOT NULL DEFAULT 16777216,
    max_change_pct        INT NOT NULL DEFAULT 50 COMMENT 'Larger relative change is held for review',
    stale_after_hours     INT NOT NULL DEFAULT 72,
    stale_action          ENUM('keep','suspend') NOT NULL DEFAULT 'keep' COMMENT 'keep = last-known-good stays in use while stale',
    license_name          VARCHAR(120) NOT NULL DEFAULT '',
    license_url           VARCHAR(500) NOT NULL DEFAULT '',
    commercial_use        ENUM('allowed','not_allowed','unclear','own_terms') NOT NULL DEFAULT 'unclear',
    redistribution        ENUM('allowed','not_allowed','unclear','own_terms') NOT NULL DEFAULT 'unclear',
    attribution           VARCHAR(500) NOT NULL DEFAULT '',
    etag                  VARCHAR(255) NULL,
    last_modified         VARCHAR(64) NULL,
    current_version_id    INT NULL,
    last_attempt_at       DATETIME NULL,
    last_success_at       DATETIME NULL COMMENT 'Last fetch that produced or confirmed the active dataset',
    next_refresh_at       DATETIME NULL,
    consecutive_failures  INT NOT NULL DEFAULT 0,
    last_error            VARCHAR(255) NULL,
    quota_limit           INT NULL,
    quota_remaining       INT NULL,
    quota_reset_at        DATETIME NULL,
    license_acknowledged_by VARCHAR(100) NULL COMMENT 'Administrator who confirmed the feed terms permit this use',
    license_acknowledged_at DATETIME NULL,
    created_by            VARCHAR(100) NULL,
    created_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_feed_slug (slug),
    KEY idx_feed_due (enabled, next_refresh_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS security_feed_versions (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    provider_id      INT NOT NULL,
    version          INT NOT NULL,
    status           ENUM('active','held','rejected','superseded') NOT NULL,
    entry_count      INT NOT NULL DEFAULT 0,
    ipv4_count       INT NOT NULL DEFAULT 0,
    ipv6_count       INT NOT NULL DEFAULT 0,
    added_count      INT NOT NULL DEFAULT 0,
    removed_count    INT NOT NULL DEFAULT 0,
    rejected_count   INT NOT NULL DEFAULT 0 COMMENT 'Lines refused (malformed, special-use, too broad)',
    rejected_sample  TEXT NULL COMMENT 'JSON: up to 20 refused lines with the reason',
    sha256           CHAR(64) NOT NULL,
    data             MEDIUMBLOB NULL COMMENT 'gzcompress()ed newline list of canonical entries (value<TAB>confidence)',
    reason           VARCHAR(255) NULL COMMENT 'Why held or rejected',
    fetched_at       DATETIME NOT NULL,
    activated_at     DATETIME NULL,
    activated_by     VARCHAR(100) NULL,
    UNIQUE KEY uq_feed_version (provider_id, version),
    KEY idx_feed_version_status (provider_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS security_feed_events (
    id           BIGINT AUTO_INCREMENT PRIMARY KEY,
    provider_id  INT NOT NULL,
    at           DATETIME NOT NULL,
    kind         VARCHAR(24) NOT NULL COMMENT 'updated|unchanged|not_modified|failed|rejected|held|activated|rolled_back|stale|tested',
    detail       VARCHAR(500) NOT NULL DEFAULT '',
    actor        VARCHAR(100) NULL,
    KEY idx_feed_events (provider_id, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Manually maintained block and allow entries (global or per customer). Revoked, never deleted.
CREATE TABLE IF NOT EXISTS security_manual_entries (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    list_kind    ENUM('block','allow') NOT NULL,
    customer_id  INT NULL,
    value        VARCHAR(64) NOT NULL COMMENT 'Canonical CIDR',
    family       TINYINT NOT NULL,
    reason       VARCHAR(255) NOT NULL,
    ticket       VARCHAR(64) NULL,
    expires_at   DATETIME NULL,
    created_by   VARCHAR(100) NOT NULL,
    created_at   DATETIME NOT NULL,
    revoked_at   DATETIME NULL,
    revoked_by   VARCHAR(100) NULL,
    KEY idx_manual_active (list_kind, revoked_at, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO settings (name, value) VALUES
    ('security_feeds_enabled', '1'),
    ('security_feed_timeout_seconds', '60'),
    ('security_feed_versions_kept', '10');

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('security_feed_refresh', 'Security Center: refreshes enabled threat-intelligence feeds that are due; a failed, empty or malformed refresh never replaces the last-known-good dataset.',
        'Every 15 minutes', 'cron/security_feed_refresh.php', 15, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
