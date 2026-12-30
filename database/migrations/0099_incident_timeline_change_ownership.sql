-- 0099_incident_timeline_change_ownership (docs/INCIDENT_TIMELINE_AND_CHANGE_OWNERSHIP.md)
--
-- Incident timeline: computed on demand from existing tables (backups, policy deployments, audit_log, certificates,
-- VPN and gateway events, check-ins, probes, ticket links); nothing new is stored for it except an optional
-- staff-entered upstream provider label per firewall, used only to group one provider outage across the sites of
-- ONE customer. Grouping is display-only: no incident is suppressed, merged or re-notified because of it.
--
-- Configuration ownership: drift differences are classified (planned, local emergency change, accepted exception,
-- unexpected, unresolved). config_ownership_decisions records what staff decided about a difference: a reviewed
-- adoption into the baseline, a time-limited exception (owner, reason, expiry), a classification, or a revert
-- proposal (a draft only: nothing is queued to a firewall). Rows are never deleted by the application; an exception
-- is withdrawn by setting revoked_at.
--
-- Change calendar: change_freezes holds freezes and blackout windows (fleet, customer, site or firewall). A freeze
-- blocks scheduling or starting a policy deployment on a firewall it covers, unless an administrator records an
-- emergency override for that deployment (change_overrides: reason and expiry, audited). Maintenance windows remain
-- notification muting only; they never permit or block a change.
--
-- Idempotent: safe to re-run. No behaviour changes until a freeze is created.

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS upstream_provider VARCHAR(100) NULL DEFAULT NULL
    COMMENT 'Staff-entered WAN provider label; groups one upstream outage across sites of one customer (display only)';

CREATE TABLE IF NOT EXISTS config_ownership_decisions (
    id                  BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id         INT NOT NULL,
    action              ENUM('classify','exception','adopt','revert_proposal') NOT NULL,
    classification      ENUM('planned','local_emergency','accepted_exception','unexpected','unresolved') NULL DEFAULT NULL,
    path                VARCHAR(255) NULL DEFAULT NULL COMMENT 'Config path (prefix for an exception); NULL = whole config',
    diff_hash           CHAR(64) NULL DEFAULT NULL COMMENT 'sha256 of path|change|from|to: a new change to the path is a new difference',
    baseline_id         INT NULL DEFAULT NULL COMMENT 'Baseline the difference was measured against (or the new one, for adopt)',
    observed_backup_id  INT NULL DEFAULT NULL COMMENT 'Backup the difference was observed in',
    owner               VARCHAR(128) NULL DEFAULT NULL,
    reason              VARCHAR(512) NOT NULL,
    expires_at          DATETIME NULL DEFAULT NULL COMMENT 'Required for an exception',
    detail_json         MEDIUMTEXT NULL DEFAULT NULL COMMENT 'Reviewed differences, or the draft revert operations (no secrets)',
    status              ENUM('active','draft','superseded','revoked') NOT NULL DEFAULT 'active',
    created_by_user_id  INT NULL DEFAULT NULL,
    created_by_username VARCHAR(64) NULL DEFAULT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at          DATETIME NULL DEFAULT NULL,
    revoked_by          VARCHAR(64) NULL DEFAULT NULL,
    KEY idx_cod_fw (firewall_id, status),
    KEY idx_cod_hash (diff_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS change_freezes (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind                ENUM('freeze','blackout') NOT NULL DEFAULT 'freeze',
    scope               ENUM('fleet','customer','site','firewall') NOT NULL,
    scope_id            INT NULL DEFAULT NULL COMMENT 'NULL for fleet',
    starts_at           DATETIME NOT NULL,
    ends_at             DATETIME NOT NULL,
    reason              VARCHAR(255) NOT NULL,
    created_by_user_id  INT NULL DEFAULT NULL,
    created_by_username VARCHAR(64) NULL DEFAULT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    cancelled_at        DATETIME NULL DEFAULT NULL,
    cancelled_by        VARCHAR(64) NULL DEFAULT NULL,
    KEY idx_cf_time (starts_at, ends_at),
    KEY idx_cf_scope (scope, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS change_overrides (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    deployment_id       INT NOT NULL,
    reason              VARCHAR(512) NOT NULL,
    expires_at          DATETIME NOT NULL,
    created_by_user_id  INT NULL DEFAULT NULL,
    created_by_username VARCHAR(64) NULL DEFAULT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at          DATETIME NULL DEFAULT NULL,
    revoked_by          VARCHAR(64) NULL DEFAULT NULL,
    KEY idx_co_dep (deployment_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
