-- 0048_exposure_scoring (3.99.0)
--
-- Security Center: internet exposure inventory and risk scoring. Each firewall is assessed from its newest
-- configuration backup and OPNManager's own records (no external scanning): published services, management reachable
-- from the internet, unrestricted rules, missing protections, feeds, drift, backups, versions and certificates.
--
-- The score is deterministic and explainable: 0 is the lowest assessed risk, 100 the highest (Clientst0r's
-- direction), banded Low / Guarded / Elevated / High / Critical. Every contribution is stored with its evidence.
-- Checks that could not be made are never counted as safe: they add a configurable share of their weight and lower
-- the assessment's confidence, which is shown separately from coverage.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS exposure_assessments (
    id            INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id   INT NOT NULL,
    score         INT NOT NULL,
    band          VARCHAR(16) NOT NULL,
    coverage_pct  INT NOT NULL COMMENT 'Checks assessed / checks defined',
    confidence    ENUM('high','medium','low') NOT NULL,
    findings      MEDIUMTEXT NOT NULL COMMENT 'JSON: contributions with evidence, points, remediation',
    computed_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_fw_time (firewall_id, computed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS exposure_accepted_risks (
    id           INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id  INT NOT NULL,
    finding_key  VARCHAR(64) NOT NULL,
    reason       VARCHAR(500) NOT NULL,
    owner        VARCHAR(128) NOT NULL,
    expires_at   DATETIME NULL,
    created_by   VARCHAR(64) NULL,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at   DATETIME NULL,
    revoked_by   VARCHAR(64) NULL,
    KEY idx_fw (firewall_id, finding_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

INSERT IGNORE INTO settings (name, value) VALUES
    ('exposure_weights', '{}'),
    ('exposure_unknown_share', '50');

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('exposure_assess', 'Security Center: assesses every firewall''s internet exposure and risk score from its configuration and OPNManager''s records, and keeps the history.',
        'Every 6 hours at :15', 'cron/exposure_assess.php', 360, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
