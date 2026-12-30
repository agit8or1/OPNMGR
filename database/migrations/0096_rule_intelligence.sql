-- 0096_rule_intelligence (rule usage counters, analysis suppressions, optimisation plans; docs/RULE_ANALYSIS.md)
--
-- Rule usage (inc/rule_usage.php). Counters reported by an agent are cumulative pf counters per rule identity
-- (rule_key 'uuid:<uuid>' or 'tracker:<n>', never a position, so renumbering does not move history). They become
-- intervals of evidence:
--   rule_counter_state     the last raw value per rule and the run it belongs to (boot id, rule set load time); used
--                          only to compute the next increase
--   rule_usage_intervals   [period_start, period_end] with the packets (and bytes) seen in it. evidence 'exact' when
--                          the counter only grew; 'lower_bound' when it went down (rule set reload, reboot, an
--                          unexplained decrease): counts after the reset are known, the traffic between the previous
--                          sample and the reset is not, so a lower bound of 0 never proves "no traffic". A new
--                          segment_no starts at every reset. Contiguous exact intervals of one day are merged.
--                          Time not covered by any interval is "no evidence", which is never shown as zero.
--   rule_usage_unattributed  counters whose identity could not be tied to exactly one rule (ambiguous or unknown
--                          labels); kept per day for transparency and never attributed to any rule
--   rule_usage_sources     per firewall: the last report, its run identity and the rule revision map of the
--                          newest backup (a rule's revision changes when what it matches changes)
-- Rule analysis suppressions: a finding hidden with an owner, a reason, a review date and an expiry; expired or
-- withdrawn suppressions stop applying but stay as the record.
-- Rule optimisation plans: each draft plan created from analysis proposals, with the deployment it was routed to
-- through the policy pipeline (inc/policy/deploy.php). A deletion is only offered for a rule whose earlier disable
-- plan succeeded and that the newest backup shows disabled.
-- Idempotent: safe to re-run. Nothing changes until an agent reports counters or staff use the analysis page.

CREATE TABLE IF NOT EXISTS rule_counter_state (
    firewall_id        INT NOT NULL,
    rule_key           VARCHAR(80) NOT NULL,
    packets            BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes              BIGINT UNSIGNED NULL DEFAULT NULL,
    sampled_at         DATETIME NOT NULL,
    ruleset_loaded_at  DATETIME NULL DEFAULT NULL,
    boot_id            VARCHAR(64) NULL DEFAULT NULL,
    segment_no         INT UNSIGNED NOT NULL DEFAULT 1,
    PRIMARY KEY (firewall_id, rule_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_usage_intervals (
    id                 BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id        INT NOT NULL,
    rule_key           VARCHAR(80) NOT NULL,
    revision           CHAR(16) NULL DEFAULT NULL COMMENT 'What the rule matched (inc/rule_usage.php rule_usage_revision); NULL when not in the newest backup',
    segment_no         INT UNSIGNED NOT NULL DEFAULT 1,
    period_start       DATETIME NOT NULL,
    period_end         DATETIME NOT NULL,
    packets            BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes              BIGINT UNSIGNED NULL DEFAULT NULL,
    evidence           ENUM('exact','lower_bound') NOT NULL,
    reset_reason       VARCHAR(32) NULL DEFAULT NULL,
    first_hit_at       DATETIME NULL DEFAULT NULL COMMENT 'End of the first sample interval in which the counter grew (at or before)',
    last_hit_at        DATETIME NULL DEFAULT NULL,
    source             VARCHAR(16) NOT NULL DEFAULT 'pf_counters',
    KEY idx_rui_rule (firewall_id, rule_key, period_end),
    KEY idx_rui_end (period_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_usage_unattributed (
    firewall_id        INT NOT NULL,
    day                DATE NOT NULL,
    label              VARCHAR(80) NOT NULL,
    reason             VARCHAR(32) NOT NULL,
    reports            INT UNSIGNED NOT NULL DEFAULT 0,
    last_packets       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (firewall_id, day, label)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_usage_sources (
    firewall_id        INT NOT NULL PRIMARY KEY,
    last_report_at     DATETIME NULL DEFAULT NULL,
    source             VARCHAR(16) NULL DEFAULT NULL,
    boot_id            VARCHAR(64) NULL DEFAULT NULL,
    ruleset_loaded_at  DATETIME NULL DEFAULT NULL,
    rules_reported     INT UNSIGNED NOT NULL DEFAULT 0,
    rules_attributed   INT UNSIGNED NOT NULL DEFAULT 0,
    revisions_backup_id INT NULL DEFAULT NULL,
    revisions_json     MEDIUMTEXT NULL DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_analysis_suppressions (
    id                 INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id        INT NOT NULL,
    finding_id         CHAR(20) NOT NULL,
    finding_type       VARCHAR(32) NOT NULL,
    owner              VARCHAR(100) NOT NULL,
    reason             VARCHAR(500) NOT NULL,
    review_at          DATE NOT NULL,
    expires_at         DATE NOT NULL,
    created_by         VARCHAR(64) NOT NULL,
    created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    withdrawn_at       DATETIME NULL DEFAULT NULL,
    withdrawn_by       VARCHAR(64) NULL DEFAULT NULL,
    KEY idx_ras_fw (firewall_id, finding_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_optimization_plans (
    id                 INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id        INT NOT NULL,
    kind               ENUM('disable','delete') NOT NULL,
    backup_id          INT NULL DEFAULT NULL,
    revision_id        INT NULL DEFAULT NULL,
    deployment_id      INT NULL DEFAULT NULL,
    rules_json         MEDIUMTEXT NOT NULL COMMENT 'Per rule: ref, section, finding id and type, outcome',
    summary_json       MEDIUMTEXT NULL DEFAULT NULL COMMENT 'Reduction estimate with its denominator, exceptions, recovery plan',
    created_by         VARCHAR(64) NOT NULL,
    created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_rop_fw (firewall_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
