-- 0097_rule_lifecycle (Phase 2 item 10: rule ownership, recertification, temporary access; docs/RULE_LIFECYCLE.md)
--
-- rule_metadata            ownership and authorisation record of one ordinary filter or NAT rule, keyed by firewall and
--                          the rule's native identity (OPNsense uuid, pfSense tracker as 'tracker:N'), never by position.
--                          A ticket reference is evidence only: it never authorises a change.
-- rule_metadata_history    who changed the record, what the planner deployed for the rule, and what later configuration
--                          backups showed (changed, missing, back).
-- rule_reviews             the recertification queue: one pending review per rule at a time (open_key), reminder and
--                          escalation sent once each, delegated reviewer, decision (keep / change / remove). A removal
--                          becomes a planned (unapproved) deployment through the rule editor, never an immediate change.
-- rule_access_grants       temporary access: an activation plan and a pre-approved reversion bound together by
--                          binding_hash (target, customer, requester scope, base revision, both diffs, start and expiry
--                          as UTC epoch seconds). The expiry is never extended; a longer window is a new request.
--
-- Scheduled by cron/rule_lifecycle.php (every 2 minutes), which holds while the instance is paused or another instance
-- holds the dispatch lease (inc/instance_control.php). Settings (absent = default): rule_recert_reminder_days (14),
-- rule_recert_escalate_days (7), rule_recert_default_interval_days (180).
--
-- Idempotent: safe to re-run. No behaviour change until someone records rule metadata or requests temporary access.

CREATE TABLE IF NOT EXISTS rule_metadata (
    id                    INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id           INT          NOT NULL,
    customer_id           INT          NULL COMMENT 'Firewall customer when recorded; scope is always re-read from firewalls',
    rule_kind             ENUM('filter','port_forward','outbound_nat','one_to_one_nat') NOT NULL,
    rule_ref              VARCHAR(80)  NOT NULL COMMENT 'OPNsense uuid or tracker:N (pfSense)',
    section               ENUM('mvc','legacy') NOT NULL DEFAULT 'legacy',
    rule_label            VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'Last observed description or summary',
    rule_fingerprint      CHAR(64)     NULL COMMENT 'sha256 of the rule as last observed',
    owner_user_id         INT          NULL,
    justification         TEXT         NULL,
    ticket_link_id        BIGINT       NULL COMMENT 'integration_ticket_links.id (ClientSt0r ticket), same customer',
    ticket_ref            VARCHAR(64)  NULL,
    ticket_url            VARCHAR(500) NULL,
    customer_authorization TEXT        NULL COMMENT 'Who at the customer authorised the rule, and how',
    approver_user_id      INT          NULL,
    approved_at           DATETIME     NULL,
    review_interval_days  INT          NOT NULL DEFAULT 180,
    review_due_on         DATE         NULL,
    expires_on            DATE         NULL,
    renewal_note          VARCHAR(500) NULL,
    renewed_at            DATETIME     NULL,
    renewed_by            VARCHAR(64)  NULL,
    notify                TINYINT(1)   NOT NULL DEFAULT 1 COMMENT 'Reminders and escalations raise incidents (alert policy mutes still apply)',
    status                ENUM('active','missing','archived') NOT NULL DEFAULT 'active',
    last_seen_at          DATETIME     NULL,
    last_seen_backup_id   INT          NULL,
    last_observed_backup_id INT        NULL,
    missing_since         DATETIME     NULL,
    created_by            VARCHAR(64)  NULL,
    created_at            TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by            VARCHAR(64)  NULL,
    updated_at            TIMESTAMP    NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_rule (firewall_id, rule_kind, rule_ref),
    KEY idx_customer (customer_id),
    KEY idx_due (status, review_due_on),
    KEY idx_owner (owner_user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_metadata_history (
    id             BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    metadata_id    INT          NOT NULL,
    firewall_id    INT          NOT NULL,
    event          VARCHAR(32)  NOT NULL,
    source         ENUM('user','config_revision','deployment','system') NOT NULL DEFAULT 'user',
    detail         VARCHAR(1000) NULL,
    backup_id      INT          NULL,
    deployment_id  INT          NULL,
    actor          VARCHAR(64)  NULL,
    created_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_meta (metadata_id, id),
    KEY idx_fw (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_reviews (
    id                  INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    metadata_id         INT          NOT NULL,
    firewall_id         INT          NOT NULL,
    customer_id         INT          NULL,
    reason              ENUM('periodic','expiry','manual') NOT NULL DEFAULT 'periodic',
    due_on              DATE         NOT NULL,
    status              ENUM('pending','decided','cancelled') NOT NULL DEFAULT 'pending',
    open_key            INT          NULL COMMENT 'metadata_id while pending (one open review per rule); NULL once closed',
    delegated_to        INT          NULL COMMENT 'users.id of the delegated reviewer',
    delegated_by        VARCHAR(64)  NULL,
    delegated_at        DATETIME     NULL,
    reminder_sent_at    DATETIME     NULL,
    reminder_incident_id BIGINT      NULL,
    escalated_at        DATETIME     NULL,
    escalation_incident_id BIGINT    NULL,
    notify_note         VARCHAR(255) NULL,
    decision            ENUM('keep','change','remove') NULL,
    decision_note       VARCHAR(1000) NULL,
    decided_by          VARCHAR(64)  NULL,
    decided_at          DATETIME     NULL,
    plan_deployment_id  INT          NULL COMMENT 'Planned (unapproved) removal deployment',
    created_at          TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_open (open_key),
    KEY idx_customer (customer_id, status, due_on),
    KEY idx_meta (metadata_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS rule_access_grants (
    id                     INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id            INT          NOT NULL,
    customer_id            INT          NULL,
    requested_by           VARCHAR(64)  NOT NULL,
    requested_scope        VARCHAR(255) NOT NULL DEFAULT 'all' COMMENT 'Requester customer scope at request time',
    requested_at           DATETIME     NOT NULL,
    timezone               VARCHAR(64)  NOT NULL,
    starts_local           VARCHAR(32)  NOT NULL COMMENT 'As entered, in timezone',
    starts_epoch           BIGINT       NOT NULL,
    ends_epoch             BIGINT       NOT NULL,
    duration_minutes       INT          NOT NULL,
    rule_spec              TEXT         NOT NULL COMMENT 'JSON: interface, protocol, source, destination, port',
    reason                 VARCHAR(1000) NOT NULL,
    customer_authorization VARCHAR(1000) NOT NULL,
    ticket_link_id         BIGINT       NULL,
    ticket_ref             VARCHAR(64)  NULL,
    ticket_url             VARCHAR(500) NULL,
    template_id            INT          NULL,
    revision_id            INT          NULL,
    content_hash           CHAR(64)     NULL,
    activation_deployment_id INT        NULL,
    reversion_deployment_id INT         NULL,
    base_backup_id         INT          NULL,
    base_fingerprint       CHAR(64)     NULL,
    activation_plan_hash   CHAR(64)     NULL,
    activation_changes     TEXT         NULL COMMENT 'JSON: expected activation diff',
    reversion_changes      TEXT         NULL COMMENT 'JSON: expected reversion diff (planned on the projected configuration)',
    reversion_plan_hash    CHAR(64)     NULL,
    binding_hash           CHAR(64)     NULL,
    approval_hash          CHAR(64)     NULL COMMENT 'binding_hash as approved; any later difference refuses automatic action',
    approved_by            VARCHAR(64)  NULL,
    approved_at            DATETIME     NULL,
    status                 ENUM('requested','scheduled','activating','active','reverting','revoked','unresolved','activation_failed','rejected','cancelled') NOT NULL DEFAULT 'requested',
    activation_backup_requested_at DATETIME NULL,
    expiry_backup_requested_at DATETIME NULL,
    active_backup_id       INT          NULL,
    active_digest          CHAR(64)     NULL COMMENT 'Digest of the rules outside this grant after activation',
    rule_fingerprint       CHAR(64)     NULL COMMENT 'The granted rule as read back after activation',
    post_check_at          DATETIME     NULL,
    post_check_detail      VARCHAR(500) NULL,
    unresolved_code        VARCHAR(32)  NULL,
    unresolved_reason      VARCHAR(500) NULL,
    escalated_at           DATETIME     NULL,
    incident_id            BIGINT       NULL,
    revoked_confirmed_backup_id INT     NULL,
    revoked_at             DATETIME     NULL,
    detail                 VARCHAR(500) NULL,
    updated_at             TIMESTAMP    NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_status (status, starts_epoch, ends_epoch),
    KEY idx_fw (firewall_id),
    KEY idx_customer (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('rule_lifecycle', 'Rule lifecycle: recertification reminders and escalation (once each), observed rule changes, temporary access activation and pre-approved reversion with post-checks; unresolved access is escalated, never extended.',
        'Every 2 minutes', 'cron/rule_lifecycle.php', 2, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
