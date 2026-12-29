-- 0095_onboarding_offboarding (guided MSP onboarding and customer handover, docs/ONBOARDING.md)
--
-- Onboarding: a batch is one import (a CSV upload or a selection of unassigned firewalls). Every input line becomes an
-- onboarding_rows row with its own status. Applying a batch records, per row, exactly what it created or changed
-- (customer_created, site_created, assignment_made with the previous customer/site, group_added), so a rollback undoes
-- those records and nothing else. Batches and rows are never deleted by the application: cancelling or rolling back
-- changes their status and records what was undone.
--   content_sha256   SHA-256 of the normalised input; the same input imported again returns the existing batch
--   circuit_json     WAN/provider free text from the import (there is no circuit table; nothing is written to firewalls)
--   baseline_json    the read-only baseline collected from stored data (latest backup, check-in, agent version)
-- Blueprints: reusable per-customer (or global) templates with placeholders for local addressing and service
-- exceptions. They are only ever rendered as previews; nothing is pushed to a firewall.
-- Offboarding: customers gain a legal hold (blocks deletion) and an offboarded marker; firewalls gain agent_disabled_at,
-- which inc/agent_auth.php refuses (403 agent_disabled) and queue_firewall_command() refuses, so a disconnected agent
-- of an offboarded customer can neither fetch nor replay queued work. offboarding_runs keeps every receipt.
-- Idempotent: safe to re-run. No behaviour changes until staff use the new pages.

CREATE TABLE IF NOT EXISTS onboarding_batches (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    source              ENUM('csv','inventory') NOT NULL,
    content_sha256      CHAR(64) NOT NULL,
    filename            VARCHAR(255) NULL DEFAULT NULL COMMENT 'Label only; never used as a path',
    status              ENUM('draft','applied','cancelled','rolled_back') NOT NULL DEFAULT 'draft',
    row_count           INT NOT NULL DEFAULT 0,
    blueprint_id        INT NULL DEFAULT NULL,
    summary_json        TEXT NULL DEFAULT NULL,
    created_by_user_id  INT NULL DEFAULT NULL,
    created_by_username VARCHAR(64) NULL DEFAULT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    applied_at          DATETIME NULL DEFAULT NULL,
    applied_by          VARCHAR(64) NULL DEFAULT NULL,
    cancelled_at        DATETIME NULL DEFAULT NULL,
    cancelled_by        VARCHAR(64) NULL DEFAULT NULL,
    cancel_reason       VARCHAR(255) NULL DEFAULT NULL,
    rolled_back_at      DATETIME NULL DEFAULT NULL,
    rolled_back_by      VARCHAR(64) NULL DEFAULT NULL,
    rollback_json       MEDIUMTEXT NULL DEFAULT NULL COMMENT 'What the rollback undid and what it kept, with reasons',
    KEY idx_ob_hash (content_sha256),
    KEY idx_ob_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS onboarding_rows (
    id                   BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    batch_id             INT NOT NULL,
    line_no              INT NOT NULL,
    input_json           TEXT NOT NULL COMMENT 'The validated input fields (no credential columns are ever accepted)',
    customer_name        VARCHAR(255) NULL DEFAULT NULL,
    customer_id          INT NULL DEFAULT NULL,
    customer_created     TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch created the customer',
    site_name            VARCHAR(255) NULL DEFAULT NULL,
    site_id              INT NULL DEFAULT NULL,
    site_created         TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch created the site',
    firewall_id          INT NULL DEFAULT NULL,
    identity             VARCHAR(160) NULL DEFAULT NULL COMMENT 'Durable identity used for deduplication (hw:, fw:, host:)',
    group_id             INT NULL DEFAULT NULL,
    group_added          TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch added the firewall to the group',
    assignment_made      TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch assigned the firewall',
    previous_customer_id INT NULL DEFAULT NULL,
    previous_site_id     INT NULL DEFAULT NULL,
    timezone             VARCHAR(64) NULL DEFAULT NULL,
    lan_subnet           VARCHAR(43) NULL DEFAULT NULL,
    circuit_json         TEXT NULL DEFAULT NULL,
    status               ENUM('valid','invalid','duplicate','conflict','applied','unchanged','cancelled','rolled_back') NOT NULL DEFAULT 'valid',
    messages_json        TEXT NULL DEFAULT NULL,
    baseline_json        TEXT NULL DEFAULT NULL,
    updated_at           TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_obr_batch (batch_id),
    KEY idx_obr_firewall (firewall_id),
    KEY idx_obr_customer (customer_id),
    CONSTRAINT fk_obr_batch FOREIGN KEY (batch_id) REFERENCES onboarding_batches (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS onboarding_blueprints (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                VARCHAR(100) NOT NULL,
    customer_id         INT NULL DEFAULT NULL COMMENT 'NULL = usable for every customer (unrestricted staff only)',
    description         VARCHAR(255) NOT NULL DEFAULT '',
    addressing          VARCHAR(100) NULL DEFAULT NULL COMMENT 'LAN subnet template, e.g. 10.20.{site_index}.0/24',
    exceptions_json     TEXT NULL DEFAULT NULL COMMENT 'Service exceptions: [{name, protocol, port, source}]',
    created_by_username VARCHAR(64) NULL DEFAULT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_ob_blueprint (customer_id, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS offboarding_runs (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    customer_id      INT NOT NULL COMMENT 'Kept after the customer row is gone, for the record',
    customer_name    VARCHAR(255) NOT NULL,
    reason           VARCHAR(500) NOT NULL,
    status           ENUM('completed','partial') NOT NULL,
    receipt_json     MEDIUMTEXT NOT NULL COMMENT 'Every step and its result; no secrets',
    run_by_user_id   INT NULL DEFAULT NULL,
    run_by_username  VARCHAR(64) NULL DEFAULT NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_offb_customer (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

ALTER TABLE customers ADD COLUMN IF NOT EXISTS legal_hold TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Blocks deletion of the customer, its firewalls and backups';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS legal_hold_reason VARCHAR(255) NULL DEFAULT NULL;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS legal_hold_set_by VARCHAR(64) NULL DEFAULT NULL;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS legal_hold_set_at DATETIME NULL DEFAULT NULL;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS offboarded_at DATETIME NULL DEFAULT NULL COMMENT 'Set by the offboarding workflow; history is kept';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS offboarded_by VARCHAR(64) NULL DEFAULT NULL;

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS agent_disabled_at DATETIME NULL DEFAULT NULL COMMENT 'Agent requests are refused (offboarding); NULL = enabled';
ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS agent_disabled_reason VARCHAR(255) NULL DEFAULT NULL;
