-- 0081_window_updates (3.130.0)
--
-- Firewall updates processed inside the weekly maintenance window that a site or customer already defines
-- (maintenance_window_start / _end / _days, migration 0008, which nothing acted on until now). See inc/window_updates.php.
--
-- Two ways in:
--   scheduled  an operator asks for "install in the next window" on one firewall or a selection (window_update_jobs
--              row, kind 'scheduled'); it waits until the window opens and stays pending across windows until it runs
--              or is cancelled.
--   automatic  opt-in policy: a firewall whose effective policy is on gets a job (kind 'automatic') in each window
--              occurrence while an update is available. Off unless switched on; the firewall's own setting beats its
--              site's, which beats its customer's (NULL = inherit; nothing set anywhere = off).
-- Reboot: only when the update reports that it needs one ("Please reboot." from opnsense-update) and the job allows it
-- (window_auto_reboot for automatic jobs, the operator's choice for scheduled ones), and only inside the window.
--
-- cron/fleet_update_dispatch.php (every five minutes) drives the jobs; no new cron line is needed.
-- Idempotent: safe to re-run.

ALTER TABLE customers
    ADD COLUMN IF NOT EXISTS window_auto_update TINYINT(1) NULL
        COMMENT 'Install available updates automatically in the maintenance window (NULL = off)',
    ADD COLUMN IF NOT EXISTS window_auto_reboot TINYINT(1) NULL
        COMMENT 'Reboot in the window when an automatic update requires it (NULL = no)';

ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS window_auto_update TINYINT(1) NULL
        COMMENT 'NULL = inherit from the customer',
    ADD COLUMN IF NOT EXISTS window_auto_reboot TINYINT(1) NULL
        COMMENT 'NULL = inherit from the customer';

ALTER TABLE firewalls
    ADD COLUMN IF NOT EXISTS window_auto_update TINYINT(1) NULL
        COMMENT 'NULL = inherit from the site, then the customer',
    ADD COLUMN IF NOT EXISTS window_auto_reboot TINYINT(1) NULL
        COMMENT 'NULL = inherit from the site, then the customer';

CREATE TABLE IF NOT EXISTS window_update_jobs (
    id                  INT(11) NOT NULL AUTO_INCREMENT,
    firewall_id         INT(11) NOT NULL,
    kind                ENUM('scheduled','automatic') NOT NULL,
    reboot_if_required  TINYINT(1) NOT NULL DEFAULT 0,
    status              ENUM('pending','dispatched','reboot_wait','rebooting','succeeded','failed','cancelled','skipped')
                        NOT NULL DEFAULT 'pending',
    hold_reason         VARCHAR(255) NULL COMMENT 'Why a pending job has not started yet',
    window_opened_at    DATETIME NULL COMMENT 'Start of the window occurrence the job ran in (manager time)',
    auto_occurrence     DATETIME NULL COMMENT 'Automatic jobs only: the occurrence they belong to; one per firewall',
    command_id          INT(11) NULL COMMENT 'install_updates command',
    reboot_command_id   INT(11) NULL,
    version_before      VARCHAR(64) NULL,
    version_after       VARCHAR(64) NULL,
    created_by_user_id  INT(11) NULL,
    created_by_username VARCHAR(64) NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    dispatched_at       TIMESTAMP NULL DEFAULT NULL,
    reboot_at           TIMESTAMP NULL DEFAULT NULL,
    completed_at        TIMESTAMP NULL DEFAULT NULL,
    result              TEXT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uniq_automatic_occurrence (firewall_id, auto_occurrence),
    KEY idx_status (status),
    KEY idx_firewall_created (firewall_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO settings (`name`, `value`) VALUES
    ('window_update_min_minutes', '20');
