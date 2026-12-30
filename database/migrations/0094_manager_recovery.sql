-- 0094_manager_recovery (roadmap backup.self, docs/MANAGER_RECOVERY.md)
--
-- manager_instance_lease: which OPNManager instance may dispatch (inc/instance_control.php). One row per lease
-- name; scheduled jobs and the agent check-in command hand-out renew it and run only while they hold it. The
-- holder id is derived per host and database, never stored elsewhere in the database, so a restored copy
-- cannot inherit it.
--
-- The scheduled off-host copy (cron/manager_offhost_copy.php) is registered so its runs are recorded; it does
-- nothing until an administrator configures a destination and a recipient public key (settings offhost_*,
-- absent = off). The pause flag lives in the settings row instance_paused (absent = not paused).
--
-- Idempotent: safe to re-run. No behaviour change on an installation that has not configured off-host copies,
-- except that dispatch now takes the lease (the first job to run takes it).

CREATE TABLE IF NOT EXISTS manager_instance_lease (
    lease_name   VARCHAR(32)  NOT NULL PRIMARY KEY,
    holder_id    VARCHAR(64)  NOT NULL,
    holder_host  VARCHAR(128) NOT NULL DEFAULT '',
    acquired_at  DATETIME     NOT NULL,
    renewed_at   DATETIME     NOT NULL,
    expires_at   DATETIME     NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('manager_offhost_copy', 'Encrypted off-host copy of this installation''s backup (database, .env, keys) to the configured destination, sealed to an off-host public key; keeps the configured number of copies. Does nothing until configured on System backup > Recovery.',
        'Daily at 02:30', 'cron/manager_offhost_copy.php', 1440, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
