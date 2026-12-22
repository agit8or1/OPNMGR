-- 3.141.0 (roadmap security.php_runtime): the daily PHP security check of the manager itself.
-- Read-only on the host (scripts/php_security_check.php --cron): evaluates the PHP packages against the
-- version-controlled baseline, refreshes php.net release data for the installed branch, stores the result for the
-- System Updates page and the dashboard, and notifies once per distinct finding. It never installs anything.
INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES ('php_security_check', 'PHP security of the OPNManager server: package revisions against the security baseline, php.net release data, restart and configuration checks (read-only).',
        'Daily at 03:40', 'scripts/php_security_check.php', 1440, 1)
ON DUPLICATE KEY UPDATE description = VALUES(description), schedule = VALUES(schedule), script_path = VALUES(script_path),
                        expected_interval_minutes = VALUES(expected_interval_minutes);
