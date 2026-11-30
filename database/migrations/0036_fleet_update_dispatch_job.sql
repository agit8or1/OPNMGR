-- Register the unattended campaign driver (3.82.0).
--
-- Until now an update campaign moved only while someone had fleet_updates.php
-- open: held targets (offline, outside the maintenance window, HA partner still
-- updating) were never retried, auto_progress was stored and read by nothing,
-- and no campaign was ever marked completed. cron/fleet_update_dispatch.php
-- calls campaign_tick() for every running campaign.
--
-- Like every job, it is watched only once it has run (see 0020): add the
-- crontab line from the script's header to schedule it.
--
-- Idempotent: safe to re-run.

INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled)
VALUES
  ('fleet_update_dispatch', 'Drives running update campaigns: retries held targets, auto-progresses rings, completes campaigns.', 'Every 5 minutes', 'cron/fleet_update_dispatch.php', 5, 1)
ON DUPLICATE KEY UPDATE
  description               = VALUES(description),
  schedule                  = VALUES(schedule),
  script_path               = VALUES(script_path),
  expected_interval_minutes = VALUES(expected_interval_minutes);

-- deploy/opnmanager.cron (3.82.0) schedules every registered job; record the
-- schedule it uses for the one job that had none.
UPDATE scheduled_tasks SET schedule = 'Daily at 03:45', expected_interval_minutes = 1440
 WHERE task_name = 'prune_telemetry' AND schedule LIKE 'Not scheduled%';
