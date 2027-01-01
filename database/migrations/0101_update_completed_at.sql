-- 0101_update_completed_at (inc/reboot_state.php)
--
-- "Reboot needed" compared the boot time with the last installed update, read from firewall_commands. Completed commands
-- are deleted after 7 days, so the flag went out without a reboot. The time now lives in firewalls.update_completed_at,
-- which existed but was never written. Fill it from the last recorded result where that was a success; the next check-in
-- of each firewall works the flag out again.
--
-- Idempotent: safe to re-run. Only moves the time forward.

UPDATE firewalls
   SET update_completed_at = last_update_attempt_at
 WHERE last_update_result IN ('success', 'succeeded')
   AND last_update_attempt_at IS NOT NULL
   AND (update_completed_at IS NULL OR update_completed_at < last_update_attempt_at);
