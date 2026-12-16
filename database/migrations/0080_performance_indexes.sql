-- 0080_performance_indexes (performance review 2026-12-15, docs/PERFORMANCE.md)
--
-- Indexes for queries that scanned whole tables on a seeded fleet of 1,000 firewalls (tests/lib/seed_perf_fleet.php).
--   firewall_system_stats.recorded_at, firewall_latency.measured_at
--       cron/prune_telemetry.php counts and deletes by age alone (WHERE <time> < cutoff LIMIT 5000). Both tables only
--       had (firewall_id, time), so every count and every batch read the whole index (0.32 s and 0.35 s per pass at
--       720,000 rows, 0.5 ms with the index). firewall_traffic_stats already has idx_recorded_at.
--   firewall_gateway_events.occurred_at
--       Gateway flapping (cron/evaluate_alerts.php and the health pages) counts the last 24 hours of transitions across
--       the fleet by time alone. The table is never pruned, so without an index the scan grows for ever (1.1 s to
--       0.04 s with 90 days of events for 1,000 firewalls). firewall_vpn_events was measured too and gained nothing:
--       its readers ask for a large share of the table or the newest rows by id.
--   alert_incidents (dedupe_source, status)
--       Raising an incident looks for a recently resolved one with the same source (inc/alerting.php). Resolved
--       incidents accumulate, and the only usable index was status (17 ms to 0.4 ms at 8,000 incidents).
-- Idempotent: safe to re-run.

ALTER TABLE firewall_system_stats ADD INDEX IF NOT EXISTS idx_recorded_at (recorded_at);
ALTER TABLE firewall_latency ADD INDEX IF NOT EXISTS idx_measured_at (measured_at);
ALTER TABLE firewall_gateway_events ADD INDEX IF NOT EXISTS idx_occurred_at (occurred_at);
ALTER TABLE alert_incidents ADD INDEX IF NOT EXISTS idx_dedupe_source_status (dedupe_source, status);
