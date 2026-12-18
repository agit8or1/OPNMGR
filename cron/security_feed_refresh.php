#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Security Center (3.88.0): refreshes enabled threat-intelligence feeds that are due. A failed, empty, malformed
 * or unexpectedly large refresh never replaces the last-known-good dataset (inc/security/feeds.php). Nothing here
 * changes a firewall.
 *
 * Schedule every fifteen minutes:
 *   0-59/15 * * * * www-data php /var/www/opnsense/cron/security_feed_refresh.php >> /var/log/opnmgr/security_feed_refresh.log 2>&1
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('security_feed_refresh');
require_once __DIR__ . '/../inc/crypto.php';
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/security/feeds.php';

security_feed_sync_builtins();
$count = ['updated' => 0, 'unchanged' => 0, 'not_modified' => 0, 'held' => 0, 'rejected' => 0, 'failed' => 0, 'skipped' => 0];
foreach (security_feed_due() as $id) {
    $r = security_feed_refresh($id);
    $count[$r['outcome']] = ($count[$r['outcome']] ?? 0) + 1;
    echo date('c') . " feed {$id}: {$r['outcome']} - {$r['detail']}\n";
}
// Geolocation dataset (3.90.0): refreshed here because the download is large (CLI only).
require_once __DIR__ . '/../inc/policy/policy.php';
require_once __DIR__ . '/../inc/security/geoip.php';
$geo = security_geo_provider();
if ($geo && (int)$geo['enabled'] && (!$geo['next_refresh_at'] || strtotime($geo['next_refresh_at']) <= time())) {
    $r = security_geo_refresh();
    echo date('c') . " geolocation: {$r['outcome']} - {$r['detail']}\n";
}
// Countries of blocked addresses (3.107.0), from the active geolocation dataset.
require_once __DIR__ . '/../inc/security/telemetry.php';
try {
    $n = security_block_enrich_countries();
    if ($n) { echo date('c') . " blocked addresses: {$n} countries resolved\n"; }
} catch (Throwable $e) {
    echo date('c') . ' blocked addresses: countries not resolved: ' . $e->getMessage() . "\n";
}
// Exploitation data for reported CVEs (3.131.0): CISA KEV every 12 hours, FIRST EPSS daily (inc/cve_intel.php).
require_once __DIR__ . '/../inc/cve_intel.php';
try {
    foreach (cve_intel_refresh_due() as $src => $r) {
        echo date('c') . " {$src}: {$r['outcome']} - {$r['detail']}\n";
    }
} catch (Throwable $e) {
    echo date('c') . ' exploitation data: not refreshed: ' . $e->getMessage() . "\n";
}
$msg = implode(', ', array_map(fn($k, $v) => "{$k} {$v}", array_keys($count), $count));
echo date('c') . ' ' . $msg . "\n";
// A rejected or failed feed keeps its last-known-good data; the run itself succeeded unless storing failed.
cron_run_finish('security_feed_refresh', true, $msg);
