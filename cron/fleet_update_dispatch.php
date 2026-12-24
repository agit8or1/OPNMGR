#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Drive running update campaigns without anyone watching the page.
 *
 * Folds finished commands back into targets, retries held targets (offline,
 * outside the maintenance window, HA partner still updating), advances rings
 * for campaigns with auto_progress on once a ring is clean and soaked, and
 * marks finished campaigns completed. See campaign_tick() in
 * inc/fleet_updates.php.
 *
 * Since 3.130.0 it also processes firewall updates in the maintenance window
 * (scheduled and automatic jobs, reboots after them): wu_tick() in
 * inc/window_updates.php.
 *
 * Schedule every five minutes:
 *   0-59/5 * * * * www-data php /var/www/opnsense/cron/fleet_update_dispatch.php >> /var/log/opnmgr/fleet_update_dispatch.log 2>&1
 *
 * @since 3.82.0
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('fleet_update_dispatch');
require_once __DIR__ . '/../inc/fleet_updates.php';
require_once __DIR__ . '/../inc/window_updates.php';

require_once __DIR__ . '/../inc/ha_pairs.php';

// 3.147.1: link HA pairs first, so neither campaign nor window updates take both members down together.
$ha = health_resolve_ha_pairs();
$lines = [];
foreach (db()->query('SELECT id FROM update_campaigns WHERE status = "running" ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) as $id) {
    $t = campaign_tick((int)$id);
    $lines[] = sprintf('#%d %s (dispatched %d, held %d, reconciled %d)', $t['campaign'], $t['note'], $t['dispatched'], $t['held'], $t['reconciled']);
}
$msg = $lines ? implode('; ', $lines) : 'no running campaigns';
try {
    $w = wu_tick();
    $msg .= sprintf('; window updates: %d created, %d dispatched, %d held, %d rebooting, %d succeeded, %d failed, %d skipped',
        $w['created'], $w['dispatched'], $w['held'], $w['rebooting'], $w['succeeded'], $w['failed'], $w['skipped']);
} catch (Throwable $e) {
    error_log('OPNMGR: window updates failed: ' . $e->getMessage());
    echo date('c') . ' window updates failed: ' . $e->getMessage() . "\n";
    cron_run_exit(1, substr('window updates failed: ' . $e->getMessage(), 0, 1000));
}
$msg .= sprintf('; HA pairs: %d linked, %d unlinked, %d ambiguous', $ha['linked'], $ha['unlinked'], count($ha['ambiguous']));
echo date('c') . ' ' . $msg . "\n";
cron_run_finish('fleet_update_dispatch', true, substr($msg, 0, 1000));
