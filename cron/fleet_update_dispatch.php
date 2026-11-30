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
 * Schedule every five minutes:
 *   0-59/5 * * * * www-data php /var/www/opnsense/cron/fleet_update_dispatch.php >> /var/log/opnmgr/fleet_update_dispatch.log 2>&1
 *
 * @since 3.82.0
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('fleet_update_dispatch');
require_once __DIR__ . '/../inc/fleet_updates.php';

$lines = [];
foreach (db()->query('SELECT id FROM update_campaigns WHERE status = "running" ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) as $id) {
    $t = campaign_tick((int)$id);
    $lines[] = sprintf('#%d %s (dispatched %d, held %d, reconciled %d)', $t['campaign'], $t['note'], $t['dispatched'], $t['held'], $t['reconciled']);
}
$msg = $lines ? implode('; ', $lines) : 'no running campaigns';
echo date('c') . ' ' . $msg . "\n";
cron_run_finish('fleet_update_dispatch', true, substr($msg, 0, 1000));
