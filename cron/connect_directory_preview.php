#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Agit8or Connect scheduled customer directory previews (3.138.0): for each active connection with a daily or weekly
 * schedule that is due, fetches the hub's customer directory and records counts (new, renamed, conflicts, missing).
 * Never imports, links or renames anything: an administrator applies decisions in the customer sync wizard.
 * Does nothing while Connect is off or the kill switch is on. See inc/connect/directory.php.
 *
 * Schedule hourly:
 *   35 * * * * www-data php /var/www/opnsense/cron/connect_directory_preview.php >> /var/log/opnmgr/connect_directory_preview.log 2>&1
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('connect_directory_preview');
require_once __DIR__ . '/../inc/connect/directory.php';

$out = connect_directory_scheduled();
$failed = count(array_filter($out, fn($r) => str_starts_with($r, 'error')));
$msg = count($out) . ' preview(s), ' . $failed . ' failed';
foreach ($out as $id => $r) {
    echo date('c') . " connection {$id}: {$r}\n";
}
echo date('c') . " {$msg}\n";
cron_run_finish('connect_directory_preview', $failed === 0, $msg);
