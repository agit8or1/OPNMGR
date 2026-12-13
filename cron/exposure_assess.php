#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Exposure and risk scoring (3.99.0): assess every firewall and keep the history. Every 6 hours. Reads only
 * OPNManager's own data (configuration backups and records); never contacts a firewall or scans anything.
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('exposure_assess');
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/scope.php';
require_once __DIR__ . '/../inc/security/exposure.php';

$done = $failed = 0;
foreach (db()->query('SELECT id FROM firewalls ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) as $id) {
    try {
        exposure_store((int)$id);
        $done++;
    } catch (Throwable $e) {
        $failed++;
        error_log("exposure_assess: firewall {$id}: " . $e->getMessage());
    }
}
$msg = "assessed {$done}, failed {$failed}";
echo date('c') . " {$msg}\n";
cron_run_finish('exposure_assess', $failed === 0, $msg);
