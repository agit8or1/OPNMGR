#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Emergency blocks (3.98.0): fold the firewalls' confirmations into each block's targets and mark expired blocks.
 * Undone blocks stay "removing" until every firewall confirms; failed removals are retried here with backoff and raise
 * the incident security.unblock_failed when the retries run out.
 * The firewalls remove expired entries themselves; this keeps OPNManager's record honest. Every minute.
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('emergency_reconcile');
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/alerting.php';
require_once __DIR__ . '/../inc/alert_policy.php';   // the incident for a removal that gave up honours alert policy
require_once __DIR__ . '/../inc/policy/policy.php';
require_once __DIR__ . '/../inc/security/emergency.php';

$s = emergency_reconcile();
$msg = implode(', ', array_map(fn($k, $v) => "{$k} {$v}", array_keys($s), $s));
if (array_sum($s) > 0) {
    echo date('c') . ' ' . $msg . "\n";
}
cron_run_finish('emergency_reconcile', true, $msg);
