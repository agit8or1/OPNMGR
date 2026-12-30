#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Rule lifecycle scheduler (docs/RULE_LIFECYCLE.md).
 *
 * Compares rule records with the newest configuration backups, opens recertification reviews, sends each reminder and
 * escalation once, starts approved temporary access at its start time, post-checks it, and at expiry rechecks it and
 * starts the pre-approved reversion; access that cannot be confirmed revoked is flagged unresolved and escalated, never
 * extended. It writes to a firewall only through approved policy deployments.
 *
 * Paused instances and instances without the dispatch lease end in cron_run_begin() before anything runs, and
 * rule_lifecycle_step() checks again.
 *
 * Schedule every 2 minutes:
 *   *\/2 * * * * www-data php /var/www/opnsense/cron/rule_lifecycle.php >> /var/log/opnmgr/rule_lifecycle.log 2>&1
 *
 * @since 3.151.0 (proposed)
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('rule_lifecycle');
require_once __DIR__ . '/../inc/rule_lifecycle.php';
require_once __DIR__ . '/../inc/rule_access.php';

$r = rule_lifecycle_step();
if (!empty($r['held'])) {
    $msg = 'held: ' . $r['reason'];
} else {
    $o = $r['observed'];
    $c = $r['recert'];
    $a = $r['access'];
    $msg = sprintf('observed: %d changed, %d missing, %d back; reviews: %d opened, %d reminded, %d escalated; access: %d activated, %d active, %d reverting, %d revoked, %d unresolved, %d failed, %d cancelled',
                   $o['changed'], $o['missing'], $o['back'], $c['opened'], $c['reminded'], $c['escalated'],
                   $a['activated'], $a['active'], $a['reverting'], $a['revoked'], $a['unresolved'], $a['failed'], $a['cancelled']);
}
echo date('c') . ' ' . $msg . "\n";
cron_run_finish('rule_lifecycle', true, $msg);
