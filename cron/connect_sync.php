#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Agit8or Connect state sync (3.87.0): sends changed firewall inventory, health, VPN, posture and drift state to
 * connected applications, only for kinds enabled on each connection (all off by default) and only for customers
 * the peer granted. See inc/connect/sync.php. Does nothing while Connect is off.
 *
 * Schedule every five minutes:
 *   0-59/5 * * * * www-data php /var/www/opnsense/cron/connect_sync.php >> /var/log/opnmgr/connect_sync.log 2>&1
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('connect_sync');
require_once __DIR__ . '/../inc/connect/sync.php';
require_once __DIR__ . '/../inc/connect/qc_responder.php';
if (connect_enabled()) {
    connect_qc_expire_stale();   // Quick Connect attempts whose code expired: temporary rule removed, key wiped
}

$t = connect_sync_run();
$msg = "sent {$t['sent']}, unchanged {$t['unchanged']}, failed {$t['failed']}, skipped {$t['skipped']}";
echo date('c') . ' ' . $msg . "\n";
cron_run_finish('connect_sync', $t['failed'] === 0, $msg);
