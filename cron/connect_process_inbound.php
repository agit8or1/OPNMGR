#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Agit8or Connect housekeeping (3.86.0): retry inbound events whose processing failed after they were recorded
 * (an accepted event is never lost), retire our old keys after the rotation overlap and prune expired
 * single-use records. Does nothing while Connect is off.
 *
 * Schedule every five minutes:
 *   0-59/5 * * * * www-data php /var/www/opnsense/cron/connect_process_inbound.php >> /var/log/opnmgr/connect_process_inbound.log 2>&1
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('connect_process_inbound');
require_once __DIR__ . '/../inc/connect/inbound.php';

if (!connect_enabled()) {
    cron_run_finish('connect_process_inbound', true, 'Connect disabled');
    exit(0);
}
$done = $failed = 0;
$rows = db()->query("SELECT id FROM connect_inbound_events WHERE state IN ('received','failed') AND attempts < 12
                      AND received_at > NOW() - INTERVAL 7 DAY ORDER BY id LIMIT 200")->fetchAll(PDO::FETCH_COLUMN);
foreach ($rows as $id) {
    try {
        connect_process_inbound_row((int)$id);
        $done++;
    } catch (Throwable $e) {
        $failed++;
    }
}
$retired = db()->exec("UPDATE connect_keys SET state = 'retired', private_key_enc = NULL
                        WHERE owner = 'local' AND state = 'retiring' AND retire_after IS NOT NULL AND retire_after <= UNIX_TIMESTAMP()");
$pruned = db()->exec('DELETE FROM connect_replay WHERE expires_at < UNIX_TIMESTAMP() - 60');
$msg = "inbound processed {$done}, failed {$failed}; keys retired {$retired}; replay rows pruned {$pruned}";
echo date('c') . ' ' . $msg . "\n";
cron_run_finish('connect_process_inbound', $failed === 0, $msg);
