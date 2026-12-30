<?php
require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Daily encrypted off-host copy of this installation's own backup (inc/manager_offhost.php,
 * docs/MANAGER_RECOVERY.md).
 *
 * Creates a fresh System backup and seals it to the configured recipient PUBLIC key into the configured
 * destination directory, then keeps the newest N copies there. Does nothing (and records ok) until an
 * administrator enables it on System backup > Recovery. Like every scheduled job it does not run while this
 * instance is paused or another instance holds the dispatch lease (cron_run_begin()).
 *
 * Crontab (deploy/opnmanager.cron):
 *   30 2 * * *  www-data  php /var/www/opnsense/cron/manager_offhost_copy.php >> /var/log/opnmgr/manager_offhost_copy.log 2>&1
 *
 * @since 3.150.0
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';
cron_run_begin('manager_offhost_copy');
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/manager_offhost.php';

$r = offhost_run(dirname(__DIR__), ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME], defined('APP_VERSION') ? APP_VERSION : 'unknown');
if (!empty($r['skipped'])) {
    echo date('c') . " off-host copies are not enabled; nothing to do\n";
    cron_run_finish('manager_offhost_copy', true, 'not enabled');
    exit(0);
}
if (!$r['ok']) {
    echo date('c') . ' off-host copy failed: ' . $r['error'] . "\n";
    cron_run_exit(1, 'off-host copy failed: ' . $r['error']);
}
echo date('c') . " sealed copy {$r['name']} ({$r['bytes']} bytes)\n";
cron_run_finish('manager_offhost_copy', true, "sealed copy {$r['name']}");
exit(0);
