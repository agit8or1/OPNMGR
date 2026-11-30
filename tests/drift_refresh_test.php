<?php
/**
 * Drift is re-evaluated when a new backup arrives, not only when someone looks.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/drift_refresh_test.php
 *
 * Before 3.82.0 drift_evaluate() ran only from the drift page's re-check button
 * or when a baseline was set. cron/evaluate_alerts.php reads config_drift, so a
 * firewall whose configuration changed overnight raised no incident until a
 * person opened the page.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

$tmp = sys_get_temp_dir() . '/opnmgr-drift-refresh-' . getmypid();
mkdir($tmp, 0700, true);
// backup_storage_root() caches the setting on first use, so set it first.
$prevSetting = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_storage_path'")->fetchColumn();
db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")->execute([$tmp . '/store']);

require_once TEST_ROOT . '/inc/backup_storage.php';
require_once TEST_ROOT . '/inc/config_drift.php';

$fwId = 0;
register_shutdown_function(function () use (&$fwId, $tmp, $prevSetting) {
    if ($fwId) {
        foreach (['config_baselines', 'config_drift', 'backups', 'audit_log'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$fwId]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fwId]);
    }
    if ($prevSetting === false) {
        db()->exec("DELETE FROM settings WHERE `name` = 'backup_storage_path'");
    } else {
        db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'backup_storage_path'")->execute([$prevSetting]);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});

db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?,?,?,"online")')
    ->execute(['__test_drift_refresh__', '198.51.100.21', hash('md5', 'dr' . random_bytes(6))]);
$fwId = (int)db()->lastInsertId();

function cfg_xml(string $extra = ''): string {
    return '<?xml version="1.0"?><opnsense><system><hostname>fw</hostname><domain>example.net</domain></system>'
        . '<filter><rule><type>pass</type><interface>wan</interface><descr>Allow HTTPS</descr></rule>' . $extra . '</filter></opnsense>';
}
function store(int $fwId, string $xml, string $tmp): int {
    $f = tempnam($tmp, 'cfg');
    file_put_contents($f, $xml);
    $r = store_firewall_backup($fwId, $f, 'config.xml');
    return (int)$r['backup_id'];
}
function drift_row(int $fwId): array {
    $s = db()->prepare('SELECT status, current_backup_id FROM config_drift WHERE firewall_id = ?');
    $s->execute([$fwId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}

T::group('Without a baseline nothing is evaluated');
$b1 = store($fwId, cfg_xml(), $tmp);
T::ok($b1 > 0, 'first backup stored');
T::ok(!drift_refresh_firewall($fwId), 'no baseline: refresh does nothing');

T::group('A new backup re-evaluates drift by itself');
$set = drift_set_baseline($fwId, $b1, 'test');
T::ok($set['ok'], 'baseline set');
T::eq('match', drift_row($fwId)['status'] ?? null, 'matches its own baseline');

sleep(1); // distinct uploaded_at ordering
$b2 = store($fwId, cfg_xml('<rule><type>pass</type><interface>wan</interface><descr>Allow SSH from anywhere</descr></rule>'), $tmp);
$row = drift_row($fwId);
T::eq('drifted', $row['status'] ?? null, 'storing a changed backup marks the firewall drifted with no manual re-check');
T::eq($b2, (int)($row['current_backup_id'] ?? 0), 'the newest backup is the one compared');

T::group('Refresh is idempotent and sweeps stale states');
T::ok(!drift_refresh_firewall($fwId), 'nothing new: no re-evaluation');
db()->prepare('UPDATE config_drift SET current_backup_id = ?, status = "match" WHERE firewall_id = ?')->execute([$b1, $fwId]);
T::ok(drift_refresh_all() >= 1, 'drift_refresh_all re-evaluates a state that is behind the newest backup');
T::eq('drifted', drift_row($fwId)['status'] ?? null, 'and corrects it');

$cron = (string)file_get_contents(TEST_ROOT . '/cron/evaluate_alerts.php');
T::ok(strpos($cron, 'drift_refresh_all()') !== false && strpos($cron, 'drift_refresh_all()') < strpos($cron, 'FROM config_drift d'),
    'the alert evaluator refreshes drift before reading it');

exit(T::summary());
