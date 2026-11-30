<?php
/**
 * Both members of a CARP pair MASTER for one VHID raises an incident.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/carp_split_brain_test.php
 *
 * Before 3.82.0 only the INIT state raised carp.fault. A split brain - both
 * firewalls answering for the same virtual IP - looked healthy. This suite runs
 * the real cron/evaluate_alerts.php against the test database.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/firewall_health.php';

$ids = [];
register_shutdown_function(function () use (&$ids) {
    foreach ($ids as $id) {
        try {
            db()->prepare('DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id = ?')->execute([$id]);
        } catch (Throwable $e) {}
        foreach (['alert_incidents', 'firewall_carp', 'audit_log'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
});

function mk(string $name, string $state): int {
    global $ids;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, last_checkin, alerts_enabled, carp_enabled, carp_state, agent_version)
                   VALUES (?, "198.51.100.50", ?, "online", NOW(), 1, 1, ?, "1.8.2")')
        ->execute([$name, hash('md5', $name . random_bytes(6)), $state]);
    return $ids[] = (int)db()->lastInsertId();
}
function carp(int $fw, string $vhid, string $state, string $age = '0 MINUTE'): void {
    db()->prepare("INSERT INTO firewall_carp (firewall_id, vhid, interface, address, state, updated_at)
                   VALUES (?, ?, 'lan', '192.0.2.1', ?, NOW() - INTERVAL {$age})
                   ON DUPLICATE KEY UPDATE state = VALUES(state), updated_at = VALUES(updated_at)")
        ->execute([$fw, $vhid, $state]);
}
function evaluate(): string {
    $out = [];
    exec('php ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' 2>&1', $out);
    return implode("\n", $out);
}
function open_split(int $fw): array {
    $s = db()->prepare("SELECT object_key FROM alert_incidents WHERE firewall_id = ? AND alert_type = 'carp.fault' AND status = 'open' AND object_key LIKE 'split:%'");
    $s->execute([$fw]);
    return $s->fetchAll(PDO::FETCH_COLUMN);
}

$a = mk('__test_carp_a__', 'MASTER');
$b = mk('__test_carp_b__', 'BACKUP');
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$b, $a]);
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$a, $b]);

T::group('Detection');
carp($a, '1', 'MASTER');
carp($b, '1', 'BACKUP');
T::eq([], carp_split_brain($a), 'MASTER/BACKUP is healthy');
carp($b, '1', 'MASTER');
$sb = carp_split_brain($a);
T::eq(1, count($sb), 'MASTER/MASTER on one VHID is a split brain');
T::eq('1', $sb[0]['vhid'] ?? null, 'the VHID is named');
T::eq($b, $sb[0]['peer_id'] ?? null, 'the partner is named');
T::eq(1, count(carp_split_brain($b)), 'seen from either member');
carp($b, '1', 'MASTER', '1 HOUR');
T::eq([], carp_split_brain($a), 'a partner that stopped reporting is not a split brain');
carp($b, '1', 'MASTER');
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = NULL WHERE id = ?')->execute([$a]);
T::eq([], carp_split_brain($a), 'unlinked firewalls are never compared');
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$b, $a]);

T::group('The alert evaluator raises and resolves it');
$log = evaluate();
T::eq(['split:1'], open_split(min($a, $b)), 'one carp.fault incident for VHID 1, on the lower-numbered member');
T::eq([], open_split(max($a, $b)), 'no duplicate on the partner');
carp($b, '1', 'BACKUP');
evaluate();
T::eq([], open_split(min($a, $b)), 'the incident resolves once only one member is MASTER');

T::group('Orphan sweep resolves through the normal path');
$gone = mk('__test_carp_orphan__', 'BACKUP');
db()->prepare("INSERT INTO alert_incidents (alert_type, severity, status, firewall_id, title, dedupe_key, dedupe_source, first_seen_at, last_seen_at)
               VALUES ('firewall.offline', 'critical', 'acknowledged', ?, '__orphan__', ?, ?, NOW(), NOW())")
    ->execute([$gone, $dk = 'orphan-test-' . bin2hex(random_bytes(4)), $dk]);
$orphanId = (int)db()->lastInsertId();
db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$gone]);
evaluate();
$row = db()->query("SELECT status, dedupe_key FROM alert_incidents WHERE id = {$orphanId}")->fetch(PDO::FETCH_ASSOC);
T::eq('resolved', $row['status'] ?? null, 'an acknowledged incident on a deleted firewall is resolved');
T::ok(is_array($row) && array_key_exists('dedupe_key', $row) && $row['dedupe_key'] === null, 'its dedupe key is released');
$ev = (int)db()->query("SELECT COUNT(*) FROM integration_events WHERE incident_id = {$orphanId} AND event_type = 'incident.resolved'")->fetchColumn();
T::eq(1, $ev, 'an incident.resolved integration event is emitted, so a linked ticket closes');
$tl = (int)db()->query("SELECT COUNT(*) FROM alert_incident_events WHERE incident_id = {$orphanId}")->fetchColumn();
T::ok($tl >= 1, 'the resolution is on the incident timeline');
db()->exec("DELETE FROM integration_events WHERE incident_id = {$orphanId}");
db()->exec("DELETE FROM alert_incident_events WHERE incident_id = {$orphanId}");
db()->exec("DELETE FROM alert_incidents WHERE id = {$orphanId}");

exit(T::summary());
