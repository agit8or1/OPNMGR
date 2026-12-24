<?php
/**
 * HA pairs are linked from what the firewalls report (inc/ha_pairs.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/ha_pairs_test.php
 *
 * From 3.14.0 to 3.147.0 health_resolve_ha_pairs() had no caller, so no pair was
 * ever linked and the "never update both members at once" guard only worked for
 * pairs linked by hand. This suite drives the real check-in ingestion
 * (health_ingest_carp), a real configuration backup on disk and the real
 * cron/fleet_update_dispatch.php against the test database.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/ha_pairs.php';

$ids = [];
$tmp = sys_get_temp_dir() . '/opnmgr_ha_pairs_' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);
register_shutdown_function(function () use (&$ids, $tmp) {
    foreach ($ids as $id) {
        foreach (['firewall_carp', 'audit_log', 'backups'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
    global $custIds;
    foreach ($custIds ?? [] as $c) {
        try { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); } catch (Throwable $e) {}
    }
});

function ha_fw(string $name, array $f = []): int {
    global $ids;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, lan_ip, hardware_id, status, last_checkin, customer_id)
                   VALUES (?, ?, ?, ?, ?, "online", NOW(), ?)')
        ->execute([$name, $f['ip'] ?? '198.51.100.' . random_int(2, 250), $f['wan'] ?? null, $f['lan'] ?? null,
                   hash('md5', $name . random_bytes(6)), $f['customer'] ?? null]);
    return $ids[] = (int)db()->lastInsertId();
}
/** What a check-in with a CARP section records (the real ingestion). */
function ha_checkin(int $fw, string $state, array $vips, ?string $peer = null): void {
    $vhids = [];
    foreach ($vips as $vhid => $addr) {
        $vhids[] = ['vhid' => $vhid, 'interface' => 'lan', 'address' => $addr, 'state' => $state, 'advskew' => $state === 'MASTER' ? 0 : 100, 'advbase' => 1];
    }
    health_ingest_carp($fw, array_filter(['vhids' => $vhids, 'peer_host' => $peer]));
}
function ha_peer(int $fw): ?int {
    $s = db()->prepare('SELECT ha_peer_firewall_id FROM firewalls WHERE id = ?');
    $s->execute([$fw]);
    $v = $s->fetchColumn();
    return $v === null || $v === false ? null : (int)$v;
}
function ha_backup(int $fw, array $ifaces): void {
    global $tmp;
    $x = "<?xml version=\"1.0\"?>\n<opnsense><interfaces>";
    foreach ($ifaces as $name => $ip) {
        $x .= "<{$name}><if>vtnet" . random_int(0, 9) . "</if><ipaddr>{$ip}</ipaddr></{$name}>";
    }
    $x .= "<wan><ipaddr>dhcp</ipaddr></wan></interfaces></opnsense>\n";
    $path = "{$tmp}/config-{$fw}-" . bin2hex(random_bytes(3)) . '.xml';
    file_put_contents($path, $x);
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, description, created_at, backup_type, file_size, storage_path, validated, uploaded_at)
                   VALUES (?, ?, 'ha pairs test', NOW(), 'automated', ?, ?, 1, NOW())")
        ->execute([$fw, basename($path), strlen($x), $path]);
}
function ha_dispatch(): string {
    $out = [];
    exec('php ' . escapeshellarg(TEST_ROOT . '/cron/fleet_update_dispatch.php') . ' 2>&1', $out);
    return implode("\n", $out);
}

T::group('The resolver runs from the update dispatcher');
$a = ha_fw('__test_ha_a__', ['lan' => '10.99.1.2']);
$b = ha_fw('__test_ha_b__', ['lan' => '10.99.1.3']);
ha_checkin($a, 'MASTER', [1 => '10.99.1.1'], '10.99.1.3');   // master: synchronizetoip = peer's LAN
ha_checkin($b, 'BACKUP', [1 => '10.99.1.1']);                // backup: no sync target configured
T::eq(null, ha_peer($a), 'a check-in alone does not link (nothing ran yet)');
$out = ha_dispatch();
T::ok(str_contains($out, 'HA pairs: 2 linked'), 'cron/fleet_update_dispatch.php links the pair and says so' . (str_contains($out, 'HA pairs: 2 linked') ? '' : ': ' . $out));
T::eq($b, ha_peer($a), 'master is linked to the firewall whose LAN address is its sync peer');
T::eq($a, ha_peer($b), 'the backup (no sync peer of its own) is linked back');
$aud = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'firewall.ha_pair_linked' AND firewall_id IN (?, ?)");
$aud->execute([$a, $b]);
T::eq(2, (int)$aud->fetchColumn(), 'each link is audited');
T::ok(str_contains(ha_dispatch(), 'HA pairs: 0 linked, 0 unlinked'), 'a second run changes nothing');

T::group('Sync peer on a dedicated link: found in the peer\'s configuration backup');
$c = ha_fw('__test_ha_c__', ['lan' => '10.99.2.2']);
$d = ha_fw('__test_ha_d__', ['lan' => '10.99.2.3']);
ha_checkin($c, 'MASTER', [5 => '10.99.2.1'], '172.31.255.2');
ha_checkin($d, 'BACKUP', [5 => '10.99.2.1']);
ha_backup($d, ['lan' => '10.99.2.3', 'opt1' => '172.31.255.2']);
T::eq(['10.99.2.3', '172.31.255.2'], ha_pair_backup_addresses($d), 'interface addresses are read from the real backup file (dhcp skipped)');
$r = health_resolve_ha_pairs();
T::ok($r['linked'] === 2 && ha_peer($c) === $d && ha_peer($d) === $c, 'linked through the pfsync interface address in the backup');

T::group('No sync peer reported: identical CARP virtual IPs within one customer');
$custIds = [];
foreach (['a', 'b'] as $suffix) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__test_ha_cust_' . $suffix . bin2hex(random_bytes(3))]);
    $custIds[] = (int)db()->lastInsertId();
}
[$cust, $otherCust] = $custIds;
$e = ha_fw('__test_ha_e__', ['customer' => $cust]);
$f = ha_fw('__test_ha_f__', ['customer' => $cust]);
ha_checkin($e, 'MASTER', [10 => '203.0.113.10', 11 => '10.99.3.1']);
ha_checkin($f, 'BACKUP', [10 => '203.0.113.10', 11 => '10.99.3.1']);
health_resolve_ha_pairs();
T::ok(ha_peer($e) === $f && ha_peer($f) === $e, 'pair linked on the identical VHID/address set');

T::group('Ambiguous or weak evidence links nothing');
$g = ha_fw('__test_ha_g__');
$h = ha_fw('__test_ha_h__');
$i = ha_fw('__test_ha_i__');
foreach ([$g, $h, $i] as $x) {
    ha_checkin($x, 'MASTER', [1 => '192.168.1.1']);   // the same default VIP at three unrelated sites
}
$r = health_resolve_ha_pairs();
T::ok(ha_peer($g) === null && ha_peer($h) === null && ha_peer($i) === null, 'three firewalls with the same VIP set: none linked');
T::ok((bool)array_filter($r['ambiguous'], fn($m) => str_contains($m, "firewall {$g}:")), 'and the ambiguity is reported');
$j = ha_fw('__test_ha_j__', ['customer' => $cust]);
$k = ha_fw('__test_ha_k__', ['customer' => $otherCust]);
ha_checkin($j, 'MASTER', [7 => '10.99.4.1']);
ha_checkin($k, 'BACKUP', [7 => '10.99.4.1']);
health_resolve_ha_pairs();
T::ok(ha_peer($j) === null && ha_peer($k) === null, 'the same VIPs under different customers: not linked');
$m = ha_fw('__test_ha_m__', ['lan' => '10.99.5.2']);
$n = ha_fw('__test_ha_n__', ['wan' => '10.99.5.9']);
$o = ha_fw('__test_ha_o__', ['lan' => '10.99.5.9']);
ha_checkin($m, 'MASTER', [3 => '10.99.5.1'], '10.99.5.9');
ha_checkin($n, 'BACKUP', [3 => '10.99.5.1']);
ha_checkin($o, 'BACKUP', [3 => '10.99.5.1']);
health_resolve_ha_pairs();
T::ok(ha_peer($m) === null, 'a sync peer address held by two firewalls: not linked');
$p = ha_fw('__test_ha_p__', ['lan' => '10.99.6.2']);
ha_checkin($p, 'MASTER', [4 => '10.99.6.1'], '10.99.1.3');   // claims b, which is already paired with a
health_resolve_ha_pairs();
T::ok(ha_peer($p) === null && ha_peer($b) === $a, 'a firewall that is already in a pair is not taken over');
$q = ha_fw('__test_ha_q__', ['lan' => '10.99.7.3']);
T::ok(ha_peer($q) === null, 'a firewall without CARP is never a candidate');

T::group('Unlinking');
health_ingest_carp($e, []);
health_resolve_ha_pairs();
T::ok(ha_peer($e) === $f && ha_peer($f) === $e, 'one member stops reporting CARP (e.g. during a failover or reboot): the link stays');
health_ingest_carp($f, []);
$r = health_resolve_ha_pairs();
T::ok(ha_peer($e) === null && ha_peer($f) === null && $r['unlinked'] === 2, 'neither reports CARP any more: unlinked');
db()->prepare('DELETE FROM backups WHERE firewall_id = ?')->execute([$d]);
db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$d]);
health_resolve_ha_pairs();
T::eq(null, ha_peer($c), 'the partner was deleted: unlinked');

T::group('Wiring');
$health = (string)file_get_contents(TEST_ROOT . '/inc/firewall_health.php');
T::ok(!str_contains($health, 'function health_resolve_ha_pairs'), 'one resolver (inc/ha_pairs.php), not two');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/cron/fleet_update_dispatch.php'), 'health_resolve_ha_pairs()'), 'the dispatcher calls it before dispatching updates');

exit(T::summary());
