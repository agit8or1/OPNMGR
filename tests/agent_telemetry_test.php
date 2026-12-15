<?php
/**
 * Agent 1.9.3 telemetry for the dashboard (3.111.0, roadmap ui.dashboard_telemetry): CPU utilisation, DNS health and
 * package updates, collected by health_collect.py and stored by health_ingest().
 *
 * The parsers are run on output captured from production OPNsense 26.7.11 firewalls (tests/fixtures/agent/); collect_cpu
 * runs end to end with a stubbed sysctl. Ingestion and the widgets are covered by tests/dashboard_test.php.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_telemetry_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/firewall_health.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$TMP = sys_get_temp_dir() . '/opnmgr-atel-' . getmypid();
@mkdir($TMP, 0700, true);
register_shutdown_function(fn() => exec('rm -rf ' . escapeshellarg($TMP)));
$py = trim((string)shell_exec('command -v python3'));
$collector = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py';
$fx = TEST_ROOT . '/tests/fixtures/agent';
file_put_contents("{$TMP}/h.py", <<<PY
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("hc", sys.argv[1]); hc = importlib.util.module_from_spec(spec); spec.loader.exec_module(hc)
hc.CPU_STATE = sys.argv[2] + "/cpu_state.json"
op = sys.argv[3]
if op == "pkg":
    print(json.dumps(hc.parse_pkg_upgrade(open(sys.argv[4]).read())))
elif op == "drill":
    print(json.dumps(hc.parse_drill(sys.argv[4])))
elif op == "busy":
    print(json.dumps(hc.cpu_busy_percent(json.loads(sys.argv[4]), json.loads(sys.argv[5]))))
elif op == "cpu":
    samples = json.loads(sys.argv[4])
    def fake_run(cmd, timeout=10):
        if cmd[-1] == "kern.cp_time":
            return samples.pop(0) if samples else None
        if cmd[-1] == "hw.ncpu":
            return "4\\n"
        return None
    hc.run = fake_run
    hc.time = None
    print(json.dumps([hc.collect_cpu(), hc.collect_cpu()]))
PY);
$call = fn(string ...$a) => json_decode((string)shell_exec(escapeshellarg($py) . ' -I ' . escapeshellarg("{$TMP}/h.py") . ' ' . escapeshellarg($collector) . ' ' . escapeshellarg($TMP) . ' '
                                                       . implode(' ', array_map('escapeshellarg', $a)) . ' 2>&1'), true);

T::group('Package updates');
T::eq([['name' => 'opnsense', 'from' => '26.7.11', 'to' => '26.7.11p1'], ['name' => 'unbound', 'from' => '1.26.2_1', 'to' => '1.26.3'],
       ['name' => 'vectorscan', 'from' => '5.4.14', 'to' => '5.4.14_1']], $call('pkg', "{$fx}/pkg-upgrade-n.txt"), 'pkg upgrade -n output from a production firewall: three packages');
T::eq([], $call('pkg', "{$fx}/pkg-upgrade-n-current.txt"), 'an up-to-date firewall: no packages');
$src = (string)file_get_contents($collector);
T::ok(str_contains($src, '["pkg", "upgrade", "-n"]') && !str_contains($src, 'pkg_upgrade.json"'), 'pkg itself is asked, not the GUI\'s possibly stale /tmp/pkg_upgrade.json');
T::ok(str_contains($src, 'PKG_INTERVAL = 6 * 3600'), 'at most every six hours');
T::ok(str_contains($src, 'start_new_session=True') && str_contains($src, '"--refresh-packages"') && str_contains($src, 'PKG_LOCK'),
      'the pkg run happens in a detached refresher behind a lock, so it never delays a check-in');

// End to end: no stored list -> the collector reports nothing yet and starts the detached refresher, which runs (a fake)
// pkg; the next collection reports the packages. A second collection while the refresher holds the lock starts no other.
@mkdir("{$TMP}/bin", 0700);
// Only "pkg upgrade" is counted: since agent 1.9.4 the same refresher also runs pkg audit (tests/firewall_vulns_test.php).
file_put_contents("{$TMP}/bin/pkg", "#!/bin/sh\n[ \"\$1\" = upgrade ] || exit 1\necho run >> {$TMP}/pkg.calls\nsleep 1\ncat " . escapeshellarg("{$fx}/pkg-upgrade-n.txt") . "\n");
chmod("{$TMP}/bin/pkg", 0700);
@mkdir("{$TMP}/state", 0700);
$collect = fn() => json_decode((string)shell_exec('OPNMGR_AGENT_STATE_DIR=' . escapeshellarg("{$TMP}/state") . ' PATH=' . escapeshellarg("{$TMP}/bin:/usr/bin:/bin")
    . ' ' . escapeshellarg($py) . ' -I -c ' . escapeshellarg('import importlib.util,json,sys; s=importlib.util.spec_from_file_location("hc",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.collect_packages()))')
    . ' ' . escapeshellarg($collector) . ' 2>&1'), true);
$t0 = microtime(true);
$first = $collect();
$second = $collect();
$fast = microtime(true) - $t0 < 1.5;
for ($i = 0; $i < 40 && !is_file("{$TMP}/state/pkg_updates.json"); $i++) { usleep(100000); }
usleep(300000);
$third = $collect();
T::ok($first === null && $second === null && $fast, 'no list yet: the collector returns at once and reports nothing (it does not wait for pkg)');
T::eq(1, count(file("{$TMP}/pkg.calls") ?: []), 'one refresher ran, although the collector was called twice (the lock)');
T::ok(is_array($third) && count($third['packages']) === 3 && $third['source'] === 'pkg', 'the next collection reports the three packages');
T::ok(!is_file("{$TMP}/state/pkg_refresh.lock"), 'the refresher released its lock');

T::group('DNS health');
T::eq(['NOERROR', 22], $call('drill', ";; ->>HEADER<<- opcode: QUERY, rcode: NOERROR, id: 5518\n;; Query time: 22 msec"), 'drill output from a production firewall');
T::eq(['SERVFAIL', 0], $call('drill', ";; ->>HEADER<<- opcode: QUERY, rcode: SERVFAIL, id: 1\n;; Query time: 0 msec"), 'a failing resolver');
T::eq([null, null], $call('drill', 'Error: error sending query: Could not send or receive, because of network error'), 'no answer at all');
T::ok(str_contains($src, '"@127.0.0.1"'), 'the firewall\'s own resolver is asked');

T::group('CPU utilisation');
T::eq(18.9, $call('busy', '[83929,0,52777,106,6506404]', '[84929,0,53777,206,6515404]'), 'busy share of the ticks between two kern.cp_time samples');
T::eq(null, $call('busy', '[1,0,1,0,10]', '[1,0,1,0,10]'), 'no time passed: no reading');
T::eq(null, $call('busy', '[5,0,5,0,50]', '[1,0,1,0,10]'), 'counters went backwards (reboot): no reading');
// First run: no stored sample, so it takes a one-second sample of its own (two readings); the next run compares
// with the reading stored by the first.
$r = $call('cpu', json_encode(['100 0 100 0 800', '150 0 150 0 900', '160 0 160 0 1080']));
T::eq([['percent' => 50.0, 'cores' => 4], ['percent' => 10.0, 'cores' => 4]], $r, 'first run: a short sample; next run: utilisation since the previous check-in');

T::group('Ingestion bounds');
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, '10.0.0.7', ?, 'online')")->execute(['__atel_' . bin2hex(random_bytes(3)), md5(random_bytes(8))]);
$fid = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->exec("DELETE FROM firewalls WHERE id = {$fid}"));
T::eq(0, health_ingest_cpu($fid, ['percent' => 'lots']), 'a non-numeric CPU value is ignored');
health_ingest_cpu($fid, ['percent' => 250, 'cores' => 99999]);
$row = db()->query("SELECT cpu_percent, cpu_cores FROM firewalls WHERE id = {$fid}")->fetch(PDO::FETCH_ASSOC);
T::ok((float)$row['cpu_percent'] === 100.0 && (int)$row['cpu_cores'] === 4096, 'values are clamped (percent 0-100, cores up to 4096)');
health_ingest_dns($fid, ['ok' => false, 'checks' => []]);
$since1 = db()->query("SELECT failing_since FROM firewall_dns_health WHERE firewall_id = {$fid}")->fetchColumn();
db()->exec("UPDATE firewall_dns_health SET failing_since = NOW() - INTERVAL 1 HOUR WHERE firewall_id = {$fid}");
health_ingest_dns($fid, ['ok' => false, 'checks' => []]);
$since2 = db()->query("SELECT TIMESTAMPDIFF(MINUTE, failing_since, NOW()) FROM firewall_dns_health WHERE firewall_id = {$fid}")->fetchColumn();
health_ingest_dns($fid, ['ok' => true, 'ms' => 9, 'checks' => []]);
$cleared = db()->query("SELECT failing_since FROM firewall_dns_health WHERE firewall_id = {$fid}")->fetchColumn();
T::ok($since1 !== null && (int)$since2 >= 59 && $cleared === null, 'failing_since starts at the first failure, is kept while it fails, and clears on recovery');
T::eq(2, health_ingest_packages($fid, ['packages' => [['name' => 'a', 'from' => '1', 'to' => '2'], ['name' => 'b', 'from' => '1', 'to' => '2'], ['name' => '$(id)', 'from' => '1', 'to' => '2']]]), 'malformed package names are dropped');
T::eq(0, health_ingest_packages($fid, ['packages' => []]), 'an empty list replaces the previous one');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_package_updates WHERE firewall_id = {$fid}")->fetchColumn(), 'so a firewall that updated shows none');

exit(T::summary());
