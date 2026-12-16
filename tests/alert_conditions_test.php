<?php
/**
 * cron/evaluate_alerts.php's health conditions, run for real as a dry run against one fixture firewall per case:
 * a degraded and a down gateway, a down VPN tunnel, an unsettled CARP pair member, a stopped service, an expired and
 * an expiring certificate (and an unused one that must stay silent), sustained memory/disk/CPU pressure, a slow speed
 * test and sustained latency (both opt-in thresholds), and a healthy firewall that must raise nothing.
 *
 * --dry-run evaluates every condition and prints what it would raise without writing incidents or sending anything,
 * so the suite can run on a database other suites share: it only reads the lines for its own firewalls. Each fixture
 * firewall gets an explicit per-firewall policy, so a global mute (the installation default) does not hide the
 * evaluation. Samples are minutes old, well inside the evaluation windows.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/alert_conditions_test.php
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/alert_policy.php';

/** A firewall that checked in a minute ago with alerting on. */
function alcond_firewall(string $label, array $cols = []): int
{
    $fw = api_fx_firewall($label, null, $cols + ['alerts_enabled' => 1, 'last_checkin' => date('Y-m-d H:i:s', time() - 60)]);
    foreach (['firewall_gateways', 'firewall_vpn_tunnels', 'firewall_services', 'firewall_certificates', 'firewall_system_stats',
              'firewall_latency', 'firewall_speedtest', 'alert_policies'] as $t) {
        api_fx_on_cleanup("DELETE FROM {$t} WHERE firewall_id = ?", [$fw['id']]);
    }
    return $fw['id'];
}

function alcond_insert(string $table, array $cols): void
{
    $names = implode(', ', array_map(fn($c) => "`{$c}`", array_keys($cols)));
    db()->prepare("INSERT INTO {$table} ({$names}) VALUES (" . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
}

/** Allow (and optionally set the threshold of) the given alert types for one firewall. */
function alcond_allow(int $fwId, array $types, array $thresholds = []): void
{
    foreach ($types as $t) {
        alert_policy_set($t, $fwId, null, true, $thresholds[$t] ?? null, 'alert_conditions_test');
    }
}

/** RAISE lines of a dry run for one firewall: [type => title]. */
function alcond_raised(string $out, int $fwId): array
{
    $r = [];
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/RAISE\s+(\S+)\s+fw=' . $fwId . ' (.*)$/', $line, $m)) {
            $r[$m[1]][] = trim($m[2]);
        }
    }
    return $r;
}

$ago = fn(int $minutes) => date('Y-m-d H:i:s', time() - $minutes * 60);
$all = ['gateway.down', 'gateway.degraded', 'vpn.down', 'carp.fault', 'service.stopped', 'cert.expiring', 'cert.expired',
        'memory.high', 'disk.high', 'cpu.high', 'speedtest.slow', 'latency.high', 'firewall.offline'];

// A sick firewall: every condition true.
$sick = alcond_firewall('sick', ['carp_enabled' => 1, 'carp_state' => 'INIT']);
alcond_allow($sick, $all, ['speedtest.slow' => '500', 'latency.high' => '100']);
alcond_insert('firewall_gateways', ['firewall_id' => $sick, 'name' => 'WAN_SLOW', 'status' => 'online', 'latency_ms' => 900, 'loss_percent' => 0,
                                    'address' => '198.51.100.1', 'interface' => 'igc0']);
alcond_insert('firewall_gateways', ['firewall_id' => $sick, 'name' => 'WAN_DEAD', 'status' => 'down', 'loss_percent' => 100]);
alcond_insert('firewall_gateways', ['firewall_id' => $sick, 'name' => 'WAN_OK', 'status' => 'online', 'latency_ms' => 5, 'loss_percent' => 0]);
alcond_insert('firewall_vpn_tunnels', ['firewall_id' => $sick, 'vpn_type' => 'ipsec', 'name' => 'to-hq', 'status' => 'down', 'enabled' => 1,
                                       'peer' => '203.0.113.7']);
alcond_insert('firewall_vpn_tunnels', ['firewall_id' => $sick, 'vpn_type' => 'wireguard', 'name' => 'phone', 'status' => 'idle', 'enabled' => 1]);
alcond_insert('firewall_services', ['firewall_id' => $sick, 'name' => 'unbound', 'description' => 'DNS Resolver', 'running' => 0, 'enabled' => 1]);
alcond_insert('firewall_services', ['firewall_id' => $sick, 'name' => 'ntpd', 'running' => 1, 'enabled' => 1]);
alcond_insert('firewall_certificates', ['firewall_id' => $sick, 'refid' => 'gui1', 'name' => 'Web GUI', 'cert_type' => 'certificate', 'in_use' => 'yes',
                                        'days_remaining' => -3, 'issuer' => 'Example CA', 'not_after' => $ago(3 * 1440)]);
alcond_insert('firewall_certificates', ['firewall_id' => $sick, 'refid' => 'vpn1', 'name' => 'VPN server', 'cert_type' => 'certificate', 'in_use' => 'yes',
                                        'days_remaining' => 5, 'issuer' => 'Example CA', 'not_after' => date('Y-m-d H:i:s', time() + 5 * 86400)]);
alcond_insert('firewall_certificates', ['firewall_id' => $sick, 'refid' => 'old1', 'name' => 'Leftover', 'cert_type' => 'certificate', 'in_use' => 'no',
                                        'days_remaining' => -100]);
foreach ([3, 6, 9] as $m) {
    alcond_insert('firewall_system_stats', ['firewall_id' => $sick, 'cpu_load_1min' => 95, 'cpu_load_5min' => 95, 'cpu_load_15min' => 95,
        'memory_percent' => 96, 'memory_total_mb' => 4096, 'memory_used_mb' => 3932, 'disk_percent' => 97, 'disk_total_gb' => 20, 'disk_used_gb' => 19,
        'recorded_at' => $ago($m)]);
    alcond_insert('firewall_latency', ['firewall_id' => $sick, 'latency_ms' => 150 + $m, 'measured_at' => $ago($m)]);
}
alcond_insert('firewall_speedtest', ['firewall_id' => $sick, 'download_mbps' => 42, 'upload_mbps' => 8, 'test_date' => $ago(60)]);

// A healthy firewall with the same policies: nothing may be raised.
$well = alcond_firewall('well', ['carp_enabled' => 1, 'carp_state' => 'MASTER']);
alcond_allow($well, $all, ['speedtest.slow' => '500', 'latency.high' => '100']);
alcond_insert('firewall_gateways', ['firewall_id' => $well, 'name' => 'WAN', 'status' => 'online', 'latency_ms' => 4, 'loss_percent' => 0]);
alcond_insert('firewall_vpn_tunnels', ['firewall_id' => $well, 'vpn_type' => 'openvpn', 'name' => 'rw', 'status' => 'up', 'enabled' => 1]);
alcond_insert('firewall_services', ['firewall_id' => $well, 'name' => 'unbound', 'running' => 1, 'enabled' => 1]);
alcond_insert('firewall_certificates', ['firewall_id' => $well, 'refid' => 'gui1', 'name' => 'Web GUI', 'cert_type' => 'certificate', 'in_use' => 'yes',
                                        'days_remaining' => 80]);
foreach ([3, 6, 9] as $m) {
    alcond_insert('firewall_system_stats', ['firewall_id' => $well, 'cpu_load_1min' => 0.3, 'cpu_load_5min' => 0.3, 'cpu_load_15min' => 0.3,
        'memory_percent' => 30, 'memory_total_mb' => 4096, 'memory_used_mb' => 1200, 'disk_percent' => 20, 'disk_total_gb' => 20, 'disk_used_gb' => 4,
        'recorded_at' => $ago($m)]);
    alcond_insert('firewall_latency', ['firewall_id' => $well, 'latency_ms' => 9, 'measured_at' => $ago($m)]);
}
alcond_insert('firewall_speedtest', ['firewall_id' => $well, 'download_mbps' => 940, 'upload_mbps' => 900, 'test_date' => $ago(60)]);

// A firewall with alerting switched off and one that has gone silent: health from them is not evaluated.
$off = alcond_firewall('off', ['alerts_enabled' => 0, 'carp_enabled' => 1, 'carp_state' => 'INIT']);
$silent = alcond_firewall('silent', ['last_checkin' => $ago(180), 'offline_alert_threshold' => 600]);
alcond_allow($silent, $all);
alcond_insert('firewall_gateways', ['firewall_id' => $silent, 'name' => 'WAN', 'status' => 'down']);
// No speed test at all: the opt-in check has nothing to say.
$untested = alcond_firewall('untested');
alcond_allow($untested, ['speedtest.slow'], ['speedtest.slow' => '500']);

$o = [];
$rc = 0;
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $o, $rc);
$out = implode("\n", $o);

// ---------------------------------------------------------------------------------------------------------------
T::group('Dry run');
T::eq(0, $rc, 'the evaluator exits cleanly');
T::ok(str_contains($out, 'Alert evaluation starting [dry run]'), 'it ran as a dry run');

T::group('A firewall with every condition true');
$r = alcond_raised($out, $sick);
T::ok(isset($r['gateway.degraded']) && str_contains($r['gateway.degraded'][0], 'Gateway WAN_SLOW is degraded'), 'high latency: gateway degraded');
T::ok(isset($r['gateway.down']) && str_contains($r['gateway.down'][0], 'Gateway WAN_DEAD is down'), 'status down: gateway down');
T::ok(!str_contains(implode(' ', array_merge($r['gateway.degraded'] ?? [], $r['gateway.down'] ?? [])), 'WAN_OK'), 'the healthy gateway raises nothing');
T::ok(count($r['vpn.down'] ?? []) === 1 && str_contains($r['vpn.down'][0], 'Ipsec tunnel to-hq is down'), 'a down tunnel raises vpn.down; an idle WireGuard peer does not');
T::ok(isset($r['carp.fault']) && str_contains($r['carp.fault'][0], 'is not settled'), 'CARP in INIT: carp.fault');
T::ok(count($r['service.stopped'] ?? []) === 1 && str_contains($r['service.stopped'][0], 'Service unbound is stopped'), 'a stopped service; a running one is quiet');
T::ok(isset($r['cert.expired']) && str_contains($r['cert.expired'][0], 'Certificate Web GUI') && str_contains($r['cert.expired'][0], 'expired 3 days ago'), 'an expired certificate in use');
T::ok(isset($r['cert.expiring']) && str_contains($r['cert.expiring'][0], 'VPN server') && str_contains($r['cert.expiring'][0], 'expires in 5 days'), 'an expiring certificate in use');
T::ok(!str_contains(implode(' ', array_merge($r['cert.expired'] ?? [], $r['cert.expiring'] ?? [])), 'Leftover'), 'an unused certificate stays silent');
T::ok(isset($r['memory.high']) && str_contains($r['memory.high'][0], 'Memory on') && str_contains($r['memory.high'][0], 'averaged 96%'), 'sustained memory pressure');
T::ok(isset($r['disk.high']) && str_contains($r['disk.high'][0], 'averaged 97%'), 'sustained disk pressure');
T::ok(isset($r['cpu.high']) && str_contains($r['cpu.high'][0], 'averaged 95.00'), 'sustained CPU load');
T::ok(isset($r['speedtest.slow']) && str_contains($r['speedtest.slow'][0], 'measured 42 Mbit/s down, below 500'), 'a slow speed test under an opt-in threshold');
T::ok(isset($r['latency.high']) && str_contains($r['latency.high'][0], 'above 100'), 'sustained latency above an opt-in threshold');
T::ok(!isset($r['firewall.offline']), 'it is checking in: not offline');

T::group('Firewalls that must raise nothing (or only offline)');
T::eq([], alcond_raised($out, $well), 'a healthy firewall raises nothing');
T::eq([], alcond_raised($out, $off), 'alerting switched off: nothing');
$rs = alcond_raised($out, $silent);
T::eq(['firewall.offline'], array_keys($rs), 'a silent firewall raises offline only; its stale gateway is not evaluated');
T::ok(str_contains($rs['firewall.offline'][0] ?? '', 'has not checked in for 180 minutes'), 'with how long it has been silent');
T::eq([], alcond_raised($out, $untested), 'no speed test in the last week: no slow-circuit alert');

T::group('Global policy still applies');
alert_policy_set('memory.high', $sick, null, false, null, 'alert_conditions_test');
$o2 = [];
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $o2);
$out2 = implode("\n", $o2);
T::ok(!isset(alcond_raised($out2, $sick)['memory.high']) && preg_match('/MUTED\s+memory\.high\s+fw=' . $sick . '\b/', $out2) === 1,
    'a condition muted for the firewall is reported as muted, not raised');
T::ok(isset(alcond_raised($out2, $sick)['disk.high']), 'other conditions are unaffected');

exit(T::summary());
