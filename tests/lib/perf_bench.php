<?php
/**
 * Request benchmark against a seeded fleet (docs/PERFORMANCE.md).
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_perf
 *   DB_NAME=opnsense_fw_test_perf php tests/lib/seed_perf_fleet.php --firewalls=1000 --customers=100 --hours=24
 *   DB_NAME=opnsense_fw_test_perf php tests/lib/perf_bench.php [--only=regex] [--repeat=3] [--sql] [--json=out.json]
 *
 * Every target runs through tests/runner.php with profiling (OPNMGR_TEST_PROFILE_FILE): SQL statements sent on the
 * request's connection, wall time (median of --repeat runs after one warm-up), peak memory and response size.
 * --sql also records each statement's text and lists the ones a request sent five or more times (per-row queries).
 * Pages run as the seeded admin and as a technician scoped to three customers ("tech").
 *
 * Background jobs run once per repeat like cron would (they change the state the next request sees, e.g. incidents);
 * jobs that would contact firewalls or third parties are not run. See docs/PERFORMANCE.md.
 */
require_once dirname(__DIR__) . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';

$opt = getopt('', ['only::', 'repeat::', 'sql', 'json::']);
$only = $opt['only'] ?? null;
$repeat = max(1, (int)($opt['repeat'] ?? 3));
$withSql = isset($opt['sql']);

$users = db()->query("SELECT username, id FROM users WHERE username IN ('perf-admin', 'perf-tech')")->fetchAll(PDO::FETCH_KEY_PAIR);
if (count($users) !== 2) {
    fwrite(STDERR, "No seeded fleet: run tests/lib/seed_perf_fleet.php first.\n");
    exit(2);
}
$fleet = (int)db()->query("SELECT COUNT(*) FROM firewalls")->fetchColumn();
$sess = fn(string $role, int $id) => ['user_id' => $id, 'username' => "perf-{$role}", 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
    'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('p', 64)];
$admin = $sess('admin', (int)$users['perf-admin']);
$tech = $sess('technician', (int)$users['perf-tech']);
$fwId = (int)db()->query("SELECT MIN(id) FROM firewalls WHERE hostname LIKE 'perf-fw-%'")->fetchColumn();

/** Run one request with profiling. */
function bench_call(string $script, array $o, bool $sql): array
{
    $f = tempnam(sys_get_temp_dir(), 'opnmgr-bench');
    putenv('OPNMGR_TEST_PROFILE_FILE=' . $f);
    putenv('OPNMGR_TEST_PROFILE_SQL=' . ($sql ? '1' : '0'));
    $r = call_endpoint($script, $o);
    putenv('OPNMGR_TEST_PROFILE_FILE');
    putenv('OPNMGR_TEST_PROFILE_SQL');
    $p = json_decode((string)@file_get_contents($f), true) ?: ['statements' => -1, 'ms' => 0, 'peak_mb' => 0];
    @unlink($f);
    return [$r, $p];
}

// --- Targets ----------------------------------------------------------------------------------------------------
$targets = [];
$page = function (string $label, string $script, array $get = []) use (&$targets, $admin, $tech) {
    $targets["{$label} (admin)"] = [$script, ['method' => 'GET', 'get' => $get, 'session' => $admin]];
    $targets["{$label} (tech)"] = [$script, ['method' => 'GET', 'get' => $get, 'session' => $tech]];
};
$page('dashboard.php', 'dashboard.php');
$page('firewalls.php', 'firewalls.php');
$page('firewall_details.php', 'firewall_details.php', ['id' => $fwId]);
$page('security_center.php', 'security_center.php');
$page('security_exposure.php', 'security_exposure.php');
$page('incidents.php', 'incidents.php');
$page('alert_history.php', 'alert_history.php');
$page('vpn_topology.php', 'vpn_topology.php');
$page('health_monitor.php', 'health_monitor.php');
$page('firewall_health.php', 'firewall_health.php');
$page('fleet_updates.php', 'fleet_updates.php');
$page('bulk_operations.php', 'bulk_operations.php');
$page('sites.php', 'sites.php');
$page('customers.php', 'customers.php');
$page('audit_log.php', 'audit_log.php');
$page('logs.php', 'logs.php');

require_once TEST_ROOT . '/inc/dashboard/registry.php';
$widgets = array_slice(array_map(fn($t) => ['id' => $t, 'type' => $t, 'config' => [], 'params' => []],
    array_keys(array_filter(dashboard_widget_registry(), fn($w) => $w['available']))), 0, DASHBOARD_MAX_WIDGETS);
foreach (['admin' => $admin, 'tech' => $tech] as $who => $s) {
    $targets["api/dashboard_data.php 40 widgets ({$who})"] = ['api/dashboard_data.php', ['session' => $s,
        'body' => ['csrf' => str_repeat('p', 64), 'widgets' => $widgets, 'filters' => [], 'kpis' => true], 'headers' => ['Content-Type' => 'application/json']]];
}

// Public API: a read token for each user (removed again at the end), the API switched on for the run.
require_once TEST_ROOT . '/inc/public_api.php';
$savedApi = db()->query("SELECT name, value FROM settings WHERE name IN ('public_api_enabled', 'api_rate_limit_per_minute')")->fetchAll(PDO::FETCH_KEY_PAIR);
foreach (['public_api_enabled' => '1', 'api_rate_limit_per_minute' => '10000'] as $k => $v) {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
$tokens = [];
foreach (['admin' => $admin, 'tech' => $tech] as $who => $s) {
    $t = papi_token_create($s['user_id'], 'perf bench', 1);
    $tokens[$who] = $t;
    foreach (['/firewalls' => ['limit' => '200'], '/alerts' => ['limit' => '200'], "/firewalls/{$fwId}/health" => [], "/firewalls/{$fwId}/vulnerabilities" => []] as $route => $q) {
        $get = ['route' => $route] + $q;
        $targets["api/v1 {$route}" . ($q ? '?limit=200' : '') . " ({$who})"] = ['api/v1/index.php', ['method' => 'GET', 'get' => $get,
            'headers' => ['Authorization' => 'Bearer ' . ($t['token'] ?? '')], 'remote_addr' => '192.0.2.50',
            'server' => ['REQUEST_URI' => '/api/v1/?' . http_build_query($get), 'SCRIPT_NAME' => '/api/v1/index.php']]];
    }
}

// Agent check-in with a full agent 1.9.x payload (health telemetry included; no routes, which are sent every 10 minutes).
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
$ck = db()->query("SELECT id, hardware_id FROM firewalls WHERE hostname LIKE 'perf-fw-%' ORDER BY id LIMIT 1 OFFSET 1")->fetch();
db()->prepare('UPDATE firewalls SET agent_api_key = ?, agent_api_secret = ?, api_key_confirmed = 1, api_key_issued_at = NOW(), agent_signing_supported = 1 WHERE id = ?')
    ->execute([opnmgr_encrypt($key), opnmgr_encrypt($sec), $ck['id']]);
$services = [];
foreach (['configd', 'cron', 'dhcpd', 'dpinger', 'ntpd', 'openssh', 'pf', 'syslog-ng', 'unbound', 'wireguard', 'strongswan', 'openvpn', 'suricata',
          'monit', 'lighttpd', 'radvd', 'kea', 'haproxy', 'zabbix_agentd', 'crowdsec'] as $n) {
    $services[] = ['name' => $n, 'description' => 'service', 'running' => true, 'enabled' => true];
}
$payloadFor = function () use ($ck, $services) {
    return json_encode([
        'firewall_id' => (int)$ck['id'], 'hardware_id' => $ck['hardware_id'], 'agent_version' => '1.9.3', 'agent_type' => 'primary',
        'wan_ip' => '198.18.0.2', 'lan_ip' => '10.0.1.1', 'ipv6_address' => '2001:db8:1::1', 'opnsense_version' => '26.7.11', 'uptime' => '3 days',
        'reboot_required' => 0, 'wan_netmask' => '24', 'wan_gateway' => '203.0.113.1', 'wan_dns_primary' => '192.0.2.53', 'lan_netmask' => '24',
        'lan_network' => '10.0.1.0/24', 'wan_interfaces' => 'igc0', 'wan_groups' => '',
        'wan_interface_stats' => json_encode([['interface' => 'igc0', 'status' => 'up', 'ip_address' => '198.18.0.2', 'netmask' => '24', 'gateway' => '203.0.113.1',
            'media' => '1000baseT', 'rx_packets' => 1000, 'rx_bytes' => 100000, 'tx_packets' => 900, 'tx_bytes' => 90000]]),
        'system_stats' => ['cpu_load_1min' => 0.3, 'cpu_load_5min' => 0.2, 'cpu_load_15min' => 0.1, 'memory_percent' => 37, 'memory_total_mb' => 8192,
            'memory_used_mb' => 3000, 'disk_percent' => 25, 'disk_total_gb' => 120, 'disk_used_gb' => 30],
        'traffic_stats' => ['interface' => 'igc0', 'bytes_in' => 123456789, 'bytes_out' => 23456789, 'packets_in' => 100000, 'packets_out' => 90000],
        'latency_stats' => ['average_latency' => 12.5],
        'platform' => ['family' => 'opnsense', 'edition' => 'community', 'os_version' => '26.7.11', 'base_version' => '14.3', 'packages' => ['os-opnmanager-agent']],
        'health' => [
            'gateways' => [['name' => 'WAN_DHCP', 'interface' => 'igc0', 'address' => '203.0.113.1', 'monitor' => '192.0.2.1', 'status' => 'online', 'delay' => 5.2, 'loss' => 0, 'stddev' => 1.1, 'is_default' => true],
                           ['name' => 'WAN2_GW', 'interface' => 'igc2', 'address' => '203.0.113.2', 'monitor' => '192.0.2.2', 'status' => 'online', 'delay' => 9.1, 'loss' => 0, 'stddev' => 1.4]],
            'vpn' => [['type' => 'wireguard', 'name' => 'wg0:example.net_DC', 'peer' => 'peer-0', 'endpoint' => '198.51.100.1:51820', 'status' => 'up', 'latest_handshake' => time() - 30, 'rx_bytes' => 1000, 'tx_bytes' => 2000],
                      ['type' => 'ipsec', 'name' => 'con1', 'peer' => 'peer-1', 'endpoint' => '198.51.100.2', 'status' => 'up'],
                      ['type' => 'openvpn', 'name' => 'ovpns1', 'peer' => 'peer-2', 'endpoint' => '198.51.100.3', 'status' => 'up']],
            'services' => $services,
            'certificates' => [['refid' => 'perf0', 'name' => 'Web GUI', 'issuer' => 'CN=perf-ca.example.net', 'subject' => 'CN=fw.example.net', 'type' => 'server',
                                'not_before' => '2026-01-01 00:00:00', 'not_after' => '2027-06-01 00:00:00', 'in_use' => 'webgui'],
                               ['refid' => 'perf1', 'name' => 'OpenVPN server', 'not_after' => '2027-09-01 00:00:00', 'in_use' => 'openvpn'],
                               ['refid' => 'perf2', 'name' => 'IPsec', 'not_after' => '2027-03-01 00:00:00', 'in_use' => 'ipsec'],
                               ['refid' => 'perf3', 'name' => 'Old cert', 'not_after' => '2027-01-20 00:00:00']],
            'cpu' => ['percent' => 12.5, 'cores' => 4],
            'dns' => ['ok' => true, 'ms' => 12, 'checks' => [['name' => 'example.net', 'rcode' => 'NOERROR', 'ms' => 12, 'ok' => true]]],
            'packages' => ['checked_at' => time() - 3600, 'packages' => [['name' => 'opnsense', 'from' => '26.7.11', 'to' => '26.7.11p1'], ['name' => 'unbound', 'from' => '1.26.2', 'to' => '1.26.3']]],
        ],
    ]);
};
$targets['agent_checkin.php full payload'] = ['agent_checkin.php', function () use ($payloadFor, $key, $sec) {
    $body = $payloadFor();
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    return ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $sec)]];
}];

// Background jobs that only touch the database (the ones that contact firewalls or third parties are left out).
foreach (['cron/evaluate_alerts.php', 'cron/vpn_topology_refresh.php', 'cron/exposure_assess.php', 'scripts/monitor_agent_health.php', 'cron/emergency_reconcile.php', 'cron/policy_reconcile.php',
          'cron/fleet_update_dispatch.php', 'cron/policy_compliance.php',
          'cron/prune_telemetry.php'] as $job) {   // prune_telemetry without --apply: it only counts what is past retention
    $targets[$job] = [$job, ['method' => 'GET', 'server' => ['argv' => [$job], 'argc' => 1]]];
}

// The whole-fleet VPN topology (matching is pairwise over every endpoint), last because it is the slowest.
foreach (['admin' => $admin, 'tech' => $tech] as $who => $s) {
    $targets["api/vpn_topology.php ({$who})"] = ['api/vpn_topology.php', ['method' => 'GET', 'session' => $s]];
}

// --- Run --------------------------------------------------------------------------------------------------------
$restoreAuth = test_set_agent_auth_mode('require_signed');
$out = ['fleet' => $fleet, 'php' => PHP_VERSION, 'db' => (string)db()->query('SELECT VERSION()')->fetchColumn(), 'results' => []];
printf("Fleet: %d firewalls. %d run(s) per target after one warm-up; ms is the median.\n\n", $fleet, $repeat);
printf("%-52s %6s %5s %9s %7s %8s\n", 'target', 'status', 'stmts', 'ms', 'MB', 'KB');
foreach ($targets as $label => [$script, $o]) {
    if ($only !== null && !preg_match('~' . str_replace('~', '\~', $only) . '~', $label)) {
        continue;
    }
    $mk = fn() => is_callable($o) ? $o() : $o;
    bench_call($script, $mk(), false); // warm-up: request-independent caches, opcache-free CLI either way
    $ms = [];
    $p = $r = null;
    for ($i = 0; $i < $repeat; $i++) {
        [$r, $p] = bench_call($script, $mk(), false);
        $ms[] = $p['ms'];
    }
    sort($ms);
    $row = ['status' => $r['status'], 'statements' => $p['statements'], 'ms' => round($ms[intdiv(count($ms), 2)], 1), 'peak_mb' => round($p['peak_mb'], 1),
            'kb' => round(strlen($r['body']) / 1024, 1)];
    printf("%-52s %6d %5d %9.1f %7.1f %8.1f\n", $label, $row['status'], $row['statements'], $row['ms'], $row['peak_mb'], $row['kb']);
    if ($withSql) {
        [, $ps] = bench_call($script, $mk(), true);
        $norm = array_map(fn($s) => preg_replace(['/\s+/', "/'[^']*'/", '/\b\d+\b/'], [' ', "'?'", 'N'], trim($s)), $ps['sql'] ?? []);
        $counts = array_count_values($norm);
        arsort($counts);
        $row['repeated'] = array_filter($counts, fn($n) => $n >= 5);
        foreach ($row['repeated'] as $s => $n) {
            printf("      x%-4d %s\n", $n, substr($s, 0, 150));
        }
    }
    $out['results'][$label] = $row;
}
$restoreAuth();

// Clean up: tokens, settings.
foreach ($tokens as $t) {
    if (!empty($t['id'])) { db()->prepare('DELETE FROM api_tokens WHERE id = ?')->execute([$t['id']]); }
}
db()->exec("DELETE FROM settings WHERE name IN ('public_api_enabled', 'api_rate_limit_per_minute')");
foreach ($savedApi as $k => $v) {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
}
if (!empty($opt['json'])) {
    file_put_contents($opt['json'], json_encode($out, JSON_PRETTY_PRINT));
}
