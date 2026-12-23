<?php
/**
 * Agent 1.9.8: a lighter check-in on the firewall (roadmap agent.checkin_efficiency), and the manager keeping the last
 * known value of anything a check-in does not carry.
 *
 * The agent groups run the shipped agent.sh and health_collect.py, unmodified except for their fixed paths, on Linux
 * against stubbed FreeBSD tools (tests/lib/agent_harness.php): every command the check-in starts is a stub or a
 * logging wrapper, so the counts below are exact. No firewall is involved; this is not a validation on OPNsense.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_checkin_efficiency_test.php
 *
 * OPNMGR_EFF_AGENT_SRC=<directory with agent.sh and health_collect.py> runs the agent groups against another copy of
 * the scripts (1.9.7 fails the cost, cadence and latency checks: 243 commands and 12 Python interpreters per check-in).
 */
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/agent_harness.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_update_info.php';
require_once TEST_ROOT . '/inc/alert_policy.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

const EFF_MAX_COMMANDS = 40;   // 1.9.8: 30 per steady check-in in this fixture; 1.9.7: 243
const EFF_MAX_PYTHON = 5;      // 1.9.8: health_collect, signing, response parse + configctl twice; 1.9.7: 12

$SRC = getenv('OPNMGR_EFF_AGENT_SRC') ?: TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent';
$TMP = sys_get_temp_dir() . '/opnmgr-eff-' . getmypid();
@mkdir($TMP, 0700, true);
register_shutdown_function(fn() => exec('rm -rf ' . escapeshellarg($TMP)));
$touch = trim((string)shell_exec('command -v touch'));
$run = function (string $name, array $opt) use ($SRC, $TMP) {
    return ah_run(ah_prepare($SRC, "$TMP/$name", $opt), 120);
};
$count = fn(array $checkin, string $tool, string $firstArg = '') => count(array_filter($checkin['lines'],
    fn($l) => $firstArg === '' ? strtok($l, ' ') === $tool : $l === "$tool $firstArg"));

// --- 1. Cost of a check-in --------------------------------------------------------------------------------------
T::group('Cost of a check-in (stubbed FreeBSD tools, counted)');
$base = $run('base', ['checkins' => 3, 'updates' => '26.7.12']);
T::ok(!$base['timed_out'] && count($base['checkins']) === 3 && count($base['payloads']) === 3, 'three check-ins ran and posted ('
      . count($base['payloads']) . ' payloads)' . ($base['stderr'] !== '' ? ' stderr: ' . substr($base['stderr'], 0, 200) : ''));
$steady = $base['checkins'][1] ?? ['total' => PHP_INT_MAX, 'python' => PHP_INT_MAX, 'by' => [], 'lines' => []];
$third = $base['checkins'][2] ?? $steady;
printf("  steady check-in: %d commands, %d Python interpreters (%s)\n", $steady['total'], $steady['python'],
       implode(', ', array_map(fn($k, $v) => "$k $v", array_keys($steady['by']), $steady['by'])));
T::ok($steady['total'] <= EFF_MAX_COMMANDS, "a steady check-in starts at most " . EFF_MAX_COMMANDS . " commands ({$steady['total']}; 1.9.7: 243)");
T::ok($steady['python'] <= EFF_MAX_PYTHON, "at most " . EFF_MAX_PYTHON . " Python interpreters, configctl included ({$steady['python']}; 1.9.7: 12)");
T::ok(($steady['by']['ifconfig'] ?? 0) <= 2 && ($steady['by']['netstat'] ?? 0) <= 4 && ($steady['by']['sysctl'] ?? 0) <= 2,
      'one ifconfig / netstat snapshot shared by the collectors (ifconfig ' . ($steady['by']['ifconfig'] ?? 0) . ', netstat '
      . ($steady['by']['netstat'] ?? 0) . ', sysctl ' . ($steady['by']['sysctl'] ?? 0) . '; 1.9.7: 9, 11, 8)');
T::eq(0, ($steady['by']['openssl'] ?? 0) + ($third['by']['openssl'] ?? 0), 'certificates are not re-parsed while config.xml is unchanged (no openssl)');
T::eq(0, array_sum(array_map(fn($t) => $steady['by'][$t] ?? 0, ['hostname', 'opnsense-version', 'freebsd-version', 'pkg', 'grep', 'sed', 'head', 'cat'])),
      'nothing cached is read again: host name, versions, packages, config.xml (no hostname, opnsense-version, freebsd-version, pkg, grep, sed, head, cat)');
T::eq($steady['total'], $third['total'], 'the count is stable from one check-in to the next');
T::ok(str_contains($base['agent_log'], 'Check-in successful') && substr_count($base['agent_log'], 'Check-in successful') === 3,
      'each check-in still logs "Check-in successful" (the watchdog judges the agent by it)');

T::group('Cadence of the update check and the latency probe');
$updateRuns = array_map(fn($c) => $count($c, 'opnsense-update'), $base['checkins']);
T::eq([1, 0, 0], $updateRuns, 'opnsense-update -c runs on the first check-in only, then not again within the hour');
T::eq(0, array_sum(array_map(fn($c) => $count($c, 'pkg', 'upgrade'), $base['checkins'])), 'agent.sh never runs pkg upgrade -n (health_collect.py refreshes it in the background)');
$pl = array_map(fn($p) => json_decode($p, true), $base['payloads']);
T::ok(($pl[0]['updates_available'] ?? null) === 1 && ($pl[2]['updates_available'] ?? null) === 1 && ($pl[2]['available_version'] ?? null) === '26.7.12',
      'every check-in still reports the update (from the cached check): updates_available 1, available_version 26.7.12');
T::ok(is_int($pl[2]['updates_checked_at'] ?? null) && $pl[2]['updates_checked_at'] === $pl[0]['updates_checked_at'] && abs(time() - $pl[0]['updates_checked_at']) < 120,
      'with the time of the check it comes from (updates_checked_at, unchanged across the cached check-ins)');
T::eq(['manager.example.net', 'manager.example.net', 'manager.example.net'], $base['pings'], 'one ping per check-in, to the manager only (1.9.7: also 8.8.8.8 and 1.1.1.1, nine pings)');
T::ok(($pl[1]['latency_stats']['average_latency'] ?? null) == 12.345 && !isset($pl[1]['latency_stats']['target1']), 'average_latency is the manager round trip; unmeasured targets are not sent');

$fb = $run('fallback', ['checkins' => 2, 'ping_fail' => ['manager.example.net']]);
$fbPl = json_decode($fb['payloads'][1] ?? '', true);
sort($fb['pings']);
T::eq(['1.1.1.1', '1.1.1.1', '8.8.8.8', '8.8.8.8', 'manager.example.net', 'manager.example.net'], $fb['pings'], 'when the manager does not answer ICMP, 8.8.8.8 and 1.1.1.1 are the fallback, as before');
T::ok(($fbPl['latency_stats']['average_latency'] ?? null) == 12.34 && ($fbPl['latency_stats']['latency1'] ?? null) == 12.345,
      'and their average is reported, truncated to two decimals like bc scale=2 (12.34)');

T::group('Cached values follow their sources');
// After check-in 1: OPNsense was updated and config.xml was saved. As pkg does it, the new version file carries the
// package's BUILD time, older than the agent's stamp (1.9.8 compared mtimes and kept the old version up to an hour, seen
// on a real firewall 2026-12-22). After check-in 2: the manager requests a firmware update (response to POST 2), which
// drops the cached update check.
$future = time() + 5;
$past = time() - 5 * 86400;
$chg = $run('change', ['checkins' => 4, 'updates' => '26.7.12',
    'hooks' => [1 => "echo 26.7.12 > opnsense_version; echo '{\"product_version\":\"26.7.12\"}' > version_core; $touch -d @$past version_core; $touch -d @$future config.xml"],
    'responses' => [3 => '{"success":true,"opnsense_update_requested":true,"opnsense_update_command":"true"}']]);
$c = $chg['checkins'];
T::ok(count($c) === 4, 'four check-ins ran');
T::ok($count($c[1], 'opnsense-version') === 1 && $count($c[1], 'opnsense-update') === 1 && $count($c[1], 'freebsd-version') === 1 && $count($c[1], 'hostname') === 1,
      'a new OPNsense version and a saved config.xml: version, update check, platform block and configuration are read again');
$chgPl = array_map(fn($p) => json_decode($p, true), $chg['payloads']);
T::ok(($chgPl[1]['opnsense_version'] ?? null) === '26.7.12' && ($chgPl[1]['platform']['product_version'] ?? null) === '26.7.12', 'and the next payload carries the new version');
T::eq(0, $count($c[2], 'opnsense-update'), 'unchanged afterwards: no update check');
T::eq(1, $count($c[3], 'opnsense-update'), 'an update requested by the manager drops the cached check: checked again at the next check-in');

// 1.9.9: an update installed through a queued command (no update request in the response) changes the package database;
// the cached "update available" must not outlive it.
$pkgc = $run('pkgdb', ['checkins' => 3, 'updates' => '26.7.12', 'hooks' => [1 => "sleep 1; $touch pkg_local.sqlite"]]);
T::eq([1, 1, 0], array_map(fn($ci) => $count($ci, 'opnsense-update'), $pkgc['checkins']),
      'packages installed or removed after the cached check (package database newer): checked again at the next check-in, then cached');

T::group('Payload compatibility');
$p = $pl[1] ?? [];
$keys197 = ['hardware_id', 'agent_version', 'wan_ip', 'lan_ip', 'ipv6_address', 'opnsense_version', 'uptime', 'hostname', 'wan_interfaces',
            'wan_groups', 'wan_netmask', 'wan_gateway', 'wan_dns_primary', 'wan_dns_secondary', 'lan_netmask', 'lan_network', 'system_stats',
            'traffic_stats', 'latency_stats', 'updates_available', 'available_version', 'wan_interface_stats', 'health', 'platform',
            'update_verify', 'release_key_id'];
T::eq([], array_values(array_diff($keys197, array_keys($p))), 'every top-level field agent 1.9.7 sent is still sent');
T::eq(['updates_checked_at'], array_values(array_diff(array_keys($p), $keys197)), 'the one new field is updates_checked_at');
T::eq(['cpu_load_1min', 'cpu_load_5min', 'cpu_load_15min', 'memory_total_mb', 'memory_used_mb', 'memory_percent', 'disk_total_gb', 'disk_used_gb', 'disk_percent'],
      array_keys($p['system_stats'] ?? []), 'system_stats: the same fields');
T::eq(['interface' => 'em0', 'bytes_in' => 987654321, 'bytes_out' => 123456789, 'packets_in' => 1234567, 'packets_out' => 765432], $p['traffic_stats'] ?? null,
      'traffic_stats from the link-layer counters of the default-route interface');
T::ok(($p['wan_ip'] ?? '') === '203.0.113.10' && ($p['lan_ip'] ?? '') === '192.168.10.1' && ($p['wan_netmask'] ?? '') === '255.255.255.0'
      && ($p['lan_network'] ?? '') === '192.168.10.0' && ($p['wan_gateway'] ?? '') === '203.0.113.1' && ($p['wan_dns_secondary'] ?? '') === '192.0.2.53'
      && ($p['uptime'] ?? '') === '5 days' && ($p['hostname'] ?? '') === 'fw-test.example.net', 'system information parsed from the one snapshot');
T::eq([['interface' => 'em0', 'status' => 'active', 'ip_address' => '203.0.113.10', 'netmask' => '0xffffff00', 'gateway' => '203.0.113.1', 'media' => 'Ethernet',
        'rx_packets' => 1234567, 'rx_bytes' => 987654321, 'rx_errors' => 0, 'tx_packets' => 765432, 'tx_bytes' => 123456789, 'tx_errors' => 0]],
      $p['wan_interface_stats'] ?? null, 'wan_interface_stats in the 1.9.7 format');
T::ok(count($p['health']['certificates'] ?? []) === 1 && ($p['health']['certificates'][0]['not_after'] ?? 0) > time()
      && ($p['health']['carp']['peer_host'] ?? '') === '192.168.10.2' && count($p['health']['services'] ?? []) === 2 && ($p['health']['vpn'] ?? null) === []
      && ($p['health']['cpu']['cores'] ?? null) === 4, 'health: certificates and the HA peer from the config cache, services, an empty VPN list, CPU with its core count');
T::ok(($p['platform']['product_version'] ?? '') === '26.7.11' && ($p['platform']['config_version'] ?? '') === '24.7' && ($p['platform']['probes']['configctl'] ?? null) === true,
      'platform block from the cache, same content');
T::ok(preg_match('/^[0-9a-f]{16}$/', (string)($p['release_key_id'] ?? '')) === 1, 'the pinned release key id is still sent (computed once, cached)');
$hdr = (string)@file_get_contents("$TMP/base/out/headers.2");
T::ok(preg_match('/^X-OPNMGR-API-Key: harness-api-key$/m', $hdr) && preg_match('/^X-OPNMGR-Nonce: [0-9a-f]{24}$/m', $hdr)
      && preg_match('/^X-OPNMGR-Signature: [0-9a-f]{64}$/m', $hdr), 'the check-in is still signed (key, nonce and signature headers)');
if (preg_match('/^X-OPNMGR-Timestamp: (\d+)$/m', $hdr, $ts) && preg_match('/^X-OPNMGR-Nonce: (\S+)$/m', $hdr, $nn) && preg_match('/^X-OPNMGR-Signature: (\S+)$/m', $hdr, $sg)) {
    $body2 = (string)file_get_contents("$TMP/base/out/payload.2");
    T::ok(hash_equals(hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts[1], $nn[1], hash('sha256', $body2)]), 'harness-api-secret'), $sg[1]),
          'and the signature verifies over the body that was sent, as inc/agent_auth.php computes it');
} else {
    T::ok(false, 'signing headers present');
}

T::group('Frozen link-layer counters still fall back to pf (virtio_net)');
$ibn = str_replace('1234567     0     0  987654321', '1234567     0     0       1000', (string)file_get_contents(TEST_ROOT . '/tests/fixtures/agent/freebsd/netstat-ibn.txt'));
$fr = $run('frozen', ['checkins' => 1, 'netstat_ibn' => $ibn, 'link_counter' => ['em0' => 1000]]);
$frPl = json_decode($fr['payloads'][0] ?? '', true) ?: [];
T::eq(['interface' => 'em0', 'bytes_in' => 2000, 'bytes_out' => 1000, 'packets_in' => 100, 'packets_out' => 50], $frPl['traffic_stats'] ?? null,
      'traffic_stats from pfctl -vvsI when the link counter is stuck below the IP-layer counter');
T::ok(($frPl['wan_interface_stats'][0]['rx_bytes'] ?? null) === 2000 && ($frPl['wan_interface_stats'][0]['tx_packets'] ?? null) === 50,
      'and wan_interface_stats too');
T::ok(str_contains($fr['agent_log'], 'Link layer counter frozen on em0'), 'the switch is logged once');

// --- 2. The manager: the real payload, an older payload, and check-ins without sections ------------------------------
$restore = test_set_agent_auth_mode('require_signed');
$hw = md5(random_bytes(16));
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, last_checkin) VALUES (?, '203.0.113.10', ?, 'online', NOW())")
    ->execute(['__eff_' . bin2hex(random_bytes(3)), $hw]);
$FW = (int)db()->lastInsertId();
db()->prepare('UPDATE firewalls SET agent_api_key = ?, agent_api_secret = ?, api_key_confirmed = 1, api_key_issued_at = NOW(), agent_signing_supported = 1 WHERE id = ?')
    ->execute([opnmgr_encrypt($key), opnmgr_encrypt($sec), $FW]);
register_shutdown_function(function () use ($FW, $restore) {
    foreach (['alert_incidents', 'alert_policies', 'firewall_services', 'firewall_certificates', 'firewall_gateways', 'firewall_vpn_tunnels', 'firewall_system_stats',
              'firewall_traffic_stats', 'firewall_latency', 'firewall_dns_health', 'firewall_package_updates', 'firewall_agents', 'firewall_wan_interfaces'] as $t) {
        try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$FW]); } catch (Throwable $e) { /* table absent in this schema */ }
    }
    db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$FW]);
    $restore();
});
$checkin = function (array $payload) use ($hw, $key, $sec) {
    $payload['hardware_id'] = $hw;
    $body = json_encode($payload);
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $sec)]]);
};
$row = fn() => db()->query("SELECT updates_available, available_version, last_update_check, TIMESTAMPDIFF(SECOND, last_update_check, NOW()) AS age,
                                   cpu_percent, cpu_at, platform_family, version FROM firewalls WHERE id = {$FW}")->fetch(PDO::FETCH_ASSOC);
$cnt = fn(string $t) => (int)db()->query("SELECT COUNT(*) FROM {$t} WHERE firewall_id = {$FW}")->fetchColumn();

T::group('Manager: the payload agent 1.9.8 sent above');
$agentPayload = json_decode($base['payloads'][1] ?? '{}', true) ?: [];
$agentPayload['updates_checked_at'] = time() - 1800;   // a check made half an hour before this check-in
$r = $checkin($agentPayload);
$f = $row();
T::ok(($r['json']['success'] ?? false) === true, "accepted ({$r['status']})");
T::ok((int)$f['updates_available'] === 1 && $f['available_version'] === '26.7.12', 'updates_available and available_version stored');
T::ok((int)$f['age'] >= 1790 && (int)$f['age'] <= 1900, "last_update_check is the time of the agent's check, not of the check-in ({$f['age']} s ago)");
T::ok($cnt('firewall_system_stats') === 1 && $cnt('firewall_traffic_stats') === 1 && $cnt('firewall_latency') === 1,
      'system, traffic and latency samples stored (one each)');
T::eq(12.345, round((float)db()->query("SELECT latency_ms FROM firewall_latency WHERE firewall_id = {$FW}")->fetchColumn(), 3), 'the latency sample is the manager round trip');
T::ok($cnt('firewall_services') === 2 && $cnt('firewall_certificates') === 1 && $cnt('firewall_gateways') === 1, 'services, certificate and gateway stored');
T::ok($f['platform_family'] === 'opnsense' && $f['cpu_percent'] !== null, 'platform detected from the cached block; CPU stored');

T::group('Manager: an agent 1.9.7 payload is accepted unchanged');
$old = $agentPayload;
unset($old['updates_checked_at']);
$old['agent_version'] = '1.9.7';
$old['latency_stats'] = ['target1' => '8.8.8.8', 'latency1' => 9.5, 'target2' => '1.1.1.1', 'latency2' => 10.5, 'target3' => 'manager.example.net', 'latency3' => 20.25, 'average_latency' => 20.25];
db()->exec("UPDATE firewalls SET last_update_check = NOW() - INTERVAL 6 HOUR WHERE id = {$FW}");
$r = $checkin($old);
$f = $row();
T::ok(($r['json']['success'] ?? false) === true, "accepted ({$r['status']})");
T::ok((int)$f['age'] <= 60 && (int)$f['updates_available'] === 1, 'without updates_checked_at the check-in time is recorded, as before');
T::eq(20.25, round((float)db()->query("SELECT latency_ms FROM firewall_latency WHERE firewall_id = {$FW} ORDER BY id DESC LIMIT 1")->fetchColumn(), 2), 'average_latency stored; the extra targets are ignored as before');

T::group('Manager: a check-in without sections keeps the last known values');
// Every condition on for this firewall, so a false alert would show; latency is opt-in with a threshold.
foreach (array_keys(alert_policy_catalogue()) as $type) {
    alert_policy_set($type, $FW, '', true, $type === 'latency.high' ? 500 : null, 'agent_checkin_efficiency_test');
}
$evaluate = function () use ($FW) {
    call_endpoint('cron/evaluate_alerts.php', ['method' => 'GET']);
    return db()->query("SELECT alert_type, object_key FROM alert_incidents WHERE firewall_id = {$FW} AND status = 'open' ORDER BY alert_type, object_key")->fetchAll(PDO::FETCH_ASSOC);
};
// The evaluator is live for this firewall: a stopped service opens an incident, a healthy check-in resolves it.
$bad = $agentPayload;
$bad['health']['services'][0]['running'] = false;
$checkin($bad);
$open = $evaluate();
T::ok(in_array(['alert_type' => 'service.stopped', 'object_key' => $bad['health']['services'][0]['name']], $open, true), 'control: a stopped service does open an incident');
$checkin($agentPayload);
$baseline = $evaluate();
T::ok(!in_array('service.stopped', array_column($baseline, 'alert_type'), true), 'and the healthy check-in resolves it (open now: ' . (implode(', ', array_column($baseline, 'alert_type')) ?: 'none') . ')');

$before = $row();
$counts = array_map($cnt, ['firewall_services', 'firewall_certificates', 'firewall_gateways', 'firewall_dns_health', 'firewall_system_stats', 'firewall_latency']);
db()->exec("UPDATE firewalls SET last_update_check = NOW() - INTERVAL 6 HOUR WHERE id = {$FW}");
$stale = $row();
// What the plugin's one-shot checkin.sh sends, and what an agent sends when it skips every optional section.
$r = $checkin(['agent_version' => '1.9.8', 'wan_ip' => '203.0.113.10', 'opnsense_version' => '26.7.11', 'hostname' => 'fw-test.example.net']);
$after = $row();
T::ok(($r['json']['success'] ?? false) === true, "a minimal check-in is accepted ({$r['status']})");
T::ok((int)$after['updates_available'] === 1 && $after['available_version'] === '26.7.12',
      'updates_available and available_version are kept (before this change: cleared to "no updates" once five hours had passed)');
T::eq($stale['last_update_check'], $after['last_update_check'], 'and so is the time they were measured (last_update_check)');
T::eq($counts, array_map($cnt, ['firewall_services', 'firewall_certificates', 'firewall_gateways', 'firewall_dns_health', 'firewall_system_stats', 'firewall_latency']),
      'services, certificates, gateways and DNS health are kept; no zero samples are written for missing statistics');
T::ok($after['cpu_percent'] === $before['cpu_percent'] && $after['cpu_at'] === $before['cpu_at'], 'the CPU reading keeps its value and its time');
T::eq($baseline, $evaluate(), 'the alert evaluation opens nothing new after the minimal check-in');
// A health block with only some sections: the others keep their last state.
$checkin(['agent_version' => '1.9.8', 'opnsense_version' => '26.7.11', 'health' => ['gateways' => $agentPayload['health']['gateways']]] + ['updates_available' => 1, 'available_version' => '26.7.12']);
T::eq($counts[0], $cnt('firewall_services'), 'a health block without services leaves the services as they were');
T::eq($baseline, $evaluate(), 'and raises nothing');

T::group('Manager: agent_checkin_update_info()');
T::eq(null, agent_checkin_update_info(['hostname' => 'x']), 'no update fields: null (keep the stored values)');
T::eq(['checked_at' => null], agent_checkin_update_info(['updates_available' => 0]), 'top-level field without a time: the check-in time is used');
T::eq(['checked_at' => null], agent_checkin_update_info(['opnsense_updates' => ['updates_available' => true]]), 'the agent 1.3 nested form counts too');
$now = time();
T::eq(['checked_at' => $now - 100], agent_checkin_update_info(['updates_available' => 1, 'updates_checked_at' => $now - 100]), 'a recent check time is used');
T::eq(['checked_at' => null], agent_checkin_update_info(['updates_available' => 1, 'updates_checked_at' => $now + 3600]), 'a time in the future is ignored');
$clamped = agent_checkin_update_info(['updates_available' => 1, 'updates_checked_at' => '1000000000'])['checked_at'] ?? 0;
T::ok($clamped >= $now - 7 * 86400 - 2 && $clamped <= $now - 7 * 86400 + 2, 'an implausibly old time is clamped to a week ago');
T::eq(['checked_at' => null], agent_checkin_update_info(['updates_available' => 1, 'updates_checked_at' => '12; DROP']), 'a malformed time is ignored');

// --- 3. The plugin's uninstall script no longer goes through /tmp ----------------------------------------------------
T::group('Uninstall script: private directory, unpredictable name, no symlink race');
$ctrl = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api/ServiceController.php';
$csrc = (string)file_get_contents($ctrl);
T::ok(!str_contains($csrc, "'/tmp/opnmanager_uninstall") && !preg_match('#>>\s*/tmp/#', $csrc) && !str_contains($csrc, 'rm -f /tmp/opnmanager_uninstall.sh'),
      'no fixed /tmp path is written, appended to or executed');
T::ok(str_contains($csrc, 'self::privateWorkDir()') && str_contains($csrc, 'self::writePrivateScript($workDir, $script)')
      && str_contains($csrc, "exec('nohup /bin/sh ' . escapeshellarg(\$scriptFile)"), 'the script is written by writePrivateScript() into privateWorkDir() and run with /bin/sh');
$probe = "$TMP/ctrl_probe.php";
file_put_contents($probe, '<?php
namespace OPNsense\Base { class ApiMutableServiceControllerBase {} }
namespace OPNsense\Core { class Backend {} }
namespace {
    require ' . var_export($ctrl, true) . ';
    $C = "OPNsense\\\\OPNManagerAgent\\\\Api\\\\ServiceController";
    $d = $argv[1];
    $out = [];
    $out["created"] = $C::privateWorkDir("$d/new/state");
    $out["created_mode"] = $out["created"] ? sprintf("%o", fileperms("$d/new/state") & 0777) : null;
    mkdir("$d/loose", 0777); chmod("$d/loose", 0777);
    $out["loose"] = $C::privateWorkDir("$d/loose");
    clearstatcache();
    $out["loose_mode"] = sprintf("%o", fileperms("$d/loose") & 0777);
    mkdir("$d/target", 0700); symlink("$d/target", "$d/link");
    $out["symlink"] = $C::privateWorkDir("$d/link");
    file_put_contents("$d/file", "x");
    $out["file"] = $C::privateWorkDir("$d/file");
    $a = $C::writePrivateScript("$d/new/state", "#!/bin/sh\necho one\n");
    $b = $C::writePrivateScript("$d/new/state", "#!/bin/sh\necho two\n");
    $out["names"] = [$a ? basename($a) : null, $b ? basename($b) : null];
    $out["script_mode"] = $a ? sprintf("%o", fileperms($a) & 0777) : null;
    $out["script_body"] = $a ? file_get_contents($a) : null;
    echo json_encode($out);
}');
$o = json_decode((string)shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($probe) . ' ' . escapeshellarg($TMP) . ' 2>&1'), true) ?: [];
T::ok(($o['created'] ?? null) === "$TMP/new/state" && ($o['created_mode'] ?? '') === '700', 'a missing directory is created 0700');
T::ok(($o['loose'] ?? null) === "$TMP/loose" && ($o['loose_mode'] ?? '') === '700', 'a directory with loose permissions is reset to 0700');
T::ok(array_key_exists('symlink', $o) && $o['symlink'] === null && array_key_exists('file', $o) && $o['file'] === null, 'a symlink or a plain file in its place is refused');
$names = $o['names'] ?? [null, null];
T::ok(preg_match('/^uninstall\.[0-9a-f]{16}\.sh$/', (string)$names[0]) && preg_match('/^uninstall\.[0-9a-f]{16}\.sh$/', (string)$names[1]) && $names[0] !== $names[1],
      'each script gets a new random name (' . implode(', ', array_map('strval', $names)) . ')');
T::ok(($o['script_mode'] ?? '') === '700' && ($o['script_body'] ?? '') === "#!/bin/sh\necho one\n", 'owner-only (0700), written in full, created exclusively (fopen x)');

exit(T::summary());
