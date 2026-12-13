<?php
/**
 * Performance regression suite (3.94.0). Profiles real requests through tests/runner.php (OPNMGR_TEST_PROFILE_FILE):
 * SQL statements sent, wall time and peak memory.
 *
 *   - The dashboard and the firewall list send the same number of statements for 20 and for 200 firewalls
 *     (no per-firewall queries), under a ceiling.
 *   - The dashboard's firewall table stops at 50 rows (the most in need of attention), so its HTML does not grow
 *     with the fleet; its KPIs still count every firewall.
 *   - One signed agent check-in stays under a statement ceiling: every firewall sends one every ~2 minutes.
 *
 * Ceilings are the measured values in 3.94.0 plus headroom; raise one only with a reason in the commit message.
 * Timings are printed for the record but not asserted (CI runners vary).
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';

const PERF_DASHBOARD_MAX = 40;
const PERF_FIREWALLS_MAX = 25;
const PERF_CHECKIN_MAX = 40;

$made = ['fw' => [], 'cust' => [], 'user' => 0];
register_shutdown_function(function () use (&$made) {
    if ($made['fw']) {
        $ids = implode(',', array_map('intval', $made['fw']));
        foreach (['firewall_gateways', 'firewall_vpn_tunnels', 'agent_request_nonces', 'firewall_commands', 'firewall_agents', 'system_logs', 'audit_log'] as $t) {
            try { db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})"); } catch (Throwable $e) {}
        }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($made['cust'] as $c) { db()->exec("DELETE FROM sites WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    if ($made['user']) { db()->exec("DELETE FROM users WHERE id = {$made['user']}"); }
});

/** Grow the fleet to $n firewalls tagged __perf__, spread over customers and sites, with some telemetry. */
function perf_fleet(int $n): void
{
    global $made;
    db()->beginTransaction();
    for ($i = count($made['fw']); $i < $n; $i++) {
        if ($i % 10 === 0) {
            db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__perf_cust_' . $i]);
            $made['cust'][] = (int)db()->lastInsertId();
            db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([end($made['cust']), '__perf_site_' . $i]);
        }
        $cid = end($made['cust']);
        $sid = (int)db()->query("SELECT MAX(id) FROM sites WHERE customer_id = {$cid}")->fetchColumn();
        $status = $i % 4 === 3 ? 'offline' : 'online';
        db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, site_id, last_checkin, version, agent_version)
                       VALUES (?, ?, ?, ?, ?, ?, NOW() - INTERVAL ? MINUTE, "25.7.3", "1.8.2")')
            ->execute([sprintf('__perf_fw_%04d__', $i), '198.18.' . intdiv($i, 250) . '.' . ($i % 250), md5('perf' . $i . random_bytes(4)), $status,
                       $cid, $sid, $status === 'online' ? 1 : 600]);
        $fid = (int)db()->lastInsertId();
        $made['fw'][] = $fid;
        try { db()->prepare('INSERT INTO firewall_gateways (firewall_id, name, status) VALUES (?, "WAN_DHCP", ?)')->execute([$fid, $i % 17 ? 'online' : 'down']); } catch (Throwable $e) {}
        try { db()->prepare('INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status) VALUES (?, "wireguard", "wg0", ?)')->execute([$fid, $i % 13 ? 'up' : 'down']); } catch (Throwable $e) {}
    }
    db()->commit();
}

/** Run an endpoint with profiling; returns [result, profile]. */
function perf_call(string $script, array $opt): array
{
    $f = tempnam(sys_get_temp_dir(), 'opnmgr-prof');
    putenv('OPNMGR_TEST_PROFILE_FILE=' . $f);
    $r = call_endpoint($script, $opt);
    putenv('OPNMGR_TEST_PROFILE_FILE');
    $p = json_decode((string)@file_get_contents($f), true) ?: ['statements' => -1, 'ms' => 0, 'peak_mb' => 0];
    @unlink($f);
    return [$r, $p];
}

db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')
    ->execute(['__perf_admin_' . bin2hex(random_bytes(3))]);
$made['user'] = (int)db()->lastInsertId();
$admin = ['user_id' => $made['user'], 'username' => 'perf', 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true,
          'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('p', 64)];

$results = [];
foreach ([20, 200] as $n) {
    perf_fleet($n);
    foreach (['dashboard.php', 'firewalls.php'] as $page) {
        [$r, $p] = perf_call($page, ['method' => 'GET', 'session' => $admin]);
        $results[$page][$n] = $p + ['bytes' => strlen($r['body']), 'status' => $r['status'], 'body' => $r['body']];
        printf("  %-15s %4d firewalls: %3d statements, %6.1f ms, %5.1f MB peak, %4d KB HTML\n", $page, $n, $p['statements'], $p['ms'], $p['peak_mb'], strlen($r['body']) / 1024);
    }
}

T::group('Dashboard');
$d = $results['dashboard.php'];
T::ok($d[20]['status'] === 200 && $d[200]['status'] === 200, 'renders at both fleet sizes');
T::ok($d[20]['statements'] > 0 && $d[20]['statements'] === $d[200]['statements'],
    "statement count does not grow with the fleet ({$d[20]['statements']} at 20, {$d[200]['statements']} at 200)");
T::ok($d[200]['statements'] <= PERF_DASHBOARD_MAX, "at most " . PERF_DASHBOARD_MAX . " statements ({$d[200]['statements']})");
$rows = substr_count($d[200]['body'], '__perf_fw_');
T::ok($rows > 0 && $rows <= 50 * 2, "the firewall table is capped at 50 rows ({$rows} hostname mentions for 200 firewalls)");
T::ok(str_contains($d[200]['body'], 'most in need of attention') && str_contains($d[200]['body'], 'See every firewall'), 'a capped table says so and links to the full list');
T::ok(!str_contains($d[20]['body'], 'most in need of attention'), 'a small fleet still shows every firewall');
T::ok($d[200]['bytes'] < $d[20]['bytes'] * 3, sprintf('HTML stays bounded (%d KB at 20, %d KB at 200)', $d[20]['bytes'] / 1024, $d[200]['bytes'] / 1024));

T::group('Firewall list');
$f = $results['firewalls.php'];
T::ok($f[20]['statements'] > 0 && $f[20]['statements'] === $f[200]['statements'],
    "statement count does not grow with the fleet ({$f[20]['statements']} at 20, {$f[200]['statements']} at 200)");
T::ok($f[200]['statements'] <= PERF_FIREWALLS_MAX, "at most " . PERF_FIREWALLS_MAX . " statements ({$f[200]['statements']})");

T::group('Agent check-in');
$restore = test_set_agent_auth_mode('require_signed');
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
$hw = md5('perf-checkin' . random_bytes(6));
db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed, api_key_issued_at,
                   agent_signing_supported, status, platform_family, platform_verified_at)
               VALUES ("__perf_checkin__", ?, "198.51.100.9", ?, ?, 1, NOW(), 1, "online", "opnsense", NOW())')
    ->execute([$hw, opnmgr_encrypt($key), opnmgr_encrypt($sec)]);
$cfw = (int)db()->lastInsertId();
$made['fw'][] = $cfw;
$checkin = function () use ($cfw, $hw, $key, $sec) {
    $body = json_encode(['firewall_id' => $cfw, 'hardware_id' => $hw, 'agent_version' => '1.8.2', 'wan_ip' => '198.51.100.9', 'uptime' => '3 days']);
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $h = ['X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce,
          'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $sec)];
    return perf_call('agent_checkin.php', ['body' => $body, 'headers' => $h]);
};
[$r1, $p1] = $checkin();
[$r2, $p2] = $checkin();
$restore();
printf("  agent_checkin.php: first %d statements (%.1f ms), steady state %d statements (%.1f ms)\n", $p1['statements'], $p1['ms'], $p2['statements'], $p2['ms']);
T::ok($r2['status'] === 200 && ($r2['json']['success'] ?? false), 'a signed check-in succeeds');
T::ok($p2['statements'] > 0 && $p2['statements'] <= PERF_CHECKIN_MAX, "a steady-state check-in sends at most " . PERF_CHECKIN_MAX . " statements ({$p2['statements']})");

exit(T::summary());
