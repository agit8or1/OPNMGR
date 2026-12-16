<?php
/**
 * api/ coverage, second pass: monitoring and maintenance endpoints - health_monitor.php, manage_ssh_keys.php,
 * test_pushover.php, system_update_stream.php, update_docs.php, bandwidth_graph.php, network_diagnostic.php, and the
 * refusal paths of run_diagnostic.php and repair_agent_ssh.php.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_monitoring_test.php
 *
 * Host programs (systemctl, sudo, mkdir, mysqldump, php for the docs rebuild) are recording stand-ins first on PATH.
 * The Pushover call goes through a closed local proxy (https_proxy=127.0.0.1:1), proven to be in the path first, so
 * nothing leaves the host. run_diagnostic and repair_agent_ssh read a fixed key path (/etc/opnmgr/keys) that never
 * holds a fixture firewall's key, so only their refusals are driven.
 */

require_once __DIR__ . '/lib/api2_fixtures.php';

$origPath = (string)getenv('PATH');
$withPath = function (string $bin, callable $fn) use ($origPath) {
    putenv('PATH=' . $bin . ':/usr/bin:/bin');
    try {
        return $fn();
    } finally {
        putenv('PATH=' . $origPath);
    }
};
$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('mon-a');
$custB    = api_fx_customer('mon-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('mon-a', $custA);
$fwB = api_fx_firewall('mon-b', $custB, ['last_checkin' => date('Y-m-d H:i:s', time() - 7200), 'status' => 'offline']);
$fwOff = api_fx_firewall('mon-off', $custA, ['status' => 'offline']);

// =====================================================================================================================
T::group('health_monitor.php');
$hm = fn(?array $u, string $action) => api_req('api/health_monitor.php', $u, ['get' => ['action' => $action]]);
T::ok(in_array($hm(null, 'get_system_health')['status'], [401, 302], true), 'anonymous: refused');
T::eq(400, $hm($readonly, 'nope')['status'], 'unknown action: 400');
// Eleven commands stuck for half an hour: the queue is critical.
for ($i = 0; $i < 11; $i++) {
    db()->prepare("INSERT INTO firewall_commands (firewall_id, command, status, created_at) VALUES (?, 'echo apicov', 'pending', NOW() - INTERVAL 30 MINUTE)")->execute([$fwA['id']]);
}
$r = $hm($readonly, 'get_system_health');
$j = $r['json'] ?? [];
T::ok(($j['success'] ?? false) === true, 'system health answers');
$stuck = (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE status = 'pending' AND created_at < NOW() - INTERVAL 10 MINUTE");
T::ok($stuck > 10 && str_contains(json_encode($j), '"critical"'), 'more than ten stuck commands: critical');
$r = $hm($scoped, 'get_firewall_status');
$hosts = array_column($r['json']['firewalls'] ?? [], 'name');
T::ok(in_array($fwA['hostname'], $hosts, true) && !in_array($fwB['hostname'], $hosts, true), 'firewall status: the caller\'s customers only');
$stubs = api_fx_stub_bin(['systemctl' => 'case "$2" in nginx|cron) echo active;; *) echo inactive;; esac', 'uptime' => 'echo "up 3 days"']);
$r = $withPath($stubs, fn() => $hm($readonly, 'get_service_status'));
T::ok(($r['json']['success'] ?? false) === true && str_contains($r['body'], 'running') && str_contains($r['body'], 'stopped'), 'service status reports running and stopped services from systemctl');
T::ok(str_contains(api_fx_calls($stubs), 'systemctl [is-active] [nginx]'), 'asked systemctl, nothing else');
$r = $hm($readonly, 'get_performance_metrics');
T::eq(true, $r['json']['success'] ?? null, 'performance metrics answer');
$r = $hm($scoped, 'get_recent_alerts');
$msgs = implode("\n", array_column($r['json']['alerts'] ?? [], 'message'));
T::ok(str_contains($msgs, 'commands stuck in pending state'), 'recent alerts name the stuck commands');
T::ok(!str_contains($msgs, $fwB['hostname']), 'and never another customer\'s offline firewall');
$r = $withPath($stubs, fn() => $hm($readonly, 'get_system_info'));
T::ok(($r['json']['success'] ?? false) === true && !str_contains($r['body'], 'DB_PASS') && !str_contains($r['body'], (string)getenv('DB_PASS') ?: 'x-no-pass'), 'system info answers without database credentials');
api2_without_table('firewall_commands', function () use ($hm, $readonly) {
    foreach (['get_system_health' => 'Failed to get system health', 'get_performance_metrics' => 'Failed to get performance metrics', 'get_recent_alerts' => 'Failed to get recent alerts'] as $a => $msg) {
        $r = $hm($readonly, $a);
        T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === $msg && !str_contains($r['body'], 'SQLSTATE'), "{$a}: database failure, 500 without detail");
    }
});
api2_without_table('firewalls', function () use ($hm, $readonly, $withPath, $stubs) {
    $r = $hm($readonly, 'get_firewall_status');
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Failed to get firewall status', 'get_firewall_status: database failure, 500');
    $r = $withPath($stubs, fn() => $hm($readonly, 'get_service_status'));
    T::ok(in_array($r['status'], [200, 500], true) && !str_contains($r['body'], 'SQLSTATE'), 'get_service_status: no SQL detail either way');
    $r = $withPath($stubs, fn() => $hm($readonly, 'get_system_info'));
    T::ok(in_array($r['status'], [200, 500], true) && !str_contains($r['body'], 'SQLSTATE'), 'get_system_info: no SQL detail either way');
});

// =====================================================================================================================
T::group('manage_ssh_keys.php: no made-up keys');
api_fx_on_cleanup('DELETE FROM firewall_ssh_keys WHERE firewall_id IN (?, ?)', [$fwA['id'], $fwB['id']]);
$mk = fn(?array $u, array $o) => api_req('api/manage_ssh_keys.php', $u, $o);
T::eq(405, $mk($readonly, ['method' => 'PUT'])['status'], 'PUT: 405');
T::eq(400, $mk($readonly, ['get' => []])['status'], 'GET without a firewall: 400');
T::eq(404, $mk($scoped, ['get' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');
$r = $mk($readonly, ['get' => ['firewall_id' => $fwA['id']]]);
T::eq(['success' => true, 'keys' => [], 'count' => 0], $r['json'], 'no recorded keys: an empty list, not a fabricated RSA 4096 key');
db()->prepare("INSERT INTO firewall_ssh_keys (firewall_id, key_type, fingerprint, key_bits, is_active, created_at) VALUES (?, 'ED25519', 'SHA256:apicovfingerprint', 256, 1, NOW())")->execute([$fwA['id']]);
$kid = (int)db()->lastInsertId();
$r = $mk($readonly, ['get' => ['firewall_id' => $fwA['id']]]);
T::ok(($r['json']['count'] ?? 0) === 1 && $r['json']['keys'][0]['fingerprint'] === 'SHA256:apicovfingerprint', 'recorded keys are listed as stored');
api2_without_table('firewall_ssh_keys', function () use ($mk, $readonly, $fwA) {
    $r = $mk($readonly, ['get' => ['firewall_id' => $fwA['id']]]);
    T::ok($r['status'] === 500 && ($r['json']['success'] ?? true) === false && !isset($r['json']['keys']), 'database failure: 500, not success with an invented key');
});
T::eq(403, $mk($readonly, ['json' => ['action' => 'delete', 'firewall_id' => $fwA['id'], 'key_id' => $kid]])['status'], 'read-only cannot change keys');
T::eq(403, $mk($tech, ['json' => ['action' => 'delete', 'firewall_id' => $fwA['id'], 'key_id' => $kid, 'csrf' => 'bad']])['status'], 'wrong CSRF token: 403');
T::eq(400, $mk($tech, ['json' => ['firewall_id' => $fwA['id']]])['status'], 'no action: 400');
T::eq(400, $mk($tech, ['json' => ['action' => 'delete']])['status'], 'no firewall: 400');
T::eq(400, $mk($tech, ['json' => ['action' => 'rotate', 'firewall_id' => $fwA['id']]])['status'], 'unknown action: 400');
T::eq(400, $mk($tech, ['json' => ['action' => 'delete', 'firewall_id' => $fwA['id']]])['status'], 'delete without a key id: 400');
$r = $mk($tech, ['json' => ['action' => 'regenerate', 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 501 && ($r['json']['success'] ?? true) === false && str_contains((string)$r['json']['message'], 'nothing was changed'), 'regenerate refuses honestly instead of reporting a key that was never made');
T::eq(1, (int)api2_val('SELECT COUNT(*) FROM firewall_ssh_keys WHERE firewall_id = ?', [$fwA['id']]), 'and records no fake key');
$r = $mk($scoped, ['json' => ['action' => 'delete', 'firewall_id' => $fwB['id'], 'key_id' => $kid]]);
T::eq(404, $r['status'], 'deleting under another customer\'s firewall: 404');
$r = $mk($tech, ['json' => ['action' => 'delete', 'firewall_id' => $fwA['id'], 'key_id' => $kid]]);
T::ok(($r['json']['success'] ?? false) === true && (int)api2_val('SELECT COUNT(*) FROM firewall_ssh_keys WHERE id = ?', [$kid]) === 0, 'a key record is deleted');
api2_without_table('firewall_ssh_keys', function () use ($mk, $tech, $fwA) {
    $r = $mk($tech, ['json' => ['action' => 'delete', 'firewall_id' => $fwA['id'], 'key_id' => 1]]);
    T::ok($r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE'), 'delete: database failure, 500');
});

// =====================================================================================================================
T::group('test_pushover.php: transport failure through a closed local proxy');
$savedTok = db()->query("SELECT setting_value FROM alert_settings WHERE setting_name = 'pushover_api_token'")->fetchColumn();
register_shutdown_function(function () use ($savedTok) {
    db()->exec("DELETE FROM alert_settings WHERE setting_name = 'pushover_api_token'");
    if ($savedTok !== false) {
        db()->prepare("INSERT INTO alert_settings (setting_name, setting_value) VALUES ('pushover_api_token', ?)")->execute([$savedTok]);
    }
});
$appToken = 'apicovtoken' . bin2hex(random_bytes(9));
db()->exec("DELETE FROM alert_settings WHERE setting_name = 'pushover_api_token'");
db()->prepare("INSERT INTO alert_settings (setting_name, setting_value) VALUES ('pushover_api_token', ?)")->execute([$appToken]);
$savedProxy = getenv('https_proxy');
putenv('https_proxy=http://127.0.0.1:1');
$probe = curl_init('https://apicov-probe.invalid/');
curl_setopt_array($probe, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 5]);
curl_exec($probe);
$proxied = str_contains(curl_error($probe), '127.0.0.1');
curl_close($probe);
T::ok($proxied, 'the closed local proxy is in the path');
if ($proxied) {
    $r = api_req('api/test_pushover.php', $admin, ['json' => ['test_user_key' => str_repeat('u', 30)]]);
    T::eq(['success' => false, 'error' => 'Could not reach api.pushover.net'], $r['json'], 'an unreachable Pushover: a plain failure');
    T::ok(api_leaks_none($r['body'], [$appToken]), 'the application token is not in the answer');
}
$savedProxy === false ? putenv('https_proxy') : putenv('https_proxy=' . $savedProxy);
api2_without_table('alert_settings', function () use ($admin) {
    $r = api_req('api/test_pushover.php', $admin, ['json' => ['test_user_key' => str_repeat('u', 30)]]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Could not read the Pushover settings', 'settings unreadable: 500');
});

// =====================================================================================================================
T::group('system_update_stream.php (every host step is a stand-in)');
$su = fn(?array $u, $csrf = API_FX_CSRF) => api_req('api/system_update_stream.php', $u, ['get' => ['csrf_token' => $csrf], 'csrf' => false]);
T::eq(403, $su($tech)['status'], 'technician: 403');
$r = $su($admin, 'bad');
T::ok(str_contains($r['body'], 'Invalid CSRF token') && !str_contains($r['body'], 'backup_dir'), 'wrong CSRF token: refused before any step');
$noDir = api_fx_stub_bin(['mkdir' => 'exit 1', 'sudo' => 'exit 0', 'mysqldump' => 'exit 0']);
$r = $withPath($noDir, fn() => $su($admin));
T::ok(str_contains($r['body'], 'Failed to create backup directory') && str_contains($r['body'], 'Update aborted'), 'no backup directory: the update stops');
T::ok(!str_contains(api_fx_calls($noDir), 'sudo'), 'and nothing is pulled or synced');
$noStash = api_fx_stub_bin(['mkdir' => 'exit 0', 'mysqldump' => 'exit 0', 'sudo' => 'echo "fatal: not a git repository"; exit 128']);
$r = $withPath($noStash, fn() => $su($admin));
$calls = api_fx_calls($noStash);
T::ok(str_contains($r['body'], 'Database backup failed (continuing anyway)'), 'a database dump that cannot be written is reported and the update goes on');
T::ok(str_contains($r['body'], 'Could not stash local changes: fatal: not a git repository') && str_contains($r['body'], 'working tree could not be made clean'), 'a failed stash stops the update before the pull');
T::ok(str_contains($calls, 'sudo [/usr/local/sbin/opnmgr-update-wrapper] [git-stash]') && !str_contains($calls, '[git-pull]'), 'git-stash was asked for, git-pull never');
T::ok(!str_contains($r['body'], (string)env('DB_PASS', 'x-no-pass')), 'the database password is not in the stream');

// =====================================================================================================================
T::group('update_docs.php (the rebuild script is a stand-in)');
$ud = fn(?array $u, string $bin, $csrf = API_FX_CSRF) => $withPath($bin, fn() => api_req('api/update_docs.php', $u, ['post' => [], 'csrf' => $csrf]));
$okPhp = api_fx_stub_bin(['php' => 'echo "Found 12 features"; echo "Production: 9"; echo "Documentation update complete"']);
$badPhp = api_fx_stub_bin(['php' => 'echo "PHP Fatal error: x"; exit 255']);
T::eq(403, $ud($tech, $okPhp)['status'], 'technician: 403 (system.maintenance)');
T::eq(405, api_req('api/update_docs.php', $admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $ud($admin, $okPhp, 'bad')['status'], 'wrong CSRF token: 403');
T::eq('', api_fx_calls($okPhp), 'nothing was run for a refusal');
$r = $ud($admin, $okPhp);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['message'] === 'Updated documentation for 12 features (9 production)', 'a completed rebuild reports its counts');
T::ok(str_contains(api_fx_calls($okPhp), 'scripts/update_feature_docs.php'), 'the documentation script is what ran');
$r = $ud($admin, $badPhp);
T::ok(($r['json']['success'] ?? true) === false && $r['json']['error'] === 'Update script did not complete successfully', 'a failed rebuild is reported as failed');

// =====================================================================================================================
T::group('bandwidth_graph.php');
$bg = fn(?array $u, array $get) => api_req('api/bandwidth_graph.php', $u, ['get' => $get]);
T::eq(400, $bg($readonly, [])['status'], 'no firewall: 400');
$out = $bg($scoped, ['id' => $fwB['id']]);
$none = $bg($admin, ['id' => 2000000000]);
T::ok($out['status'] === 404 && $none['status'] === 404, 'out of scope and unknown: both 404 (an unknown id was 403)');
foreach (['1h', '7d', '30d', '24h'] as $range) {
    $r = $bg($readonly, ['id' => $fwA['id'], 'range' => $range]);
    T::ok($r['status'] === 200 && is_array($r['json']), "range {$range}: answers");
}
api2_without_table('firewall_traffic_stats', function () use ($bg, $readonly, $fwA) {
    $r = $bg($readonly, ['id' => $fwA['id']]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Internal server error', 'database failure: 500');
});

// =====================================================================================================================
T::group('network_diagnostic.php');
$nd = fn(?array $u, array $post, $csrf = API_FX_CSRF) => api_req('api/network_diagnostic.php', $u, ['post' => $post, 'csrf' => $csrf]);
T::eq(403, $nd($readonly, ['firewall_id' => $fwA['id'], 'command_type' => 'ping', 'target' => '192.0.2.1'])['status'], 'read-only: 403');
T::eq(405, api_req('api/network_diagnostic.php', $tech, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $nd($tech, ['firewall_id' => $fwA['id'], 'command_type' => 'ping', 'target' => '192.0.2.1'], 'bad')['status'], 'wrong CSRF token: 403');
T::eq('Missing required parameters', $nd($tech, ['firewall_id' => $fwA['id'], 'command_type' => 'ping'])['json']['error'] ?? null, 'no target: refused');
T::eq('Invalid command type', $nd($tech, ['firewall_id' => $fwA['id'], 'command_type' => 'nmap', 'target' => '192.0.2.1'])['json']['error'] ?? null, 'a tool other than ping/traceroute: refused');
T::eq('Firewall not found', $nd($tech, ['firewall_id' => 2000000000, 'command_type' => 'ping', 'target' => '192.0.2.1'])['json']['error'] ?? null, 'unknown firewall');
T::eq('Firewall is not online', $nd($scoped, ['firewall_id' => $fwOff['id'], 'command_type' => 'ping', 'target' => '192.0.2.1'])['json']['error'] ?? null, 'offline firewall');
$r = $nd($scoped, ['firewall_id' => $fwA['id'], 'command_type' => 'ping', 'target' => '192.0.2.1; reboot']);
T::ok(($r['json']['success'] ?? true) === false && (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'ping'", [$fwA['id']]) === 0, 'a target carrying shell syntax is refused, nothing queued');
$r = $nd($scoped, ['firewall_id' => $fwA['id'], 'command_type' => 'traceroute', 'target' => 'gw.example.com']);
T::ok(($r['json']['success'] ?? false) === true && (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'traceroute'", [$fwA['id']]) === 1, 'a traceroute is queued as a structured action');

// =====================================================================================================================
T::group('run_diagnostic.php / repair_agent_ssh.php: refusals');
$rd = fn(?array $u, array $json) => api_req('api/run_diagnostic.php', $u, ['json' => $json]);
T::eq(403, $rd($readonly, ['firewall_id' => $fwA['id'], 'tool' => 'ping'])['status'], 'run_diagnostic: read-only, 403');
T::eq(403, $rd($tech, ['firewall_id' => $fwA['id'], 'tool' => 'ping', 'csrf' => 'bad'])['status'], 'run_diagnostic: wrong CSRF token, 403');
T::eq('Missing firewall_id or tool', $rd($tech, ['firewall_id' => $fwA['id']])['json']['error'] ?? null, 'run_diagnostic: no tool');
T::eq(404, $rd($scoped, ['firewall_id' => $fwB['id'], 'tool' => 'ping'])['status'], 'run_diagnostic: out of scope, 404');
T::eq('Firewall not found', $rd($tech, ['firewall_id' => 2000000000, 'tool' => 'ping'])['json']['error'] ?? null, 'run_diagnostic: unknown firewall');
T::eq('SSH key not found', $rd($tech, ['firewall_id' => $fwA['id'], 'tool' => 'ping', 'params' => ['target' => '192.0.2.1']])['json']['error'] ?? null, 'run_diagnostic: no key for the firewall, nothing run');
$rs = fn(?array $u, array $post, $csrf = API_FX_CSRF) => api_req('api/repair_agent_ssh.php', $u, ['post' => $post, 'csrf' => $csrf]);
T::eq(401, $rs(null, ['firewall_id' => $fwA['id']])['status'], 'repair_agent_ssh: anonymous, 401');
T::eq(403, $rs($readonly, ['firewall_id' => $fwA['id']])['status'], 'repair_agent_ssh: read-only, 403');
T::eq(403, $rs($admin, ['firewall_id' => $fwA['id']], 'bad')['status'], 'repair_agent_ssh: wrong CSRF token, 403');
T::eq('Invalid firewall ID', $rs($admin, ['firewall_id' => 0])['json']['error'] ?? null, 'repair_agent_ssh: no firewall');
T::eq('Firewall not found', $rs($admin, ['firewall_id' => 2000000000])['json']['error'] ?? null, 'repair_agent_ssh: unknown firewall');

exit(T::summary());
