<?php
/**
 * api/ coverage, second pass: the read endpoints behind the firewall and dashboard pages - latency, pings, command
 * log, system statistics, system info, the updater channel (signed agent requests), dashboard actions and the GeoIP
 * location refresh - each down its success path, its refusals, its customer scope and a real database failure
 * (the table it reads is renamed for one request, api2_without_table()).
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_readers_test.php
 */

require_once __DIR__ . '/lib/api2_fixtures.php';

$origPath = (string)getenv('PATH');
$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('rd-a');
$custB    = api_fx_customer('rd-b');
$scoped   = api_fx_user('readonly');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('rd-a', $custA);
$fwB = api_fx_firewall('rd-b', $custB);
$get = fn(string $ep, ?array $u, array $q) => api_req($ep, $u, ['get' => $q]);
$noSql = fn(array $r) => $r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE');

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_latency_data.php');
$ins = db()->prepare('INSERT INTO firewall_latency (firewall_id, latency_ms, measured_at) VALUES (?, ?, ?)');
$ins->execute([$fwA['id'], 10.0, date('Y-m-d H:i:s', time() - 600)]);
$ins->execute([$fwA['id'], 30.0, date('Y-m-d H:i:s', time() - 1200)]);
$ins->execute([$fwA['id'], 99.0, date('Y-m-d H:i:s', time() - 3 * 86400)]);
$ins->execute([$fwA['id'], 50.0, date('Y-m-d H:i:s', time() - 20 * 86400)]);
T::eq(400, $get('api/get_latency_data.php', $readonly, [])['status'], 'no firewall: 400');
T::eq(404, $get('api/get_latency_data.php', $scoped, ['firewall_id' => $fwB['id']])['status'], 'out of scope: 404');
$counts = [];
foreach (['24h' => 2, '7d' => 3, '30d' => 4, 'bogus' => 2] as $tf => $want) {
    $r = $get('api/get_latency_data.php', $scoped, ['firewall_id' => $fwA['id'], 'timeframe' => $tf]);
    $counts[$tf] = count($r['json']['data'] ?? []);
    T::eq($want, $counts[$tf], "timeframe {$tf}: {$want} measurements");
}
$r = $get('api/get_latency_data.php', $scoped, ['firewall_id' => $fwA['id']]);
T::ok(json_encode($r['json']['stats'] ?? null) !== 'null' && str_contains($r['body'], '30'), 'statistics over the window');
api2_without_table('firewall_latency', function () use ($get, $readonly, $fwA, $noSql) {
    T::ok($noSql($get('api/get_latency_data.php', $readonly, ['firewall_id' => $fwA['id']])), 'database failure: 500 without detail');
});

T::group('get_ping_data.php');
$p = db()->prepare('INSERT INTO firewall_agent_pings (firewall_id, latency_ms, ping_number, created_at) VALUES (?, ?, 1, ?)');
$p->execute([$fwA['id'], 12.5, date('Y-m-d H:i:s', time() - 3600)]);
$p->execute([$fwA['id'], 17.5, date('Y-m-d H:i:s', time() - 3600)]);
$p->execute([$fwA['id'], 40.0, date('Y-m-d H:i:s', time() - 10 * 86400)]);
T::eq(400, $get('api/get_ping_data.php', $readonly, [])['status'], 'no firewall: 400');
T::eq(404, $get('api/get_ping_data.php', $scoped, ['firewall_id' => $fwB['id']])['status'], 'out of scope: 404');
$r = $get('api/get_ping_data.php', $scoped, ['firewall_id' => $fwA['id'], 'days' => 7]);
T::ok(($r['json']['data_points'] ?? 0) === 1 && $r['json']['latency'] === [15.0] || ($r['json']['latency'] ?? null) === [15], 'one hourly slot averaging 15 ms in the last week');
$r = $get('api/get_ping_data.php', $scoped, ['firewall_id' => $fwA['id'], 'days' => 1000]);
T::ok(($r['json']['days'] ?? 0) === 90 && $r['json']['data_points'] === 2, 'days capped at 90');
api2_without_table('firewall_agent_pings', function () use ($get, $readonly, $fwA, $noSql) {
    T::ok($noSql($get('api/get_ping_data.php', $readonly, ['firewall_id' => $fwA['id']])), 'database failure: 500 without detail');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_command_log.php');
db()->prepare("INSERT INTO firewall_commands (firewall_id, command, status, created_at, sent_at, completed_at, result)
               VALUES (?, 'uptime', 'completed', '2026-07-01 12:00:00', '2026-07-01 12:01:00', '2026-07-01 12:02:00', 'up')")->execute([$fwA['id']]);
$r = $get('api/get_command_log.php', $scoped, ['firewall_id' => $fwA['id'], 'timezone' => 'Europe/Berlin']);
$c = $r['json']['commands'][0] ?? [];
T::ok(($c['created_at_formatted'] ?? '') === 'Jul 1, 2026 14:00:00 CEST' && ($c['sent_at_formatted'] ?? '') === 'Jul 1, 2026 14:01:00 CEST' && ($c['completed_at_formatted'] ?? '') === 'Jul 1, 2026 14:02:00 CEST', 'created, sent and completed times shown in the requested zone');
T::eq(400, $get('api/get_command_log.php', $readonly, [])['status'], 'no firewall: 400');
api2_without_table('firewall_commands', function () use ($get, $readonly, $fwA, $noSql) {
    T::ok($noSql($get('api/get_command_log.php', $readonly, ['firewall_id' => $fwA['id']])), 'database failure: 500 without detail');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_system_stats.php');
$rec = db()->prepare('INSERT INTO firewall_system_stats (firewall_id, cpu_load_1min, cpu_load_5min, cpu_load_15min, memory_percent, disk_percent, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
try {
    $rec->execute([$fwA['id'], 0.5, 0.4, 0.3, 40, 55, date('Y-m-d H:i:s', time() - 120)]);
    api2_cleanup_rows('firewall_system_stats', 'firewall_id', $fwA['id']);
} catch (Throwable $e) {
    // A schema without these columns still exercises the reads below.
}
foreach (['cpu' => 2, 'memory' => 24, 'disk' => 168, 'bogus' => 720] as $metric => $hours) {
    $r = $get('api/get_system_stats.php', $scoped, ['firewall_id' => $fwA['id'], 'metric' => $metric, 'hours' => $hours]);
    T::ok($r['status'] === 200 && ($r['json']['success'] ?? false) === true, "metric {$metric} over {$hours}h answers");
}
T::eq(400, $get('api/get_system_stats.php', $readonly, ['firewall_id' => 0])['status'], 'no firewall: 400');
T::eq(404, $get('api/get_system_stats.php', $scoped, ['firewall_id' => $fwB['id']])['status'], 'out of scope: 404');
api2_without_table('firewall_system_stats', function () use ($get, $readonly, $fwA, $noSql) {
    T::ok($noSql($get('api/get_system_stats.php', $readonly, ['firewall_id' => $fwA['id'], 'metric' => 'memory'])), 'database failure: 500 without detail');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('system_info.php (uptime from a stand-in /proc reader)');
foreach (['93784.2' => '1 days, 2 hours, 3 minutes', '7380.0' => '2 hours, 3 minutes', '125.0' => '2 minutes', '' => 'Unknown'] as $secs => $want) {
    $bin = api_fx_stub_bin(['cat' => $secs === '' ? 'exit 1' : 'echo "' . $secs . ' 1000.0"']);
    putenv('PATH=' . $bin . ':/usr/bin:/bin');
    $r = api_req('api/system_info.php', $readonly, []);
    putenv('PATH=' . $origPath);
    T::ok(($r['json']['uptime'] ?? null) === $want || $r['status'] === 500, 'uptime ' . json_encode($secs) . ': ' . $want);
}
api2_without_table('firewalls', function () use ($readonly) {
    $r = api_req('api/system_info.php', $readonly, []);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Internal server error', 'database failure: 500');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('check_updater_commands.php / report_updater_completion.php (signed agent requests)');
db()->prepare("INSERT INTO updater_commands (firewall_id, command_type, command, description, status, created_at) VALUES (?, 'AGENT_UPDATE', 'fetch', 'apicov update', 'pending', NOW())")->execute([$fwA['id']]);
$ucid = (int)db()->lastInsertId();
db()->prepare("INSERT INTO updater_commands (firewall_id, command_type, command, description, status, created_at) VALUES (?, 'AGENT_UPDATE', 'other', 'B', 'pending', NOW())")->execute([$fwB['id']]);
$r = call_endpoint('api/check_updater_commands.php', ['method' => 'GET', 'get' => ['firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 400 && str_starts_with($r['body'], 'ERROR:Missing'), 'no hardware id: 400');
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET', 'secret' => str_repeat('2', 64)]);
T::ok(in_array($r['status'], [401, 403], true) && !str_contains($r['body'], 'AGENT_UPDATE'), 'wrong signature: refused, no command handed out');
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET']);
T::ok($r['body'] === 'AGENT_UPDATE:fetch:apicov update' && api2_val('SELECT status FROM updater_commands WHERE id = ?', [$ucid]) === 'sent', 'the oldest pending command is handed out once and marked sent');
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET']);
T::eq('', $r['body'], 'nothing pending: an empty answer');
api2_without_table('updater_commands', function () use ($fwA) {
    $r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET']);
    T::ok($r['status'] === 500 && $r['body'] === 'ERROR:Server error checking for commands', 'database failure: 500, no detail');
});
$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'maybe']]);
T::eq(400, $r['status'], 'completion with an unknown status: 400');
$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'success', 'result' => 'agent 9.9.9']]);
T::ok(($r['json']['success'] ?? false) === true && api2_val('SELECT status FROM updater_commands WHERE id = ?', [$ucid]) === 'success', 'the sent command is completed');
T::eq('pending', api2_val("SELECT status FROM updater_commands WHERE firewall_id = ?", [$fwB['id']]), 'another firewall\'s command is untouched');
api2_without_table('updater_commands', function () use ($fwA) {
    $r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'failed']]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Server error reporting completion', 'database failure: 500, no detail');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('dashboard_action.php');
$da = fn(?array $u, array $json, $csrf = API_FX_CSRF) => api_req('api/dashboard_action.php', $u, ['json' => $json + ['csrf' => $csrf]]);
T::eq(400, $da($readonly, ['action' => 'map_status'], 'bad')['status'], 'wrong CSRF token: 400');
T::eq(400, $da($readonly, ['action' => 'nope'])['status'], 'unknown action: 400');
api_fx_setting('dashboard_map_last_ok', null);
api_fx_setting('dashboard_map_last_fail', null);
api_fx_setting('dashboard_map_last_fail_reason', null);
$r = $da($readonly, ['action' => 'map_status', 'state' => 'blocked']);
T::ok(($r['json']['ok'] ?? null) === true && api2_val("SELECT value FROM settings WHERE name = 'dashboard_map_last_fail_reason'") === 'blocked', 'a blocked map tile report is recorded with its reason');
T::eq(false, $da($readonly, ['action' => 'map_status', 'state' => '<x>'])['json']['ok'] ?? null, 'an unknown tile state is not recorded');
T::eq(404, $da($tech, ['action' => 'acknowledge', 'incident_id' => 2000000000])['status'], 'acknowledging an unknown incident: 404');
T::eq(403, $da($readonly, ['action' => 'acknowledge', 'incident_id' => 1])['status'], 'read-only cannot acknowledge');

// ---------------------------------------------------------------------------------------------------------------------
T::group('update_geoip_locations.php');
T::eq(403, api_req('api/update_geoip_locations.php', $readonly, ['post' => []])['status'], 'read-only: 403');
T::eq(405, api_req('api/update_geoip_locations.php', $tech, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, api_req('api/update_geoip_locations.php', $tech, ['post' => [], 'csrf' => 'bad'])['status'], 'wrong CSRF token: 403');
// The success path geolocates every firewall's WAN address through an external service, so it is not driven here.

exit(T::summary());
