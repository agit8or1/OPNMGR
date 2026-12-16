<?php
/**
 * api/ coverage, second pass: speed test endpoints - sites (speedtest_servers.php), on-demand and scheduled tests,
 * and the result readers.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_speedtest_test.php
 *
 * Every queueing path is checked in firewall_commands (the shared queue, action speedtest_run / speedtest_servers);
 * nothing runs on a firewall. Each endpoint is driven anonymous, by a role without the capability, with a bad CSRF
 * token, out of customer scope (the same answer as a missing firewall) and down its success path.
 */

require_once __DIR__ . '/lib/api2_fixtures.php';

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('st-a');
$custB    = api_fx_customer('st-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('st-a', $custA, ['agent_version' => '1.9.3', 'speedtest_engine' => 'ookla']);
$fwB = api_fx_firewall('st-b', $custB, ['agent_version' => '1.9.3']);
$fwOld = api_fx_firewall('st-old', $custA, ['agent_version' => '1.8.0', 'speedtest_engine' => 'ookla']);
$fwOff = api_fx_firewall('st-off', $custA, ['status' => 'offline']);
foreach ([$fwA, $fwB, $fwOld, $fwOff] as $fw) {
    api_fx_on_cleanup('DELETE FROM bandwidth_tests WHERE firewall_id = ?', [$fw['id']]);
    api_fx_on_cleanup('DELETE FROM firewall_speedtest_sites WHERE firewall_id = ?', [$fw['id']]);
}
api_fx_setting('speedtest_ookla_terms_accepted_at', null);
api_fx_setting('speedtest_ookla_terms_accepted_by', null);
$cmds = fn(int $fid, string $action) => (int)api2_val('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = ?', [$fid, $action]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('speedtest_servers.php: access');
$r = api_req('api/speedtest_servers.php', null, ['get' => ['firewall_id' => $fwA['id']]]);
T::ok(in_array($r['status'], [401, 302], true) && !str_contains($r['body'], '"ok":true'), 'anonymous: refused');
$r = api_req('api/speedtest_servers.php', $readonly, ['get' => ['firewall_id' => $fwA['id']]]);
T::eq(403, $r['status'], 'read-only: 403 (firewall.manage)');
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]]);
$m = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => 2000000000]]);
T::ok($r['status'] === 404 && $r['body'] === $m['body'], 'another customer\'s firewall: the same 404 as a missing one');
$r = api_req('api/speedtest_servers.php', $admin, ['get' => ['firewall_id' => 2000000000]]);
T::eq(404, $r['status'], 'an administrator asking for a missing firewall: 404');

T::group('speedtest_servers.php: reading and the terms gate');
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwA['id']]]);
T::eq(['ok' => true, 'sites' => [], 'engine' => 'iperf3', 'terms' => false], $r['json'], 'no sites; Ookla chosen but terms not accepted, so iperf3 is effective');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id']], 'csrf' => str_repeat('4', 64)]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id']]]);
T::ok(($r['json']['ok'] ?? true) === false && str_contains((string)$r['json']['error'], 'terms have not been accepted'), 'terms not accepted: nothing queued, says why');
T::eq(0, $cmds($fwA['id'], 'speedtest_servers'), 'no command queued');
api_fx_setting('speedtest_ookla_terms_accepted_at', date('Y-m-d H:i:s'));
api_fx_setting('speedtest_ookla_terms_accepted_by', 'apicov');

T::group('speedtest_servers.php: discovery');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'reboot']]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'Unknown action', 'an unknown action: 400');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id']]]);
$cid = (int)($r['json']['command_id'] ?? 0);
$row = db()->query("SELECT * FROM firewall_commands WHERE id = {$cid}")->fetch(PDO::FETCH_ASSOC);
T::ok(($r['json']['ok'] ?? false) === true && $row && $row['action'] === 'speedtest_servers' && (int)$row['is_raw'] === 0 && $row['risk_level'] === 'LOW', 'discover queues the read-only structured action');
T::eq((int)$scoped['user_id'], (int)$row['queued_by_user_id'], 'attributed to the user who asked');
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwA['id'], 'command_id' => $cid]]);
T::eq(['ok' => true, 'done' => false, 'status' => 'pending'], $r['json'], 'polling a pending request: not done');
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwA['id'], 'command_id' => 2000000000]]);
T::eq(404, $r['status'], 'polling an unknown request: 404');
$r = api_req('api/speedtest_servers.php', $admin, ['get' => ['firewall_id' => $fwB['id'], 'command_id' => $cid]]);
T::eq(404, $r['status'], 'a request id is only found under its own firewall');
db()->prepare("UPDATE firewall_commands SET status = 'completed', result = ? WHERE id = ?")->execute([
    "noise\n" . json_encode(['servers' => [
        ['id' => '4711', 'name' => 'Example Fiber', 'location' => 'Springfield', 'country' => 'US', 'host' => 'speed.example.com:8080'],
        ['id' => 'x1', 'name' => 'bad id'],
        ['id' => '99999999', 'name' => 'too large'],
        ['id' => 52, 'name' => 'Second', 'location' => 'Shelbyville', 'country' => 'US', 'host' => 'st2.example.com'],
    ]]), $cid]);
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwA['id'], 'command_id' => $cid]]);
T::ok(($r['json']['done'] ?? false) === true && array_column($r['json']['servers'], 'id') === [4711, 52], 'a completed list: valid servers only, in order');
T::eq([4711, 52], array_column($r['json']['sites'] ?? [], 'server_id'), 'and they are stored as the firewall\'s sites (sorted by name)');
T::eq(2, (int)api2_val('SELECT COUNT(*) FROM firewall_speedtest_sites WHERE firewall_id = ?', [$fwA['id']]), 'two site rows');
// A failed discovery says why and stores nothing.
$r2 = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id']]]);
$cid2 = (int)$r2['json']['command_id'];
db()->prepare("UPDATE firewall_commands SET status = 'failed', result = ? WHERE id = ?")->execute(['{"error":"not_installed"}', $cid2]);
$r = api_req('api/speedtest_servers.php', $scoped, ['get' => ['firewall_id' => $fwA['id'], 'command_id' => $cid2]]);
T::ok(($r['json']['ok'] ?? true) === false && str_contains((string)$r['json']['error'], 'not on this firewall yet') && $r['json']['sites'] === [], 'Ookla CLI missing: explained, no sites returned');

T::group('speedtest_servers.php: selecting sites');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'select', 'server_ids' => ['4711', '999', '-3', 'x']]]);
T::ok(($r['json']['ok'] ?? false) === true && $r['json']['selected'] === 1, 'only known sites are selected');
T::eq([4711 => true, 52 => false], array_column($r['json']['sites'], 'selected', 'server_id'), 'selected site listed first');
T::eq(1, (int)api2_val("SELECT COUNT(*) FROM audit_log WHERE action = 'firewall.speedtest_sites' AND firewall_id = ?", [$fwA['id']]), 'the selection is audited');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'select']]);
T::eq(0, $r['json']['selected'] ?? null, 'selecting none clears the selection');

T::group('speedtest_servers.php: run against one site');
$r = api_req('api/speedtest_servers.php', $readonly, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'run', 'server_id' => 4711]]);
T::eq(403, $r['status'], 'read-only: refused before anything else');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'run', 'server_id' => 1234]]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'Unknown site'), 'a site the firewall never reported: refused');
db()->prepare('UPDATE firewalls SET speedtest_engine = NULL WHERE id = ?')->execute([$fwA['id']]);
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'run', 'server_id' => 4711]]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'test engine is iperf3'), 'iperf3 engine: a site test is refused');
db()->prepare("UPDATE firewalls SET speedtest_engine = 'ookla' WHERE id = ?")->execute([$fwA['id']]);
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'run', 'server_id' => 4711]]);
$runId = (int)($r['json']['command_id'] ?? 0);
$cmd = (string)api2_val('SELECT command FROM firewall_commands WHERE id = ?', [$runId]);
T::ok(($r['json']['ok'] ?? false) === true && $cmd === 'run_speedtest engine=ookla ookla_server=4711', 'queued as the agent word with the chosen site');
T::ok(api2_val('SELECT last_used_at FROM firewall_speedtest_sites WHERE firewall_id = ? AND server_id = 4711', [$fwA['id']]) !== null, 'the site is marked used');
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'run', 'server_id' => 52]]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'already queued'), 'a second test while one is queued: refused');
// An agent too old for chosen sites.
db()->prepare("INSERT INTO firewall_speedtest_sites (firewall_id, engine, server_id, name) VALUES (?, 'ookla', 4711, 'Example Fiber')")->execute([$fwOld['id']]);
$r = api_req('api/speedtest_servers.php', $scoped, ['post' => ['firewall_id' => $fwOld['id'], 'action' => 'run', 'server_id' => 4711]]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'update the agent'), 'an agent before Ookla support: told to update, nothing queued');
T::eq(0, $cmds($fwOld['id'], 'speedtest_run'), 'no command for the old agent');

// ---------------------------------------------------------------------------------------------------------------------
T::group('trigger_speedtest.php');
$r = api_req('api/trigger_speedtest.php', null, ['get' => ['firewall_id' => $fwB['id']], 'post' => []]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/trigger_speedtest.php', $readonly, ['get' => ['firewall_id' => $fwB['id']], 'post' => []]);
T::eq(403, $r['status'], 'read-only: 403 (command.diagnostic)');
$r = api_req('api/trigger_speedtest.php', $tech, ['get' => ['firewall_id' => $fwB['id']]]);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/trigger_speedtest.php', $tech, ['get' => ['firewall_id' => $fwB['id']], 'post' => [], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/trigger_speedtest.php', $tech, ['post' => []]);
T::eq(400, $r['status'], 'no firewall: 400');
$r = api_req('api/trigger_speedtest.php', $scoped, ['get' => ['firewall_id' => $fwB['id']], 'post' => []]);
T::eq(404, $r['status'], 'out of scope: 404');
$r = api_req('api/trigger_speedtest.php', $tech, ['get' => ['firewall_id' => 2000000000], 'post' => []]);
T::eq(404, $r['status'], 'unknown firewall: 404');
$r = api_req('api/trigger_speedtest.php', $scoped, ['get' => ['firewall_id' => $fwOff['id']], 'post' => []]);
T::eq('Firewall is not online', $r['json']['error'] ?? null, 'an offline firewall: refused');
$r = api_req('api/trigger_speedtest.php', $tech, ['get' => ['firewall_id' => $fwB['id']], 'post' => []]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['hostname'] === $fwB['hostname'], 'queued for an online firewall');
T::ok(str_starts_with((string)api2_val("SELECT command FROM firewall_commands WHERE firewall_id = ? AND action = 'speedtest_run'", [$fwB['id']]), 'run_speedtest servers='), 'iperf3 engine: the iperf3 word with servers');
$r = api_req('api/trigger_speedtest.php', $tech, ['get' => ['firewall_id' => $fwB['id']], 'post' => []]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'already queued'), 'a second request within five minutes is refused');
T::eq(1, $cmds($fwB['id'], 'speedtest_run'), 'still one command');

// ---------------------------------------------------------------------------------------------------------------------
T::group('run_bandwidth_test.php');
$fwC = api_fx_firewall('st-c', $custA, ['agent_version' => '1.9.3']);
api_fx_on_cleanup('DELETE FROM bandwidth_tests WHERE firewall_id = ?', [$fwC['id']]);
$r = api_req('api/run_bandwidth_test.php', $readonly, ['post' => ['firewall_id' => $fwC['id']]]);
T::eq(403, $r['status'], 'read-only: 403');
$r = api_req('api/run_bandwidth_test.php', $tech, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/run_bandwidth_test.php', $tech, ['post' => ['firewall_id' => $fwC['id']], 'csrf' => 'nope']);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
$r = api_req('api/run_bandwidth_test.php', $tech, ['post' => ['firewall_id' => 0]]);
T::eq('Missing firewall ID', $r['json']['error'] ?? null, 'no firewall: refused');
$r = api_req('api/run_bandwidth_test.php', $scoped, ['post' => ['firewall_id' => $fwB['id']]]);
T::eq(404, $r['status'], 'out of scope: 404');
$r = api_req('api/run_bandwidth_test.php', $tech, ['post' => ['firewall_id' => 2000000000]]);
T::eq('Firewall not found', $r['json']['error'] ?? null, 'unknown firewall: not found');
$r = api_req('api/run_bandwidth_test.php', $tech, ['post' => ['firewall_id' => $fwOff['id']]]);
T::eq('Firewall is not online', $r['json']['error'] ?? null, 'offline: refused');
$r = api_req('api/run_bandwidth_test.php', $scoped, ['post' => ['firewall_id' => $fwC['id']]]);
$tid = (int)($r['json']['test_id'] ?? 0);
T::ok(($r['json']['success'] ?? false) === true && api2_val('SELECT test_status FROM bandwidth_tests WHERE id = ?', [$tid]) === 'running', 'a running test row is recorded');
T::eq(1, $cmds($fwC['id'], 'speedtest_run'), 'and a speed test is queued');
$r = api_req('api/run_bandwidth_test.php', $scoped, ['post' => ['firewall_id' => $fwC['id']]]);
T::eq('Bandwidth test already running', $r['json']['error'] ?? null, 'a second one while running: refused');
// ---------------------------------------------------------------------------------------------------------------------
T::group('result readers');
$ins = db()->prepare("INSERT INTO bandwidth_tests (firewall_id, test_type, test_status, download_speed, upload_speed, latency, test_server, streams, local_cpu_percent, engine, tested_at)
                      VALUES (?, 'scheduled', ?, ?, ?, ?, ?, 8, 40, ?, ?)");
$ins->execute([$fwB['id'], 'completed', 900.5, 450.25, 3.5, 'Example Fiber #4711', 'ookla', date('Y-m-d H:i:s', time() - 3600)]);
$ins->execute([$fwB['id'], 'completed', 100.0, 50.0, 9.0, 'iperf.example.com', 'iperf3', date('Y-m-d H:i:s', time() - 7200)]);
$ins->execute([$fwB['id'], 'failed', null, null, null, 'iperf.example.com', 'iperf3', date('Y-m-d H:i:s', time() - 1800)]);
$ins->execute([$fwB['id'], 'completed', 10.0, 5.0, 20.0, 'old', 'iperf3', date('Y-m-d H:i:s', time() - 20 * 86400)]);
db()->prepare('UPDATE firewalls SET wan_link_down_mbps = 1000, wan_link_up_mbps = 0 WHERE id = ?')->execute([$fwB['id']]);

$r = api_req('api/get_speedtest.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'days' => 7]]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['count'] === 2 && $r['json']['data'][1]['download_mbps'] === 900.5, 'get_speedtest: completed tests in the window, oldest first, numbers typed');
$r = api_req('api/get_speedtest.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'days' => 500]]);
T::eq(3, $r['json']['count'] ?? null, 'days is clamped to 90');
T::eq(400, api_req('api/get_speedtest.php', $readonly, ['get' => []])['status'], 'no firewall: 400');
T::eq(404, api_req('api/get_speedtest.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');
T::ok(in_array(api_req('api/get_speedtest.php', null, ['get' => ['firewall_id' => $fwB['id']]])['status'], [401, 302], true), 'anonymous: refused');

$r = api_req('api/get_speedtest_data.php', $readonly, ['get' => ['firewall_id' => $fwB['id']]]);
$st = $r['json']['stats'] ?? [];
T::ok($r['json']['timeframe'] === '24h' && $st['count'] === 2 && (float)$st['download_max'] === 900.5 && (float)$st['upload_min'] === 50.0, 'get_speedtest_data 24h: min/max over the window');
T::ok(isset($r['json']['data'][0]['download_formatted'], $st['download_avg_formatted']), 'with formatted speeds');
$r = api_req('api/get_speedtest_data.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'timeframe' => '30d']]);
T::eq(3, $r['json']['stats']['count'] ?? null, '30d includes the older test');
$r = api_req('api/get_speedtest_data.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'timeframe' => '7d']]);
T::eq(2, $r['json']['stats']['count'] ?? null, '7d window');
$r = api_req('api/get_speedtest_data.php', $readonly, ['get' => ['firewall_id' => $fwC['id'], 'timeframe' => "1d'; DROP TABLE x"]]);
T::ok($r['json']['stats']['count'] === 0 && $r['json']['stats']['latest'] === null, 'an unknown timeframe falls back to 24h; no tests: zeroed stats');
T::eq(400, api_req('api/get_speedtest_data.php', $readonly, ['get' => []])['status'], 'no firewall: 400');
T::eq(404, api_req('api/get_speedtest_data.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');

$r = api_req('api/get_speedtest_results.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'hours' => 24]]);
$j = $r['json'] ?? [];
T::ok(($j['success'] ?? false) === true && $j['count'] === 2 && $j['failed_tests'] === 1, 'get_speedtest_results: two completed points and one failed test');
T::eq(['avg' => 500.25, 'peak' => 900.5, 'low' => 100.0, 'measured' => 2.0], array_map('floatval', $j['stats']['download']), 'download summary');
T::eq(['down_mbps' => 1000, 'up_mbps' => null], $j['link'], 'link speeds: zero reads as unknown');
$ook = array_values(array_filter($j['meta'], fn($m) => $m['engine'] === 'ookla'))[0] ?? [];
T::ok(($ook['local_cpu_per_stream'] ?? null) === 5 && $ook['server'] === 'Example Fiber #4711', 'per-point meta: engine, server, CPU per stream');
$r = api_req('api/get_speedtest_results.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'days' => 30]]);
T::eq(3, $r['json']['count'] ?? null, 'days converts to hours');
$r = api_req('api/get_speedtest_results.php', $readonly, ['get' => ['firewall_id' => $fwC['id']]]);
T::eq(['avg' => null, 'peak' => null, 'low' => null, 'measured' => 0], $r['json']['stats']['upload'] ?? null, 'no results: empty summary, not zeros');
T::eq(400, api_req('api/get_speedtest_results.php', $readonly, ['get' => ['firewall_id' => -1]])['status'], 'bad firewall id: 400');
T::eq(404, api_req('api/get_speedtest_results.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');

// ---------------------------------------------------------------------------------------------------------------------
// The capability check only runs outside the CLI SAPI (the file is also the cron job), so it cannot be reached through
// the CLI request runner; the scheduling loop is driven with a scoped session, which keeps it to customer A.
T::group('schedule_speedtest.php (queues for the online firewalls in the caller\'s scope)');
// The scoped technician sees customer A only: fwA has a queued test already, fwOld/fwC/fwPf too or not, fwB is out of scope.
db()->prepare('UPDATE firewalls SET speedtest_interval_hours = 0 WHERE id = ?')->execute([$fwOld['id']]);
$fwD = api_fx_firewall('st-d', $custA, ['agent_version' => '1.9.3', 'speedtest_interval_hours' => 4]);
$fwE = api_fx_firewall('st-e', $custA, ['agent_version' => '1.9.3', 'speedtest_interval_hours' => 4]);
api_fx_on_cleanup('DELETE FROM bandwidth_tests WHERE firewall_id = ?', [$fwE['id']]);
$ins->execute([$fwE['id'], 'completed', 10.0, 5.0, 2.0, 'x', 'iperf3', date('Y-m-d H:i:s', time() - 600)]);
$beforeB = $cmds($fwB['id'], 'speedtest_run');
$r = api_req('api/schedule_speedtest.php', $scoped, ['post' => []]);
T::eq(1, $cmds($fwD['id'], 'speedtest_run'), 'a firewall due a test gets one');
T::eq(0, $cmds($fwE['id'], 'speedtest_run'), 'a firewall tested ten minutes ago is skipped');
T::eq(0, $cmds($fwOld['id'], 'speedtest_run'), 'a firewall with the interval at 0 (disabled) is skipped');
T::eq(0, $cmds($fwOff['id'], 'speedtest_run'), 'an offline firewall is skipped');
T::eq($beforeB, $cmds($fwB['id'], 'speedtest_run'), 'another customer\'s firewall is not touched');
api_req('api/schedule_speedtest.php', $scoped, ['post' => []]);
T::eq(1, $cmds($fwD['id'], 'speedtest_run'), 'running again does not queue a duplicate');

exit(T::summary());
