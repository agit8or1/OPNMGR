<?php
/**
 * Staff-facing api/ readers and the administration queue: api/admin_queue.php, api/health_monitor.php,
 * api/tunnel_status.php, api/get_update_status.php, api/get_command_log.php, api/system_info.php,
 * api/manage_tasks.php and api/search.php.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_covapi && DB_NAME=opnsense_fw_test_covapi php tests/api_admin_queue_test.php
 *
 * Each is driven as an anonymous caller, as each role, and as a technician limited to one customer: answers must
 * come from the user's customer scope, a firewall outside it must look exactly like one that does not exist, state
 * changes need the CSRF token, and bad input is a 4xx rather than a database error. The host commands the service
 * view runs (systemctl, df, free, top) are stand-ins first on PATH.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

$acme  = api_fx_customer('Acme');
$birch = api_fx_customer('Birch');
$fwA = api_fx_firewall('acme', $acme);
$fwB = api_fx_firewall('birch', $birch, ['last_checkin' => date('Y-m-d H:i:s', time() - 7200)]);
$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$scoped = api_fx_user('technician');
$readonly = api_fx_user('readonly');
scope_set_customers($scoped['user_id'], [$acme]);

$col = function (string $sql, array $p = []) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchColumn(); };
$cmd = function (int $fw, string $status, string $text = 'echo apicov', ?string $completedAgo = null) {
    db()->prepare('INSERT INTO firewall_commands (firewall_id, command, command_type, description, status, result, completed_at)
                   VALUES (?, ?, "shell", "apicov", ?, ?, ' . ($completedAgo ? 'DATE_SUB(NOW(), INTERVAL ' . $completedAgo . ')' : 'NULL') . ')')
        ->execute([$fw, $text, $status, $status === 'pending' ? null : 'out']);
    return (int)db()->lastInsertId();
};
$rq = function (int $fw, string $status, string $headers = '{}') {
    db()->prepare("INSERT INTO request_queue (firewall_id, client_id, method, path, headers, status) VALUES (?, ?, 'GET', '/ui/', ?, ?)")
        ->execute([$fw, 'apicov-' . bin2hex(random_bytes(4)), $headers, $status]);
    return (int)db()->lastInsertId();
};

// ---------------------------------------------------------------------------------------------------------------------
T::group('admin_queue.php: administrators only');
$r = api_req('api/admin_queue.php', null, ['get' => ['action' => 'get_queue_summary', 'firewall_id' => $fwA['id']]]);
T::eq(401, $r['status'], 'anonymous: 401');
foreach (['technician' => $tech, 'readonly' => $readonly] as $role => $s) {
    $r = api_req('api/admin_queue.php', $s, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id']]]);
    T::ok($r['status'] === 403 && !isset($r['json']['commands']), "{$role}: 403, no queue contents");
}
$pend = $cmd($fwA['id'], 'pending');
$r = api_req('api/admin_queue.php', $tech, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 403 && $col('SELECT status FROM firewall_commands WHERE id = ?', [$pend]) === 'pending', 'a technician cannot cancel a command');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'nope']]);
T::eq(400, $r['status'], 'an unknown action is a 400');

T::group('admin_queue.php: reading the queues');
$done = $cmd($fwA['id'], 'completed');
$fail = $cmd($fwA['id'], 'failed');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id']]]);
T::eq(3, count($r['json']['commands'] ?? []), 'all three commands of the firewall are listed');
$counts = array_column($r['json']['status_counts'] ?? [], 'count', 'status');
T::ok(($counts['pending'] ?? 0) == 1 && ($counts['failed'] ?? 0) == 1, 'with counts per status');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id'], 'status' => 'failed']]);
T::ok(count($r['json']['commands'] ?? []) === 1 && (int)$r['json']['commands'][0]['id'] === $fail, 'a status filter narrows the list');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id'], 'status' => "x' OR 1=1"]]);
T::eq(400, $r['status'], 'an unknown status is a 400');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id'], 'limit' => -5]]);
T::ok($r['status'] === 200 && count($r['json']['commands'] ?? []) === 1, 'a negative limit is clamped to 1, not an SQL error');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_queue', 'firewall_id' => $fwA['id'], 'limit' => 2]]);
T::eq(2, count($r['json']['commands'] ?? []), 'limit=2 returns two');

$reqP = $rq($fwA['id'], 'pending', json_encode(['Accept' => str_repeat('a', 300)]));
$reqD = $rq($fwA['id'], 'completed');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_request_queue', 'firewall_id' => $fwA['id']]]);
T::eq(2, count($r['json']['requests'] ?? []), 'both proxied requests are listed');
$prev = array_column($r['json']['requests'] ?? [], 'headers_preview', 'id');
T::ok(strlen((string)($prev[$reqP] ?? '')) === 100, 'headers are shown as a 100-character preview');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_request_queue', 'firewall_id' => $fwA['id'], 'status' => 'bogus']]);
T::eq(400, $r['status'], 'an unknown request status is a 400');

$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_queue_summary', 'firewall_id' => $fwA['id']]]);
T::ok((int)($r['json']['command_summary']['total_commands'] ?? -1) === 3 && (int)($r['json']['request_summary']['pending_requests'] ?? -1) === 1,
      'the summary counts commands and requests of the firewall');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_recent_activity', 'firewall_id' => $fwA['id'], 'hours' => 1]]);
$types = array_count_values(array_column($r['json']['recent_activity'] ?? [], 'type'));
T::ok(($types['command'] ?? 0) === 3 && ($types['request'] ?? 0) === 2 && ($r['json']['hours'] ?? 0) === 1, 'recent activity merges commands and requests');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_global_queue_summary']]);
T::ok(($r['json']['success'] ?? false) === true && is_int($r['json']['purgeable_total'] ?? null) && array_key_exists('stuck', $r['json']), 'the global summary has its counts');

T::group('admin_queue.php: changing the queues needs the token');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwA['id']], 'csrf' => false]);
T::ok($r['status'] === 403 && $col('SELECT status FROM firewall_commands WHERE id = ?', [$pend]) === 'pending', 'no token: 403, command still pending');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwA['id'], 'csrf' => ['x']], 'csrf' => false]);
T::ok($r['status'] === 403 && ($r['json']['message'] ?? '') === 'Invalid CSRF token', 'a token that is a JSON list is refused with 403, not a fatal error');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwA['id'], 'csrf' => 12345], 'csrf' => false]);
T::eq(403, $r['status'], 'a numeric token is refused with 403');

T::group('admin_queue.php: cancel, delete, retry, clear, purge');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwB['id']]]);
T::ok($r['status'] === 404 && $col('SELECT status FROM firewall_commands WHERE id = ?', [$pend]) === 'pending', 'naming the wrong firewall: 404, nothing cancelled');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $pend, 'firewall_id' => $fwA['id']]]);
T::eq(200, $r['status'], 'a pending command can be cancelled (the update named a column the table does not have)');
$row = db()->query("SELECT status, completed_at FROM firewall_commands WHERE id = {$pend}")->fetch(PDO::FETCH_ASSOC);
T::ok($row['status'] === 'cancelled' && $row['completed_at'] !== null, 'it is cancelled, with the time it ended');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['id' => $done, 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 404 && $col('SELECT status FROM firewall_commands WHERE id = ?', [$done]) === 'completed', 'a completed command cannot be cancelled: 404');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_command'], 'json' => ['firewall_id' => $fwA['id']]]);
T::eq(400, $r['status'], 'no command id: 400, not a 500');

$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_request'], 'json' => ['id' => $reqP, 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 200 && $col('SELECT status FROM request_queue WHERE id = ?', [$reqP]) === 'cancelled', 'a pending proxied request can be cancelled');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'cancel_request'], 'json' => ['id' => $reqD, 'firewall_id' => $fwA['id']]]);
T::eq(404, $r['status'], 'a completed request cannot be cancelled: 404');

$r = api_req('api/admin_queue.php', $admin, ['post' => ['command_id' => $fail, 'firewall_id' => $fwA['id']], 'get' => ['action' => 'retry_command'], 'csrf' => false]);
T::ok($r['status'] === 403 && $col('SELECT status FROM firewall_commands WHERE id = ?', [$fail]) === 'failed', 'retry without the token: 403');
$r = api_req('api/admin_queue.php', $admin, ['post' => ['command_id' => $fail, 'firewall_id' => $fwA['id']], 'get' => ['action' => 'retry_command']]);
$row = db()->query("SELECT status, result FROM firewall_commands WHERE id = {$fail}")->fetch(PDO::FETCH_ASSOC);
T::ok($r['status'] === 200 && $row['status'] === 'pending' && $row['result'] === null, 'retry puts a failed command back to pending and clears its result');
$r = api_req('api/admin_queue.php', $admin, ['post' => ['command_id' => 999999999, 'firewall_id' => $fwA['id']], 'get' => ['action' => 'retry_command']]);
T::eq(404, $r['status'], 'retrying a command that does not exist: 404');

$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'delete_command'], 'json' => ['id' => $done, 'firewall_id' => $fwB['id']]]);
T::ok($r['status'] === 404 && (bool)$col('SELECT COUNT(*) FROM firewall_commands WHERE id = ?', [$done]), 'deleting under the wrong firewall: 404, row kept');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'delete_command'], 'json' => ['id' => $done, 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 200 && !(bool)$col('SELECT COUNT(*) FROM firewall_commands WHERE id = ?', [$done]), 'delete removes the command');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'delete_request'], 'json' => ['id' => $reqD, 'firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 200 && !(bool)$col('SELECT COUNT(*) FROM request_queue WHERE id = ?', [$reqD]), 'delete removes the request');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'delete_request'], 'json' => ['id' => $reqD, 'firewall_id' => $fwA['id']]]);
T::eq(404, $r['status'], 'deleting it again: 404');

$cmd($fwA['id'], 'failed');
$cmd($fwB['id'], 'failed');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'clear_command_queue'], 'json' => ['firewall_id' => $fwA['id'], 'status' => ['failed']]]);
T::eq(400, $r['status'], 'clearing with a status that is not text: 400');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'clear_command_queue'], 'json' => ['firewall_id' => $fwA['id'], 'status' => 'failed']]);
T::eq(1, $r['json']['cleared_count'] ?? null, 'clearing failed commands removes exactly the failed one');
T::ok((int)$col("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND status = 'failed'", [$fwB['id']]) === 1, 'another firewall\'s queue is untouched');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'clear_request_queue'], 'json' => ['firewall_id' => $fwA['id']]]);
T::ok(($r['json']['cleared_count'] ?? null) === 1 && (int)$col('SELECT COUNT(*) FROM request_queue WHERE firewall_id = ?', [$fwA['id']]) === 0, 'clearing all requests empties that firewall\'s request queue');

$old = $cmd($fwA['id'], 'completed', 'echo old', '30 DAY');
$recent = $cmd($fwA['id'], 'completed', 'echo recent', '1 HOUR');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'purge_old_commands'], 'json' => ['retention_days' => 7], 'csrf' => false]);
T::ok($r['status'] === 403 && (bool)$col('SELECT COUNT(*) FROM firewall_commands WHERE id = ?', [$old]), 'purge without the token: 403, nothing removed');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'purge_old_commands'], 'json' => ['retention_days' => 7]]);
T::ok(($r['json']['success'] ?? false) === true && ($r['json']['purged']['completed'] ?? 0) >= 1, 'purge reports what it removed');
T::ok(!(bool)$col('SELECT COUNT(*) FROM firewall_commands WHERE id = ?', [$old]) && (bool)$col('SELECT COUNT(*) FROM firewall_commands WHERE id = ?', [$recent]),
      'a 30-day-old completed command is purged, an hour-old one is kept');

// ---------------------------------------------------------------------------------------------------------------------
T::group('health_monitor.php: customer scope and host checks');
$r = api_req('api/health_monitor.php', null, ['get' => ['action' => 'get_firewall_status']]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/health_monitor.php', $readonly, ['get' => ['action' => 'nope']]);
T::eq(400, $r['status'], 'an unknown action is a 400');
$ids = fn($r) => array_map('intval', array_column($r['json']['firewalls'] ?? [], 'id'));
$r = api_req('api/health_monitor.php', $scoped, ['get' => ['action' => 'get_firewall_status']]);
T::ok(in_array($fwA['id'], $ids($r), true) && !in_array($fwB['id'], $ids($r), true), 'a technician limited to Acme sees Acme\'s firewall and not Birch\'s');
$r = api_req('api/health_monitor.php', $admin, ['get' => ['action' => 'get_firewall_status']]);
T::ok(in_array($fwA['id'], $ids($r), true) && in_array($fwB['id'], $ids($r), true), 'an administrator sees both');
$st = array_column($r['json']['firewalls'] ?? [], 'status', 'id');
T::ok(($st[$fwA['id']] ?? '') === 'online' && ($st[$fwB['id']] ?? '') === 'offline', 'status follows the last check-in');
T::ok(api_leaks_none($r['body'], [$fwA['api_key'], $fwA['api_secret'], $fwB['api_key']]), 'no agent credentials in the list');

$r = api_req('api/health_monitor.php', $scoped, ['get' => ['action' => 'get_recent_alerts']]);
T::ok(($r['json']['success'] ?? false) === true && !str_contains($r['body'], $fwB['hostname']), 'Birch\'s offline firewall is not named to the Acme technician');
$r = api_req('api/health_monitor.php', $admin, ['get' => ['action' => 'get_recent_alerts']]);
T::ok(str_contains($r['body'], $fwB['hostname']), 'it is named to an administrator');

$r = api_req('api/health_monitor.php', $readonly, ['get' => ['action' => 'get_system_health']]);
T::ok(in_array($r['json']['overall_health'] ?? '', ['healthy', 'warning', 'critical'], true)
      && isset($r['json']['components']['database'], $r['json']['components']['command_queue'], $r['json']['components']['firewalls']), 'system health has an overall state and its components');
T::ok(!str_contains($r['body'], $fwA['hostname']) && !str_contains($r['body'], $fwB['hostname']), 'and only fleet totals, no firewall names');
$r = api_req('api/health_monitor.php', $readonly, ['get' => ['action' => 'get_performance_metrics']]);
T::ok(isset($r['json']['metrics']['system_load']['1min'], $r['json']['metrics']['commands_per_hour']), 'performance metrics have their fields');
$r = api_req('api/health_monitor.php', $readonly, ['get' => ['action' => 'get_system_info']]);
T::ok(($r['json']['success'] ?? false) === true && isset($r['json']['system_info']['server']['php_version']), 'system info has the server section');
T::ok(api_leaks_none($r['body'], array_filter([(string)getenv('DB_PASS'), (string)getenv('OPNMGR_MASTER_KEY'), (string)getenv('OPNMGR_RELEASE_SIGNING_KEY')])),
      'no database password or key from .env in system info');

$bin = api_fx_stub_bin([
    'systemctl' => 'echo active',
    'df'        => 'printf "Filesystem 1K-blocks Used Available Use%% Mounted\n/dev/x 100 95 5 95%% /\n"',
    'free'      => 'printf "total used\nMem: 1000 850 150\n"',
    'top'       => 'printf "%%Cpu(s): 12.5 us,  1.0 sy\n"',
]);
$path = getenv('PATH');
putenv('PATH=' . $bin . ':/usr/bin:/bin');
$r = api_req('api/health_monitor.php', $readonly, ['get' => ['action' => 'get_service_status']]);
putenv('PATH=' . $path);
$sv = $r['json']['services'] ?? [];
T::ok(($sv['nginx']['status'] ?? '') === 'running' && ($sv['mysql']['status'] ?? '') === 'running', 'services systemctl reports active are running');
T::ok(($sv['disk']['status'] ?? '') === 'critical' && str_contains($sv['disk']['description'] ?? '', '95%'), 'a disk 95% full is critical');
T::ok(($sv['memory']['status'] ?? '') === 'warning' && ($sv['cpu']['status'] ?? '') === 'healthy', 'memory at 85% is a warning, CPU at 12.5% is healthy');
T::ok(str_contains(api_fx_calls($bin), 'systemctl [is-active] [nginx]'), 'the stand-in systemctl was asked, not the host\'s');

// ---------------------------------------------------------------------------------------------------------------------
T::group('tunnel_status.php and get_update_status.php: customer scope');
db()->prepare('UPDATE firewalls SET tunnel_active = 1, tunnel_established = NOW() WHERE id IN (?, ?)')->execute([$fwA['id'], $fwB['id']]);
$r = api_req('api/tunnel_status.php', null);
T::eq(401, $r['status'], 'tunnel_status anonymous: 401');
$tids = fn($r) => array_map('intval', array_column($r['json']['tunnels'] ?? [], 'id'));
$r = api_req('api/tunnel_status.php', $scoped);
T::ok(in_array($fwA['id'], $tids($r), true) && !in_array($fwB['id'], $tids($r), true), 'the Acme technician sees only Acme\'s active tunnel');
T::eq(count($r['json']['tunnels'] ?? []), $r['json']['active_tunnels'] ?? -1, 'active_tunnels counts the listed tunnels');
$r = api_req('api/tunnel_status.php', $admin);
T::ok(in_array($fwB['id'], $tids($r), true), 'an administrator sees Birch\'s tunnel too');

db()->prepare("INSERT INTO updater_commands (firewall_id, command_type, command, description) VALUES (?, 'AGENT_UPDATE', 'x', 'apicov A'), (?, 'AGENT_UPDATE', 'x', 'apicov B')")->execute([$fwA['id'], $fwB['id']]);
$r = api_req('api/get_update_status.php', null);
T::eq(401, $r['status'], 'get_update_status anonymous: 401');
$r = api_req('api/get_update_status.php', $scoped);
$fids = array_map('intval', array_column($r['json']['firewalls'] ?? [], 'id'));
$hist = array_column($r['json']['command_history'] ?? [], 'description');
T::ok(in_array($fwA['id'], $fids, true) && !in_array($fwB['id'], $fids, true), 'firewalls are limited to the technician\'s customer');
T::ok(in_array('apicov A', $hist, true) && !in_array('apicov B', $hist, true), 'and so is the updater history');
$pc = array_column($r['json']['firewalls'] ?? [], 'pending_updater_commands', 'id');
T::eq(1, (int)($pc[$fwA['id']] ?? 0), 'with the pending updater commands counted');

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_command_log.php');
$cmd($fwB['id'], 'completed', 'echo birch-secret-ish');
$r = api_req('api/get_command_log.php', null, ['get' => ['firewall_id' => $fwA['id']]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/get_command_log.php', $readonly, ['get' => []]);
T::eq(400, $r['status'], 'no firewall id: 400');
$out = api_req('api/get_command_log.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]]);
$missing = api_req('api/get_command_log.php', $scoped, ['get' => ['firewall_id' => 999999999]]);
T::ok($out['status'] === 404 && $out['status'] === $missing['status'] && $out['body'] === $missing['body'], 'another customer\'s firewall answers exactly like one that does not exist');
T::ok(!str_contains($out['body'], 'birch-secret-ish'), 'and shows none of its commands');
$r = api_req('api/get_command_log.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'timezone' => 'Not/AZone']]);
T::ok(($r['json']['timezone'] ?? '') === 'America/New_York' && str_contains($r['body'], 'birch-secret-ish'), 'an unscoped user reads it; an unknown time zone falls back');
$r = api_req('api/get_command_log.php', $readonly, ['get' => ['firewall_id' => $fwB['id'], 'timezone' => 'UTC']]);
T::ok(str_ends_with((string)($r['json']['commands'][0]['created_at_formatted'] ?? ''), 'UTC'), 'times are formatted in the requested zone');

// ---------------------------------------------------------------------------------------------------------------------
T::group('system_info.php, manage_tasks.php, search.php');
$r = api_req('api/system_info.php', null);
T::eq(401, $r['status'], 'system_info anonymous: 401');
$r = api_req('api/system_info.php', $readonly);
T::ok(is_int($r['json']['total_firewalls'] ?? null) && $r['json']['total_firewalls'] >= 2 && isset($r['json']['version'], $r['json']['uptime']), 'system_info has fleet totals, version and uptime');

$r = api_req('api/manage_tasks.php', null);
T::eq(401, $r['status'], 'manage_tasks anonymous: 401');
$r = api_req('api/manage_tasks.php', $tech);
T::ok($r['status'] === 403 && !isset($r['json']['jobs']), 'a technician is refused with 403');
$r = api_req('api/manage_tasks.php', $admin);
T::ok(($r['json']['success'] ?? false) === true && is_array($r['json']['jobs'] ?? null), 'an administrator gets the job list');
$r = api_req('api/manage_tasks.php', $admin, ['method' => 'POST', 'post' => ['task' => 'x']]);
T::eq(405, $r['status'], 'it does not change anything: POST is a 405');

$r = api_req('api/search.php', null, ['get' => ['q' => 'apicov']]);
T::eq(401, $r['status'], 'search anonymous: 401');
$r = api_req('api/search.php', $readonly, ['get' => ['q' => 'a']]);
T::ok(($r['json']['firewalls'] ?? null) === [] && ($r['json']['customers'] ?? null) === [], 'a one-character query returns nothing');
$hits = fn($r) => array_map('intval', array_column($r['json']['firewalls'] ?? [], 'id'));
$r = api_req('api/search.php', $scoped, ['get' => ['q' => api_fx_tag()]]);
T::ok(in_array($fwA['id'], $hits($r), true) && !in_array($fwB['id'], $hits($r), true), 'the Acme technician finds Acme\'s firewall and not Birch\'s');
T::ok(!str_contains($r['body'], 'Birch'), 'nor Birch as a customer');
$r = api_req('api/search.php', $admin, ['get' => ['q' => api_fx_tag(), 'limit' => 1]]);
T::ok(count($r['json']['firewalls'] ?? []) === 1 && ($r['json']['total'] ?? 0) >= 2, 'limit caps the list but the total counts every match');
T::ok(api_leaks_none($r['body'], [$fwA['api_key'], $fwB['api_secret']]), 'no credentials in search results');

// ---------------------------------------------------------------------------------------------------------------------
T::group('admin_queue.php: viewing a command output and a request response');
// The page's "View output" / "View response" buttons called actions the API did not have (answered "Invalid action").
$done = $cmd($fwA['id'], 'completed');
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_output', 'id' => $done]]);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false) === true && ($r['json']['output'] ?? null) === 'out', 'an administrator sees the stored command result');
T::eq(404, api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_output', 'id' => 2000000000]])['status'], 'an unknown command: 404');
T::eq(400, api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_command_output', 'id' => 'x']])['status'], 'a malformed id: 400');
T::ok(api_req('api/admin_queue.php', $tech, ['get' => ['action' => 'get_command_output', 'id' => $done]])['status'] === 403, 'a technician is refused (administrators only)');
$req = $rq($fwA['id'], 'completed');
db()->prepare("UPDATE request_queue SET response_status = 200, response_headers = 'Set-Cookie: PHPSESSID=apicovsecret', response_body = '<html>ok</html>' WHERE id = ?")->execute([$req]);
$r = api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_request_response', 'id' => $req]]);
T::ok(($r['json']['success'] ?? false) === true && str_contains((string)($r['json']['response'] ?? ''), 'Status: 200') && str_contains((string)$r['json']['response'], '<html>ok</html>'),
    'an administrator sees the response status and body');
T::ok(!str_contains($r['body'], 'apicovsecret'), 'response headers (the firewall\'s Set-Cookie) are not returned');
T::eq(404, api_req('api/admin_queue.php', $admin, ['get' => ['action' => 'get_request_response', 'id' => 2000000000]])['status'], 'an unknown request: 404');

exit(T::summary());
