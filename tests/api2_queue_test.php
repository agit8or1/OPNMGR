<?php
/**
 * api/ coverage, second pass: the command and request queues - admin_queue.php, queue_management.php,
 * request_queue.php, queue_action.php, queue_command.php, cancel_command.php, validate_command.php, and the agent's
 * side (get_commands.php, command_result.php, signed as the agent signs).
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_queue_test.php
 *
 * Database failure handling is driven for real: the table an endpoint needs is renamed for the duration of one
 * request (api2_without_table), so the endpoint meets a genuine PDO error and must answer 500 without detail.
 */

require_once __DIR__ . '/lib/api2_fixtures.php';

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('q-a');
$custB    = api_fx_customer('q-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('q-a', $custA);
$fwB = api_fx_firewall('q-b', $custB);
$fwC = api_fx_firewall('q-c', $custA);

$cmd = function (array $fw, string $status, string $command = 'echo apicov', int $ageMin = 0) {
    db()->prepare("INSERT INTO firewall_commands (firewall_id, command, command_type, description, status, result, created_at, completed_at)
                   VALUES (?, ?, 'shell', 'apicov', ?, ?, NOW() - INTERVAL ? MINUTE, ?)")
        ->execute([$fw['id'], $command, $status, $status === 'completed' ? 'ok' : null, $ageMin,
                   in_array($status, ['completed', 'failed', 'cancelled'], true) ? date('Y-m-d H:i:s', time() - $ageMin * 60) : null]);
    return (int)db()->lastInsertId();
};
$req = function (array $fw, string $status, int $ageMin = 0, ?string $client = null) {
    db()->prepare("INSERT INTO request_queue (firewall_id, client_id, method, path, headers, status, response_status, response_body, created_at, completed_at)
                   VALUES (?, ?, 'GET', '/ui/', '{}', ?, ?, ?, NOW() - INTERVAL ? MINUTE, ?)")
        ->execute([$fw['id'], $client ?? ('apicov-' . bin2hex(random_bytes(6))), $status, $status === 'completed' ? 200 : null,
                   $status === 'completed' ? '<html>ok</html>' : null, $ageMin,
                   in_array($status, ['completed', 'failed'], true) ? date('Y-m-d H:i:s', time() - $ageMin * 60) : null]);
    return (int)db()->lastInsertId();
};
$st = fn(string $t, int $id) => api2_val("SELECT status FROM {$t} WHERE id = ?", [$id]);
$aq = fn(array $u, string $action, array $o = []) => api_req('api/admin_queue.php', $u, ['get' => ['action' => $action] + ($o['get'] ?? [])] + $o);

// =====================================================================================================================
T::group('admin_queue.php: no firewall named means every firewall, never a fixed one');
$pA = $cmd($fwA, 'pending');
$pB = $cmd($fwB, 'pending');
$fA = $cmd($fwA, 'failed');
$rA = $req($fwA, 'pending');
$rB = $req($fwB, 'pending');
$r = $aq($admin, 'get_command_queue', ['get' => ['limit' => 500]]);
$ids = array_column($r['json']['commands'] ?? [], 'id');
T::ok(in_array($pA, array_map('intval', $ids), true) && in_array($pB, array_map('intval', $ids), true), 'the command list without a firewall covers every firewall (it showed firewall 21 only)');
$r = $aq($admin, 'get_command_queue', ['get' => ['firewall_id' => $fwB['id'], 'status' => 'pending']]);
T::eq([$pB], array_map('intval', array_column($r['json']['commands'] ?? [], 'id')), 'with a firewall and a status: just that');
$r = $aq($admin, 'get_request_queue', ['get' => ['limit' => 500]]);
$ids = array_map('intval', array_column($r['json']['requests'] ?? [], 'id'));
T::ok(in_array($rA, $ids, true) && in_array($rB, $ids, true), 'the request list without a firewall covers every firewall');
$r = $aq($admin, 'get_request_queue', ['get' => ['firewall_id' => $fwA['id'], 'status' => 'pending']]);
T::eq([$rA], array_map('intval', array_column($r['json']['requests'] ?? [], 'id')), 'request list filtered by firewall and status');
$r = $aq($admin, 'cancel_command', ['json' => ['id' => $pB]]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $pB) === 'cancelled', 'cancel by id alone works (the queue page sends no firewall)');
$r = $aq($admin, 'cancel_request', ['json' => ['id' => $rB]]);
T::ok(($r['json']['success'] ?? false) === true && $st('request_queue', $rB) === 'cancelled', 'cancel a request by id alone');
$r = $aq($admin, 'retry_command', ['post' => ['command_id' => $fA]]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $fA) === 'pending', 'retry by id alone');
$r = $aq($admin, 'delete_command', ['json' => ['id' => $pB]]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $pB) === false, 'delete by id alone');
$r = $aq($admin, 'delete_request', ['json' => ['id' => $rB]]);
T::ok(($r['json']['success'] ?? false) === true && $st('request_queue', $rB) === false, 'delete a request by id alone');
$keep = $cmd($fwB, 'failed');
$r = $aq($admin, 'clear_command_queue', ['json' => []]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'Missing firewall ID' && $st('firewall_commands', $keep) === 'failed', 'clearing without a firewall is refused, nothing deleted');
$r = $aq($admin, 'clear_request_queue', ['json' => ['status' => 'pending']]);
T::ok($r['status'] === 400 && $st('request_queue', $rA) === 'pending', 'clearing requests without a firewall is refused');
$r = $aq($admin, 'clear_request_queue', ['json' => ['firewall_id' => $fwA['id'], 'status' => 'pending']]);
T::ok(($r['json']['cleared_count'] ?? null) === 1 && $st('request_queue', $rA) === false, 'clearing one firewall\'s pending requests');
$r = $aq($admin, 'clear_request_queue', ['json' => ['firewall_id' => $fwA['id'], 'status' => 'nope']]);
T::eq(400, $r['status'], 'an unknown status: 400');
$r = $aq($admin, 'clear_command_queue', ['json' => ['firewall_id' => $fwB['id']]]);
T::ok(($r['json']['cleared_count'] ?? 0) >= 1 && (int)api2_val('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ?', [$fwB['id']]) === 0, 'clearing all of one firewall\'s commands');
$r = $aq($admin, 'get_queue_summary', []);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['firewall_id'] === null && (int)$r['json']['command_summary']['total_commands'] >= 2, 'the summary without a firewall counts every firewall');
$r = $aq($admin, 'get_recent_activity', ['get' => ['hours' => 100000]]);
T::ok(($r['json']['hours'] ?? null) === 720 && count($r['json']['recent_activity']) >= 1, 'recent activity across firewalls; hours capped at 30 days');

T::group('admin_queue.php: refusals');
foreach (['cancel_command', 'cancel_request', 'delete_command', 'delete_request', 'clear_command_queue', 'clear_request_queue', 'purge_old_commands'] as $a) {
    $r = $aq($admin, $a, ['json' => ['id' => $pA, 'firewall_id' => $fwA['id']], 'csrf' => str_repeat('6', 64)]);
    T::eq(403, $r['status'], "{$a}: wrong CSRF token, 403");
}
$r = $aq($admin, 'retry_command', ['post' => ['command_id' => $pA], 'csrf' => false]);
T::eq(403, $r['status'], 'retry_command: no CSRF token, 403');
foreach (['cancel_request' => 'Missing request ID', 'delete_command' => 'Missing command ID', 'delete_request' => 'Missing request ID'] as $a => $msg) {
    $r = $aq($admin, $a, ['json' => ['firewall_id' => $fwA['id']]]);
    T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === $msg, "{$a}: no id, 400");
}
$r = $aq($admin, 'retry_command', ['post' => []]);
T::eq(400, $r['status'], 'retry_command: no id, 400');
$r = $aq($admin, 'delete_request', ['json' => ['id' => 2000000000]]);
T::eq(404, $r['status'], 'delete_request: unknown id, 404');
$r = $aq($admin, 'delete_command', ['json' => ['id' => $pA, 'firewall_id' => $fwB['id']]]);
T::ok($r['status'] === 404 && $st('firewall_commands', $pA) === 'pending', 'a command named under the wrong firewall is not deleted');
$r = $aq($tech, 'get_command_queue', []);
T::eq(403, $r['status'], 'a technician: 403 (administrator only)');
$r = $aq($admin, 'nope', []);
T::eq(400, $r['status'], 'unknown action: 400');

T::group('admin_queue.php: purge and global summary');
$old1 = $cmd($fwA, 'completed', 'echo old', 9 * 1440);
$old2 = $cmd($fwA, 'failed', 'echo old', 20 * 1440);
$old3 = $cmd($fwA, 'cancelled', 'echo old', 20 * 1440);
$young = $cmd($fwA, 'failed', 'echo young', 9 * 1440);
$r = $aq($admin, 'get_global_queue_summary', []);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['purgeable_total'] >= 3, 'the global summary counts what a purge would remove');
$r = $aq($admin, 'purge_old_commands', ['json' => ['retention_days' => 7]]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['purged']['completed'] >= 1 && $r['json']['purged']['failed'] >= 1 && $r['json']['purged']['cancelled'] >= 1, 'purge removes old completed, failed and cancelled commands');
T::ok($st('firewall_commands', $old1) === false && $st('firewall_commands', $old2) === false && $st('firewall_commands', $old3) === false, 'the old rows are gone');
T::eq('failed', $st('firewall_commands', $young), 'a failed command inside twice the retention is kept');

T::group('admin_queue.php: a database failure is a 500 without detail');
$dbFail = fn(array $r) => $r['status'] === 500 && ($r['json']['error'] ?? '') === 'Internal server error' && !str_contains($r['body'], 'SQLSTATE');
api2_without_table('firewall_commands', function () use ($aq, $admin, $fwA, $dbFail) {
    foreach (['get_command_queue' => [], 'get_queue_summary' => [], 'get_recent_activity' => [], 'get_global_queue_summary' => []] as $a => $o) {
        T::ok($dbFail($aq($admin, $a, $o)), "{$a}: 500, no SQL in the answer");
    }
    foreach (['cancel_command', 'delete_command', 'clear_command_queue', 'purge_old_commands'] as $a) {
        T::ok($dbFail($aq($admin, $a, ['json' => ['id' => 1, 'firewall_id' => $fwA['id']]])), "{$a}: 500");
    }
    T::ok($dbFail($aq($admin, 'retry_command', ['post' => ['command_id' => 1]])), 'retry_command: 500');
});
api2_without_table('request_queue', function () use ($aq, $admin, $fwA, $dbFail) {
    T::ok($dbFail($aq($admin, 'get_request_queue', [])), 'get_request_queue: 500');
    foreach (['cancel_request', 'delete_request', 'clear_request_queue'] as $a) {
        T::ok($dbFail($aq($admin, $a, ['json' => ['id' => 1, 'firewall_id' => $fwA['id']]])), "{$a}: 500");
    }
});

// =====================================================================================================================
T::group('queue_management.php');
$qm = fn(?array $u, string $action, array $o = []) => api_req('api/queue_management.php', $u, ['get' => ['action' => $action] + ($o['get'] ?? [])] + $o);
$q1 = $req($fwA, 'failed', 30);
$q2 = $req($fwB, 'failed', 30);
$r = $qm($scoped, 'get_queue_status', []);
T::eq(404, $r['status'], 'no firewall named: 404, not firewall 21\'s queue');
$r = $qm($scoped, 'get_queue_status', ['get' => ['firewall_id' => $fwA['id']]]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['firewall_id'] === $fwA['id'] && in_array($q1, array_map('intval', array_column($r['json']['recent_requests'], 'id')), true), 'queue status for an in-scope firewall');
T::eq(404, $qm($scoped, 'get_queue_status', ['get' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');
$r = $qm($scoped, 'get_failed_requests', ['get' => ['firewall_id' => $fwA['id'], 'limit' => 0]]);
T::eq([$q1], array_map('intval', array_column($r['json']['failed_requests'] ?? [], 'id')), 'failed requests; limit 0 is raised to 1');
T::eq(404, $qm($scoped, 'get_failed_requests', [])['status'], 'failed requests without a firewall: 404');
// Statistics follow the caller's scope.
$all = $qm($admin, 'get_request_stats', []);
$mine = $qm($scoped, 'get_request_stats', []);
T::ok(($mine['json']['success'] ?? false) === true && (int)$mine['json']['overall_stats']['total_requests'] < (int)$all['json']['overall_stats']['total_requests'], 'a scoped technician\'s statistics leave out other customers\' requests');
$onlyA = (int)api2_val("SELECT COUNT(*) FROM request_queue rq JOIN firewalls f ON f.id = rq.firewall_id WHERE f.customer_id = ? AND rq.created_at > NOW() - INTERVAL 24 HOUR", [$custA]);
T::eq($onlyA, (int)$mine['json']['overall_stats']['total_requests'], 'and count exactly their customer\'s');
T::ok(is_array($mine['json']['hourly_breakdown']), 'with an hourly breakdown');
$r = $qm($tech, 'clear_completed_requests', ['post' => ['firewall_id' => $fwA['id']]]);
T::eq(403, $r['status'], 'a technician cannot clear (system.maintenance)');
$c1 = $req($fwA, 'completed', 5);
$r = $qm($admin, 'clear_completed_requests', ['post' => ['firewall_id' => $fwA['id']], 'csrf' => 'bad']);
T::ok($r['status'] === 403 && $st('request_queue', $c1) === 'completed', 'wrong CSRF token: 403');
$r = $qm($admin, 'clear_completed_requests', ['post' => ['firewall_id' => $fwA['id']]]);
T::ok(($r['json']['cleared_count'] ?? 0) === 1 && $st('request_queue', $c1) === false, 'completed requests of one firewall are cleared');
$stale = $req($fwC, 'pending', 20);
$oldDone = $req($fwC, 'completed', 90);
$oldFail = $req($fwC, 'failed', 300);
$r = $qm($admin, 'cleanup_old_requests', ['post' => []]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['timed_out'] >= 1 && $r['json']['completed_removed'] >= 1 && $r['json']['failed_removed'] >= 1, 'cleanup times out stale requests and removes old ones');
T::ok($st('request_queue', $stale) === 'failed' && $st('request_queue', $oldDone) === false && $st('request_queue', $oldFail) === false, 'the stale request is failed, the old ones deleted');
T::eq(400, $qm($readonly, 'bogus', [])['status'], 'unknown action: 400');
api2_without_table('request_queue', function () use ($qm, $admin, $fwA) {
    foreach (['get_queue_status', 'get_failed_requests', 'get_request_stats'] as $a) {
        $r = $qm($admin, $a, ['get' => ['firewall_id' => $fwA['id']]]);
        T::ok($r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE'), "{$a}: database failure, 500");
    }
    foreach (['cleanup_old_requests', 'clear_completed_requests'] as $a) {
        $r = $qm($admin, $a, ['post' => ['firewall_id' => $fwA['id']]]);
        T::ok($r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE'), "{$a}: database failure, 500");
    }
});

// =====================================================================================================================
T::group('request_queue.php');
$rq = fn(?array $u, string $action, array $o = []) => api_req('api/request_queue.php', $u, ['get' => ['action' => $action] + ($o['get'] ?? [])] + $o);
$r = $rq($readonly, 'queue_request', ['post' => ['firewall_id' => $fwA['id']]]);
T::eq(403, $r['status'], 'read-only cannot queue (firewall.manage)');
$r = $rq($scoped, 'queue_request', ['post' => ['firewall_id' => $fwA['id']], 'csrf' => 'bad']);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
$r = $rq($scoped, 'queue_request', ['post' => []]);
T::eq(400, $r['status'], 'no firewall: 400');
$r = $rq($scoped, 'queue_request', ['post' => ['firewall_id' => $fwB['id']]]);
T::eq(404, $r['status'], 'out of scope: 404');
$client = 'apicov-client-' . bin2hex(random_bytes(4));
$r = $rq($scoped, 'queue_request', ['post' => ['firewall_id' => $fwA['id'], 'method' => 'POST', 'path' => '/api/core/firmware/status', 'client_id' => $client,
    'headers' => json_encode(['Accept' => 'application/json', 'Cookie' => 'PHPSESSID=leak', 'Authorization' => 'Basic eA=='])]]);
$row = db()->query('SELECT * FROM request_queue WHERE id = ' . (int)($r['json']['request_id'] ?? 0))->fetch(PDO::FETCH_ASSOC);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['client_id'] === $client && $row && $row['status'] === 'pending' && $row['method'] === 'POST', 'a request is queued for the tunnel');
T::ok(!str_contains((string)$row['headers'], 'PHPSESSID') && !str_contains((string)$row['headers'], 'Basic'), 'the manager\'s cookie and credentials are not forwarded');
foreach (['poll_requests', 'submit_response'] as $a) {
    T::eq(403, $rq($admin, $a, ['post' => []])['status'], "{$a}: not available to signed-in users");
}
T::eq(400, $rq($readonly, 'get_response', [])['status'], 'get_response without a client id: 400');
T::eq(['status' => 'pending'], $rq($readonly, 'get_response', ['get' => ['client_id' => $client]])['json'], 'a pending request');
db()->prepare("UPDATE request_queue SET status = 'completed', response_status = 200, response_headers = '{}', response_body = 'hello' WHERE client_id = ?")->execute([$client]);
T::eq(['status' => 'completed', 'response_status' => 200, 'response_headers' => '{}', 'response_body' => 'hello'], $rq($scoped, 'get_response', ['get' => ['client_id' => $client]])['json'], 'a completed response is returned');
$clientB = 'apicov-client-b-' . bin2hex(random_bytes(4));
$req($fwB, 'completed', 1, $clientB);
$out = $rq($scoped, 'get_response', ['get' => ['client_id' => $clientB]]);
$none = $rq($scoped, 'get_response', ['get' => ['client_id' => 'apicov-none-' . bin2hex(random_bytes(4))]]);
T::ok($out['status'] === $none['status'] && $out['body'] === $none['body'] && $none['json'] === ['status' => 'not_found'], 'another customer\'s response: the same answer as one that does not exist');
T::eq(400, $rq($scoped, 'frob', [])['status'], 'unknown action: 400');
api2_without_table('request_queue', function () use ($rq, $scoped, $fwA, $client) {
    $r = $rq($scoped, 'queue_request', ['post' => ['firewall_id' => $fwA['id']]]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Failed to queue request', 'queue_request: database failure, 500');
    $r = $rq($scoped, 'get_response', ['get' => ['client_id' => $client]]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Failed to get response', 'get_response: database failure, 500');
});

// =====================================================================================================================
T::group('queue_action.php');
$qa = fn(?array $u, array $o) => api_req('api/queue_action.php', $u, $o);
$r = $qa($readonly, ['method' => 'GET']);
T::ok(($r['json']['success'] ?? false) === true && isset($r['json']['actions']['gateway_status']) && !isset($r['json']['actions']['ssh_key_install']), 'the catalogue lists actions, never internal ones');
$r = $qa($tech, ['method' => 'PUT']);
T::eq(405, $r['status'], 'PUT: 405');
$r = $qa($tech, ['json' => ['firewall_id' => $fwA['id'], 'action' => 'gateway_status', 'csrf_token' => 'bad'], 'csrf' => false]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
$r = $qa($tech, ['json' => ['firewall_id' => $fwA['id'], 'action' => '', 'parameters' => 'x']]);
T::eq(400, $r['status'], 'no action: 400');
$r = $qa($tech, ['json' => ['firewall_id' => $fwA['id'], 'action' => 'no_such_action']]);
T::ok($r['status'] === 400 && (int)api2_val("SELECT COUNT(*) FROM audit_log WHERE action = 'command.action' AND firewall_id = ? AND success = 0", [$fwA['id']]) >= 1, 'an unknown action: 400 and audited');
$r = $qa($scoped, ['json' => ['firewall_id' => $fwB['id'], 'action' => 'gateway_status']]);
T::eq(404, $r['status'], 'out of scope: 404');
$r = $qa($readonly, ['json' => ['firewall_id' => $fwA['id'], 'action' => 'gateway_status']]);
T::eq(403, $r['status'], 'read-only may queue nothing');
$r = $qa($scoped, ['json' => ['firewall_id' => $fwA['id'], 'action' => 'gateway_status']]);
$cid = (int)($r['json']['command_id'] ?? 0);
T::ok(($r['json']['success'] ?? false) === true && api2_val('SELECT action FROM firewall_commands WHERE id = ?', [$cid]) === 'gateway_status', 'a structured action is queued');
$r = $qa($admin, ['json' => ['firewall_id' => 2000000000, 'action' => 'gateway_status']]);
T::ok(in_array($r['status'], [400, 404], true) && ($r['json']['success'] ?? true) === false, 'a firewall that does not exist: refused');

// =====================================================================================================================
T::group('queue_command.php (raw shell, administrators)');
$qc = fn(?array $u, array $o) => api_req('api/queue_command.php', $u, $o);
T::eq(401, $qc(null, ['json' => []])['status'], 'anonymous: 401');
T::eq(403, $qc($tech, ['json' => []])['status'], 'technician: 403');
T::eq(405, $qc($admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $qc($admin, ['json' => ['csrf_token' => 'bad'], 'csrf' => false])['status'], 'wrong CSRF token: 403');
api_fx_setting('raw_command_mode', 'off');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'command' => 'uptime', 'confirm_raw' => 1, 'csrf_token' => API_FX_CSRF]]);
T::ok($r['status'] === 403 && str_contains((string)$r['json']['message'], 'disabled'), 'raw mode off: refused');
api_fx_setting('raw_command_mode', 'any');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'csrf_token' => API_FX_CSRF]]);
T::eq(400, $r['status'], 'no command: 400');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'command' => 'uptime', 'csrf_token' => API_FX_CSRF]]);
T::ok($r['status'] === 400 && str_contains((string)$r['json']['message'], 'confirm_raw'), 'without confirmation: 400');
$r = $qc($admin, ['json' => ['firewall_id' => 2000000000, 'command' => 'uptime', 'confirm_raw' => 1, 'csrf_token' => API_FX_CSRF]]);
T::eq(404, $r['status'], 'unknown firewall: 404');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'command' => 'uptime', 'confirm_raw' => 1, 'csrf_token' => API_FX_CSRF]]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['risk'] === 'CRITICAL' && $r['json']['approved'] === false, 'any mode, confirmed: queued as CRITICAL');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'command' => ['uptime'], 'confirm_raw' => 1, 'csrf_token' => API_FX_CSRF]]);
T::eq(400, $r['status'], 'a command that is not a string: 400, not a crash');
api_fx_setting('raw_command_mode', 'approved');
$r = $qc($admin, ['json' => ['firewall_id' => $fwA['id'], 'command' => 'rm -rf / ; echo apicov', 'confirm_raw' => 1, 'csrf_token' => API_FX_CSRF]]);
T::ok($r['status'] === 403 && str_contains((string)$r['json']['message'], 'approved command catalogue'), 'approved mode: an unlisted command is refused');

T::group('validate_command.php');
$vc = fn(?array $u, array $o) => api_req('api/validate_command.php', $u, $o);
T::eq(403, $vc($tech, ['json' => ['command' => 'uptime']])['status'], 'technician: 403');
T::eq(405, $vc($admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $vc($admin, ['json' => ['command' => 'uptime', 'csrf' => 'bad']])['status'], 'wrong CSRF token: 403');
T::eq(400, $vc($admin, ['json' => ['command' => '  ']])['status'], 'empty command: 400');
$r = $vc($admin, ['json' => ['command' => 'rm -rf / ; echo apicov']]);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['mode'] === 'approved' && $r['json']['accepted'] === false && $r['json']['requires_confirmation'] === true, 'approved mode: an unlisted command would be refused');
api_fx_setting('raw_command_mode', 'any');
$r = $vc($admin, ['json' => ['command' => 'uptime']]);
T::ok($r['json']['accepted'] === true && $r['json']['risk_level'] === 'CRITICAL', 'any mode: accepted as CRITICAL');
api_fx_setting('raw_command_mode', 'off');

// =====================================================================================================================
T::group('cancel_command.php');
$cc = fn(?array $u, array $o) => api_req('api/cancel_command.php', $u, $o);
$pc = $cmd($fwA, 'pending');
$done = $cmd($fwA, 'completed');
$pcB = $cmd($fwB, 'sent');
T::eq(403, $cc($readonly, ['json' => ['command_id' => $pc]])['status'], 'read-only: 403 (command.cancel)');
T::eq(403, $cc($tech, ['json' => ['command_id' => $pc, 'csrf' => 'bad']])['status'], 'wrong CSRF token: 403');
T::eq(400, $cc($tech, ['json' => ['command_id' => 0]])['status'], 'no id: 400');
$out = $cc($scoped, ['json' => ['command_id' => $pcB]]);
$none = $cc($scoped, ['json' => ['command_id' => 2000000000]]);
T::ok($out['status'] === 404 && $out['body'] === $none['body'] && $st('firewall_commands', $pcB) === 'sent', 'another customer\'s command: the same 404 as a missing one, untouched');
T::eq(400, $cc($scoped, ['json' => ['command_id' => $done]])['status'], 'a completed command cannot be cancelled');
$r = $cc($scoped, ['json' => ['command_id' => $pc]]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $pc) === 'cancelled', 'an in-scope pending command is cancelled');
api2_without_table('firewall_commands', function () use ($cc, $tech, $pc) {
    $r = $cc($tech, ['json' => ['command_id' => $pc]]);
    T::ok($r['status'] === 500 && ($r['json']['error'] ?? '') === 'Internal server error', 'database failure: 500');
});

// =====================================================================================================================
T::group('get_commands.php / command_result.php (signed agent requests)');
$sent = $cmd($fwA, 'sent', 'uptime');
$otherSent = $cmd($fwB, 'sent', 'uptime');
$r = api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET', 'get' => ['limit' => 1000]]);
$ids = array_map('intval', array_column($r['json']['commands'] ?? [], 'id'));
T::ok(($r['json']['success'] ?? false) === true && in_array($sent, $ids, true) && !in_array($otherSent, $ids, true), 'GET: the firewall\'s own commands only');
$r = api_agent_req('api/get_commands.php', $fwA, ['json' => []]);
T::ok(array_unique(array_column($r['json']['commands'] ?? [], 'status')) === ['sent'], 'POST: only commands sent to it');
T::eq(405, api_agent_req('api/get_commands.php', $fwA, ['method' => 'DELETE', 'raw' => ''])['status'], 'DELETE: 405');
$r = api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET', 'secret' => str_repeat('1', 64)]);
T::ok(in_array($r['status'], [401, 403], true) && !isset($r['json']['commands']), 'signed with the wrong secret: refused');
$nonce = bin2hex(random_bytes(12));
api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET', 'nonce' => $nonce]);
$r = api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET', 'nonce' => $nonce]);
T::ok(in_array($r['status'], [401, 403], true), 'a replayed nonce: refused');
$r = api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET', 'ts' => time() - 3600]);
T::ok(in_array($r['status'], [401, 403], true), 'a stale timestamp: refused');
api2_without_table('firewall_commands', function () use ($fwA) {
    $r = api_agent_req('api/get_commands.php', $fwA, ['method' => 'GET']);
    T::ok($r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE'), 'database failure: 500');
});

T::eq(405, api_agent_req('api/command_result.php', $fwA, ['method' => 'GET'])['status'], 'command_result GET: 405');
T::eq(400, api_agent_req('api/command_result.php', $fwA, ['raw' => 'not json'])['status'], 'not JSON: 400');
T::eq(400, api_agent_req('api/command_result.php', $fwA, ['json' => ['command_id' => $sent]])['status'], 'no result: 400');
$r = api_agent_req('api/command_result.php', $fwA, ['json' => ['command_id' => $otherSent, 'result' => 'success', 'output' => base64_encode('x')]]);
T::ok($r['status'] === 403 && $st('firewall_commands', $otherSent) === 'sent', 'another firewall\'s command cannot be completed');
$r = api_agent_req('api/command_result.php', $fwA, ['json' => ['command_id' => $sent, 'result' => 'failed', 'output' => base64_encode('boom'), 'error_output' => 'exit 1']]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $sent) === 'failed', 'a failure report completes the command as failed');
T::ok((int)api2_val("SELECT COUNT(*) FROM system_logs WHERE firewall_id = ? AND level = 'ERROR' AND message LIKE 'Command completed%'", [$fwA['id']]) >= 1, 'and is logged as an error');
$ok = $cmd($fwA, 'sent', 'uptime');
$r = api_agent_req('api/command_result.php', $fwA, ['json' => ['command_id' => $ok, 'result' => 'success', 'output' => base64_encode('up 3 days')]]);
T::ok(($r['json']['success'] ?? false) === true && $st('firewall_commands', $ok) === 'completed', 'a success report completes it');

exit(T::summary());
