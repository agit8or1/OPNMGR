<?php
/**
 * Agent-facing api/ endpoints: authentication (API key + HMAC signature, inc/agent_auth.php), replay and clock
 * checks, one firewall's credentials never acting on another firewall, input validation and output shape.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_covapi && DB_NAME=opnsense_fw_test_covapi php tests/api_agent_endpoints_test.php
 *
 * Agent authentication runs in its clean-install mode, require_signed: every request here is signed the way the
 * agent signs it, and the unsigned, mis-signed, replayed and stale variants are refused. Nothing is contacted.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

$fwA = api_fx_firewall('agent-a');
$fwB = api_fx_firewall('agent-b');
// A's real credentials presented under B's firewall id.
$aAsB = ['id' => $fwB['id'], 'hardware_id' => $fwA['hardware_id'], 'api_key' => $fwA['api_key'], 'api_secret' => $fwA['api_secret']];
$secrets = [$fwA['api_key'], $fwA['api_secret'], $fwB['api_key'], $fwB['api_secret']];
api_fx_setting('agent_auth_mode', 'require_signed');
api_fx_setting('agent_auth_mode_ack', null);
api_fx_setting('server_url', 'https://manager.example.com');

$col = function (string $sql, array $p = []) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchColumn(); };

// ---------------------------------------------------------------------------------------------------------------------
T::group('agent_config.php: signed GET only, for the caller\'s own firewall');
$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET']);
T::eq(200, $r['status'], 'a correctly signed request is answered');
T::eq(true, $r['json']['success'] ?? null, 'full configuration has success = true');
T::eq($fwA['id'], $r['json']['firewall_id'] ?? null, 'the configuration is for the authenticated firewall');
T::ok(isset($r['json']['ping']['ping_count'], $r['json']['speedtest']), 'it carries ping and speed test sections');
T::ok(api_leaks_none($r['body'], $secrets), 'no API key or signing secret in the response');

$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'get' => ['type' => 'ping']]);
T::ok(($r['json']['data_endpoint'] ?? '') === '/api/agent_ping_data.php' && !isset($r['json']['speedtest']), 'type=ping returns the ping configuration alone');

$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'POST']);
T::eq(405, $r['status'], 'POST is refused with 405');

$a0 = api_max_audit_id();
$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'sign' => false]);
T::eq(401, $r['status'], 'an unsigned request is refused (require_signed)');
T::eq('Authentication failed', $r['json']['message'] ?? null, 'the refusal is the generic message');
T::eq('signature_required', api_last_agent_auth_reason($fwA['id'], $a0), 'the audit log records why');

$a0 = api_max_audit_id();
$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'secret' => str_repeat('x', 43)]);
T::eq(401, $r['status'], 'a request signed with the wrong secret is refused');
T::eq('signature_signature_mismatch', api_last_agent_auth_reason($fwA['id'], $a0), 'recorded as a signature mismatch');

$a0 = api_max_audit_id();
$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'ts' => time() - 3600]);
T::eq(401, $r['status'], 'a request an hour old is refused');
T::eq('signature_stale_timestamp', api_last_agent_auth_reason($fwA['id'], $a0), 'recorded as a stale timestamp');

$nonce = 'replay' . bin2hex(random_bytes(8));
$first = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'nonce' => $nonce]);
$a0 = api_max_audit_id();
$again = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'nonce' => $nonce]);
T::ok($first['status'] === 200 && $again['status'] === 401, 'the same nonce is accepted once and refused the second time');
T::eq('signature_nonce_replay', api_last_agent_auth_reason($fwA['id'], $a0), 'recorded as a replay');

$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'api_key' => 'not-the-key']);
T::eq(401, $r['status'], 'the wrong API key is refused even with a valid signature');

$r = api_agent_req('api/agent_config.php', $aAsB, ['method' => 'GET']);
T::ok(in_array($r['status'], [401, 403], true) && !isset($r['json']['firewall_id']), 'firewall A\'s credentials under firewall B\'s id are refused');

$r = api_agent_req('api/agent_config.php', $fwA, ['method' => 'GET', 'identity' => false]);
T::eq(401, $r['status'], 'no identity at all is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('agent_ping_data.php: stores only valid measurements, for the authenticated firewall');
$pings = fn() => (int)$col('SELECT COUNT(*) FROM firewall_agent_pings WHERE firewall_id = ?', [$fwA['id']]);
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET is refused with 405');
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['raw' => '{not json']);
T::eq(400, $r['status'], 'malformed JSON is refused with 400');

$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => [['latency_ms' => 10]]], 'sign' => false]);
T::ok($r['status'] === 401 && $pings() === 0, 'unsigned: refused, nothing stored');

$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => [['latency_ms' => 15.2], ['latency_ms' => 14.8], ['latency_ms' => 0], ['latency_ms' => 16]]]]);
T::eq(200, $r['status'], 'four valid pings are accepted');
T::eq(4, $pings(), 'four rows are stored');
T::eq(11.5, $r['json']['average_latency_ms'] ?? null, 'the average includes a 0 ms ping, like the stored rows do');
T::ok(($r['json']['min_latency_ms'] ?? null) == 0 && ($r['json']['max_latency_ms'] ?? null) == 16, 'min and max are reported');

$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => 'fast']]);
T::eq(400, $r['status'], 'ping_results that is not a list is a 400, not a fatal error');
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => [['latency_ms' => -5], ['latency_ms' => 'abc'], ['latency_ms' => 9e9], 7, ['other' => 1]]]]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'No valid latency data', 'negative, non-numeric and absurd latencies are not measurements');
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => [['latency_ms' => 3], ['latency_ms' => -1]]]]);
T::ok($r['status'] === 200 && $pings() === 5, 'a mixed batch stores only its valid ping');
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => array_fill(0, 101, ['latency_ms' => 1])]]);
T::ok($r['status'] === 400 && $pings() === 5, 'more than 100 results is refused, nothing stored');
$r = api_agent_req('api/agent_ping_data.php', $fwA, ['json' => ['ping_results' => []]]);
T::eq(400, $r['status'], 'an empty batch is refused');
$r = api_agent_req('api/agent_ping_data.php', $aAsB, ['json' => ['ping_results' => [['latency_ms' => 1]]]]);
T::ok($r['status'] >= 401 && (int)$col('SELECT COUNT(*) FROM firewall_agent_pings WHERE firewall_id = ?', [$fwB['id']]) === 0,
      'A cannot record pings for B');

// ---------------------------------------------------------------------------------------------------------------------
T::group('agent_speedtest_result.php: validated numbers and location');
$speeds = fn() => (int)$col('SELECT COUNT(*) FROM firewall_speedtest WHERE firewall_id = ?', [$fwA['id']]);
$r = api_agent_req('api/agent_speedtest_result.php', $fwA, ['json' => ['download_mbps' => 465.3, 'upload_mbps' => 95.7, 'ping_ms' => 15.2, 'server_location' => 'Example City']]);
T::eq(200, $r['status'], 'a valid result is stored');
T::ok(($r['json']['download_mbps'] ?? null) == 465.3 && ($r['json']['server_location'] ?? '') === 'Example City', 'the response echoes the stored values');
$row = db()->query("SELECT download_mbps, upload_mbps, server_location FROM firewall_speedtest WHERE firewall_id = {$fwA['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok($row && abs((float)$row['download_mbps'] - 465.3) < 0.01 && $row['server_location'] === 'Example City', 'the row holds what was sent');
foreach ([
    'zero download'          => ['download_mbps' => 0, 'upload_mbps' => 1],
    'non-numeric download'   => ['download_mbps' => 'fast', 'upload_mbps' => 1],
    'negative upload'        => ['download_mbps' => 10, 'upload_mbps' => -1],
    'absurd download'        => ['download_mbps' => 1e12, 'upload_mbps' => 1],
    'negative ping'          => ['download_mbps' => 10, 'upload_mbps' => 1, 'ping_ms' => -3],
    'location as a list'     => ['download_mbps' => 10, 'upload_mbps' => 1, 'server_location' => ['x']],
    'location too long'      => ['download_mbps' => 10, 'upload_mbps' => 1, 'server_location' => str_repeat('L', 300)],
] as $what => $body) {
    $r = api_agent_req('api/agent_speedtest_result.php', $fwA, ['json' => $body]);
    T::ok($r['status'] === 400 && $speeds() === 1, "{$what}: 400, nothing stored");
}
$r = api_agent_req('api/agent_speedtest_result.php', $fwA, ['json' => ['download_mbps' => 10], 'sign' => false]);
T::ok($r['status'] === 401 && $speeds() === 1, 'unsigned: refused, nothing stored');
$r = api_agent_req('api/agent_speedtest_result.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET is refused with 405');

// ---------------------------------------------------------------------------------------------------------------------
T::group('update flag endpoints: check_update_flag, clear_update_flag, check_update_request, update_complete');
db()->prepare('UPDATE firewalls SET update_requested = 1 WHERE id IN (?, ?)')->execute([$fwA['id'], $fwB['id']]);
$r = api_agent_req('api/check_update_flag.php', $fwA, ['method' => 'GET']);
T::eq('1', trim($r['body']), 'check_update_flag reports a requested update as 1');
$r = api_agent_req('api/check_update_flag.php', $fwA, ['method' => 'GET', 'identity' => false]);
T::eq('0', trim($r['body']), 'without an identity it answers 0 and says nothing else');
$r = api_agent_req('api/check_update_flag.php', $fwA, ['method' => 'GET', 'sign' => false]);
T::ok($r['status'] === 401 && trim($r['body']) !== '1', 'unsigned: refused, the flag is not disclosed');

$r = api_agent_req('api/check_update_request.php', $fwA, ['json' => []]);
T::ok(($r['json']['update_requested'] ?? null) === true && str_contains($r['json']['update_command'] ?? '', 'pkg upgrade'), 'check_update_request returns the update command while requested');
$r = api_agent_req('api/check_update_request.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'check_update_request refuses GET');

$r = api_agent_req('api/clear_update_flag.php', $fwA, ['method' => 'GET', 'sign' => false]);
T::ok($r['status'] === 401 && (int)$col('SELECT update_requested FROM firewalls WHERE id = ?', [$fwA['id']]) === 1, 'unsigned clear: refused, flag kept');
$r = api_agent_req('api/clear_update_flag.php', $fwA, ['method' => 'GET']);
T::eq('OK', trim($r['body']), 'clear_update_flag answers OK');
T::eq(0, (int)$col('SELECT update_requested FROM firewalls WHERE id = ?', [$fwA['id']]), 'the flag is cleared for A');
T::eq(1, (int)$col('SELECT update_requested FROM firewalls WHERE id = ?', [$fwB['id']]), 'and B\'s flag is untouched');
$r = api_agent_req('api/clear_update_flag.php', $aAsB, ['method' => 'GET']);
T::ok($r['status'] >= 401 && (int)$col('SELECT update_requested FROM firewalls WHERE id = ?', [$fwB['id']]) === 1, 'A cannot clear B\'s flag');
$r = api_agent_req('api/check_update_request.php', $fwA, ['json' => []]);
T::eq(false, $r['json']['update_requested'] ?? null, 'check_update_request reports no update once cleared');

$r = api_agent_req('api/update_complete.php', $fwA, ['json' => ['success' => false]]);
T::ok(($r['json']['success'] ?? false) === true && $col('SELECT status FROM firewalls WHERE id = ?', [$fwA['id']]) === 'update_failed', 'a failed update is recorded as update_failed');
T::eq('ERROR', $col("SELECT level FROM system_logs WHERE firewall_id = ? AND category = 'system_update' ORDER BY id DESC LIMIT 1", [$fwA['id']]), 'and logged as an error');
$r = api_agent_req('api/update_complete.php', $fwA, ['json' => ['success' => true]]);
T::eq('online', $col('SELECT status FROM firewalls WHERE id = ?', [$fwA['id']]), 'a successful update puts the firewall back online');
$r = api_agent_req('api/update_complete.php', $fwA, ['json' => ['success' => true], 'sign' => false]);
T::eq(401, $r['status'], 'update_complete refuses an unsigned report');

// ---------------------------------------------------------------------------------------------------------------------
T::group('firewall_status.php and check_firewall.php');
$r = api_agent_req('api/firewall_status.php', $fwA, ['method' => 'GET']);
T::ok(($r['json']['status'] ?? '') === 'online' && is_int($r['json']['seconds_ago'] ?? null), 'a firewall that just checked in is online');
db()->prepare('UPDATE firewalls SET last_checkin = DATE_SUB(NOW(), INTERVAL 1 HOUR) WHERE id = ?')->execute([$fwA['id']]);
$r = api_agent_req('api/firewall_status.php', $fwA, ['method' => 'GET']);
T::eq('offline', $r['json']['status'] ?? null, 'an hour without a check-in is offline');
T::ok(api_leaks_none($r['body'], $secrets) && !isset($r['json']['hostname']), 'no credentials and no other detail in the status');
$r = api_agent_req('api/firewall_status.php', $fwA, ['method' => 'GET', 'sign' => false]);
T::eq(401, $r['status'], 'unsigned status: refused');

$r = api_agent_req('api/check_firewall.php', $fwA, ['json' => []]);
T::eq(400, $r['status'], 'check_firewall without a hostname is a 400');
$r = api_agent_req('api/check_firewall.php', $fwA, ['json' => ['hostname' => $fwB['hostname'], 'ip_address' => '192.0.2.99']]);
T::ok(($r['json']['exists'] ?? null) === false, 'another firewall\'s hostname is not found for A');
T::eq('198.51.100.20', $col('SELECT ip_address FROM firewalls WHERE id = ?', [$fwB['id']]), 'and B\'s address is not rewritten');
$r = api_agent_req('api/check_firewall.php', $fwA, ['json' => ['hostname' => $fwA['hostname'], 'ip_address' => '192.0.2.44']]);
T::ok(($r['json']['exists'] ?? null) === true && ($r['json']['ip_address'] ?? '') === '192.0.2.44', 'its own hostname with a new address: found and updated');
T::eq('192.0.2.44', $col('SELECT ip_address FROM firewalls WHERE id = ?', [$fwA['id']]), 'the new address is stored');
$r = api_agent_req('api/check_firewall.php', $fwA, ['json' => ['hostname' => $fwA['hostname'], 'ip_address' => 'not-an-address<script>']]);
T::eq('192.0.2.44', $r['json']['ip_address'] ?? null, 'an invalid address is neither stored nor echoed back as the address');
T::eq('192.0.2.44', $col('SELECT ip_address FROM firewalls WHERE id = ?', [$fwA['id']]), 'the stored address is unchanged');
$r = api_agent_req('api/check_firewall.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'check_firewall refuses GET');

// ---------------------------------------------------------------------------------------------------------------------
T::group('update_status.php');
db()->prepare('UPDATE firewalls SET update_requested = 1, last_update_check = NOW() WHERE id = ?')->execute([$fwA['id']]);
$r = api_agent_req('api/update_status.php', $fwA, ['json' => []]);
T::eq(400, $r['status'], 'a report without a status is a 400');
$r = api_agent_req('api/update_status.php', $fwA, ['json' => ['status' => 'updating', 'message' => 'pkg running']]);
T::ok(($r['json']['firewall_status'] ?? '') === 'updating' && $col('SELECT status FROM firewalls WHERE id = ?', [$fwA['id']]) === 'updating', 'updating is recorded');
$r = api_agent_req('api/update_status.php', $fwA, ['json' => ['status' => 'completed', 'message' => 'done']]);
$row = db()->query("SELECT status, update_requested, last_update_check FROM firewalls WHERE id = {$fwA['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok($row['status'] === 'online' && (int)$row['update_requested'] === 0 && $row['last_update_check'] === null, 'completed clears the request and the last check, back online');
T::ok((bool)$col("SELECT COUNT(*) FROM system_logs WHERE firewall_id = ? AND category = 'update' AND message LIKE 'Update status: completed%'", [$fwA['id']]), 'and is logged');
$r = api_agent_req('api/update_status.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'update_status refuses GET');

// ---------------------------------------------------------------------------------------------------------------------
T::group('update_tunnel_status.php: only the caller\'s own queued requests');
$mkReq = function (int $fw) {
    db()->prepare("INSERT INTO request_queue (firewall_id, client_id, method, path, status) VALUES (?, ?, 'GET', '/', 'pending')")->execute([$fw, 'apicov-' . bin2hex(random_bytes(4))]);
    return (int)db()->lastInsertId();
};
$reqA = $mkReq($fwA['id']);
$reqB = $mkReq($fwB['id']);
$r = api_agent_req('api/update_tunnel_status.php', $fwA, ['json' => ['request_id' => $reqA]]);
T::ok(($r['json']['success'] ?? null) === false, 'a report without a status is refused');
$r = api_agent_req('api/update_tunnel_status.php', $fwA, ['json' => ['request_id' => $reqA, 'status' => 'hacked']]);
T::ok(($r['json']['error'] ?? '') === 'Invalid status' && $col('SELECT status FROM request_queue WHERE id = ?', [$reqA]) === 'pending', 'an unknown status is refused');
$r = api_agent_req('api/update_tunnel_status.php', $fwA, ['json' => ['request_id' => $reqA, 'status' => 'processing', 'tunnel_pid' => 4242]]);
T::ok(($r['json']['success'] ?? false) === true && $col('SELECT status FROM request_queue WHERE id = ?', [$reqA]) === 'processing', 'its own request moves to processing');
$r = api_agent_req('api/update_tunnel_status.php', $fwA, ['json' => ['request_id' => $reqB, 'status' => 'failed']]);
T::eq('pending', $col('SELECT status FROM request_queue WHERE id = ?', [$reqB]), 'A naming B\'s request id changes nothing');
$r = api_agent_req('api/update_tunnel_status.php', $fwA, ['json' => ['request_id' => $reqA, 'status' => 'completed'], 'sign' => false]);
T::ok($r['status'] === 401 && $col('SELECT status FROM request_queue WHERE id = ?', [$reqA]) === 'processing', 'unsigned: refused, unchanged');

// ---------------------------------------------------------------------------------------------------------------------
T::group('updater queue: queue_updater_command, check_updater_commands, report_updater_completion');
$r = api_agent_req('api/queue_updater_command.php', $fwA, ['json' => ['command_type' => 'AGENT_UPDATE']]);
T::eq(400, $r['status'], 'queueing without command and description is a 400');
$a0 = api_max_audit_id();
$r = api_agent_req('api/queue_updater_command.php', $fwA, ['json' => ['command_type' => 'COMMAND', 'command' => 'id', 'description' => 'x']]);
T::ok($r['status'] === 400 && (int)$col('SELECT COUNT(*) FROM updater_commands WHERE firewall_id = ?', [$fwA['id']]) === 0, 'a free-form COMMAND is refused, nothing queued');
T::ok((bool)$col("SELECT COUNT(*) FROM audit_log WHERE id > ? AND action = 'command.queue.rejected' AND firewall_id = ?", [$a0, $fwA['id']]), 'and the attempt is audited');
$r = api_agent_req('api/queue_updater_command.php', $fwA, ['json' => ['command_type' => 'AGENT_UPDATE', 'command' => 'update-agent', 'description' => 'apicov update']]);
T::ok(($r['json']['success'] ?? false) === true && ($r['json']['firewall'] ?? '') === $fwA['hostname'], 'AGENT_UPDATE is queued for the authenticated firewall');
$r = api_agent_req('api/queue_updater_command.php', $aAsB, ['json' => ['command_type' => 'AGENT_UPDATE', 'command' => 'x', 'description' => 'x']]);
T::ok($r['status'] >= 401 && (int)$col('SELECT COUNT(*) FROM updater_commands WHERE firewall_id = ?', [$fwB['id']]) === 0, 'A cannot queue for B');
$r = api_agent_req('api/queue_updater_command.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'queue_updater_command refuses GET');

db()->prepare("INSERT INTO updater_commands (firewall_id, command_type, command, description) VALUES (?, 'SYSTEM_UPDATE', 'b-only', 'for B')")->execute([$fwB['id']]);
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET', 'identity' => false]);
T::ok($r['status'] === 400 && str_starts_with($r['body'], 'ERROR:'), 'check_updater_commands without an identity is a 400');
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET']);
T::eq('AGENT_UPDATE:update-agent:apicov update', trim($r['body']), 'A receives its own pending command');
T::eq('sent', $col('SELECT status FROM updater_commands WHERE firewall_id = ?', [$fwA['id']]), 'which is marked sent');
T::ok(!str_contains($r['body'], 'b-only'), 'B\'s command is never handed to A');
$r = api_agent_req('api/check_updater_commands.php', $fwA, ['method' => 'GET']);
T::eq('', trim($r['body']), 'nothing more is pending for A');

$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'exploded', 'result' => 'x']]);
T::ok($r['status'] === 400 && $col('SELECT status FROM updater_commands WHERE firewall_id = ?', [$fwA['id']]) === 'sent', 'an unknown completion status is a 400, not a database error');
$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'success', 'result' => ['a']]]);
T::eq(400, $r['status'], 'a non-text result is a 400');
$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'get' => ['status' => 'success', 'result' => 'agent 9.9.9']]);
T::ok(($r['json']['success'] ?? false) === true && $col('SELECT status FROM updater_commands WHERE firewall_id = ?', [$fwA['id']]) === 'success', 'success is recorded on the sent command');
T::eq('pending', $col('SELECT status FROM updater_commands WHERE firewall_id = ?', [$fwB['id']]), 'B\'s command is untouched');
$r = api_agent_req('api/report_updater_completion.php', $fwA, ['method' => 'GET', 'identity' => false, 'get' => ['status' => 'success']]);
T::eq(400, $r['status'], 'a report without identity is a 400');

// ---------------------------------------------------------------------------------------------------------------------
T::group('record_latency.php');
$r = api_agent_req('api/record_latency.php', $fwA, ['json' => ['latency_ms' => 12.5]]);
T::ok(($r['json']['success'] ?? false) === true && (float)($r['json']['latency_ms'] ?? 0) === 12.5, 'a latency is recorded');
T::eq(1, (int)$col('SELECT COUNT(*) FROM firewall_latency WHERE firewall_id = ?', [$fwA['id']]), 'one row for A');
$r = api_agent_req('api/record_latency.php', $fwA, ['raw' => '']);
T::eq(400, $r['status'], 'an empty body is a 400');
$r = api_agent_req('api/record_latency.php', $fwA, ['json' => ['latency_ms' => 1], 'sign' => false]);
T::ok($r['status'] === 401 && (int)$col('SELECT COUNT(*) FROM firewall_latency WHERE firewall_id = ?', [$fwA['id']]) === 1, 'unsigned: refused, nothing stored');
$r = api_agent_req('api/record_latency.php', $fwA, ['method' => 'GET']);
T::eq(405, $r['status'], 'record_latency refuses GET');

// ---------------------------------------------------------------------------------------------------------------------
T::group('tunnel_connect.php and tunnel_keep_alive.php');
$r = api_agent_req('api/tunnel_keep_alive.php', $fwA, ['json' => []]);
T::ok(($r['json']['success'] ?? null) === false && ($r['json']['message'] ?? '') === 'Tunnel not active', 'keep-alive without an active tunnel says so');

$r = api_agent_req('api/tunnel_connect.php', $fwA, ['json' => ['tunnel_type' => str_repeat('t', 40)]]);
T::ok($r['status'] === 400 && (int)$col('SELECT tunnel_active FROM firewalls WHERE id = ?', [$fwA['id']]) === 0, 'an unknown tunnel_type is a 400 and registers nothing');
$r = api_agent_req('api/tunnel_connect.php', $fwA, ['json' => ['tunnel_type' => ['x']]]);
T::eq(400, $r['status'], 'a non-text tunnel_type is a 400');
$r = api_agent_req('api/tunnel_connect.php', $fwA, ['json' => ['tunnel_type' => 'request_queue']]);
$port = (int)($r['json']['tunnel_port'] ?? 0);
T::ok(($r['json']['success'] ?? false) === true && $port >= 8101 && $port <= 8200, 'a request_queue tunnel gets a port in 8101-8200');
$row = db()->query("SELECT tunnel_active, tunnel_port, tunnel_type, tunnel_client_ip FROM firewalls WHERE id = {$fwA['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok((int)$row['tunnel_active'] === 1 && (int)$row['tunnel_port'] === $port && $row['tunnel_client_ip'] === '198.51.100.20', 'the tunnel is recorded with the caller\'s address');
$r = api_agent_req('api/tunnel_connect.php', $fwA, ['method' => 'PUT']);
T::eq(405, $r['status'], 'tunnel_connect refuses PUT');
$r = api_agent_req('api/tunnel_connect.php', $aAsB, ['json' => ['tunnel_type' => 'ssh']]);
T::ok($r['status'] >= 401 && (int)$col('SELECT COALESCE(tunnel_active, 0) FROM firewalls WHERE id = ?', [$fwB['id']]) === 0, 'A cannot register a tunnel for B');

db()->prepare("UPDATE firewalls SET tunnel_established = '2000-01-01 00:00:00', agent_version = '3.0.0' WHERE id = ?")->execute([$fwA['id']]);
$r = api_agent_req('api/tunnel_keep_alive.php', $fwA, ['json' => []]);
T::ok(($r['json']['success'] ?? false) === true, 'keep-alive on an active tunnel succeeds');
T::ok((string)$col('SELECT tunnel_established FROM firewalls WHERE id = ?', [$fwA['id']]) > '2000-01-01 00:00:00', 'and refreshes the tunnel timestamp');
db()->prepare("UPDATE firewalls SET agent_version = '1.0.0' WHERE id = ?")->execute([$fwA['id']]);
$r = api_agent_req('api/tunnel_keep_alive.php', $fwA, ['json' => []]);
T::ok(($r['json']['agent_restart_required'] ?? false) === true && str_contains($r['json']['restart_command'] ?? '', "'https://manager.example.com/downloads/tunnel_agent.sh'"),
      'an outdated agent is told to restart, from this manager\'s quoted URL');
$r = api_agent_req('api/tunnel_keep_alive.php', $fwA, ['json' => [], 'sign' => false]);
T::eq(401, $r['status'], 'unsigned keep-alive: refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A non-string hardware_id is refused, never a crash');
// trim() on an array threw a TypeError before authentication: the request died with an empty HTTP 200 body. An array
// now counts as a missing id and gets the endpoint's normal refusal (a 4xx, or "0" / success:false on the legacy
// updater endpoints).
foreach (['api/firewall_status.php', 'api/check_update_flag.php', 'api/clear_update_flag.php', 'api/report_updater_completion.php',
          'api/check_updater_commands.php', 'api/agent_config.php'] as $ep) {
    $r = api_req($ep, null, ['get' => ['hardware_id' => ['x']], 'csrf' => false]);
    T::ok($r['status'] < 500 && trim($r['body']) !== '' && !str_contains($r['body'], '"success":true'), "{$ep}: GET hardware_id[] refused (HTTP {$r['status']})");
}
foreach (['api/tunnel_connect.php', 'api/queue_updater_command.php', 'api/record_latency.php', 'api/check_firewall.php',
          'api/update_status.php', 'api/check_update_request.php', 'api/update_complete.php', 'api/update_tunnel_status.php',
          'agent_enroll.php'] as $ep) {
    $r = api_req($ep, null, ['json' => ['hardware_id' => ['x']], 'csrf' => false]);
    T::ok($r['status'] < 500 && trim($r['body']) !== '' && !str_contains($r['body'], '"success":true'), "{$ep}: JSON hardware_id array refused (HTTP {$r['status']})");
}

exit(T::summary());
