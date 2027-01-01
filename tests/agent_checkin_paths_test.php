<?php
/**
 * agent_checkin.php branches no other suite drives, through the real endpoint with signed requests (the way both
 * agents sign every POST):
 *
 *   - request shape: wrong method, unreadable JSON, a check-in without agent_version
 *   - command results: a speed test result is stored (and a failed one recorded as failed), install_updates results
 *     with exit 0, a non-zero exit and no exit marker, a result for another firewall's command
 *   - the four firewalls-row update variants (reboot flag sent or not, network block sent or not), the 1 -> 0 reboot
 *     transition forcing a fresh update check, markup in network fields dropped
 *   - chart telemetry: traffic, system and latency rows, from a payload shaped like the pfSense collector's
 *   - firmware update state: completed, partial, the stuck-update timeout, still updating, stale "updates available"
 *     cleared, the nested opnsense_updates format, the agent's own check time recorded
 *   - check-in interval per agent type and per firewall, a firmware request handed out once, an agent cleanup request
 *   - api/enrollment_key.php: every refusal (anonymous, method, CSRF, no id, unknown firewall, no server address)
 *     and a key bound to the configured address and a stored single-use token
 *
 * Times are relative offsets well away from any boundary (minutes either side of a five-minute rule), never a
 * wall-clock edge.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_checkin_paths_test.php
 */

require_once __DIR__ . '/lib/api_fixtures.php';   // bootstrap, test-database guard, users and signed-in requests

$acp_made = [];
register_shutdown_function(function () use (&$acp_made) {
    foreach ($acp_made as $id) {
        foreach (['firewall_commands', 'firewall_agents', 'agent_request_nonces', 'audit_log', 'system_logs', 'bandwidth_tests',
                  'firewall_traffic_stats', 'firewall_system_stats', 'firewall_latency', 'firewall_wan_interfaces'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
});

/** A firewall that has adopted its API credentials. */
function acp_firewall(string $tag, array $cols = []): array
{
    global $acp_made;
    $hw = md5('acp-' . $tag . random_bytes(6));
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret,
                   api_key_confirmed, api_key_issued_at, status) VALUES (?,?,?,?,?,1,NOW(),"online")')
        ->execute(['__acp_' . $tag . '__', $hw, '198.51.100.9', opnmgr_encrypt($key), opnmgr_encrypt($secret)]);
    $id = (int)db()->lastInsertId();
    $acp_made[] = $id;
    if ($cols) {
        $set = implode(', ', array_map(fn($c) => "`{$c}` = ?", array_keys($cols)));
        db()->prepare("UPDATE firewalls SET {$set} WHERE id = ?")->execute(array_merge(array_values($cols), [$id]));
    }
    return ['id' => $id, 'hw' => $hw, 'key' => $key, 'secret' => $secret];
}

/** POST $payload to agent_checkin.php signed with the firewall's secret. $raw replaces the JSON body. */
function acp_checkin(array $fw, array $payload, ?string $raw = null): array
{
    $body = $raw ?? json_encode(array_merge(['hardware_id' => $fw['hw']], $payload));
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $fw['secret']);
    return call_endpoint('agent_checkin.php', [
        'body'    => $body,
        'headers' => ['X-OPNMGR-API-Key' => $fw['key'], 'X-OPNMGR-Timestamp' => $ts,
                      'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig],
    ]);
}

function acp_row(array $fw): array
{
    return db()->query('SELECT * FROM firewalls WHERE id = ' . (int)$fw['id'])->fetch(PDO::FETCH_ASSOC);
}

function acp_command(array $fw, string $command, array $cols = []): int
{
    $cols += ['command' => $command, 'description' => 'acp test', 'status' => 'sent', 'firewall_id' => $fw['id']];
    $names = implode(', ', array_map(fn($c) => "`{$c}`", array_keys($cols)));
    db()->prepare("INSERT INTO firewall_commands ({$names}) VALUES (" . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return (int)db()->lastInsertId();
}

// ---------------------------------------------------------------------------------------------------------------
T::group('Request shape');
$r = call_endpoint('agent_checkin.php', ['method' => 'GET']);
T::eq(405, $r['status'], 'GET is refused with 405');
$fw = acp_firewall('shape');
$r = acp_checkin($fw, [], '{not json');
T::eq(400, $r['status'], 'an unreadable body is refused with 400');
T::eq('Invalid JSON input', $r['json']['message'] ?? null, 'and says so');
$r = acp_checkin($fw, ['uptime' => '1 day']);
T::eq(400, $r['status'], 'a signed check-in without agent_version is refused');
T::eq('Missing required fields', $r['json']['message'] ?? null, 'missing fields named');

// ---------------------------------------------------------------------------------------------------------------
T::group('Command results: speed tests');
$fw = acp_firewall('speed');
$cmd = acp_command($fw, 'run_speedtest');
$result = ['engine' => 'ookla', 'download_mbps' => 912.4, 'upload_mbps' => 48.2, 'ping_ms' => 7.5, 'server' => 'Test ISP (City)',
           'jitter_ms' => 0.9, 'packet_loss' => 0, 'result_url' => 'https://www.speedtest.net/result/c/abc-123'];
$r = acp_checkin($fw, ['command_id' => $cmd, 'status' => 'completed', 'result' => base64_encode(json_encode($result))]);
T::eq(200, $r['status'], 'result accepted (' . substr($r['body'], 0, 100) . ')');
T::eq('Command result recorded', $r['json']['message'] ?? null, 'recorded, not treated as a check-in');
$bw = db()->query("SELECT * FROM bandwidth_tests WHERE command_id = {$cmd}")->fetch(PDO::FETCH_ASSOC);
T::ok(is_array($bw), 'a bandwidth test row was stored for the command');
T::eq('completed', $bw['test_status'] ?? null, 'as completed');
T::eq(912.4, (float)($bw['download_speed'] ?? 0), 'download speed stored');
T::eq('ookla', $bw['engine'] ?? null, 'engine stored');
T::eq('https://www.speedtest.net/result/c/abc-123', $bw['result_url'] ?? null, 'Ookla result page kept');
T::eq('completed', db()->query("SELECT status FROM firewall_commands WHERE id = {$cmd}")->fetchColumn(), 'command completed');

$cmd2 = acp_command($fw, 'run_speedtest --streams 4');
$r = acp_checkin($fw, ['command_id' => $cmd2, 'status' => 'completed', 'result' => base64_encode(json_encode(['error' => 'iperf3: no server available']))]);
$bw2 = db()->query("SELECT test_status, error_message, download_speed FROM bandwidth_tests WHERE command_id = {$cmd2}")->fetch(PDO::FETCH_ASSOC);
T::ok(($bw2['test_status'] ?? null) === 'failed' && ($bw2['error_message'] ?? '') === 'iperf3: no server available' && $bw2['download_speed'] === null,
    'a failed measurement is stored as failed with its error and no speed');
$cmd3 = acp_command($fw, 'run_speedtest');
$r = acp_checkin($fw, ['command_id' => $cmd3, 'status' => 'completed', 'result' => base64_encode('not json at all')]);
T::eq(200, $r['status'], 'non-JSON speed test output is accepted as a command result');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM bandwidth_tests WHERE command_id = {$cmd3}")->fetchColumn(), 'but stores no measurement');

T::group('Command results: firmware updates');
$fw = acp_firewall('upd', ['last_update_check' => date('Y-m-d H:i:s')]);
$cmd = acp_command($fw, '/usr/local/sbin/opnsense-update -bkp', ['action' => 'install_updates']);
$r = acp_checkin($fw, ['command_id' => $cmd, 'status' => 'completed', 'result' => base64_encode("upgrading...\nOPNMGR_UPDATE_EXIT=0\n")]);
$row = acp_row($fw);
T::eq(200, $r['status'], 'update result accepted');
T::eq('success', $row['last_update_result'], 'exit 0 recorded as success');
T::ok($row['last_update_check'] === null, 'a fresh update check is forced after an install');
T::ok($row['last_update_attempt_at'] !== null, 'attempt time recorded');
T::ok($row['update_completed_at'] !== null, 'and the time it was installed, which outlives the command (3.152.1)');
T::eq('completed', db()->query("SELECT status FROM firewall_commands WHERE id = {$cmd}")->fetchColumn(), 'command completed');

$cmd = acp_command($fw, '/usr/local/sbin/opnsense-update -bkp', ['action' => 'install_updates']);
acp_checkin($fw, ['command_id' => $cmd, 'status' => 'completed', 'result' => base64_encode("pkg: error\nOPNMGR_UPDATE_EXIT=3\n")]);
T::eq('failed', acp_row($fw)['last_update_result'], 'a non-zero exit is recorded as failed');
T::eq('failed', db()->query("SELECT status FROM firewall_commands WHERE id = {$cmd}")->fetchColumn(),
    'and the command is closed as failed although the agent said completed');

$cmd = acp_command($fw, '/usr/local/sbin/opnsense-update -bkp', ['action' => 'install_updates']);
acp_checkin($fw, ['command_id' => $cmd, 'status' => 'completed', 'result' => base64_encode('rebooting')]);
T::eq('unconfirmed', acp_row($fw)['last_update_result'], 'no exit marker is unconfirmed, not success');
T::eq('completed', db()->query("SELECT status FROM firewall_commands WHERE id = {$cmd}")->fetchColumn(), 'the command itself stays completed');

$other = acp_firewall('other');
$foreign = acp_command($other, 'uptime');
$r = acp_checkin($fw, ['command_id' => $foreign, 'status' => 'completed', 'result' => base64_encode('x')]);
T::eq(403, $r['status'], "a result for another firewall's command is refused");
T::eq('sent', db()->query("SELECT status FROM firewall_commands WHERE id = {$foreign}")->fetchColumn(), 'and that command is untouched');

// ---------------------------------------------------------------------------------------------------------------
T::group('Check-in data: network block and reboot flag');
$fw = acp_firewall('net', ['reboot_required' => 1, 'last_update_check' => date('Y-m-d H:i:s')]);
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1.2', 'uptime' => '2 days', 'reboot_required' => 0,
    'wan_ip' => '198.51.100.10', 'lan_ip' => '192.168.50.1', 'ipv6_address' => '2001:db8::10',
    'wan_netmask' => '255.255.255.0', 'wan_gateway' => '198.51.100.1', 'wan_dns_primary' => '9.9.9.9',
    'wan_dns_secondary' => '<script>alert(1)</script>', 'lan_netmask' => '255.255.255.0', 'lan_network' => '192.168.50.0/24',
    'wan_interfaces' => 'vtnet0', 'wan_groups' => '', 'wan_interface_stats' => [
        ['interface' => 'vtnet0', 'status' => 'up', 'ip_address' => '198.51.100.10', 'netmask' => '255.255.255.0', 'gateway' => '198.51.100.1',
         'media' => '10Gbase-T', 'rx_packets' => 10, 'rx_bytes' => 1000, 'rx_errors' => 0, 'tx_packets' => 20, 'tx_bytes' => 2000, 'tx_errors' => 1],
        ['status' => 'up'],
    ]]);
$row = acp_row($fw);
T::eq(200, $r['status'], 'check-in accepted');
T::ok($row['last_update_check'] === null, 'reboot_required 1 -> 0: a fresh update check is forced');
T::eq('255.255.255.0', $row['wan_netmask'], 'network block stored (reboot flag sent)');
T::eq('198.51.100.1', $row['wan_gateway'], 'gateway stored');
T::eq('', (string)$row['wan_dns_secondary'], 'markup in a network field is dropped, not stored');
T::eq('192.168.50.0/24', $row['lan_network'], 'LAN network stored');
T::ok($row['network_config_updated'] !== null, 'network config time recorded');
T::eq('2001:db8::10', $row['ipv6_address'], 'IPv6 address stored');
T::ok(str_contains((string)$row['wan_interface_stats'], 'vtnet0'), 'interface stats stored as JSON');
$wi = db()->query("SELECT * FROM firewall_wan_interfaces WHERE firewall_id = {$fw['id']}")->fetchAll(PDO::FETCH_ASSOC);
T::ok(count($wi) === 1 && $wi[0]['interface_name'] === 'vtnet0' && (int)$wi[0]['tx_bytes'] === 2000 && $wi[0]['media'] === '10Gbase-T',
    'per-interface WAN stats stored; an entry without an interface name is skipped');
acp_checkin($fw, ['agent_version' => '1.9.7', 'wan_interface_stats' => [['interface' => 'vtnet0', 'status' => 'down', 'tx_bytes' => 3000]]]);
$wi = db()->query("SELECT status, tx_bytes FROM firewall_wan_interfaces WHERE firewall_id = {$fw['id']}")->fetchAll(PDO::FETCH_ASSOC);
T::ok(count($wi) === 1 && $wi[0]['status'] === 'down' && (int)$wi[0]['tx_bytes'] === 3000, 'the next report updates the same interface row');

$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'reboot_required' => 0, 'uptime' => 'Unknown']);
$row = acp_row($fw);
T::ok($r['status'] === 200 && $row['wan_netmask'] === '255.255.255.0' && $row['wan_ip'] === '198.51.100.10',
    'reboot flag without a network block: network and addresses preserved');
T::eq('2 days', $row['uptime'], 'an Unknown uptime keeps the last known one');
T::eq('26.1.2', $row['version'], 'an absent version keeps the last known one');
// 3.128.0 regression: addresses were stored after trim() alone, and tunnel_daemon.php put wan_ip into a shell command.
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'wan_ip' => '1.1.1.1;id>/tmp/x', 'lan_ip' => '$(id)', 'ipv6_address' => '198.51.100.9']);
$row = acp_row($fw);
T::ok($r['status'] === 200 && $row['wan_ip'] === '198.51.100.10' && $row['lan_ip'] === '192.168.50.1' && $row['ipv6_address'] === '2001:db8::10',
    'a WAN, LAN or IPv6 address that is not an address of that kind is dropped and the stored one kept');
$fa = db()->prepare('SELECT wan_ip, lan_ip FROM firewall_agents WHERE firewall_id = ?');
$fa->execute([$fw['id']]);
$fa = $fa->fetch(PDO::FETCH_ASSOC);
T::ok(!str_contains((string)($fa['wan_ip'] ?? ''), ';') && !str_contains((string)($fa['lan_ip'] ?? ''), '$('), 'and it does not reach the agent table either');
$td = file_get_contents(TEST_ROOT . '/tunnel_daemon.php');
T::ok(str_contains($td, "filter_var(\$wan_ip, FILTER_VALIDATE_IP)") && str_contains($td, "escapeshellarg('root@' . \$wan_ip)") && !preg_match('/root@\$wan_ip"/', $td),
    'tunnel_daemon.php refuses a stored WAN value that is not an address and quotes it in the ssh command');

$fw2 = acp_firewall('net2');
$r = acp_checkin($fw2, ['agent_version' => '1.8.0', 'wan_netmask' => '255.255.0.0', 'wan_gateway' => '10.0.0.1', 'opnsense_version' => ['product' => 'OPNsense', 'version' => '26.1']]);
$row = acp_row($fw2);
T::ok($r['status'] === 200 && $row['wan_netmask'] === '255.255.0.0', 'no reboot flag, network block sent: stored');
T::ok(str_contains((string)$row['version'], '"version":"26.1"'), 'an object version is stored as JSON');
$r = acp_checkin($fw2, ['agent_version' => '1.8.0', 'uptime' => '5 hours']);
$row = acp_row($fw2);
T::ok($r['status'] === 200 && $row['wan_netmask'] === '255.255.0.0' && $row['uptime'] === '5 hours', 'no reboot flag, no network block: network preserved');

// ---------------------------------------------------------------------------------------------------------------
T::group('Chart telemetry (pfSense collector payload shape)');
$fw = acp_firewall('tele');
$r = acp_checkin($fw, ['agent_version' => '1.0.2', 'uptime' => '12 days',
    'traffic_stats' => ['interface' => 'vtnet0', 'bytes_in' => 987654321, 'bytes_out' => 123456789, 'packets_in' => 123456, 'packets_out' => 65432],
    'system_stats' => ['cpu_load_1min' => 0.52, 'cpu_load_5min' => 0.4, 'cpu_load_15min' => 0.31, 'memory_total_mb' => 4096,
                       'memory_used_mb' => 633, 'memory_percent' => 15, 'disk_total_gb' => 20, 'disk_used_gb' => 5, 'disk_percent' => 25],
    'latency_stats' => ['average_latency' => 12.5]]);
T::eq(200, $r['status'], 'check-in accepted');
$t = db()->query("SELECT * FROM firewall_traffic_stats WHERE firewall_id = {$fw['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok(($t['wan_interface'] ?? null) === 'vtnet0' && (int)$t['bytes_in'] === 987654321 && (int)$t['packets_out'] === 65432, 'traffic counters stored');
$s = db()->query("SELECT * FROM firewall_system_stats WHERE firewall_id = {$fw['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok(abs((float)($s['cpu_load_1min'] ?? 0) - 0.52) < 0.001 && (int)$s['memory_total_mb'] === 4096 && abs((float)$s['disk_percent'] - 25) < 0.001,
    'CPU, memory and disk stored');
T::eq(12.5, (float)db()->query("SELECT latency_ms FROM firewall_latency WHERE firewall_id = {$fw['id']}")->fetchColumn(), 'latency stored');
acp_checkin($fw, ['agent_version' => '1.0.2', 'traffic_stats' => ['interface' => 'vtnet0', 'bytes_in' => 0], 'system_stats' => ['uptime' => 'x'],
    'latency_stats' => ['average_latency' => 0]]);
T::eq([1, 1, 1], [
    (int)db()->query("SELECT COUNT(*) FROM firewall_traffic_stats WHERE firewall_id = {$fw['id']}")->fetchColumn(),
    (int)db()->query("SELECT COUNT(*) FROM firewall_system_stats WHERE firewall_id = {$fw['id']}")->fetchColumn(),
    (int)db()->query("SELECT COUNT(*) FROM firewall_latency WHERE firewall_id = {$fw['id']}")->fetchColumn(),
], 'zero traffic, stats without load or memory and zero latency add no chart rows');

// ---------------------------------------------------------------------------------------------------------------
T::group('Firmware update state from the agent');
$ago = fn(int $minutes) => date('Y-m-d H:i:s', time() - $minutes * 60);

$fw = acp_firewall('done', ['status' => 'updating', 'current_version' => '26.1', 'update_requested_at' => $ago(1)]);
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1.2', 'updates_available' => false]);
$row = acp_row($fw);
T::eq('online', $row['status'], 'updating and nothing left to install: back online');
T::eq('26.1.2', $row['current_version'], 'new version recorded');
T::ok(($r['json']['update_check_performed'] ?? null) === true && ($r['json']['updates_available'] ?? null) === 0, 'the response reports the check');

$fw = acp_firewall('partial', ['status' => 'updating', 'current_version' => '26.1', 'update_requested_at' => $ago(1)]);
acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1.1', 'updates_available' => 'true', 'available_version' => '26.1.2']);
$row = acp_row($fw);
T::eq('online', $row['status'], 'version went up but more is available: partial update, back online');
T::eq('26.1.2', $row['available_version'], 'available version recorded');
T::eq('1', (string)$row['updates_available'], 'updates still available');

$fw = acp_firewall('stuck', ['status' => 'update_pending', 'current_version' => '26.1', 'update_requested_at' => $ago(30)]);
acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1', 'updates_available' => 1, 'available_version' => '26.1.2']);
T::eq('online', acp_row($fw)['status'], 'same version 30 minutes after the request: recovered to online');

$fw = acp_firewall('busy', ['status' => 'updating', 'current_version' => '26.1', 'update_requested_at' => $ago(1)]);
acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1', 'updates_available' => 1, 'available_version' => '26.1.2']);
T::eq('updating', acp_row($fw)['status'], 'same version one minute after the request: still updating (status preserved by the check-in)');

$fw = acp_firewall('stale');
acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1.2', 'opnsense_updates' => ['updates_available' => true, 'new_version' => '26.1.2']]);
$row = acp_row($fw);
T::eq('0', (string)$row['updates_available'], 'nested format: "available" equal to the running version is cleared as stale');
T::eq('26.1.2', $row['available_version'], 'nested new_version read');

$fw = acp_firewall('nested');
acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1', 'opnsense_updates' => ['updates_available' => 'true', 'new_version' => '26.1.3']]);
$row = acp_row($fw);
T::ok((string)$row['updates_available'] === '1' && $row['available_version'] === '26.1.3', 'nested format: updates available recorded');

$checked = time() - 3600;
$fw = acp_firewall('checked');
acp_checkin($fw, ['agent_version' => '1.9.8', 'opnsense_version' => '26.1', 'updates_available' => false, 'updates_checked_at' => $checked]);
T::eq($checked, (int)db()->query("SELECT UNIX_TIMESTAMP(last_update_check) FROM firewalls WHERE id = {$fw['id']}")->fetchColumn(),
    "the agent's own check time is recorded as the last update check");

$fw = acp_firewall('recent', ['last_update_check' => $ago(10), 'current_version' => '26.1', 'updates_available' => 1]);
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1.5', 'updates_available' => false]);
$row = acp_row($fw);
T::ok(!isset($r['json']['update_check_performed']) && (string)$row['updates_available'] === '1', 'within five hours of the last check: update fields left alone');
T::eq('26.1.5', $row['current_version'], 'but the running version is still recorded');

// ---------------------------------------------------------------------------------------------------------------
T::group('Response: interval, firmware request, cleanup');
$fw = acp_firewall('intv', ['checkin_interval' => 90]);
T::eq(90, acp_checkin($fw, ['agent_version' => '1.9.7'])['json']['checkin_interval'] ?? null, 'per-firewall check-in interval');
T::eq(300, acp_checkin($fw, ['agent_version' => '1.9.7', 'agent_type' => 'update'])['json']['checkin_interval'] ?? null, 'the update agent checks in every 5 minutes');

$fw = acp_firewall('fwreq', ['update_requested' => 1, 'update_requested_at' => $ago(1)]);
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1',
    'platform' => ['family' => 'opnsense', 'agent_flavor' => 'opnsense-plugin', 'product_version' => '26.1',
                   'markers' => ['opnsense_version_bin' => true, 'pfsense_globals' => false, 'plus_globals' => false], 'probes' => ['configctl' => true]]]);
$row = acp_row($fw);
T::ok(($r['json']['opnsense_update_requested'] ?? null) === true && ($r['json']['opnsense_update_command'] ?? '') === '/usr/local/sbin/opnsense-update -bkp',
    'a firmware request is handed to an OPNsense agent with the update command');
T::ok((int)$row['update_requested'] === 0 && $row['status'] === 'updating', 'delivered once and the firewall marked updating');
$r = acp_checkin($fw, ['agent_version' => '1.9.7', 'opnsense_version' => '26.1']);
T::ok(empty($r['json']['opnsense_update_requested']), 'not handed out again on the next check-in');

$fw = acp_firewall('clean', ['agent_cleanup_requested' => 1]);
$r = acp_checkin($fw, ['agent_version' => '1.9.7']);
T::ok(($r['json']['agent_cleanup_requested'] ?? null) === true, 'an agent cleanup request is delivered');
$url = (string)($r['json']['agent_cleanup_url'] ?? '');
T::ok($url === '' || str_ends_with($url, '/downloads/cleanup_and_fix_agent.sh'), 'from this installation\'s own address (or none when unset)');
T::eq(0, (int)acp_row($fw)['agent_cleanup_requested'], 'and cleared');

// ---------------------------------------------------------------------------------------------------------------
T::group('Enrolment keys (api/enrollment_key.php)');
$admin = api_fx_user('admin');
$fw = acp_firewall('enrol');
api_fx_on_cleanup('DELETE FROM enrollment_tokens WHERE firewall_id = ?', [$fw['id']]);
T::eq(401, api_req('api/enrollment_key.php', null, ['json' => ['firewall_id' => $fw['id']]])['status'], 'anonymous: 401');
T::eq(405, api_req('api/enrollment_key.php', $admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, api_req('api/enrollment_key.php', $admin, ['json' => ['firewall_id' => $fw['id']], 'csrf' => 'wrong'])['status'], 'wrong CSRF token: 403');
$r = api_req('api/enrollment_key.php', $admin, ['post' => ['firewall_id' => '0']]);
T::ok($r['status'] === 400 && ($r['json']['message'] ?? '') === 'Firewall ID is required', 'a form post without a firewall id: 400');
$r = api_req('api/enrollment_key.php', $admin, ['json' => ['firewall_id' => 99999999]]);
T::eq(404, $r['status'], 'an unknown firewall: 404');
api_fx_setting('server_url', null);
api_fx_setting('manager_fqdn', null);
// APP_URL (an installation's .env) comes before the request host; set it empty for the requests below (inc/env.php
// leaves a variable that is already set, even empty), so a developer's .env does not decide these checks.
$savedAppUrl = getenv('APP_URL');
putenv('APP_URL=');
$r = api_req('api/enrollment_key.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
$key = json_decode(base64_decode((string)($r['json']['enrollment_key'] ?? '')), true);
T::eq('https://opn.test', $key['server_url'] ?? null, 'nothing configured: the request host is the last fallback');
$r = call_endpoint('api/enrollment_key.php', ['session' => $admin, 'body' => json_encode(['firewall_id' => $fw['id'], 'csrf' => API_FX_CSRF]),
    'headers' => ['Content-Type' => 'application/json'], 'server' => ['HTTP_HOST' => '', 'SERVER_NAME' => '']]);
T::ok($r['status'] === 500 && str_starts_with((string)($r['json']['message'] ?? ''), 'Server URL is not configured'),
    'no address at all: refused rather than issuing a key that points nowhere');
putenv($savedAppUrl === false ? 'APP_URL' : 'APP_URL=' . $savedAppUrl);
api_fx_setting('server_url', 'https://opnmgr.example.com');
$r = api_req('api/enrollment_key.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
$key = json_decode(base64_decode((string)($r['json']['enrollment_key'] ?? '')), true);
T::ok($r['status'] === 200 && ($key['server_url'] ?? null) === 'https://opnmgr.example.com' && strlen((string)($key['token'] ?? '')) === 64,
    'a key carries the configured server address and a 64-character token');
$tok = db()->prepare('SELECT used, firewall_id FROM enrollment_tokens WHERE token = ?');
$tok->execute([(string)($key['token'] ?? '')]);
$tokRow = $tok->fetch(PDO::FETCH_ASSOC);
T::ok(is_array($tokRow) && (int)$tokRow['used'] === 0 && (int)$tokRow['firewall_id'] === $fw['id'], 'the token is stored unused and bound to that firewall');

exit(T::summary());
