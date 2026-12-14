<?php
/**
 * Nearby Ookla speed test servers for one firewall (3.108.1), to pin a faster test server from the firewall's settings.
 *
 *   POST firewall_id, csrf          queue the read-only speedtest_servers action; returns command_id
 *   GET  firewall_id, command_id    the command's state and, once complete, the parsed server list
 *
 * Gated like the settings it fills (firewall.manage) and by firewall scope. The command only lists servers with the
 * checksum-pinned CLI already on the firewall; it installs nothing.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/agent_commands.php';
require_once __DIR__ . '/../inc/speedtest.php';

header('Content-Type: application/json');
requireLogin();
require_permission('firewall.manage');

$fid = (int)($_REQUEST['firewall_id'] ?? 0);
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'Firewall not found']);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Invalid CSRF token']);
        exit;
    }
    if (speedtest_ookla_terms() === null) {
        echo json_encode(['ok' => false, 'error' => "Ookla's terms have not been accepted for this installation."]);
        exit;
    }
    $b = build_structured_command('speedtest_servers', [], $fw);
    if (!$b['ok']) {
        echo json_encode(['ok' => false, 'error' => $b['error']]);
        exit;
    }
    $q = queue_firewall_command($fid, $b['command'], 'List nearby Ookla speed test servers',
        ['is_raw' => false, 'action' => 'speedtest_servers', 'parameters' => [], 'risk' => $b['risk']]);
    echo json_encode($q['ok'] ? ['ok' => true, 'command_id' => (int)$q['command_id']] : ['ok' => false, 'error' => $q['error']]);
    exit;
}

$cid = (int)($_GET['command_id'] ?? 0);
$s = db()->prepare("SELECT status, result FROM firewall_commands WHERE id = ? AND firewall_id = ? AND action = 'speedtest_servers'");
$s->execute([$cid, $fid]);
$row = $s->fetch(PDO::FETCH_ASSOC);
if (!$row) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'Request not found']);
    exit;
}
if (!in_array($row['status'], ['completed', 'failed'], true)) {
    echo json_encode(['ok' => true, 'done' => false, 'status' => $row['status']]);
    exit;
}
$parsed = speedtest_parse_server_list($row['result']);
echo json_encode(['ok' => $parsed['ok'], 'done' => true, 'error' => $parsed['error'], 'servers' => $parsed['servers']]);
