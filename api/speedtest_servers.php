<?php
/**
 * Speed test sites for one firewall (3.108.1; sites 3.109.0).
 *
 *   GET  firewall_id                                  the firewall's known sites, selection and latest result per site
 *   POST firewall_id, csrf[, action=discover]         queue the read-only speedtest_servers action; returns command_id
 *   GET  firewall_id, command_id                      that command's state; once complete the nearby servers, which are
 *                                                     also stored as the firewall's sites
 *   POST firewall_id, csrf, action=select, server_ids[]   the sites scheduled tests rotate through (none: pinned/nearest)
 *   POST firewall_id, csrf, action=run, server_id     test against one known site now (Ookla engine)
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
    $action = (string)($_POST['action'] ?? 'discover');
    if ($action === 'select') {
        $n = speedtest_sites_set_selected($fid, (array)($_POST['server_ids'] ?? []));
        audit_log('firewall.speedtest_sites', ['object_type' => 'firewall', 'object_id' => (string)$fid, 'firewall_id' => $fid,
            'message' => "Speed test sites selected: {$n}", 'metadata' => ['server_ids' => array_map('intval', (array)($_POST['server_ids'] ?? []))]]);
        echo json_encode(['ok' => true, 'selected' => $n, 'sites' => speedtest_sites($fid)]);
        exit;
    }
    if ($action === 'run') {
        if (!can('command.diagnostic')) {
            http_response_code(403);
            echo json_encode(['ok' => false, 'error' => 'Running a test needs the diagnostics permission']);
            exit;
        }
        $sid = (int)($_POST['server_id'] ?? 0);
        if (!speedtest_site_known($fid, $sid)) {
            echo json_encode(['ok' => false, 'error' => 'Unknown site for this firewall; find sites first']);
            exit;
        }
        if (speedtest_config($fw)['engine_effective'] !== 'ookla') {
            echo json_encode(['ok' => false, 'error' => "This firewall's test engine is iperf3. Choose the Ookla engine in its settings to test against a site."]);
            exit;
        }
        $pending = db()->prepare("SELECT id FROM firewall_commands WHERE firewall_id = ? AND (command = 'run_speedtest' OR command LIKE 'run_speedtest %')
                                  AND status IN ('pending','sent') AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)");
        $pending->execute([$fid]);
        if ($pending->fetch()) {
            echo json_encode(['ok' => false, 'error' => 'A speed test is already queued for this firewall; wait for it to finish']);
            exit;
        }
        $cmd = speedtest_command_for($fw, $sid);
        if (!str_contains($cmd, 'ookla_server=' . $sid)) {
            echo json_encode(['ok' => false, 'error' => "This firewall's agent cannot test against a chosen site; update the agent"]);
            exit;
        }
        db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, command_type, status, queued_by_user_id, queued_by_username)
                       VALUES (?, ?, ?, 'speedtest', 'pending', ?, ?)")
            ->execute([$fid, $cmd, "Speed test against Ookla site #{$sid}", $_SESSION['user_id'] ?? null, $_SESSION['username'] ?? null]);
        echo json_encode(['ok' => true, 'command_id' => (int)db()->lastInsertId()]);
        exit;
    }
    if ($action !== 'discover') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Unknown action']);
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

if (!isset($_GET['command_id'])) {
    echo json_encode(['ok' => true, 'sites' => speedtest_sites($fid), 'engine' => speedtest_config($fw)['engine_effective'],
                      'terms' => speedtest_ookla_terms() !== null]);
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
if ($parsed['ok']) {
    speedtest_sites_save_discovered($fid, $parsed['servers']);
}
echo json_encode(['ok' => $parsed['ok'], 'done' => true, 'error' => $parsed['error'], 'servers' => $parsed['servers'],
                  'sites' => $parsed['ok'] ? speedtest_sites($fid) : []]);
