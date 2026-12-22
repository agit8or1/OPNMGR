<?php
/**
 * Trigger a verified agent update for a firewall.
 *
 * The queued command verifies the signed manifest and the package's SHA-256,
 * installs through the agent's transactional updater (update_apply.sh) and
 * rolls back to the exact previous files if the new agent does not start. The
 * command is recorded as completed only when the restarted agent confirms it
 * (inc/agent_update_result.php). See inc/agent_update.php.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/agent_update.php';
require_once __DIR__ . '/../inc/agent_commands.php';

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Agent updates run as root on the firewall: administrators only.
requireAdmin();

$input = json_decode(file_get_contents('php://input'), true);

// CSRF validation
$csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$firewall_id = (int)($input['firewall_id'] ?? 0);

if (!$firewall_id) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Firewall ID required']);
    exit;
}

// Verify firewall exists
$stmt = db()->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$firewall) {
    http_response_code(404);
    echo json_encode(['success' => false, 'message' => 'Firewall not found']);
    exit;
}

// pfSense (3.138.1): its agent has its own package and installer. The update is the installer re-run with the staged
// package's SHA-256 pinned (the same command check-in offers in checkPfsenseAgentUpdate()); identity and credentials
// are kept. Before this the button queued the OPNsense plugin update on a pfSense firewall.
require_once __DIR__ . '/../inc/platform/platform.php';
$pfFw = platform_firewall($firewall_id);
if ($pfFw && (($pfFw['agent_flavor'] ?? '') === 'pfsense-agent' || ($pfFw['platform_family'] ?? '') === 'pfsense')) {
    require_once __DIR__ . '/../inc/pfsense_agent_package.php';
    $ready = pfsense_package_readiness();
    $base = opnmgr_server_url();
    if (!$ready['ok'] || $base === '') {
        http_response_code(503);
        echo json_encode(['success' => false, 'message' => $ready['ok'] ? 'The manager URL is not configured' : 'No verified pfSense agent package is staged']);
        exit;
    }
    $cmd = 'fetch -o - ' . escapeshellarg($base . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh') . ' | env OPNMGR_BASE_URL=' . escapeshellarg($base)
         . ' OPNMGR_AGENT_SHA256=' . $ready['sha256'] . ' sh';
    $queued = queue_firewall_command($firewall_id, $cmd, 'pfSense agent update to v' . PFSENSE_AGENT_VERSION,
        ['is_raw' => false, 'action' => 'agent_update', 'parameters' => ['version' => PFSENSE_AGENT_VERSION, 'platform' => 'pfsense'], 'risk' => 'HIGH']);
    if (!$queued['ok']) {
        http_response_code(409);
        echo json_encode(['success' => false, 'message' => $queued['error']]);
        exit;
    }
    echo json_encode(['success' => true, 'message' => 'pfSense agent update to v' . PFSENSE_AGENT_VERSION . ' queued for ' . $firewall['hostname'] . '.',
                      'command_id' => $queued['command_id'], 'version' => PFSENSE_AGENT_VERSION]);
    exit;
}

// Resolve the newest agent package from the signed manifest rather than
// hardcoding a version that drifts out of date.
$target = latest_agent_artifact();
if (!$target['ok']) {
    http_response_code(503);
    echo json_encode(['success' => false, 'message' => $target['error']]);
    exit;
}

$built = build_verified_agent_update_command($target['artifact'], $target['version']);
if (!$built['ok']) {
    http_response_code(503);
    echo json_encode(['success' => false, 'message' => $built['error']]);
    exit;
}

$queued = queue_firewall_command(
    $firewall_id,
    $built['command'],
    'Verified agent update to v' . $target['version'],
    [
        'is_raw'     => false,
        'action'     => 'agent_update',
        'parameters' => ['artifact' => $target['artifact'], 'version' => $target['version'],
                         'update_id' => $built['update_id']],
        'risk'       => 'HIGH',
    ]
);

if (!$queued['ok']) {
    http_response_code(404);
    echo json_encode(['success' => false, 'message' => $queued['error']]);
    exit;
}

db()->prepare('UPDATE firewall_commands SET is_update_command = 1 WHERE id = ?')
    ->execute([$queued['command_id']]);

echo json_encode([
    'success'    => true,
    'message'    => 'Verified agent update to v' . $target['version'] . ' queued for ' . $firewall['hostname']
                    . '. It is recorded as completed only once the restarted agent confirms the new version.',
    'command_id' => $queued['command_id'],
    'version'    => $target['version'],
    'artifact'   => $target['artifact'],
]);
