<?php
/**
 * Trigger a verified agent update for a firewall.
 *
 * The queued command verifies the signed manifest and the package's SHA-256,
 * installs through the agent's transactional updater (update_apply.sh) and
 * rolls back to the exact previous files if the new agent does not start. The
 * command is recorded as completed only when the restarted agent confirms it
 * (inc/agent_update_result.php). See inc/agent_update.php.
 *
 * 3.150.0: the same rule as bulk operations (agent_manual_update_queue()). The
 * capability is agent.update, the firewall must be in the user's customer
 * scope, and the update must pass the rollout gate the check-in offer uses: a
 * version still held, or promoted to pilots only, reaches a firewall outside
 * that set only when an administrator overrides with a reason (audited).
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

$input = json_decode((string)file_get_contents('php://input'), true);
$input = is_array($input) ? $input : [];
$firewall_id = (int)($input['firewall_id'] ?? 0);

// Agent updates run as root on the firewall: agent.update (administrators and technicians), inside the rollout gate.
require_permission('agent.update', $firewall_id > 0 ? ['firewall_id' => $firewall_id] : []);

// CSRF validation
$csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

if (!$firewall_id) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Firewall ID required']);
    exit;
}

// Another customer's firewall answers exactly like one that does not exist.
require_firewall_scope($firewall_id);

$stmt = db()->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$firewall) {
    http_response_code(404);
    echo json_encode(['success' => false, 'message' => 'Firewall not found']);
    exit;
}

$r = agent_manual_update_queue($firewall_id, (string)($input['override_reason'] ?? ''));
if (!$r['ok']) {
    http_response_code($r['status']);
    echo json_encode(['success' => false, 'message' => $r['error'], 'code' => $r['code'],
                      'can_override' => $r['code'] === 'rollout_held' && can('agent.rollout_override')]);
    exit;
}

if ($r['pfsense']) {
    echo json_encode(['success' => true, 'message' => 'pfSense agent update to v' . $r['version'] . ' queued for ' . $firewall['hostname'] . '.',
                      'command_id' => $r['command_id'], 'version' => $r['version'], 'override' => $r['override']]);
    exit;
}

db()->prepare('UPDATE firewall_commands SET is_update_command = 1 WHERE id = ?')
    ->execute([$r['command_id']]);

echo json_encode([
    'success'    => true,
    'message'    => 'Verified agent update to v' . $r['version'] . ' queued for ' . $firewall['hostname']
                    . '. It is recorded as completed only once the restarted agent confirms the new version.',
    'command_id' => $r['command_id'],
    'version'    => $r['version'],
    'artifact'   => $r['artifact'],
    'override'   => $r['override'],
]);
