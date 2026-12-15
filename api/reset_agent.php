<?php
/**
 * Reset Agent API
 * Forces agent to restart on firewall
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/logging.php';

requireLogin();
requireAdmin();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

require_once __DIR__ . '/../inc/agent_auth.php';
$authz = agent_reset_request_authorized($_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
if (!$authz['ok']) {
    http_response_code($authz['status']);
    echo json_encode(['success' => false, 'message' => $authz['error']]);
    exit;
}

$firewall_id = (int)($_POST['firewall_id'] ?? 0);

if (!$firewall_id) {
    echo json_encode(['success' => false, 'error' => 'Missing firewall ID']);
    exit;
}

try {
    // Get firewall details
    $stmt = db()->prepare("SELECT id, hostname, ip_address FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();
    
    if (!$firewall) {
        echo json_encode(['success' => false, 'error' => 'Firewall not found']);
        exit;
    }
    
    // Queue command to restart agent
    // The catalogue's agent_restart action (3.110.2, roadmap security.direct_queue_writes). This used to insert a
    // raw script that killed "opnsense_agent.sh" and started /usr/local/bin/opnsense_agent.sh - neither of which is
    // the agent's name or path, so the reset never restarted anything.
    require_once __DIR__ . '/../inc/agent_commands.php';
    $built = build_structured_command('agent_restart', [], platform_firewall((int)$firewall_id));
    if (!$built['ok']) {
        echo json_encode(['success' => false, 'error' => $built['error']]);
        exit;
    }
    $queued = queue_firewall_command((int)$firewall_id, $built['command'], 'Agent restart - manual reset',
        ['is_raw' => false, 'action' => 'agent_restart', 'parameters' => [], 'risk' => $built['risk']]);
    if (!$queued['ok']) {
        echo json_encode(['success' => false, 'error' => $queued['error']]);
        exit;
    }

    log_event('info', 'AGENT', "Queued agent restart for firewall #{$firewall_id} ({$firewall['hostname']})");
    
    echo json_encode([
        'success' => true,
        'message' => 'Agent restart command queued',
        'firewall' => $firewall['hostname']
    ]);
    
} catch (Exception $e) {
    error_log("reset_agent error: " . $e->getMessage());
    echo json_encode(['success' => false, 'error' => 'Internal server error']);
}
?>
