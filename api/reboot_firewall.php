<?php
/**
 * Reboot Firewall API
 * Queues a reboot command for the specified firewall via agent
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/logging.php';
requireLogin();
requireAdmin();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Accept JSON or form data
$input = json_decode(file_get_contents('php://input'), true);
if (!$input) {
    $input = $_POST;
}

$csrf_token = $input['csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$firewall_id = (int)($input['firewall_id'] ?? $_GET['id'] ?? 0);

if ($firewall_id <= 0) {
    echo json_encode(['success' => false, 'message' => 'Invalid firewall ID']);
    exit;
}

try {
    // Verify firewall exists
    $stmt = db()->prepare("SELECT hostname FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$firewall) {
        echo json_encode(['success' => false, 'message' => 'Firewall not found']);
        exit;
    }

    // Check if a reboot command is already queued
    $stmt = db()->prepare("SELECT id FROM firewall_commands WHERE firewall_id = ? AND (action = 'reboot' OR command LIKE '%shutdown -r%' OR command LIKE '%/sbin/reboot%') AND status IN ('pending', 'sent') LIMIT 1");
    $stmt->execute([$firewall_id]);
    if ($stmt->fetch()) {
        echo json_encode(['success' => false, 'message' => 'Reboot already queued for this firewall']);
        exit;
    }

    // The catalogue's reboot action (3.110.2, roadmap security.direct_queue_writes): platform gate, risk
    // classification and audit, and a one-minute delay so the agent can report the command before the reboot.
    // This used to insert a raw "/sbin/reboot" directly into the queue.
    require_once __DIR__ . '/../inc/agent_commands.php';
    $built = build_structured_command('reboot', ['delay_minutes' => 1], platform_firewall($firewall_id));
    if (!$built['ok']) {
        echo json_encode(['success' => false, 'message' => $built['error']]);
        exit;
    }
    $queued = queue_firewall_command($firewall_id, $built['command'], 'Reboot firewall',
        ['is_raw' => false, 'action' => 'reboot', 'parameters' => ['delay_minutes' => 1], 'risk' => $built['risk']]);
    if (!$queued['ok']) {
        echo json_encode(['success' => false, 'message' => $queued['error']]);
        exit;
    }
    $command_id = $queued['command_id'];

    // reboot_required stays until the firewall reports a boot after the update (inc/reboot_state.php): a queued reboot
    // can still fail or be cancelled. It was cleared here before 3.152.1.

    log_info('firewall', "Reboot queued for {$firewall['hostname']} via web interface",
        $_SESSION['user_id'] ?? null, $firewall_id, [
            'action' => 'reboot_requested',
            'command_id' => $command_id
        ]);

    echo json_encode([
        'success' => true,
        'command_id' => $command_id,
        'message' => 'Reboot queued. Firewall will reboot within ~3 minutes.'
    ]);

} catch (Exception $e) {
    error_log("reboot_firewall error: " . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'Internal server error']);
}
