<?php
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/logging.php';
require_once __DIR__ . '/../inc/agent_commands.php';
require_once __DIR__ . '/../inc/platform/platform.php';
requireLogin();
requireAdmin();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true);
if (!$input) {
    $input = $_POST;
}

$firewall_id = (int)($input['firewall_id'] ?? 0);
$csrf_token = $input['csrf'] ?? '';

// Verify CSRF token
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

if (!$firewall_id) {
    echo json_encode(['success' => false, 'message' => 'Invalid firewall ID']);
    exit;
}

require_firewall_scope($firewall_id);

try {
    // Get firewall details
    $stmt = db()->prepare("SELECT hostname, platform_family FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();

    if (!$firewall) {
        echo json_encode(['success' => false, 'message' => 'Firewall not found']);
        exit;
    }

    // Force a fresh update check on the next agent check-in
    // by nullifying last_update_check (the 5-hour timer check in agent_checkin.php)
    $stmt = db()->prepare("UPDATE firewalls SET last_update_check = NULL WHERE id = ?");
    $stmt->execute([$firewall_id]);

    // pfSense (3.140.0): its collector keeps a firmware check for up to six hours, so the check also runs now on the
    // firewall (pfSense-upgrade -c) and replaces that cached answer; the next check-in reports it.
    $message = 'Update check will run on next agent check-in (within ~2 minutes)';
    if (($firewall['platform_family'] ?? '') === 'pfsense') {
        $built = build_structured_command('check_updates', [], platform_firewall($firewall_id));
        $queued = $built['ok'] ? queue_firewall_command($firewall_id, $built['command'], 'pfSense firmware update check', [
            'is_raw' => false, 'action' => 'check_updates', 'parameters' => [], 'risk' => $built['risk']]) : ['ok' => false, 'error' => $built['error']];
        if (!$queued['ok']) {
            // The reason goes to the log; the reply is fixed text (the queue's error names the firewall and platform).
            log_error('firewall', 'pfSense update check not queued', $_SESSION['user_id'] ?? null, $firewall_id, ['reason' => (string)$queued['error']]);
            echo json_encode(['success' => false, 'message' => 'The update check could not be queued for this firewall; see the system log for the reason']);
            exit;
        }
        $message = 'pfSense checks for updates on its next check-in (within ~3 minutes); the result shows at the check-in after that';
    }

    log_info('firewall', "Manual update check triggered for firewall {$firewall['hostname']}",
        $_SESSION['user_id'] ?? null, $firewall_id, [
            'action' => 'check_updates_triggered'
        ]);

    echo json_encode([
        'success' => true,
        'message' => $message
    ]);

} catch (Exception $e) {
    log_error('firewall', "Failed to trigger update check for firewall ID $firewall_id: " . $e->getMessage(),
        $_SESSION['user_id'] ?? null, $firewall_id);

    echo json_encode([
        'success' => false,
        'message' => 'Internal server error'
    ]);
}
?>
