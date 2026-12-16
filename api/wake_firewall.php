<?php
require_once __DIR__ . '/../inc/bootstrap.php';

require_permission('command.diagnostic'); // role check, not just login (3.80.1)

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

// Parse JSON input first
$input = json_decode(file_get_contents('php://input'), true);
$csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$firewall_id = intval($input['firewall_id'] ?? 0);

if ($firewall_id <= 0) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid firewall_id']);
    exit;
}
require_firewall_scope($firewall_id);

try {
    // Set wake_agent flag to trigger immediate checkin on next cron
    // A firewall that does not exist is not "woken" (an administrator's scope passes any id).
    $exists = db()->prepare('SELECT 1 FROM firewalls WHERE id = ?');
    $exists->execute([$firewall_id]);
    if (!$exists->fetchColumn()) {
        http_response_code(404);
        echo json_encode(['success' => false, 'error' => 'Firewall not found']);
        exit;
    }
    $stmt = db()->prepare('UPDATE firewalls SET wake_agent = 1 WHERE id = ?');
    $stmt->execute([$firewall_id]);
    
    echo json_encode([
        'success' => true,
        'message' => 'Wake signal sent to firewall',
        'firewall_id' => $firewall_id
    ]);
} catch (PDOException $e) {
    error_log("wake_firewall error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'error' => 'Internal server error'
    ]);
}
?>
