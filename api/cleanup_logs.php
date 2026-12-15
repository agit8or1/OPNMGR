<?php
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

// CSRF validation
$csrf_token = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

try {
    // Deleted here with db(): cleanup_old_logs() (inc/logging.php) works on a global $DB that is never set, so it
    // returned 0 and removed nothing while this endpoint reported success.
    $stmt = db()->prepare('DELETE FROM system_logs WHERE timestamp < DATE_SUB(NOW(), INTERVAL ? DAY)');
    $stmt->execute([30]);
    $deleted_count = $stmt->rowCount();
    audit_log('system.logs.cleanup', [
        'message'  => "Removed {$deleted_count} system log entries older than 30 days",
        'metadata' => ['deleted_count' => $deleted_count, 'days' => 30],
    ]);
    
    echo json_encode([
        'success' => true,
        'deleted_count' => $deleted_count,
        'message' => "Successfully cleaned up $deleted_count old log entries"
    ]);
} catch (Exception $e) {
    error_log('cleanup_logs.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Internal server error'
    ]);
}
?>