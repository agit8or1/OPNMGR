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
    // Count logs before deletion
    $stmt = db()->query('SELECT COUNT(*) as count FROM system_logs');
    $count_before = $stmt->fetchColumn();
    
    // Delete all logs
    $stmt = db()->query('DELETE FROM system_logs');
    $deleted_count = $stmt->rowCount();
    
    // Log this action (will be the first entry in the fresh log)
    // Recorded in the audit log, which this deletion does not touch. The log_event() call it replaces passed the
    // client address as the firewall id and wrote nothing (inc/logging.php's $DB is never set), so clearing every
    // log left no trace at all.
    audit_log('system.logs.cleared', [
        'message'  => 'All system logs cleared',
        'metadata' => ['deleted_count' => $deleted_count],
    ]);
    
    echo json_encode([
        'success' => true,
        'deleted_count' => $deleted_count,
        'message' => "Successfully cleared all system logs"
    ]);
    
} catch (Exception $e) {
    error_log("Failed to clear all logs: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Internal server error'
    ]);
}
?>