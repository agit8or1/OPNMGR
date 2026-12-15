<?php
/**
 * Run Bandwidth Test API
 * Triggers bandwidth test on firewall via agent command
 */
require_once __DIR__ . '/../inc/bootstrap.php';

require_permission('command.diagnostic'); // role check, not just login (3.80.1)
header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

if (!csrf_verify($_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$firewall_id = (int)($_POST['firewall_id'] ?? 0);

if (!$firewall_id) {
    echo json_encode(['success' => false, 'error' => 'Missing firewall ID']);
    exit;
}
require_firewall_scope($firewall_id);

// Verify firewall exists and is online
$stmt = db()->prepare("SELECT id, hostname, status FROM firewalls WHERE id = ?");
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$firewall) {
    echo json_encode(['success' => false, 'error' => 'Firewall not found']);
    exit;
}

if ($firewall['status'] !== 'online') {
    echo json_encode(['success' => false, 'error' => 'Firewall is not online']);
    exit;
}

try {
    // Check if there's already a running test
    $stmt = db()->prepare("
        SELECT id FROM bandwidth_tests 
        WHERE firewall_id = ? AND test_status = 'running' 
        AND tested_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)
    ");
    $stmt->execute([$firewall_id]);
    
    if ($stmt->fetch()) {
        echo json_encode(['success' => false, 'error' => 'Bandwidth test already running']);
        exit;
    }
    
    // Create bandwidth test record
    $stmt = db()->prepare("
        INSERT INTO bandwidth_tests (firewall_id, test_type, test_status) 
        VALUES (?, 'manual', 'running')
    ");
    $stmt->execute([$firewall_id]);
    $test_id = db()->lastInsertId();
    
    // Queue agent command to run iperf3 bandwidth test
    // The agent's run_speedtest function will use iperf3 to test to this manager
    // Results are returned via agent check-in and recorded in bandwidth_tests table

    // Through the shared queue (3.110.2).
    require_once __DIR__ . '/../inc/speedtest.php';
    $queued = speedtest_queue((int)$firewall_id, 'Bandwidth test (ID: ' . $test_id . ')');
    if (!$queued['ok']) {
        db()->prepare("UPDATE bandwidth_tests SET test_status = 'failed', error_message = ? WHERE id = ?")->execute([substr($queued['error'], 0, 250), $test_id]);
        echo json_encode(['success' => false, 'error' => $queued['error']]);
        exit;
    }

    echo json_encode([
        'success' => true,
        'test_id' => $test_id,
        'message' => 'Bandwidth test queued for execution'
    ]);
    
} catch (Exception $e) {
    error_log("run_bandwidth_test error: " . $e->getMessage());
    echo json_encode(['success' => false, 'error' => 'Internal server error']);
}