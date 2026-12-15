<?php
/**
 * Agent SpeedTest Result API
 * Receives speedtest results from agents running nightly speedtest scheduler
 * 
 * Expected JSON payload:
 * {
 *     "firewall_id": 21,
 *     "agent_token": "secure_token",
 *     "download_mbps": 465.3,
 *     "upload_mbps": 95.7,
 *     "ping_ms": 15.2,
 *     "server_location": "New York",
 *     "test_duration_seconds": 45,
 *     "timestamp": "2025-10-29T23:15:00Z"
 * }
 */
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/agent_auth.php';

header('Content-Type: application/json');

// Only accept POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

try {
    $input = json_decode(file_get_contents('php://input'), true);
    
    if (!$input) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Invalid JSON']);
        exit;
    }
    

// Agent-authenticated: identity, hardware_id pinning, API key and HMAC
// signature are all verified by inc/agent_auth.php. The agent_token field this
// endpoint used to read was never actually checked against anything.
$authenticated_firewall = authenticateAgentRequest($input);
$firewall_id = (int)$authenticated_firewall['id'];

    // Numbers only, within what a link can carry (10 Tbit/s), and a short text location: a string, a negative, an
    // absurd value or a non-text location used to be cast and stored, or ended in a database error.
    $num = static function ($v, float $max): ?float {
        if (!(is_int($v) || is_float($v) || (is_string($v) && is_numeric($v)))) {
            return null;
        }
        $f = (float)$v;
        return is_finite($f) && $f >= 0 && $f <= $max ? $f : null;
    };
    $download_mbps = $num($input['download_mbps'] ?? null, 10000000);
    $upload_mbps = $num($input['upload_mbps'] ?? 0, 10000000);
    $ping_ms = $num($input['ping_ms'] ?? 0, 60000);
    $server_location = $input['server_location'] ?? 'Unknown';

    // Validate required fields
    if (!$firewall_id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Missing firewall_id']);
        exit;
    }

    if ($download_mbps === null || $download_mbps <= 0 || $upload_mbps === null || $ping_ms === null) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Invalid speed values']);
        exit;
    }
    if (!is_string($server_location) || mb_strlen($server_location) > 255) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Invalid server_location']);
        exit;
    }

    // Verify firewall exists
    $verify_stmt = db()->prepare('SELECT id FROM firewalls WHERE id = ?');
    $verify_stmt->execute([$firewall_id]);
    if (!$verify_stmt->fetch()) {
        http_response_code(401);
        echo json_encode(['success' => false, 'error' => 'Invalid firewall']);
        exit;
    }
    
    // Store speedtest result
    $insert_stmt = db()->prepare('
        INSERT INTO firewall_speedtest (firewall_id, download_mbps, upload_mbps, ping_ms, server_location, test_date)
        VALUES (?, ?, ?, ?, ?, NOW())
    ');
    
    $insert_stmt->execute([
        $firewall_id,
        $download_mbps,
        $upload_mbps,
        $ping_ms,
        $server_location
    ]);
    
    echo json_encode([
        'success' => true,
        'message' => 'SpeedTest result stored successfully',
        'firewall_id' => $firewall_id,
        'download_mbps' => $download_mbps,
        'upload_mbps' => $upload_mbps,
        'ping_ms' => $ping_ms,
        'server_location' => $server_location,
        'stored_at' => date('Y-m-d H:i:s')
    ]);
    
} catch (Exception $e) {
    error_log("agent_speedtest_result.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'error' => 'Internal server error'
    ]);
}
