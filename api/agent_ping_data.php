<?php
/**
 * Agent Ping Data API
 * Receives ping latency data from agents during checkin
 * 
 * Expected JSON payload:
 * {
 *     "firewall_id": 21,
 *     "agent_token": "secure_token",
 *     "ping_results": [
 *         { "latency_ms": 15.2 },
 *         { "latency_ms": 14.8 },
 *         { "latency_ms": 15.5 },
 *         { "latency_ms": 15.1 }
 *     ]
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
    
    $ping_results = $input['ping_results'] ?? [];

// Agent-authenticated: identity, hardware_id pinning, API key and HMAC
// signature are all verified by inc/agent_auth.php. The agent_token field this
// endpoint used to read was never actually checked against anything.
$authenticated_firewall = authenticateAgentRequest($input);
$firewall_id = (int)$authenticated_firewall['id'];

    
    if (!$firewall_id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Missing firewall_id']);
        exit;
    }
    
    if (empty($ping_results) || !is_array($ping_results)) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Missing ping_results']);
        exit;
    }
    if (count($ping_results) > 100) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Too many ping_results']);
        exit;
    }

    // Keep only real measurements: a number from 0 to 60 s. A string, a negative or an absurd value used to be cast
    // and stored (and a 0.0 was stored but left out of the average); a non-list ping_results ended in a fatal error.
    $latencies = [];
    foreach ($ping_results as $r) {
        $v = is_array($r) ? ($r['latency_ms'] ?? null) : null;
        if ((is_int($v) || is_float($v) || (is_string($v) && is_numeric($v))) && is_finite((float)$v)
            && (float)$v >= 0 && (float)$v <= 60000) {
            $latencies[] = (float)$v;
        }
    }

    if (empty($latencies)) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'No valid latency data']);
        exit;
    }

    $average_latency = array_sum($latencies) / count($latencies);

    $insert_stmt = db()->prepare('
        INSERT INTO firewall_agent_pings (firewall_id, latency_ms, ping_number, created_at)
        VALUES (?, ?, ?, NOW())
    ');

    $stored_count = 0;
    foreach ($latencies as $i => $latency) {
        $insert_stmt->execute([$firewall_id, $latency, $i + 1]);
        $stored_count++;
    }

    echo json_encode([
        'success' => true,
        'message' => "Stored $stored_count ping results",
        'average_latency_ms' => round($average_latency, 2),
        'min_latency_ms' => round(min($latencies), 2),
        'max_latency_ms' => round(max($latencies), 2)
    ]);
    
} catch (Exception $e) {
    error_log("agent_ping_data.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'error' => 'Internal server error'
    ]);
}
