<?php
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/agent_auth.php';

header('Content-Type: application/json');

// Accept both GET and POST methods
if (!in_array($_SERVER['REQUEST_METHOD'], ['GET', 'POST'])) {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Get data (handle both GET, POST form-encoded and JSON)
$input = null;
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $input = $_GET;
} elseif (isset($_POST['firewall_id'])) {
    $input = $_POST;
} else {
    $input = json_decode(file_get_contents('php://input'), true);
}

// If no input or missing firewall_id, try to identify by IP address
$firewall_id = (int)($input['firewall_id'] ?? 0);
$hardware_id = trim(is_string($input['hardware_id'] ?? null) ? $input['hardware_id'] : '');
$client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

// If no firewall_id provided, try to find it by WAN IP
if (!$firewall_id && $client_ip !== 'unknown') {
    $stmt = db()->prepare('SELECT id FROM firewalls WHERE wan_ip = ?');
    $stmt->execute([$client_ip]);
    $firewall = $stmt->fetch();
    if ($firewall) {
        $firewall_id = $firewall['id'];
    }
}


// Validate agent identity
// Centralised agent authentication: identity resolution, hardware_id
// pinning, API key verification and HMAC signature checking all live in
// inc/agent_auth.php. It emits a generic error and exits on failure.
$authenticated_firewall = authenticateAgentRequest(
    array_merge(is_array($input) ? $input : [], ['firewall_id' => $firewall_id])
);
$firewall_id = (int)$authenticated_firewall['id'];

$tunnel_port = (int)($input['tunnel_port'] ?? 443);
$auth_token = trim($input['auth_token'] ?? '');
$tunnel_type = is_string($input['tunnel_type'] ?? null) ? trim($input['tunnel_type']) : (isset($input['tunnel_type']) ? '' : 'request_queue');

// Validate inputs
// The two tunnel kinds this endpoint allocates for. Anything else (a non-string, or text longer than the column) was
// stored as given or ended in a database error.
if (!in_array($tunnel_type, ['request_queue', 'ssh'], true)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid tunnel_type']);
    exit;
}

if (!$firewall_id || !$tunnel_port) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Missing required fields']);
    exit;
}

try {
    // Verify firewall exists
    $stmt = db()->prepare('SELECT id, hostname, ip_address FROM firewalls WHERE id = ?');
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$firewall) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'Firewall not found']);
        exit;
    }

    // For SSH tunnels, use fixed port 8102, for others find available port
    $available_port = 8102;
    if ($tunnel_type !== 'ssh') {
        // Find an available port for non-SSH tunnels (starting from 8101)
        $available_port = 8101;
        for ($port = 8101; $port <= 8200; $port++) {
            $stmt = db()->prepare('SELECT id FROM firewalls WHERE tunnel_port = ? AND tunnel_active = 1 AND id != ?');
            $stmt->execute([$port, $firewall_id]);
            if (!$stmt->fetch()) {
                $available_port = $port;
                break;
            }
        }
    }

    // Update firewall tunnel status
    $stmt = db()->prepare('UPDATE firewalls SET tunnel_active = 1, tunnel_port = ?, tunnel_established = NOW(), tunnel_client_ip = ?, tunnel_type = ? WHERE id = ?');
    $client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $stmt->execute([$available_port, $client_ip, $tunnel_type, $firewall_id]);

    // Log the tunnel connection attempt
    error_log("Tunnel connection established for firewall {$firewall_id} on port {$available_port} from {$client_ip} (type: {$tunnel_type})");
    
    echo json_encode([
        'success' => true,
        'message' => 'Tunnel connection registered',
        'tunnel_port' => $available_port,
        'tunnel_type' => $tunnel_type,
        'firewall_id' => $firewall_id,
        'client_ip' => $client_ip
    ]);
} catch (Exception $e) {
    error_log("tunnel_connect.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Internal server error']);
}
?>