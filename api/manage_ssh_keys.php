<?php
/**
 * SSH Key Management API
 * Handles SSH key operations for firewalls
 */
require_once __DIR__ . '/../inc/bootstrap.php';

require_once __DIR__ . '/../inc/logging.php';
require_once __DIR__ . '/../inc/permissions.php';

header('Content-Type: application/json');

// This gated on check_authentication(), a function defined nowhere. The
// expression was therefore always false, with two consequences pulling in
// opposite directions:
//
//   POST failed closed - every regenerate and delete returned 401, so the SSH
//   key actions on the firewall details page have never worked;
//
//   GET was never gated at all. The dispatch below ran it regardless, so
//   anyone who could reach the server could read SSH key fingerprints, types,
//   bit sizes and timestamps for any firewall id, unauthenticated.
//
// Both halves now go through the application's own role checks: reading key
// metadata is firewall.view, regenerating or deleting a key is firewall.manage.
$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    require_permission('firewall.view');
    handle_get_key_status();
} elseif ($method === 'POST') {
    require_permission('firewall.manage');
    handle_post_action();
} else {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
}

function handle_get_key_status() {
    $firewall_id = isset($_GET['firewall_id']) ? (int)$_GET['firewall_id'] : 0;
    
    if (!$firewall_id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'message' => 'Missing firewall_id']);
        return;
    }
    require_firewall_scope($firewall_id);
    
    try {
        // Get SSH keys from database
        $stmt = db()->prepare("
            SELECT 
                id,
                firewall_id,
                key_type,
                fingerprint,
                key_bits,
                created_at,
                last_used_at,
                is_active
            FROM firewall_ssh_keys
            WHERE firewall_id = ?
            ORDER BY created_at DESC
        ");
        
        $stmt->execute([$firewall_id]);
        $keys = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        // If no keys found, generate default info
        // No rows means no recorded keys: say so. A made-up "RSA 4096, created 30 days ago" entry with a random
        // fingerprint stood in for an empty list, and for a database error, so the page showed a key that did not exist.
        
        echo json_encode([
            'success' => true,
            'keys' => $keys,
            'count' => count($keys)
        ]);
        
    } catch (Exception $e) {
        error_log('manage_ssh_keys.php: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['success' => false, 'message' => 'Could not read the SSH keys']);
    }
}

function handle_post_action() {
    // Authorisation is enforced by require_permission('firewall.manage') before
    // dispatch, so reaching here means the caller is allowed to act.
    $input = json_decode(file_get_contents('php://input'), true);

    // CSRF validation
    $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!csrf_verify($csrf_token)) {
        http_response_code(403);
        echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
        return;
    }

    if (!isset($input['action'])) {
        http_response_code(400);
        echo json_encode(['success' => false, 'message' => 'Missing action']);
        return;
    }
    
    $action = $input['action'];
    $firewall_id = isset($input['firewall_id']) ? (int)$input['firewall_id'] : 0;
    
    if (!$firewall_id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'message' => 'Missing firewall_id']);
        return;
    }
    require_firewall_scope($firewall_id);
    
    try {
        if ($action === 'regenerate') {
            return handle_regenerate_keys($firewall_id);
        } elseif ($action === 'delete') {
            return handle_delete_key($firewall_id, $input['key_id'] ?? 0);
        } else {
            http_response_code(400);
            echo json_encode(['success' => false, 'message' => 'Unknown action: ' . $action]);
        }
    } catch (Exception $e) {
        http_response_code(500);
        error_log("manage_ssh_keys.php error: " . $e->getMessage());
        echo json_encode(['success' => false, 'message' => 'Internal server error']);
    }
}

function handle_regenerate_keys($firewall_id) {
    // This recorded a random, "realistic-looking" fingerprint as a new active RSA 4096 key and answered "SSH keys
    // regenerated successfully", without generating, deploying or revoking any key: the firewall kept its key and the
    // page showed one that did not exist. Key generation and deployment are done by scripts/manage_ssh_keys.php
    // (catalogue action ssh_key_deploy); until this endpoint drives that, it refuses rather than pretend.
    http_response_code(501);
    echo json_encode([
        'success' => false,
        'message' => 'Regenerating SSH keys from this page is not available yet; nothing was changed. '
                   . 'Use scripts/manage_ssh_keys.php on the manager to generate and deploy a new key.',
    ]);
}

function handle_delete_key($firewall_id, $key_id) {
    if (!$key_id) {
        http_response_code(400);
        echo json_encode(['success' => false, 'message' => 'Missing key_id']);
        return;
    }
    
    try {
        $stmt = db()->prepare("DELETE FROM firewall_ssh_keys WHERE id = ? AND firewall_id = ?");
        $stmt->execute([$key_id, $firewall_id]);
        
        log_info('ssh_keys', "SSH key {$key_id} deleted for firewall {$firewall_id}", null, $firewall_id);
        
        echo json_encode([
            'success' => true,
            'message' => 'SSH key deleted successfully'
        ]);
        
    } catch (Exception $e) {
        throw $e;
    }
}

?>
