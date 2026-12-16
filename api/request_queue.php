<?php
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/request_queue.php';

requireLogin();

/**
 * HTTP Request Queue System
 * Handles proxying HTTP requests through firewall agent polling
 */
header('Content-Type: application/json');

// Handle different request methods
$method = $_SERVER['REQUEST_METHOD'];
$action = $_GET['action'] ?? '';

// Queueing, polling and answering proxied requests all write to the queue;
// only reading a response is a view.
require_permission($action === 'get_response' ? 'firewall.view' : 'firewall.manage');

switch ($action) {
    case 'queue_request':
        // queueRequest() inserts an arbitrary method, path, headers and body to
        // be proxied at a managed firewall. It sat behind requireLogin() alone:
        // no CSRF token, so an operator who loaded an attacker's page queued
        // whatever that page chose, and no role check, so a read-only account
        // could queue it too.
        //
        // proxy.php calls this over HTTP to localhost without forwarding a
        // session cookie, so that call has always been rejected by
        // requireLogin() and is not what this protects - see the release notes.
        if (!csrf_verify($_POST['csrf'] ?? ($_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '')))) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'Invalid CSRF token']);
            break;
        }
        queueRequest();
        break;
    case 'poll_requests':
    case 'submit_response':
        // Taking a queued request and answering it are the agent's side of the proxy; agents receive requests at
        // check-in. From a browser session they let one user read another's queued request (its headers) and answer
        // it with their own HTML and headers on the manager's origin, so they are refused for every role.
        http_response_code(403);
        echo json_encode(['success' => false, 'error' => 'This action is not available to signed-in users']);
        break;
    case 'get_response':
        getResponse();
        break;
    default:
        http_response_code(400);
        echo json_encode(['error' => 'Invalid action']);
}

function queueRequest() {
    $firewall_id = (int)($_POST['firewall_id'] ?? 0);
    $request_method = $_POST['method'] ?? 'GET';
    $request_path = $_POST['path'] ?? '/';
    // Never the operator's manager session cookie, CSRF token or other credentials (inc/request_queue.php).
    $request_headers = request_queue_forwardable_headers_json(is_string($_POST['headers'] ?? null) ? $_POST['headers'] : '{}');
    $request_body = $_POST['body'] ?? '';
    $client_id = $_POST['client_id'] ?? uniqid();
    
    if (!$firewall_id) {
        http_response_code(400);
        echo json_encode(['error' => 'Missing firewall_id']);
        return;
    }
    require_firewall_scope($firewall_id);
    
    try {
        $stmt = db()->prepare("INSERT INTO request_queue 
            (firewall_id, client_id, method, path, headers, body, status, created_at) 
            VALUES (?, ?, ?, ?, ?, ?, 'pending', NOW())");
        
        $stmt->execute([
            $firewall_id, $client_id, $request_method, 
            $request_path, $request_headers, $request_body
        ]);
        
        $request_id = db()->lastInsertId();
        
        echo json_encode([
            'success' => true,
            'request_id' => $request_id,
            'client_id' => $client_id
        ]);

    } catch (Exception $e) {
        error_log("request_queue.php queueRequest error: " . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'Failed to queue request']);
    }
}

function getResponse() {
    $client_id = $_GET['client_id'] ?? '';
    
    if (!$client_id) {
        http_response_code(400);
        echo json_encode(['error' => 'Missing client_id']);
        return;
    }
    
    try {
        $stmt = db()->prepare("SELECT response_status, response_headers, response_body, status, firewall_id 
            FROM request_queue WHERE client_id = ? ORDER BY created_at DESC LIMIT 1");
        
        $stmt->execute([$client_id]);
        $response = $stmt->fetch(PDO::FETCH_ASSOC);
        
        // Another customer's request answers exactly like one that does not exist. This used to stop with
        // require_firewall_scope()'s 404 instead, which told a scoped user that the client id exists.
        if (!$response || scope_firewall_denied((int)$response['firewall_id'])) {
            echo json_encode(['status' => 'not_found']);
            return;
        }
        
        if ($response['status'] !== 'completed') {
            echo json_encode(['status' => 'pending']);
            return;
        }
        
        echo json_encode([
            'status' => 'completed',
            'response_status' => $response['response_status'],
            'response_headers' => $response['response_headers'],
            'response_body' => $response['response_body']
        ]);
        
    } catch (Exception $e) {
        error_log("request_queue.php getResponse error: " . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'Failed to get response']);
    }
}
?>