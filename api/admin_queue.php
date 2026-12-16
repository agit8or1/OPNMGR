<?php
/**
 * Administration Queue Management API
 * Manages firewall commands, HTTP requests, and system tasks
 */
require_once __DIR__ . '/../inc/bootstrap.php';

header('Content-Type: application/json');
requireLogin();
requireAdmin();

$action = $_GET['action'] ?? '';

switch ($action) {
    case 'get_command_queue':
        getCommandQueue();
        break;
    case 'get_request_queue':
        getRequestQueue();
        break;
    case 'cancel_command':
        cancelCommand();
        break;
    case 'cancel_request':
        cancelRequest();
        break;
    case 'delete_command':
        deleteCommand();
        break;
    case 'delete_request':
        deleteRequest();
        break;
    case 'clear_command_queue':
        clearCommandQueue();
        break;
    case 'clear_request_queue':
        clearRequestQueue();
        break;
    case 'retry_command':
        retryCommand();
        break;
    case 'get_queue_summary':
        getQueueSummary();
        break;
    case 'get_recent_activity':
        getRecentActivity();
        break;
    case 'purge_old_commands':
        purgeOldCommands();
        break;
    case 'get_global_queue_summary':
        getGlobalQueueSummary();
        break;
    case 'get_command_output':
        getCommandOutput();
        break;
    case 'get_request_response':
        getRequestResponse();
        break;
    default:
        http_response_code(400);
        echo json_encode(['error' => 'Invalid action']);
}

/** A refusal the caller can act on: 400 for a bad request, 404 for a row that is not there. */
function aq_refuse(int $status, string $message): void {
    http_response_code($status);
    echo json_encode(['success' => false, 'error' => $message]);
}

/** Rows to list: 1..500, so a negative or huge limit is not an SQL error or an unbounded read. */
function aq_limit(): int {
    return max(1, min(500, (int)($_GET['limit'] ?? 50)));
}

/** A status filter: 'all' or a value of the queue's status column; anything else is refused. */
function aq_status_filter($status, array $allowed): ?string {
    if ($status === 'all' || (is_string($status) && in_array($status, $allowed, true))) {
        return $status;
    }
    return null;
}

/**
 * The firewall a request names, or null when it names none - then a listing or a row action covers every firewall
 * (this endpoint is administrator-only, and administrators are unrestricted).
 *
 * Every action defaulted to firewall 21, a development id. The queue page sends no firewall, so on any other
 * installation it listed nothing and could cancel, delete or retry nothing; and a clear without an id emptied
 * firewall 21's queue, whichever firewall that is.
 */
function aq_firewall_id($value): ?int {
    $id = is_scalar($value) ? (int)$value : 0;
    return $id > 0 ? $id : null;
}

/** [SQL condition, params] for an optional firewall. */
function aq_fw_where(?int $firewallId): array {
    return $firewallId === null ? ['1=1', []] : ['firewall_id = ?', [$firewallId]];
}

function getCommandQueue() {
    try {
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($_GET['firewall_id'] ?? null));
        $status = aq_status_filter($_GET['status'] ?? 'all', ['pending', 'sent', 'completed', 'failed', 'cancelled']);
        if ($status === null) {
            aq_refuse(400, 'Invalid status');
            return;
        }
        $limit = aq_limit();
        
        $where_clause = "WHERE {$fwWhere}";
        $params = $fwParams;
        
        if ($status !== 'all') {
            $where_clause .= " AND status = ?";
            $params[] = $status;
        }
        
        $stmt = db()->prepare("
            SELECT id, command, status, 
                   DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%sZ') as created_at,
                   DATE_FORMAT(sent_at, '%Y-%m-%dT%H:%i:%sZ') as sent_at,
                   DATE_FORMAT(completed_at, '%Y-%m-%dT%H:%i:%sZ') as completed_at,
                   result,
                   TIMESTAMPDIFF(MINUTE, created_at, COALESCE(completed_at, NOW())) as age_minutes
            FROM firewall_commands 
            $where_clause
            ORDER BY created_at DESC 
            LIMIT ?
        ");
        
        $params[] = $limit;
        $stmt->execute($params);
        $commands = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        // Get status counts
        $count_stmt = db()->prepare("
            SELECT status, COUNT(*) as count 
            FROM firewall_commands 
            WHERE {$fwWhere}
            GROUP BY status
        ");
        $count_stmt->execute($fwParams);
        $status_counts = $count_stmt->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'commands' => $commands,
            'status_counts' => $status_counts
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function getRequestQueue() {
    try {
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($_GET['firewall_id'] ?? null));
        $status = aq_status_filter($_GET['status'] ?? 'all', ['pending', 'processing', 'completed', 'failed', 'timeout', 'cancelled']);
        if ($status === null) {
            aq_refuse(400, 'Invalid status');
            return;
        }
        $limit = aq_limit();
        
        $where_clause = "WHERE {$fwWhere}";
        $params = $fwParams;
        
        if ($status !== 'all') {
            $where_clause .= " AND status = ?";
            $params[] = $status;
        }
        
        $stmt = db()->prepare("
            SELECT id, client_id, method, path, status, response_status, 
                   DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%sZ') as created_at,
                   DATE_FORMAT(completed_at, '%Y-%m-%dT%H:%i:%sZ') as completed_at,
                   TIMESTAMPDIFF(MINUTE, created_at, COALESCE(completed_at, NOW())) as age_minutes,
                   SUBSTRING(headers, 1, 100) as headers_preview
            FROM request_queue 
            $where_clause
            ORDER BY created_at DESC 
            LIMIT ?
        ");
        
        $params[] = $limit;
        $stmt->execute($params);
        $requests = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        // Get status counts
        $count_stmt = db()->prepare("
            SELECT status, COUNT(*) as count 
            FROM request_queue 
            WHERE {$fwWhere}
            GROUP BY status
        ");
        $count_stmt->execute($fwParams);
        $status_counts = $count_stmt->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'requests' => $requests,
            'status_counts' => $status_counts
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function cancelCommand() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $command_id = (int)($input['id'] ?? 0);
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($input['firewall_id'] ?? null));
        
        if (!$command_id) {
            aq_refuse(400, 'Missing command ID');
            return;
        }
        
        $stmt = db()->prepare("
            UPDATE firewall_commands 
            SET status = 'cancelled', completed_at = NOW() 
            WHERE id = ? AND {$fwWhere} AND status = 'pending'
        ");
        $stmt->execute(array_merge([$command_id], $fwParams));
        
        if ($stmt->rowCount() > 0) {
            echo json_encode(['success' => true, 'message' => 'Command cancelled successfully']);
        } else {
            aq_refuse(404, 'Command not found or already processed');
        }
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function cancelRequest() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $request_id = (int)($input['id'] ?? 0);
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($input['firewall_id'] ?? null));
        
        if (!$request_id) {
            aq_refuse(400, 'Missing request ID');
            return;
        }
        
        $stmt = db()->prepare("
            UPDATE request_queue 
            SET status = 'cancelled', updated_at = NOW() 
            WHERE id = ? AND {$fwWhere} AND status = 'pending'
        ");
        $stmt->execute(array_merge([$request_id], $fwParams));
        
        if ($stmt->rowCount() > 0) {
            echo json_encode(['success' => true, 'message' => 'Request cancelled successfully']);
        } else {
            aq_refuse(404, 'Request not found or already processed');
        }
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function deleteCommand() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $command_id = (int)($input['id'] ?? 0);
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($input['firewall_id'] ?? null));
        
        if (!$command_id) {
            aq_refuse(400, 'Missing command ID');
            return;
        }
        
        $stmt = db()->prepare("
            DELETE FROM firewall_commands 
            WHERE id = ? AND {$fwWhere}
        ");
        $stmt->execute(array_merge([$command_id], $fwParams));
        
        if ($stmt->rowCount() > 0) {
            echo json_encode(['success' => true, 'message' => 'Command deleted successfully']);
        } else {
            aq_refuse(404, 'Command not found');
        }
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function deleteRequest() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $request_id = (int)($input['id'] ?? 0);
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($input['firewall_id'] ?? null));
        
        if (!$request_id) {
            aq_refuse(400, 'Missing request ID');
            return;
        }
        
        $stmt = db()->prepare("
            DELETE FROM request_queue 
            WHERE id = ? AND {$fwWhere}
        ");
        $stmt->execute(array_merge([$request_id], $fwParams));
        
        if ($stmt->rowCount() > 0) {
            echo json_encode(['success' => true, 'message' => 'Request deleted successfully']);
        } else {
            aq_refuse(404, 'Request not found');
        }
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function clearCommandQueue() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $firewall_id = aq_firewall_id($input['firewall_id'] ?? null);
        if ($firewall_id === null) {
            aq_refuse(400, 'Missing firewall ID');
            return;
        }
        $status = aq_status_filter($input['status'] ?? 'all', ['pending', 'sent', 'completed', 'failed', 'cancelled']);
        if ($status === null) {
            aq_refuse(400, 'Invalid status');
            return;
        }
        
        if ($status === 'all') {
            $stmt = db()->prepare("DELETE FROM firewall_commands WHERE firewall_id = ?");
            $stmt->execute([$firewall_id]);
        } else {
            $stmt = db()->prepare("DELETE FROM firewall_commands WHERE firewall_id = ? AND status = ?");
            $stmt->execute([$firewall_id, $status]);
        }
        
        $cleared_count = $stmt->rowCount();
        
        echo json_encode([
            'success' => true, 
            'message' => "Cleared $cleared_count command(s)",
            'cleared_count' => $cleared_count
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function clearRequestQueue() {
    try {
        // Read JSON input
        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $firewall_id = aq_firewall_id($input['firewall_id'] ?? null);
        if ($firewall_id === null) {
            aq_refuse(400, 'Missing firewall ID');
            return;
        }
        $status = aq_status_filter($input['status'] ?? 'all', ['pending', 'processing', 'completed', 'failed', 'timeout', 'cancelled']);
        if ($status === null) {
            aq_refuse(400, 'Invalid status');
            return;
        }
        
        if ($status === 'all') {
            $stmt = db()->prepare("DELETE FROM request_queue WHERE firewall_id = ?");
            $stmt->execute([$firewall_id]);
        } else {
            $stmt = db()->prepare("DELETE FROM request_queue WHERE firewall_id = ? AND status = ?");
            $stmt->execute([$firewall_id, $status]);
        }
        
        $cleared_count = $stmt->rowCount();
        
        echo json_encode([
            'success' => true, 
            'message' => "Cleared $cleared_count request(s)",
            'cleared_count' => $cleared_count
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function retryCommand() {
    try {
        // CSRF validation
        if (!csrf_verify($_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $command_id = (int)($_POST['command_id'] ?? 0);
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($_POST['firewall_id'] ?? null));
        
        if (!$command_id) {
            aq_refuse(400, 'Missing command ID');
            return;
        }
        
        $stmt = db()->prepare("
            UPDATE firewall_commands 
            SET status = 'pending', sent_at = NULL, completed_at = NULL, result = NULL 
            WHERE id = ? AND {$fwWhere}
        ");
        $stmt->execute(array_merge([$command_id], $fwParams));
        
        if ($stmt->rowCount() > 0) {
            echo json_encode(['success' => true, 'message' => 'Command reset to pending status']);
        } else {
            aq_refuse(404, 'Command not found');
        }
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function getQueueSummary() {
    try {
        $firewall_id = aq_firewall_id($_GET['firewall_id'] ?? null);
        [$fwWhere, $fwParams] = aq_fw_where($firewall_id);
        
        // Command queue summary
        $cmd_stmt = db()->prepare("
            SELECT 
                COUNT(*) as total_commands,
                SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending_commands,
                SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) as sent_commands,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_commands,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_commands,
                MIN(created_at) as oldest_command,
                MAX(created_at) as newest_command
            FROM firewall_commands 
            WHERE {$fwWhere}
        ");
        $cmd_stmt->execute($fwParams);
        $command_summary = $cmd_stmt->fetch(PDO::FETCH_ASSOC);
        
        // Request queue summary
        $req_stmt = db()->prepare("
            SELECT 
                COUNT(*) as total_requests,
                SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending_requests,
                SUM(CASE WHEN status = 'processing' THEN 1 ELSE 0 END) as processing_requests,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_requests,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_requests,
                MIN(created_at) as oldest_request,
                MAX(created_at) as newest_request
            FROM request_queue 
            WHERE {$fwWhere}
        ");
        $req_stmt->execute($fwParams);
        $request_summary = $req_stmt->fetch(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'firewall_id' => $firewall_id,
            'command_summary' => $command_summary,
            'request_summary' => $request_summary
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function getRecentActivity() {
    try {
        [$fwWhere, $fwParams] = aq_fw_where(aq_firewall_id($_GET['firewall_id'] ?? null));
        $hours = max(1, min(720, (int)($_GET['hours'] ?? 24)));
        
        // Recent commands
        $cmd_stmt = db()->prepare("
            SELECT 'command' as type, id, command as description, status, 
                   created_at, completed_at, result
            FROM firewall_commands 
            WHERE {$fwWhere} AND created_at > DATE_SUB(NOW(), INTERVAL ? HOUR)
            
            UNION ALL
            
            SELECT 'request' as type, id, CONCAT(method, ' ', path) as description, 
                   status, created_at, completed_at, CAST(response_status AS CHAR) as result
            FROM request_queue 
            WHERE {$fwWhere} AND created_at > DATE_SUB(NOW(), INTERVAL ? HOUR)
            
            ORDER BY created_at DESC
            LIMIT 100
        ");
        $cmd_stmt->execute(array_merge($fwParams, [$hours], $fwParams, [$hours]));
        $recent_activity = $cmd_stmt->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'recent_activity' => $recent_activity,
            'hours' => $hours
        ]);
        
    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function purgeOldCommands() {
    try {
        requireLogin();
        requireAdmin();

        $input = json_decode(file_get_contents('php://input'), true);

        // CSRF validation
        $csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
            return;
        }

        $retention_days = max(1, (int)($input['retention_days'] ?? 7));

        $purged = ['completed' => 0, 'failed' => 0, 'cancelled' => 0];

        // Purge completed older than retention period
        $stmt = db()->prepare("
            DELETE FROM firewall_commands
            WHERE status = 'completed' AND completed_at < DATE_SUB(NOW(), INTERVAL ? DAY)
        ");
        $stmt->execute([$retention_days]);
        $purged['completed'] = $stmt->rowCount();

        // Purge failed older than retention period * 2
        $stmt = db()->prepare("
            DELETE FROM firewall_commands
            WHERE status = 'failed' AND COALESCE(completed_at, created_at) < DATE_SUB(NOW(), INTERVAL ? DAY)
        ");
        $stmt->execute([$retention_days * 2]);
        $purged['failed'] = $stmt->rowCount();

        // Purge cancelled older than retention period * 2
        $stmt = db()->prepare("
            DELETE FROM firewall_commands
            WHERE status = 'cancelled' AND COALESCE(completed_at, created_at) < DATE_SUB(NOW(), INTERVAL ? DAY)
        ");
        $stmt->execute([$retention_days * 2]);
        $purged['cancelled'] = $stmt->rowCount();

        $total = array_sum($purged);
        echo json_encode([
            'success' => true,
            'message' => "Purged $total old commands",
            'purged' => $purged,
            'total' => $total
        ]);

    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php purge error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

function getGlobalQueueSummary() {
    try {
        $stmt = db()->query("
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending,
                SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) as sent,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) as cancelled,
                SUM(CASE WHEN status = 'pending' AND created_at < DATE_SUB(NOW(), INTERVAL 10 MINUTE) THEN 1 ELSE 0 END) as stuck,
                MIN(created_at) as oldest_record,
                SUM(CASE WHEN status = 'completed' AND completed_at < DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 ELSE 0 END) as purgeable_completed,
                SUM(CASE WHEN status = 'failed' AND COALESCE(completed_at, created_at) < DATE_SUB(NOW(), INTERVAL 14 DAY) THEN 1 ELSE 0 END) as purgeable_failed,
                SUM(CASE WHEN status = 'cancelled' AND COALESCE(completed_at, created_at) < DATE_SUB(NOW(), INTERVAL 14 DAY) THEN 1 ELSE 0 END) as purgeable_cancelled
            FROM firewall_commands
        ");
        $summary = $stmt->fetch(PDO::FETCH_ASSOC);
        $summary['purgeable_total'] = (int)$summary['purgeable_completed'] + (int)$summary['purgeable_failed'] + (int)$summary['purgeable_cancelled'];

        echo json_encode([
            'success' => true,
            ...$summary
        ]);

    } catch (Exception $e) {
        http_response_code(500);
        error_log("admin_queue.php error: " . $e->getMessage());
        echo json_encode(['error' => 'Internal server error']);
    }
}

/**
 * The stored result of one queued command (admin_queue.php "View output"). Read-only; administrators only, like
 * every action here. Long results are cut at 20,000 characters.
 */
function getCommandOutput(): void {
    $id = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($id === false || $id === null) {
        aq_refuse(400, 'Invalid command id');
        return;
    }
    try {
        $stmt = db()->prepare('SELECT result FROM firewall_commands WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            aq_refuse(404, 'Command not found');
            return;
        }
        $out = (string)($row['result'] ?? '');
        if (strlen($out) > 20000) {
            $out = substr($out, 0, 20000) . "\n[... cut at 20,000 characters]";
        }
        echo json_encode(['success' => true, 'output' => $out]);
    } catch (Throwable $e) {
        error_log('admin_queue get_command_output: ' . $e->getMessage());
        aq_refuse(500, 'Database error');
    }
}

/**
 * The response to one queued proxy request (admin_queue.php "View response"): its HTTP status and the start of the
 * body. Response headers are not returned (they can carry the firewall's Set-Cookie).
 */
function getRequestResponse(): void {
    $id = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($id === false || $id === null) {
        aq_refuse(400, 'Invalid request id');
        return;
    }
    try {
        $stmt = db()->prepare('SELECT status, response_status, response_body FROM request_queue WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            aq_refuse(404, 'Request not found');
            return;
        }
        $body = (string)($row['response_body'] ?? '');
        $text = 'Status: ' . ($row['response_status'] !== null ? (int)$row['response_status'] : 'none') . ' (' . (string)$row['status'] . ')';
        if ($body !== '') {
            $text .= "\n\n" . (strlen($body) > 2000 ? substr($body, 0, 2000) . "\n[... cut at 2,000 characters]" : $body);
        }
        echo json_encode(['success' => true, 'response' => $text]);
    } catch (Throwable $e) {
        error_log('admin_queue get_request_response: ' . $e->getMessage());
        aq_refuse(500, 'Database error');
    }
}
