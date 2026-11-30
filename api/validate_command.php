<?php
/**
 * Preview: would this raw command be accepted, and on what terms?
 *
 * Uses the same matcher api/queue_command.php enforces
 * (inc/approved_commands.php), so the answer is the one the queue would give.
 * Queues nothing. Before 3.83.0 this matched with SQL LIKE, under which
 * 'ping -c 4 %' also approved 'ping -c 4 x; rm -rf /', and nothing called it.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/agent_commands.php';
require_once __DIR__ . '/../inc/approved_commands.php';
requireLogin();
requireAdmin();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true) ?: [];
$csrf_token = $input['csrf'] ?? $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'Invalid CSRF token']);
    exit;
}

$command = trim((string)($input['command'] ?? ''));
if ($command === '') {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Missing command']);
    exit;
}

try {
    $mode = raw_command_mode();
    $check = approved_command_check($command);
    $accepted = $mode === 'any' || ($mode === 'approved' && $check['approved']);
    // In 'any' mode the queue treats every command as unrestricted (CRITICAL,
    // confirmation required); catalogue terms apply only in 'approved' mode.
    $terms = $mode === 'approved' && $check['approved'];
    echo json_encode([
        'success'               => true,
        'mode'                  => $mode,
        'accepted'              => $accepted,
        'approved'              => $check['approved'],
        'risk_level'            => $terms ? $check['risk'] : ($accepted ? 'CRITICAL' : null),
        'requires_confirmation' => $terms ? $check['requires_confirmation'] : true,
        'timeout_seconds'       => $terms ? $check['timeout_seconds'] : null,
        'description'           => $check['description'],
        'matched_patterns'      => array_map(fn($m) => $m['command_pattern'], $check['matches']),
    ]);
} catch (Throwable $e) {
    error_log('validate_command.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Validation error']);
}
