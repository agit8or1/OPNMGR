<?php
/**
 * Queue a RAW SHELL command for a firewall to execute on next check-in.
 *
 * This is the privileged "Advanced / Raw Command" path. Prefer
 * api/queue_action.php, which exposes the structured operation catalogue with
 * validated parameters; this endpoint exists because an MSP administrator
 * genuinely needs an escape hatch, not as the normal way to do things.
 *
 * Requirements enforced here:
 *   - administrator role (configurable via raw_command_admin_only)
 *   - the capability can be switched off entirely, or limited to the approved
 *     command catalogue (raw_command_mode: off | approved | any)
 *   - valid CSRF token
 *   - explicit confirmation flag from the caller (an approved command whose
 *     catalogue entry does not ask for confirmation is exempt)
 *   - the command, the user, the source IP, the target firewall and the
 *     timestamp are all written to the audit log before the agent ever sees it
 */

require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/agent_commands.php';
require_once __DIR__ . '/../inc/approved_commands.php';

header('Content-Type: application/json');

// Authentication: require logged-in admin user
if (!isLoggedIn()) {
    http_response_code(401);
    echo json_encode(['success' => false, 'message' => 'Not authenticated']);
    exit;
}
if (!isAdmin()) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Admin access required']);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Validate CSRF token (from JSON body or header)
$input_raw = file_get_contents('php://input');
$input_check = json_decode($input_raw, true);
$csrf = $input_check['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
if (!csrf_verify($csrf)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$input = json_decode($input_raw, true);
$firewall_id = (int)($input['firewall_id'] ?? 0);
// Strings only: an array here was a TypeError, answered with a PHP fatal error instead of a 400.
$command = is_string($input['command'] ?? null) ? trim($input['command']) : '';
$description = is_string($input['description'] ?? null) ? trim($input['description']) : '';
$confirmed = !empty($input['confirm_raw']);

// The capability can be disabled fleet-wide without disabling structured
// operations. Checked after authentication so it cannot be probed anonymously.
if (!raw_commands_enabled()) {
    audit_log('command.raw', [
        'success'     => false,
        'firewall_id' => $firewall_id ?: null,
        'message'     => 'Raw command rejected: the raw shell capability is disabled',
    ]);
    http_response_code(403);
    echo json_encode([
        'success' => false,
        'message' => 'Raw shell commands are disabled. Use the structured operations instead.',
    ]);
    exit;
}

if (!$firewall_id || !$command) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Missing firewall_id or command']);
    exit;
}

// In 'approved' mode the command must match the approved command catalogue
// (inc/approved_commands.php), whose wildcards cannot carry shell syntax. The
// matched entry sets the risk, the timeout and whether confirmation is needed.
$mode = raw_command_mode();
$approval = null;
if ($mode === 'approved') {
    $approval = approved_command_check($command);
    if (!$approval['approved']) {
        audit_log('command.raw', [
            'success'     => false,
            'firewall_id' => $firewall_id,
            'message'     => 'Raw command rejected: it matches no entry in the approved command catalogue',
            'metadata'    => ['command' => substr($command, 0, 2000)],
        ]);
        http_response_code(403);
        echo json_encode([
            'success' => false,
            'message' => 'This command is not in the approved command catalogue. Only approved commands may run (Settings > Security policy).',
        ]);
        exit;
    }
}

// Explicit acknowledgement that this is the advanced path. The UI sets this
// from its confirmation dialog; a stray API call without it fails. An approved
// command whose catalogue entry does not ask for confirmation is exempt.
$needsConfirmation = $approval === null || $approval['requires_confirmation'];
if ($needsConfirmation && !$confirmed) {
    http_response_code(400);
    echo json_encode([
        'success' => false,
        'message' => $approval === null
            ? 'Raw shell execution requires explicit confirmation (confirm_raw).'
            : 'This approved command requires explicit confirmation (confirm_raw).',
        'hint'    => 'Structured operations are available at api/queue_action.php and do not require this.',
    ]);
    exit;
}

try {
    // queue_firewall_command() verifies the firewall exists, records the acting
    // user / source IP / timestamp against the row, and writes the audit entry
    // including the command text.
    $queued = queue_firewall_command(
        $firewall_id,
        $approval === null ? $command : approved_command_with_timeout($command, $approval['timeout_seconds']),
        $description !== '' ? $description : ($approval === null ? 'Raw shell command' : 'Approved command: ' . $approval['description']),
        $approval === null
            ? ['is_raw' => true, 'risk' => 'CRITICAL']
            : ['is_raw' => true, 'risk' => $approval['risk'],
               'parameters' => ['approved_command_ids' => array_map(fn($m) => (int)$m['id'], $approval['matches']), 'command' => $command]]
    );

    if (!$queued['ok']) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => $queued['error']]);
        exit;
    }

    echo json_encode([
        'success'    => true,
        'message'    => "Command queued for firewall {$queued['hostname']}",
        'command_id' => $queued['command_id'],
        'raw'        => true,
        'approved'   => $approval !== null,
        'risk'       => $approval['risk'] ?? 'CRITICAL',
    ]);

} catch (Exception $e) {
    error_log("queue_command.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Internal server error']);
}
?>