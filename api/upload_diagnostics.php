<?php
/**
 * Upload Diagnostics API
 * Receives diagnostic logs from firewalls
 *
 * Bounded: one file of at most UPLOAD_DIAGNOSTICS_MAX_BYTES, and the form
 * fields an agent sends in their exact shape, checked before the file is read
 * or hashed. The endpoint had no size limit at all.
 *
 * Signature: like api/upload_backup.php, a multipart upload never reaches
 * php://input, so a signed request here covered sha256 of an empty body - in
 * effect nothing of the upload. A signed upload now signs sha256 of the
 * uploaded file, which is what the agent's shell helper
 * (agent_shell_header_function) signs for an upload. No agent in this
 * repository - the OPNsense plugin through 1.9.3, the pfSense agent 1.0.x or
 * any queued command the manager builds - calls this endpoint, so no deployed
 * caller depends on the old body hash. Form fields stay outside the signature.
 */
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/agent_auth.php';

header('Content-Type: application/json');

const UPLOAD_DIAGNOSTICS_MAX_BYTES = 1048576;   // 1 MiB of log text

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$refuse = function (int $status, string $message) {
    http_response_code($status);
    echo json_encode(['error' => $message]);
    exit;
};

if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > UPLOAD_DIAGNOSTICS_MAX_BYTES + 65536) {
    $refuse(413, 'Diagnostics upload is too large');
}
if (count($_POST) > 16 || count($_FILES) > 1) {
    $refuse(400, 'Unexpected upload fields');
}
foreach (['firewall_id' => '/^[0-9]{1,10}$/D', 'hardware_id' => '/^[A-Za-z0-9_.:-]{1,64}$/D'] as $field => $pattern) {
    if (isset($_POST[$field]) && (!is_scalar($_POST[$field]) || !preg_match($pattern, (string)$_POST[$field]))) {
        $refuse(400, 'Invalid ' . $field);
    }
}

$uploaded = (isset($_FILES['log_file']) && is_array($_FILES['log_file'])) ? $_FILES['log_file'] : null;
$bodySha = null;
if ($uploaded !== null && ($uploaded['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
    && is_readable((string)($uploaded['tmp_name'] ?? ''))) {
    $size = @filesize((string)$uploaded['tmp_name']);
    if ($size === false || $size > UPLOAD_DIAGNOSTICS_MAX_BYTES) {
        $refuse(413, 'Diagnostics upload is too large');
    }
    $bodySha = hash_file('sha256', (string)$uploaded['tmp_name']) ?: null;
}

$firewall_id = (int)($_POST['firewall_id'] ?? 0);

// Centralised agent authentication: identity resolution, hardware_id
// pinning, API key verification and HMAC signature checking all live in
// inc/agent_auth.php. It emits a generic error and exits on failure.
$authenticated_firewall = authenticateAgentRequest(
    array_merge(is_array($_POST) ? $_POST : [], ['firewall_id' => $firewall_id]),
    $bodySha !== null ? ['body_sha256' => $bodySha] : []
);
$firewall_id = (int)$authenticated_firewall['id'];

if ($uploaded === null) {
    $refuse(400, 'No log file uploaded');
}
if (($uploaded['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || $bodySha === null) {
    $refuse(400, 'Upload failed');
}

try {
    $log_dir = '/var/www/opnsense/diagnostics';

    if (!is_dir($log_dir)) {
        mkdir($log_dir, 0755, true);
    }

    $timestamp = date('Y-m-d_H-i-s');
    $target_path = $log_dir . "/agent_diag_{$firewall_id}_{$timestamp}.log";

    if (move_uploaded_file($uploaded['tmp_name'], $target_path)) {
        $log_content = (string)file_get_contents($target_path, false, null, 0, 5000);
        $stmt = db()->prepare("INSERT INTO system_logs (firewall_id, category, message, level, timestamp) VALUES (?, 'agent_diagnostics', ?, 'INFO', NOW())");
        $stmt->execute([$firewall_id, $log_content]);

        echo json_encode(['success' => true, 'message' => 'Diagnostics uploaded', 'file' => basename($target_path)]);
    } else {
        throw new Exception('Failed to save file');
    }
} catch (Exception $e) {
    error_log("upload_diagnostics.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'Failed to upload diagnostics']);
}
