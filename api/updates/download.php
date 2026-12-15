<?php
/**
 * Update Download API Endpoint  
 * This provides update packages to customer instances
 */

// Include database connection
require_once __DIR__ . '/../../inc/bootstrap.php';
require_once __DIR__ . '/../../inc/permissions.php';

header('Content-Type: application/json');

// This endpoint took an instance_id, validated nothing, and returned an update
// package containing file contents and SQL statements for the caller to apply -
// to anyone who could reach it. The instance_id was read and never checked
// against anything.
//
// It belongs to the multi-instance update distribution built alongside the
// licensing subsystem removed in 3.29.0, and nothing in this codebase calls it.
// Machine-to-machine callers would need a credential of their own, which has
// never existed here; until one does, this is an administrator-only endpoint
// rather than an open one.
require_permission('system.maintenance');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true);

if (!$input || !isset($input['instance_id']) || !isset($input['update_id'])) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Missing required parameters']);
    exit;
}

$instance_id = $input['instance_id'];
$update_id = $input['update_id'];

// update_id names a version (update_3_122_0) and ends up in a file path; anything else is refused before use.
if (!is_string($update_id) || !preg_match('/^update_[A-Za-z0-9_-]+$/D', $update_id) || !is_scalar($instance_id)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid parameters']);
    exit;
}
$instance_id = substr(preg_replace('/[^A-Za-z0-9_.-]/', '', (string)$instance_id), 0, 64);

try {
    // Log the download request
    error_log("Update download for instance: $instance_id, update: $update_id");
    
    // Extract version from update_id (format: update_X_Y_Z)
    $version_parts = explode('_', $update_id);
    if (count($version_parts) >= 2) {
        array_shift($version_parts); // Remove 'update'
        $version = implode('.', $version_parts);
    } else {
        throw new Exception('Invalid update ID format');
    }
    
    // Get update information from database
    $stmt = db()->prepare("
        SELECT version, description, changelog 
        FROM platform_versions 
        WHERE version = ? AND status = 'released'
    ");
    $stmt->execute([$version]);
    $update_info = $stmt->fetch();
    
    if (!$update_info) {
        http_response_code(404);
        echo json_encode(['success' => false, 'error' => 'Update not found']);
        exit;
    }
    
    // Names and SQL come from the stored version, never from the request, and every value in the SQL is quoted:
    // a description containing a quote produced a broken (or a different) statement for the caller to run.
    $canonical_id = 'update_' . preg_replace('/[^A-Za-z0-9-]/', '_', (string)$update_info['version']);
    $q_version = db()->quote((string)$update_info['version']);
    $q_description = db()->quote((string)($update_info['description'] ?? ''));

    // For now, provide a basic update package
    // In a real system, this would contain actual files and database changes
    $update_package = [
        'id' => $canonical_id,
        'version' => $update_info['version'],
        'description' => $update_info['description'],
        'files' => [
            // Example: Add a simple update marker file
            [
                'path' => 'updates/applied/' . $canonical_id . '.txt',
                'content' => base64_encode("Update {$update_info['version']} applied on " . date('Y-m-d H:i:s')),
                'permissions' => '644'
            ]
        ],
        'sql' => [
            // Mark this update as applied in the database
            "INSERT INTO change_log (version, change_type, component, title, description, author, created_at) VALUES ({$q_version}, 'update_applied', 'system', 'Platform Update', {$q_description}, 'system', NOW()) ON DUPLICATE KEY UPDATE description = VALUES(description)"
        ],
        'requires_restart' => false
    ];
    
    echo json_encode([
        'success' => true,
        'update' => $update_package
    ]);
    
} catch (Exception $e) {
    error_log("Update download error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Internal server error']);
}
?>