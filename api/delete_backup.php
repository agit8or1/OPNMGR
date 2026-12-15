<?php
/**
 * Delete Backup API
 * Deletes specified backup file and database record
 */
require_once __DIR__ . '/../inc/bootstrap.php';

requireLogin();
requireAdmin();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Read JSON input
$input = json_decode(file_get_contents('php://input'), true);

if (!$input) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid JSON input']);
    exit;
}

$backup_id = (int)($input['backup_id'] ?? 0);
$csrf_token = $input['csrf'] ?? '';

// Validate CSRF token
if (!csrf_verify($csrf_token)) {
    http_response_code(403);
    // No session id or token material in the answer (it used to carry both, as "debug").
    echo json_encode(['success' => false, 'message' => 'CSRF verification failed']);
    exit;
}

if (!$backup_id) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Missing backup ID']);
    exit;
}

try {
    // Get backup info
    $stmt = db()->prepare("
        SELECT b.*, f.hostname 
        FROM backups b 
        JOIN firewalls f ON b.firewall_id = f.id 
        WHERE b.id = ?
    ");
    $stmt->execute([$backup_id]);
    $backup = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$backup) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'Backup not found']);
        exit;
    }
    
    // Delete the backup's file wherever it is stored. Only the pre-3.12 directory inside the document root was
    // tried, so every backup kept in backup_storage_root() stayed on disk after its row was deleted.
    // Only a file inside the storage root or the legacy directory is removed, whatever a row says.
    require_once __DIR__ . '/../inc/backup_storage.php';
    $resolved = resolve_backup_path_status($backup);
    $file_deleted = false;
    $real = $resolved['path'] !== null ? realpath($resolved['path']) : false;
    $inside = false;
    foreach ([backup_storage_root(), BACKUP_LEGACY_DIR] as $root) {
        $rootReal = realpath($root);
        if ($real !== false && $rootReal !== false && str_starts_with($real, rtrim($rootReal, '/') . '/')) {
            $inside = true;
        }
    }
    if ($inside && is_file((string)$real)) {
        $file_deleted = @unlink((string)$real);
    }

    // Delete database record (even if file doesn't exist)
    $stmt = db()->prepare("DELETE FROM backups WHERE id = ?");
    $stmt->execute([$backup_id]);
    
    // Log the deletion
    $stmt = db()->prepare("
        INSERT INTO system_logs (firewall_id, category, message, level, timestamp) 
        VALUES (?, 'backup', ?, 'INFO', NOW())
    ");
    $stmt->execute([$backup['firewall_id'], "Backup deleted for firewall: " . $backup['hostname']]);
    
    echo json_encode([
        'success' => true,
        'message' => 'Backup deleted successfully',
        'file_deleted' => $file_deleted
    ]);
    
} catch (Exception $e) {
    error_log("delete_backup.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Internal server error'
    ]);
}
?>