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
    // No debug block: it used to echo the session id and a prefix of the session's CSRF token.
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
    // Legal hold on the firewall's customer (inc/offboarding.php): retention overrides deletion.
    require_once __DIR__ . '/../inc/offboarding.php';
    if (offb_firewall_on_hold((int)$backup['firewall_id'])) {
        http_response_code(409);
        echo json_encode(['success' => false, 'message' => 'This firewall\'s customer is on legal hold; its backups cannot be deleted.']);
        exit;
    }
    
    // Delete the stored file. This used to look only in the pre-3.12 directory, so every backup stored since 3.12
    // (under storage_path, outside the document root) kept its bytes on disk with no row left pointing at them.
    // Same resolution and rules as retention (prune_expired_backups): an unreadable file is a permissions fault, so
    // the row stays; a file that cannot be deleted keeps its row so it is still accounted for. Only a file inside
    // the storage root or the legacy directory is ever removed, whatever a row's storage_path says.
    require_once __DIR__ . '/../inc/backup_storage.php';
    $located = resolve_backup_path_status($backup);
    if ($located['status'] === 'unreadable') {
        http_response_code(409);
        echo json_encode(['success' => false, 'message' => 'The backup file cannot be read by the server; nothing was deleted']);
        exit;
    }
    $file_deleted = false;
    if ($located['path'] !== null) {
        $real = realpath($located['path']);
        $inside = false;
        foreach ([backup_storage_root(), BACKUP_LEGACY_DIR] as $root) {
            $rootReal = realpath($root);
            if ($real !== false && $rootReal !== false && str_starts_with($real, rtrim($rootReal, '/') . '/')) {
                $inside = true;
            }
        }
        // A row pointing outside the storage directories loses its row; the file it names is never touched.
        if ($inside) {
            if (!@unlink((string)$real)) {
                http_response_code(500);
                echo json_encode(['success' => false, 'message' => 'The backup file could not be deleted; the record was kept']);
                exit;
            }
            $file_deleted = true;
        }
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