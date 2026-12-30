<?php
// System Backup & Restore
require_once __DIR__ . '/inc/bootstrap.php';
requireAdmin();

require_once __DIR__ . '/inc/system_backup.php';

$message = '';
$messageType = '';
$manualSteps = '';
$backupDir = sysbackup_dir();
$dbConn = ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME];

// Download streams one of our own archives. They hold .env and keys, so the
// name must be one this module wrote.
if (isset($_GET['download'])) {
    $filename = basename((string)$_GET['download']);
    $filepath = "{$backupDir}/{$filename}";
    if (sysbackup_valid_name($filename) && is_file($filepath)) {
        audit_log('system_backup.download', ['object_type' => 'system_backup', 'metadata' => ['file' => $filename]]);
        header('Content-Type: application/gzip');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Content-Length: ' . filesize($filepath));
        readfile($filepath);
        exit;
    }
    http_response_code(404);
    $message = 'Backup not found';
    $messageType = 'danger';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = 'CSRF validation failed';
        $messageType = 'danger';
    } elseif (isset($_POST['create_backup'])) {
        $r = sysbackup_create(__DIR__, $dbConn, defined('APP_VERSION') ? APP_VERSION : 'unknown');
        if ($r['ok']) {
            audit_log('system_backup.create', ['object_type' => 'system_backup', 'metadata' => ['file' => $r['name']]]);
            $message = "Backup created: {$r['name']}";
            $messageType = 'success';
        } else {
            error_log('system_backup.php backup error: ' . $r['error']);
            $message = 'Backup failed: ' . $r['error'];
            $messageType = 'danger';
        }
    } elseif (isset($_POST['delete_backup'])) {
        $filename = basename((string)($_POST['backup_file'] ?? ''));
        $filepath = "{$backupDir}/{$filename}";
        if (sysbackup_valid_name($filename) && is_file($filepath) && unlink($filepath)) {
            audit_log('system_backup.delete', ['object_type' => 'system_backup', 'metadata' => ['file' => $filename]]);
            $message = "Backup deleted: {$filename}";
            $messageType = 'success';
        } else {
            $message = 'Invalid backup file';
            $messageType = 'danger';
        }
    } elseif (isset($_POST['restore_backup']) || isset($_POST['restore_uploaded'])) {
        $filepath = null;
        $filename = '';
        if (isset($_POST['restore_uploaded'])) {
            $up = $_FILES['backup_upload'] ?? null;
            if (!$up || ($up['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                $message = 'No file uploaded or upload error occurred';
            } elseif ($up['size'] > 500 * 1024 * 1024) {
                $message = 'File too large. Maximum size is 500MB.';
            } else {
                // Stored under a name we generate; the uploaded name is never used.
                $filename = SYSBACKUP_PREFIX . date('Y-m-d_H-i-s') . '_upload.tar.gz';
                $filepath = "{$backupDir}/{$filename}";
                if (!is_dir($backupDir)) {
                    @mkdir($backupDir, 0700, true);
                }
                if (!move_uploaded_file($up['tmp_name'], $filepath)) {
                    $message = 'Failed to save uploaded file';
                    $filepath = null;
                } else {
                    chmod($filepath, 0600);
                }
            }
        } else {
            $filename = basename((string)($_POST['backup_file'] ?? ''));
            if (sysbackup_valid_name($filename) && is_file("{$backupDir}/{$filename}")) {
                $filepath = "{$backupDir}/{$filename}";
            } else {
                $message = 'Invalid backup file';
            }
        }
        if ($filepath !== null) {
            $r = sysbackup_restore_database($filepath, $dbConn);
            audit_log('system_backup.restore', ['object_type' => 'system_backup', 'success' => $r['ok'], 'metadata' => ['file' => $filename]]);
            if ($r['ok']) {
                $message = "Database restored from {$filename}. Sign in again if your session ends. Files were not changed; the steps below restore .env and firewall keys if you need them.";
                $messageType = 'success';
                $manualSteps = sysbackup_manual_restore_steps($filename, __DIR__);
                if (!empty($r['auth_notes'])) {
                    $message .= ' Agent authentication: ' . implode(' ', $r['auth_notes']);
                    $messageType = 'warning';
                }
            } else {
                error_log('system_backup.php restore error: ' . $r['error']);
                $message = 'Restore failed: ' . $r['error'];
                if (isset($_POST['restore_uploaded'])) {
                    @unlink($filepath);
                }
            }
        }
        if ($messageType === '') {
            $messageType = 'danger';
        }
    }
}

$backups = sysbackup_list();

require_once 'inc/header.php';
?>

<div class="page-header">
    <h1>System backup and restore</h1>
    <p class="page-description">
        Back up OPNManager itself: the database, <code>.env</code> (database credentials and the master key) and the firewall SSH keys.
        Restore replaces the database only; files are restored by hand with the steps shown after a restore.
        A restored database starts paused: nothing is sent to firewalls or integrations until you resume it on Recovery.
    </p>
</div>
<ul class="nav nav-tabs mb-3" aria-label="System backup">
    <li class="nav-item"><a class="nav-link active" aria-current="page" href="/system_backup.php">Backups</a></li>
    <li class="nav-item"><a class="nav-link" href="/manager_recovery.php">Recovery</a></li>
</ul>

<?php if ($message): ?>
<div class="alert alert-<?php echo htmlspecialchars($messageType); ?> alert-dismissible fade show" role="alert">
    <?php echo htmlspecialchars($message); ?>
    <?php if ($manualSteps !== ''): ?><pre class="mt-2 mb-0"><code><?php echo htmlspecialchars($manualSteps); ?></code></pre><?php endif; ?>
    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
</div>
<?php endif; ?>

<div class="row g-4">
    <!-- Create Backup Card -->
    <div class="col-md-6">
        <div class="card">
            <h2 class="h4"><i class="fa fa-plus-circle me-2"></i> Create New Backup</h2>
            <p class="text-muted">
                This will create a compressed backup containing:
            </p>
            <ul class="text-muted">
                <li>Complete database export</li>
                <li><code>.env</code>, including the master key that decrypts stored secrets</li>
                <li>SSH keys for firewall access (<code>keys/</code>)</li>
                <li>Metadata (version, date)</li>
            </ul>
            
            <form method="POST" action="">
                <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                <button type="submit" name="create_backup" class="btn btn-success btn-lg w-100">
                    <i class="fa fa-download me-2"></i> Create Backup Now
                </button>
            </form>
            
            <div class="alert alert-info mt-3 mb-0">
                <i class="fa fa-info-circle me-2"></i>
                <strong>Retention Policy:</strong> Last 10 backups are kept automatically. Older backups are deleted.
            </div>
        </div>
    </div>
    
    <!-- Backup Statistics Card -->
    <div class="col-md-6">
        <div class="card">
            <h2 class="h4"><i class="fa fa-chart-bar me-2"></i> Backup Statistics</h2>
            
            <div class="row text-center mt-3">
                <div class="col-6 mb-3">
                    <div class="kpi-tile tone-success">
                        <h2 class="text-success mb-0"><?php echo count($backups); ?></h2>
                        <small class="text-muted">Total Backups</small>
                    </div>
                </div>
                <div class="col-6 mb-3">
                    <div class="kpi-tile">
                        <h2 class="text-info mb-0">
                            <?php 
                            $totalSize = array_sum(array_column($backups, 'size'));
                            echo round($totalSize / 1024 / 1024, 1) . ' MB'; 
                            ?>
                        </h2>
                        <small class="text-muted">Total Size</small>
                    </div>
                </div>
            </div>
            
            <?php if (!empty($backups)): ?>
            <div class="mt-3">
                <strong>Latest Backup:</strong><br>
                <span class="text-muted"><?php echo htmlspecialchars($backups[0]['date']); ?></span>
            </div>
            <?php endif; ?>
            
            <div class="alert alert-warning mt-3 mb-0">
                <i class="fa fa-exclamation-triangle me-2"></i>
                <strong>Important:</strong> Backups contain secrets. Download them and store them off-server, encrypted.
            </div>
        </div>
    </div>
</div>

<!-- Upload Backup for Restore -->
<div class="card mt-4">
    <h3 class="h4"><i class="fa fa-cloud-upload-alt me-2"></i> Upload Backup to Restore</h3>
    <p class="text-muted">
        Upload a backup file from another OPNManager installation or a previously downloaded backup for disaster recovery.
    </p>
    
    <form method="POST" action="" enctype="multipart/form-data" id="uploadRestoreForm">
        <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
        <input type="hidden" name="restore_uploaded" value="1">
        
        <div class="row align-items-end">
            <div class="col-md-8">
                <label for="backup_upload" class="form-label">
                    <i class="fa fa-file-archive me-2"></i>Select Backup File
                </label>
                <input 
                    type="file" 
                    class="form-control" 
                    id="backup_upload" 
                    name="backup_upload" 
                    accept=".tar.gz,.tgz"
                    required
                >
                <div class="form-text text-muted">
                    Accepted formats: .tar.gz or .tgz (max 500MB)
                </div>
            </div>
            <div class="col-md-4">
                <button 
                    type="button" 
                    class="btn btn-warning btn-lg w-100" 
                    data-backup-action="upload-restore"
                >
                    <i class="fa fa-upload me-2"></i> Upload & Restore
                </button>
            </div>
        </div>
        
        <div class="alert alert-danger mt-3 mb-0">
            <i class="fa fa-exclamation-triangle me-2"></i>
            <strong>Warning:</strong> Restoring replaces the entire database. Create a backup of the current system first.
            Only archives created by this page are accepted.
        </div>
    </form>
</div>

<!-- Existing Backups -->
<div class="card mt-4">
    <h3 class="h4"><i class="fa fa-list me-2"></i> Existing Backups</h3>
    
    <?php if (empty($backups)): ?>
        <div class="alert alert-info">
            <i class="fa fa-info-circle me-2"></i>
            No backups found. Create your first backup above.
        </div>
    <?php else: ?>
        <div class="table-responsive">
            <table class="table table-striped">
                <thead>
                    <tr>
                        <th scope="col">Filename</th>
                        <th scope="col">Date Created</th>
                        <th scope="col">Size</th>
                        <th scope="col">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($backups as $backup): ?>
                    <tr>
                        <td>
                            <i class="fa fa-file-archive me-2 text-success"></i>
                            <?php echo htmlspecialchars($backup['filename']); ?>
                        </td>
                        <td><?php echo htmlspecialchars($backup['date']); ?></td>
                        <td><?php echo round($backup['size'] / 1024 / 1024, 2); ?> MB</td>
                        <td>
                            <a href="?download=<?php echo urlencode($backup['filename']); ?>" 
                               class="btn btn-sm btn-primary" 
                               title="Download backup">
                                <i class="fa fa-download"></i> Download
                            </a>
                            
                            <button type="button" 
                                    class="btn btn-sm btn-warning" 
                                    data-backup-action="restore" data-filename="<?php echo htmlspecialchars((string)$backup['filename'], ENT_QUOTES); ?>"
                                    title="Restore from this backup">
                                <i class="fa fa-upload"></i> Restore
                            </button>
                            
                            <button type="button" 
                                    class="btn btn-sm btn-danger" 
                                    data-backup-action="delete" data-filename="<?php echo htmlspecialchars((string)$backup['filename'], ENT_QUOTES); ?>"
                                    title="Delete backup">
                                <i class="fa fa-trash"></i> Delete
                            </button>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<!-- Hidden forms for restore and delete -->
<form id="restoreForm" method="POST" action="" class="d-none">
    <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
    <input type="hidden" name="restore_backup" value="1">
    <input type="hidden" name="backup_file" id="restoreBackupFile">
</form>

<form id="deleteForm" method="POST" action="" class="d-none">
    <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
    <input type="hidden" name="delete_backup" value="1">
    <input type="hidden" name="backup_file" id="deleteBackupFile">
</form>

<script nonce="<?= csp_nonce() ?>">
// The backup buttons (data-backup-action) are wired here: the strict Content-Security-Policy runs no inline handlers.
document.addEventListener('click', function(e) {
    const btn = e.target.closest('[data-backup-action]');
    if (!btn) { return; }
    switch (btn.dataset.backupAction) {
        case 'upload-restore': confirmUploadRestore(e); break;
        case 'restore': confirmRestore(btn.dataset.filename); break;
        case 'delete': confirmDelete(btn.dataset.filename); break;
    }
});

async function confirmRestore(filename) {
    if ((await opnmgrConfirm('⚠️ WARNING: This will OVERWRITE the current system with data from the backup!\n\n' +
                'The entire database (firewalls, users, settings) is replaced.\n' +
                '.env and SSH keys are not changed.\n\n' +
                'Are you absolutely sure you want to restore from:\n' + filename + '?'))) {
        document.getElementById('restoreBackupFile').value = filename;
        document.getElementById('restoreForm').submit();
    }
}

async function confirmUploadRestore(clickEvent) {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = clickEvent || window.event;
    const fileInput = document.getElementById('backup_upload');
    
    if (!fileInput.files || fileInput.files.length === 0) {
        alert('Please select a backup file first.');
        return;
    }
    
    const file = fileInput.files[0];
    const filename = file.name;
    const fileSizeMB = (file.size / 1024 / 1024).toFixed(2);
    
    // Validate filename pattern
    if (!filename.startsWith('opnmanager_backup_')) {
        alert('Invalid backup file!\n\nFilename must start with "opnmanager_backup_".\n\nSelected: ' + filename);
        return;
    }
    
    // Validate file extension
    if (!filename.endsWith('.tar.gz') && !filename.endsWith('.tgz')) {
        alert('Invalid file type!\n\nOnly .tar.gz or .tgz files are allowed.\n\nSelected: ' + filename);
        return;
    }
    
    // Validate file size (500MB max)
    if (file.size > 500 * 1024 * 1024) {
        alert('File too large!\n\nMaximum size is 500MB.\n\nYour file: ' + fileSizeMB + ' MB');
        return;
    }
    
    if ((await opnmgrConfirm('⚠️ CRITICAL WARNING: This will COMPLETELY OVERWRITE the current system!\n\n' +
                'The uploaded backup will replace:\n' +
                '- ALL database data (firewalls, users, settings, history)\n' +
                '- ALL configuration files\n' +
                '- ALL SSH keys\n' +
                '- ALL SSL certificates\n\n' +
                'File: ' + filename + ' (' + fileSizeMB + ' MB)\n\n' +
                '⚠️ Make sure you have a backup of the CURRENT system first!\n\n' +
                'Continue with restore?'))) {
        
        // Show loading indicator
        const button = event.target.closest('button') || event.target;
        const originalText = button.innerHTML;
        button.disabled = true;
        button.innerHTML = '<i class="fa fa-spinner fa-spin me-2"></i> Uploading & Restoring...';
        
        // Submit the form
        document.getElementById('uploadRestoreForm').submit();
    }
}

async function confirmDelete(filename) {
    if ((await opnmgrConfirm('Are you sure you want to delete this backup?\n\n' + filename))) {
        document.getElementById('deleteBackupFile').value = filename;
        document.getElementById('deleteForm').submit();
    }
}
</script>


<?php require_once 'inc/footer.php'; ?>
