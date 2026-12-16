<?php
// Development > Package Builder
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('system.maintenance'); // role check, not just login (3.80.1)

// Packages hold the application source, so they are served through this page
// to signed-in maintainers only. /packages/ used to be a public directory.
if (isset($_GET['download'])) {
    $name = basename((string)$_GET['download']);
    $path = '/var/www/opnsense/packages/' . $name;
    if (!preg_match('/^opnsense_deploy_\d{8}_\d{6}\.tar\.gz$/', $name) || !is_file($path)) {
        http_response_code(404);
        exit('Package not found');
    }
    audit_log('package.download', ['object_type' => 'package', 'object_id' => $name, 'success' => true]);
    header('Content-Type: application/gzip');
    header('Content-Disposition: attachment; filename="' . $name . '"');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    exit;
}
$page_title = "Deployment Package Builder";
include 'inc/header.php';

// Files and directories to EXCLUDE from deployment package
$exclude_patterns = [
    // Deployment-related files
    'deploy_*.php',
    'deploy_*.sh',
    'manual_agent_deploy.html',
    'scripts/deploy_*',
    
    // Development tools (these stay on primary only)
    'package_builder.php',
    
    // Development menu items - ALL excluded from deployment
    'dev_info.php',
    'dev_tools.php',
    'dev_database.php',
    'dev_logs.php',
    'dev_test.php',
    'dev_api_test.php',
    'dev_cache.php',
    'dev_config.php',
    'dev_*.php',
    'phpinfo.php',
    'test.php',
    'test_*.php',
    'debug.php',
    'debug_*.php',
    
    // Temp/cache files
    '*.log',
    '*.tmp',
    'tmp/*',
    'cache/*',
    'logs/*',
    '/var/log/*',
    
    // Keys and sensitive data (will be regenerated on target)
    'keys/*',
    '.env',
    'config.php',
    
    // Git and development
    '.git/*',
    '.gitignore',
    '.vscode/*',
    '.idea/*',
    '*.swp',
    '*.swo',
    
    // Backup files
    '*.backup*',
    '*.bak',
    '*~',
    'backups/*',
    
    // Generated packages
    'packages/*',
    
    // Screenshots and documentation source
    'screenshots/*',
    'screenshots_*/*',
    '.archive/*',
];

$package_generated = false;
$package_url = '';
$package_filename = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['generate_package'])) {
    // The form rendered a token and the JavaScript sent it, but nothing here
    // ever looked at it - a decorative token is worse than none, because it
    // reads as protection in review.
    if (!csrf_verify($_POST['csrf'] ?? ($_POST['csrf_token'] ?? ''))) {
        http_response_code(403);
        echo json_encode(['success' => false, 'error' => 'Invalid CSRF token']);
        exit;
    }
    try {
        // Create packages directory if it doesn't exist
        $packages_dir = '/var/www/opnsense/packages';
        if (!is_dir($packages_dir)) {
            mkdir($packages_dir, 0750, true);
        }
        
        // Generate unique package name with timestamp
        $timestamp = date('Ymd_His');
        $package_filename = "opnsense_deploy_{$timestamp}.tar.gz";
        $package_path = "{$packages_dir}/{$package_filename}";
        
        // Build tar command with exclusions
        $exclude_args = [];
        foreach ($exclude_patterns as $pattern) {
            $exclude_args[] = "--exclude='{$pattern}'";
        }
        $exclude_string = implode(' ', $exclude_args);
        
        // Create tar archive
        $source_dir = '/var/www/opnsense';
        $tar_command = "cd /var/www && tar czf {$package_path} {$exclude_string} opnsense/ 2>&1";
        
        error_log("[PACKAGE_BUILDER] Creating package: {$package_filename}");
        error_log("[PACKAGE_BUILDER] Command: {$tar_command}");
        
        exec($tar_command, $output, $return_code);
        
        error_log("[PACKAGE_BUILDER] Tar return code: {$return_code}");
        error_log("[PACKAGE_BUILDER] Tar output: " . implode("\n", $output));
        
        if ($return_code === 0 && file_exists($package_path)) {
            $filesize = filesize($package_path);
            error_log("[PACKAGE_BUILDER] Package created successfully: {$filesize} bytes");
            
            $package_generated = true;
            
            // Generate download URL
            $package_url = opnmgr_server_url() . "/package_builder.php?download=" . rawurlencode($package_filename);
            
            // Log package creation to system_logs
            $stmt = db()->prepare("INSERT INTO system_logs (firewall_id, category, message, level, timestamp) VALUES (NULL, 'deployment', ?, 'INFO', NOW())");
            $stmt->execute(["Generated deployment package: {$package_filename} (" . round($filesize / 1024 / 1024, 2) . " MB)"]);
            error_log("[PACKAGE_BUILDER] Package created successfully: {$package_filename}");
            
            $success_message = "Deployment package created successfully! Size: " . round($filesize / 1024 / 1024, 2) . " MB";
        } else {
            $error_details = implode("\n", $output);
            error_log("[PACKAGE_BUILDER] ERROR: Failed to create package. Return code: {$return_code}, Output: {$error_details}");
            $error_message = "Failed to create package. Return code: {$return_code}. Check error logs for details.";
        }
    } catch (Exception $e) {
        error_log("package_builder.php error: " . $e->getMessage());
        $error_message = "An internal error occurred.";
    }
}

// Get list of existing packages
$existing_packages = [];
$packages_dir = '/var/www/opnsense/packages';
if (is_dir($packages_dir)) {
    $files = scandir($packages_dir);
    foreach ($files as $file) {
        if (preg_match('/^opnsense_deploy_\d{8}_\d{6}\.tar\.gz$/', $file)) {
            $filepath = "{$packages_dir}/{$file}";
            $existing_packages[] = [
                'filename' => $file,
                'size' => filesize($filepath),
                'created' => filemtime($filepath),
                'url' => opnmgr_server_url() . '/package_builder.php?download=' . rawurlencode($file)
            ];
        }
    }
    // Sort by creation time, newest first
    usort($existing_packages, function($a, $b) {
        return $b['created'] - $a['created'];
    });
}
?>

<link rel="stylesheet" href="/assets/css/pages/package_builder.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="package-builder-container">
    <div class="page-header">
        <h1>Deployment package builder</h1>
        <p class="page-description">Create a clean package of this installation for replicating it to another server.</p>
    </div>
    <div class="builder-card card card-body mb-4">
        
        <?php if (isset($success_message)): ?>
            <div class="alert alert-success">
                <i class="fa fa-check-circle me-2"></i> <?= htmlspecialchars($success_message) ?>
            </div>
        <?php endif; ?>
        
        <?php if (isset($error_message)): ?>
            <div class="alert alert-danger">
                <i class="fa fa-exclamation-triangle me-2"></i> <?= htmlspecialchars($error_message) ?>
            </div>
        <?php endif; ?>
        
        <div class="info-box">
            <h2 class="h4"><i class="fa fa-info-circle me-2"></i> About Deployment Packages</h2>
            <p>
                Create a clean deployment package for replicating this system to other servers.
                The package automatically excludes:
            </p>
            <ul>
                <li>All deployment tools and scripts (these remain on the primary server only)</li>
                <li>Development menu items (hidden on deployed instances)</li>
                <li>SSH keys and sensitive configuration (regenerated on target server)</li>
                <li>Temporary files, logs, and backups</li>
            </ul>
            <p class="mb-0">
                <strong>Note:</strong> Deployed servers will use IP addresses until FQDN and ACME SSL are configured.
                They check in with this manager at the address configured in Settings.
            </p>
        </div>
        
        <h2 class="h3">Excluded Files & Patterns</h2>
        <div class="exclude-list" tabindex="0" role="region" aria-label="Excluded files and patterns">
            <ul>
                <?php foreach ($exclude_patterns as $pattern): ?>
                    <li><?= htmlspecialchars($pattern) ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
        
        <form method="POST" class="mt-4">
            <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES) ?>">
            <button type="submit" name="generate_package" class="btn btn-primary generate-btn">
                <i class="fa fa-cogs me-2"></i> Generate Deployment Package
            </button>
        </form>
        
        <?php if ($package_generated): ?>
            <div class="package-info">
                <h3 class="h4"><i class="fa fa-check-circle me-2"></i> Package Generated Successfully!</h3>
                <p><strong>Filename:</strong> <?= htmlspecialchars($package_filename) ?></p>
                <p><strong>Download URL:</strong></p>
                <div class="package-url" id="packageUrl"><?= htmlspecialchars($package_url) ?></div>
                <button class="btn btn-secondary copy-btn" data-pkg-action="copy-generated">
                    <i class="fa fa-copy me-2"></i> Copy URL
                </button>
                <a href="/package_builder.php?download=<?= htmlspecialchars(rawurlencode($package_filename)) ?>" class="btn btn-secondary download-btn ms-2">
                    <i class="fa fa-download me-2"></i> Download
                </a>
                
                <div class="mt-3 pt-3 border-top-subtle">
                    <h4 class="h5">Installation Instructions</h4>
                    <pre class="overflow-x-auto">
# Download the package above (it needs your signed-in session), then copy it over:
scp <?= htmlspecialchars($package_filename) ?> target-server:/var/www/
# On the target server:
cd /var/www

tar xzf <?= htmlspecialchars($package_filename) ?>

cd opnsense
# Run initial setup
php setup.php

# Configure database connection
nano inc/db.php

# Set up web server
# Configure FQDN and SSL as needed</pre>
                </div>
            </div>
        <?php endif; ?>
    </div>
    
    <!-- Hidden CSRF token for API calls -->
    <input type="hidden" id="csrf_token" name="csrf" value="<?= csrf_token(); ?>">
    
    <?php if (!empty($existing_packages)): ?>
        <div class="builder-card card card-body mb-4">
            <h2 class="h2 section-title"><i class="fa fa-archive me-2"></i> Previous Packages</h2>
            <table class="table packages-table">
                <thead>
                    <tr>
                        <th scope="col">Filename</th>
                        <th scope="col">Size</th>
                        <th scope="col">Created</th>
                        <th scope="col">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($existing_packages as $pkg): ?>
                        <tr>
                            <td><?= htmlspecialchars($pkg['filename']) ?></td>
                            <td><?= number_format($pkg['size'] / 1024 / 1024, 2) ?> MB</td>
                            <td><?= date('Y-m-d H:i:s', $pkg['created']) ?></td>
                            <td>
                                <a href="<?= htmlspecialchars($pkg['url']) ?>" class="btn btn-sm btn-secondary download-btn">
                                    <i class="fa fa-download me-1"></i> Download
                                </a>
                                <button class="btn btn-sm btn-secondary copy-btn" data-pkg-action="copy-url" data-url="<?php echo htmlspecialchars((string)$pkg['url'], ENT_QUOTES); ?>">
                                    <i class="fa fa-copy me-1"></i> Copy URL
                                </button>
                                <button class="btn btn-sm btn-outline-danger delete-btn" data-pkg-action="delete" data-filename="<?php echo htmlspecialchars((string)$pkg['filename'], ENT_QUOTES); ?>">
                                    <i class="fa fa-trash me-1"></i> Delete
                                </button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<script nonce="<?= csp_nonce() ?>">
// The package buttons (data-pkg-action) are wired here: the strict Content-Security-Policy runs no inline handlers.
document.addEventListener('click', function(e) {
    const btn = e.target.closest('[data-pkg-action]');
    if (!btn) { return; }
    switch (btn.dataset.pkgAction) {
        case 'copy-generated': copyToClipboard(); break;
        case 'copy-url': copyUrl(btn.dataset.url); break;
        case 'delete': deletePackage(btn.dataset.filename); break;
    }
});

function copyToClipboard() {
    const urlText = document.getElementById('packageUrl').textContent;
    navigator.clipboard.writeText(urlText).then(() => {
        alert('URL copied to clipboard!');
    }).catch(err => {
        console.error('Failed to copy:', err);
    });
}

function copyUrl(url) {
    navigator.clipboard.writeText(url).then(() => {
        alert('URL copied to clipboard!');
    }).catch(err => {
        console.error('Failed to copy:', err);
    });
}

async function deletePackage(filename) {
    if (!(await opnmgrConfirm(`Are you sure you want to delete "${filename}"? This cannot be undone.`))) {
        return;
    }
    
    const formData = new FormData();
    formData.append('filename', filename);
    formData.append('csrf', document.querySelector('input[name="csrf"]')?.value || '');
    
    fetch('/api/delete_deployment_package.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('Package deleted successfully');
            location.reload();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        console.error('Delete error:', error);
        alert('Failed to delete package: ' + error.message);
    });
}
</script>

<?php include 'inc/footer.php'; ?>
