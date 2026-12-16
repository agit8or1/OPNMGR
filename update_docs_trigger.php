<?php
// Development > Update Documentation Trigger
require_once __DIR__ . '/inc/bootstrap.php';
// Full login checks (timeouts, MFA enrolment) before the admin test, and both
// before any output so the redirect can take effect.
requireLogin();
requireAdmin();
require_once 'inc/header.php';

$message = '';
$messageType = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !csrf_verify($_POST['csrf'] ?? '')) {
    $message = 'Your session expired. Reload the page and try again.';
    $messageType = 'danger';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $version = trim($_POST['version'] ?? '');
    $description = trim($_POST['description'] ?? '');
    
    if (empty($version)) {
        $message = 'Version number is required';
        $messageType = 'danger';
    } elseif (!preg_match('/^\d+\.\d+\.\d+$/', $version)) {
        $message = 'Version must be in format X.Y.Z (e.g., 2.2.3)';
        $messageType = 'danger';
    } elseif (empty($description)) {
        $message = 'Description is required';
        $messageType = 'danger';
    } else {
        // Execute the update script
        // This installation's copy of the script; a fixed /var/www/opnsense path ran production's from any other copy.
        $scriptPath = __DIR__ . '/scripts/update_release_docs.php';
        $command = sprintf(
            'php %s %s %s 2>&1',
            escapeshellarg($scriptPath),
            escapeshellarg($version),
            escapeshellarg($description)
        );
        
        exec($command, $output, $returnCode);
        
        if ($returnCode === 0) {
            $message = 'Documentation updated successfully!<br><pre class="mt-2 p-2">' . 
                      htmlspecialchars(implode("\n", $output)) . '</pre>';
            $messageType = 'success';
        } else {
            $message = 'Error updating documentation:<br><pre class="mt-2 p-2">' . 
                      htmlspecialchars(implode("\n", $output)) . '</pre>';
            $messageType = 'danger';
        }
    }
}

// Get current version (check if already loaded by header)
if (!defined('APP_VERSION')) {
}
$currentVersion = defined('APP_VERSION') ? APP_VERSION : '0.0.0';

// Calculate next version suggestions
$parts = explode('.', $currentVersion);
$nextPatch = ($parts[0] ?? 0) . '.' . ($parts[1] ?? 0) . '.' . (($parts[2] ?? 0) + 1);
$nextMinor = ($parts[0] ?? 0) . '.' . (($parts[1] ?? 0) + 1) . '.0';
$nextMajor = (($parts[0] ?? 0) + 1) . '.0.0';

// Analyze recent changes for smart suggestions
$smartSuggestions = [];
$smartDescription = 'Bug fixes and improvements';
$analysisScript = __DIR__ . '/scripts/analyze_changes.php';
if (file_exists($analysisScript)) {
    $output = shell_exec('php ' . escapeshellarg($analysisScript) . ' 2>&1');
    $analysis = json_decode($output, true);
    if ($analysis && isset($analysis['suggestions'])) {
        $smartSuggestions = $analysis['suggestions'];
        $smartDescription = $analysis['description'];
    }
}
?>

<?php // Status colours, labels and cards come from the design system; the page needs no stylesheet of its own. ?>

<div class="page-header">
    <h1>Update documentation and version</h1>
    <p class="page-description">Automatically update version numbers, changelog, security assessment, and release notes.</p>
</div>

<?php if ($message): ?>
<div class="alert alert-<?php echo $messageType; ?> alert-dismissible fade show" role="alert">
    <?php echo $message; ?>
    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
</div>
<?php endif; ?>

<div class="card card-body mb-4">
    <div class="row">
        <div class="col-md-8">
            <h2 class="h4 mb-3">Release Information</h2>
            <form method="POST" action="">
                <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES); ?>">
                <div class="mb-3">
                    <label class="form-label fw-bold">Current Version</label>
                    <input aria-label="Current Version" type="text" class="form-control" value="<?php echo htmlspecialchars($currentVersion); ?>" readonly>
                </div>
                
                <div class="mb-3">
                    <label class="form-label fw-bold">New Version <span class="text-danger">*</span></label>
                    <input aria-label="New Version" type="text" name="version" class="form-control" placeholder="e.g., <?php echo $nextPatch; ?>" value="<?php echo $nextPatch; ?>" required>
                    <small class="text-info">
                        Quick suggestions: 
                        <button type="button" class="btn btn-sm btn-outline-light ms-2" data-set-version="<?php echo htmlspecialchars($nextPatch, ENT_QUOTES); ?>">
                            <?php echo $nextPatch; ?> (patch)
                        </button>
                        <button type="button" class="btn btn-sm btn-outline-light" data-set-version="<?php echo htmlspecialchars($nextMinor, ENT_QUOTES); ?>">
                            <?php echo $nextMinor; ?> (minor)
                        </button>
                        <button type="button" class="btn btn-sm btn-outline-light" data-set-version="<?php echo htmlspecialchars($nextMajor, ENT_QUOTES); ?>">
                            <?php echo $nextMajor; ?> (major)
                        </button>
                    </small>
                </div>
                
                <div class="mb-3">
                    <label class="form-label fw-bold">Release Description <span class="text-danger">*</span></label>
                    <textarea aria-label="Release Description" name="description" class="form-control" rows="4" placeholder="Example: Fixed backup system database export, improved contrast on all forms, enhanced documentation system..." required><?php echo htmlspecialchars($smartDescription); ?></textarea>
                    <small class="text-info">This will be added to the changelog, release notes, and user documentation.</small>
                </div>
                
                <?php if (!empty($smartSuggestions)): ?>
                <div class="mb-3">
                    <label class="form-label fw-bold"><i class="fas fa-lightbulb me-2"></i>Smart Suggestions (Click to add)</label>
                    <div class="alert alert-info scroll-y-300">
                        <small class="d-block mb-2">Based on recent commits and file changes:</small>
                        <?php foreach (array_slice($smartSuggestions, 0, 15) as $suggestion): ?>
                            <button type="button" class="btn btn-sm btn-outline-info mb-1 me-1" data-suggestion="<?php echo htmlspecialchars($suggestion); ?>">
                                <i class="fas fa-plus-circle me-1"></i><?php echo htmlspecialchars($suggestion); ?>
                            </button>
                        <?php endforeach; ?>
                    </div>
                </div>
                <?php endif; ?>
                
                <button type="submit" class="btn btn-primary">
                    <i class="fa fa-play me-2"></i> Update Documentation
                </button>
                <a href="/dev_features.php" class="btn btn-secondary">
                    <i class="fa fa-arrow-left me-2"></i> Back to Features
                </a>
            </form>
        </div>
        
        <div class="col-md-4">
            <h2 class="h4 mb-3">What This Does</h2>
            <div class="card bg-body-tertiary">
                <div class="card-body">
                    <h3 class="h6 card-title"><i class="fa fa-check-circle text-success me-2"></i> Updates:</h3>
                    <ul class="small text-muted mb-0">
                        <li><strong>inc/version.php</strong> - VERSION constant</li>
                        <li><strong>CHANGELOG.md</strong> - New entry with date</li>
                        <li><strong>SECURITY_ASSESSMENT.md</strong> - Complete threat/vulnerability analysis</li>
                        <li><strong>RELEASE_NOTES_vX.X.X.md</strong> - Version-specific release notes</li>
                    </ul>
                    
                    <hr>
                    
                    <h3 class="h6 card-title"><i class="fa fa-shield-alt text-info me-2"></i> Security Assessment Includes:</h3>
                    <ul class="small text-muted mb-0">
                        <li>10 Security Domains analyzed</li>
                        <li>Risk Matrix (severity/likelihood)</li>
                        <li>Penetration testing recommendations</li>
                        <li>Compliance mapping (PCI, HIPAA, SOC2)</li>
                        <li>Incident response procedures</li>
                        <li>Version history tracking</li>
                    </ul>
                    
                    <hr>
                    
                    <h3 class="h6 card-title"><i class="fa fa-info-circle text-warning me-2"></i> Version Format:</h3>
                    <ul class="small text-muted mb-0">
                        <li><strong>Patch</strong> (X.X.Y) - Bug fixes, minor improvements</li>
                        <li><strong>Minor</strong> (X.Y.0) - New features, backwards compatible</li>
                        <li><strong>Major</strong> (X.0.0) - Breaking changes, major overhaul</li>
                    </ul>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="card card-body mb-4">
    <h2 class="h4 mb-3"><i class="fa fa-terminal me-2"></i> Manual Execution</h2>
    <p class="text-muted">You can also run the script manually from the command line:</p>
    <pre class="p-3">php /var/www/opnsense/scripts/update_release_docs.php &lt;version&gt; "&lt;description&gt;"

Example:
php /var/www/opnsense/scripts/update_release_docs.php 2.2.4 "Fixed tunnel session persistence issues"</pre>
</div>

<script nonce="<?= csp_nonce() ?>">
// The version and suggestion buttons are wired here: the strict Content-Security-Policy runs no inline handlers.
document.addEventListener('click', function(e) {
    const ver = e.target.closest('button[data-set-version]');
    if (ver) {
        document.querySelector('input[name=version]').value = ver.dataset.setVersion;
        return;
    }
    const sug = e.target.closest('button[data-suggestion]');
    if (sug) {
        addSuggestion(sug);
    }
});

function addSuggestion(button) {
    const suggestion = button.getAttribute('data-suggestion');
    const textarea = document.querySelector('textarea[name="description"]');
    
    // Get current value
    let currentValue = textarea.value.trim();
    
    // If it's the default text, replace it
    if (currentValue === 'Bug fixes and improvements' || currentValue === <?php echo json_encode($smartDescription, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>) {
        textarea.value = suggestion;
    } else {
        // Check if suggestion already exists
        if (!currentValue.includes(suggestion)) {
            // Add as new line
            textarea.value = currentValue + '\n' + suggestion;
        }
    }
    
    // Visual feedback
    button.classList.remove('btn-outline-info');
    button.classList.add('btn-success');
    button.innerHTML = '<i class="fas fa-check-circle me-1"></i>' + suggestion;
    
    setTimeout(() => {
        button.classList.remove('btn-success');
        button.classList.add('btn-outline-info');
        button.innerHTML = '<i class="fas fa-plus-circle me-1"></i>' + suggestion;
    }, 1500);
    
    // Auto-resize textarea
    textarea.style.height = 'auto';
    textarea.style.height = textarea.scrollHeight + 'px';
}

// Auto-resize textarea on input
document.addEventListener('DOMContentLoaded', function() {
    const textarea = document.querySelector('textarea[name="description"]');
    if (textarea) {
        textarea.addEventListener('input', function() {
            this.style.height = 'auto';
            this.style.height = this.scrollHeight + 'px';
        });
    }
});
</script>

<?php require_once 'inc/footer.php'; ?>
