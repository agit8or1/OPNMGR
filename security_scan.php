<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();
require_once __DIR__ . '/inc/env.php';
require_once __DIR__ . '/inc/snyk_scan.php';

$page_title = "Security Scanner (Snyk Integration)";

// ---------------------------------------------------------------------------
// Fetch latest scan results for dashboard
// ---------------------------------------------------------------------------
$latest_scan = null;
$scan_stats = [
    'total_vulnerabilities' => 0,
    'critical' => 0,
    'high' => 0,
    'medium' => 0,
    'low' => 0,
    'last_scan' => 'Never',
    'duration' => 0,
    'status' => 'Not Run',
    'trend' => 'Stable'
];

if (db()) {
    try {
        $stmt = db()->query('SELECT * FROM snyk_scan_results WHERE status = "completed" ORDER BY completed_at DESC LIMIT 1');
        $latest_scan = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($latest_scan) {
            $scan_stats = [
                'total_vulnerabilities' => (int)$latest_scan['total_vulnerabilities'],
                'critical' => (int)$latest_scan['critical_count'],
                'high' => (int)$latest_scan['high_count'],
                'medium' => (int)$latest_scan['medium_count'],
                'low' => (int)$latest_scan['low_count'],
                'last_scan' => $latest_scan['completed_at'],
                'duration' => (int)$latest_scan['duration_seconds'],
                'status' => ucfirst($latest_scan['status']),
                'trend' => 'Stable'
            ];
        }
    } catch (Exception $e) {
        // Silently handle error - dashboard will show "Never"
    }
}

// ---------------------------------------------------------------------------
// Handle configuration actions (POST)
// ---------------------------------------------------------------------------
$config_message = '';
$config_status = '';

// Show success message after API key save redirect
if (isset($_GET['saved']) && $_GET['saved'] == '1') {
    $config_message = 'Snyk API key saved successfully! You can now run security scans.';
    $config_status = 'success';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !csrf_verify($_POST['csrf'] ?? '')) {
    http_response_code(403);
    $config_message = 'Your session expired. Reload the page and try again.';
    $config_status = 'danger';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    switch ($action) {
        case 'save_api_key':
            $api_key = trim($_POST['snyk_api_key'] ?? '');
            // A token is a UUID-like string. Anything else (newlines above
            // all) would be written into .env as extra settings.
            if ($api_key !== '' && !preg_match('/^[A-Za-z0-9_-]{8,128}$/', $api_key)) {
                $config_message = 'That does not look like a Snyk API token.';
                $config_status = 'danger';
            } elseif (!empty($api_key)) {
                // Save to .env file
                $env_file = __DIR__ . '/.env';
                $env_content = file_exists($env_file) ? file_get_contents($env_file) : '';

                // Remove old SNYK_TOKEN if exists
                $env_content = preg_replace('/^SNYK_TOKEN=.*$/m', '', $env_content);

                // Add new token
                $env_content = trim($env_content) . "\nSNYK_TOKEN=" . $api_key . "\n";
                file_put_contents($env_file, $env_content);

                // Scans read SNYK_TOKEN from .env (snyk_scan_runner.php). This used to also run
                // `sudo -u administrator snyk config set` with the token as an argument: visible in ps,
                // through a sudo rule the shipped sudoers never granted, so it only ever failed.

                header('Location: security_scan.php?saved=1');
                exit;
            } else {
                $config_message = 'API key cannot be empty.';
                $config_status = 'danger';
            }
            break;

        case 'install_snyk':
            $install_script = __DIR__ . '/scripts/install_snyk.sh';
            $log_file = '/tmp/snyk_install.log';

            exec('sudo ' . escapeshellarg($install_script) . ' 2>&1', $output, $return_code);

            if ($return_code === 0) {
                $config_message = '<strong>Installation successful!</strong><br><br>';
                if (file_exists($log_file)) {
                    $log_content = file_get_contents($log_file);
                    $config_message .= '<div class="alert alert-info code-pre">';
                    $config_message .= htmlspecialchars($log_content);
                    $config_message .= '</div>';
                }
                $config_message .= '<strong>Node.js, npm, and Snyk are now installed!</strong><br>';
                $config_message .= 'Please configure your API key below to start scanning.';
                $config_status = 'success';
            } else {
                $config_message = '<strong>Installation failed.</strong><br><br>';
                if (!empty($output)) {
                    $config_message .= 'Error output:<br>';
                    $config_message .= '<div class="alert alert-danger code-pre">';
                    $config_message .= htmlspecialchars(implode("\n", $output));
                    $config_message .= '</div>';
                }
                if (file_exists($log_file)) {
                    $log_content = file_get_contents($log_file);
                    $config_message .= 'Installation log:<br>';
                    $config_message .= '<div class="alert alert-warning code-pre">';
                    $config_message .= htmlspecialchars($log_content);
                    $config_message .= '</div>';
                }
                $config_message .= 'If the issue persists, you can manually run:<br>';
                $config_message .= '<code>sudo ' . htmlspecialchars($install_script) . '</code>';
                $config_status = 'danger';
            }
            break;

        case 'update_snyk':
            exec('sudo npm update -g snyk 2>&1', $output, $return_code);
            if ($return_code === 0) {
                $config_message = '<strong>Snyk updated successfully!</strong>';
                $config_status = 'success';
            } else {
                $config_message = '<strong>Snyk update failed.</strong><br>';
                $config_message .= '<div class="alert alert-danger mt-2 code-pre">';
                $config_message .= htmlspecialchars(implode("\n", $output));
                $config_message .= '</div>';
                $config_status = 'danger';
            }
            break;

        case 'run_selected_scans':
            // Collect selected scan types
            $selected = [];
            if (!empty($_POST['scan_sca']))       $selected[] = 'sca';
            if (!empty($_POST['scan_code']))      $selected[] = 'code';
            if (!empty($_POST['scan_container'])) $selected[] = 'container';
            if (!empty($_POST['scan_iac']))       $selected[] = 'iac';
            if (!empty($_POST['scan_license']))   $selected[] = 'license';

            if (empty($selected)) {
                $config_message = 'Please select at least one scan type.';
                $config_status = 'warning';
            } else {
                $scan_id = uniqid('scan_');
                $types_str = implode(',', $selected);

                // Start background scan runner
                $runner = __DIR__ . '/snyk_scan_runner.php';
                // $types_str is a comma-joined subset of hardcoded literals and $scan_id is
                // uniqid() output, but escaping removes the class rather than relying on that.
                exec('php ' . escapeshellarg($runner) . ' multi ' . escapeshellarg($scan_id)
                     . ' ' . escapeshellarg($types_str) . ' > /dev/null 2>&1 &');

                header("Location: security_scan.php?monitoring=$scan_id&type=multi&types=$types_str");
                exit;
            }
            break;
    }
}

// ---------------------------------------------------------------------------
// Check Snyk installation and authentication status
// ---------------------------------------------------------------------------
exec('which snyk 2>&1', $snyk_check, $snyk_installed);
$snyk_available = ($snyk_installed === 0);

$snyk_authenticated = false;
$snyk_version = 'Not Installed';
$snyk_user = '';
$snyk_org = '';
$snyk_update_available = false;

if ($snyk_available) {
    // Configured means what snyk_scan_runner.php needs: a SNYK_TOKEN (from .env or the environment). Before this,
    // any output of `snyk config get api` - an error message included - counted, and the page offered scans that
    // the runner then refused for want of a token.
    $snyk_authenticated = !in_array((string)env('SNYK_TOKEN', ''), ['', 'your-snyk-api-token-here'], true);   // placeholder is not a token

    // Get current Snyk version
    exec('snyk --version 2>&1', $version_output);
    if (!empty($version_output[0])) {
        $snyk_version = trim($version_output[0]);
    }

    // Get authenticated user info (fast)
    if ($snyk_authenticated) {
        $snyk_token_val = env('SNYK_TOKEN', '');
        if (!empty($snyk_token_val)) {
            // The token goes in the CLI's environment, not on a shell command line visible in ps.
            $whoami_output = explode("\n", snyk_run_cli(['whoami', '--experimental'], (string)$snyk_token_val, __DIR__)['output']);
            if (!empty($whoami_output[0]) && strpos($whoami_output[0], 'ERROR') === false) {
                $snyk_user = trim($whoami_output[0]);
            }
        }
    }

    // Only check for updates if explicitly requested
    if (isset($_GET['check_updates'])) {
        exec('npm outdated -g snyk --json 2>&1', $outdated_output);
        $outdated_json = implode("\n", $outdated_output);
        if (!empty($outdated_json) && $outdated_json !== '{}') {
            $outdated_data = json_decode($outdated_json, true);
            if (isset($outdated_data['snyk'])) {
                $snyk_update_available = true;
            }
        }
    }
}

// Check if npm is available for installation
exec('which npm 2>&1', $npm_check, $npm_installed);
$npm_available = ($npm_installed === 0);

// ---------------------------------------------------------------------------
// Scan type definitions
// ---------------------------------------------------------------------------
$scan_types = [
    'sca' => [
        'label' => 'Open Source (SCA)',
        'icon' => 'fa-box-open',
        'command' => 'snyk test',
        'description' => 'Scans project dependencies (composer, npm) for known vulnerabilities and CVEs.',
        'enabled' => true,
        'default_checked' => true,
    ],
    'code' => [
        'label' => 'Code (SAST)',
        'icon' => 'fa-code',
        'command' => 'snyk code test',
        'description' => 'Static Application Security Testing -- analyzes source code for security flaws.',
        'enabled' => true,
        'default_checked' => true,
        'note' => 'Requires Snyk Code to be enabled in your organization settings at app.snyk.io.',
    ],
    'container' => [
        'label' => 'Container',
        'icon' => 'fa-docker',
        'icon_prefix' => 'fab',
        'command' => 'snyk container test',
        'description' => 'Scans Docker/container images for OS-level and application vulnerabilities.',
        'enabled' => true,
        'default_checked' => false,
    ],
    'iac' => [
        'label' => 'Infrastructure as Code',
        'icon' => 'fa-server',
        'command' => 'snyk iac test',
        'description' => 'Scans Terraform, CloudFormation, Kubernetes, and other IaC files for misconfigurations.',
        'enabled' => true,
        'default_checked' => false,
    ],
    'license' => [
        'label' => 'License Compliance',
        'icon' => 'fa-gavel',
        'command' => 'snyk test --json (license check)',
        'description' => 'Checks open source dependencies for license compliance issues (GPL, AGPL, etc.).',
        'enabled' => true,
        'default_checked' => false,
    ],
];

include __DIR__ . '/inc/header.php';
?>

<link rel="stylesheet" href="/assets/css/pages/security_scan.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="container-fluid">

    <div class="page-header"><h1>Security scanner</h1>
        <div class="page-actions">
                    <?php if ($snyk_authenticated && !empty($snyk_user)): ?>
                        <span class="auth-status connected">
                            <i class="fas fa-check-circle"></i>
                            Connected as <strong><?php echo htmlspecialchars($snyk_user); ?></strong>
                        </span>
                    <?php elseif ($snyk_authenticated): ?>
                        <span class="auth-status connected">
                            <i class="fas fa-check-circle"></i> Snyk Connected
                        </span>
                    <?php else: ?>
                        <span class="auth-status disconnected">
                            <i class="fas fa-times-circle"></i> Snyk Not Connected
                        </span>
                    <?php endif; ?>
        </div>
        <p class="page-description">Powered by Snyk -- Comprehensive vulnerability scanning</p></div>
    <?php require __DIR__ . '/inc/security_subnav.php'; ?>

    <!-- Vulnerability Stats Dashboard -->
    <div class="row mb-4 g-3">
        <div class="col-md-3">
            <div class="card card-dark-custom">
                <div class="card-body text-center py-3">
                    <div class="h2 mb-1 text-ink"><?php echo $scan_stats['total_vulnerabilities']; ?></div>
                    <small class="text-muted">Total Vulnerabilities</small>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card card-dark-custom">
                <div class="card-body text-center py-3">
                    <div class="h2 text-danger mb-1"><?php echo $scan_stats['critical']; ?></div>
                    <small class="text-muted">Critical</small>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card card-dark-custom">
                <div class="card-body text-center py-3">
                    <div class="h2 text-warning mb-1"><?php echo $scan_stats['high']; ?></div>
                    <small class="text-muted">High</small>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card card-dark-custom">
                <div class="card-body text-center py-3">
                    <div class="h2 text-info mb-1"><?php echo $scan_stats['medium']; ?></div>
                    <small class="text-muted">Medium</small>
                </div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card card-dark-custom">
                <div class="card-body text-center py-3">
                    <div class="h2 text-success mb-1"><?php echo $scan_stats['low']; ?></div>
                    <small class="text-muted">Low</small>
                </div>
            </div>
        </div>
    </div>

    <!-- Last Scan Info Bar -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="card card-dark-custom">
                <div class="card-body py-2">
                    <div class="row align-items-center">
                        <div class="col-md-3">
                            <small class="text-muted d-block">Last Scan</small>
                            <span class="text-ink"><?php echo htmlspecialchars($scan_stats['last_scan']); ?></span>
                        </div>
                        <div class="col-md-2">
                            <small class="text-muted d-block">Duration</small>
                            <span class="text-ink"><?php echo $scan_stats['duration']; ?>s</span>
                        </div>
                        <div class="col-md-2">
                            <small class="text-muted d-block">Status</small>
                            <span class="text-ink"><?php echo htmlspecialchars($scan_stats['status']); ?></span>
                        </div>
                        <div class="col-md-2">
                            <small class="text-muted d-block">Trend</small>
                            <span class="text-ink"><i class="fas fa-arrow-right me-1"></i><?php echo htmlspecialchars($scan_stats['trend']); ?></span>
                        </div>
                        <div class="col-md-3 text-end">
                            <small class="text-muted">Snyk v<?php echo htmlspecialchars($snyk_version); ?></small>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <?php if ($config_message): ?>
        <div class="alert alert-<?php echo $config_status; ?> alert-dismissible fade show">
            <i class="fas fa-<?php echo $config_status === 'success' ? 'check-circle' : ($config_status === 'warning' ? 'exclamation-triangle' : 'exclamation-triangle'); ?> me-2"></i>
            <?php echo $config_message; ?>
            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
        </div>
    <?php endif; ?>

    <!-- ================================================================== -->
    <!-- SECTION 1: Authentication Status & Configuration                   -->
    <!-- ================================================================== -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="card card-dark-custom">
                <div class="card-header d-flex justify-content-between align-items-center">
                    <h2 class="section-title mb-0"><i class="fas fa-cog me-2"></i>Snyk Configuration</h2>
                    <?php if ($snyk_available && !$snyk_update_available && !isset($_GET['check_updates'])): ?>
                        <a href="?check_updates=1" class="btn btn-sm btn-outline-secondary text-xs">
                            <i class="fas fa-sync-alt me-1"></i>Check for Updates
                        </a>
                    <?php endif; ?>
                </div>
                <div class="card-body">
                    <div class="row">
                        <!-- Status Column -->
                        <div class="col-md-5 mb-3">
                            <h3 class="h6 mb-3 text-ink"><i class="fas fa-info-circle me-2"></i>Status</h3>
                            <dl class="row mb-0">
                                <dt class="col-sm-5 text-muted">Snyk CLI</dt>
                                <dd class="col-sm-7">
                                    <span class="status-badge tone-<?php echo $snyk_available ? 'success' : 'danger'; ?>">
                                        <?php echo $snyk_available ? 'Installed' : 'Not Installed'; ?>
                                    </span>
                                </dd>

                                <dt class="col-sm-5 text-muted">Authentication</dt>
                                <dd class="col-sm-7">
                                    <span class="status-badge tone-<?php echo $snyk_authenticated ? 'success' : 'warning'; ?>">
                                        <?php echo $snyk_authenticated ? 'Authenticated' : 'Not Configured'; ?>
                                    </span>
                                </dd>

                                <?php if (!empty($snyk_user)): ?>
                                <dt class="col-sm-5 text-muted">Snyk User</dt>
                                <dd class="col-sm-7 text-ink">
                                    <i class="fas fa-user me-1"></i><?php echo htmlspecialchars($snyk_user); ?>
                                </dd>
                                <?php endif; ?>

                                <dt class="col-sm-5 text-muted">Version</dt>
                                <dd class="col-sm-7 text-ink">
                                    <?php echo htmlspecialchars($snyk_version); ?>
                                    <?php if ($snyk_update_available): ?>
                                        <span class="status-badge tone-warning ms-2">Update Available</span>
                                    <?php endif; ?>
                                </dd>

                                <dt class="col-sm-5 text-muted">NPM</dt>
                                <dd class="col-sm-7">
                                    <span class="status-badge tone-<?php echo $npm_available ? 'success' : 'danger'; ?>">
                                        <?php echo $npm_available ? 'Available' : 'Not Found'; ?>
                                    </span>
                                </dd>
                            </dl>

                            <?php if ($snyk_update_available): ?>
                                <form method="post" class="mt-3">
                                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES); ?>">
                                    <input type="hidden" name="action" value="update_snyk">
                                    <button type="submit" class="btn btn-warning btn-sm w-100">
                                        <i class="fas fa-arrow-up me-2"></i>Update Snyk to Latest
                                    </button>
                                </form>
                            <?php endif; ?>
                        </div>

                        <!-- API Configuration Column -->
                        <div class="col-md-7 mb-3">
                            <h3 class="h6 mb-3 text-ink"><i class="fas fa-key me-2"></i>API Configuration</h3>
                            <?php if (!$snyk_available): ?>
                                <p class="text-muted mb-3">Snyk is not installed. Click below to install automatically:</p>
                                <form method="post">
                                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES); ?>">
                                    <input type="hidden" name="action" value="install_snyk">
                                    <button type="submit" class="btn btn-primary">
                                        <i class="fas fa-download me-2"></i>Install Snyk Now
                                    </button>
                                </form>
                                <small class="text-muted d-block mt-2">This will automatically install Node.js, npm, and Snyk if needed.</small>
                            <?php else: ?>
                                <form method="post">
                                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES); ?>">
                                    <input type="hidden" name="action" value="save_api_key">
                                    <div class="mb-3">
                                        <label class="form-label text-ink">
                                            <strong>Snyk API Token</strong>
                                        </label>
                                        <small class="text-muted d-block mb-2">
                                            Get your token from <a href="https://app.snyk.io/account" target="_blank">app.snyk.io/account</a>
                                        </small>
                                        <input type="password" name="snyk_api_key" class="form-control form-control-custom"
                                               placeholder="<?php echo $snyk_authenticated ? 'Token configured -- enter new value to update' : 'Enter your Snyk API token'; ?>">
                                        <?php if ($snyk_authenticated): ?>
                                            <small class="text-success d-block mt-1">
                                                <i class="fas fa-check-circle me-1"></i>Currently authenticated
                                            </small>
                                        <?php endif; ?>
                                    </div>
                                    <button type="submit" class="btn btn-success">
                                        <i class="fas fa-save me-2"></i><?php echo $snyk_authenticated ? 'Update' : 'Save'; ?> API Key
                                    </button>
                                </form>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- ================================================================== -->
    <!-- SECTION 2: Scan Options (all Snyk types as selectable checkboxes)  -->
    <!-- ================================================================== -->
    <?php if (!$snyk_available || !$snyk_authenticated): ?>
        <div class="alert alert-warning mb-4">
            <i class="fas fa-exclamation-triangle me-2"></i>
            <strong>Scanning is disabled:</strong>
            <?php if (!$snyk_available): ?>
                Please install Snyk using the "Install Snyk Now" button in the Configuration section above.
            <?php else: ?>
                Please configure your Snyk API key in the Configuration section above.
                <br><small>Don't have a Snyk API key? Get one free at <a href="https://snyk.io/signup" target="_blank" class="signup-link">snyk.io/signup</a></small>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <form method="post" id="scan-form">
                                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES); ?>">
        <input type="hidden" name="action" value="run_selected_scans">

        <div class="row mb-3">
            <div class="col-12">
                <h2 class="section-title text-ink"><i class="fas fa-tasks me-2"></i>Scan Options</h2>
                <p class="text-muted">Select the scan types to run. Each scan checks for different categories of security issues.</p>
            </div>
        </div>

        <div class="row mb-4 g-3">
            <?php foreach ($scan_types as $key => $type): ?>
                <div class="col-md-4 col-lg">
                    <div class="scan-type-card <?php echo $type['default_checked'] ? 'selected' : ''; ?>"
                         id="card-<?php echo $key; ?>"
                         data-scan-type="<?php echo htmlspecialchars($key, ENT_QUOTES); ?>">
                        <input type="checkbox"
                               class="form-check-input"
                               name="scan_<?php echo $key; ?>"
                               id="check-<?php echo $key; ?>"
                               aria-label="<?php echo htmlspecialchars($type['label']); ?>"
                               value="1"
                               <?php echo $type['default_checked'] ? 'checked' : ''; ?>
                               <?php echo (!$snyk_available || !$snyk_authenticated) ? 'disabled' : ''; ?>>
                        <div class="scan-icon tone-<?php echo $key; ?>">
                            <i class="<?php echo ($type['icon_prefix'] ?? 'fas') . ' ' . $type['icon']; ?>"></i>
                        </div>
                        <div class="scan-label"><?php echo htmlspecialchars($type['label']); ?></div>
                        <div class="scan-cmd"><?php echo htmlspecialchars($type['command']); ?></div>
                        <div class="scan-desc"><?php echo htmlspecialchars($type['description']); ?></div>
                        <?php if (!empty($type['note'])): ?>
                            <div class="scan-note"><i class="fas fa-info-circle me-1"></i><?php echo htmlspecialchars($type['note']); ?></div>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>

        <!-- Run Scan Button -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="security-card run-card">
                    <div class="row align-items-center">
                        <div class="col-md-8">
                            <h2 class="section-title mb-2 text-ink">
                                <i class="fas fa-shield-alt me-2"></i>Run Selected Scans
                            </h2>
                            <p class="mb-0 run-card-text">
                                <span id="selected-count"><?php
                                    $default_count = 0;
                                    foreach ($scan_types as $t) { if ($t['default_checked']) $default_count++; }
                                    echo $default_count;
                                ?></span> scan type(s) selected.
                                Results will be displayed in real-time with detailed findings.
                            </p>
                        </div>
                        <div class="col-md-4 text-end">
                            <button type="submit" class="btn btn-light btn-lg"
                                    id="run-scan-btn"
                                    <?php echo (!$snyk_available || !$snyk_authenticated) ? 'disabled' : ''; ?>>
                                <i class="fas fa-play-circle me-2"></i>Run Scan
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </form>

    <!-- ================================================================== -->
    <!-- SECTION 3: Real-time Scan Progress Monitor                         -->
    <!-- ================================================================== -->
    <?php if (isset($_GET['monitoring'])): ?>
        <?php
        $monitoring_scan_id = $_GET['monitoring'];
        $monitoring_scan_type = $_GET['type'] ?? 'multi';
        $monitoring_types = $_GET['types'] ?? '';

        $scan_names = [
            'multi' => 'Security Scan',
            'all' => 'Comprehensive Security Scan',
            'dependencies' => 'Dependency Scan',
            'code' => 'Code Analysis',
            'sca' => 'Open Source (SCA) Scan',
            'container' => 'Container Scan',
            'iac' => 'IaC Scan',
            'license' => 'License Compliance Scan',
        ];

        $type_labels = [];
        if (!empty($monitoring_types)) {
            foreach (explode(',', $monitoring_types) as $t) {
                $t = trim($t);
                if (isset($scan_types[$t])) {
                    $type_labels[] = $scan_types[$t]['label'];
                }
            }
        }
        $scan_display_name = !empty($type_labels) ? implode(', ', $type_labels) : ($scan_names[$monitoring_scan_type] ?? 'Security Scan');
        ?>
        <div class="row mb-4" id="scan-progress-container">
            <div class="col-12">
                <div class="card card-dark-custom scan-progress-section">
                    <div class="scan-progress-header d-flex justify-content-between align-items-center">
                        <h2 class="section-title mb-0 text-ink">
                            <i class="fas fa-sync fa-spin me-2" id="progress-spinner"></i>
                            <span id="progress-title">Scan In Progress</span>
                        </h2>
                        <small class="text-muted"><?php echo htmlspecialchars($scan_display_name); ?></small>
                    </div>
                    <div class="card-body">
                        <!-- Progress bar -->
                        <div class="mb-3">
                            <div class="progress">
                                <div id="progress-bar"
                                     class="progress-bar progress-bar-striped progress-bar-animated bg-primary"
                                     role="progressbar" style="width: 0%">
                                    <span id="progress-percent">0%</span>
                                </div>
                            </div>
                        </div>

                        <!-- Step list (populated by JS) -->
                        <div id="scan-steps" class="mb-3"></div>

                        <!-- Status message -->
                        <div id="progress-message" class="text-center mb-3 text-ink" role="status">
                            Initializing scan...
                        </div>

                        <!-- Summary (shown when done) -->
                        <div id="progress-summary" class="alert" style="display: none;"></div>

                        <!-- Action buttons -->
                        <div class="text-center">
                            <button id="show-full-output-btn" class="btn btn-sm btn-outline-primary" style="display: none;">
                                <i class="fas fa-list me-2"></i>Show Full Output
                            </button>
                            <button id="download-btn" class="btn btn-sm btn-outline-success" style="display: none;">
                                <i class="fas fa-download me-2"></i>Download Results
                            </button>
                            <a href="security_scan.php" class="btn btn-sm btn-secondary" id="back-btn" style="display: none;">
                                <i class="fas fa-arrow-left me-2"></i>Back to Dashboard
                            </a>
                        </div>

                        <!-- Full output area -->
                        <div id="full-output" class="scan-output mt-3" style="display: none;"></div>
                    </div>
                </div>
            </div>
        </div>

        <script nonce="<?= csp_nonce() ?>">
        let scanId = <?php echo json_encode($monitoring_scan_id); ?>;
        let pollInterval;
        let fullOutputData = '';

        function updateProgress() {
            fetch('snyk_scan_progress.php?scan_id=' + encodeURIComponent(scanId))
                .then(response => response.json())
                .then(data => {
                    if (data.error) {
                        document.getElementById('progress-message').textContent = 'Error: ' + data.error;
                        clearInterval(pollInterval);
                        return;
                    }

                    // Update progress bar
                    document.getElementById('progress-bar').style.width = data.percent + '%';
                    document.getElementById('progress-percent').textContent = data.percent + '%';
                    document.getElementById('progress-message').textContent = data.message;

                    // Update step list if available
                    if (data.steps && data.steps.length > 0) {
                        let stepsHtml = '';
                        data.steps.forEach(function(step) {
                            let iconClass = 'fas fa-circle text-muted';
                            let stepClass = 'pending';
                            if (step.status === 'running') {
                                iconClass = 'fas fa-spinner fa-spin text-primary';
                                stepClass = 'running';
                            } else if (step.status === 'success') {
                                iconClass = 'fas fa-check-circle text-success';
                                stepClass = 'success';
                            } else if (step.status === 'error') {
                                iconClass = 'fas fa-times-circle text-danger';
                                stepClass = 'error';
                            } else if (step.status === 'skipped') {
                                iconClass = 'fas fa-minus-circle text-muted';
                                stepClass = 'skipped';
                            }
                            stepsHtml += '<div class="scan-step ' + stepClass + '">';
                            stepsHtml += '<span class="step-icon"><i class="' + iconClass + '"></i></span>';
                            stepsHtml += '<span>' + step.label + '</span>';
                            if (step.detail) {
                                stepsHtml += '<small class="ms-auto text-muted">' + step.detail + '</small>';
                            }
                            stepsHtml += '</div>';
                        });
                        document.getElementById('scan-steps').innerHTML = stepsHtml;
                    }

                    // Store full output
                    fullOutputData = data.output || '';

                    // Check if completed
                    if (data.status === 'success' || data.status === 'warning' || data.status === 'error') {
                        clearInterval(pollInterval);

                        let progressBar = document.getElementById('progress-bar');
                        progressBar.classList.remove('progress-bar-animated', 'bg-primary');
                        if (data.status === 'success') {
                            progressBar.classList.add('bg-success');
                        } else if (data.status === 'warning') {
                            progressBar.classList.add('bg-warning');
                        } else {
                            progressBar.classList.add('bg-danger');
                        }

                        // Update title
                        document.getElementById('progress-title').textContent = 'Scan Complete';
                        let spinner = document.getElementById('progress-spinner');
                        spinner.classList.remove('fa-spin', 'fa-sync');
                        spinner.classList.add(data.status === 'success' ? 'fa-check-circle' : (data.status === 'warning' ? 'fa-exclamation-triangle' : 'fa-times-circle'));

                        // Show summary
                        let summaryDiv = document.getElementById('progress-summary');
                        summaryDiv.textContent = data.message;
                        summaryDiv.className = 'alert alert-' + (data.status === 'success' ? 'success' : (data.status === 'warning' ? 'warning' : 'danger'));
                        summaryDiv.style.display = 'block';
                        summaryDiv.style.whiteSpace = 'pre-wrap';
                        summaryDiv.style.fontFamily = 'monospace';

                        // Show buttons
                        if (fullOutputData) {
                            document.getElementById('show-full-output-btn').style.display = 'inline-block';
                            document.getElementById('download-btn').style.display = 'inline-block';
                        }
                        document.getElementById('back-btn').style.display = 'inline-block';
                    }
                })
                .catch(error => {
                    console.error('Progress check failed:', error);
                });
        }

        function toggleFullOutput() {
            let outputDiv = document.getElementById('full-output');
            let btn = document.getElementById('show-full-output-btn');
            if (outputDiv.style.display === 'none') {
                outputDiv.textContent = fullOutputData;
                outputDiv.style.display = 'block';
                btn.innerHTML = '<i class="fas fa-times me-2"></i>Hide Full Output';
            } else {
                outputDiv.style.display = 'none';
                btn.innerHTML = '<i class="fas fa-list me-2"></i>Show Full Output';
            }
        }

        function downloadResults() {
            const blob = new Blob([fullOutputData], { type: 'text/plain' });
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'snyk-scan-' + new Date().toISOString().split('T')[0] + '.txt';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            window.URL.revokeObjectURL(url);
        }

        // Wired here, not onclick=: the strict Content-Security-Policy runs no inline handlers.
        document.getElementById('show-full-output-btn').addEventListener('click', function() { toggleFullOutput(); });
        document.getElementById('download-btn').addEventListener('click', function() { downloadResults(); });

        // Start polling
        updateProgress();
        pollInterval = setInterval(updateProgress, 2000);
        </script>
    <?php endif; ?>

    <!-- ================================================================== -->
    <!-- SECTION 4: Snyk Code Notice & Reference                            -->
    <!-- ================================================================== -->
    <div class="row mt-4">
        <div class="col-md-6">
            <div class="card card-dark-custom">
                <div class="card-header">
                    <h2 class="section-title mb-0"><i class="fas fa-exclamation-circle me-2 text-warning"></i>Snyk Code (SAST) Notice</h2>
                </div>
                <div class="card-body">
                    <p>Snyk Code (SAST) must be enabled in your Snyk organization settings before it can be used.
                       If you see error <code>SNYK-CODE-0005</code>, follow these steps:</p>
                    <ol class="mb-3">
                        <li>Log in to <a href="https://app.snyk.io" target="_blank">app.snyk.io</a></li>
                        <li>Go to <strong>Settings</strong> (gear icon) for your organization</li>
                        <li>Navigate to <strong>Snyk Code</strong> in the left menu</li>
                        <li>Toggle <strong>"Enable Snyk Code"</strong> to ON</li>
                        <li>Wait a few minutes for the change to propagate</li>
                    </ol>
                    <a href="https://docs.snyk.io/scan-with-snyk/snyk-code" target="_blank" class="btn btn-sm btn-outline-warning">
                        <i class="fas fa-external-link-alt me-1"></i>Snyk Code Documentation
                    </a>
                </div>
            </div>
        </div>

        <div class="col-md-6">
            <div class="card card-dark-custom">
                <div class="card-header">
                    <h2 class="section-title mb-0"><i class="fas fa-info-circle me-2"></i>Scan Types Reference</h2>
                </div>
                <div class="card-body">
                    <table class="table table-sm mb-0 scan-types-table">
                        <thead>
                            <tr>
                                <th scope="col">Type</th>
                                <th scope="col">Command</th>
                                <th scope="col">What It Checks</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><span class="badge tone-info">SCA</span></td>
                                <td><code>snyk test</code></td>
                                <td>Dependency CVEs</td>
                            </tr>
                            <tr>
                                <td><span class="badge tone-pending">SAST</span></td>
                                <td><code>snyk code test</code></td>
                                <td>Source code flaws</td>
                            </tr>
                            <tr>
                                <td><span class="badge tone-info">Container</span></td>
                                <td><code>snyk container test</code></td>
                                <td>Docker image vulns</td>
                            </tr>
                            <tr>
                                <td><span class="badge tone-warning">IaC</span></td>
                                <td><code>snyk iac test</code></td>
                                <td>Infra misconfigs</td>
                            </tr>
                            <tr>
                                <td><span class="badge tone-success">License</span></td>
                                <td><code>snyk test --json</code></td>
                                <td>License compliance</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

</div>

<script nonce="<?= csp_nonce() ?>">
// Toggle scan type card selection
function toggleScanType(key) {
    let card = document.getElementById('card-' + key);
    let checkbox = document.getElementById('check-' + key);
    if (checkbox.disabled) return;
    checkbox.checked = !checkbox.checked;
    card.classList.toggle('selected', checkbox.checked);
    updateSelectedCount();
}

// Update selected count display
function updateSelectedCount() {
    let count = document.querySelectorAll('.scan-type-card .form-check-input:checked').length;
    document.getElementById('selected-count').textContent = count;
    let btn = document.getElementById('run-scan-btn');
    if (btn && !btn.hasAttribute('data-force-disabled')) {
        btn.disabled = (count === 0);
    }
}

// The cards (data-scan-type) toggle on click; wired here because the strict Content-Security-Policy runs no inline handlers.
document.querySelectorAll('.scan-type-card[data-scan-type]').forEach(function(card) {
    card.addEventListener('click', function() { toggleScanType(this.dataset.scanType); });
});

// Prevent checkbox click from double-toggling
document.querySelectorAll('.scan-type-card .form-check-input').forEach(function(cb) {
    cb.addEventListener('click', function(e) {
        e.stopPropagation();
        let key = this.id.replace('check-', '');
        let card = document.getElementById('card-' + key);
        card.classList.toggle('selected', this.checked);
        updateSelectedCount();
    });
});

// Initialize count
updateSelectedCount();
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
