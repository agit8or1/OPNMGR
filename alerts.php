<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();

// Get all alert settings
$stmt = db()->query("SELECT setting_name, setting_value FROM alert_settings");
$settings_raw = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);

// Parse settings with defaults
$settings = [
    'email_enabled' => ($settings_raw['email_enabled'] ?? 'false') === 'true',
    'email_from_address' => $settings_raw['email_from_address'] ?? '',
    'email_from_name' => $settings_raw['email_from_name'] ?? 'OpnMgr Alert System',
    'pushover_enabled' => ($settings_raw['pushover_enabled'] ?? 'false') === 'true',
    'pushover_api_token' => $settings_raw['pushover_api_token'] ?? '',
    'pushover_user_key' => $settings_raw['pushover_user_key'] ?? '',
    'alerts_info_enabled' => ($settings_raw['alerts_info_enabled'] ?? 'true') === 'true',
    'alerts_warning_enabled' => ($settings_raw['alerts_warning_enabled'] ?? 'true') === 'true',
    'alerts_critical_enabled' => ($settings_raw['alerts_critical_enabled'] ?? 'true') === 'true',
];

// Get SMTP settings from existing settings table
$stmt = db()->query("SELECT name, value FROM settings WHERE name LIKE 'smtp_%'");
$smtp_settings = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);

// Handle form submissions
$notice = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !csrf_verify($_POST['csrf'] ?? ($_POST['csrf_token'] ?? ''))) {
    // Redirecting alerts to an address of the attacker's choosing, or turning
    // them off entirely, was a cross-site request away.
    $error = 'Session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Upsert: the schema seeds no alert_settings rows, so the UPDATEs this page
    // used saved nothing on a fresh install while reporting success.
    $putSetting = function (string $name, string $value): void {
        db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)
                       ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)')->execute([$name, $value]);
    };
    if (isset($_POST['save_email_settings'])) {
        $email_enabled = isset($_POST['email_enabled']) ? 'true' : 'false';
        $email_from = trim($_POST['email_from_address'] ?? '');
        $email_name = trim($_POST['email_from_name'] ?? 'OpnMgr Alert System');
        
        $putSetting('email_enabled', $email_enabled);
        $putSetting('email_from_address', $email_from);
        $putSetting('email_from_name', $email_name);
        
        $notice = 'Email settings saved successfully.';
        header('Location: /alerts.php?notice=' . urlencode($notice));
        exit;
    }
    
    if (isset($_POST['save_pushover_settings'])) {
        $pushover_enabled = isset($_POST['pushover_enabled']) ? 'true' : 'false';
        $pushover_token = trim($_POST['pushover_api_token'] ?? '');
        $pushover_user = trim($_POST['pushover_user_key'] ?? '');
        $badKey = fn(string $k) => $k !== '' && !preg_match('/^[a-zA-Z0-9]{30}$/', $k);
        if ($badKey($pushover_token) || $badKey($pushover_user)) {
            header('Location: /alerts.php?notice=' . urlencode('Pushover keys are 30 letters and digits. Nothing was saved.'));
            exit;
        }
        // The recipient key had nowhere to live before 3.82.0, so nothing was
        // ever delivered; the evaluator now sends with it (inc/pushover.php).
        db()->prepare("INSERT INTO alert_settings (setting_name, setting_value) VALUES ('pushover_user_key', ?)
                       ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)")->execute([$pushover_user]);
        
        $putSetting('pushover_enabled', $pushover_enabled);
        // The saved token is never sent back to the browser, so an empty field
        // means "keep the current one"; tick the clear box to remove it.
        if ($pushover_token !== '' || isset($_POST['pushover_clear_token'])) {
            $putSetting('pushover_api_token', $pushover_token);
        }
        
        $notice = 'Pushover settings saved successfully.';
        header('Location: /alerts.php?notice=' . urlencode($notice));
        exit;
    }
    
    if (isset($_POST['save_alert_levels'])) {
        $info_enabled = isset($_POST['alerts_info_enabled']) ? 'true' : 'false';
        $warning_enabled = isset($_POST['alerts_warning_enabled']) ? 'true' : 'false';
        $critical_enabled = isset($_POST['alerts_critical_enabled']) ? 'true' : 'false';
        
        $putSetting('alerts_info_enabled', $info_enabled);
        $putSetting('alerts_warning_enabled', $warning_enabled);
        $putSetting('alerts_critical_enabled', $critical_enabled);
        
        $notice = 'Alert level settings saved successfully.';
        header('Location: /alerts.php?notice=' . urlencode($notice));
        exit;
    }
}

// Display notice from redirect
if (isset($_GET['notice'])) {
    $notice = $_GET['notice'];
}

include __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="page-header"><h1>Alert System Configuration</h1>
                <div class="page-actions"><a href="/dashboard.php" class="btn btn-outline-light">
                    <i class="fas fa-arrow-left me-1"></i>Back to Dashboard
                </a></div>
                <p class="page-description">Which conditions raise alerts, and how notifications are delivered.</p>
            </div>

            <?php if ($notice): ?>
                <div class="alert alert-success alert-dismissible fade show" role="alert">
                    <i class="fas fa-check-circle me-2"></i><?php echo htmlspecialchars($notice); ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                </div>
            <?php endif; ?>

            <?php if ($error): ?>
                <div class="alert alert-danger alert-dismissible fade show" role="alert">
                    <i class="fas fa-exclamation-triangle me-2"></i><?php echo htmlspecialchars($error); ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                </div>
            <?php endif; ?>

            <div class="row">
                <!-- Email Settings Card -->
                <div class="col-md-6 mb-4">
                    <div class="card h-100">
                        <div class="card-header">
                            <h2 class="h5 mb-0">
                                <i class="fas fa-envelope me-2"></i>Email Alerts
                            </h2>
                        </div>
                        <div class="card-body">
                            <p class="mb-3">
                                Configure email notifications for system alerts. Email settings use the SMTP configuration from Settings page.
                            </p>
                            
                            <?php if (empty($smtp_settings['smtp_host'])): ?>
                                <div class="alert alert-warning">
                                    <i class="fas fa-exclamation-triangle me-2"></i>
                                    SMTP not configured. Please configure SMTP settings first.
                                    <a href="/smtp_settings.php" class="alert-link">Configure SMTP</a>
                                </div>
                            <?php endif; ?>
                            
                            <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <div class="mb-3 form-check form-switch">
                                    <input type="checkbox" class="form-check-input" id="email_enabled" name="email_enabled" 
                                           <?php echo $settings['email_enabled'] ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="email_enabled">
                                        Enable Email Alerts
                                    </label>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="email_from_address" class="form-label">From Email Address</label>
                                    <input type="email" class="form-control" 
                                           id="email_from_address" name="email_from_address" 
                                           value="<?php echo htmlspecialchars($settings['email_from_address']); ?>"
                                           placeholder="alerts@example.com">
                                    <small class="text-muted">Email address alerts will be sent from</small>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="email_from_name" class="form-label">From Name</label>
                                    <input type="text" class="form-control" 
                                           id="email_from_name" name="email_from_name" 
                                           value="<?php echo htmlspecialchars($settings['email_from_name']); ?>"
                                           placeholder="OpnMgr Alert System">
                                    <small class="text-muted">Display name for alert emails</small>
                                </div>
                                
                                <div class="d-flex gap-2">
                                    <button type="submit" name="save_email_settings" class="btn btn-primary">
                                        <i class="fas fa-save me-1"></i>Save Email Settings
                                    </button>
                                    <button type="button" class="btn btn-outline-info" id="testEmailBtn">
                                        <i class="fas fa-paper-plane me-1"></i>Send Test Email
                                    </button>
                                </div>
                            </form>
                        </div>
                    </div>
                </div>

                <!-- Pushover Settings Card -->
                <div class="col-md-6 mb-4">
                    <div class="card h-100">
                        <div class="card-header">
                            <h2 class="h5 mb-0">
                                <i class="fas fa-mobile-alt me-2"></i>Pushover Alerts
                            </h2>
                        </div>
                        <div class="card-body">
                            <p class="mb-3">
                                Configure Pushover push notifications for mobile alerts. 
                                <a href="https://pushover.net/" target="_blank" class="text-info">Get Pushover API Token</a>
                            </p>
                            
                            <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <div class="mb-3 form-check form-switch">
                                    <input type="checkbox" class="form-check-input" id="pushover_enabled" name="pushover_enabled" 
                                           <?php echo $settings['pushover_enabled'] ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="pushover_enabled">
                                        Enable Pushover Alerts
                                    </label>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="pushover_api_token" class="form-label">
                                        Pushover API Token
                                        <i class="fas fa-info-circle text-info" title="Get from pushover.net/apps"></i>
                                    </label>
                                    <input type="password" class="form-control font-monospace" autocomplete="off"
                                           id="pushover_api_token" name="pushover_api_token" value=""
                                           placeholder="<?php echo $settings['pushover_api_token'] !== '' ? 'Saved - leave blank to keep' : '30-character token from pushover.net/apps'; ?>"
                                           maxlength="30">
                                    <small class="text-muted">Your application's API token from Pushover. The saved token is not shown.</small>
                                    <?php if ($settings['pushover_api_token'] !== ''): ?>
                                    <div class="form-check mt-1">
                                        <input class="form-check-input" type="checkbox" id="pushover_clear_token" name="pushover_clear_token" value="1">
                                        <label class="form-check-label" for="pushover_clear_token">Remove the saved token</label>
                                    </div>
                                    <?php endif; ?>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="pushover_user_key" class="form-label">Recipient user or group key</label>
                                    <input type="text" class="form-control font-monospace" autocomplete="off"
                                           id="pushover_user_key" name="pushover_user_key" maxlength="30"
                                           value="<?php echo htmlspecialchars($settings['pushover_user_key']); ?>"
                                           placeholder="30-character user or group key">
                                    <small class="text-muted">Incidents are pushed here when Pushover is enabled. Use a group key to reach several people.</small>
                                </div>

                                <div class="alert alert-info">
                                    <strong>Priority Levels:</strong>
                                    <ul class="mb-0 mt-2">
                                        <li><strong>Info:</strong> Normal priority (0)</li>
                                        <li><strong>Warning:</strong> Normal priority (0)</li>
                                        <li><strong>Critical:</strong> High priority (1, bypasses quiet hours)</li>
                                    </ul>
                                </div>
                                
                                <div class="d-flex gap-2">
                                    <button type="submit" name="save_pushover_settings" class="btn btn-primary">
                                        <i class="fas fa-save me-1"></i>Save Pushover Settings
                                    </button>
                                    <button type="button" class="btn btn-outline-info" id="testPushoverBtn">
                                        <i class="fas fa-paper-plane me-1"></i>Send Test Push
                                    </button>
                                </div>
                            </form>
                        </div>
                    </div>
                </div>
            </div>

            <div class="row">
                <!-- Alert Levels Card -->
                <div class="col-md-6 mb-4">
                    <div class="card h-100">
                        <div class="card-header">
                            <h2 class="h5 mb-0">
                                <i class="fas fa-layer-group me-2"></i>Alert Levels
                            </h2>
                        </div>
                        <div class="card-body">
                            <p class="mb-3">
                                Enable or disable specific alert levels globally.
                            </p>
                            
                            <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <div class="mb-3 form-check form-switch">
                                    <input type="checkbox" class="form-check-input" id="alerts_info_enabled" name="alerts_info_enabled" 
                                           <?php echo $settings['alerts_info_enabled'] ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="alerts_info_enabled">
                                        <span class="status-badge tone-info me-2">INFO</span>
                                        Informational Alerts
                                    </label>
                                    <small class="d-block text-muted ms-4">Backup completed, agent check-ins, routine operations</small>
                                </div>
                                
                                <div class="mb-3 form-check form-switch">
                                    <input type="checkbox" class="form-check-input" id="alerts_warning_enabled" name="alerts_warning_enabled" 
                                           <?php echo $settings['alerts_warning_enabled'] ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="alerts_warning_enabled">
                                        <span class="status-badge tone-warning me-2">WARNING</span>
                                        Warning Alerts
                                    </label>
                                    <small class="d-block text-muted ms-4">Backup failures, delayed check-ins, certificate expiring</small>
                                </div>
                                
                                <div class="mb-3 form-check form-switch">
                                    <input type="checkbox" class="form-check-input" id="alerts_critical_enabled" name="alerts_critical_enabled" 
                                           <?php echo $settings['alerts_critical_enabled'] ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="alerts_critical_enabled">
                                        <span class="status-badge tone-danger me-2">CRITICAL</span>
                                        Critical Alerts
                                    </label>
                                    <small class="d-block text-muted ms-4">Firewall offline, agent timeout, security events</small>
                                </div>
                                
                                <button type="submit" name="save_alert_levels" class="btn btn-primary">
                                    <i class="fas fa-save me-1"></i>Save Alert Levels
                                </button>
                            </form>
                        </div>
                    </div>
                </div>

                <!-- Alert Recipients Card -->
                <div class="col-md-6 mb-4">
                    <div class="card h-100">
                        <div class="card-header">
                            <h2 class="h5 mb-0">
                                <i class="fas fa-users me-2"></i>Alert Recipients
                            </h2>
                        </div>
                        <div class="card-body">
                            <p class="mb-3">
                                Alerts are automatically sent to all administrator users with configured email addresses.
                            </p>
                            
                            <?php
                            $stmt = db()->query("
                                SELECT COUNT(*) as count
                                FROM users 
                                WHERE role = 'admin' AND email IS NOT NULL AND email != ''
                            ");
                            $admin_count = $stmt->fetchColumn();
                            ?>
                            
                            <div class="alert alert-info">
                                <i class="fas fa-info-circle me-2"></i>
                                <strong><?php echo $admin_count; ?></strong> administrator(s) with email addresses will receive alerts.
                            </div>
                            
                            <div class="list-group list-group-flush">
                                <?php
                                $stmt = db()->query("
                                    SELECT username, email, first_name, last_name
                                    FROM users 
                                    WHERE role = 'admin' AND email IS NOT NULL AND email != ''
                                    ORDER BY username
                                ");
                                $admins = $stmt->fetchAll(PDO::FETCH_ASSOC);
                                
                                if (empty($admins)): ?>
                                    <div class="list-group-item text-warning">
                                        <i class="fas fa-exclamation-triangle me-2"></i>
                                        No administrators have email addresses configured. Please update user profiles to enable alerts.
                                    </div>
                                <?php else:
                                    foreach ($admins as $admin): 
                                        $display_name = trim(($admin['first_name'] ?? '') . ' ' . ($admin['last_name'] ?? ''));
                                        if (empty($display_name)) {
                                            $display_name = $admin['username'];
                                        }
                                ?>
                                    <div class="list-group-item">
                                        <div class="d-flex justify-content-between align-items-center">
                                            <div>
                                                <i class="fas fa-user-shield me-2 text-primary"></i>
                                                <strong><?php echo htmlspecialchars($display_name); ?></strong>
                                                <br>
                                                <small class="text-muted ms-4"><?php echo htmlspecialchars($admin['email']); ?></small>
                                            </div>
                                            <span class="status-badge tone-success">Active</span>
                                        </div>
                                    </div>
                                <?php 
                                    endforeach;
                                endif; 
                                ?>
                            </div>
                            
                            <div class="mt-3 text-center">
                                <a href="/users.php" class="btn btn-outline-light">
                                    <i class="fas fa-user-cog me-1"></i>Manage Users
                                </a>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Alert History Card -->
            <div class="row">
                <div class="col-12">
                    <div class="card">
                        <div class="card-header d-flex justify-content-between align-items-center">
                            <h2 class="h5 mb-0">
                                <i class="fas fa-history me-2"></i>Recent Alert History
                            </h2>
                            <a href="/alert_history.php" class="btn btn-sm btn-outline-light">
                                <i class="fas fa-list me-1"></i>View Full History
                            </a>
                        </div>
                        <div class="card-body">
                            <?php
                            $stmt = db()->query("
                                SELECT ah.*, f.hostname 
                                FROM alert_history ah
                                LEFT JOIN firewalls f ON ah.firewall_id = f.id
                                ORDER BY ah.sent_at DESC
                                LIMIT 10
                            ");
                            $recent_alerts = $stmt->fetchAll(PDO::FETCH_ASSOC);
                            
                            if (empty($recent_alerts)): ?>
                                <p class="text-muted text-center mb-0">No alerts sent yet.</p>
                            <?php else: ?>
                                <div class="table-responsive">
                                    <table class="table table-hover">
                                        <thead>
                                            <tr>
                                                <th scope="col">Time</th>
                                                <th scope="col">Level</th>
                                                <th scope="col">Type</th>
                                                <th scope="col">Firewall</th>
                                                <th scope="col">Subject</th>
                                                <th scope="col">Recipients</th>
                                                <th scope="col">Status</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            <?php foreach ($recent_alerts as $alert): ?>
                                                <tr>
                                                    <td><?php echo date('M j, g:i A', strtotime($alert['sent_at'])); ?></td>
                                                    <td>
                                                        <?php
                                                        $badge_class = [
                                                            'info' => 'tone-info',
                                                            'warning' => 'tone-warning',
                                                            'critical' => 'tone-danger'
                                                        ][$alert['alert_level']] ?? 'tone-neutral';
                                                        ?>
                                                        <span class="status-badge <?php echo $badge_class; ?>">
                                                            <?php echo strtoupper($alert['alert_level']); ?>
                                                        </span>
                                                    </td>
                                                    <td><small><?php echo htmlspecialchars($alert['alert_type']); ?></small></td>
                                                    <td><?php echo $alert['hostname'] ? htmlspecialchars($alert['hostname']) : '-'; ?></td>
                                                    <td><?php echo htmlspecialchars($alert['subject']); ?></td>
                                                    <td><span class="status-badge tone-neutral"><?php echo $alert['recipients_count']; ?></span></td>
                                                    <td>
                                                        <?php if ($alert['status'] === 'sent'): ?>
                                                            <span class="text-success"><i class="fas fa-check-circle"></i></span>
                                                        <?php elseif ($alert['status'] === 'failed'): ?>
                                                            <span class="text-danger"><i class="fas fa-times-circle"></i></span>
                                                        <?php else: ?>
                                                            <span class="text-warning"><i class="fas fa-exclamation-circle"></i></span>
                                                        <?php endif; ?>
                                                    </td>
                                                </tr>
                                            <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
const csrfToken = '<?php echo csrf_token(); ?>';
document.addEventListener('click', function (e) {
    if (e.target.closest('#testEmailBtn')) { testEmail(); }
    else if (e.target.closest('#testPushoverBtn')) { testPushover(); }
});

function testEmail() {
    const testEmail = prompt('Enter email address to send test alert to:', '<?php echo htmlspecialchars($settings['email_from_address']); ?>');
    if (!testEmail) {
        return;
    }
    
    // Basic email validation
    if (!testEmail.match(/^[^\s@]+@[^\s@]+\.[^\s@]+$/)) {
        alert('✗ Invalid email address format');
        return;
    }
    
    fetch('/api/test_email.php', {
        method: 'POST',
        headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({test_email: testEmail})
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('✓ Test email sent successfully to ' + testEmail + '!\n\n' + (data.message || 'Check your inbox.'));
        } else {
            alert('✗ Failed to send test email:\n\n' + (data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        alert('✗ Error sending test email:\n\n' + error.message);
    });
}

function testPushover() {
    const testUserKey = prompt('Enter Pushover user key to send test alert to:', document.getElementById('pushover_user_key').value || '');
    if (!testUserKey) {
        return;
    }
    
    // Basic validation (30 chars alphanumeric)
    if (!testUserKey.match(/^[a-zA-Z0-9]{30}$/)) {
        alert('✗ Invalid Pushover user key format (should be 30 alphanumeric characters)');
        return;
    }
    
    fetch('/api/test_pushover.php', {
        method: 'POST',
        headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({test_user_key: testUserKey})
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('✓ Test push notification sent successfully!\n\n' + (data.message || 'Check your Pushover app.'));
        } else {
            alert('✗ Failed to send test notification:\n\n' + (data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        alert('✗ Error sending test notification:\n\n' + error.message);
    });
}
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
