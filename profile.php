<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/public_api.php';
require_once __DIR__ . '/inc/secrets.php';
requireLogin();

$page_title = "User Profile";
$message = '';
$message_type = '';
$new_api_token = null;   // shown once, on the response that created it

// Get current user info
$current_user = $_SESSION['username'] ?? null;
$user_data = null;

if ($current_user) {
    $stmt = db()->prepare('SELECT * FROM users WHERE username = ?');
    $stmt->execute([$current_user]);
    $user_data = $stmt->fetch(PDO::FETCH_ASSOC);
}

// Handle profile update
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = 'CSRF validation failed. Please try again.';
        $message_type = 'danger';
    } else {
    $action = $_POST['action'];

    switch ($action) {
        case 'update_profile':
            $email = trim($_POST['email'] ?? '');
            $timezone = trim($_POST['timezone'] ?? 'America/Chicago');

            if ($user_data) {
                try {
                    $stmt = db()->prepare('UPDATE users SET email = ?, timezone = ? WHERE id = ?');
                    $stmt->execute([$email, $timezone, $user_data['id']]);
                    $message = 'Profile updated successfully!';
                    $message_type = 'success';

                    // Refresh user data
                    $stmt = db()->prepare('SELECT * FROM users WHERE username = ?');
                    $stmt->execute([$current_user]);
                    $user_data = $stmt->fetch(PDO::FETCH_ASSOC);
                } catch (Exception $e) {
                    error_log("profile.php error: " . $e->getMessage());
                    $message = 'An internal error occurred while updating the profile.';
                    $message_type = 'danger';
                }
            }
            break;

        case 'change_password':
            $current_password = $_POST['current_password'] ?? '';
            $new_password = $_POST['new_password'] ?? '';
            $confirm_password = $_POST['confirm_password'] ?? '';

            if (empty($current_password) || empty($new_password) || empty($confirm_password)) {
                $message = 'All password fields are required.';
                $message_type = 'danger';
            } elseif ($new_password !== $confirm_password) {
                $message = 'New passwords do not match.';
                $message_type = 'danger';
            } elseif (strlen($new_password) < 8) {
                $message = 'Password must be at least 8 characters long.';
                $message_type = 'danger';
            } else {
                // Verify current password
                if ($user_data && password_verify($current_password, $user_data['password'])) {
                    $new_hash = password_hash($new_password, PASSWORD_DEFAULT);
                    try {
                        $stmt = db()->prepare('UPDATE users SET password = ? WHERE id = ?');
                        $stmt->execute([$new_hash, $user_data['id']]);
                        auth_revoke_sessions((int) $user_data['id'], 'password changed', true);
                        $revokedTokens = papi_tokens_revoke_for_user((int) $user_data['id'], 'password changed');
                        $message = 'Password changed successfully!'
                            . ($revokedTokens > 0 ? " Your {$revokedTokens} API token(s) were revoked; create new ones if you still need them." : '');
                        $message_type = 'success';
                    } catch (Exception $e) {
                        error_log("profile.php error: " . $e->getMessage());
                        $message = 'An internal error occurred while changing the password.';
                        $message_type = 'danger';
                    }
                } else {
                    $message = 'Current password is incorrect.';
                    $message_type = 'danger';
                }
            }
            break;

        // Personal API tokens (api.public). Creating one needs the password again and, when enrolled, a fresh
        // second-factor code: a token outlives the session it was made in.
        case 'api_token_create':
            $pw   = (string)($_POST['current_password'] ?? '');
            $code = preg_replace('/\s+/', '', (string)($_POST['totp_code'] ?? ''));
            $exp  = (string)($_POST['expires_days'] ?? '90');
            $expiresDays = $exp === 'never' ? null : (ctype_digit($exp) ? (int)$exp : -1);
            if (!$user_data || $pw === '' || !password_verify($pw, $user_data['password'])) {
                audit_log('api_token.create', ['success' => false, 'object_type' => 'user', 'object_id' => (string)($user_data['id'] ?? ''),
                    'message' => 'API access not created: password confirmation failed']);
                $message = 'Your password was not correct. No token was created.';
                $message_type = 'danger';
            } elseif (!empty($user_data['totp_secret']) && !auth_totp_consume((int)$user_data['id'], (string)opnmgr_decrypt((string)$user_data['totp_secret']), $code)) {
                audit_log('api_token.create', ['success' => false, 'object_type' => 'user', 'object_id' => (string)$user_data['id'],
                    'message' => 'API access not created: two-factor confirmation failed']);
                $message = 'The two-factor code was not accepted. No token was created.';
                $message_type = 'danger';
            } else {
                // Read, or read and write (since 3.122.0). Anything else is refused by papi_token_create(); a write token
                // still writes only what the user's role allows, checked on every request.
                $access = (string)($_POST['token_access'] ?? 'read');
                $scopes = $access === 'read_write' ? ['read', 'write'] : ($access === 'read' ? ['read'] : [$access]);
                $res = papi_token_create((int)$user_data['id'], (string)($_POST['token_name'] ?? ''), $expiresDays, $scopes);
                if ($res['ok']) {
                    $new_api_token = $res['token'];
                    header('Cache-Control: no-store');
                    $message = 'Token created. Copy it now: it is not shown again.';
                    $message_type = 'success';
                } else {
                    $message = $res['error'];
                    $message_type = 'danger';
                }
            }
            break;

        case 'api_token_revoke':
            if ($user_data && papi_token_revoke((int)($_POST['token_id'] ?? 0), (int)$user_data['id'])) {
                $message = 'Token revoked.';
                $message_type = 'success';
            } else {
                $message = 'No such active token.';
                $message_type = 'danger';
            }
            break;

        case 'api_token_admin_revoke':
            require_permission('user.manage');
            if (papi_token_revoke((int)($_POST['token_id'] ?? 0), null)) {
                $message = 'Token revoked.';
                $message_type = 'success';
            } else {
                $message = 'No such active token.';
                $message_type = 'danger';
            }
            break;

        case 'api_settings':
            require_permission('settings.manage');
            $rate = (string)($_POST['api_rate_limit_per_minute'] ?? '120');
            if (!ctype_digit($rate) || (int)$rate < 10 || (int)$rate > 10000) {
                $message = 'The rate limit must be between 10 and 10000 requests per minute.';
                $message_type = 'danger';
            } else {
                save_setting('public_api_enabled', !empty($_POST['public_api_enabled']) ? '1' : '0');
                save_setting('api_rate_limit_per_minute', (string)(int)$rate);
                $message = 'API settings saved.';
                $message_type = 'success';
            }
            break;
    }
    } // end CSRF check
}

require_once __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="page-header"><h1>User Profile</h1>
        <p class="page-description">Your account details, password and API tokens.</p>
    </div>

    <?php if ($message): ?>
        <div class="alert alert-<?php echo $message_type; ?> alert-dismissible fade show">
            <i class="fas fa-<?php echo $message_type === 'success' ? 'check-circle' : 'exclamation-triangle'; ?> me-2"></i>
            <?php echo htmlspecialchars($message); ?>
            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
        </div>
    <?php endif; ?>

    <div class="row">
        <!-- Profile Information Card -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h2 class="h5 mb-0"><i class="fas fa-info-circle me-2"></i>Profile Information</h2>
                </div>
                <div class="card-body">
                    <?php if ($user_data): ?>
                        <form method="post">
                            <input type="hidden" name="action" value="update_profile">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">

                            <div class="mb-3">
                                <label for="username" class="form-label">Username</label>
                                <input type="text" class="form-control" id="username" value="<?php echo htmlspecialchars($user_data['username']); ?>" disabled>
                                <small class="text-muted">Username cannot be changed</small>
                            </div>

                            <div class="mb-3">
                                <label for="email" class="form-label">Email Address</label>
                                <input type="email" class="form-control" id="email" name="email" value="<?php echo htmlspecialchars($user_data['email'] ?? ''); ?>">
                            </div>

                            <div class="mb-3">
                                <label for="role" class="form-label">Role</label>
                                <input type="text" class="form-control" id="role" value="<?php echo ucfirst($user_data['role'] ?? 'user'); ?>" disabled>
                            </div>

                            <div class="mb-3">
                                <label for="timezone" class="form-label">Timezone</label>
                                <select class="form-select" id="timezone" name="timezone">
                                    <?php
                                    $timezones = ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/Phoenix', 'America/Anchorage', 'Pacific/Honolulu', 'UTC', 'Europe/London', 'Europe/Paris', 'Asia/Tokyo'];
                                    $current_tz = $user_data['timezone'] ?? 'America/Chicago';
                                    foreach ($timezones as $tz) {
                                        $selected = ($tz === $current_tz) ? 'selected' : '';
                                        echo "<option value=\"$tz\" $selected>$tz</option>";
                                    }
                                    ?>
                                </select>
                            </div>

                            <div class="mb-3">
                                <label class="form-label">2FA Status</label>
                                <div>
                                    <?php
                                    // `totp_secret` is the column twofactor_setup.php writes and
                                    // verify2fa.php reads. This block tested a name that is not a
                                    // column in `users`, so the badge read "Disabled" for every
                                    // account, including ones with two-factor actually enabled.
                                    $twofa_on = !empty($user_data['totp_secret']);
                                    ?>
                                    <span class="status-badge tone-<?php echo $twofa_on ? 'success' : 'warning'; ?>">
                                        <?php echo $twofa_on ? 'Enabled' : 'Disabled'; ?>
                                    </span>
                                    <a href="/twofactor_setup.php" class="btn btn-sm btn-primary ms-2">
                                        <i class="fas fa-mobile-alt me-1"></i>Manage 2FA
                                    </a>
                                </div>
                            </div>

                            <button type="submit" class="btn btn-primary">
                                <i class="fas fa-save me-1"></i>Update Profile
                            </button>
                        </form>
                    <?php else: ?>
                        <div class="alert alert-warning">Unable to load user data.</div>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <!-- Change Password Card -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h2 class="h5 mb-0"><i class="fas fa-key me-2"></i>Change Password</h2>
                </div>
                <div class="card-body">
                    <form method="post">
                        <input type="hidden" name="action" value="change_password">
                        <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">

                        <div class="mb-3">
                            <label for="current_password" class="form-label">Current Password</label>
                            <input type="password" class="form-control" id="current_password" name="current_password" required>
                        </div>

                        <div class="mb-3">
                            <label for="new_password" class="form-label">New Password</label>
                            <input type="password" class="form-control" id="new_password" name="new_password" required minlength="8">
                            <small class="text-muted">Minimum 8 characters</small>
                        </div>

                        <div class="mb-3">
                            <label for="confirm_password" class="form-label">Confirm New Password</label>
                            <input type="password" class="form-control" id="confirm_password" name="confirm_password" required>
                        </div>

                        <button type="submit" class="btn btn-warning">
                            <i class="fas fa-lock me-1"></i>Change Password
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <!-- Account Details Card -->
    <div class="row">
        <div class="col-12 mb-4">
            <div class="card">
                <div class="card-header">
                    <h2 class="h5 mb-0"><i class="fas fa-clock me-2"></i>Account Details</h2>
                </div>
                <div class="card-body">
                    <?php if ($user_data): ?>
                        <div class="row">
                            <div class="col-md-4">
                                <p class="text-muted mb-1">Account Created:</p>
                                <p><?php echo date('F j, Y g:i A', strtotime($user_data['created_at'] ?? 'now')); ?></p>
                            </div>
                            <div class="col-md-4">
                                <p class="text-muted mb-1">Last Login:</p>
                                <p><?php echo !empty($user_data['last_login']) ? date('F j, Y g:i A', strtotime($user_data['last_login'])) : 'Never'; ?></p>
                            </div>
                            <div class="col-md-4">
                                <p class="text-muted mb-1">User ID:</p>
                                <p><?php echo $user_data['id']; ?></p>
                            </div>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
    <?php
    $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
    $fmt = fn($v) => $v ? date('Y-m-d H:i', strtotime((string)$v)) : '-';
    $stateBadge = ['active' => 'success', 'expired' => 'secondary', 'revoked' => 'danger'];
    $my_tokens = $user_data ? papi_tokens_list((int)$user_data['id']) : [];
    ?>
    <!-- API tokens (api.public) -->
    <div class="row" id="api-tokens">
        <div class="col-12 mb-4">
            <div class="card">
                <div class="card-header">
                    <h2 class="h5 mb-0"><i class="fas fa-plug me-2"></i>API Tokens</h2>
                </div>
                <div class="card-body">
                    <p class="text-muted">
                        Personal tokens for the REST API (see docs/API.md), read only or read and write.
                        A token acts as you: it sees and does exactly what your role and customer access allow at the
                        time of each request. Changing your password or deactivating the account revokes every token.
                        <?php if (!papi_enabled()): ?>
                            <span class="status-badge tone-warning ms-1">The API is turned off on this installation</span>
                        <?php endif; ?>
                    </p>

                    <?php if ($new_api_token !== null): ?>
                        <div class="alert alert-success">
                            <label for="new_api_token" class="form-label fw-semibold">Your new token. It is shown only this once:</label>
                            <input type="text" readonly class="form-control font-monospace" id="new_api_token" value="<?php echo $h($new_api_token); ?>" autocomplete="off">
                            <small class="text-muted">Send it as <code>Authorization: Bearer &lt;token&gt;</code>.</small>
                        </div>
                    <?php endif; ?>

                    <?php if ($my_tokens): ?>
                        <div class="table-responsive mb-3">
                            <table class="table table-sm align-middle">
                                <thead><tr><th scope="col">Name</th><th scope="col">Token</th><th scope="col">Scopes</th><th scope="col">Created</th><th scope="col">Expires</th><th scope="col">Last used</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                                <tbody>
                                <?php foreach ($my_tokens as $t): ?>
                                    <tr>
                                        <td><?php echo $h($t['name']); ?></td>
                                        <td><code><?php echo $h($t['token_prefix']); ?>&hellip;</code></td>
                                        <td><?php echo $h($t['scopes']); ?></td>
                                        <td><?php echo $h($fmt($t['created_at'])); ?></td>
                                        <td><?php echo $t['expires_at'] ? $h($fmt($t['expires_at'])) : 'Never'; ?></td>
                                        <td><?php echo $h($fmt($t['last_used_at'])); ?><?php if ($t['last_used_ip']): ?> <small class="text-muted">from <?php echo $h($t['last_used_ip']); ?></small><?php endif; ?></td>
                                        <td><span class="status-badge tone-<?php echo $stateBadge[$t['state']]; ?>"><?php echo $h(ucfirst($t['state'])); ?></span></td>
                                        <td class="text-end">
                                            <?php if ($t['state'] === 'active'): ?>
                                                <form method="post" class="d-inline" data-confirm="Revoke this token? Anything using it stops working." data-confirm-danger>
                                                    <input type="hidden" name="action" value="api_token_revoke">
                                                    <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                                                    <input type="hidden" name="token_id" value="<?php echo (int)$t['id']; ?>">
                                                    <button type="submit" class="btn btn-sm btn-outline-danger">Revoke</button>
                                                </form>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php else: ?>
                        <p>You have no API tokens.</p>
                    <?php endif; ?>

                    <form method="post" class="row g-3" autocomplete="off">
                        <input type="hidden" name="action" value="api_token_create">
                        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                        <div class="col-md-4">
                            <label for="token_name" class="form-label">Name</label>
                            <input type="text" class="form-control" id="token_name" name="token_name" maxlength="100" required placeholder="e.g. Monitoring export">
                        </div>
                        <div class="col-md-2">
                            <label for="expires_days" class="form-label">Expires</label>
                            <select class="form-select" id="expires_days" name="expires_days">
                                <option value="30">In 30 days</option>
                                <option value="90" selected>In 90 days</option>
                                <option value="365">In 1 year</option>
                                <option value="never">Never</option>
                            </select>
                        </div>
                        <div class="col-md-2">
                            <label for="token_access" class="form-label">Access</label>
                            <select class="form-select" id="token_access" name="token_access" aria-describedby="token_access_help">
                                <option value="read" selected>Read only</option>
                                <option value="read_write">Read and write</option>
                            </select>
                            <small id="token_access_help" class="text-muted">Write never exceeds your role.</small>
                        </div>
                        <div class="col-md-2">
                            <label for="token_password" class="form-label">Your password</label>
                            <input type="password" class="form-control" id="token_password" name="current_password" required autocomplete="current-password">
                        </div>
                        <?php if (!empty($user_data['totp_secret'])): ?>
                            <div class="col-md-2">
                                <label for="token_totp" class="form-label">Two-factor code</label>
                                <input type="text" class="form-control" id="token_totp" name="totp_code" inputmode="numeric" pattern="[0-9 ]{6,8}" required autocomplete="one-time-code">
                            </div>
                        <?php endif; ?>
                        <div class="col-12">
                            <button type="submit" class="btn btn-primary"><i class="fas fa-plus me-1"></i>Create token</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <?php if (can('user.manage')): ?>
        <?php $all_tokens = papi_tokens_list(null); ?>
        <div class="row" id="api-tokens-all">
            <div class="col-12 mb-4">
                <div class="card">
                    <div class="card-header">
                        <h2 class="h5 mb-0"><i class="fas fa-users-cog me-2"></i>All API Tokens</h2>
                    </div>
                    <div class="card-body">
                        <?php if (can('settings.manage')): ?>
                            <form method="post" class="row g-3 align-items-end mb-3">
                                <input type="hidden" name="action" value="api_settings">
                                <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                                <div class="col-md-4">
                                    <div class="form-check form-switch">
                                        <input class="form-check-input" type="checkbox" id="public_api_enabled" name="public_api_enabled" value="1" <?php echo papi_enabled() ? 'checked' : ''; ?>>
                                        <label class="form-check-label" for="public_api_enabled">Public API turned on</label>
                                    </div>
                                </div>
                                <div class="col-md-4">
                                    <label for="api_rate_limit_per_minute" class="form-label">Requests per token per minute</label>
                                    <input type="number" class="form-control" id="api_rate_limit_per_minute" name="api_rate_limit_per_minute" min="10" max="10000" value="<?php echo papi_rate_limit(); ?>">
                                </div>
                                <div class="col-md-4">
                                    <button type="submit" class="btn btn-outline-primary">Save API settings</button>
                                </div>
                            </form>
                        <?php endif; ?>
                        <?php if ($all_tokens): ?>
                            <div class="table-responsive">
                                <table class="table table-sm align-middle">
                                    <thead><tr><th scope="col">User</th><th scope="col">Name</th><th scope="col">Token</th><th scope="col">Created</th><th scope="col">Expires</th><th scope="col">Last used</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                                    <tbody>
                                    <?php foreach ($all_tokens as $t): ?>
                                        <tr>
                                            <td><?php echo $h($t['username']); ?></td>
                                            <td><?php echo $h($t['name']); ?></td>
                                            <td><code><?php echo $h($t['token_prefix']); ?>&hellip;</code></td>
                                            <td><?php echo $h($fmt($t['created_at'])); ?></td>
                                            <td><?php echo $t['expires_at'] ? $h($fmt($t['expires_at'])) : 'Never'; ?></td>
                                            <td><?php echo $h($fmt($t['last_used_at'])); ?></td>
                                            <td><span class="status-badge tone-<?php echo $stateBadge[$t['state']]; ?>"><?php echo $h(ucfirst($t['state'])); ?></span></td>
                                            <td class="text-end">
                                                <?php if ($t['state'] === 'active'): ?>
                                                    <form method="post" class="d-inline" data-confirm="Revoke <?php echo $h($t['username']); ?>'s token <?php echo $h($t['name']); ?>?" data-confirm-danger>
                                                        <input type="hidden" name="action" value="api_token_admin_revoke">
                                                        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                                                        <input type="hidden" name="token_id" value="<?php echo (int)$t['id']; ?>">
                                                        <button type="submit" class="btn btn-sm btn-outline-danger">Revoke</button>
                                                    </form>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php else: ?>
                            <p class="mb-0">No user has an API token.</p>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>
    <?php endif; ?>
</div>

<?php require_once __DIR__ . '/inc/footer.php'; ?>
