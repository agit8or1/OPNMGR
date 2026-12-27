<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once 'inc/brute_force_protection.php';
// The strict script policy of inc/csp.php (a per-request nonce, no 'unsafe-inline'): this page does not use
// inc/header.php, which sends it for the application shell. The inline script in inc/head_assets.php carries the nonce.
require_once __DIR__ . '/inc/csp.php';
csp_send_strict();

$message = '';
$bfp = new BruteForceProtection(db());

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    $ip_address = $_SERVER['REMOTE_ADDR'] ?? '';

    // CSRF: stops a third-party page from silently signing a visitor into an
    // account the attacker controls, which would then have their subsequent
    // actions attributed to that account.
    $csrf_ok = csrf_verify($_POST['csrf_token'] ?? '');

    if (!$csrf_ok) {
        $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-circle me-2" aria-hidden="true"></i><strong>Session expired</strong><br>Please try signing in again.</div>';
        error_log("SECURITY: login rejected on CSRF failure - Username: {$username}, IP: {$ip_address}");
    }

    // Check if account is locked out
    $lockout_status = $csrf_ok ? $bfp->is_locked_out($username, $ip_address) : ['locked' => false];

    if (!$csrf_ok) {
        // Message already set above; fall through to render the form.
    } elseif ($lockout_status['locked']) {
        $remaining = $lockout_status['remaining_minutes'];
        $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-lock me-2" aria-hidden="true"></i><strong>Account Locked</strong><br>Too many failed login attempts. Please try again in ' . $remaining . ' minute' . ($remaining > 1 ? 's' : '') . '.</div>';
        error_log("SECURITY: Login attempt on locked account - Username: {$username}, IP: {$ip_address}");
    } else {
        // Directory sign-in (security.sso_saml_ldap): the same lockout, messages and second-factor handling as a local
        // password; inc/sso_ldap.php refuses an empty password before it reaches the directory.
        $ldapCode = '';
        if (($_POST['auth_source'] ?? '') === 'ldap') {
            require_once __DIR__ . '/inc/sso_ldap.php';
            $ldap = sso_ldap_login($username, (string)$password);
            $login_result = $ldap['result'];
            $ldapCode = $ldap['code'];
        } else {
            $login_result = login($username, $password);
        }

        // '2fa' is truthy, so it has to be tested before the success branch:
        // the password was right but the session is not authenticated yet.
        if ($login_result === '2fa') {
            // Failures are not cleared until the second factor is accepted
            // (verify2fa.php). Clearing them here let an attacker who had the
            // password reset the counter before every new batch of TOTP guesses.
            error_log("LOGIN: Password accepted, awaiting 2FA - Username: {$username}, IP: {$ip_address}");
            header('Location: /verify2fa.php');
            exit;
        } elseif ($login_result) {
            $bfp->clear_attempts($username, $ip_address);
            error_log("LOGIN: Successful login - Username: {$username}, IP: {$ip_address}");
            header('Location: ' . customer_portal_home_for($_SESSION['role'] ?? null));
            exit;
        } else {
            $attempt_result = $bfp->record_failed_attempt($username, $ip_address);
            if ($attempt_result['locked']) {
                $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-triangle me-2" aria-hidden="true"></i><strong>Account Locked</strong><br>Maximum login attempts exceeded. Your account has been locked for 15 minutes.</div>';
                error_log("SECURITY: Account locked due to failed attempts - Username: {$username}, IP: {$ip_address}, Total Attempts: {$attempt_result['attempts']}");
            } elseif ($ldapCode === 'unavailable') {
                $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-circle me-2" aria-hidden="true"></i><strong>Login Failed</strong><br>The directory could not be reached. Try again, or ask an administrator.</div>';
            } else {
                $remaining_attempts = MAX_LOGIN_ATTEMPTS - $attempt_result['attempts'];
                $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-circle me-2" aria-hidden="true"></i><strong>Login Failed</strong><br>Invalid username or password. You have ' . $remaining_attempts . ' attempt' . ($remaining_attempts > 1 ? 's' : '') . ' remaining.</div>';
                error_log("SECURITY: Failed login attempt - Username: {$username}, IP: {$ip_address}, Attempts: {$attempt_result['attempts']}");
            }
        }
    }
}

// Load brand name
$loginBrand = 'OPNManager';
try {
    $rows = db()->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR);
    if (!empty($rows['brand_name'])) $loginBrand = $rows['brand_name'];
} catch (Exception $e) {}

// Single sign-on (security.sso): the button appears only when it is enabled; ?sso_error= selects one of a fixed set of
// messages, nothing from the request is shown.
require_once __DIR__ . '/inc/sso_oidc.php';
$sso = sso_oidc_config();
$ssoOn = $sso['enabled'] && $sso['issuer'] !== '' && $sso['client_id'] !== '';
require_once __DIR__ . '/inc/sso_ldap.php';
require_once __DIR__ . '/inc/sso_saml.php';
$ldapCfg = sso_ldap_config();
$ldapOn = $ldapCfg['enabled'] && sso_ldap_available();
$samlCfg = sso_saml_config();
$samlOn = $samlCfg['enabled'] && sso_saml_available();
$ssoError = (string)($_GET['sso_error'] ?? '');
if ($message === '' && isset(SSO_OIDC_ERRORS[$ssoError])) {
    $message = '<div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-circle me-2" aria-hidden="true"></i>'
        . htmlspecialchars(SSO_OIDC_ERRORS[$ssoError]) . '</div>';
}
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark" data-bs-theme="dark" data-cs-theme="system">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo htmlentities($loginBrand) ?> - Login</title>
    <?php require __DIR__ . '/inc/head_assets.php'; ?>
    <link rel="stylesheet" href="/assets/css/auth.css">
</head>
<body>
    <div class="dropdown auth-theme">
        <button type="button" class="icon-button" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Theme" title="Theme">
            <i class="fas fa-circle-half-stroke" id="theme-current-icon" aria-hidden="true"></i>
        </button>
        <ul class="dropdown-menu dropdown-menu-end" aria-label="Theme">
            <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="light" aria-checked="false">Light</button></li>
            <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="dark" aria-checked="false">Dark</button></li>
            <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="system" aria-checked="false">System</button></li>
        </ul>
    </div>

    <main class="login-wrapper">
        <div class="login-header">
            <div class="brand-icon" aria-hidden="true"><i class="fas fa-shield-halved"></i></div>
            <h1><?php echo htmlentities($loginBrand) ?></h1>
            <div class="subtitle">Sign in to continue</div>
        </div>

        <div class="login-card">
            <?php echo $message; ?>
            <form method="post">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                <div class="mb-3">
                    <label for="username" class="form-label">Username</label>
                    <input type="text" class="form-control" id="username" name="username" required autocomplete="username" placeholder="Enter username">
                </div>
                <div class="mb-3">
                    <label for="password" class="form-label">Password</label>
                    <input type="password" class="form-control" id="password" name="password" required autocomplete="current-password" placeholder="Enter password">
                </div>
                <?php if ($ldapOn): ?>
                    <div class="mb-3">
                        <label for="auth-source" class="form-label">Sign in with</label>
                        <select class="form-select" id="auth-source" name="auth_source">
                            <option value="ldap"<?php echo ($_POST['auth_source'] ?? 'ldap') === 'ldap' ? ' selected' : ''; ?>><?php echo htmlspecialchars($ldapCfg['label']); ?> account</option>
                            <option value="local"<?php echo ($_POST['auth_source'] ?? '') === 'local' ? ' selected' : ''; ?>>Local account</option>
                        </select>
                    </div>
                <?php endif; ?>
                <button type="submit" class="btn btn-login">
                    <i class="fas fa-sign-in-alt me-2" aria-hidden="true"></i>Sign In
                </button>
            </form>
            <?php if ($ssoOn || $samlOn): ?>
                <div class="auth-divider"><span>or</span></div>
            <?php endif; ?>
            <?php if ($samlOn): ?>
                <form method="post" action="/saml_login.php" class="mb-2">
                    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                    <button type="submit" class="btn btn-outline-secondary w-100" id="saml-sign-in">
                        <i class="fas fa-right-to-bracket me-2" aria-hidden="true"></i>Sign in with <?php echo htmlspecialchars($samlCfg['label']); ?>
                    </button>
                </form>
            <?php endif; ?>
            <?php if ($ssoOn): ?>
                <form method="post" action="/sso_login.php">
                    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                    <button type="submit" class="btn btn-outline-secondary w-100" id="sso-sign-in">
                        <i class="fas fa-right-to-bracket me-2" aria-hidden="true"></i>Sign in with <?php echo htmlspecialchars($sso['label']); ?>
                    </button>
                </form>
            <?php endif; ?>
            <?php if (($ssoOn && !$sso['local_login']) || ($ldapOn && !$ldapCfg['local_login']) || ($samlOn && !$samlCfg['local_login'])): ?>
                <p class="auth-help mt-3 mb-0">Local password sign-in is kept for administrators only.</p>
            <?php endif; ?>
        </div>

        <div class="login-footer">
            Firewall Management Platform
        </div>
    </main>

    <script src="/assets/vendor/bootstrap-5.3.8/js/bootstrap.bundle.min.js"></script>
</body>
</html>
