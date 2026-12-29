<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/src/TwoFactorAuth.php';
require_once __DIR__ . '/inc/secrets.php';
require_once __DIR__ . '/inc/brute_force_protection.php';
// The strict script policy of inc/csp.php (a per-request nonce, no 'unsafe-inline'): this page does not use
// inc/header.php, which sends it for the application shell. The inline script in inc/head_assets.php carries the nonce.
require_once __DIR__ . '/inc/csp.php';
csp_send_strict();

// This page read $_SESSION['user_id'] - which is only set once a session is
// fully authenticated, so by the time anyone could reach it the second factor
// was already moot. It reads the pending state left by login() instead.
//
// The window is deliberately short. A pending session is an accepted password
// with no second factor yet, and it should not sit open indefinitely.
const PENDING_2FA_TTL = 300;
const PENDING_2FA_MAX_TRIES = 5;

$pending_id = $_SESSION['pending_2fa_user_id'] ?? null;
$started    = (int) ($_SESSION['pending_2fa_started'] ?? 0);

if (!$pending_id || $started <= 0 || (time() - $started) > PENDING_2FA_TTL) {
    unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip']);
    header('Location: /login.php'); exit;
}

// The second factor must be presented from the same address that supplied the
// password, so a stolen session cookie cannot be completed elsewhere.
if (($_SESSION['pending_2fa_ip'] ?? '') !== ($_SERVER['REMOTE_ADDR'] ?? '')) {
    unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip']);
    header('Location: /login.php'); exit;
}

$err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? ($_POST['csrf_token'] ?? ''))) {
        $err = 'Session expired. Please try again.';
    } else {
    $code = trim($_POST['code'] ?? '');
    $stmt = db()->prepare('SELECT * FROM users WHERE id = :id');
    $stmt->execute([':id' => $pending_id]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    // Wrong codes count against the same (username, address) lockout as wrong
    // passwords, and one pending session gets at most PENDING_2FA_MAX_TRIES
    // guesses. Without this a known password allowed unlimited TOTP guesses.
    $bfp       = new BruteForceProtection(db());
    $bfpUser   = $user ? (string)$user['username'] : ('#' . (int)$pending_id);
    $bfpIp     = $_SERVER['REMOTE_ADDR'] ?? '';
    $tries     = (int)($_SESSION['pending_2fa_tries'] ?? 0);
    $lock      = $bfp->is_locked_out($bfpUser, $bfpIp);
    if ($lock['locked'] || $tries >= PENDING_2FA_MAX_TRIES) {
        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'], $_SESSION['pending_2fa_tries']);
        header('Location: /login.php'); exit;
    }

    // The stored TOTP secret is encrypted at rest; opnmgr_decrypt() returns
    // legacy plaintext unchanged so pre-encryption enrolments keep working.
    $s = $user ? opnmgr_decrypt((string) $user['totp_secret']) : '';

    if ($s && auth_totp_consume((int)$user['id'], $s, (string)$code)) {   // once only (3.109.2)
        // Staff only (3.150.0): an account whose role is retired ('customer') or unknown, or that was disabled since
        // the password step, gets no session. Same answer as an expired pending sign-in.
        if (!opnmgr_is_staff_role($user['role'] ?? null) || (int)($user['is_active'] ?? 1) === 0) {
            unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'], $_SESSION['pending_2fa_tries']);
            if (!opnmgr_is_staff_role($user['role'] ?? null)) {
                opnmgr_audit_retired_identity((int)$user['id'], (string)$user['username'], 'second factor', (string)$user['role']);
            }
            header('Location: /login.php'); exit;
        }
        // Promote the pending session to an authenticated one. This used to
        // call clear2FA(), a function defined nowhere in the codebase - so
        // entering the *correct* code produced a fatal error, while a wrong
        // one returned a tidy "Invalid code". Two-factor could not be
        // completed even by someone who reached this page.
        session_regenerate_id(true);

        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'], $_SESSION['pending_2fa_tries']);
        $bfp->clear_attempts($bfpUser, $bfpIp);

        $_SESSION['user_id']          = $user['id'];
        $_SESSION['username']         = $user['username'];
        $_SESSION['role']             = $user['role'];
        $_SESSION['session_version']  = (int) ($user['session_version'] ?? 0);
        $_SESSION['login_time']       = time();
        $_SESSION['created_at']       = time();
        $_SESSION['last_activity']    = time();
        $_SESSION['last_regenerated'] = time();
        $_SESSION['ip_address']       = $_SERVER['REMOTE_ADDR'] ?? '';
        $_SESSION['user_agent']       = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');

        try {
            db()->prepare('UPDATE users SET last_login = NOW() WHERE id = ?')->execute([$user['id']]);
        } catch (Throwable $e) {
            // non-fatal
        }

        if (function_exists('audit_log')) {
            audit_log('auth.login.2fa_verified', [
                'success'     => true,
                'object_type' => 'user',
                'object_id'   => (string) $user['id'],
                'message'     => 'Second factor accepted',
            ]);
        }

        header('Location: /dashboard.php'); exit;
    } else {
        $err = 'Invalid code';
        $_SESSION['pending_2fa_tries'] = $tries + 1;
        $failed = $bfp->record_failed_attempt($bfpUser, $bfpIp);
        if ($failed['locked'] || $_SESSION['pending_2fa_tries'] >= PENDING_2FA_MAX_TRIES) {
            unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'], $_SESSION['pending_2fa_tries']);
            header('Location: /login.php'); exit;
        }
        if (function_exists('audit_log')) {
            audit_log('auth.login.2fa_failed', [
                'success'     => false,
                'object_type' => 'user',
                'object_id'   => (string) $pending_id,
                'message'     => 'Second factor rejected',
            ]);
        }
    }
    }
}
$brand = 'OPNManager';
try {
    $rows = db()->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR);
    if (!empty($rows['brand_name'])) $brand = $rows['brand_name'];
} catch (Exception $e) {}
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark" data-bs-theme="dark" data-cs-theme="system">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo htmlentities($brand) ?> - Two-Factor Verification</title>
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
            <div class="brand-icon" aria-hidden="true"><i class="fas fa-key"></i></div>
            <h1>Two-Factor Verification</h1>
            <div class="subtitle"><?php echo htmlentities($brand) ?></div>
        </div>

        <div class="login-card">
            <?php if ($err): ?>
                <div class="alert alert-danger" role="alert"><i class="fas fa-exclamation-circle me-2" aria-hidden="true"></i><?php echo htmlspecialchars($err); ?></div>
            <?php endif; ?>
            <p class="auth-help">Enter the 6-digit code from your authenticator app.</p>
            <form method="post">
                <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                <div class="mb-3">
                    <label for="code" class="visually-hidden">Verification code</label>
                    <input id="code" name="code" class="form-control code-input" placeholder="000000"
                           required autofocus autocomplete="one-time-code" inputmode="numeric"
                           pattern="[0-9]{6}" maxlength="6">
                </div>
                <button type="submit" class="btn btn-login">
                    <i class="fas fa-check me-2" aria-hidden="true"></i>Verify
                </button>
            </form>
            <a href="/logout.php" class="auth-link"><i class="fas fa-arrow-left me-1" aria-hidden="true"></i>Back to sign in</a>
        </div>

        <div class="login-footer">
            Firewall Management Platform
        </div>
    </main>
</body>
</html>
