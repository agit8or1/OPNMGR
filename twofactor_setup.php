<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/secrets.php';
// The enrolment helpers (generate2FASecret, enable2FA, ...) live in inc/twofactor_enrol.php, shared with the customer
// portal's account page (portal/account.php).
require_once __DIR__ . '/inc/twofactor_enrol.php';

// Authenticate before anything is emitted. inc/header.php starts sending the
// page, and once output has begun header('Location: ...') cannot take effect:
// this file used to include it first, so an unauthenticated request got 200 and
// a bare page shell instead of a redirect to the login form.
if (!isLoggedIn()) {
    header('Location: /login.php');
    exit;
}

// Get current user info
$userId = $_SESSION['user_id'];
$user = getUserById($userId);

// Handle 2FA setup
$message = '';
$showQR = false;
$qrCodeUrl = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // None of these branches verified anything. disable_2fa is the one that
    // matters: a logged-in operator loading an attacker's page was enough to
    // strip their second factor, silently, from a form they never saw.
    if (!csrf_verify($_POST['csrf'] ?? ($_POST['csrf_token'] ?? ''))) {
        $message = '<div class="alert alert-danger">Session expired. Please try again.</div>';
    } elseif (isset($_POST['enable_2fa'])) {
        // Generate secret key
        $secret = generate2FASecret();
        
        // Store secret temporarily in session
        $_SESSION['temp_2fa_secret'] = $secret;
        
        // Generate QR code URL
        $qrCodeUrl = generateQRCodeUrl($secret, $user['username']);
        
        $message = '<div class="alert alert-info">Scan the QR code below with your authenticator app:</div>';
        $showQR = true;
    } elseif (isset($_POST['verify_2fa'])) {
        $code = trim($_POST['verification_code']);
        
        if (verify2FACode($_SESSION['temp_2fa_secret'], $code)) {
            // Enable 2FA for user. The TOTP secret is only stored encrypted;
            // without a master key enrolment is refused with the reason.
            try {
                require_once __DIR__ . '/src/TwoFactorAuth.php';
                enable2FA($userId, $_SESSION['temp_2fa_secret'], TwoFactorAuth::matchStored($_SESSION['temp_2fa_secret'], $code));
                unset($_SESSION['temp_2fa_secret']);
                $message = '<div class="alert alert-success">2FA has been enabled successfully!</div>';
            } catch (OpnmgrCryptoUnavailable $e) {
                $message = '<div class="alert alert-danger">' . htmlspecialchars($e->getMessage(), ENT_QUOTES) . '</div>';
            }
        } else {
            $message = '<div class="alert alert-danger">Invalid verification code. Please try again.</div>';
        }
    } elseif (isset($_POST['disable_2fa'])) {
        // A current code is required, so a stolen or unattended session cannot
        // remove the account's second factor on its own.
        require_once __DIR__ . '/src/TwoFactorAuth.php';
        $stored = opnmgr_decrypt((string)($user['totp_secret'] ?? ''));
        $code   = trim((string)($_POST['disable_code'] ?? ''));
        if ($stored !== '' && auth_totp_consume((int)$userId, $stored, $code)) {   // once only (3.109.2)
            disable2FA($userId);
            $user = getUserById($userId);
            $message = '<div class="alert alert-success">2FA has been disabled.</div>';
        } else {
            $message = '<div class="alert alert-danger">Enter a current code from your authenticator app to disable 2FA.</div>';
        }
    }
}

// Everything that might redirect has run; start the page.
require_once __DIR__ . '/inc/header.php';
?>

<link rel="stylesheet" href="/assets/css/pages/twofactor_setup.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="container-fluid">
    <div class="row">
        <div class="col-md-8 mx-auto">
            <div class="page-header"><h1>Two-Factor Authentication Setup</h1>
                <p class="page-description">A code from an authenticator app is needed at every sign-in, in addition to your password.</p>
            </div>
            <div class="card">
                <div class="card-body">
                    <?php if (isset($_GET['required'])): ?>
                        <div class="alert alert-warning">
                            <i class="fa fa-shield-alt me-2"></i>
                            This installation requires administrators to use two-factor
                            authentication. Set it up here to continue &mdash; the rest of
                            the interface is unavailable until you do.
                        </div>
                    <?php endif; ?>
                    <?php echo $message; ?>
                    
                    <?php if (!empty($user['totp_secret'])): ?>
                        <div class="alert alert-success">
                            <i class="fa fa-check-circle me-2"></i>2FA is currently enabled for your account.
                        </div>
                        <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                            <div class="mb-2 mw-220">
                                <label for="disable_code" class="form-label">Current code</label>
                                <input type="text" name="disable_code" id="disable_code" class="form-control" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
                            </div>
                            <button type="submit" name="disable_2fa" class="btn btn-danger" data-confirm="Are you sure you want to disable 2FA?">
                                <i class="fa fa-times me-2"></i>Disable 2FA
                            </button>
                        </form>
                    <?php else: ?>
                        <?php if ($showQR): ?>
                            <div class="text-center mb-4">
                                <?php
                                // Rendered here, on this server. This used to be an
                                // <img> pointing at api.qrserver.com with the otpauth
                                // URI in the query string - which handed the shared
                                // TOTP secret to a third party, and put it in their
                                // logs and every proxy in between.
                                echo render2FAQrSvg($qrCodeUrl);
                                ?>
                                <p class="mt-3 mb-1">Or enter this key manually:</p>
                                <p><code class="totp-secret"><?php
                                    echo htmlspecialchars(chunk_split(totpSecretForApp($_SESSION['temp_2fa_secret']), 4, ' '));
                                ?></code></p>
                                <p class="text-muted small mb-0">Spaces are for readability; most apps ignore them.</p>
                            </div>
                            <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <div class="mb-3">
                                    <label for="verification_code" class="form-label">Enter verification code from your app:</label>
                                    <input type="text" class="form-control" id="verification_code" name="verification_code" required maxlength="6" pattern="[0-9]{6}">
                                </div>
                                <button type="submit" name="verify_2fa" class="btn btn-primary">
                                    <i class="fa fa-check me-2"></i>Verify & Enable 2FA
                                </button>
                            </form>
                        <?php else: ?>
                            <div class="alert alert-info">
                                <i class="fa fa-info-circle me-2"></i>Two-factor authentication adds an extra layer of security to your account. 
                                You'll need an authenticator app like Google Authenticator, Authy, or Microsoft Authenticator.
                            </div>
                            <form method="post">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <button type="submit" name="enable_2fa" class="btn btn-primary">
                                    <i class="fa fa-qrcode me-2"></i>Enable 2FA
                                </button>
                            </form>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once 'inc/footer.php'; ?>
