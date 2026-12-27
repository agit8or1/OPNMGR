<?php
/**
 * Customer portal: the signed-in account (msp.tenant_logins). Change the password; turn two-factor sign-in on or
 * off. Only the signed-in account is changed (inc/portal/account.php). When an administrator requires two-factor
 * sign-in for customer accounts, an account without it is sent here (requireLogin()) and nothing else opens until it
 * enrols.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/shell.php';
require_once __DIR__ . '/../inc/portal/account.php';

$account = customer_portal_require();
$user = getUserById((int)$_SESSION['user_id']);

$result = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $result = !csrf_verify((string)($_POST['csrf'] ?? ''))
        ? ['ok' => false, 'message' => 'Your session expired. Please try again.']
        : portal_account_handle($user, $_POST);
    $user = getUserById((int)$_SESSION['user_id']);
}
$enrolSecret = isset($result['enrol_secret']) ? (string)($_SESSION['portal_temp_2fa_secret'] ?? '') : null;
$hasTotp = !empty($user['totp_secret']);
$csrf = csrf_token();

portal_start('Account', 'portal/account.php', $account);
?>
<?php if (isset($_GET['required']) && !$hasTotp): ?>
  <div class="alert alert-warning" role="alert">Your service provider requires two-factor sign-in. Turn it on below to continue.</div>
<?php endif; ?>
<?php if ($result !== null): ?>
  <div class="alert alert-<?= $result['ok'] ? 'success' : 'danger' ?>" role="status"><?= htmlspecialchars((string)$result['message'], ENT_QUOTES, 'UTF-8') ?></div>
<?php endif; ?>

<div class="row g-3">
  <div class="col-lg-6"><div class="card h-100"><div class="card-header"><h2 class="h6 mb-0">Account</h2></div><div class="card-body">
    <dl class="portal-dl mb-4">
      <dt>User name</dt><dd><?= portal_e($user['username']) ?></dd>
      <dt>Customer</dt><dd><?= portal_e($account['customer_name']) ?></dd>
      <dt>Last sign-in</dt><dd><?= portal_e(portal_when($user['last_login'] ?? null)) ?></dd>
    </dl>
    <h3 class="h6">Change password</h3>
    <form method="post" class="portal-narrow" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= portal_e($csrf) ?>">
      <input type="hidden" name="action" value="change_password">
      <div class="mb-2"><label for="current_password" class="form-label">Current password</label>
        <input type="password" class="form-control" id="current_password" name="current_password" required autocomplete="current-password"></div>
      <div class="mb-2"><label for="new_password" class="form-label">New password (at least <?= PORTAL_PASSWORD_MIN ?> characters)</label>
        <input type="password" class="form-control" id="new_password" name="new_password" required minlength="<?= PORTAL_PASSWORD_MIN ?>" autocomplete="new-password"></div>
      <div class="mb-3"><label for="confirm_password" class="form-label">Confirm new password</label>
        <input type="password" class="form-control" id="confirm_password" name="confirm_password" required minlength="<?= PORTAL_PASSWORD_MIN ?>" autocomplete="new-password"></div>
      <button type="submit" class="btn btn-primary btn-sm">Change password</button>
    </form>
  </div></div></div>

  <div class="col-lg-6"><div class="card h-100"><div class="card-header"><h2 class="h6 mb-0">Two-factor sign-in</h2></div><div class="card-body">
  <?php if ($hasTotp): ?>
    <p><span class="status-badge tone-success">On</span> A code from your authenticator app is needed at every sign-in.</p>
    <?php if (!customer_logins_require_mfa()): ?>
    <form method="post" class="portal-narrow">
      <input type="hidden" name="csrf" value="<?= portal_e($csrf) ?>">
      <input type="hidden" name="action" value="totp_disable">
      <div class="mb-2"><label for="disable_code" class="form-label">Current code</label>
        <input type="text" class="form-control" id="disable_code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code"></div>
      <button type="submit" class="btn btn-outline-danger btn-sm">Turn off</button>
    </form>
    <?php endif; ?>
  <?php elseif ($enrolSecret !== null): ?>
    <div class="text-center mb-3"><?= render2FAQrSvg(generateQRCodeUrl($enrolSecret, (string)$user['username'])) ?></div>
    <p class="mb-1">Or enter this key manually:</p>
    <p><code><?= htmlspecialchars(chunk_split(totpSecretForApp($enrolSecret), 4, ' '), ENT_QUOTES, 'UTF-8') ?></code></p>
    <form method="post" class="portal-narrow">
      <input type="hidden" name="csrf" value="<?= portal_e($csrf) ?>">
      <input type="hidden" name="action" value="totp_verify">
      <div class="mb-2"><label for="verify_code" class="form-label">Code from your app</label>
        <input type="text" class="form-control" id="verify_code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code"></div>
      <button type="submit" class="btn btn-primary btn-sm">Turn on</button>
    </form>
  <?php else: ?>
    <p><span class="status-badge tone-neutral">Off</span> Add a code from an authenticator app to every sign-in.</p>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= portal_e($csrf) ?>">
      <input type="hidden" name="action" value="totp_start">
      <button type="submit" class="btn btn-primary btn-sm">Set up two-factor sign-in</button>
    </form>
  <?php endif; ?>
  </div></div></div>
</div>
<?php portal_end();
