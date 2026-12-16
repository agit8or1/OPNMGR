<?php
/**
 * IPsec remote access actions (VPN Manager), posted from the VPN tab of a firewall's page.
 *
 *   create        set up the connection, its certificates and pool    add_user      add a user (password shown once)
 *   remove_user   remove a user                                       remove        remove IPsec remote access
 *
 * Every action publishes a revision of the firewall's IPsec remote-access template and plans a deployment; nothing
 * reaches the firewall until it is approved and applied. A new password exists in clear only in this response: it is
 * stored encrypted, not logged, not put in the session, and the response is marked no-store.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/ipsec_remote_access.php';
require_once __DIR__ . '/inc/vpn/client_apps.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
// Posted by the VPN client setup wizard (vpn_clients.php): the result page also links back there.
$fromWizard = ($_POST['return'] ?? '') === 'wizard';
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /firewall_details.php?id=' . $fid . '#vpn');
    exit;
}
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}

$result = ['ok' => false, 'errors' => ['Unknown action'], 'deployment_id' => 0];
$password = '';
$username = '';
$settings = [];
$caCert = '';
$title = 'IPsec remote access';
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result['errors'] = ['Invalid CSRF token. Reload the ' . ($fromWizard ? 'VPN client setup' : 'firewall') . ' page and try again.'];
} else {
    $action = (string)($_POST['action'] ?? '');
    $srv = vpn_ipsec_ra_server($fid);
    if ($action !== 'create' && !$srv) {
        $result['errors'] = ['IPsec remote access is not set up on this firewall'];
    } elseif ($action === 'create') {
        $title = 'Set up IPsec remote access';
        $result = vpn_ipsec_ra_create($fw, $_POST) + $result;
    } elseif ($action === 'add_user') {
        $title = 'New IPsec remote access user';
        $username = trim((string)($_POST['username'] ?? ''));
        $result = vpn_ipsec_ra_add_user($srv, $username, (string)($_POST['owner'] ?? '')) + $result;
        $password = (string)($result['password'] ?? '');
        $settings = (array)($result['settings'] ?? []);
        $caCert = (string)$srv['ca_cert'];
    } elseif ($action === 'remove_user') {
        $title = 'Remove an IPsec remote access user';
        $result = vpn_ipsec_ra_remove_user($srv, (int)($_POST['user_id'] ?? 0)) + $result;
    } elseif ($action === 'remove') {
        $title = 'Remove IPsec remote access';
        $result = vpn_ipsec_ra_remove($srv) + $result;
    }
}

header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
$page_title = $title;
include __DIR__ . '/inc/header.php';
$depId = (int)($result['deployment_id'] ?? 0);
?>
<div class="page-header">
  <h1><?= $h($title) ?> <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><?php if ($fromWizard): ?><a class="btn btn-secondary" href="/vpn_clients.php?firewall_id=<?= $fid ?>&amp;type=ipsec"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to VPN client setup</a><?php endif; ?><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>
<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId || $password !== '' ? 'warning' : 'danger' ?>" role="alert"><?= $depId || $password !== '' ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<?php if ($password !== ''): ?>
<section class="card mb-3" aria-labelledby="ira-setup-title">
  <div class="card-header"><h2 class="section-title mb-0" id="ira-setup-title">Client setup for <?= $h($username) ?></h2></div>
  <div class="card-body">
    <div class="alert alert-warning" role="alert"><strong>Copy the password now.</strong> It is shown only once. Give it to the person through a secure
      channel, never by email. If it is lost, remove the user and add them again.</div>
    <dl class="row small mb-3">
      <?php foreach ($settings as $k => $v): ?><dt class="col-sm-4"><?= $h($k) ?></dt><dd class="col-sm-8 font-monospace"><?= $h($v) ?></dd><?php endforeach; ?>
      <dt class="col-sm-4">Password</dt><dd class="col-sm-8"><code id="ira-password"><?= $h($password) ?></code>
        <button type="button" class="btn btn-sm btn-secondary ms-2" id="ira-copy"><i class="fas fa-copy" aria-hidden="true"></i>Copy</button></dd>
    </dl>
    <label class="form-label" for="ira-ca">CA certificate (install as trusted on the device)</label>
    <textarea class="form-control font-monospace small" id="ira-ca" rows="4" readonly spellcheck="false"><?= $h($caCert) ?></textarea>
    <p class="small text-muted mt-2 mb-0">Windows: Settings &gt; VPN &gt; Add, type IKEv2, sign-in with user name and password; import the CA into
      "Trusted Root Certification Authorities" of the local computer. macOS and iOS: install the CA, then add an IKEv2 VPN with the server address as
      server and remote ID, user name authentication. Android: the strongSwan app, "IKEv2 EAP (Username/Password)".</p>
    <hr>
    <?= vpn_client_apps_html('ipsec') ?>
  </div>
</section>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">document.getElementById('ira-copy').addEventListener('click', function () { navigator.clipboard && navigator.clipboard.writeText(document.getElementById('ira-password').textContent); });</script>
<?php endif; ?>

<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The change is planned as deployment #<?= $depId ?> for this firewall. Nothing reaches the firewall until an administrator approves and
    applies it, with a fresh backup and automatic rollback if the firewall does not come back.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
