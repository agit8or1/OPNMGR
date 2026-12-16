<?php
/**
 * OpenVPN remote access actions (VPN Manager, 3.101.0), posted from the VPN tab of a firewall's page.
 *
 *   create          set up the server and its certificates     add_client      add a client (profile shown once)
 *   reissue_client  new certificate (profile shown once)        revoke_client   block a client
 *   remove          remove OpenVPN remote access from the firewall
 *
 * Every action publishes a revision of the firewall's OpenVPN template and plans a deployment; nothing reaches the
 * firewall until it is approved and applied. A profile (with the client's private key) exists only in this response:
 * it is not stored, logged or put in the session, and the response is marked no-store.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/openvpn_remote_access.php';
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
$config = '';
$clientName = '';
$title = 'OpenVPN remote access';
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result = ['ok' => false, 'errors' => ['Invalid CSRF token. Reload the ' . ($fromWizard ? 'VPN client setup' : 'firewall') . ' page and try again.'], 'deployment_id' => 0];
} else {
    $action = (string)($_POST['action'] ?? '');
    $srv = vpn_ovpn_server($fid);
    if ($action !== 'create' && !$srv) {
        $result['errors'] = ['OpenVPN remote access is not set up on this firewall'];
    } else {
        switch ($action) {
            case 'create':
                $title = 'Set up OpenVPN remote access';
                $result = vpn_ovpn_create_server($fw, $_POST);
                break;
            case 'add_client':
                $title = 'New OpenVPN client';
                $clientName = trim((string)($_POST['name'] ?? ''));
                $result = vpn_ovpn_add_client($srv, $clientName, (string)($_POST['owner'] ?? ''), (string)($_POST['expires'] ?? ''));
                $config = $result['config'] ?? '';
                break;
            case 'reissue_client':
                $title = 'New certificate for a client';
                $q = db()->prepare('SELECT name FROM vpn_ovpn_clients WHERE id = ?');
                $q->execute([(int)($_POST['client_id'] ?? 0)]);
                $clientName = (string)$q->fetchColumn();
                $result = vpn_ovpn_reissue_client($srv, (int)($_POST['client_id'] ?? 0));
                $config = $result['config'] ?? '';
                break;
            case 'revoke_client':
                $title = 'Revoke a client';
                $result = vpn_ovpn_revoke_client($srv, (int)($_POST['client_id'] ?? 0));
                break;
            case 'remove':
                $title = 'Remove OpenVPN remote access';
                $result = vpn_ovpn_remove_server($srv);
                break;
        }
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
  <div class="page-actions"><?php if ($fromWizard): ?><a class="btn btn-secondary" href="/vpn_clients.php?firewall_id=<?= $fid ?>&amp;type=openvpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to VPN client setup</a><?php endif; ?><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>

<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId || $config !== '' ? 'warning' : 'danger' ?>" role="alert">
    <?= $depId || $config !== '' ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul>
  </div>
<?php endif; ?>

<?php if ($config !== ''): ?>
<div class="card mb-3">
  <div class="card-header"><h2 class="section-title mb-0">Profile for <?= $h($clientName) ?></h2></div>
  <div class="card-body">
    <div class="alert alert-warning" role="alert"><strong>Save it now.</strong> This profile contains the client's private key. OPNManager does not keep it and
      cannot show it again; if it is lost, issue a new certificate. Hand it over directly or through a secure channel, never by email.</div>
    <label class="form-label" for="ov-config">Profile (.ovpn) for OpenVPN Connect or the OpenVPN client</label>
    <textarea class="form-control font-monospace small" id="ov-config" rows="10" readonly spellcheck="false"><?= $h($config) ?></textarea>
    <div class="d-flex gap-2 mt-2">
      <button type="button" class="btn btn-primary" id="ov-download"><i class="fas fa-download" aria-hidden="true"></i>Download .ovpn</button>
      <button type="button" class="btn btn-secondary" id="ov-copy"><i class="fas fa-copy" aria-hidden="true"></i>Copy</button>
    </div>
    <hr>
    <?= vpn_client_apps_html('openvpn') ?>
  </div>
</div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  var text = document.getElementById('ov-config').value;
  var file = <?= json_encode(preg_replace('/[^A-Za-z0-9._-]+/', '-', $clientName ?: 'client') . '.ovpn') ?>;
  document.getElementById('ov-download').addEventListener('click', function () {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/x-openvpn-profile' }));
    a.download = file;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  });
  document.getElementById('ov-copy').addEventListener('click', function () { navigator.clipboard && navigator.clipboard.writeText(text); });
})();
</script>
<?php endif; ?>

<?php if ($depId): ?>
<div class="card">
  <div class="card-body">
    <h2 class="section-title">Next: approve and apply</h2>
    <p class="mb-2">The change is planned as deployment #<?= $depId ?> for this firewall. Nothing reaches the firewall until an administrator approves and
      applies it, with a fresh backup and automatic rollback if the firewall does not come back.</p>
    <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
  </div>
</div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
