<?php
/**
 * Add a user to an OpenVPN or IPsec remote-access server that was made by hand on the firewall (VPN Manager, 3.127.0).
 * Posted by the VPN client setup wizard (vpn_clients.php).
 *
 *   POST  action=add_user  firewall_id, kind (openvpn|ipsec), server (reference), username, endpoint
 *
 * Publishes a revision of the firewall's hand-made template with one openvpn_user_add or ipsec_eap_user_add component
 * and plans a deployment; nothing reaches the firewall until it is approved and applied. The password, the OpenVPN
 * profile (with the client's private key) and the client settings exist only in this response: not stored in clear,
 * logged or put in the session; the response is marked no-store.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/hand_made_users.php';
require_once __DIR__ . '/inc/vpn/client_apps.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /vpn_clients.php' . ($fid ? '?firewall_id=' . $fid : ''));
    exit;
}
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$kind = (string)($_POST['kind'] ?? '') === 'ipsec' ? 'ipsec' : 'openvpn';
$server = (string)($_POST['server'] ?? '');
$result = ['ok' => false, 'errors' => ['Unknown action'], 'deployment_id' => 0, 'username' => '', 'password' => '', 'profile' => '', 'settings' => [], 'ca_pem' => ''];
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result['errors'] = ['Invalid CSRF token. Reload the VPN client setup page and try again.'];
} elseif ((string)($_POST['action'] ?? '') === 'add_user') {
    $result = vpn_hmu_add_user($fw, $kind, $server, $_POST);
}
$depId = (int)$result['deployment_id'];
$label = $kind === 'ipsec' ? 'IPsec' : 'OpenVPN';
$back = '/vpn_clients.php?' . http_build_query(['firewall_id' => $fid, 'type' => ($kind === 'ipsec' ? 'ipsec:' : 'ovpn:') . $server]);
$file = preg_replace('/[^A-Za-z0-9._-]+/', '-', $result['username'] ?: 'user');

header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
$page_title = "New {$label} user";
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>New <?= $h($label) ?> user <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="<?= $h($back) ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to VPN client setup</a><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>

<?php if ($result['errors']): ?>
  <div class="alert alert-danger" role="alert">Nothing was changed:
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul>
  </div>
<?php endif; ?>

<?php if ($result['ok']): ?>
<div class="card mb-3">
  <div class="card-header"><h2 class="section-title mb-0"><?= $h($result['username']) ?></h2></div>
  <div class="card-body">
    <div class="alert alert-warning" role="alert"><strong>Save it now.</strong> OPNManager shows
      <?= $result['profile'] !== '' ? 'this profile (it contains the client\'s private key)' : 'this password' ?> once and cannot show it again;
      if it is lost, remove the user on the firewall and add it again.</div>
    <?php if ($result['password'] !== ''): ?>
    <dl class="row mb-3" id="hmu-credentials">
      <dt class="col-sm-4">User name</dt><dd class="col-sm-8 font-monospace"><?= $h($result['username']) ?></dd>
      <dt class="col-sm-4">Password</dt><dd class="col-sm-8 font-monospace" id="hmu-password"><?= $h($result['password']) ?></dd>
    </dl>
    <?php endif; ?>
    <?php if ($result['settings']): ?>
    <h3 class="h6">Client settings</h3>
    <dl class="row mb-3"><?php foreach ($result['settings'] as $k => $v): ?><dt class="col-sm-4"><?= $h($k) ?></dt><dd class="col-sm-8 font-monospace"><?= $h($v) ?></dd><?php endforeach; ?></dl>
    <?php endif; ?>
    <?php if ($result['ca_pem'] !== ''): ?>
    <label class="form-label" for="hmu-ca">CA certificate (public)</label>
    <textarea class="form-control font-monospace small" id="hmu-ca" rows="6" readonly spellcheck="false"><?= $h($result['ca_pem']) ?></textarea>
    <button type="button" class="btn btn-secondary mt-2" id="hmu-ca-download"><i class="fas fa-download" aria-hidden="true"></i>Download CA certificate</button>
    <?php endif; ?>
    <?php if ($result['profile'] !== ''): ?>
    <label class="form-label" for="hmu-profile">OpenVPN profile</label>
    <textarea class="form-control font-monospace small" id="hmu-profile" rows="12" readonly spellcheck="false"><?= $h($result['profile']) ?></textarea>
    <button type="button" class="btn btn-primary mt-2" id="hmu-download"><i class="fas fa-download" aria-hidden="true"></i>Download .ovpn</button>
    <?php endif; ?>
    <hr>
    <?= vpn_client_apps_html($kind) ?>
  </div>
</div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  function save(id, button, name, type) {
    var b = document.getElementById(button);
    if (!b) { return; }
    b.addEventListener('click', function () {
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([document.getElementById(id).value], { type: type }));
      a.download = name;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
  }
  save('hmu-profile', 'hmu-download', <?= json_encode($file . '.ovpn') ?>, 'application/x-openvpn-profile');
  save('hmu-ca', 'hmu-ca-download', 'ca.crt', 'application/x-x509-ca-cert');
})();
</script>
<div class="card">
  <div class="card-body">
    <h2 class="section-title">Next: approve and apply</h2>
    <p class="mb-2">The user is planned as deployment #<?= $depId ?> for this firewall. Nothing reaches the firewall until an administrator approves and
      applies it, with a fresh backup and automatic rollback if the firewall does not come back. The user can connect once it is applied.</p>
    <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
  </div>
</div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
