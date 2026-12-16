<?php
/**
 * WireGuard remote access actions (VPN Manager, 3.95.0), posted from the VPN tab of a firewall's page.
 *
 *   create          set up the server               add_client     add a client (configuration shown once)
 *   rotate_client   new keys (shown once)            revoke_client  remove a client
 *   remove          remove remote access from the firewall
 *
 * Every action publishes a revision of the firewall's remote-access template and plans a deployment; nothing is
 * written to the firewall until the deployment is approved and applied on the policy deployment page.
 *
 * A client's configuration (with its private key) exists only in this response: it is not stored, logged or put in
 * the session, and the response is marked no-store.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/remote_access.php';
require_once __DIR__ . '/inc/vpn/client_apps.php';
require_once __DIR__ . '/vendor/autoload.php';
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
$title = 'Remote access';
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result = ['ok' => false, 'errors' => ['Invalid CSRF token. Reload the ' . ($fromWizard ? 'VPN client setup' : 'firewall') . ' page and try again.'], 'deployment_id' => 0];
} else {
    $action = (string)($_POST['action'] ?? '');
    $srv = vpn_ra_server($fid);
    if ($action !== 'create' && !$srv) {
        $result['errors'] = ['Remote access is not set up on this firewall'];
    } else {
        switch ($action) {
            case 'create':
                $title = 'Set up remote access';
                $result = vpn_ra_create_server($fw, $_POST);
                break;
            case 'add_client':
                $title = 'New client';
                $clientName = trim((string)($_POST['name'] ?? ''));
                $result = vpn_ra_add_client($srv, $clientName, (string)($_POST['owner'] ?? ''));
                $config = $result['config'] ?? '';
                break;
            case 'rotate_client':
                $title = 'New keys for a client';
                $result = vpn_ra_rotate_client($srv, (int)($_POST['client_id'] ?? 0));
                $config = $result['config'] ?? '';
                $q = db()->prepare('SELECT name FROM vpn_wg_peers WHERE id = ?');
                $q->execute([(int)($_POST['client_id'] ?? 0)]);
                $clientName = (string)$q->fetchColumn();
                break;
            case 'revoke_client':
                $title = 'Revoke a client';
                $result = vpn_ra_revoke_client($srv, (int)($_POST['client_id'] ?? 0));
                break;
            case 'remove':
                $title = 'Remove remote access';
                $result = vpn_ra_remove_server($srv);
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
  <div class="page-actions"><?php if ($fromWizard): ?><a class="btn btn-secondary" href="/vpn_clients.php?firewall_id=<?= $fid ?>&amp;type=wireguard"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to VPN client setup</a><?php endif; ?><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>

<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert">
    <?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul>
  </div>
<?php endif; ?>

<?php if ($config !== ''): ?>
<div class="card mb-3">
  <div class="card-header"><h2 class="section-title mb-0">Configuration for <?= $h($clientName) ?></h2></div>
  <div class="card-body">
    <div class="alert alert-warning" role="alert"><strong>Save it now.</strong> This configuration contains the client's private key.
      OPNManager does not keep it and cannot show it again; if it is lost, rotate the client's keys.</div>
    <div class="row g-3 align-items-start">
      <div class="col-md-auto"><?php
        try {
            $writer = new BaconQrCode\Writer(new BaconQrCode\Renderer\ImageRenderer(new BaconQrCode\Renderer\RendererStyle\RendererStyle(260, 1),
                                                                                   new BaconQrCode\Renderer\Image\SvgImageBackEnd()));
            echo '<div class="d-inline-block bg-white p-3 rounded" role="img" aria-label="QR code of the client configuration for the WireGuard app">'
               . preg_replace('/<\?xml[^>]*\?>\s*/', '', $writer->writeString($config)) . '</div>';
        } catch (Throwable $e) {
            echo '<div class="alert alert-secondary small">The QR code could not be drawn; use the file.</div>';
        }
      ?><div class="small text-muted mt-1">Scan with the WireGuard app (phones).</div></div>
      <div class="col">
        <label class="form-label" for="ra-config">Configuration file</label>
        <textarea class="form-control font-monospace small" id="ra-config" rows="12" readonly spellcheck="false"><?= $h($config) ?></textarea>
        <div class="d-flex gap-2 mt-2">
          <button type="button" class="btn btn-primary" id="ra-download"><i class="fas fa-download" aria-hidden="true"></i>Download .conf</button>
          <button type="button" class="btn btn-secondary" id="ra-copy"><i class="fas fa-copy" aria-hidden="true"></i>Copy</button>
        </div>
      </div>
    </div>
    <hr>
    <?= vpn_client_apps_html('wireguard') ?>
  </div>
</div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  var text = document.getElementById('ra-config').value;
  var file = <?= json_encode(preg_replace('/[^A-Za-z0-9._-]+/', '-', $clientName ?: 'client') . '.conf') ?>;
  document.getElementById('ra-download').addEventListener('click', function () {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    a.download = file;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  });
  document.getElementById('ra-copy').addEventListener('click', function () {
    navigator.clipboard && navigator.clipboard.writeText(text);
  });
})();
</script>
<?php endif; ?>

<?php if ($depId): ?>
<div class="card">
  <div class="card-body">
    <h2 class="section-title">Next: approve and apply</h2>
    <p class="mb-2">The change is planned as deployment #<?= $depId ?> for this firewall. Nothing reaches the firewall until an
      administrator approves and applies it, with a fresh backup and automatic rollback if the firewall does not come back.
      <?= $config !== '' ? 'The client can connect once it is applied.' : '' ?></p>
    <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
  </div>
</div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
