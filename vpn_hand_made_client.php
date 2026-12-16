<?php
/**
 * Add a client to a WireGuard instance that was made by hand on the firewall (VPN Manager, 3.127.0). Posted by the
 * VPN client setup wizard (vpn_clients.php).
 *
 *   POST  action=add_client  firewall_id, instance (uuid), name, address, endpoint, access (full|split), dns
 *
 * Publishes a revision of the firewall's hand-made template with one wireguard_peer_add component and plans a
 * deployment; nothing reaches the firewall until it is approved and applied. The client's configuration (with its
 * private key) exists only in this response: it is not stored, logged or put in the session, and the response is
 * marked no-store.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/hand_made.php';
require_once __DIR__ . '/inc/vpn/config_card.php';
require_once __DIR__ . '/vendor/autoload.php';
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
$instance = (string)($_POST['instance'] ?? '');
$result = ['ok' => false, 'errors' => ['Unknown action'], 'config' => '', 'address' => '', 'deployment_id' => 0];
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result['errors'] = ['Invalid CSRF token. Reload the VPN client setup page and try again.'];
} elseif ((string)($_POST['action'] ?? '') === 'add_client') {
    $result = vpn_hm_add_client($fw, $instance, $_POST);
}
$clientName = trim((string)($_POST['name'] ?? ''));
$config = (string)$result['config'];
$depId = (int)$result['deployment_id'];
$back = '/vpn_clients.php?' . http_build_query(['firewall_id' => $fid, 'type' => 'wg:' . $instance]);

header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
$page_title = 'New WireGuard client';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>New WireGuard client <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="<?= $h($back) ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to VPN client setup</a><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>

<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert">
    <?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul>
  </div>
<?php endif; ?>

<?php if ($config !== ''): ?>
<?= vpn_wg_config_card($config, $clientName, 'if it is lost, disable this peer on the firewall\'s VPN tab and add the client again') ?>
<?php endif; ?>

<?php if ($depId): ?>
<div class="card">
  <div class="card-body">
    <h2 class="section-title">Next: approve and apply</h2>
    <p class="mb-2">The client (<?= $h($result['address']) ?>) is planned as deployment #<?= $depId ?> for this firewall. Nothing reaches the firewall
      until an administrator approves and applies it, with a fresh backup and automatic rollback if the firewall does not come back. The client
      can connect once it is applied. It uses the instance's existing firewall rules and NAT, like its other peers.</p>
    <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
  </div>
</div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
