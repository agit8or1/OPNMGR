<?php
/**
 * WireGuard site-to-site actions (VPN Manager, 3.96.0), posted from the VPN tab of either firewall.
 *
 *   create   connect this firewall (side A) with another (side B)       remove   remove a link from both firewalls
 *
 * Each action publishes a revision of the link's template and plans one coordinated deployment to both firewalls;
 * nothing reaches either firewall until it is approved and applied on the policy deployment page. The user needs
 * vpn.configure and customer scope over BOTH firewalls.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/site_to_site.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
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
$title = 'Site-to-site link';
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result['errors'] = ['Invalid CSRF token. Reload the firewall page and try again.'];
} else {
    switch ((string)($_POST['action'] ?? '')) {
        case 'create':
            $title = 'Connect two locations';
            $peerId = (int)($_POST['peer_id'] ?? 0);
            $peer = $peerId && scope_can_firewall($peerId) ? platform_firewall($peerId) : null;
            $result = $peer ? vpn_s2s_create($fw, $peer, $_POST) : ['ok' => false, 'errors' => ['The other firewall was not found'], 'deployment_id' => 0];
            break;
        case 'remove':
            $title = 'Remove a site-to-site link';
            $link = vpn_s2s_link((int)($_POST['link_id'] ?? 0));
            $ok = $link && $link['status'] === 'active' && in_array($fid, [(int)$link['a_firewall_id'], (int)$link['b_firewall_id']], true)
                  && scope_can_firewall((int)$link['a_firewall_id']) && scope_can_firewall((int)$link['b_firewall_id']);
            $result = $ok ? vpn_s2s_remove($link) : ['ok' => false, 'errors' => ['Link not found'], 'deployment_id' => 0];
            break;
    }
}
$page_title = $title;
include __DIR__ . '/inc/header.php';
$depId = (int)($result['deployment_id'] ?? 0);
?>
<div class="page-header">
  <h1><?= $h($title) ?> <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>
<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The change is planned as deployment #<?= $depId ?> for <strong>both</strong> firewalls, all or nothing: both apply together,
    both are checked, and both are confirmed only once each reports a handshake with the other. If either side fails, or the tunnel does
    not come up before the recovery deadline, both are rolled back.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
