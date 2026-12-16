<?php
/**
 * IPsec link actions (VPN Manager, 3.102.0), posted from a firewall's VPN tab.
 *   create   plan a link to another managed firewall (peer_id) or to a device outside OPNManager (peer_id = 0)
 *   remove   remove a link
 * For an outside device the pre-shared key and the settings for that device are shown once in this response (not
 * stored in clear, not logged, not put in the session; the response is marked no-store).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/ipsec.php';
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
$result = ['ok' => false, 'errors' => ['Unknown action'], 'deployment_id' => 0, 'psk' => '', 'peer_settings' => []];
$title = 'IPsec link';
if (!csrf_verify($_POST['csrf'] ?? '')) {
    $result['errors'] = ['Invalid CSRF token. Reload the firewall page and try again.'];
} else {
    $action = (string)($_POST['action'] ?? '');
    if ($action === 'create') {
        $title = 'New IPsec link';
        $peerId = (int)($_POST['peer_id'] ?? 0);
        $peer = null;
        if ($peerId) {
            require_firewall_scope($peerId);
            $peer = platform_firewall($peerId);
        }
        $result = ($peerId && !$peer) ? $result + ['errors' => ['The other firewall was not found']] : vpn_ipsec_create($fw, $peer, $_POST) + $result;
    } elseif ($action === 'remove') {
        $title = 'Remove an IPsec link';
        $l = vpn_ipsec_link((int)($_POST['link_id'] ?? 0));
        if (!$l || $l['status'] !== 'active' || ((int)$l['a_firewall_id'] !== $fid && (int)$l['b_firewall_id'] !== $fid)) {
            $result['errors'] = ['Link not found'];
        } else {
            if ($l['b_firewall_id']) { require_firewall_scope((int)$l['b_firewall_id']); }
            $result = vpn_ipsec_remove($l) + $result;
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
  <div class="page-actions"><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>
<?php if ($result['errors']): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($result['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<?php if (($result['psk'] ?? '') !== ''): ?>
<section class="card mb-3" aria-labelledby="peer-title">
  <div class="card-header"><h2 class="section-title mb-0" id="peer-title">Settings for the other device</h2></div>
  <div class="card-body">
    <div class="alert alert-warning" role="alert"><strong>Copy these now.</strong> The pre-shared key is shown only once. Give it to the other device's administrator
      through a secure channel, never by email.</div>
    <dl class="row small mb-3">
      <?php foreach ($result['peer_settings'] as $k => $v): ?><dt class="col-sm-4"><?= $h($k) ?></dt><dd class="col-sm-8 font-monospace"><?= $h($v) ?></dd><?php endforeach; ?>
      <dt class="col-sm-4">Pre-shared key</dt><dd class="col-sm-8"><code id="ipsec-psk"><?= $h($result['psk']) ?></code>
        <button type="button" class="btn btn-sm btn-secondary ms-2" id="ipsec-copy"><i class="fas fa-copy" aria-hidden="true"></i>Copy</button></dd>
    </dl>
  </div>
</section>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">document.getElementById('ipsec-copy').addEventListener('click', function () { navigator.clipboard && navigator.clipboard.writeText(document.getElementById('ipsec-psk').textContent); });</script>
<?php endif; ?>

<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The change is planned as deployment #<?= $depId ?>. Nothing reaches a firewall until an administrator approves and applies it, with a fresh backup
    and automatic rollback.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
