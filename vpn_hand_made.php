<?php
/**
 * Edit a WireGuard peer that was made by hand on the firewall (VPN Manager), opened from the firewall's VPN tab.
 *
 *   GET   ?firewall_id=N&uuid=U   the form, filled from the newest backup
 *   POST  action=edit             plan the edit: a revision of the firewall's hand-made template and a deployment
 *
 * Editable: enabled, name, allowed IPs, endpoint address and port, keepalive. The keys are never read, shown or
 * changed. Nothing reaches the firewall until the deployment is approved and applied on the policy deployment page.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/hand_made.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
$uuid = (string)($_POST['uuid'] ?? $_GET['uuid'] ?? '');
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$errors = [];
$depId = 0;
$values = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors = ['Invalid CSRF token. Reload the page and try again.'];
    } elseif ((string)($_POST['action'] ?? '') !== 'edit') {
        $errors = ['Unknown action'];
    } else {
        $r = vpn_hm_edit($fw, $uuid, $_POST);
        $errors = $r['errors'];
        $depId = (int)$r['deployment_id'];
    }
    $values = vpn_hm_input($_POST);
}
$peer = vpn_hm_peer($fw, $uuid);
if (!$peer && !$depId) {
    $errors[] = 'This WireGuard peer is not a hand-made peer in the newest backup of this firewall.';
}
$v = $values ?? ($peer ? ['enabled' => $peer['enabled'], 'name' => $peer['name'], 'tunneladdress' => $peer['tunneladdress'],
                          'serveraddress' => $peer['serveraddress'], 'serverport' => $peer['serverport'],
                          'keepalive' => (int)$peer['keepalive']] : null);
header('Cache-Control: no-store, max-age=0');
$page_title = 'Edit WireGuard peer';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Edit WireGuard peer <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>
<?php if ($errors): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($errors as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The edit is planned as deployment #<?= $depId ?>. Nothing reaches the firewall until an administrator approves and applies it, with a fresh
    backup and automatic rollback.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php elseif ($peer && $v): ?>
<p class="text-muted content-narrow">This peer was set up by hand on the firewall. OPNManager changes only the fields below, on this peer only; its keys and the
  instance it belongs to stay as they are<?= $peer['instances'] ? ' (' . $h(implode(', ', $peer['instances'])) . ')' : '' ?>. The edit is planned against the newest
  backup and applied only after approval.</p>
<form method="post" action="/vpn_hand_made.php" class="card card-body vstack gap-3 content-narrow" aria-label="Edit WireGuard peer">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
  <input type="hidden" name="uuid" value="<?= $h($uuid) ?>"><input type="hidden" name="action" value="edit">
  <div class="form-check form-switch"><input class="form-check-input" type="checkbox" role="switch" id="hm-enabled" name="enabled" value="1" <?= $v['enabled'] ? 'checked' : '' ?>>
    <label class="form-check-label" for="hm-enabled">Enabled</label></div>
  <div><label class="form-label" for="hm-name">Name</label>
    <input class="form-control" id="hm-name" name="name" value="<?= $h($v['name']) ?>" maxlength="64" required></div>
  <div><label class="form-label" for="hm-nets">Allowed IPs</label>
    <input class="form-control font-monospace" id="hm-nets" name="tunneladdress" value="<?= $h(implode(', ', $v['tunneladdress'])) ?>" required>
    <div class="form-text">Addresses and networks routed to this peer, separated by commas. A network you add may not overlap this firewall's networks or
      another peer's, and may not be a default route.</div></div>
  <div class="row g-3">
    <div class="col-md-8"><label class="form-label" for="hm-host">Endpoint address</label>
      <input class="form-control" id="hm-host" name="serveraddress" value="<?= $h($v['serveraddress']) ?>" placeholder="optional, e.g. vpn.example.com"></div>
    <div class="col-md-4"><label class="form-label" for="hm-port">Endpoint port</label>
      <input class="form-control" id="hm-port" name="serverport" type="number" min="1" max="65535" value="<?= $h($v['serverport']) ?>"></div>
  </div>
  <div class="col-md-4"><label class="form-label" for="hm-ka">Keepalive (seconds)</label>
    <input class="form-control" id="hm-ka" name="keepalive" type="number" min="0" max="86400" value="<?= $v['keepalive'] > 0 ? (int)$v['keepalive'] : '' ?>">
    <div class="form-text">Empty or 0: off.</div></div>
  <div class="d-flex gap-2 align-items-center"><button class="btn btn-primary"><i class="fas fa-pen" aria-hidden="true"></i>Plan the edit</button>
    <a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn">Cancel</a></div>
</form>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
