<?php
/**
 * Edit an IPsec tunnel or OpenVPN instance that was made by hand on the firewall (VPN Manager), opened from the
 * firewall's VPN tab. Roadmap vpn.hand_made_other; WireGuard peers are edited on vpn_hand_made.php.
 *
 *   GET   ?firewall_id=N&ref=R   the form, filled from the newest backup
 *   POST  action=preview         validate and show the changes, before and after; nothing is saved
 *   POST  action=edit            plan the edit: a revision of the firewall's hand-made template and a deployment
 *
 * A new IPsec pre-shared key is never shown again, not even after a failed or previewed submit. Nothing reaches the
 * firewall until the deployment is approved and applied on the policy deployment page.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/hand_made_other.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
$ref = (string)($_POST['ref'] ?? $_GET['ref'] ?? '');
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$errors = [];
$warnings = [];
$changes = [];
$depId = 0;
$values = null;
$pskEntered = false;
$action = (string)($_POST['action'] ?? '');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $pskEntered = (string)($_POST['new_psk'] ?? '') !== '';
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors = ['Invalid CSRF token. Reload the page and try again.'];
    } elseif (!in_array($action, ['preview', 'edit'], true)) {
        $errors = ['Unknown action'];
    } else {
        $val = vpn_hmo_validate($fw, $ref, $_POST);
        $warnings = $val['warnings'];
        $changes = $val['changes'];
        if ($action === 'edit' && $val['ok']) {
            $r = vpn_hmo_edit($fw, $ref, $_POST);
            $errors = $r['errors'];
            $depId = (int)$r['deployment_id'];
        } else {
            $errors = $val['errors'];
        }
    }
}
$t = vpn_hmo_tunnel($fw, $ref);
if (!$t && !$depId) {
    $errors[] = 'This tunnel is not a hand-made IPsec tunnel or OpenVPN instance in the newest backup of this firewall.';
}
// The form's values; only rendered when the tunnel was found ($t), which fills them below.
$v = ['enabled' => false, 'description' => '', 'remote_host' => '', 'remote_port' => '', 'tunnel_network' => '', 'remote_networks' => [], 'children' => []];
if ($t) {
    $values = $_SERVER['REQUEST_METHOD'] === 'POST' ? vpn_hmo_input($t, $_POST) : null;
    $v = $values ?? ['enabled' => $t['enabled'], 'description' => $t['name'], 'remote_host' => $t['remote_host'], 'remote_port' => $t['remote_port'] ?? '',
                     'tunnel_network' => $t['tunnel_network'] ?? '', 'remote_networks' => $t['remote_networks'] ?? [], 'children' => []];
    if ($t['protocol'] === 'ipsec') {
        foreach ($t['children'] as $k) {
            foreach (['local', 'remote'] as $side) {
                if (!isset($v['children'][$k['ref']][$side])) { $v['children'][$k['ref']][$side] = $k[$side]; }
            }
        }
    }
}
$kindLabel = $t ? ($t['protocol'] === 'ipsec' ? 'IPsec tunnel' : 'OpenVPN ' . $t['role']) : 'tunnel';
header('Cache-Control: no-store, max-age=0');
$page_title = 'Edit ' . $kindLabel;
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Edit <?= $h($kindLabel) ?> <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a></div>
</div>
<?php if ($errors): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($errors as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($warnings): ?>
  <div class="alert alert-warning" role="status"><ul class="mb-0"><?php foreach ($warnings as $w): ?><li><?= $h($w) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($changes && !$errors): ?>
<div class="card mb-3"><div class="card-body">
  <h2 class="section-title"><?= $depId ? 'Planned changes' : 'Preview: what would change' ?></h2>
  <div class="table-responsive" role="region" aria-label="Changes before and after" tabindex="0">
    <table class="table table-sm mb-0"><thead><tr><th scope="col">Object</th><th scope="col">Field</th><th scope="col">Before</th><th scope="col">After</th></tr></thead><tbody>
    <?php foreach ($changes as $ch): foreach ($ch['fields'] as $f => [$from, $to]): ?>
      <tr><td class="small"><?= $h(str_replace('_', ' ', $ch['kind'])) ?> <span class="text-muted"><?= $h($ch['identity']) ?></span></td><td><code><?= $h($f) ?></code></td>
        <td class="small font-monospace text-danger"><?= $h($from ?? '-') ?></td><td class="small font-monospace text-success"><?= $h($to ?? '-') ?></td></tr>
    <?php endforeach; endforeach; ?>
    </tbody></table>
  </div>
  <?php if (!$depId && $pskEntered): ?><p class="small text-muted mt-2 mb-0">The new pre-shared key is not sent back to this page: enter it again to plan the edit.</p><?php endif; ?>
</div></div>
<?php endif; ?>
<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The edit is planned as deployment #<?= $depId ?>. Nothing reaches the firewall until an administrator approves and applies it, with a fresh
    backup and automatic rollback.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php elseif ($t): ?>
<p class="text-muted content-narrow">This <?= $h($kindLabel) ?> was set up by hand on the firewall<?= $t['layout'] === 'legacy' ? ' (legacy configuration section)' : '' ?>. OPNManager changes
  only the fields below, on this <?= $t['protocol'] === 'ipsec' ? 'tunnel' : 'instance' ?> only; identities, authentication, certificates, keys and ports stay as they are.
  The edit is planned against the newest backup and applied only after approval.</p>
<form method="post" action="/vpn_hand_made_tunnel.php" class="card card-body vstack gap-3 content-narrow" aria-label="Edit <?= $h($kindLabel) ?>" autocomplete="off">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
  <input type="hidden" name="ref" value="<?= $h($ref) ?>">
  <div class="form-check form-switch"><input class="form-check-input" type="checkbox" role="switch" id="hmo-enabled" name="enabled" value="1" <?= $v['enabled'] ? 'checked' : '' ?>>
    <label class="form-check-label" for="hmo-enabled">Enabled</label></div>
  <div><label class="form-label" for="hmo-desc">Description</label>
    <input class="form-control" id="hmo-desc" name="description" value="<?= $h($v['description']) ?>" maxlength="255"></div>
<?php if ($t['protocol'] === 'ipsec'): ?>
  <div><label class="form-label" for="hmo-host">Remote gateway</label>
    <input class="form-control" id="hmo-host" name="remote_host" value="<?= $h($v['remote_host']) ?>" <?= $t['remote_editable'] ? '' : 'readonly' ?>>
    <div class="form-text">IP address or host name of the other side. Identity: <?= $h($t['remote_id'] !== '' ? $t['remote_id'] : '-') ?> (not changed here).</div></div>
  <?php foreach ($t['children'] as $i => $k): $cv = $v['children'][$k['ref']] ?? []; ?>
  <fieldset class="border rounded p-3"><legend class="fs-6 w-auto px-1"><?= $h($k['name'] !== '' ? $k['name'] : 'Child ' . ($i + 1)) ?> <span class="text-muted small"><?= $h($k['mode']) ?></span></legend>
    <div class="row g-3">
      <?php foreach (['local' => 'Local networks', 'remote' => 'Remote networks'] as $side => $lbl): $ed = $k[$side] !== null && $k['editable']; ?>
      <div class="col-md-6"><label class="form-label" for="hmo-<?= $side ?>-<?= $i ?>"><?= $lbl ?></label>
        <?php if ($ed): ?>
        <input class="form-control font-monospace" id="hmo-<?= $side ?>-<?= $i ?>" name="child_<?= $side ?>[<?= $h($k['ref']) ?>]" value="<?= $h(implode(', ', (array)($cv[$side] ?? []))) ?>">
        <?php else: ?>
        <input class="form-control" id="hmo-<?= $side ?>-<?= $i ?>" value="<?= $h($k[$side . '_label'] ?: implode(', ', (array)$k[$side])) ?>" readonly>
        <?php endif; ?></div>
      <?php endforeach; ?>
    </div></fieldset>
  <?php endforeach; ?>
  <?php if ($t['psk']['rotatable']): ?>
  <div class="row g-3">
    <div class="col-md-6"><label class="form-label" for="hmo-psk">New pre-shared key</label>
      <input class="form-control" type="password" id="hmo-psk" name="new_psk" value="" autocomplete="new-password" minlength="20" maxlength="128"></div>
    <div class="col-md-6"><label class="form-label" for="hmo-psk2">New pre-shared key, again</label>
      <input class="form-control" type="password" id="hmo-psk2" name="new_psk_confirm" value="" autocomplete="new-password" maxlength="128"></div>
    <div class="col-12 form-text mt-1">Optional. Leave empty to keep the current key. 20 to 128 characters; enter the same key on the other side. It is stored
      encrypted and never shown again.</div>
  </div>
  <?php else: ?>
  <p class="small text-muted mb-0">The pre-shared key cannot be replaced here: <?= $h($t['psk']['reason']) ?>.</p>
  <?php endif; ?>
<?php else: ?>
  <?php if ($t['remote_editable']): ?>
  <div class="row g-3">
    <div class="col-md-8"><label class="form-label" for="hmo-host">Remote host</label>
      <input class="form-control" id="hmo-host" name="remote_host" value="<?= $h($v['remote_host']) ?>" required></div>
    <div class="col-md-4"><label class="form-label" for="hmo-port">Remote port</label>
      <input class="form-control" id="hmo-port" name="remote_port" type="number" min="1" max="65535" value="<?= $h($v['remote_port']) ?>"></div>
  </div>
  <?php else: ?>
  <input type="hidden" name="remote_host" value="<?= $h($t['remote_host']) ?>"><input type="hidden" name="remote_port" value="<?= $h($t['remote_port']) ?>">
  <p class="small text-muted mb-0"><?= $t['role'] === 'server' ? 'Listens on ' . $h($t['proto'] . '/' . $t['port']) . ' (not changed here).' : 'Remote: ' . $h($t['remote_host']) . ' (several servers; not changed here).' ?></p>
  <?php endif; ?>
  <?php if ($t['tunnel_editable']): ?>
  <div><label class="form-label" for="hmo-tn">Tunnel network</label>
    <input class="form-control font-monospace" id="hmo-tn" name="tunnel_network" value="<?= $h($v['tunnel_network']) ?>">
    <div class="form-text">IPv4, /16 to /30. It may not overlap this firewall's networks or another OpenVPN tunnel network.</div></div>
  <?php else: ?>
  <input type="hidden" name="tunnel_network" value="<?= $h($t['tunnel_network']) ?>">
  <?php endif; ?>
  <div><label class="form-label" for="hmo-rn">Remote networks</label>
    <input class="form-control font-monospace" id="hmo-rn" name="remote_networks" value="<?= $h(implode(', ', (array)$v['remote_networks'])) ?>">
    <div class="form-text">Networks routed through this <?= $h($t['role']) ?>, separated by commas.</div></div>
<?php endif; ?>
  <div class="form-text">A network you add may not overlap this firewall's networks or a network another tunnel already routes, may not contain the manager's
    address, and may not be a default route.</div>
  <div class="d-flex gap-2 align-items-center flex-wrap">
    <button class="btn btn-secondary" name="action" value="preview"><i class="fas fa-eye" aria-hidden="true"></i>Preview the changes</button>
    <button class="btn btn-primary" name="action" value="edit"><i class="fas fa-pen" aria-hidden="true"></i>Plan the edit</button>
    <a class="btn btn-secondary" href="/firewall_details.php?id=<?= $fid ?>#vpn">Cancel</a></div>
</form>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
