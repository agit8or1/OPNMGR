<?php
/**
 * VPN designer (3.100.0): choose a design (point to point, hub and spoke, full mesh, partial mesh, primary and backup
 * hubs) and the firewalls, preview every proposed link (diagram and an equivalent table) with its allocated settings,
 * conflicts and warnings, then create the links. Each link goes through the normal site-to-site service: the same
 * permissions, validation, plan, approval and all-or-nothing rollback as the wizard on a firewall's VPN tab.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/designer.php';
require_permission('vpn.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$can = can('vpn.configure');
$in = [
    'type' => (string)($_POST['type'] ?? $_GET['type'] ?? 'hub_spoke'),
    'nodes' => array_map('intval', (array)($_POST['nodes'] ?? [])),
    'hub' => (int)($_POST['hub'] ?? 0),
    'hub_backup' => (int)($_POST['hub_backup'] ?? 0),
    'pairs' => (array)($_POST['pairs'] ?? []),
];
$preview = null;
$created = null;
$notice = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $a = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = 'Invalid CSRF token.';
    } elseif ($a === 'preview') {
        $preview = vpn_design_preview($in);
    } elseif ($a === 'create') {
        if (!$can) {
            $notice = 'Your role does not permit creating VPN links.';
        } else {
            $created = vpn_design_create($in);
        }
    }
}
[$w, $p] = scope_sql('f.customer_id');
$q = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                     WHERE f.platform_family = 'opnsense' AND f.platform_verified_at IS NOT NULL AND {$w} ORDER BY c.name, f.hostname");
$q->execute($p);
$fws = $q->fetchAll(PDO::FETCH_ASSOC);
$label = fn(array $f) => ($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname'];
$csrf = csrf_token();
$page_title = 'VPN designer';
include __DIR__ . '/inc/header.php';

/** SVG of the design: nodes on a circle (hubs in the middle), proposed links dashed, blocked ones red. */
$diagram = function (array $pv) use ($h): string {
    $nodes = array_values(array_filter($pv['nodes'], fn($n) => $n['ok']));
    if (!$nodes) { return ''; }
    $hubs = [];
    foreach ($pv['links'] as $l) { if (in_array($l['role'], ['spoke', 'primary', 'backup'], true)) { $hubs[$l['a']] = true; } }
    $W = 720; $H = 440; $cx = $W / 2; $cy = $H / 2 - 10; $R = 150;
    $pos = [];
    $ring = array_values(array_filter($nodes, fn($n) => !isset($hubs[$n['id']])));
    $hubList = array_values(array_filter($nodes, fn($n) => isset($hubs[$n['id']])));
    foreach ($hubList as $i => $n) { $pos[$n['id']] = [$cx + (count($hubList) > 1 ? ($i ? 70 : -70) : 0), $cy]; }
    foreach ($ring as $i => $n) { $ang = 2 * M_PI * $i / max(1, count($ring)) + (count($ring) === 2 && !$hubList ? M_PI : -M_PI / 2); $pos[$n['id']] = [$cx + $R * cos($ang), $cy + $R * sin($ang)]; }
    $o = '<svg viewBox="0 0 ' . $W . ' ' . $H . '" class="w-100" role="img" aria-label="Diagram of the proposed links; the table below has the same content">';
    foreach ($pv['links'] as $l) {
        if (!isset($pos[$l['a']], $pos[$l['b']])) { continue; }
        [$x1, $y1] = $pos[$l['a']]; [$x2, $y2] = $pos[$l['b']];
        $len = max(1.0, hypot($x2 - $x1, $y2 - $y1));   // start and end at the circles' edges
        [$dx, $dy] = [($x2 - $x1) / $len * 24, ($y2 - $y1) / $len * 24];
        [$x1, $y1, $x2, $y2] = [$x1 + $dx, $y1 + $dy, $x2 - $dx, $y2 - $dy];
        $color = $l['blockers'] ? 'var(--cs-color-status-danger-graphic)' : ($l['role'] === 'backup' ? 'var(--cs-color-chart-3)' : 'var(--cs-color-chart-1)');
        $o .= sprintf('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="2.5" stroke-dasharray="7 5"/>', $x1, $y1, $x2, $y2, $color);
    }
    foreach ($nodes as $n) {
        [$x, $y] = $pos[$n['id']];
        $fill = $n['online'] ? 'var(--cs-color-bg-surface)' : 'var(--cs-color-bg-sunken)';
        $stroke = isset($hubs[$n['id']]) ? 'var(--cs-color-chart-1)' : 'var(--cs-color-border-strong)';
        $o .= sprintf('<g><circle cx="%.1f" cy="%.1f" r="22" fill="%s" stroke="%s" stroke-width="2"/>', $x, $y, $fill, $stroke)
            . sprintf('<text x="%.1f" y="%.1f" text-anchor="middle" font-size="12" fill="var(--cs-color-text-primary)" stroke="var(--cs-color-bg-surface)" stroke-width="4" paint-order="stroke">%s</text>', $x, $y + 38, $h(explode('.', $n['hostname'])[0]))
            . (!$n['online'] ? sprintf('<text x="%.1f" y="%.1f" text-anchor="middle" font-size="11" fill="var(--cs-color-text-secondary)" stroke="var(--cs-color-bg-surface)" stroke-width="4" paint-order="stroke">offline</text>', $x, $y + 52) : '')
            . '</g>';
    }
    return $o . '</svg>';
};
?>
<div class="page-header"><h1>VPN designer</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/vpn_topology.php">Topology and health</a></div>
  <p class="page-description">Connect several sites at once with WireGuard. Pick a design and the firewalls, preview the links and any conflicts, then create them.
    Every link is planned for its two firewalls and applied all or nothing, exactly like a link made from a firewall's VPN tab.</p></div>
<?php if ($notice): ?><div class="alert alert-danger" role="alert"><?= $h($notice) ?></div><?php endif; ?>

<?php if ($created): ?>
<section class="card mb-3" aria-labelledby="cr-title"><div class="card-header"><h2 class="section-title mb-0" id="cr-title">Planned</h2></div>
  <ul class="list-group list-group-flush"><?php foreach ($created['results'] as $r): ?>
    <li class="list-group-item small"><?= $r['ok'] ? '<span class="status-badge tone-success">Planned</span>' : '<span class="status-badge tone-danger">Not created</span>' ?>
      #<?= (int)$r['a'] ?> and #<?= (int)$r['b'] ?>
      <?php if ($r['deployment_id']): ?> · <a href="/policy_deploy.php?id=<?= (int)$r['deployment_id'] ?>">deployment #<?= (int)$r['deployment_id'] ?></a><?php endif; ?>
      <?php if ($r['errors']): ?><div class="text-muted"><?= $h(implode('; ', $r['errors'])) ?></div><?php endif; ?></li>
  <?php endforeach; ?></ul>
  <div class="card-body small text-muted">Approve and apply each deployment on its page. Nothing reaches a firewall before that.</div></section>
<?php endif; ?>

<form method="post" class="card card-body mb-3 vstack gap-3" aria-labelledby="d-title">
  <h2 class="section-title mb-0" id="d-title">Design</h2>
  <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
  <fieldset><legend class="form-label fs-6">Type</legend><div class="d-flex flex-wrap gap-3">
    <?php foreach (vpn_design_types() as $k => $l): ?><div class="form-check"><input class="form-check-input" type="radio" name="type" id="t-<?= $k ?>" value="<?= $k ?>" <?= $in['type'] === $k ? 'checked' : '' ?>>
      <label class="form-check-label" for="t-<?= $k ?>"><?= $h($l) ?></label></div><?php endforeach; ?></div></fieldset>
  <div class="row g-3">
    <div class="col-lg-6"><label class="form-label" for="d-nodes">Firewalls (sites, or spokes)</label>
      <select class="form-select" id="d-nodes" name="nodes[]" multiple size="8">
        <?php foreach ($fws as $f): ?><option value="<?= (int)$f['id'] ?>" <?= in_array((int)$f['id'], $in['nodes'], true) ? 'selected' : '' ?>><?= $h($label($f)) ?></option><?php endforeach; ?></select>
      <div class="form-text">Verified OPNsense firewalls in your scope.</div></div>
    <div class="col-lg-6 vstack gap-2">
      <div><label class="form-label" for="d-hub">Hub (hub and spoke; primary hub)</label><select class="form-select" id="d-hub" name="hub"><option value="0">-</option>
        <?php foreach ($fws as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $in['hub'] === (int)$f['id'] ? 'selected' : '' ?>><?= $h($label($f)) ?></option><?php endforeach; ?></select></div>
      <div><label class="form-label" for="d-hub2">Backup hub (primary and backup)</label><select class="form-select" id="d-hub2" name="hub_backup"><option value="0">-</option>
        <?php foreach ($fws as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $in['hub_backup'] === (int)$f['id'] ? 'selected' : '' ?>><?= $h($label($f)) ?></option><?php endforeach; ?></select></div>
      <div><label class="form-label" for="d-pairs">Pairs (partial mesh)</label><select class="form-select" id="d-pairs" name="pairs[]" multiple size="4">
        <?php for ($i = 0; $i < count($fws); $i++) { for ($j = $i + 1; $j < count($fws); $j++) { $k = $fws[$i]['id'] . '-' . $fws[$j]['id']; ?>
          <option value="<?= $h($k) ?>" <?= in_array($k, $in['pairs'], true) ? 'selected' : '' ?>><?= $h($fws[$i]['hostname'] . ' and ' . $fws[$j]['hostname']) ?></option><?php } } ?></select></div>
    </div>
  </div>
  <div><button class="btn btn-secondary" name="action" value="preview">Preview</button></div>

  <?php if ($preview): ?>
    <?php if ($preview['errors']): ?><div class="alert alert-danger mb-0" role="alert"><?= $h(implode(' ', $preview['errors'])) ?></div><?php else: ?>
    <div class="border rounded p-2"><?= $diagram($preview) ?></div>
    <div class="table-responsive" role="region" aria-label="Proposed links" tabindex="0"><table class="table mb-0">
      <thead><tr><th scope="col">Link</th><th scope="col">Role</th><th scope="col">Transfer / ports</th><th scope="col">Networks</th><th scope="col">Status</th></tr></thead><tbody>
      <?php foreach ($preview['links'] as $l): $na = $preview['nodes'][$l['a']]; $nb = $preview['nodes'][$l['b']]; ?><tr>
        <td><?= $h(($na['hostname'] ?? '#' . $l['a']) . ' and ' . ($nb['hostname'] ?? '#' . $l['b'])) ?></td>
        <td class="small"><?= $h($l['role']) ?></td>
        <td class="small font-monospace"><?= isset($l['settings']) ? $h($l['settings']['tunnel_cidr'] . ' · ' . $l['settings']['a_port'] . ' / ' . $l['settings']['b_port']) : '-' ?></td>
        <td class="small font-monospace"><?= isset($l['settings']) ? $h($l['settings']['a_networks'] . ' ⇄ ' . $l['settings']['b_networks']) : '-' ?></td>
        <td class="small"><?= $l['blockers'] ? '<span class="status-badge tone-danger">Conflict</span>' : '<span class="status-badge tone-success">Ready</span>' ?>
          <?php foreach ($l['blockers'] as $b): ?><div><?= $h($b) ?></div><?php endforeach; ?>
          <?php foreach ($l['warnings'] as $wn): ?><div class="text-muted"><?= $h($wn) ?></div><?php endforeach; ?></td>
      </tr><?php endforeach; ?></tbody></table></div>
    <p class="small text-muted mb-0">Spoke-to-spoke traffic is not routed through the hub in this version; spokes reach the hub's networks. Settings can be changed per link afterwards
      by removing and re-creating it from a firewall's VPN tab.</p>
    <?php if ($can && $preview['creatable']): ?><div><button class="btn btn-primary" name="action" value="create"><i class="fas fa-link" aria-hidden="true"></i>Plan <?= (int)$preview['creatable'] ?> link(s)</button>
      <span class="small text-muted">Links with conflicts are skipped.</span></div><?php endif; ?>
    <?php endif; ?>
  <?php endif; ?>
</form>
<?php include __DIR__ . '/inc/footer.php'; ?>
