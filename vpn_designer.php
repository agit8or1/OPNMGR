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
    'nodes' => is_array($_POST['nodes'] ?? null) ? $_POST['nodes'] : [],
    'hub' => (string)($_POST['hub'] ?? '0'),
    'hub_backup' => (string)($_POST['hub_backup'] ?? '0'),
    'pairs' => is_array($_POST['pairs'] ?? null) ? $_POST['pairs'] : [],
    'spoke_to_spoke' => !empty($_POST['spoke_to_spoke']),
];
$layout = (string)($_POST['layout'] ?? '');
$notice = null;
// 3.119.0: refuse oversized or malformed input before anything else looks at it (preview, save, create).
$inputCheck = vpn_design_check_input($in);
if ($_SERVER['REQUEST_METHOD'] === 'POST' && (!$inputCheck['ok'] || strlen($layout) > VPN_DESIGN_MAX_LAYOUT_BYTES)) {
    http_response_code(strlen($layout) > VPN_DESIGN_MAX_LAYOUT_BYTES || count($in['nodes']) > VPN_DESIGN_MAX_NODES || count($in['pairs']) > VPN_DESIGN_MAX_LINKS ? 413 : 400);
    $notice = $inputCheck['ok'] ? 'The diagram layout is too large.' : implode(' ', $inputCheck['errors']);
    $in = ['type' => vpn_design_input($in)['type'], 'nodes' => [], 'hub' => 0, 'hub_backup' => 0, 'pairs' => [], 'spoke_to_spoke' => false];
    $layout = '';
} else {
    $in = ['type' => $in['type'], 'nodes' => $inputCheck['nodes'], 'hub' => $inputCheck['hub'], 'hub_backup' => $inputCheck['hub_backup'],
           'pairs' => array_map(fn($p) => $p[0] . '-' . $p[1], $inputCheck['pairs']), 'spoke_to_spoke' => $in['spoke_to_spoke']];
}
// 3.114.0: open a saved design (?design=N): its inputs and diagram layout, then preview it. 3.119.0: only designs the
// user may read (vpn_design_get answers null for missing and forbidden alike).
$loadId = (int)($_GET['design'] ?? $_POST['design_id'] ?? 0);
$loaded = $loadId ? vpn_design_get($loadId) : null;
if ($loadId && !$loaded && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(404);
    $notice = 'Design not found.';
}
if ($loaded && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    $in = $loaded['design'];
    $layout = json_encode($loaded['layout'] ?: new stdClass());
}
$preview = null;
$created = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $notice === null) {
    $a = (string)($_POST['action'] ?? '');
    $actor = (string)($_SESSION['username'] ?? 'unknown');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = 'Invalid CSRF token.';
    } elseif ($a === 'preview') {
        $preview = vpn_design_preview($in);
    } elseif (in_array($a, ['save', 'save_as', 'delete_design', 'duplicate_design'], true)) {
        if (!$can) {
            $notice = 'Your role does not permit saving VPN designs.';
        } else {
            $opts = ['visibility' => (string)($_POST['visibility'] ?? 'private'), 'overwrite' => !empty($_POST['overwrite'])];
            if ($a === 'save' && $loaded && !empty($_POST['design_id'])) { $opts['design_id'] = (int)$_POST['design_id']; }
            $r = match ($a) {
                'save', 'save_as' => vpn_design_save((string)($_POST['design_name'] ?? ''), $in, $layout, $actor, $opts),
                'duplicate_design' => vpn_design_duplicate((int)($_POST['design_id'] ?? 0), (string)($_POST['copy_name'] ?? ''), $actor),
                'delete_design' => vpn_design_delete((int)($_POST['design_id'] ?? 0)),
            };
            if (!$r['ok']) {
                $notice = $r['error'];
            } else {
                $savedMsg = ['save' => 'Design saved.', 'save_as' => 'Design saved.', 'duplicate_design' => 'Design copied.', 'delete_design' => 'Design deleted.'][$a];
                if (!empty($r['id'])) { $loaded = vpn_design_get((int)$r['id']); }
                if ($a === 'delete_design') { $loaded = null; }
            }
            if (in_array($a, ['save', 'save_as'], true)) { $preview = vpn_design_preview($in); }
        }
    } elseif ($a === 'create') {
        if (!$can) {
            $notice = 'Your role does not permit creating VPN links.';
        } else {
            $created = vpn_design_create($in);
        }
    }
}
$saved = vpn_design_list();
if ($loaded && $preview === null && $_SERVER['REQUEST_METHOD'] !== 'POST') { $preview = vpn_design_preview($in); }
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
$diagram = function (array $pv, string $layoutJson = '') use ($h): string {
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
    // 3.114.0: positions the operator dragged (kept with a saved design) win over the computed circle.
    foreach ((array)json_decode($layoutJson, true) as $id => $xy) {
        if (isset($pos[(int)$id]) && is_array($xy) && count($xy) === 2) { $pos[(int)$id] = [(float)$xy[0], (float)$xy[1]]; }
    }
    $o = '<svg viewBox="0 0 ' . $W . ' ' . $H . '" class="w-100 vpn-design-svg" role="img" aria-label="Diagram of the proposed links; the table below has the same content. Drag a site to move it.">';
    foreach ($pv['links'] as $l) {
        if (!isset($pos[$l['a']], $pos[$l['b']])) { continue; }
        [$x1, $y1] = $pos[$l['a']]; [$x2, $y2] = $pos[$l['b']];
        $len = max(1.0, hypot($x2 - $x1, $y2 - $y1));   // start and end at the circles' edges
        [$dx, $dy] = [($x2 - $x1) / $len * 24, ($y2 - $y1) / $len * 24];
        [$x1, $y1, $x2, $y2] = [$x1 + $dx, $y1 + $dy, $x2 - $dx, $y2 - $dy];
        $color = $l['blockers'] ? 'var(--cs-color-status-danger-graphic)' : ($l['role'] === 'backup' ? 'var(--cs-color-chart-3)' : 'var(--cs-color-chart-1)');
        $o .= sprintf('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="2.5" stroke-dasharray="%s" data-a="%d" data-b="%d"/>', $x1, $y1, $x2, $y2, $color,
                      !empty($l['existing']) ? '0' : '7 5', (int)$l['a'], (int)$l['b']);
    }
    foreach ($nodes as $n) {
        [$x, $y] = $pos[$n['id']];
        $fill = $n['online'] ? 'var(--cs-color-bg-surface)' : 'var(--cs-color-bg-sunken)';
        $stroke = isset($hubs[$n['id']]) ? 'var(--cs-color-chart-1)' : 'var(--cs-color-border-strong)';
        $o .= sprintf('<g class="vd-node" data-id="%d" data-x="%.1f" data-y="%.1f" tabindex="0" role="button" aria-label="%s" style="cursor:grab"><circle cx="%.1f" cy="%.1f" r="22" fill="%s" stroke="%s" stroke-width="2"/>',
                      (int)$n['id'], $x, $y, $h($n['hostname']), $x, $y, $fill, $stroke)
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
  <div class="form-check"><input class="form-check-input" type="checkbox" name="spoke_to_spoke" value="1" id="d-s2s" <?= !empty($in['spoke_to_spoke']) ? 'checked' : '' ?>>
    <label class="form-check-label" for="d-s2s">Spokes reach each other through the hub (hub and spoke, primary and backup)</label>
    <div class="form-text">Each spoke then also routes the other spokes' networks through the hub; their networks must not overlap.</div></div>
  <input type="hidden" name="layout" id="d-layout" value="<?= $h($layout) ?>">
  <div class="d-flex flex-wrap gap-2 align-items-center"><button class="btn btn-secondary" name="action" value="preview">Preview</button>
    <?php if ($can): ?><label class="visually-hidden" for="d-name">Design name</label>
      <input class="form-control form-control-sm w-auto" id="d-name" name="design_name" maxlength="100" placeholder="Design name" value="<?= $h($loaded['name'] ?? '') ?>">
      <label class="visually-hidden" for="d-vis">Who can see it</label>
      <select class="form-select form-select-sm w-auto" id="d-vis" name="visibility">
        <?php foreach (VPN_DESIGN_VISIBILITY as $vk => $vl): ?><option value="<?= $h($vk) ?>" <?= ($loaded['visibility'] ?? 'private') === $vk ? 'selected' : '' ?>><?= $h($vl) ?></option><?php endforeach; ?></select>
      <?php if ($loaded && $loaded['can_write']): ?><input type="hidden" name="design_id" value="<?= (int)$loaded['id'] ?>">
        <button class="btn btn-outline-secondary btn-sm" name="action" value="save" title="Update the open design">Save design</button>
        <button class="btn btn-outline-secondary btn-sm" name="action" value="save_as" title="Save as a new design">Save as new</button>
      <?php else: ?><button class="btn btn-outline-secondary btn-sm" name="action" value="save_as" title="Keep this design and the diagram layout">Save design</button>
        <div class="form-check small mb-0"><input class="form-check-input" type="checkbox" name="overwrite" value="1" id="d-over"><label class="form-check-label" for="d-over">Replace a design with the same name</label></div><?php endif; ?>
    <?php endif; ?></div>

  <?php if ($preview): ?>
    <?php if ($preview['errors']): ?><div class="alert alert-danger mb-0" role="alert"><?= $h(implode(' ', $preview['errors'])) ?></div><?php else: ?>
    <div class="border rounded p-2"><?= $diagram($preview, $layout) ?></div>
    <div id="vd-status" class="small text-muted" role="status" aria-live="polite"></div>
    <div class="table-responsive" role="region" aria-label="Proposed links" tabindex="0"><table class="table mb-0">
      <thead><tr><th scope="col">Link</th><th scope="col">Role</th><th scope="col">Transfer / ports</th><th scope="col">Networks</th><th scope="col">Status</th></tr></thead><tbody>
      <?php foreach ($preview['links'] as $l): $na = $preview['nodes'][$l['a']]; $nb = $preview['nodes'][$l['b']]; ?><tr>
        <td><?= $h(($na['hostname'] ?? '#' . $l['a']) . ' and ' . ($nb['hostname'] ?? '#' . $l['b'])) ?></td>
        <td class="small"><?= $h($l['role']) ?></td>
        <td class="small font-monospace"><?= isset($l['settings']) ? $h($l['settings']['tunnel_cidr'] . ' · ' . $l['settings']['a_port'] . ' / ' . $l['settings']['b_port']) : '-' ?></td>
        <td class="small font-monospace"><?= isset($l['settings']) ? $h($l['settings']['a_networks'] . ' ⇄ ' . $l['settings']['b_networks']) : '-' ?></td>
        <td class="small"><?php if (!empty($l['existing'])): $ex = $l['existing']; ?>
          <span class="status-badge tone-info">Existing link</span> <?= $h($ex['name']) ?>
          <?php foreach ($ex['sides'] as $sfw => $st): $sn = $preview['nodes'][$sfw]['hostname'] ?? ('#' . $sfw); ?>
            <div><?= $h($sn) ?>: <?php if ($st): $hs = $st['latest_handshake'] ? (time() - strtotime((string)$st['latest_handshake'])) : null; ?>
              <?= $h($st['status']) ?><?= $hs !== null ? ', handshake ' . $h($hs < 120 ? $hs . ' s' : round($hs / 60) . ' min') . ' ago' : '' ?>,
              <?= $h(number_format((int)$st['rx_bytes'] / 1048576, 1)) ?> / <?= $h(number_format((int)$st['tx_bytes'] / 1048576, 1)) ?> MiB
              <a href="/vpn_diagnostics.php?firewall=<?= (int)$sfw ?>">Diagnose</a>
              <?php else: ?><span class="text-muted">not reported</span><?php endif; ?></div>
          <?php endforeach; ?>
          <?php else: ?><?= $l['blockers'] ? '<span class="status-badge tone-danger">Conflict</span>' : '<span class="status-badge tone-success">Ready</span>' ?><?php endif; ?>
          <?php foreach ($l['blockers'] as $b): ?><div><?= $h($b) ?></div><?php endforeach; ?>
          <?php foreach ($l['warnings'] as $wn): ?><div class="text-muted"><?= $h($wn) ?></div><?php endforeach; ?></td>
      </tr><?php endforeach; ?></tbody></table></div>
    <p class="small text-muted mb-0">Drag a site to rearrange the diagram (kept when the design is saved). In a partial mesh, select one site and then another to add or remove the link between them,
      then preview again. Settings can be changed per link afterwards by removing and re-creating it from a firewall's VPN tab.</p>
    <?php if ($can && $preview['creatable']): ?><div><button class="btn btn-primary" name="action" value="create"><i class="fas fa-link" aria-hidden="true"></i>Plan <?= (int)$preview['creatable'] ?> link(s)</button>
      <span class="small text-muted">Links with conflicts are skipped.</span></div><?php endif; ?>
    <?php endif; ?>
  <?php endif; ?>
</form>
<section class="card mb-3" aria-labelledby="sv-title"><div class="card-header"><h2 class="section-title mb-0" id="sv-title">Saved designs</h2></div>
  <?php if (!empty($savedMsg)): ?><div class="alert alert-success m-2 py-1 small" role="status"><?= $h($savedMsg) ?></div><?php endif; ?>
  <?php if (!$saved): ?><div class="card-body small text-muted">None yet. Preview a design, give it a name and save it.</div><?php else: ?>
  <ul class="list-group list-group-flush"><?php foreach ($saved as $d): ?>
    <li class="list-group-item d-flex align-items-center gap-2 small"><span class="fw-medium"><?= $h($d['name']) ?></span>
      <span class="text-muted"><?= $h(vpn_design_types()[$d['design']['type']] ?? $d['design']['type']) ?> · <?= count($d['design']['nodes']) ?> firewall(s) · <?= $h(substr((string)$d['updated_at'], 0, 16)) ?>
        · <?= $h(['private' => 'Private', 'customer_read' => 'Shared (view)', 'customer_edit' => 'Shared (edit)'][$d['visibility']] ?? $d['visibility']) ?></span>
      <a class="btn btn-sm btn-secondary ms-auto" href="/vpn_designer.php?design=<?= (int)$d['id'] ?>">Open</a>
      <?php if ($can): ?><form method="post" class="d-inline-flex gap-1"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="design_id" value="<?= (int)$d['id'] ?>">
        <label class="visually-hidden" for="copy-<?= (int)$d['id'] ?>">Name of the copy</label>
        <input class="form-control form-control-sm w-auto" id="copy-<?= (int)$d['id'] ?>" name="copy_name" maxlength="100" placeholder="Copy name" required>
        <button class="btn btn-sm btn-outline-secondary" name="action" value="duplicate_design">Copy</button></form><?php endif; ?>
      <?php if ($d['can_write']): ?><form method="post" class="d-inline" data-confirm="Delete the saved design <?= $h($d['name']) ?>? Links already created are not affected.">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="design_id" value="<?= (int)$d['id'] ?>">
        <button class="btn btn-sm btn-outline-secondary" name="action" value="delete_design">Delete</button></form><?php endif; ?></li>
  <?php endforeach; ?></ul><?php endif; ?></section>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  // 3.114.0: drag sites to rearrange the diagram (the layout is saved with the design); in a partial mesh, select two
  // sites to add or remove the link between them in the Pairs list.
  var svg = document.querySelector('.vpn-design-svg'), layoutIn = document.getElementById('d-layout');
  if (!svg) { return; }
  var layout = {};
  try { layout = JSON.parse(layoutIn.value || '{}') || {}; } catch (e) { layout = {}; }
  var pt = svg.createSVGPoint(), drag = null, moved = false, picked = null;
  function toSvg(ev) { pt.x = ev.clientX; pt.y = ev.clientY; return pt.matrixTransform(svg.getScreenCTM().inverse()); }
  function place(g, x, y) {
    var dx = x - parseFloat(g.dataset.x), dy = y - parseFloat(g.dataset.y);
    g.setAttribute('transform', 'translate(' + dx.toFixed(1) + ',' + dy.toFixed(1) + ')');
    layout[g.dataset.id] = [Math.max(0, Math.min(720, Math.round(x))), Math.max(0, Math.min(440, Math.round(y)))];
    layoutIn.value = JSON.stringify(layout);
    svg.querySelectorAll('line[data-a="' + g.dataset.id + '"], line[data-b="' + g.dataset.id + '"]').forEach(function (l) { l.style.opacity = '0.35'; });
  }
  svg.querySelectorAll('.vd-node').forEach(function (g) {
    g.addEventListener('pointerdown', function (ev) { drag = g; moved = false; g.setPointerCapture(ev.pointerId); g.style.cursor = 'grabbing'; });
    g.addEventListener('pointermove', function (ev) { if (drag !== g) { return; } moved = true; var p = toSvg(ev); place(g, p.x, p.y); });
    g.addEventListener('pointerup', function () { if (drag !== g) { return; } drag = null; g.style.cursor = 'grab'; if (!moved) { pick(g); } });
    g.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(g); } });
  });
  function pick(g) {
    var type = (document.querySelector('input[name="type"]:checked') || {}).value;
    if (type !== 'partial_mesh') { return; }
    if (!picked) { picked = g; g.querySelector('circle').setAttribute('stroke-width', '5'); return; }
    var a = parseInt(picked.dataset.id, 10), b = parseInt(g.dataset.id, 10);
    picked.querySelector('circle').setAttribute('stroke-width', '2'); picked = null;
    if (a === b) { return; }
    var key = Math.min(a, b) + '-' + Math.max(a, b), sel = document.getElementById('d-pairs');
    var opt = Array.prototype.find.call(sel.options, function (o) { return o.value === key || o.value === Math.max(a, b) + '-' + Math.min(a, b); });
    var st = document.getElementById('vd-status');
    if (opt) { opt.selected = !opt.selected; sel.dispatchEvent(new Event('change')); if (st) { st.textContent = (opt.selected ? 'Added ' : 'Removed ') + opt.textContent + '. Preview again to see the result.'; } }
  }
})();
</script>
<?php include __DIR__ . '/inc/footer.php'; ?>
