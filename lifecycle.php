<?php
/**
 * Lifecycle and capacity (roadmap lifecycle.capacity, docs/LIFECYCLE_CAPACITY.md).
 *   lifecycle.php               every firewall in scope with its support, licence, warranty and end-of-life dates, and
 *                               the vendor end-of-life catalog
 *   lifecycle.php?firewall=N    one firewall: model, limits, dated entries with source and override, capacity forecasts
 * Viewing needs firewall.view and the firewall inside the caller's scope (404 otherwise). Changing a firewall's entries
 * needs lifecycle.manage; the installation-wide catalog needs lifecycle.catalog (administrators). Every POST is
 * CSRF-checked and audited by inc/lifecycle.php. Nothing is looked up online.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('firewall.view');
require_once __DIR__ . '/inc/lifecycle.php';
require_once __DIR__ . '/inc/capacity.php';

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$actor = (string)($_SESSION['username'] ?? 'unknown');
$now = time();
$fwId = (int)($_GET['firewall'] ?? 0);
$notice = ''; $noticeType = 'success';
if ($fwId && !scope_can_firewall($fwId)) { $fwId = -1; }

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $fwId >= 0) {
    $action = (string)($_POST['action'] ?? '');
    if (str_starts_with($action, 'catalog_')) {
        require_permission('lifecycle.catalog');
    } else {
        require_permission('lifecycle.manage');
    }
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(400);
        [$notice, $noticeType] = ['Invalid CSRF token. Nothing was changed.', 'danger'];
    } elseif ($action === 'catalog_add') {
        $r = lifecycle_catalog_add($_POST, $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Catalog entry added.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'catalog_delete') {
        $notice = lifecycle_catalog_delete((int)($_POST['entry'] ?? 0), $actor) ? 'Catalog entry removed.' : 'Nothing to remove.';
    } elseif ($fwId <= 0) {
        [$notice, $noticeType] = ['Choose a firewall first.', 'danger'];
    } elseif ($action === 'profile') {
        $r = lifecycle_save_profile($fwId, $_POST, $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Saved.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'date') {
        $r = lifecycle_save_date($fwId, $_POST, $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Date saved.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'date_delete') {
        $notice = lifecycle_delete_date($fwId, (string)($_POST['kind'] ?? ''), $actor) ? 'Entry removed.' : 'Nothing to remove.';
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
}

$kinds = lifecycle_kinds();
$badge = function (?array $e) use ($h): string {
    if (!$e) { return '<span class="text-muted">not recorded</span>'; }
    $tone = $e['days_left'] < 0 ? 'danger' : ($e['days_left'] <= 90 ? 'warning' : 'success');
    $txt = $e['days_left'] < 0 ? 'ended ' . (-$e['days_left']) . ' d ago' : $e['days_left'] . ' d left';
    return $h($e['ends_on']) . ' <span class="status-badge tone-' . $tone . '">' . $h($txt) . '</span><br><span class="small text-muted">' . $h($e['origin']) . ': ' . $h($e['source_ref']) . ' (checked ' . $h($e['source_date']) . ')</span>';
};
$csrf = csrf_token();
$l = $fwId > 0 ? lifecycle_firewall($fwId, $now) : null;
[$f, $cap, $tone, $fleet, $catalog, $canManage, $canCatalog, $tz] = [[], [], [], [], [], false, false, 'UTC'];
if ($fwId > 0 && !$l) { $fwId = -1; }
if ($fwId < 0) {
    http_response_code(404);
    [$title, $desc, $actions] = ['Firewall not found', 'This firewall does not exist or is outside your customer scope.', ['/lifecycle.php' => 'All firewalls']];
} elseif ($l) {
    $f = $l['firewall'];
    $tzs = db()->prepare('SELECT COALESCE(NULLIF(s.timezone, \'\'), NULLIF(cu.timezone, \'\'), \'UTC\'), f.wan_link_down_mbps, f.wan_link_up_mbps
                            FROM firewalls f LEFT JOIN sites s ON s.id = f.site_id LEFT JOIN customers cu ON cu.id = f.customer_id WHERE f.id = ?');
    $tzs->execute([$fwId]);
    [$tz, $ld, $lu] = $tzs->fetch(PDO::FETCH_NUM);
    $cap = capacity_collect(['id' => $fwId, 'customer_id' => (int)$f['customer_id'], 'wan_link_down_mbps' => $ld, 'wan_link_up_mbps' => $lu],
                            ['state_table_max' => $f['state_table_max'], 'vpn_tunnel_max' => $f['vpn_tunnel_max']], $now, (string)$tz);
    $canManage = can('lifecycle.manage');
    $tone = ['forecast' => 'warning', 'at_limit' => 'danger', 'no_growth' => 'success', 'no_limit' => 'neutral', 'insufficient_data' => 'neutral', 'not_collected' => 'neutral'];
    [$title, $desc, $actions] = ['Lifecycle: ' . $f['hostname'], 'Model, support, licence, warranty and end-of-life dates with their sources, and capacity forecasts from stored telemetry ('
        . $tz . '). Dates are entered by staff; nothing is looked up online.', ['/lifecycle.php' => 'All firewalls', '/firewall_details.php?id=' . $fwId => 'Firewall']];
} else {
    $fleet = lifecycle_fleet($now);
    $catalog = db()->query('SELECT * FROM lifecycle_catalog ORDER BY kind, platform_family, version_prefix, model')->fetchAll(PDO::FETCH_ASSOC);
    $canCatalog = can('lifecycle.catalog');
    [$title, $desc, $actions] = ['Lifecycle and capacity', 'Support, licence, warranty and end-of-life dates of every firewall in your scope, each with its source and the date the source '
        . 'was checked. Renewal alerts are opt-in per firewall (alert policy "Support, licence or end of life approaching", threshold in days).', []];
}
$page_title = $title;
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1><?= $h($title) ?></h1><p class="page-description"><?= $h($desc) ?></p>
  <?php if ($actions): ?><div class="page-actions"><?php foreach ($actions as $href => $lbl): ?><a class="btn btn-sm btn-outline-secondary" href="<?= $h($href) ?>"><?= $h($lbl) ?></a> <?php endforeach; ?></div><?php endif; ?></div>
<?php if ($fwId < 0) { include __DIR__ . '/inc/footer.php'; exit; } ?>
<?php if ($notice): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>
<?php if ($fwId > 0): ?>

<section class="card mb-3" aria-labelledby="lc-dates"><div class="card-body pb-0"><h2 class="h5" id="lc-dates">Dates</h2>
  <p class="small text-muted">Effective date per kind: a manual override, else the most specific vendor catalog entry (firmware <?= $h($f['platform_family'] ?: '?') ?> <?= $h($f['version'] ?: '?') ?>, model <?= $h($f['model'] ?: '?') ?>), else the manual entry.</p></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Lifecycle dates</caption>
    <thead><tr><th scope="col">Kind</th><th scope="col">Effective</th><?php if ($canManage): ?><th scope="col"><span class="visually-hidden">Actions</span></th><?php endif; ?></tr></thead><tbody>
    <?php foreach ($kinds as $k => $lbl): ?><tr><th scope="row"><?= $h($lbl) ?></th><td><?= $badge($l['effective'][$k] ?? null) ?></td>
      <?php if ($canManage): ?><td><?php if (array_filter($l['manual'], fn($m) => $m['kind'] === $k)): ?><form method="post" data-confirm="Remove the manual <?= $h(strtolower($lbl)) ?> entry?">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="date_delete"><input type="hidden" name="kind" value="<?= $h($k) ?>">
        <button class="btn btn-sm btn-outline-danger">Remove manual entry</button></form><?php endif; ?></td><?php endif; ?></tr><?php endforeach; ?>
    </tbody></table></div>
  <?php if ($canManage): ?><div class="card-body"><form method="post" class="row g-2 align-items-end"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="date">
    <div class="col-md-2"><label class="form-label small mb-1" for="ld-kind">Kind</label><select class="form-select form-select-sm" name="kind" id="ld-kind"><?php foreach ($kinds as $k => $lbl): ?><option value="<?= $h($k) ?>"><?= $h($lbl) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ld-end">Ends on</label><input class="form-control form-control-sm" type="date" name="ends_on" id="ld-end" required></div>
    <div class="col-md-3"><label class="form-label small mb-1" for="ld-src">Source (contract, invoice, vendor document)</label><input class="form-control form-control-sm" name="source_ref" id="ld-src" required minlength="3" maxlength="255"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ld-sd">Source checked on</label><input class="form-control form-control-sm" type="date" name="source_date" id="ld-sd" required value="<?= $h(date('Y-m-d')) ?>"></div>
    <div class="col-md-3 form-check ms-2"><input class="form-check-input" type="checkbox" name="is_override" value="1" id="ld-ov"><label class="form-check-label" for="ld-ov">Manual override (wins over the catalog)</label></div>
    <div class="col-auto"><button class="btn btn-sm btn-primary">Save date</button></div></form></div><?php endif; ?>
</section>

<section class="card mb-3" aria-labelledby="lc-cap"><div class="card-body pb-0"><h2 class="h5" id="lc-cap">Capacity forecasts</h2>
  <p class="small text-muted">Linear trend through daily peaks of the last <?= (int)$cap['cpu']['window_days'] ?> days. No forecast is made from fewer than <?= (int)CAPACITY_MIN_POINTS ?> days with data.
    WAN limits come from the linked circuit's plan speed, else the firewall's provisioned link speed.</p></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Forecasts</caption>
    <thead><tr><th scope="col">Metric</th><th scope="col">Days</th><th scope="col">Latest peak</th><th scope="col">Limit</th><th scope="col">Trend per day</th><th scope="col">Confidence</th><th scope="col">Result</th></tr></thead><tbody>
    <?php foreach ($cap as $m): ?><tr><th scope="row"><?= $h($m['label']) ?></th><td><?= (int)$m['points'] ?></td>
      <td><?= $m['current'] === null ? '-' : $h(round((float)$m['current'], 1) . ' ' . $m['unit']) ?></td><td><?= $m['limit'] === null ? 'unknown' : $h($m['limit'] . ' ' . $m['unit']) ?></td>
      <td><?= isset($m['slope_per_day']) ? $h(round($m['slope_per_day'], 3) . ' ' . $m['unit']) : '-' ?></td><td><?= $h($m['confidence'] ?? '-') ?></td>
      <td><span class="status-badge tone-<?= $h($tone[$m['status']] ?? 'neutral') ?>"><?= $h(str_replace('_', ' ', $m['status'])) ?></span> <span class="small"><?= $h($m['message']) ?><?= isset($m['limit_date']) ? ' (' . $h($m['limit_date']) . ')' : '' ?></span></td></tr><?php endforeach; ?>
    </tbody></table></div></section>

<?php if ($canManage): ?>
<section class="card mb-3" aria-labelledby="lc-prof"><div class="card-body"><h2 class="h5" id="lc-prof">Model and limits</h2>
  <form method="post" class="row g-2"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="profile">
    <?php foreach ([['vendor', 'Vendor', 80], ['model', 'Model', 120], ['serial_ref', 'Serial / asset reference', 120], ['state_table_max', 'State table limit', 12], ['vpn_tunnel_max', 'VPN tunnel capacity', 12]] as [$k, $lbl, $max]): ?>
      <div class="col-md-4"><label class="form-label small mb-1" for="lp-<?= $h($k) ?>"><?= $h($lbl) ?></label><input class="form-control form-control-sm" name="<?= $h($k) ?>" id="lp-<?= $h($k) ?>" maxlength="<?= (int)$max ?>" value="<?= $h($f[$k] ?? '') ?>"></div>
    <?php endforeach; ?>
    <div class="col-12"><label class="form-label small mb-1" for="lp-notes">Notes</label><textarea class="form-control form-control-sm" name="notes" id="lp-notes" rows="2" maxlength="2000"><?= $h($f['notes'] ?? '') ?></textarea></div>
    <div class="col-12"><button class="btn btn-sm btn-primary">Save</button></div></form></div></section>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; exit; endif; ?>
<section class="card mb-3" aria-labelledby="lf-list"><div class="card-body pb-0"><h2 class="h5" id="lf-list">Firewalls</h2></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Lifecycle per firewall</caption>
    <thead><tr><th scope="col">Firewall</th><th scope="col">Model</th><?php foreach ($kinds as $lbl): ?><th scope="col"><?= $h($lbl) ?></th><?php endforeach; ?></tr></thead><tbody>
    <?php if (!$fleet): ?><tr><td colspan="7" class="text-muted">No firewalls in your scope.</td></tr><?php endif; ?>
    <?php foreach ($fleet as $l): ?><tr><th scope="row"><a href="/lifecycle.php?firewall=<?= (int)$l['firewall']['id'] ?>"><?= $h($l['firewall']['hostname']) ?></a></th><td><?= $h($l['firewall']['model'] ?: '-') ?></td>
      <?php foreach (array_keys($kinds) as $k): ?><td class="small"><?= $badge($l['effective'][$k] ?? null) ?></td><?php endforeach; ?></tr><?php endforeach; ?>
    </tbody></table></div></section>

<section class="card mb-3" aria-labelledby="lf-cat"><div class="card-body pb-0"><h2 class="h5" id="lf-cat">Vendor end-of-life catalog</h2>
  <p class="small text-muted">Entries recorded from a vendor document (name it and the date you checked it). They apply to every matching firewall of every customer, so only
    administrators change them. Empty on a new installation: no vendor date ships with OPNManager.</p></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Catalog</caption>
    <thead><tr><th scope="col">Kind</th><th scope="col">Applies to</th><th scope="col">Ends on</th><th scope="col">Source</th><?php if ($canCatalog): ?><th scope="col"><span class="visually-hidden">Actions</span></th><?php endif; ?></tr></thead><tbody>
    <?php if (!$catalog): ?><tr><td colspan="5" class="text-muted">No entries.</td></tr><?php endif; ?>
    <?php foreach ($catalog as $e): ?><tr><td><?= $h($kinds[$e['kind']] ?? $e['kind']) ?></td><td><?= $h($e['kind'] === 'firmware_eol' ? $e['platform_family'] . ' ' . $e['version_prefix'] : $e['model']) ?></td>
      <td><?= $h($e['ends_on']) ?></td><td class="small"><?= $h($e['source_ref']) ?> (checked <?= $h($e['source_date']) ?>, <?= $h($e['entered_by']) ?>)</td>
      <?php if ($canCatalog): ?><td><form method="post" data-confirm="Remove this catalog entry?"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="catalog_delete">
        <input type="hidden" name="entry" value="<?= (int)$e['id'] ?>"><button class="btn btn-sm btn-outline-danger">Remove</button></form></td><?php endif; ?></tr><?php endforeach; ?>
    </tbody></table></div>
  <?php if ($canCatalog): ?><div class="card-body"><form method="post" class="row g-2 align-items-end"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="catalog_add">
    <div class="col-md-2"><label class="form-label small mb-1" for="lc-kind">Kind</label><select class="form-select form-select-sm" name="kind" id="lc-kind"><option value="firmware_eol">Firmware end of life</option><option value="hardware_eol">Hardware end of life</option></select></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="lc-fam">Platform (firmware)</label><select class="form-select form-select-sm" name="platform_family" id="lc-fam"><option value="opnsense">OPNsense</option><option value="pfsense">pfSense</option></select></div>
    <div class="col-md-1"><label class="form-label small mb-1" for="lc-pre">Series</label><input class="form-control form-control-sm" name="version_prefix" id="lc-pre" maxlength="32" placeholder="25.1"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="lc-model">Model (hardware)</label><input class="form-control form-control-sm" name="model" id="lc-model" maxlength="120"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="lc-end">Ends on</label><input class="form-control form-control-sm" type="date" name="ends_on" id="lc-end" required></div>
    <div class="col-md-3"><label class="form-label small mb-1" for="lc-src">Vendor document</label><input class="form-control form-control-sm" name="source_ref" id="lc-src" required minlength="3" maxlength="255"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="lc-sd">Checked on</label><input class="form-control form-control-sm" type="date" name="source_date" id="lc-sd" required value="<?= $h(date('Y-m-d')) ?>"></div>
    <div class="col-auto"><button class="btn btn-sm btn-primary">Add entry</button></div></form></div><?php endif; ?>
</section>
<?php include __DIR__ . '/inc/footer.php'; ?>
