<?php
/**
 * Dashboard (3.103.0: customizable widget grid).
 *
 * This page is a shell. It checks the user, loads their active layout (validated against their permissions now),
 * the widget registry they may use, the filter choices in their customer scope, and the first data for the visible
 * widgets, then hands them to assets/js/dashboard/*.js. Widgets refresh through api/dashboard_data.php; layouts,
 * preferences and templates are saved through api/dashboard_layouts.php. Every number comes from this installation
 * and is limited to the customers the user may see; what OPNManager does not measure is labelled, never shown as 0.
 * Design and extension notes: docs/DASHBOARD.md.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/dashboard/data.php';
requireLogin();
require_permission('dashboard.view');

$uid = dashboard_user_id();
$requested = isset($_GET['layout']) && is_numeric($_GET['layout']) ? (int)$_GET['layout'] : null;
$active = dashboard_layout_active($uid, $requested);
$registry = dashboard_registry_for_user();
$filters = dashboard_validate_filters($active['settings']['filters'] ?? [], false)['filters'];

// Filter choices: only what is in the user's scope.
[$sw, $sp] = scope_sql('c.id');
$customers = [];
$sites = [];
$tags = [];
$groups = [];
$fwList = [];
try {
    $q = db()->prepare("SELECT c.id, c.name FROM customers c WHERE {$sw} ORDER BY c.name");
    $q->execute($sp);
    $customers = array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name']], $q->fetchAll(PDO::FETCH_ASSOC));
    $q = db()->prepare("SELECT s.id, s.name, s.customer_id FROM sites s JOIN customers c ON c.id = s.customer_id WHERE {$sw} ORDER BY s.name");
    $q->execute($sp);
    $sites = array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name'], 'customer_id' => (int)$r['customer_id']], $q->fetchAll(PDO::FETCH_ASSOC));
    $tags = array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name']], db()->query('SELECT id, name FROM tags ORDER BY name')->fetchAll(PDO::FETCH_ASSOC));
    $groups = array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name'] . ($r['customer_name'] !== null ? ' (' . $r['customer_name'] . ')' : '')], fg_list());
    [$fw, $fp] = scope_sql('f.customer_id');
    $q = db()->prepare("SELECT f.id, f.hostname FROM firewalls f WHERE {$fw} ORDER BY f.hostname LIMIT 2000");
    $q->execute($fp);
    $fwList = array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['hostname']], $q->fetchAll(PDO::FETCH_ASSOC));
} catch (Throwable $e) {
    error_log('dashboard filters: ' . $e->getMessage());
}

// First data for the widgets on screen, so the page is useful before any script runs a refresh.
$requests = array_map(fn($i) => ['id' => $i['id'], 'type' => $i['type'], 'config' => (array)$i['config'], 'params' => []], $active['layout']['lg']);
$initial = null;
try {
    $initial = dashboard_data($requests, $filters, true, false);
} catch (Throwable $e) {
    error_log('dashboard initial: ' . $e->getMessage());
}

$boot = [
    'csrf' => csrf_token(),
    'version' => APP_VERSION,
    'registry' => array_map(fn($d) => array_intersect_key($d, array_flip(['id', 'name', 'description', 'category', 'icon', 'w', 'h', 'minW', 'minH', 'maxW', 'maxH',
                                                                           'renderer', 'options', 'available', 'needs', 'filterable', 'refresh'])), $registry),
    'categories' => dashboard_categories(),
    'kpiCatalog' => dashboard_kpi_catalog(),
    'defaultLayout' => dashboard_default_layout(),
    'defaultSettings' => dashboard_default_settings(),
    'layouts' => dashboard_layouts_list($uid),
    'active' => $active,
    'prefs' => dashboard_prefs_get($uid),
    'templates' => array_map(fn($t) => ['id' => $t['id'], 'name' => $t['name'], 'description' => $t['description']], dashboard_templates_list()),
    'filterOptions' => ['customers' => $customers, 'sites' => $sites, 'tags' => $tags, 'groups' => $groups, 'firewalls' => $fwList],
    'caps' => ['acknowledge' => can('alert.acknowledge'), 'templates' => can('dashboard.templates'), 'emergency' => can('security.emergency_block'),
               'admin' => isAdmin(), 'incidents' => can('alert.view')],
    'initial' => $initial,
    'noc' => isset($_GET['noc']),
    'user' => (string)($_SESSION['username'] ?? ''),
];

$page_title = 'Dashboard';
require_once __DIR__ . '/inc/header.php';
$v = rawurlencode(APP_VERSION);
?>
<link rel="stylesheet" href="/assets/vendor/gridstack-14.1.1/gridstack.min.css">
<link rel="stylesheet" href="/assets/vendor/leaflet-1.9.4/leaflet.css">
<link rel="stylesheet" href="/assets/vendor/markercluster-1.5.3/MarkerCluster.css">
<link rel="stylesheet" href="/assets/css/dashboard.css?v=<?= $v ?>">

<div class="dash" id="dash" data-density="auto">
  <div class="dash-nocbar" id="dashNocBar" role="region" aria-label="Wallboard status">
    <span class="clock" id="nocClock" aria-live="off"></span>
    <span class="conn" id="nocConn"><span class="dot" aria-hidden="true"></span><span>Connecting</span></span>
    <span id="nocUpdated" class="text-muted"></span>
    <a class="dash-critical d-none" id="nocCritical" href="/incidents.php"></a>
    <span id="nocLayoutName" class="text-muted"></span>
    <div class="ms-auto d-flex gap-2">
      <button type="button" class="btn btn-sm btn-secondary" id="nocPause" aria-pressed="false"><i class="fas fa-pause" aria-hidden="true"></i> Pause rotation</button>
      <button type="button" class="btn btn-sm btn-secondary" id="nocNext"><i class="fas fa-forward-step" aria-hidden="true"></i> Next</button>
      <button type="button" class="btn btn-sm btn-secondary" id="nocFullscreen"><i class="fas fa-expand" aria-hidden="true"></i> Full screen</button>
      <button type="button" class="btn btn-sm btn-primary" id="nocExit"><i class="fas fa-xmark" aria-hidden="true"></i> Exit wallboard</button>
    </div>
  </div>

  <div class="dash-head">
    <h1>Dashboard</h1>
    <span class="dash-meta" id="dashMeta"><span id="dashCount"></span><span aria-hidden="true">·</span><span id="dashUpdated">updated <?= htmlspecialchars(date('H:i')) ?></span><span class="dash-stale d-none" id="dashStale"></span></span>
    <a class="dash-critical d-none" id="dashCritical" href="/incidents.php"></a>
    <div class="dash-tools">
      <label class="visually-hidden" for="dashLayoutSelect">Dashboard layout</label>
      <select class="form-select form-select-sm" id="dashLayoutSelect"></select>
      <div class="dropdown">
        <button class="btn btn-sm btn-secondary dash-icon-btn" type="button" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Layout actions" title="Layout actions"><i class="fas fa-ellipsis" aria-hidden="true"></i></button>
        <ul class="dropdown-menu dropdown-menu-end" id="dashLayoutMenu">
          <li><button class="dropdown-item" type="button" data-act="saveas"><i class="fas fa-copy fa-fw me-2" aria-hidden="true"></i>Duplicate as new layout…</button></li>
          <li><button class="dropdown-item" type="button" data-act="rename"><i class="fas fa-pen fa-fw me-2" aria-hidden="true"></i>Rename…</button></li>
          <li><button class="dropdown-item" type="button" data-act="default"><i class="fas fa-house fa-fw me-2" aria-hidden="true"></i>Open this layout by default</button></li>
          <li><button class="dropdown-item" type="button" data-act="template"><i class="fas fa-clone fa-fw me-2" aria-hidden="true"></i>Start from a template…</button></li>
          <li><hr class="dropdown-divider"></li>
          <li><button class="dropdown-item" type="button" data-act="noc-settings"><i class="fas fa-tv fa-fw me-2" aria-hidden="true"></i>Wallboard settings…</button></li>
          <?php if (can('dashboard.templates')): ?><li><a class="dropdown-item" href="/dashboard_templates.php"><i class="fas fa-layer-group fa-fw me-2" aria-hidden="true"></i>Manage shared templates</a></li><?php endif; ?>
          <li><hr class="dropdown-divider"></li>
          <li><button class="dropdown-item text-danger" type="button" data-act="delete"><i class="fas fa-trash fa-fw me-2" aria-hidden="true"></i>Delete this layout</button></li>
        </ul>
      </div>
      <button class="btn btn-sm btn-secondary dash-icon-btn dash-filter-btn" type="button" id="dashFilterBtn" aria-controls="dashFilters" aria-expanded="false"><i class="fas fa-filter" aria-hidden="true"></i> <span id="dashFilterBtnText">Filters</span></button>
      <button class="btn btn-sm btn-secondary dash-icon-btn" type="button" id="dashRefresh" title="Refresh now"><i class="fas fa-rotate" aria-hidden="true"></i><span class="visually-hidden">Refresh now</span></button>
      <label class="visually-hidden" for="dashInterval">Automatic refresh</label>
      <select class="form-select form-select-sm" id="dashInterval">
        <option value="0">Manual</option><option value="15">15 s</option><option value="30">30 s</option><option value="60">1 min</option>
        <option value="120">2 min</option><option value="300">5 min</option><option value="900">15 min</option>
      </select>
      <button class="btn btn-sm btn-secondary dash-icon-btn" type="button" id="dashCustomize"><i class="fas fa-table-cells-large" aria-hidden="true"></i><span class="bt-keep"> Customize</span></button>
      <?php if (can('security.emergency_block')): ?><a class="btn btn-sm btn-outline-danger dash-icon-btn dash-action" href="/security_emergency.php" title="Emergency block" aria-label="Emergency block"><i class="fas fa-ban" aria-hidden="true"></i><span class="bt"> Emergency block</span></a><?php endif; ?>
      <button class="btn btn-sm btn-secondary dash-icon-btn" type="button" id="dashNoc" title="Wallboard (NOC) mode"><i class="fas fa-tv" aria-hidden="true"></i><span class="visually-hidden">Wallboard mode</span></button>
    </div>
  </div>

  <div class="dash-filters" id="dashFilters" role="search" aria-label="Dashboard filters"></div>

  <div class="dash-editbar" id="dashEditBar" role="toolbar" aria-label="Customize dashboard">
    <strong>Customizing</strong><span class="hint d-none d-lg-inline">Drag headers to move, corners to resize. With a header focused: arrows move, Shift+arrows resize.</span>
    <span class="sep"></span>
    <button type="button" class="btn btn-sm btn-primary" id="editAdd"><i class="fas fa-plus" aria-hidden="true"></i> Add widget</button>
    <button type="button" class="btn btn-sm btn-secondary" id="editUndo" disabled><i class="fas fa-rotate-left" aria-hidden="true"></i> Undo</button>
    <button type="button" class="btn btn-sm btn-secondary" id="editRedo" disabled><i class="fas fa-rotate-right" aria-hidden="true"></i> Redo</button>
    <button type="button" class="btn btn-sm btn-secondary" id="editCompact" title="Close empty gaps"><i class="fas fa-compress" aria-hidden="true"></i> Compact</button>
    <label class="visually-hidden" for="editDensity">Density</label>
    <select class="form-select form-select-sm w-auto" id="editDensity"><option value="auto">Density: automatic</option><option value="compact">Compact</option><option value="standard">Standard</option><option value="comfortable">Comfortable</option></select>
    <label class="form-check-label d-inline-flex align-items-center gap-1"><input class="form-check-input mt-0" type="checkbox" id="editAutofit"> Fit to window</label>
    <button type="button" class="btn btn-sm btn-outline-danger" id="editReset"><i class="fas fa-arrow-rotate-left" aria-hidden="true"></i> Reset to default</button>
    <span class="ms-auto"></span>
    <span id="editStatus" class="hint" aria-live="polite"></span>
    <button type="button" class="btn btn-sm btn-secondary" id="editCancel">Cancel</button>
    <button type="button" class="btn btn-sm btn-primary" id="editSave"><i class="fas fa-floppy-disk" aria-hidden="true"></i> Save layout</button>
  </div>

  <div id="dashBanners"></div>
  <div class="dash-kpi-bar" id="dashKpiBar"></div>
  <div class="dash-kpis" id="dashKpis" role="group" aria-label="Summary"></div>
  <div class="grid-stack dash-grid" id="dashGrid" role="region" aria-label="Dashboard widgets"></div>
  <div class="visually-hidden" aria-live="polite" id="dashLive"></div>
</div>

<!-- Add widget -->
<div class="modal fade" id="catalogModal" tabindex="-1" aria-labelledby="catalogTitle" aria-hidden="true">
  <div class="modal-dialog modal-xl modal-dialog-scrollable"><div class="modal-content">
    <div class="modal-header"><h2 class="modal-title h5" id="catalogTitle">Add a widget</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
    <div class="modal-body">
      <div class="d-flex flex-wrap gap-2 align-items-center mb-2">
        <label class="visually-hidden" for="catalogSearch">Search widgets</label>
        <input type="search" class="form-control form-control-sm w-auto" id="catalogSearch" placeholder="Search widgets">
        <div class="cat-cats" id="catalogCats" role="group" aria-label="Categories"></div>
      </div>
      <div class="cat-grid" id="catalogGrid"></div>
    </div>
  </div></div>
</div>

<!-- Widget settings -->
<div class="modal fade" id="configModal" tabindex="-1" aria-labelledby="configTitle" aria-hidden="true">
  <div class="modal-dialog"><div class="modal-content">
    <form id="configForm">
      <div class="modal-header"><h2 class="modal-title h5" id="configTitle">Widget settings</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
      <div class="modal-body vstack gap-2" id="configBody"></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button><button type="submit" class="btn btn-primary">Apply</button></div>
    </form>
  </div></div>
</div>

<!-- Name prompt / template picker / wallboard settings share one dialog -->
<div class="modal fade" id="dashDialog" tabindex="-1" aria-labelledby="dashDialogTitle" aria-hidden="true">
  <div class="modal-dialog"><div class="modal-content">
    <form id="dashDialogForm">
      <div class="modal-header"><h2 class="modal-title h5" id="dashDialogTitle">Dashboard</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
      <div class="modal-body vstack gap-2" id="dashDialogBody"></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button><button type="submit" class="btn btn-primary" id="dashDialogOk">OK</button></div>
    </form>
  </div></div>
</div>

<script type="application/json" id="dashBoot"><?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) ?></script>
<script src="/assets/vendor/gridstack-14.1.1/gridstack-all.js"></script>
<script src="/assets/vendor/leaflet-1.9.4/leaflet.js"></script>
<script src="/assets/vendor/markercluster-1.5.3/leaflet.markercluster.js"></script>
<script src="/assets/js/dashboard/widgets.js?v=<?= $v ?>"></script>
<script src="/assets/js/dashboard/map.js?v=<?= $v ?>"></script>
<script src="/assets/js/dashboard/core.js?v=<?= $v ?>"></script>
<script src="/assets/js/dashboard/noc.js?v=<?= $v ?>"></script>
<?php require_once __DIR__ . '/inc/footer.php'; ?>
