<?php
/**
 * Administration > Design system (3.91.0): the MSPZero component showcase.
 *
 * Every shared component in the current theme and density, drawn from fixture text only: no request, no data from
 * this installation. Switch the theme and density from the top bar to compare. The palette lists each colour token
 * with the value this theme renders and its measured contrast against the surface.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('settings.manage');
$page_title = 'Design system';

$swatches = [
    'Surfaces' => ['bg-page', 'bg-surface', 'bg-raised', 'bg-sunken', 'bg-hover', 'bg-selected'],
    'Text' => ['text-primary', 'text-secondary', 'text-muted', 'text-link', 'text-disabled'],
    'Borders and focus' => ['border-subtle', 'border-default', 'border-strong', 'focus-ring'],
    'Actions' => ['action-primary-bg', 'action-primary-bg-hover', 'action-danger-bg', 'accent-solid'],
    'Navigation' => ['nav-bg', 'nav-hover', 'nav-active-bg', 'nav-text', 'nav-active-text', 'nav-active-indicator'],
];
$tones = ['success' => 'Healthy', 'warning' => 'Warning', 'danger' => 'Critical', 'info' => 'Information', 'pending' => 'Pending approval', 'neutral' => 'Unknown'];
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Design system</h1>
  <div class="page-actions">
    <span class="text-muted small align-self-center">Theme and density: top bar and account menu</span>
  </div>
  <p class="page-description">MSPZero shared design language (tokens from docs/ux/design-tokens.json). Fixture content only.</p>
</div>

<section class="mb-4" aria-labelledby="sc-colour">
  <h2 class="section-title" id="sc-colour">Colour</h2>
  <div class="row g-3">
    <?php foreach ($swatches as $group => $names): ?>
    <div class="col-md-6 col-xl-4">
      <div class="card"><div class="card-body">
        <h3 class="h6 mb-2"><?= htmlspecialchars($group) ?></h3>
        <table class="table table-sm mb-0 swatch-table">
          <tbody>
          <?php foreach ($names as $n): ?>
            <tr><td style="width:28px"><span class="swatch" style="background:var(--cs-color-<?= $n ?>)" aria-hidden="true"></span></td>
                <td><code>--cs-color-<?= $n ?></code></td><td class="text-end font-monospace small" data-token="--cs-color-<?= $n ?>"></td></tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      </div></div>
    </div>
    <?php endforeach; ?>
    <div class="col-md-6 col-xl-4">
      <div class="card"><div class="card-body">
        <h3 class="h6 mb-2">Contrast (measured in this theme)</h3>
        <table class="table table-sm mb-0" id="contrast-table"><thead><tr><th>Pair</th><th class="text-end">Ratio</th></tr></thead><tbody></tbody></table>
      </div></div>
    </div>
  </div>
</section>

<section class="mb-4" aria-labelledby="sc-status">
  <h2 class="section-title" id="sc-status">Status</h2>
  <div class="card"><div class="card-body d-flex flex-wrap gap-2 align-items-center">
    <?php foreach ($tones as $t => $label): ?><span class="status-badge tone-<?= $t ?>"><?= $label ?></span><?php endforeach; ?>
    <span class="ms-3"></span>
    <span class="badge bg-success">Online</span><span class="badge bg-warning">Degraded</span><span class="badge bg-danger">Offline</span>
    <span class="badge bg-info">Info</span><span class="badge bg-secondary">Draft</span><span class="badge bg-primary">New</span>
    <span class="ms-3"></span>
    <?php foreach (array_keys($tones) as $t): ?><span><span class="status-dot status-dot-<?= $t ?>" aria-hidden="true"></span><span class="small"><?= $t ?></span></span><?php endforeach; ?>
  </div></div>
</section>

<section class="mb-4" aria-labelledby="sc-type">
  <h2 class="section-title" id="sc-type">Typography (Inter)</h2>
  <div class="card"><div class="card-body">
    <div style="font-size:var(--cs-font-size-3xl);font-weight:600">Page title 26/32</div>
    <div style="font-size:var(--cs-font-size-2xl);font-weight:600">Page title compact 22/28</div>
    <div style="font-size:var(--cs-font-size-xl);font-weight:600">Dialog title 18/24</div>
    <div style="font-size:var(--cs-font-size-lg);font-weight:600">Section heading 16/24</div>
    <div>Body 14/20: fw-edge-01.example.net reported 3 open incidents.</div>
    <div class="small text-muted">Metadata 13/18: last check-in 2 minutes ago</div>
    <div style="font-size:var(--cs-font-size-xs)" class="text-muted">Caption 12/16</div>
    <div class="kpi-value tabular mt-2" style="font-size:var(--cs-font-size-kpi);font-weight:600">1,284</div>
    <code>198.51.100.24/32</code>
  </div></div>
</section>

<section class="mb-4" aria-labelledby="sc-buttons">
  <h2 class="section-title" id="sc-buttons">Buttons</h2>
  <div class="card"><div class="card-body d-flex flex-wrap gap-2 align-items-center">
    <button type="button" class="btn btn-primary">Save changes</button>
    <button type="button" class="btn btn-secondary">Cancel</button>
    <button type="button" class="btn btn-ghost"><i class="fas fa-rotate" aria-hidden="true"></i>Refresh</button>
    <button type="button" class="btn btn-danger">Delete firewall</button>
    <button type="button" class="btn btn-outline-danger">Revoke</button>
    <button type="button" class="btn btn-link">Learn more</button>
    <button type="button" class="btn btn-primary" disabled>Disabled</button>
    <button type="button" class="btn btn-primary" aria-busy="true" disabled><span class="spinner-border spinner-border-sm" aria-hidden="true"></span>Saving</button>
    <button type="button" class="btn btn-sm btn-secondary">Small</button>
    <button type="button" class="icon-button" aria-label="Edit" title="Edit"><i class="fas fa-pen" aria-hidden="true"></i></button>
    <button type="button" class="icon-button" aria-label="More actions" title="More actions"><i class="fas fa-ellipsis" aria-hidden="true"></i></button>
  </div></div>
</section>

<section class="mb-4" aria-labelledby="sc-kpi">
  <h2 class="section-title" id="sc-kpi">KPI tiles</h2>
  <div class="row g-3">
    <div class="col-6 col-lg-3"><div class="kpi-tile tone-danger"><div class="kpi-label">Critical alerts</div><div class="kpi-value">3</div><div class="kpi-meta">2 unacknowledged</div></div></div>
    <div class="col-6 col-lg-3"><div class="kpi-tile tone-success"><div class="kpi-label">Firewalls online</div><div class="kpi-value">42 / 44</div><div class="kpi-meta">2 offline</div></div></div>
    <div class="col-6 col-lg-3"><div class="kpi-tile"><div class="kpi-label">Blocked connections</div><div class="kpi-value">Not measured</div><div class="kpi-meta">Unavailable is not zero</div></div></div>
    <div class="col-6 col-lg-3"><div class="kpi-tile tone-warning"><div class="kpi-label">Feeds needing attention</div><div class="kpi-value">1</div><div class="kpi-meta">Held for review</div></div></div>
  </div>
</section>

<section class="mb-4" aria-labelledby="sc-table">
  <h2 class="section-title" id="sc-table">Table</h2>
  <div class="card"><div class="table-responsive" role="region" aria-label="Example firewalls" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col" aria-sort="ascending"><button type="button" class="sort-button">Firewall <i class="fas fa-arrow-up" aria-hidden="true"></i></button></th>
        <th scope="col">Customer / site</th><th scope="col">Status</th><th scope="col">Version</th><th scope="col" class="num text-end">Incidents</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
        <tr><td class="font-monospace">fw-edge-01</td><td>Example Corp / HQ</td><td><span class="status-badge tone-success">Online</span></td><td>26.7.1</td><td class="num text-end">0</td>
            <td class="text-end"><button type="button" class="icon-button" aria-label="Open fw-edge-01"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></td></tr>
        <tr><td class="font-monospace">fw-branch-02</td><td>Example Corp / Branch</td><td><span class="status-badge tone-danger">Offline</span></td><td>25.1.4</td><td class="num text-end">2</td>
            <td class="text-end"><button type="button" class="icon-button" aria-label="Open fw-branch-02"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></td></tr>
        <tr><td class="font-monospace">fw-lab-03</td><td>Lab</td><td><span class="status-badge tone-neutral">Unknown</span></td><td>2.7.2</td><td class="num text-end">0</td>
            <td class="text-end"><button type="button" class="icon-button" aria-label="Open fw-lab-03"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></td></tr>
      </tbody>
    </table>
  </div>
  <div class="card-footer d-flex justify-content-between align-items-center"><span class="small text-muted">3 of 3</span>
    <nav aria-label="Pagination"><ul class="pagination pagination-sm mb-0"><li class="page-item disabled"><span class="page-link">Previous</span></li><li class="page-item active" aria-current="page"><span class="page-link">1</span></li><li class="page-item disabled"><span class="page-link">Next</span></li></ul></nav></div>
  </div>
</section>

<section class="mb-4" aria-labelledby="sc-forms">
  <h2 class="section-title" id="sc-forms">Forms</h2>
  <div class="card"><div class="card-body">
    <div class="row g-3">
      <div class="col-md-4"><label class="form-label" for="sc-name">Firewall name</label><input class="form-control" id="sc-name" value="fw-edge-01"><div class="form-text">Shown in lists and alerts.</div></div>
      <div class="col-md-4"><label class="form-label" for="sc-sel">Customer</label><select class="form-select" id="sc-sel"><option>Example Corp</option><option>Lab</option></select></div>
      <div class="col-md-4"><label class="form-label" for="sc-bad">Address</label><input class="form-control is-invalid" id="sc-bad" value="not-an-ip" aria-describedby="sc-bad-msg"><div class="invalid-feedback" id="sc-bad-msg">Enter an IP address or CIDR.</div></div>
      <div class="col-md-4"><div class="form-check"><input class="form-check-input" type="checkbox" id="sc-chk" checked><label class="form-check-label" for="sc-chk">Log blocked connections</label></div></div>
      <div class="col-md-4"><label class="form-label" for="sc-ro">Read-only</label><input class="form-control" id="sc-ro" value="198.51.100.10" readonly></div>
    </div>
  </div></div>
</section>

<section class="mb-4" aria-labelledby="sc-feedback">
  <h2 class="section-title" id="sc-feedback">Alerts, tabs, dialogs, toasts and states</h2>
  <div class="row g-3">
    <div class="col-lg-6">
      <div class="alert alert-success"><i class="fas fa-circle-check me-2" aria-hidden="true"></i>Configuration applied and verified.</div>
      <div class="alert alert-warning"><i class="fas fa-triangle-exclamation me-2" aria-hidden="true"></i>The backup is 3 days old.</div>
      <div class="alert alert-danger"><i class="fas fa-circle-xmark me-2" aria-hidden="true"></i>Rollback failed on fw-branch-02.</div>
      <div class="alert alert-info mb-0"><i class="fas fa-circle-info me-2" aria-hidden="true"></i>Writing is limited to lab firewalls.</div>
    </div>
    <div class="col-lg-6">
      <div class="card"><div class="card-body">
        <ul class="nav nav-tabs mb-3" role="tablist">
          <li class="nav-item" role="presentation"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#sc-t1" type="button" role="tab" aria-selected="true">Summary</button></li>
          <li class="nav-item" role="presentation"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#sc-t2" type="button" role="tab" aria-selected="false">Interfaces</button></li>
        </ul>
        <div class="tab-content"><div class="tab-pane fade show active" id="sc-t1" role="tabpanel">Summary content.</div><div class="tab-pane fade" id="sc-t2" role="tabpanel">Interface content.</div></div>
        <div class="d-flex gap-2 mt-3">
          <button type="button" class="btn btn-secondary" data-bs-toggle="modal" data-bs-target="#sc-modal">Open dialog</button>
          <button type="button" class="btn btn-secondary" id="sc-toast-btn">Show toast</button>
          <button type="button" class="btn btn-secondary" data-bs-toggle="tooltip" title="Requires the administrator role">Tooltip</button>
          <button type="button" class="btn btn-outline-danger" id="sc-confirm" data-confirm="Delete fw-lab-03?&#10;Its history will be removed. This cannot be undone." onclick="document.getElementById('sc-confirm-result').textContent = 'Confirmed'">Confirm dialog</button>
          <span class="small text-muted align-self-center" id="sc-confirm-result" aria-live="polite">Not confirmed</span>
        </div>
      </div></div>
    </div>
    <div class="col-md-4"><div class="card"><div class="empty-state"><div class="empty-icon"><i class="fas fa-inbox" aria-hidden="true"></i></div><div class="empty-title">No incidents</div><div>Nothing needs attention. New alerts appear here.</div></div></div></div>
    <div class="col-md-4"><div class="error-state" role="alert"><strong>Could not load firewall health.</strong><div>The request timed out. Reloading is safe.</div></div></div>
    <div class="col-md-4"><div class="card"><div class="card-body" aria-busy="true"><span class="visually-hidden">Loading</span><span class="skeleton mb-2" style="width:60%"></span><span class="skeleton mb-2"></span><span class="skeleton" style="width:80%"></span></div></div></div>
  </div>
</section>

<div class="modal fade" id="sc-modal" tabindex="-1" aria-labelledby="sc-modal-title" aria-hidden="true">
  <div class="modal-dialog"><div class="modal-content">
    <div class="modal-header"><h2 class="modal-title" id="sc-modal-title">Delete firewall</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
    <div class="modal-body">fw-lab-03 and its history will be removed. This cannot be undone.</div>
    <div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button><button type="button" class="btn btn-danger" data-bs-dismiss="modal">Delete firewall</button></div>
  </div></div>
</div>
<div class="toast-container position-fixed bottom-0 end-0 p-3">
  <div id="sc-toast" class="toast" role="status" aria-live="polite"><div class="toast-header"><strong class="me-auto">Saved</strong><button type="button" class="btn-close" data-bs-dismiss="toast" aria-label="Close"></button></div><div class="toast-body">Template draft saved.</div></div>
</div>
<style>
.swatch { display:inline-block; width:18px; height:18px; border-radius: var(--cs-radius-sm); border: 1px solid var(--cs-color-border-default); vertical-align: middle; }
</style>
<script>
document.addEventListener('DOMContentLoaded', function () {
  function rgb(v) {
    var c = document.createElement('canvas').getContext('2d'); c.fillStyle = v; var h = c.fillStyle;
    if (h[0] !== '#') { var m = h.match(/[\d.]+/g); return m.slice(0, 3).map(Number); }
    return [1, 3, 5].map(function (i) { return parseInt(h.substr(i, 2), 16); });
  }
  function lum(c) { return c.map(function (x) { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }).reduce(function (a, x, i) { return a + x * [0.2126, 0.7152, 0.0722][i]; }, 0); }
  function ratio(a, b) { var l1 = lum(rgb(a)), l2 = lum(rgb(b)); return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); }
  function tok(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
  function draw() {
    document.querySelectorAll('[data-token]').forEach(function (el) { el.textContent = tok(el.getAttribute('data-token')); });
    var pairs = [['text-primary', 'bg-surface', 4.5], ['text-secondary', 'bg-surface', 4.5], ['text-muted', 'bg-page', 4.5], ['text-link', 'bg-surface', 4.5],
                 ['status-success-text', 'status-success-subtle', 4.5], ['status-warning-text', 'status-warning-subtle', 4.5], ['status-danger-text', 'status-danger-subtle', 4.5],
                 ['action-primary-text', 'action-primary-bg', 4.5], ['nav-text', 'nav-bg', 4.5], ['nav-active-text', 'nav-active-bg', 4.5], ['focus-ring', 'bg-surface', 3]];
    var tb = document.querySelector('#contrast-table tbody'); tb.innerHTML = '';
    pairs.forEach(function (p) {
      var r = ratio(tok('--cs-color-' + p[0]), tok('--cs-color-' + p[1]));
      var tr = document.createElement('tr');
      tr.innerHTML = '<td class="small">' + p[0] + ' on ' + p[1] + '</td><td class="text-end"><span class="status-badge ' + (r >= p[2] ? 'tone-success">' : 'tone-danger">') + r.toFixed(2) + ':1</span></td>';
      tb.appendChild(tr);
    });
  }
  draw();
  document.addEventListener('themechange', function () { setTimeout(draw, 0); });
  document.getElementById('sc-toast-btn').addEventListener('click', function () { bootstrap.Toast.getOrCreateInstance(document.getElementById('sc-toast')).show(); });
  document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(function (el) { new bootstrap.Tooltip(el); });
});
</script>
<?php include __DIR__ . '/inc/footer.php'; ?>
