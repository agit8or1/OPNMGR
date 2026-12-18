<?php
/**
 * Fleet > Sites (3.93.0): every site of every customer you can see, with add, edit and delete.
 *
 * A customer can have any number of sites (offices, data centres, branches); a firewall belongs to one customer and
 * optionally one of its sites. A site's address places its firewalls on the map. A site with firewalls assigned
 * cannot be deleted until they are moved. Customer scope applies to every read and write.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/customers.php';
require_once __DIR__ . '/inc/window_updates.php';
require_permission('customer.view');

$canManage = can('customer.manage');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$filterCustomer = (int)($_GET['customer'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif (!$canManage) {
        [$notice, $noticeType] = ['Your role does not permit changing sites.', 'danger'];
    } else {
        $siteId = (int)($_POST['site_id'] ?? 0);
        $siteCustomer = null;
        if ($siteId > 0) {
            $s = db()->prepare('SELECT customer_id FROM sites WHERE id = ?');
            $s->execute([$siteId]);
            $siteCustomer = $s->fetchColumn();
        }
        $targetCustomer = (int)($_POST['customer_id'] ?? 0);
        $inScope = ($siteId === 0 || ($siteCustomer !== false && customers_scope_allows((int)$siteCustomer)))
                   && ($action === 'delete' || customers_scope_allows($targetCustomer));
        if (!$inScope) {
            [$notice, $noticeType] = ['Site or customer not found.', 'danger'];
        } elseif ($action === 'save') {
            $r = site_save($_POST, $siteId > 0 ? $siteId : null);
            if ($r['ok']) {
                wu_save_policy_from_post('site', (int)$r['id'], $_POST);
                $note = '';
                if (trim((string)($_POST['address'] ?? '')) !== '') {
                    require_once __DIR__ . '/inc/firewall_location.php';
                    $note = location_geocode((string)$_POST['address'])
                        ? ' Its firewalls are placed on the map at this address.'
                        : ' The address could not be found on the map; try street, city, postcode and country.';
                }
                [$notice, $noticeType] = ['Site ' . ($siteId > 0 ? 'updated' : 'added') . '.' . $note, 'success'];
            } else {
                [$notice, $noticeType] = [$r['error'], 'danger'];
            }
        } elseif ($action === 'delete') {
            $r = site_delete($siteId);
            [$notice, $noticeType] = $r['ok'] ? ['Site deleted.', 'success'] : ['Cannot delete: ' . $r['error'], 'danger'];
        }
    }
}

$customers = customer_list();
$sites = site_list($filterCustomer > 0 ? $filterCustomer : null);
$q = trim((string)($_GET['q'] ?? ''));
if ($q !== '') {
    $sites = array_values(array_filter($sites, fn($s) => stripos($s['name'] . ' ' . $s['customer_name'] . ' ' . ($s['address'] ?? '') . ' ' . ($s['code'] ?? ''), $q) !== false));
}
$filterName = '';
foreach ($customers as $c) {
    if ((int)$c['id'] === $filterCustomer) {
        $filterName = $c['name'];
    }
}
$page_title = 'Sites';
$csrf = csrf_token();
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Sites<?= $filterName !== '' ? ' <span class="text-muted fw-normal">· ' . $h($filterName) . '</span>' : '' ?></h1>
  <div class="page-actions">
    <?php if ($canManage): ?>
    <button type="button" class="btn btn-primary" data-bs-toggle="modal" data-bs-target="#siteModal" data-site-form><i class="fas fa-plus" aria-hidden="true"></i>Add site</button>
    <?php endif; ?>
  </div>
  <p class="page-description">A customer can have any number of sites. Each firewall belongs to a customer and, optionally, one of its sites; the site's address places it on the map.</p>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>

<form class="row g-2 mb-3" method="get" role="search" aria-label="Filter sites">
  <div class="col-md-4"><label class="visually-hidden" for="f-customer">Customer</label>
    <select class="form-select form-select-sm" id="f-customer" name="customer" data-autosubmit>
      <option value="0">All customers</option>
      <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>" <?= (int)$c['id'] === $filterCustomer ? 'selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?>
    </select></div>
  <div class="col-md-4"><label class="visually-hidden" for="f-q">Search</label>
    <input class="form-control form-control-sm" id="f-q" name="q" value="<?= $h($q) ?>" placeholder="Search name, address, code"></div>
  <div class="col-md-auto"><button class="btn btn-sm btn-secondary">Filter</button></div>
</form>

<div class="card">
  <?php if (!$sites): ?>
    <div class="empty-state"><div class="empty-icon"><i class="fas fa-location-dot" aria-hidden="true"></i></div>
      <div class="empty-title"><?= $q !== '' || $filterCustomer ? 'No sites match' : 'No sites yet' ?></div>
      <div><?= $canManage ? 'Use Add site to create the first one: an office, branch or data centre of a customer.' : 'Sites are created by administrators and technicians.' ?></div></div>
  <?php else: ?>
  <div class="table-responsive" role="region" aria-label="Sites" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Site</th><th scope="col">Customer</th><th scope="col">Address</th><th scope="col">Timezone</th>
        <th scope="col">Maintenance window</th><th scope="col" class="num text-end">Firewalls</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($sites as $s): $fwc = (int)$s['firewall_count']; ?>
        <tr>
          <td><span class="fw-medium"><?= $h($s['name']) ?></span><?= $s['code'] ? ' <span class="text-muted small">' . $h($s['code']) . '</span>' : '' ?>
            <?= (int)$s['is_active'] ? '' : ' <span class="status-badge tone-neutral">Inactive</span>' ?></td>
          <td><a href="/sites.php?customer=<?= (int)$s['customer_id'] ?>"><?= $h($s['customer_name']) ?></a></td>
          <td class="small"><?= $s['address'] ? $h($s['address']) : '<span class="text-muted">No address</span>' ?></td>
          <td class="small"><?= $s['timezone'] ? $h($s['timezone']) : '<span class="text-muted">-</span>' ?></td>
          <td class="small"><?= $s['maintenance_window_start'] ? $h(substr($s['maintenance_window_start'], 0, 5) . '–' . substr((string)$s['maintenance_window_end'], 0, 5) . ($s['maintenance_window_days'] ? ' (' . implode(', ', array_map(fn($x) => ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][(int)$x] ?? $x, explode(',', $s['maintenance_window_days']))) . ')' : '')) : '<span class="text-muted">-</span>' ?></td>
          <td class="num text-end"><a href="/search.php?q=<?= urlencode('site:"' . $s['name'] . '"') ?>"><?= $fwc ?></a></td>
          <td class="text-end text-nowrap">
            <?php if ($canManage): ?>
            <button type="button" class="icon-button" aria-label="Edit site <?= $h($s['name']) ?>" title="Edit" data-bs-toggle="modal" data-bs-target="#siteModal"
                    data-site="<?= $h(json_encode(array_intersect_key($s, array_flip(['id', 'customer_id', 'name', 'code', 'address', 'timezone', 'notes', 'is_active', 'maintenance_window_start', 'maintenance_window_end', 'maintenance_window_days', 'window_auto_update', 'window_auto_reboot'])))) ?>"
                    data-site-form><i class="fas fa-pen" aria-hidden="true"></i></button>
            <?php if ($fwc === 0): ?>
            <form method="post" class="d-inline" data-confirm="Delete the site <?= $h($s['customer_name'] . ' / ' . $s['name']) ?>?" data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="site_id" value="<?= (int)$s['id'] ?>">
              <button class="icon-button" aria-label="Delete site <?= $h($s['name']) ?>" title="Delete"><i class="fas fa-trash" aria-hidden="true"></i></button>
            </form>
            <?php else: ?>
            <span class="icon-button text-muted" title="<?= $fwc ?> firewall(s) are assigned: move them before deleting"><i class="fas fa-lock" aria-hidden="true"></i><span class="visually-hidden">Cannot delete: <?= $fwc ?> firewall(s) assigned</span></span>
            <?php endif; ?>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</div>

<?php if ($canManage): ?>
<div class="modal fade" id="siteModal" tabindex="-1" aria-labelledby="siteModalTitle" aria-hidden="true">
  <div class="modal-dialog"><div class="modal-content">
    <form method="post">
      <div class="modal-header"><h2 class="modal-title" id="siteModalTitle">Add site</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
      <div class="modal-body vstack gap-3">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="site_id" id="s-id" value="0">
        <div><label class="form-label" for="s-customer">Customer</label>
          <select class="form-select" id="s-customer" name="customer_id" required>
            <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>" <?= (int)$c['id'] === $filterCustomer ? 'selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?>
          </select></div>
        <div><label class="form-label" for="s-name">Site name</label><input class="form-control" id="s-name" name="name" required maxlength="255" placeholder="e.g. Head office, Dallas DC"></div>
        <div><label class="form-label" for="s-address">Address</label><input class="form-control" id="s-address" name="address" placeholder="Street, city, postcode, country">
          <div class="form-text">Places this site's firewalls on the map (looked up with OpenStreetMap).</div></div>
        <div class="row g-2">
          <div class="col-md-5"><label class="form-label" for="s-code">Site code</label><input class="form-control" id="s-code" name="code" maxlength="32"></div>
          <div class="col-md-7"><label class="form-label" for="s-tz">Timezone</label>
            <select class="form-select" id="s-tz" name="timezone"><option value="">Not set</option>
              <?php foreach (timezone_identifiers_list() as $tz): ?><option value="<?= $h($tz) ?>"><?= $h($tz) ?></option><?php endforeach; ?></select></div>
        </div>
        <div><label class="form-label" for="s-mws">Default maintenance window</label>
          <div class="input-group"><input type="time" class="form-control" id="s-mws" name="maintenance_window_start" aria-label="Window start">
            <span class="input-group-text">to</span><input type="time" class="form-control" id="s-mwe" name="maintenance_window_end" aria-label="Window end"></div>
          <div class="d-flex flex-wrap gap-2 mt-2" role="group" aria-label="Maintenance days (none ticked means every day)">
            <?php foreach (['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as $di => $dn): ?>
            <div class="form-check form-check-inline m-0"><input class="form-check-input s-day" type="checkbox" id="s-day<?= $di ?>" name="maintenance_window_days[]" value="<?= $di ?>"><label class="form-check-label" for="s-day<?= $di ?>"><?= $dn ?></label></div>
            <?php endforeach; ?>
          </div>
          <div class="form-text">No day ticked means every day. Firewall updates can run in this window (below, or from Fleet updates); it does not mute alerts, which the Maintenance page does.</div>
          <?= wu_policy_fields('s-wu', 'site') ?></div>
        <div><label class="form-label" for="s-notes">Notes</label><textarea class="form-control" id="s-notes" name="notes" rows="2"></textarea></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" id="s-active" name="is_active" value="1" checked><label class="form-check-label" for="s-active">Active</label></div>
      </div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button><button class="btn btn-primary" id="s-submit">Add site</button></div>
    </form>
  </div></div>
</div>
<script nonce="<?= csp_nonce() ?>">
function siteForm(btn) {
  var d = btn ? JSON.parse(btn.getAttribute('data-site')) : null;
  document.getElementById('siteModalTitle').textContent = d ? 'Edit site' : 'Add site';
  document.getElementById('s-submit').textContent = d ? 'Save site' : 'Add site';
  document.getElementById('s-id').value = d ? d.id : 0;
  if (d) { document.getElementById('s-customer').value = d.customer_id; }
  document.getElementById('s-name').value = d ? (d.name || '') : '';
  document.getElementById('s-address').value = d ? (d.address || '') : '';
  document.getElementById('s-code').value = d ? (d.code || '') : '';
  document.getElementById('s-tz').value = d ? (d.timezone || '') : '';
  document.getElementById('s-notes').value = d ? (d.notes || '') : '';
  document.getElementById('s-mws').value = d ? (d.maintenance_window_start || '').substring(0, 5) : '';
  document.getElementById('s-mwe').value = d ? (d.maintenance_window_end || '').substring(0, 5) : '';
  var days = d && d.maintenance_window_days ? String(d.maintenance_window_days).split(',') : [];
  document.querySelectorAll('.s-day').forEach(function (c) { c.checked = days.indexOf(c.value) !== -1; });
  document.getElementById('s-active').checked = d ? String(d.is_active) === '1' : true;
  var pv = function (v) { return v === null || v === undefined || v === '' ? 'inherit' : (String(v) === '1' ? 'on' : 'off'); };
  if (document.getElementById('s-wuAuto')) {
    document.getElementById('s-wuAuto').value = d ? pv(d.window_auto_update) : 'inherit';
    document.getElementById('s-wuReboot').value = d ? pv(d.window_auto_reboot) : 'inherit';
  }
}
// Add site (no data-site) and each row's Edit button fill the form before the modal opens.
document.querySelectorAll('[data-site-form]').forEach(function (b) {
  b.addEventListener('click', function () { siteForm(b.hasAttribute('data-site') ? b : null); });
});
</script>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
