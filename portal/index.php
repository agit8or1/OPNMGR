<?php
/**
 * Customer portal: overview (msp.tenant_logins, docs/CUSTOMER_PORTAL.md). Read-only; the customer's own firewalls,
 * open alerts and published reports only.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/data.php';
require_once __DIR__ . '/../inc/portal/shell.php';

$account = customer_portal_require();
$cid = $account['customer_id'];
$firewalls = portal_firewalls($cid);
$alerts = portal_open_alerts($cid);
$counts = portal_alert_counts($alerts);
$reports = array_slice(portal_reports($cid), 0, 5);
$live = array_count_values(array_column($firewalls, 'live'));
$updates = count(array_filter($firewalls, fn($f) => $f['updates_available']));
$down = ($live['offline'] ?? 0) + ($live['stale'] ?? 0);

$tiles = [
    ['Firewalls', count($firewalls), '', ($live['online'] ?? 0) . ' online'],
    ['Not checking in', $down, $down ? 'danger' : 'success', ($live['offline'] ?? 0) . ' offline, ' . ($live['stale'] ?? 0) . ' late'],
    ['Updates available', $updates, $updates ? 'warning' : 'success', 'Firmware or packages'],
    ['Open alerts', $counts['total'], $counts['critical'] ? 'danger' : ($counts['total'] ? 'warning' : 'success'),
        $counts['critical'] . ' critical, ' . $counts['warning'] . ' warning'],
];

portal_start('Overview', 'portal/index.php', $account);
?>
<div class="row g-3 mb-4">
  <?php foreach ($tiles as [$label, $value, $tone, $meta]): ?>
  <div class="col-6 col-lg-3"><div class="kpi-tile<?= $tone ? ' tone-' . $tone : '' ?>">
    <div class="kpi-label"><?= portal_e($label) ?></div><div class="kpi-value"><?= (int)$value ?></div><div class="kpi-meta"><?= portal_e($meta) ?></div>
  </div></div>
  <?php endforeach; ?>
</div>

<div class="card mb-4"><div class="card-header"><h2 class="h6 mb-0">Firewalls</h2></div><div class="card-body">
<?php if (!$firewalls): ?>
  <p class="text-muted mb-0">No firewalls are assigned to your account yet.</p>
<?php else: ?>
  <div class="table-responsive"><table class="table table-sm align-middle mb-0">
    <thead><tr><th scope="col">Firewall</th><th scope="col">Site</th><th scope="col">Status</th><th scope="col">Last check-in</th><th scope="col">Version</th><th scope="col">Updates</th></tr></thead>
    <tbody>
    <?php foreach ($firewalls as $f): ?>
      <tr>
        <td><a href="/portal/firewall.php?id=<?= (int)$f['id'] ?>"><?= portal_e($f['hostname']) ?></a></td>
        <td><?= portal_e($f['site_name'] ?? '') ?></td>
        <td><?= portal_live_badge($f['live']) ?></td>
        <td><?= portal_e(portal_when($f['seen'])) ?></td>
        <td><?= portal_e($f['os_version'] ?? '') ?></td>
        <td><?= portal_e(portal_update_text($f)) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
<?php endif; ?>
</div></div>

<div class="row g-3">
  <div class="col-lg-8"><div class="card h-100"><div class="card-header d-flex justify-content-between align-items-center"><h2 class="h6 mb-0">Open alerts</h2><a href="/portal/alerts.php" class="small">All alerts</a></div><div class="card-body">
    <?php portal_alerts_table(array_slice($alerts, 0, 5)); ?>
  </div></div></div>
  <div class="col-lg-4"><div class="card h-100"><div class="card-header d-flex justify-content-between align-items-center"><h2 class="h6 mb-0">Latest reports</h2><a href="/portal/reports.php" class="small">All reports</a></div><div class="card-body">
    <?php if (!$reports): ?><p class="text-muted mb-0">No reports have been published to you yet.</p><?php else: ?>
    <ul class="list-unstyled mb-0">
      <?php foreach ($reports as $r): ?><li class="mb-2"><a href="/portal/report.php?id=<?= (int)$r['id'] ?>"><?= portal_e($r['title']) ?></a><div class="small text-muted"><?= portal_e(portal_period($r)) ?></div></li><?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </div></div></div>
</div>
<?php portal_end();
