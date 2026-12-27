<?php
/**
 * Customer portal: one firewall (msp.tenant_logins). Status, versions and update state, and its open alerts. Another
 * customer's firewall answers 404, exactly like one that does not exist.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/data.php';
require_once __DIR__ . '/../inc/portal/shell.php';

$account = customer_portal_require();
$id = portal_query_id();
$f = $id > 0 ? portal_firewall($account['customer_id'], $id) : null;
if ($f === null) {
    customer_portal_not_found('firewall', $id);
}
$alerts = portal_open_alerts($account['customer_id'], $f['id']);
$platform = $f['platform_family'] === 'pfsense' ? 'pfSense' : 'OPNsense';

portal_start((string)$f['hostname'], 'portal/index.php', $account);
?>
<div class="row g-3">
  <div class="col-lg-5"><div class="card h-100"><div class="card-header"><h2 class="h6 mb-0">Status</h2></div><div class="card-body">
    <dl class="portal-dl">
      <dt>Status</dt><dd><?= portal_live_badge($f['live']) ?></dd>
      <dt>Last check-in</dt><dd><?= portal_e(portal_when($f['seen'])) ?></dd>
      <dt>Site</dt><dd><?= portal_e($f['site_name'] ?: '-') ?></dd>
      <dt>Platform</dt><dd><?= portal_e(trim($platform . ' ' . ($f['os_version'] ?? ''))) ?></dd>
      <dt>Agent</dt><dd><?= portal_e($f['agent_version'] ?: '-') ?></dd>
      <dt>Updates</dt><dd><?= portal_e(portal_update_text($f)) ?></dd>
      <dt>Last update check</dt><dd><?= portal_e(portal_when($f['last_update_check'])) ?></dd>
    </dl>
  </div></div></div>
  <div class="col-lg-7"><div class="card h-100"><div class="card-header"><h2 class="h6 mb-0">Open alerts</h2></div><div class="card-body">
    <?php portal_alerts_table($alerts, false); ?>
  </div></div></div>
</div>
<p class="mt-3"><a href="/portal/index.php">&larr; All firewalls</a></p>
<?php portal_end();
