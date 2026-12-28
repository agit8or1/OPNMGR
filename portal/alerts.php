<?php
/** Customer portal: open alerts of the customer's firewalls (msp.tenant_logins). Read-only. */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/data.php';
require_once __DIR__ . '/../inc/portal/shell.php';

$account = customer_portal_require();
$alerts = portal_open_alerts($account['customer_id']);
$counts = portal_alert_counts($alerts);

portal_start('Alerts', 'portal/alerts.php', $account);
?>
<p class="text-muted"><?= (int)$counts['total'] ?> open: <?= (int)$counts['critical'] ?> critical, <?= (int)$counts['warning'] ?> warning,
  <?= (int)$counts['info'] ?> info. "Being handled" means your service provider has picked the alert up.</p>
<div class="card"><div class="card-body">
  <?php portal_alerts_table($alerts); ?>
</div></div>
<?php portal_end();
