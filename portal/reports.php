<?php
/** Customer portal: reports staff published to this customer (msp.tenant_logins). Read-only. */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/data.php';
require_once __DIR__ . '/../inc/portal/shell.php';

$account = customer_portal_require();
$reports = portal_reports($account['customer_id']);

portal_start('Reports', 'portal/reports.php', $account);
?>
<div class="card"><div class="card-body">
<?php if (!$reports): ?>
  <p class="text-muted mb-0">No reports have been published to you yet.</p>
<?php else: ?>
  <div class="table-responsive"><table class="table table-sm align-middle mb-0">
    <thead><tr><th scope="col">Report</th><th scope="col">Covers</th><th scope="col">Period</th><th scope="col">Generated</th><th scope="col">Downloads</th></tr></thead>
    <tbody>
    <?php foreach ($reports as $r): $id = (int)$r['id']; ?>
      <tr>
        <td><a href="/portal/report.php?id=<?= $id ?>"><?= portal_e($r['title']) ?></a></td>
        <td><?= portal_e(ucfirst((string)$r['report_type'])) ?></td>
        <td><?= portal_e(portal_period($r)) ?></td>
        <td><?= portal_e(portal_when($r['generated_at'])) ?></td>
        <td><?php if ($r['pdf_path']): ?><a href="/portal/report.php?id=<?= $id ?>&amp;fmt=pdf">PDF</a> &middot; <?php endif; ?><a href="/portal/report.php?id=<?= $id ?>&amp;fmt=csv">CSV</a></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
<?php endif; ?>
</div></div>
<?php portal_end();
