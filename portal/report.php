<?php
/**
 * Customer portal: one published report (msp.tenant_logins). The stored, hash-verified files of inc/reports are served
 * as they are for staff (report_serve(): integrity check, restrictive CSP). A report of another customer, or one not
 * published to the portal, answers 404.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/portal/data.php';
require_once __DIR__ . '/../inc/portal/shell.php';
require_once __DIR__ . '/../inc/reports/actions.php';

$account = customer_portal_require();
$id = portal_query_id();
$rep = $id > 0 ? portal_report($account['customer_id'], $id) : null;
if ($rep === null) {
    customer_portal_not_found('report', $id);
}

$fmt = isset($_GET['frame']) ? 'html' : (string)($_GET['fmt'] ?? '');
if ($fmt !== '') {
    if (!in_array($fmt, ['html', 'csv', 'pdf'], true) || ($fmt === 'pdf' && !$rep['pdf_path'])) {
        customer_portal_not_found('report', $id);
    }
    report_audit('report.portal_view', ['object_type' => 'report', 'object_id' => $rep['id'], 'customer_id' => $account['customer_id'],
                 'message' => 'Customer portal: report opened (' . $fmt . ')']);
    report_serve($rep, $fmt, isset($_GET['frame']));
}

portal_start((string)$rep['title'], 'portal/reports.php', $account);
$rid = (int)$rep['id'];
?>
<div class="d-flex flex-wrap gap-2 align-items-center mb-3">
  <span class="text-muted"><?= portal_e(portal_period($rep)) ?> &middot; generated <?= portal_e(portal_when($rep['generated_at'])) ?></span>
  <span class="ms-auto"></span>
  <?php if ($rep['pdf_path']): ?><a class="btn btn-sm btn-primary" href="/portal/report.php?id=<?= $rid ?>&amp;fmt=pdf">PDF</a><?php endif; ?>
  <a class="btn btn-sm btn-outline-primary" href="/portal/report.php?id=<?= $rid ?>&amp;fmt=html">HTML</a>
  <a class="btn btn-sm btn-outline-primary" href="/portal/report.php?id=<?= $rid ?>&amp;fmt=csv">CSV</a>
</div>
<iframe src="/portal/report.php?id=<?= $rid ?>&amp;frame=1" sandbox="" class="portal-frame" title="Report"></iframe>
<p class="mt-3"><a href="/portal/reports.php">&larr; All reports</a></p>
<?php portal_end();
