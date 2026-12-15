<?php
/**
 * Customer-ready exposure report (3.99.0): one page per customer, printable, in plain language. Shows each firewall's
 * risk score and band, what contributes, what was not assessed, accepted risks, and the recommended next steps with
 * their estimated improvement. Built from the stored assessments; nothing internal (keys, addresses of OPNManager,
 * configuration contents) is included beyond what each finding's evidence names.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/exposure.php';
require_permission('security.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$cid = (int)($_GET['customer'] ?? 0);
if (!$cid || !scope_can_customer($cid)) {
    http_response_code(404);
    exit('Customer not found');
}
$q = db()->prepare('SELECT name FROM customers WHERE id = ?');
$q->execute([$cid]);
$cname = (string)$q->fetchColumn();
$fleet = exposure_fleet($cid);
$assessed = array_filter($fleet, fn($f) => $f['score'] !== null);
$avg = $assessed ? (int)round(array_sum(array_column($assessed, 'score')) / count($assessed)) : null;
$steps = [];
foreach ($assessed as $f) {
    foreach (json_decode((string)$f['findings'], true)['findings'] ?? [] as $x) {
        $steps[$x['key']]['title'] = $x['title'];
        $steps[$x['key']]['remediation'] = $x['remediation'];
        $steps[$x['key']]['points'] = ($steps[$x['key']]['points'] ?? 0) + $x['points'];
        $steps[$x['key']]['firewalls'][] = $f['hostname'];
    }
}
uasort($steps, fn($a, $b) => $b['points'] <=> $a['points']);
$page_title = 'Security exposure report: ' . $cname;
include __DIR__ . '/inc/header.php';
?>
<div class="page-header d-print-none"><h1>Exposure report</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_exposure.php?customer=<?= $cid ?>">Back</a>
    <button class="btn btn-primary" type="button" onclick="window.print()"><i class="fas fa-print" aria-hidden="true"></i>Print or save as PDF</button></div>
  <p class="page-description">A printable summary of each firewall's exposure for this customer.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<article class="card card-body">
  <h2 class="mb-1">Security exposure: <?= $h($cname) ?></h2>
  <p class="text-muted">Prepared <?= $h(date('j F Y')) ?>. Scores run from 0 (lowest assessed risk) to 100 (highest): Low 0-19, Guarded 20-39, Elevated 40-59,
    High 60-79, Critical 80-100. They are worked out from each firewall's configuration and its management records, without scanning; anything that could not be
    checked counts as risk rather than as safe.</p>
  <p class="fs-5"><?= $avg === null ? 'No firewall has been assessed yet.' : 'Average score across ' . count($assessed) . ' firewall(s): <strong>' . $avg . '</strong> (' . $h(exposure_band($avg)) . ').' ?></p>
  <h3 class="h5 mt-3">Firewalls</h3>
  <table class="table"><thead><tr><th scope="col">Firewall</th><th scope="col" class="num">Score</th><th scope="col">Band</th><th scope="col">Confidence</th><th scope="col">Assessed</th></tr></thead><tbody>
  <?php foreach ($fleet as $f): ?><tr><td><?= $h($f['hostname']) ?></td><td class="num"><?= $f['score'] === null ? '-' : (int)$f['score'] ?></td>
    <td><?= $h($f['band'] ?? 'Not assessed') ?></td><td><?= $h($f['confidence'] ? ucfirst($f['confidence']) . ' (' . (int)$f['coverage_pct'] . '% of checks)' : '-') ?></td>
    <td class="small"><?= $h($f['computed_at'] ?? '-') ?></td></tr><?php endforeach; ?></tbody></table>
  <h3 class="h5 mt-3">Recommended next steps</h3>
  <?php if (!$steps): ?><p>No findings from the checks that could be made.</p><?php else: ?>
  <ol><?php foreach ($steps as $s): ?><li class="mb-2"><strong><?= $h($s['title']) ?></strong> on <?= $h(implode(', ', array_unique($s['firewalls']))) ?>.
    <?= $h($s['remediation']) ?> <span class="text-muted">Estimated improvement: <?= $h(round($s['points'])) ?> point(s) in total.</span></li><?php endforeach; ?></ol>
  <?php endif; ?>
  <p class="small text-muted mt-3">Accepted risks are listed per firewall in OPNManager and do not count toward the score while their acceptance is in force.</p>
</article>
<?php include __DIR__ . '/inc/footer.php'; ?>
