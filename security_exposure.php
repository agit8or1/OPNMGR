<?php
/**
 * Security Center > Exposure and risk (3.99.0).
 *   (no id)          fleet: highest-risk firewalls first, band, trend over 7 days, confidence, top finding
 *   ?firewall=ID     one firewall: score, band, coverage, confidence, every contribution with evidence and the fix,
 *                    checks that could not be made, accepted risks, history
 *   ?weights=1       scoring weights (administrators)
 * 0 is the lowest assessed risk and 100 the highest. Assessments use OPNManager's own data only: no scanning.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/exposure.php';
require_permission('security.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$canAccept = can('security.exposure_accept');
$canWeights = can('security.manage');
$fid = (int)($_GET['firewall'] ?? 0);
$customer = (int)($_GET['customer'] ?? 0);
$notice = null;
$noticeType = 'info';
if ($fid) {
    require_firewall_scope($fid);
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $a = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif ($a === 'auto' && $canWeights) {
        // 3.144.0: automatic assessment, off by default.
        exposure_set_auto(($_POST['on'] ?? '') === '1');
        [$notice, $noticeType] = [exposure_auto_enabled() ? 'Automatic assessment is on: every firewall is assessed every 6 hours.' : 'Automatic assessment is off. Use Assess now when you want a fresh score.', 'success'];
    } elseif ($a === 'weights' && $canWeights) {
        exposure_set_weights((array)($_POST['w'] ?? []), (int)($_POST['unknown_share'] ?? 50));
        [$notice, $noticeType] = ['Weights saved. Scores change at the next assessment (or Assess now).', 'success'];
    } elseif (in_array($a, ['assess', 'accept', 'revoke'], true) && $canAccept) {
        if ($a === 'assess') {
            $ids = $fid ? [$fid] : array_column(exposure_fleet($customer ?: null), 'id');
            foreach ($ids as $i) { try { exposure_store((int)$i); } catch (Throwable $e) { error_log('exposure assess: ' . $e->getMessage()); } }
            [$notice, $noticeType] = ['Assessed ' . count($ids) . ' firewall(s).', 'success'];
        } elseif ($a === 'accept' && $fid) {
            $r = exposure_accept($fid, (string)($_POST['finding'] ?? ''), (string)($_POST['reason'] ?? ''), (string)($_POST['owner'] ?? ''), trim((string)($_POST['expires_at'] ?? '')) ?: null);
            if ($r['ok']) { exposure_store($fid); }
            [$notice, $noticeType] = $r['ok'] ? ['Risk accepted; it no longer counts toward the score while in force.', 'success'] : [$r['error'], 'danger'];
        } elseif ($a === 'revoke' && $fid) {
            $q = db()->prepare('SELECT firewall_id FROM exposure_accepted_risks WHERE id = ?');
            $q->execute([(int)($_POST['id'] ?? 0)]);
            $r = (int)$q->fetchColumn() === $fid ? exposure_accept_revoke((int)$_POST['id']) : ['ok' => false, 'error' => 'Not found'];
            if ($r['ok']) { exposure_store($fid); }
            [$notice, $noticeType] = $r['ok'] ? ['Acceptance withdrawn.', 'success'] : [$r['error'], 'danger'];
        }
    } else {
        [$notice, $noticeType] = ['Your role does not permit this.', 'danger'];
    }
}
$bandTone = ['Low' => 'success', 'Guarded' => 'info', 'Elevated' => 'warning', 'High' => 'danger', 'Critical' => 'danger'];
$actionLink = fn(string $a, int $fw) => match ($a) {
    'profiles' => "/security_profiles.php?firewall={$fw}#deploy", 'feeds' => '/security_feeds.php', 'updates' => '/fleet_updates.php',
    'drift' => '/config_drift.php', 'backups' => "/firewall_details.php?id={$fw}#backups", default => "/firewall_details.php?id={$fw}",
};
$csrf = csrf_token();
$hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '">';
$page_title = 'Exposure and risk';
include __DIR__ . '/inc/header.php';

if (isset($_GET['weights'])):
    $checks = exposure_checks();
    $w = exposure_weights();
    $shareRaw = db()->query("SELECT value FROM settings WHERE name = 'exposure_unknown_share'")->fetchColumn();
    $share = $shareRaw === false || $shareRaw === '' ? 50 : (int)$shareRaw;
?>
<div class="page-header"><h1>Risk scoring weights</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_exposure.php">Back</a></div>
  <p class="page-description">Points each finding adds to a firewall's score (0 to 100 per finding; the score is capped at 100). Findings that can occur several
    times add their weight per occurrence up to their cap.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>
<form method="post" class="card card-body"><?= $hidden ?><input type="hidden" name="action" value="weights">
  <table class="table"><thead><tr><th scope="col">Finding</th><th scope="col">Category</th><th scope="col">Default</th><th scope="col">Weight</th><th scope="col">Cap</th></tr></thead><tbody>
  <?php foreach ($checks as $k => $c): ?><tr><td><?= $h($c['title']) ?></td><td class="small"><?= $h($c['category']) ?></td><td class="num"><?= (int)$c['weight'] ?></td>
    <td><label class="visually-hidden" for="w-<?= $h($k) ?>">Weight for <?= $h($c['title']) ?></label>
      <input class="form-control form-control-sm input-w-narrow" type="number" min="0" max="100" id="w-<?= $h($k) ?>" name="w[<?= $h($k) ?>]" value="<?= (int)$w[$k]['weight'] ?>" <?= $canWeights ? '' : 'disabled' ?>></td>
    <td class="num small"><?= (int)$w[$k]['cap'] ?></td></tr><?php endforeach; ?>
  </tbody></table>
  <label class="form-label" for="w-unknown">Share of a check's weight added when it cannot be assessed (unknown is never counted as safe)</label>
  <div class="input-group mb-3 input-w-medium"><input class="form-control" type="number" min="0" max="100" id="w-unknown" name="unknown_share" value="<?= $share ?>" <?= $canWeights ? '' : 'disabled' ?>><span class="input-group-text">%</span></div>
  <?php if ($canWeights): ?><div><button class="btn btn-primary">Save weights</button></div><?php endif; ?>
</form>
<?php
elseif ($fid):
    $fw = platform_firewall($fid);
    $q = db()->prepare('SELECT * FROM exposure_assessments WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
    $q->execute([$fid]);
    $last = $q->fetch(PDO::FETCH_ASSOC);
    $a = $last ? json_decode((string)$last['findings'], true) + $last : null;
    $hist = exposure_history($fid, 60);
    $acc = db()->prepare('SELECT * FROM exposure_accepted_risks WHERE firewall_id = ? AND revoked_at IS NULL ORDER BY created_at DESC');
    $acc->execute([$fid]);
    $accepted = $acc->fetchAll(PDO::FETCH_ASSOC);
?>
<div class="page-header"><h1>Exposure: <?= $h($fw['hostname']) ?></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_exposure.php">All firewalls</a>
    <?php if ($canAccept): ?><form method="post" class="d-inline"><?= $hidden ?><input type="hidden" name="action" value="assess"><button class="btn btn-secondary">Assess now</button></form><?php endif; ?></div>
  <p class="page-description">From the firewall's newest configuration backup and OPNManager's records. 0 is the lowest assessed risk, 100 the highest.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>
<?php if (!$a): ?><div class="empty-state"><div class="empty-title">Not assessed yet</div><div>Use Assess now, or wait for the next scheduled assessment.</div></div>
<?php else: ?>
<div class="row g-3 mb-3">
  <div class="col-md-3"><div class="card card-body text-center"><div class="kpi-label">Risk score</div><div class="kpi-value"><?= (int)$a['score'] ?></div>
    <span class="status-badge tone-<?= $bandTone[$a['band']] ?? 'neutral' ?> mx-auto"><?= $h($a['band']) ?></span></div></div>
  <div class="col-md-3"><div class="card card-body text-center"><div class="kpi-label">Coverage</div><div class="kpi-value"><?= (int)$a['coverage_pct'] ?>%</div><div class="small text-muted">checks that could be made</div></div></div>
  <div class="col-md-3"><div class="card card-body text-center"><div class="kpi-label">Confidence</div><div class="kpi-value"><?= $h(ucfirst($a['confidence'])) ?></div><div class="small text-muted">data coverage and freshness</div></div></div>
  <div class="col-md-3"><div class="card card-body text-center"><div class="kpi-label">If all fixed</div><div class="kpi-value"><?= max(0, (int)$a['score'] - (int)round(array_sum(array_column($a['findings'], 'points')))) ?></div><div class="small text-muted">estimated score</div></div></div>
</div>
<section class="card mb-3" aria-labelledby="f-title"><div class="card-header"><h2 class="section-title mb-0" id="f-title">What adds to the score</h2></div>
  <?php if (!$a['findings']): ?><div class="card-body text-muted">Nothing found by the checks that could be made.</div><?php else: ?>
  <div class="table-responsive" role="region" aria-label="Findings" tabindex="0"><table class="table mb-0">
    <thead><tr><th scope="col">Finding</th><th scope="col">Evidence</th><th scope="col" class="num">Points</th><th scope="col">How to fix (estimated improvement)</th></tr></thead><tbody>
    <?php foreach ($a['findings'] as $f): ?><tr>
      <td class="fw-medium"><?= $h($f['title']) ?><div class="small text-muted"><?= $h($f['category']) ?></div></td>
      <td class="small"><?php foreach (array_slice($f['evidence'], 0, 4) as $e): ?><div><?= $h($e) ?></div><?php endforeach; ?><?= $f['count'] > 4 ? '<div class="text-muted">and ' . ((int)$f['count'] - 4) . ' more</div>' : '' ?></td>
      <td class="num"><?= $h($f['points']) ?></td>
      <td class="small"><?= $h($f['remediation']) ?> <a href="<?= $h($actionLink($f['action'], $fid)) ?>">Fix</a> <span class="text-muted">(-<?= $h($f['points']) ?>)</span>
        <?php if ($canAccept): ?><details class="mt-1"><summary class="small">Accept this risk</summary>
          <form method="post" class="vstack gap-1 mt-1"><?= $hidden ?><input type="hidden" name="action" value="accept"><input type="hidden" name="finding" value="<?= $h($f['key']) ?>">
            <label class="visually-hidden" for="ar-<?= $h($f['key']) ?>">Reason</label><input class="form-control form-control-sm" id="ar-<?= $h($f['key']) ?>" name="reason" placeholder="Reason" required minlength="5">
            <label class="visually-hidden" for="ao-<?= $h($f['key']) ?>">Owner</label><input class="form-control form-control-sm" id="ao-<?= $h($f['key']) ?>" name="owner" placeholder="Owner" required>
            <label class="visually-hidden" for="ae-<?= $h($f['key']) ?>">Until</label><input class="form-control form-control-sm" type="date" id="ae-<?= $h($f['key']) ?>" name="expires_at">
            <button class="btn btn-sm btn-secondary">Accept</button></form></details><?php endif; ?></td>
    </tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<?php if ($a['unknown']): ?>
<?php // 3.113.0: published services inventory - where each one is hosted, and what restricts it on the firewall.
  $svcList = (array)($a['services'] ?? []);
  $siteName = '';
  if (!empty($fw['site_id'])) { $sq = db()->prepare('SELECT name FROM sites WHERE id = ?'); $sq->execute([(int)$fw['site_id']]); $siteName = (string)$sq->fetchColumn(); }
  $hosted = trim(implode(' · ', array_filter([$siteName, (string)($fw['location_label'] ?? '')])));
  $canGeo = can('template.manage');   // what saving a restriction needs (security_geo.php save_template)
  if ($svcList): ?>
<section class="card mb-3" aria-labelledby="svc-title"><div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="svc-title">Published services</h2>
  <span class="small text-muted ms-auto">Hosted at <?= $h($hosted !== '' ? $hosted : 'an unrecorded location') ?></span></div>
  <div class="table-responsive" role="region" aria-label="Published services" tabindex="0"><table class="table table-sm mb-0">
    <thead><tr><th scope="col">Service</th><th scope="col">Forwarded to</th><th scope="col">Restriction</th><th scope="col"><span class="visually-hidden">Fix</span></th></tr></thead><tbody>
    <?php foreach ($svcList as $sv): $label = ($sv['port'] !== '' ? $sv['port'] : 'any port') . '/' . $sv['protocol'];
      $geoQ = http_build_query(['firewall' => $fid, 'ports' => $sv['port'], 'destinations' => $sv['target'], 'service_key' => 'svc' . preg_replace('/[^0-9]/', '', (string)$sv['port'])]); ?>
      <tr><td><span class="fw-medium"><?= $h($label) ?></span><?= $sv['sensitive'] ? ' <span class="status-badge tone-danger">' . $h(implode(', ', (array)$sv['sensitive'])) . '</span>' : '' ?>
            <?= $sv['description'] !== '' ? '<div class="small text-muted">' . $h($sv['description']) . '</div>' : '' ?></td>
          <td class="font-monospace small"><?= $h($sv['target'] ?: '?') ?></td>
          <td><?= match ($sv['restriction'] ?? null) {
                'country' => '<span class="status-badge tone-success">Country-restricted</span>',
                'vpn_only' => '<span class="status-badge tone-success">VPN only</span>',
                default => '<span class="status-badge tone-warning">Open to the internet</span>' } ?></td>
          <td class="text-end text-nowrap"><?php if (($sv['restriction'] ?? null) === null && $canGeo && $sv['port'] !== ''): ?>
            <a class="btn btn-sm btn-secondary" href="/security_geo.php?<?= $h($geoQ) ?>" title="Open a country restriction for this service, prefilled">Restrict by country</a>
            <a class="btn btn-sm btn-secondary" href="/security_geo.php?<?= $h($geoQ . '&vpn_only=1') ?>" title="Open a VPN-only restriction for this service, prefilled">VPN only</a>
          <?php endif; ?></td></tr>
    <?php endforeach; ?>
  </tbody></table></div></section>
<?php endif; ?>
<section class="card mb-3" aria-labelledby="u-title"><div class="card-header"><h2 class="section-title mb-0" id="u-title">Not assessed (counted as risk, not as safe)</h2></div>
  <ul class="list-group list-group-flush"><?php foreach ($a['unknown'] as $u): ?><li class="list-group-item small"><?= $h($u['title']) ?>: <?= $h($u['why']) ?> <span class="text-muted">(+<?= $h($u['points']) ?>)</span></li><?php endforeach; ?></ul></section>
<?php endif; ?>
<div class="row g-3">
  <div class="col-lg-6"><section class="card mb-3" aria-labelledby="ac-title"><div class="card-header"><h2 class="section-title mb-0" id="ac-title">Accepted risks</h2></div><div class="card-body">
    <?php if (!$accepted): ?><p class="small text-muted mb-0">None.</p><?php endif; ?>
    <ul class="list-unstyled mb-0"><?php foreach ($accepted as $r): $live = !$r['expires_at'] || strtotime($r['expires_at']) > time(); ?>
      <li class="small mb-2"><strong><?= $h(exposure_checks()[$r['finding_key']]['title'] ?? $r['finding_key']) ?></strong> <?= $live ? '' : '<span class="status-badge tone-warning">expired</span>' ?>
        <div class="text-muted"><?= $h($r['reason']) ?> · <?= $h($r['owner']) ?><?= $r['expires_at'] ? ' · until ' . $h($r['expires_at']) : '' ?></div>
        <?php if ($canAccept && $live): ?><form method="post"><?= $hidden ?><input type="hidden" name="action" value="revoke"><input type="hidden" name="id" value="<?= (int)$r['id'] ?>"><button class="btn btn-link btn-sm p-0">Withdraw</button></form><?php endif; ?></li>
    <?php endforeach; ?></ul></div></section></div>
  <div class="col-lg-6"><section class="card mb-3" aria-labelledby="h-title"><div class="card-header"><h2 class="section-title mb-0" id="h-title">History</h2></div><div class="card-body">
    <?php if (count($hist) > 1): $wd = 560; $ht = 80; $n = count($hist); ?>
    <svg viewBox="0 0 <?= $wd ?> <?= $ht ?>" class="w-100" role="img" aria-label="Risk score history: <?= $h(implode(', ', array_column($hist, 'score'))) ?>">
      <polyline fill="none" stroke="var(--cs-color-chart-1)" stroke-width="2" points="<?= $h(implode(' ', array_map(fn($i, $r) => round($i * ($wd - 10) / max(1, $n - 1) + 5) . ',' . round($ht - 5 - $r['score'] * ($ht - 10) / 100), array_keys($hist), $hist))) ?>"/></svg>
    <?php endif; ?>
    <ul class="list-unstyled small mb-0"><?php foreach (array_slice(array_reverse($hist), 0, 6) as $r): ?><li><?= $h($r['computed_at']) ?>: <?= (int)$r['score'] ?> (<?= $h($r['band']) ?>, <?= $h($r['confidence']) ?> confidence)</li><?php endforeach; ?></ul>
  </div></section></div>
</div>
<?php endif; ?>
<?php
else:
    $fleet = exposure_fleet($customer ?: null);
    [$cw, $cp] = scope_sql('c.id');
    $cq = db()->prepare("SELECT id, name FROM customers c WHERE {$cw} ORDER BY name");
    $cq->execute($cp);
    $customers = $cq->fetchAll(PDO::FETCH_ASSOC);
    $bands = array_count_values(array_filter(array_column($fleet, 'band')));
?>
<div class="page-header"><h1>Exposure and risk</h1>
  <div class="page-actions">
    <?php if ($canAccept): ?><form method="post" class="d-inline"><?= $hidden ?><input type="hidden" name="action" value="assess"><button class="btn btn-secondary">Assess now</button></form><?php endif; ?>
    <a class="btn btn-secondary" href="/security_exposure.php?weights=1">Weights</a>
    <?php if ($customer): ?><a class="btn btn-secondary" href="/security_exposure_report.php?customer=<?= $customer ?>">Customer report</a><?php endif; ?></div>
  <p class="page-description">What each firewall exposes to the internet and which protections are missing, from configuration backups and OPNManager's records only.
    0 is the lowest assessed risk, 100 the highest. Checks that cannot be made count as risk, never as safe.</p></div>
<?php $autoOn = exposure_auto_enabled(); $lastAt = db()->query('SELECT MAX(computed_at) FROM exposure_assessments')->fetchColumn(); ?>
<div class="d-flex flex-wrap align-items-center gap-2 mb-3 small">
  <span>Automatic assessment: <span class="status-badge tone-<?= $autoOn ? 'success' : 'neutral' ?>"><?= $autoOn ? 'On, every 6 hours' : 'Off' ?></span></span>
  <span class="text-muted">Last assessed <?= $lastAt ? $h(substr((string)$lastAt, 0, 16)) : 'never' ?>.<?= $autoOn ? '' : ($canAccept ? ' Scores change only when you press Assess now.' : ' Scores change only when an administrator assesses again.') ?></span>
  <?php if ($canWeights): ?><form method="post" class="d-inline"><?= $hidden ?><input type="hidden" name="action" value="auto"><input type="hidden" name="on" value="<?= $autoOn ? '0' : '1' ?>">
    <button class="btn btn-sm btn-outline-secondary"><?= $autoOn ? 'Turn automatic off' : 'Turn automatic on' ?></button></form><?php endif; ?>
</div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>
<form method="get" class="row g-2 mb-3" role="search" aria-label="Filter"><div class="col-md-4"><label class="visually-hidden" for="ex-c">Customer</label>
  <select class="form-select form-select-sm" id="ex-c" name="customer" data-autosubmit><option value="0">All customers</option>
  <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>" <?= $customer === (int)$c['id'] ? 'selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?></select></div></form>
<div class="d-flex flex-wrap gap-2 mb-3"><?php foreach (['Critical', 'High', 'Elevated', 'Guarded', 'Low'] as $b): ?>
  <span class="status-badge tone-<?= $bandTone[$b] ?>"><?= $h($b) ?>: <?= (int)($bands[$b] ?? 0) ?></span><?php endforeach; ?>
  <span class="status-badge tone-neutral">Not assessed: <?= count(array_filter($fleet, fn($f) => $f['score'] === null)) ?></span></div>
<div class="card"><div class="table-responsive" role="region" aria-label="Firewalls by risk" tabindex="0"><table class="table mb-0">
  <thead><tr><th scope="col">Firewall</th><th scope="col" class="num">Score</th><th scope="col">Band</th><th scope="col">7-day trend</th><th scope="col">Confidence</th><th scope="col">Largest contribution</th></tr></thead><tbody>
  <?php foreach ($fleet as $f): $fs = $f['findings'] ? (json_decode((string)$f['findings'], true)['findings'][0] ?? null) : null; ?><tr>
    <td><a href="/security_exposure.php?firewall=<?= (int)$f['id'] ?>"><?= $h($f['hostname']) ?></a><div class="small text-muted"><?= $h($f['customer_name'] ?? '') ?></div></td>
    <td class="num fw-semibold"><?= $f['score'] === null ? '<span class="text-muted">-</span>' : (int)$f['score'] ?></td>
    <td><?= $f['band'] ? '<span class="status-badge tone-' . ($bandTone[$f['band']] ?? 'neutral') . '">' . $h($f['band']) . '</span>' : '<span class="text-muted">Not assessed</span>' ?></td>
    <td class="small"><?php if ($f['score'] !== null && $f['score_7d'] !== null): $d = (int)$f['score'] - (int)$f['score_7d']; ?><?= $d > 0 ? '<span class="text-danger">+' . $d . ' worse</span>' : ($d < 0 ? '<span class="text-success">' . $d . ' better</span>' : 'unchanged') ?><?php else: ?><span class="text-muted">-</span><?php endif; ?></td>
    <td class="small"><?= $f['confidence'] ? $h(ucfirst($f['confidence'])) . ' (' . (int)$f['coverage_pct'] . '%)' : '-' ?></td>
    <td class="small"><?= $fs ? $h($fs['title']) . ' <span class="text-muted">(+' . $h($fs['points']) . ')</span>' : '<span class="text-muted">-</span>' ?></td>
  </tr><?php endforeach; ?></tbody></table></div></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
