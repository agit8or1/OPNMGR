<?php
/**
 * Rule analysis for one firewall (roadmap rules.analysis, rules.usage, rules.optimize), from the newest stored
 * configuration backup. Nothing here changes a firewall.
 *
 *   GET  ?id=N[&tab=findings|graph|usage|optimize][&window=30|60|90|180|365|custom&from=Y-m-d&to=Y-m-d][&type=T&severity=S]
 *   GET  ?id=N&export=csv|json          the findings (and, as JSON, the dependency graph)
 *   POST action=suppress|unsuppress     a finding hidden with owner, reason, review date and expiry (rules.optimize)
 *   POST action=plan                    selected proposals as one draft plan in the policy pipeline (rules.optimize)
 *   POST action=plan_delete             a separate deletion plan for rules an earlier plan disabled (rules.optimize)
 *
 * Viewing needs config.search (all roles, like the rule viewer) and the firewall's customer scope: another customer's
 * firewall is 404 for the page, the exports and every POST. Writes need rules.optimize and a valid CSRF token. A plan
 * only reaches the firewall after approval on the policy deployment page.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/export_attachment.php';
require_once __DIR__ . '/inc/rule_optimization.php';
require_permission('config.search');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$src = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$param = fn(string $k, int $max) => is_string($src[$k] ?? null) ? substr(trim($src[$k]), 0, $max) : '';
$id = (int)($src['id'] ?? 0);
require_firewall_scope($id);
$fw = platform_firewall($id);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$tab = in_array($param('tab', 10), ['findings', 'graph', 'usage', 'optimize'], true) ? $param('tab', 10) : 'findings';
$windowSel = $param('window', 8) ?: '90';
$from = $param('from', 10);
$to = $param('to', 10);
$bounds = rule_usage_window_bounds($windowSel, $from, $to);
$windowError = '';
if ($bounds === null) {
    $windowError = 'The custom window needs a start and an end date (YYYY-MM-DD), the start first, at most three years apart.';
    $windowSel = '90';
    $bounds = rule_usage_window_bounds('90');
}
$canOptimize = can('rules.optimize');

$notice = null;
$noticeType = 'info';
$planResult = null;
$load = fn() => rule_analysis_load($id, ['window' => $bounds]);
$data = $load();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $param('action', 16);
    // Every change needs rules.optimize (403 and audited otherwise), then a valid CSRF token.
    require_permission('rules.optimize');
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token. Reload the page and try again.', 'danger'];
    } elseif ($action === 'suppress') {
        $r = $data['analysis'] ? rule_analysis_suppress($id, $data['analysis'], $param('finding', 20), $param('owner', 100), (string)mb_substr((string)($_POST['reason'] ?? ''), 0, 500),
                                                        $param('review_at', 10), $param('expires_at', 10))
                               : ['ok' => false, 'error' => 'No analysis'];
        [$notice, $noticeType] = $r['ok'] ? ['Finding suppressed. It stays listed, marked, until the suppression expires or is withdrawn.', 'success'] : [$r['error'], 'danger'];
        $tab = 'findings';
    } elseif ($action === 'unsuppress') {
        $ok = rule_analysis_unsuppress($id, (int)($_POST['suppression'] ?? 0));
        [$notice, $noticeType] = $ok ? ['Suppression withdrawn.', 'success'] : ['That suppression is not active on this firewall.', 'danger'];
        $tab = 'findings';
    } elseif ($action === 'plan' || $action === 'plan_delete') {
        $ids = array_values(array_filter((array)($_POST['ids'] ?? []), 'is_string'));
        $planResult = rule_optimization_plan($fw, $action === 'plan' ? 'disable' : 'delete', array_map(fn($v) => substr($v, 0, 120), $ids), !empty($_POST['ack_uncertain']));
        [$notice, $noticeType] = $planResult['ok'] ? ['Draft plan created. Review, approve and apply it on the policy deployment page; nothing has changed on the firewall.', 'success']
                                                   : [implode(' ', $planResult['errors']), 'danger'];
        $tab = 'optimize';
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
    $data = $load();
}

$an = $data['analysis'];
$export = $param('export', 8);
if ($export === 'csv' || $export === 'json') {
    if (!$an || !$an['ok']) {
        http_response_code(404);
        exit('No analysis');
    }
    audit_log('config.rules_analysis_export', ['object_type' => 'firewall', 'object_id' => (string)$id, 'firewall_id' => $id,
        'message' => 'Rule analysis exported as ' . strtoupper($export) . ' from backup #' . (int)$data['backup']['id']]);
    $name = preg_replace('/[^A-Za-z0-9._-]+/', '_', (string)$fw['hostname']) ?: 'firewall';
    header('Cache-Control: no-store, max-age=0');
    if ($export === 'csv') {
        send_report_attachment('rule-analysis-' . $name . '-backup' . (int)$data['backup']['id'] . '.csv', rule_analysis_csv($an));
    } else {
        send_report_attachment('rule-analysis-' . $name . '-backup' . (int)$data['backup']['id'] . '.json', report_attachment_json(['version' => $an['version'], 'firewall_id' => $id, 'backup_id' => (int)$data['backup']['id'],
                          'backup_at' => (string)($data['backup']['uploaded_at'] ?: $data['backup']['created_at']), 'family' => $an['family'],
                          'stats' => $an['stats'], 'limits' => $an['limits'], 'findings' => $an['findings'], 'graph' => $an['graph']]));
    }
    exit;
}

$sevBadge = fn(string $s) => '<span class="badge ' . ['high' => 'text-bg-danger', 'medium' => 'text-bg-warning', 'low' => 'text-bg-info', 'info' => 'text-bg-secondary'][$s] . '">' . $h($s) . '</span>';
$confBadge = fn(string $c) => '<span class="badge ' . ['proven' => 'text-bg-success', 'likely' => 'text-bg-primary', 'uncertain' => 'text-bg-warning'][$c] . '">' . $h($c) . '</span>';
$statusBadge = fn(string $s) => '<span class="badge ' . ['hits' => 'text-bg-success', 'observed_zero' => 'text-bg-primary', 'zero_in_covered' => 'text-bg-warning', 'no_evidence' => 'text-bg-secondary'][$s] . '">' . $h(rule_usage_status_label($s)) . '</span>';
$ruleLinks = function (array $refs) use ($h): string {
    return implode('<br>', array_map(fn($r) => $h($r['label']) . ($r['enabled'] ? '' : ' <span class="badge text-bg-secondary">disabled</span>'), $refs));
};
$qs = fn(array $over) => $h(http_build_query(array_filter(array_merge(['id' => $id, 'tab' => $tab, 'window' => $windowSel,
                                                                       'from' => $windowSel === 'custom' ? $from : '', 'to' => $windowSel === 'custom' ? $to : ''], $over), fn($v) => $v !== '')));
$fType = $param('type', 32);
$fSev = $param('severity', 8);
$findings = $an && $an['ok'] ? array_values(array_filter($an['findings'], fn($f) => ($fType === '' || $f['type'] === $fType) && ($fSev === '' || $f['severity'] === $fSev))) : [];
$proposals = $an && $an['ok'] ? rule_optimization_proposals($an, $data['usage']) : [];
$allSummary = $an && $an['ok'] ? rule_optimization_summary($an, $proposals) : null;
$deleteCands = $an && $an['ok'] && $data['snapshot'] ? rule_optimization_delete_candidates($id, $data['snapshot']) : [];
$history = $an && $an['ok'] ? rule_optimization_history($id) : [];
$sup = rule_analysis_suppressions($id, false);
$sourceRow = null;
$sq = db()->prepare('SELECT last_report_at, rules_reported, rules_attributed FROM rule_usage_sources WHERE firewall_id = ?');
$sq->execute([$id]);
$sourceRow = $sq->fetch(PDO::FETCH_ASSOC) ?: null;
$uq = db()->prepare('SELECT COUNT(DISTINCT label) FROM rule_usage_unattributed WHERE firewall_id = ? AND day >= CURDATE() - INTERVAL 7 DAY');
$uq->execute([$id]);
$unattributed = (int)$uq->fetchColumn();
$today = date('Y-m-d');

header('Cache-Control: no-store, max-age=0');
$page_title = 'Rule analysis';
include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/rule_analysis.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header">
  <h1>Rule analysis <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions">
    <a class="btn btn-outline-secondary btn-sm" href="/rules.php?id=<?= $id ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the rules</a>
    <?php if ($an && $an['ok']): ?>
    <a class="btn btn-outline-primary btn-sm" href="/rule_analysis.php?<?= $qs(['export' => 'csv', 'tab' => '']) ?>"><i class="fas fa-file-csv" aria-hidden="true"></i>Export CSV</a>
    <a class="btn btn-outline-primary btn-sm" href="/rule_analysis.php?<?= $qs(['export' => 'json', 'tab' => '']) ?>"><i class="fas fa-file-code" aria-hidden="true"></i>Export JSON</a>
    <?php endif; ?>
  </div>
  <p class="page-description">Duplicates, shadowed and conflicting rules, broad permits, unused objects and their dependencies, rule usage, and optimisation proposals, from the newest stored configuration backup.</p>
</div>

<?php if ($notice !== null): ?>
<div class="alert alert-<?= $h($noticeType) ?>" role="<?= $noticeType === 'danger' ? 'alert' : 'status' ?>"><?= $h($notice) ?>
  <?php if ($planResult && $planResult['ok']): ?> <a href="/policy_deploy.php?id=<?= (int)$planResult['deployment_id'] ?>">Review the plan (deployment #<?= (int)$planResult['deployment_id'] ?>)</a><?php endif; ?>
</div>
<?php endif; ?>

<?php if ($data['error'] !== '' || !$an || !$an['ok']): ?>
<div class="alert alert-warning" role="alert"><?= $h($data['error'] !== '' ? $data['error'] : ($an['error'] ?? 'No analysis')) ?></div>
<?php else: ?>
<div class="alert alert-info" role="note">
  <i class="fas fa-clock-rotate-left me-1" aria-hidden="true"></i>
  From configuration backup #<?= (int)$data['backup']['id'] ?> taken <strong><?= $h($data['backup']['uploaded_at'] ?: $data['backup']['created_at']) ?></strong> <span class="text-muted">(backup time)</span>
  (<?= $h($an['family'] === 'pfsense' ? 'pfSense' : 'OPNsense') ?>). This is static analysis of the stored configuration, not the live state of the firewall.
</div>
<?php foreach ($an['limits'] as $l): ?>
<div class="alert alert-secondary small" role="note"><?= $h($l) ?></div>
<?php endforeach; ?>

<div class="row g-2 mb-3 ra-stats">
  <div class="col-6 col-md-3"><div class="card card-body"><div class="text-muted small">Filter rules</div><div class="h4 mb-0"><?= (int)$an['stats']['enabled'] ?> <span class="small text-muted">enabled of <?= (int)$an['stats']['rules'] ?></span></div></div></div>
  <div class="col-6 col-md-3"><div class="card card-body"><div class="text-muted small">Findings</div><div class="h4 mb-0"><?= (int)$an['stats']['findings'] ?></div></div></div>
  <div class="col-6 col-md-3"><div class="card card-body"><div class="text-muted small">Rules removable without changing a verdict</div><div class="h4 mb-0"><?= (int)$an['stats']['decide_nothing'] ?></div></div></div>
  <div class="col-6 col-md-3"><div class="card card-body"><div class="text-muted small">Aliases</div><div class="h4 mb-0"><?= (int)$an['stats']['aliases'] ?></div></div></div>
</div>

<ul class="nav nav-tabs mb-3">
  <?php foreach (['findings' => 'Findings', 'graph' => 'Dependencies', 'usage' => 'Usage', 'optimize' => 'Preview optimisation'] as $t => $label): ?>
  <li class="nav-item"><a class="nav-link<?= $tab === $t ? ' active' : '' ?>"<?= $tab === $t ? ' aria-current="page"' : '' ?> href="/rule_analysis.php?<?= $qs(['tab' => $t]) ?>"><?= $h($label) ?></a></li>
  <?php endforeach; ?>
</ul>

<?php if ($tab === 'findings'): ?>
<form method="get" action="/rule_analysis.php" class="card card-body mb-3" role="search" aria-label="Filter findings">
  <input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="tab" value="findings">
  <div class="row g-2 align-items-end">
    <div class="col-sm-5 col-lg-4">
      <label class="form-label" for="ra-type">Type</label>
      <select class="form-select" id="ra-type" name="type">
        <option value="">All types</option>
        <?php foreach ($an['stats']['by_type'] as $t => $n): ?>
        <option value="<?= $h($t) ?>"<?= $fType === $t ? ' selected' : '' ?>><?= $h(str_replace('_', ' ', $t)) ?> (<?= (int)$n ?>)</option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="col-sm-4 col-lg-3">
      <label class="form-label" for="ra-sev">Severity</label>
      <select class="form-select" id="ra-sev" name="severity">
        <option value="">All</option>
        <?php foreach (['high', 'medium', 'low', 'info'] as $s): ?><option value="<?= $s ?>"<?= $fSev === $s ? ' selected' : '' ?>><?= $s ?></option><?php endforeach; ?>
      </select>
    </div>
    <div class="col-auto"><button type="submit" class="btn btn-primary">Filter</button></div>
  </div>
</form>
<?php if (!$findings): ?>
<div class="card card-body text-muted mb-3">No findings<?= $fType !== '' || $fSev !== '' ? ' match the filter' : '' ?>.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 ra-table">
    <thead><tr><th scope="col">Severity</th><th scope="col">Confidence</th><th scope="col">Finding</th><th scope="col">Rules</th><th scope="col">Covered by</th></tr></thead>
    <tbody>
    <?php foreach ($findings as $f): ?>
      <tr class="<?= !empty($f['suppressed']) ? 'ra-suppressed' : '' ?>" id="f-<?= $h($f['id']) ?>">
        <td><?= $sevBadge($f['severity']) ?></td>
        <td><?= $confBadge($f['confidence']) ?></td>
        <td>
          <strong><?= $h($f['title']) ?></strong>
          <?php if (!empty($f['suppressed'])): ?><span class="badge text-bg-secondary">suppressed until <?= $h($f['suppressed']['expires_at']) ?></span><?php endif; ?>
          <?php if (!empty($f['suppression_review_due'])): ?><span class="badge text-bg-warning">review due</span><?php endif; ?>
          <div class="small"><?= $h($f['summary']) ?></div>
          <details class="ra-detail small">
            <summary>Proof, scope and uncertainty</summary>
            <div class="mt-1"><span class="text-muted">Scope:</span> <?= $h($f['scope']) ?></div>
            <?php if ($f['proof']): ?>
            <table class="table table-sm ra-proof mt-1 mb-1">
              <caption class="visually-hidden">Proof, field by field</caption>
              <thead><tr><th scope="col">Field</th><th scope="col">This rule</th><th scope="col">Covering</th><th scope="col">Relation</th></tr></thead>
              <tbody>
              <?php foreach ($f['proof'] as $p): ?>
                <tr><td><?= $h($p['field']) ?></td><td class="font-monospace"><?= $h($p['covered']) ?></td><td class="font-monospace"><?= $h($p['covering']) ?></td><td><?= $h($p['relation']) ?></td></tr>
              <?php endforeach; ?>
              </tbody>
            </table>
            <?php endif; ?>
            <?php if ($f['objects']): ?><div><span class="text-muted">Objects:</span> <span class="font-monospace"><?= $h(implode(', ', $f['objects'])) ?></span></div><?php endif; ?>
            <?php if ($f['counterexamples']): ?><div class="text-muted mt-1">Counterexamples considered:</div><ul class="mb-1"><?php foreach ($f['counterexamples'] as $c): ?><li><?= $h($c) ?></li><?php endforeach; ?></ul><?php endif; ?>
            <?php if ($f['uncertainty']): ?><div class="text-muted">Uncertainty:</div><ul class="mb-1"><?php foreach ($f['uncertainty'] as $u): ?><li><?= $h($u) ?></li><?php endforeach; ?></ul><?php endif; ?>
            <?php if (!empty($f['usage'])): ?>
              <?php foreach ($f['usage'] as $u): ?><div><span class="text-muted">Usage (<?= $h($windowSel) ?>):</span> <?= $statusBadge($u['combined']['status']) ?> <?= (int)$u['combined']['hits_min'] ?> packets; usage is shown, it never decides a finding.</div><?php endforeach; ?>
            <?php endif; ?>
            <?php if ($canOptimize && empty($f['suppressed'])): ?>
            <form method="post" action="/rule_analysis.php" class="ra-suppress mt-2">
              <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>">
              <input type="hidden" name="action" value="suppress"><input type="hidden" name="finding" value="<?= $h($f['id']) ?>">
              <div class="row g-2 align-items-end">
                <div class="col-sm-6 col-lg-3"><label class="form-label" for="o-<?= $h($f['id']) ?>">Owner</label><input class="form-control form-control-sm" id="o-<?= $h($f['id']) ?>" name="owner" maxlength="100" required></div>
                <div class="col-sm-6 col-lg-4"><label class="form-label" for="r-<?= $h($f['id']) ?>">Reason</label><input class="form-control form-control-sm" id="r-<?= $h($f['id']) ?>" name="reason" minlength="10" maxlength="500" required></div>
                <div class="col-6 col-lg-2"><label class="form-label" for="v-<?= $h($f['id']) ?>">Review on</label><input class="form-control form-control-sm" type="date" id="v-<?= $h($f['id']) ?>" name="review_at" min="<?= $today ?>" required></div>
                <div class="col-6 col-lg-2"><label class="form-label" for="e-<?= $h($f['id']) ?>">Expires</label><input class="form-control form-control-sm" type="date" id="e-<?= $h($f['id']) ?>" name="expires_at" min="<?= $today ?>" required></div>
                <div class="col-auto"><button type="submit" class="btn btn-outline-secondary btn-sm">Suppress</button></div>
              </div>
            </form>
            <?php endif; ?>
          </details>
        </td>
        <td class="small"><?= $ruleLinks($f['rules']) ?></td>
        <td class="small"><?= $ruleLinks($f['covering']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<h2 class="section-title">Suppressions</h2>
<?php if (!$sup): ?>
<div class="card card-body text-muted mb-3">No finding has been suppressed on this firewall.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0">
    <thead><tr><th scope="col">Finding</th><th scope="col">Owner</th><th scope="col">Reason</th><th scope="col">Review</th><th scope="col">Expires</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($sup as $s): $active = $s['withdrawn_at'] === null && $s['expires_at'] >= $today; ?>
      <tr>
        <td class="font-monospace small"><?= $h($s['finding_type']) ?> <?= $h($s['finding_id']) ?></td>
        <td><?= $h($s['owner']) ?></td><td class="small"><?= $h($s['reason']) ?></td>
        <td><?= $h($s['review_at']) ?></td><td><?= $h($s['expires_at']) ?></td>
        <td><?= $active ? 'active' : ($s['withdrawn_at'] !== null ? 'withdrawn by ' . $h($s['withdrawn_by']) : 'expired') ?></td>
        <td><?php if ($active && $canOptimize): ?>
          <form method="post" action="/rule_analysis.php"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>">
            <input type="hidden" name="action" value="unsuppress"><input type="hidden" name="suppression" value="<?= (int)$s['id'] ?>">
            <button type="submit" class="btn btn-outline-secondary btn-sm">Withdraw</button></form>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<?php elseif ($tab === 'graph'): ?>
<?php if ($an['graph']['cycles']): ?>
<div class="alert alert-warning" role="alert">Alias reference cycles:
  <?php foreach ($an['graph']['cycles'] as $c): ?><span class="font-monospace"><?= $h(implode(' > ', $c)) ?></span> <?php endforeach; ?>
</div>
<?php endif; ?>
<?php if (!$an['graph']['aliases']): ?>
<div class="card card-body text-muted mb-3">The configuration defines no aliases.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 ra-table">
    <caption class="visually-hidden">Aliases and what uses them</caption>
    <thead><tr><th scope="col">Alias</th><th scope="col">Type</th><th scope="col">Contains</th><th scope="col">Contained in</th><th scope="col">Used by rules</th><th scope="col">Used by NAT</th><th scope="col">Impact of a change</th><th scope="col">State</th></tr></thead>
    <tbody>
    <?php foreach ($an['graph']['aliases'] as $name => $g): ?>
      <tr id="alias-<?= $h(preg_replace('/[^A-Za-z0-9_-]/', '_', (string)$name)) ?>">
        <td class="font-monospace"><?= $h($name) ?></td>
        <td><?= $h($g['type']) ?></td>
        <td class="font-monospace small"><?= $h(implode(', ', $g['members'])) ?></td>
        <td class="font-monospace small"><?= $h(implode(', ', $g['member_of'])) ?></td>
        <td class="small"><?= $g['rules'] ? implode('<br>', array_map(fn($r) => $h(($r['description'] !== '' ? $r['description'] : $r['native_id'])), array_slice($g['rules'], 0, 20))) . (count($g['rules']) > 20 ? '<br>…' : '') : '' ?>
          <?= $g['rules_disabled'] ? '<div class="text-muted">' . count($g['rules_disabled']) . ' disabled</div>' : '' ?></td>
        <td class="small"><?= $h(implode(', ', array_map(fn($n) => $n['kind'] . ' #' . $n['index'], $g['nat']))) ?></td>
        <td><?= count($g['impact_rules']) ?> rule(s)<?= $g['impact_nat'] ? ', ' . count($g['impact_nat']) . ' NAT' : '' ?></td>
        <td><?php
            $st = [];
            if ($g['in_cycle']) { $st[] = '<span class="badge text-bg-danger">cycle</span>'; }
            if ($g['unused']) { $st[] = '<span class="badge text-bg-secondary">' . ($g['managed'] ? 'unused (OPNManager)' : 'unused') . '</span>'; }
            if ($g['elsewhere']) { $st[] = '<span class="badge text-bg-info">used elsewhere in the configuration</span>'; }
            echo implode(' ', $st);
        ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<?php elseif ($tab === 'usage'): ?>
<form method="get" action="/rule_analysis.php" class="card card-body mb-3" aria-label="Usage window">
  <input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="tab" value="usage">
  <div class="row g-2 align-items-end">
    <div class="col-sm-4 col-lg-3">
      <label class="form-label" for="ra-win">Window</label>
      <select class="form-select" id="ra-win" name="window">
        <?php foreach (RULE_USAGE_WINDOWS as $d): ?><option value="<?= $d ?>"<?= $windowSel === (string)$d ? ' selected' : '' ?>>Last <?= $d ?> days</option><?php endforeach; ?>
        <option value="custom"<?= $windowSel === 'custom' ? ' selected' : '' ?>>Custom</option>
      </select>
    </div>
    <div class="col-6 col-sm-3 col-lg-2"><label class="form-label" for="ra-from">From</label><input class="form-control" type="date" id="ra-from" name="from" value="<?= $h($from) ?>"></div>
    <div class="col-6 col-sm-3 col-lg-2"><label class="form-label" for="ra-to">To</label><input class="form-control" type="date" id="ra-to" name="to" value="<?= $h($to) ?>"></div>
    <div class="col-auto"><button type="submit" class="btn btn-primary">Show</button></div>
  </div>
  <?php if ($windowError !== ''): ?><div class="text-danger small mt-2" role="alert"><?= $h($windowError) ?></div><?php endif; ?>
</form>
<div class="alert alert-info small" role="note">
  Window <?= $h($bounds[0]) ?> to <?= $h($bounds[1]) ?>. Usage comes from per-rule pf counters reported by the agent<?= $sourceRow ? ', last report ' . $h($sourceRow['last_report_at']) . ' (' . (int)$sourceRow['rules_attributed'] . ' of ' . (int)$sourceRow['rules_reported'] . ' rules attributed)' : '' ?>.
  <?php if (!$sourceRow): ?><strong>No counters have been reported for this firewall</strong>: they come from OPNsense agent 1.9.10 or pfSense agent 1.0.9 and later. Until then every rule shows "no evidence".<?php endif; ?>
  "No evidence" means nothing was observed, which is not the same as zero; "observed zero" needs counters covering the whole window.
  Counters reset when the rule set is reloaded or the firewall restarts; the time between the last sample and the reset is a gap.
  <?php if (count($data['nodes']) > 1): ?>This firewall is one node of an HA pair: each node is counted separately and a rule is "observed zero" only when every node observed zero.<?php endif; ?>
  <?php if ($unattributed): ?><?= $unattributed ?> counter label(s) in the last 7 days could not be tied to exactly one rule and are not counted for any rule.<?php endif; ?>
</div>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 ra-table">
    <caption class="visually-hidden">Rule usage in the window</caption>
    <thead><tr><th scope="col">Rule</th><th scope="col">Usage</th><th scope="col">Packets</th><th scope="col">Coverage</th><th scope="col">First hit</th><th scope="col">Last hit</th><th scope="col">Resets</th><th scope="col">Revisions</th></tr></thead>
    <tbody>
    <?php foreach ($data['snapshot']['rules']['items'] as $r): $u = rule_usage_for_rule($data['usage'], $r); ?>
      <tr class="<?= $r['enabled'] ? '' : 'ra-suppressed' ?>">
        <td class="small"><?= $h(($r['description'] ?? '') !== '' ? $r['description'] : $r['native_id']) ?> <span class="text-muted"><?= $h(implode(', ', $r['interfaces']) ?: 'floating') ?></span><?= $r['enabled'] ? '' : ' <span class="badge text-bg-secondary">disabled</span>' ?></td>
        <?php if ($u === null && isset($data['usage'][(string)$r['native_id']])): ?>
        <td colspan="7" class="text-muted small">Copy in the old rules section. The firewall reports counters under this ID for the copy in the current section only, so nothing is known about this one.</td>
        <?php elseif ($u === null): ?>
        <td colspan="7" class="text-muted small">No stable identity (no uuid or tracker): usage is never attributed to this rule.</td>
        <?php else: $n = $u['node']; ?>
        <td><?= $statusBadge($u['combined']['status']) ?><?php if (count($data['nodes']) > 1): ?><div class="small text-muted"><?= $h(implode(' / ', array_map('rule_usage_status_label', $u['combined']['nodes']))) ?></div><?php endif; ?></td>
        <td><?= (int)$n['hits_min'] ?><?= $n['hits_max'] === null ? '+' : ($n['hits_max'] > $n['hits_min'] ? '–' . (int)$n['hits_max'] : '') ?></td>
        <td><?= $h(number_format(100 * $n['coverage'], 1)) ?>%</td>
        <td class="small"><?= $h($n['first_hit_at'] ?? '') ?></td>
        <td class="small"><?= $h($n['last_hit_at'] ?? '') ?></td>
        <td><?= (int)$n['resets'] ?></td>
        <td><?= count($n['revisions']) > 1 ? '<span class="badge text-bg-warning">' . count($n['revisions']) . ' (changed)</span>' : count($n['revisions']) ?></td>
        <?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>

<?php else: /* optimize */ ?>
<div class="alert alert-info small" role="note">
  Proposals come only from structural findings (a rule proven to decide nothing, a duplicate, a rule a later rule does the same for, a rule that matches nothing),
  never from age or counters alone. A plan disables rules; deleting them is a separate, later plan. Selected proposals become a draft plan in the policy pipeline:
  it reaches the firewall only after approval, with a pre-change backup, read-back verification and automatic rollback. Consolidations and NAT findings are export only.
</div>
<?php if (!$proposals): ?>
<div class="card card-body text-muted mb-3">No proposals: no rule was proven removable without changing a verdict (or the findings are suppressed).</div>
<?php else: ?>
<p><?= $h($allSummary['reduction']['text']) ?> (all <?= count($proposals) ?> proposals; <?= (int)$allSummary['outcomes']['unchanged'] ?> with an unchanged outcome, <?= (int)$allSummary['outcomes']['uncertain'] ?> uncertain)</p>
<form method="post" action="/rule_analysis.php">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="action" value="plan">
  <div class="card mb-3"><div class="table-responsive">
    <table class="table table-sm mb-0 ra-table">
      <caption class="visually-hidden">Optimisation proposals</caption>
      <thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">Rule</th><th scope="col">Finding</th><th scope="col">Before → after</th><th scope="col">Traffic outcome</th><th scope="col">Usage</th><th scope="col">Exceptions</th></tr></thead>
      <tbody>
      <?php foreach ($proposals as $p): ?>
        <tr>
          <td><?php if ($canOptimize): ?><input class="form-check-input" type="checkbox" name="ids[]" value="<?= $h($p['id']) ?>" id="p-<?= $h($p['id']) ?>" aria-label="Select the proposal for <?= $h($p['rule']['label']) ?>"><?php endif; ?></td>
          <td class="small"><?= $h($p['rule']['label']) ?></td>
          <td class="small"><a href="/rule_analysis.php?<?= $qs(['tab' => 'findings']) ?>#f-<?= $h($p['id']) ?>"><?= $h($p['finding']['title']) ?></a> <?= $confBadge($p['finding']['confidence']) ?></td>
          <td class="small">enabled <?= $h($p['rule']['action']) ?> → disabled</td>
          <td class="small"><?= $p['outcome'] === 'unchanged' ? '<span class="badge text-bg-success">unchanged</span>' : '<span class="badge text-bg-warning">uncertain</span>' ?> <?= $h($p['outcome_text']) ?></td>
          <td class="small"><?= $p['usage'] ? $statusBadge($p['usage']['combined']['status']) : '<span class="text-muted">no identity</span>' ?></td>
          <td class="small"><?php if ($p['exceptions']): ?><ul class="mb-0 ps-3"><?php foreach ($p['exceptions'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul><?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div></div>
  <h2 class="section-title">Recovery plan</h2>
  <ul><?php foreach ($allSummary['recovery'] as $line): ?><li><?= $h($line) ?></li><?php endforeach; ?></ul>
  <?php if ($canOptimize): ?>
  <div class="form-check mb-2">
    <input class="form-check-input" type="checkbox" name="ack_uncertain" value="1" id="ra-ack">
    <label class="form-check-label" for="ra-ack">I accept that proposals marked "uncertain" may change traffic verdicts</label>
  </div>
  <button type="submit" class="btn btn-primary"><i class="fas fa-clipboard-list" aria-hidden="true"></i>Create a draft plan from the selected proposals</button>
  <?php else: ?>
  <p class="text-muted">Creating a plan needs the rules.optimize permission.</p>
  <?php endif; ?>
</form>
<?php endif; ?>

<?php if ($planResult && ($planResult['changes'] || $planResult['summary'])): ?>
<h2 class="section-title">Last plan request</h2>
<?php if ($planResult['summary']): ?><p><?= $h($planResult['summary']['reduction']['text']) ?></p><?php endif; ?>
<?php if ($planResult['changes']): ?>
<ul><?php foreach ($planResult['changes'] as $ch): ?><li><?= $h($ch['op']) ?>: <?= $h($ch['identity']) ?></li><?php endforeach; ?></ul>
<?php endif; ?>
<?php endif; ?>

<h2 class="section-title">Delete rules disabled by an earlier plan</h2>
<?php if (!$deleteCands): ?>
<div class="card card-body text-muted mb-3">None. Only rules that an optimisation plan disabled successfully, and that the newest backup still shows disabled, can be deleted here, as a separate plan with its own approval.</div>
<?php else: ?>
<form method="post" action="/rule_analysis.php">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="action" value="plan_delete">
  <ul class="list-unstyled">
  <?php foreach ($deleteCands as $k => $c): ?>
    <li><?php if ($canOptimize): ?><input class="form-check-input" type="checkbox" name="ids[]" value="<?= $h($k) ?>" id="d-<?= $h(hash('sha256', $k)) ?>"> <?php endif; ?>
      <label for="d-<?= $h(hash('sha256', $k)) ?>"><?= $h($c['description'] !== '' ? $c['description'] : $c['ref']) ?> <span class="text-muted">(disabled by plan #<?= (int)$c['plan_id'] ?>)</span></label></li>
  <?php endforeach; ?>
  </ul>
  <?php if ($canOptimize): ?><button type="submit" class="btn btn-outline-danger">Create a deletion plan</button><?php endif; ?>
</form>
<?php endif; ?>

<h2 class="section-title">Earlier plans</h2>
<?php if (!$history): ?>
<div class="card card-body text-muted mb-3">No optimisation plan has been created for this firewall.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0">
    <thead><tr><th scope="col">Plan</th><th scope="col">Kind</th><th scope="col">Rules</th><th scope="col">Created</th><th scope="col">Deployment</th></tr></thead>
    <tbody>
    <?php foreach ($history as $p): ?>
      <tr><td>#<?= (int)$p['id'] ?></td><td><?= $h($p['kind']) ?></td><td><?= count((array)json_decode((string)$p['rules_json'], true)) ?></td>
        <td><?= $h($p['created_at']) ?> <span class="text-muted"><?= $h($p['created_by']) ?></span></td>
        <td><?php if ($p['deployment_id']): ?><a href="/policy_deploy.php?id=<?= (int)$p['deployment_id'] ?>">#<?= (int)$p['deployment_id'] ?></a> <?= $h($p['target_status'] ?? '') ?><?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>

<?php include __DIR__ . '/inc/footer.php'; ?>
