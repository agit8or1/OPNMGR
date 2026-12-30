<?php
/**
 * One circuit: ISP dashboard, outage timeline, SLA availability, incidents and tickets, provider correlation within the
 * customer, firewall links, bandwidth test policy and ISP dispute reports (roadmap circuits.inventory,
 * circuits.sla_reports; docs/CIRCUITS.md).
 *
 * Viewing needs circuit.view and the circuit's customer inside the caller's scope (anything else is a 404, identical to
 * a missing circuit). Every change needs circuit.manage and a CSRF token and is audited by inc/circuits/circuits.php.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('circuit.view');
require_once __DIR__ . '/inc/circuits/report.php';
require_once __DIR__ . '/inc/circuits/incidents.php';
require_once __DIR__ . '/inc/circuits/test_gate.php';

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$c = circuit_get_scoped((int)($_GET['id'] ?? 0));
if (!$c) {
    [$nf_title, $nf_message] = ['Circuit not found', 'This circuit does not exist or is outside your customer scope.'];
    require __DIR__ . '/inc/page_not_found.php';
}
$id = (int)$c['id'];
$actor = (string)($_SESSION['username'] ?? 'unknown');
$notice = isset($_GET['saved']) ? 'Circuit saved.' : ''; $noticeType = 'success';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_permission('circuit.manage');
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(400);
        [$notice, $noticeType] = ['Invalid CSRF token. Nothing was changed.', 'danger'];
    } elseif ($action === 'save') {
        $r = circuit_save($_POST, $id, $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Circuit saved.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'link') {
        $r = circuit_link_save($c, (int)($_POST['firewall_id'] ?? 0), (string)($_POST['wan_interface'] ?? ''), (string)($_POST['gateway_name'] ?? ''), (string)($_POST['role'] ?? ''), $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Firewall linked.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'unlink') {
        $notice = circuit_link_remove($c, (int)($_POST['firewall_id'] ?? 0), $actor) ? 'Link removed.' : 'Nothing to remove.';
    } elseif ($action === 'retire' || $action === 'activate') {
        circuit_set_active($c, $action === 'activate', $actor);
        $notice = $action === 'activate' ? 'Circuit reactivated.' : 'Circuit retired: no incidents and no test policy apply; history is kept.';
    } elseif ($action === 'keep_report') {
        try {
            $per = report_period_resolve(['preset' => (string)($_POST['preset'] ?? 'last_month'), 'from' => (string)($_POST['from'] ?? ''), 'to' => (string)($_POST['to'] ?? '')], $c['timezone']);
            $rid = circuit_report_keep($c, circuit_report_build($c, $per['start'], $per['end'], time()), $actor);
            $notice = "Dispute report #{$rid} kept.";
        } catch (Throwable $e) {
            [$notice, $noticeType] = ['Report not kept: ' . $e->getMessage(), 'danger'];
        }
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
    $c = circuit_get_scoped($id) ?: $c;
}

$now = time();
$range = in_array($_GET['range'] ?? '', ['7', '30', '90', 'sla'], true) ? $_GET['range'] : '30';
if ($range === 'sla') { $win = circuit_sla_window((string)$c['sla_window'], $c['timezone'], $now); $start = $win['start']; $end = $win['end']; }
else { $end = $now; $start = $now - (int)$range * 86400; }
$snap = circuit_collect($c, $start, $end, $now);
$slaWin = circuit_sla_window((string)$c['sla_window'], $c['timezone'], $now);
$slaSnap = $range === 'sla' ? $snap : circuit_collect($c, $slaWin['start'], $slaWin['end'], $now);
$state = circuit_current_state($c, $now);
$links = circuit_links($c);
$cands = can('circuit.manage') ? circuit_link_candidates($c) : [];
$corr = circuit_correlation_view((int)$c['customer_id'], $start, $end, $now, (string)$c['provider']);
$facts = circuit_test_facts($c, $now, 10);
$tl = db()->prepare('SELECT verdict, reason, estimated_mb, used_mb, decided_at, firewall_id FROM circuit_test_log WHERE circuit_id = ? ORDER BY id DESC LIMIT 15');
$tl->execute([$id]);
$testLog = $tl->fetchAll(PDO::FETCH_ASSOC);
$kept = circuit_reports_for($id);
$classes = circuit_classes();
$csrf = csrf_token();
$canManage = can('circuit.manage');
$fmtBoth = fn(int $t) => $h(circuit_fmt_local($t, $c['timezone'])) . '<br><span class="small text-muted">' . $h(circuit_fmt_utc($t)) . '</span>';
$stateLabel = ['down' => ['Probable carrier failure', 'danger'], 'up' => ['Up', 'success'], 'silent' => ['Firewall(s) not checking in', 'warning'],
               'unobserved' => ['No gateway status (map a gateway)', 'neutral'], 'unlinked' => ['No firewall linked', 'neutral']][$state['state']];
$boot = ['timezone' => $c['timezone'], 'start' => $start, 'end' => min($end, $now), 'latency' => $snap['series']['latency'], 'speed' => $snap['series']['speed'],
         'timeline' => $snap['timeline'], 'classes' => array_diff_key($classes, ['up' => 1]),
         'plan_down' => $c['plan_down_mbps'] !== null ? (int)$c['plan_down_mbps'] : null, 'plan_up' => $c['plan_up_mbps'] !== null ? (int)$c['plan_up_mbps'] : null];
$v = fn($k) => $h($c[$k] ?? '');

$page_title = 'Circuit: ' . $c['name'];
include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/circuits.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header"><h1><?= $h($c['provider'] . ' / ' . $c['name']) ?></h1>
  <p class="page-description"><?= $h($c['customer_name']) ?><?= $c['site_name'] ? ' / ' . $h($c['site_name']) : '' ?> &middot; account <?= $h($c['account_ref'] ?: 'n/a') ?>
    &middot; times in <?= $h($c['timezone']) ?><?= (int)$c['is_active'] ? '' : ' &middot; <strong>retired</strong>' ?></p>
  <div class="page-actions"><a class="btn btn-sm btn-outline-secondary" href="/circuits.php">All circuits</a></div></div>
<?php if ($notice): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<div class="row g-3 mb-3">
  <div class="col-6 col-lg-3"><div class="card card-body h-100"><div class="small text-muted">Now</div>
    <div><span class="status-badge tone-<?= $h($stateLabel[1]) ?>"><?= $h($stateLabel[0]) ?></span></div></div></div>
  <div class="col-6 col-lg-3"><div class="card card-body h-100"><div class="small text-muted">Availability, SLA <?= $h($c['sla_window']) ?> to date (<?= $h($slaWin['label']) ?>)</div>
    <div class="fs-4 fw-semibold"><?= $h(report_fmt_pct($slaSnap['sla']['availability'], 3)) ?></div>
    <div class="small"><?= $slaSnap['sla']['breach'] === null ? 'No SLA recorded' : ($slaSnap['sla']['breach'] ? 'Below the ' . $h($c['sla_availability_pct']) . '% SLA' : 'Within the ' . $h($c['sla_availability_pct']) . '% SLA') ?></div></div></div>
  <div class="col-6 col-lg-3"><div class="card card-body h-100"><div class="small text-muted">Carrier downtime in range</div>
    <div class="fs-4 fw-semibold"><?= $h(report_fmt_duration((int)$snap['sla']['downtime'])) ?></div><div class="small"><?= count($snap['episodes']) ?> outage(s), <?= (int)$snap['failovers'] ?> failover(s)</div></div></div>
  <div class="col-6 col-lg-3"><div class="card card-body h-100"><div class="small text-muted">Monitoring coverage in range</div>
    <div class="fs-4 fw-semibold"><?= $h(report_fmt_pct($snap['sla']['coverage'], 2)) ?></div><div class="small">manager gaps <?= $h(report_fmt_duration((int)$snap['seconds']['manager_gap'])) ?></div></div></div>
</div>

<nav class="mb-3" aria-label="Range"><div class="btn-group btn-group-sm">
  <?php foreach (['7' => 'Last 7 days', '30' => 'Last 30 days', '90' => 'Last 90 days', 'sla' => 'SLA window'] as $k => $lbl): ?>
    <a class="btn btn-outline-secondary<?= $range === (string)$k ? ' active' : '' ?>"<?= $range === (string)$k ? ' aria-current="page"' : '' ?> href="/circuit.php?id=<?= $id ?>&amp;range=<?= $h($k) ?>"><?= $h($lbl) ?></a>
  <?php endforeach; ?></div></nav>

<?php if (!$snap['gateway_observed']): ?><div class="alert alert-warning" role="status">No gateway is mapped to this circuit, or none has reported a status yet. Carrier failures cannot be detected until a link names the firewall gateway.</div><?php endif; ?>

<section class="card mb-3" aria-labelledby="cd-tl"><div class="card-body">
  <h2 class="h5" id="cd-tl">Outage timeline</h2>
  <div class="circuit-chart-sm"><canvas id="circuit-timeline" role="img" aria-label="Classified time of the circuit, table below"></canvas></div>
  <div class="table-responsive mt-2"><table class="table table-sm mb-0"><caption>Time by class (precedence order: manager gaps, maintenance, device outage, carrier, degraded)</caption>
    <thead><tr><th scope="col">Class</th><th scope="col">Duration</th><th scope="col">Seconds</th></tr></thead><tbody>
    <?php foreach ($classes as $k => $lbl): ?><tr><th scope="row"><?= $h($lbl) ?></th><td><?= $h(report_fmt_duration((int)$snap['seconds'][$k])) ?></td><td class="text-mono"><?= (int)$snap['seconds'][$k] ?></td></tr><?php endforeach; ?>
    <tr><th scope="row">Carrier outages shorter than the contract minimum (excluded)</th><td><?= $h(report_fmt_duration((int)$snap['seconds']['short_excluded'])) ?></td><td class="text-mono"><?= (int)$snap['seconds']['short_excluded'] ?></td></tr>
    </tbody></table></div>
  <p class="small text-muted mt-2 mb-0"><?= $h($snap['sla']['formula']) ?></p>
</div></section>

<section class="card mb-3" aria-labelledby="cd-out"><div class="card-body pb-0"><h2 class="h5" id="cd-out">Probable carrier failures</h2>
  <p class="small text-muted">The mapped gateway was down on every linked firewall that kept checking in. Probable, not proven: the gateway monitor pings an address that may itself be at fault.</p></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Outages</caption>
    <thead><tr><th scope="col">Start</th><th scope="col">End</th><th scope="col">Duration</th><th scope="col">Evidence</th></tr></thead><tbody>
    <?php if (!$snap['episodes']): ?><tr><td colspan="4" class="text-muted">None in this range.</td></tr><?php endif; ?>
    <?php foreach ($snap['episodes'] as $e): ?><tr><td><?= $fmtBoth($e['start']) ?></td><td><?= $fmtBoth($e['end']) ?></td><td><?= $h(report_fmt_duration($e['seconds'])) ?></td>
      <td class="small"><?= count($e['evidence']['gateway_event_ids']) ?> gateway event(s)<?php foreach ($e['evidence']['heartbeats'] as $hb): ?>; <?= (int)$hb['count'] ?> check-ins from firewall #<?= (int)$hb['firewall_id'] ?><?php endforeach; ?></td></tr><?php endforeach; ?>
    </tbody></table></div></section>

<div class="row g-3 mb-3">
  <div class="col-lg-6"><section class="card h-100" aria-labelledby="cd-lat"><div class="card-body"><h2 class="h5" id="cd-lat">Latency</h2>
    <p class="small text-muted">Agent-reported WAN latency of the linked firewall(s), bucketed. Jitter and loss per test are in the speed test table.</p>
    <div class="circuit-chart"><canvas id="circuit-latency" role="img" aria-label="Latency over time"></canvas></div>
    <p class="small mb-0"><?= count($snap['series']['latency']) ?> bucket(s); <?= (int)array_sum(array_column($snap['series']['latency'], 'n')) ?> sample(s).</p></div></section></div>
  <div class="col-lg-6"><section class="card h-100" aria-labelledby="cd-spd"><div class="card-body"><h2 class="h5" id="cd-spd">Speed tests against the plan</h2>
    <div class="circuit-chart"><canvas id="circuit-speed" role="img" aria-label="Speed test results with plan speeds, table below"></canvas></div>
    <div class="table-responsive mt-2"><table class="table table-sm mb-0"><caption class="visually-hidden">Speed tests</caption>
      <thead><tr><th scope="col">Time</th><th scope="col">Down</th><th scope="col">Up</th><th scope="col">Jitter</th><th scope="col">Loss</th></tr></thead><tbody>
      <?php if (!$snap['series']['speed']): ?><tr><td colspan="5" class="text-muted">No completed test in this range.</td></tr><?php endif; ?>
      <?php foreach (array_slice(array_reverse($snap['series']['speed']), 0, 10) as $r): ?><tr><td><?= $h(circuit_fmt_local($r['t'], $c['timezone'])) ?></td><td><?= $h($r['down']) ?></td><td><?= $h($r['up']) ?></td><td><?= $h($r['jitter'] ?? '-') ?></td><td><?= $h($r['loss'] ?? '-') ?></td></tr><?php endforeach; ?>
      </tbody></table></div></div></section></div>
</div>

<div class="row g-3 mb-3">
  <div class="col-lg-6"><section class="card h-100" aria-labelledby="cd-inc"><div class="card-body"><h2 class="h5" id="cd-inc">Incidents and tickets</h2>
    <p class="small text-muted">circuit.outage incidents (opt-in alert policy per circuit). Tickets follow the existing integration routes, including ClientSt0r with ticket status sync.</p>
    <?php if (!$snap['incidents']): ?><p class="mb-0">None in this range.</p><?php else: ?>
    <ul class="list-unstyled mb-0"><?php foreach ($snap['incidents'] as $i): ?><li><a href="/incidents.php?incident=<?= (int)$i['id'] ?>">#<?= (int)$i['id'] ?></a> <?= $h($i['status']) ?>,
      opened <?= $h(circuit_fmt_local($i['first_seen'], $c['timezone'])) ?>, <?= (int)$i['occurrences'] ?> sighting(s), ticket <?= $h($i['ticket_ref'] ? $i['ticket_ref'] . ' (' . $i['ticket_state'] . ')' : 'none') ?></li><?php endforeach; ?></ul>
    <?php endif; ?>
    <h3 class="h6 mt-3">Public IP changes</h3>
    <?php if (!$snap['series']['wan_ip']): ?><p class="small text-muted mb-0">None recorded in this range.</p><?php else: ?>
    <ul class="small mb-0"><?php foreach ($snap['series']['wan_ip'] as $r): ?><li><?= $h(circuit_fmt_local($r['t'], $c['timezone'])) ?>: <?= $h($r['old']) ?> to <?= $h($r['new']) ?> (firewall #<?= (int)$r['firewall_id'] ?>)</li><?php endforeach; ?></ul><?php endif; ?>
  </div></section></div>
  <div class="col-lg-6"><section class="card h-100" aria-labelledby="cd-cor"><div class="card-body"><h2 class="h5" id="cd-cor">Same provider, this customer</h2>
    <p class="small text-muted">Times in this range when two or more of this customer's <?= $h($c['provider']) ?> circuits failed at once. Other customers are never included here.</p>
    <?php if (!$corr): ?><p class="mb-0">No correlated outage.</p><?php else: foreach ($corr as $row): foreach ($row['detail'] as $d): ?>
      <div class="small"><?= $h(circuit_fmt_local($d['start'], $c['timezone'])) ?> to <?= $h(circuit_fmt_local($d['end'], $c['timezone'])) ?>:
        <?php foreach ($d['circuit_ids'] as $cid): ?><a href="/circuit.php?id=<?= (int)$cid ?>">circuit #<?= (int)$cid ?></a> <?php endforeach; ?></div>
    <?php endforeach; endforeach; endif; ?>
  </div></section></div>
</div>

<section class="card mb-3" aria-labelledby="cd-rep"><div class="card-body">
  <h2 class="h5" id="cd-rep">ISP dispute report</h2>
  <p class="small text-muted">HTML and CSV with UTC and local times, raw sample references, the downtime math, exclusions, SLA verdict and an uncertainty statement.
    Preview builds it from current data; Keep stores the files with their SHA-256 as evidence (telemetry is pruned after the retention period).</p>
  <form method="get" action="/circuit_report.php" class="row g-2 align-items-end">
    <input type="hidden" name="id" value="<?= $id ?>">
    <div class="col-md-3"><label class="form-label small mb-1" for="cr-preset">Period</label>
      <select class="form-select form-select-sm" name="preset" id="cr-preset"><option value="last_month">Last calendar month</option><option value="custom">Custom dates</option></select></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="cr-from">From</label><input class="form-control form-control-sm" type="date" name="from" id="cr-from"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="cr-to">To (inclusive)</label><input class="form-control form-control-sm" type="date" name="to" id="cr-to"></div>
    <div class="col-auto"><button class="btn btn-sm btn-outline-secondary" name="fmt" value="html">Preview HTML</button> <button class="btn btn-sm btn-outline-secondary" name="fmt" value="csv">CSV</button></div>
  </form>
  <?php if ($canManage): ?>
  <form method="post" class="row g-2 align-items-end mt-1"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="keep_report">
    <div class="col-md-3"><label class="form-label small mb-1" for="ck-preset">Keep a report for</label>
      <select class="form-select form-select-sm" name="preset" id="ck-preset"><option value="last_month">Last calendar month</option><option value="custom">Custom dates</option></select></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ck-from">From</label><input class="form-control form-control-sm" type="date" name="from" id="ck-from"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ck-to">To (inclusive)</label><input class="form-control form-control-sm" type="date" name="to" id="ck-to"></div>
    <div class="col-auto"><button class="btn btn-sm btn-primary">Keep</button></div></form>
  <?php endif; ?>
  <?php if ($kept): ?><div class="table-responsive mt-3"><table class="table table-sm mb-0"><caption>Kept reports</caption>
    <thead><tr><th scope="col">Report</th><th scope="col">Period</th><th scope="col">SLA</th><th scope="col">By</th><th scope="col">Files</th></tr></thead><tbody>
    <?php foreach ($kept as $k): ?><tr><td>#<?= (int)$k['id'] ?></td><td><?= $h(circuit_fmt_local((int)$k['period_start'], $k['timezone'])) ?> to <?= $h(circuit_fmt_local((int)$k['period_end'], $k['timezone'])) ?></td>
      <td><?= $k['breach'] === null ? 'n/a' : ((int)$k['breach'] ? 'breached' : 'met') ?></td><td><?= $h($k['generated_by']) ?></td>
      <td><a href="/circuit_report.php?id=<?= $id ?>&amp;kept=<?= (int)$k['id'] ?>&amp;fmt=html">HTML</a> &middot; <a href="/circuit_report.php?id=<?= $id ?>&amp;kept=<?= (int)$k['id'] ?>&amp;fmt=csv">CSV</a></td></tr><?php endforeach; ?>
    </tbody></table></div><?php endif; ?>
</div></section>

<section class="card mb-3" aria-labelledby="cd-links"><div class="card-body pb-0"><h2 class="h5" id="cd-links">Firewall links</h2>
  <p class="small text-muted">Only firewalls of <?= $h($c['customer_name']) ?> can be linked. An HA pair gets one link per member.</p></div>
  <div class="table-responsive"><table class="table mb-0 align-middle"><caption class="visually-hidden">Links</caption>
    <thead><tr><th scope="col">Firewall</th><th scope="col">Interface</th><th scope="col">Gateway</th><th scope="col">Role</th><th scope="col">Now</th><?php if ($canManage): ?><th scope="col"><span class="visually-hidden">Actions</span></th><?php endif; ?></tr></thead><tbody>
    <?php if (!$links): ?><tr><td colspan="6" class="text-muted">No firewall linked.</td></tr><?php endif; ?>
    <?php foreach ($links as $i => $l): $ev = $state['evidence'][$i] ?? null; ?><tr><td><a href="/firewall_details.php?id=<?= (int)$l['firewall_id'] ?>"><?= $h($l['hostname']) ?></a></td>
      <td><?= $h($l['wan_interface'] ?: '-') ?></td><td><?= $h($l['gateway_name'] ?: 'not mapped') ?></td><td><?= $h($l['role']) ?></td>
      <td class="small"><?= $ev ? ($ev['checking_in'] ? 'checking in' : 'silent') . ', gateway ' . $h($ev['gateway_state'] ?? 'unknown') : '' ?></td>
      <?php if ($canManage): ?><td><form method="post" data-confirm="Remove this link?"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="unlink">
        <input type="hidden" name="firewall_id" value="<?= (int)$l['firewall_id'] ?>"><button class="btn btn-sm btn-outline-danger">Remove</button></form></td><?php endif; ?></tr><?php endforeach; ?>
    </tbody></table></div>
  <?php if ($canManage && $cands): ?><div class="card-body"><form method="post" class="row g-2 align-items-end"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="link">
    <div class="col-md-3"><label class="form-label small mb-1" for="cl-fw">Firewall</label><select class="form-select form-select-sm" name="firewall_id" id="cl-fw" required>
      <?php foreach ($cands as $f): ?><option value="<?= (int)$f['id'] ?>"><?= $h($f['hostname']) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="cl-if">WAN interface</label><input class="form-control form-control-sm" name="wan_interface" id="cl-if" maxlength="64" placeholder="igc0"></div>
    <div class="col-md-3"><label class="form-label small mb-1" for="cl-gw">Gateway</label><input class="form-control form-control-sm" name="gateway_name" id="cl-gw" maxlength="64" list="cl-gw-list" placeholder="WAN_DHCP">
      <datalist id="cl-gw-list"><?php foreach ($cands as $f): foreach ($f['gateways'] as $g): ?><option value="<?= $h($g['name']) ?>"><?= $h($f['hostname'] . ': ' . $g['name'] . ' (' . ($g['interface'] ?? '?') . ')') ?></option><?php endforeach; endforeach; ?></datalist></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="cl-role">Role</label><select class="form-select form-select-sm" name="role" id="cl-role"><option value="primary">Primary</option><option value="backup">Backup</option></select></div>
    <div class="col-auto"><button class="btn btn-sm btn-primary">Link</button></div></form></div><?php endif; ?>
</section>

<section class="card mb-3" aria-labelledby="cd-tests"><div class="card-body">
  <h2 class="h5" id="cd-tests">Bandwidth tests</h2>
  <p class="small">Consent: <strong><?= (int)$c['test_consent'] ? 'recorded' : 'not recorded (tests refused)' ?></strong>. Window:
    <?= $c['test_window_start'] ? $h(substr((string)$c['test_window_start'], 0, 5) . '-' . substr((string)$c['test_window_end'], 0, 5) . ' ' . $c['timezone'] . ($c['test_window_days'] !== null ? ', days ' . $c['test_window_days'] : '')) : 'any time' ?>.
    Concurrency limit <?= (int)$c['test_max_concurrent'] ?>, <?= (int)$facts['in_flight'] ?> in flight. Budget this month:
    <?= $h(number_format((float)$facts['used_mb'], 0)) ?> of <?= (int)$c['test_budget_mb'] ?> MB used; next test about <?= $facts['estimate_mb'] === null ? 'unknown' : $h(number_format((float)$facts['estimate_mb'], 0)) ?> MB.
    Scheduling stays on the firewall's speed test settings; this policy only allows or refuses.</p>
  <?php if ($testLog): ?><div class="table-responsive"><table class="table table-sm mb-0"><caption>Recent decisions</caption>
    <thead><tr><th scope="col">When</th><th scope="col">Firewall</th><th scope="col">Decision</th><th scope="col">Reason</th></tr></thead><tbody>
    <?php foreach ($testLog as $t): ?><tr><td><?= $h($t['decided_at']) ?></td><td>#<?= (int)$t['firewall_id'] ?></td><td><?= $h($t['verdict']) ?></td><td class="small"><?= $h($t['reason']) ?></td></tr><?php endforeach; ?>
    </tbody></table></div><?php endif; ?>
</div></section>

<?php if ($canManage): ?>
<section class="card mb-3" aria-labelledby="cd-edit"><div class="card-body">
  <h2 class="h5" id="cd-edit">Details, contract and test policy</h2>
  <form method="post" class="row g-2"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="save">
    <input type="hidden" name="site_id" value="<?= (int)$c['site_id'] ?>">
    <?php $txt = [['name', 'Name', 120, 4], ['provider', 'Provider', 120, 4], ['account_ref', 'Account / circuit reference', 120, 4], ['contact_name', 'Provider contact', 120, 4],
                  ['contact_phone', 'Contact phone', 50, 4], ['contact_email', 'Contact e-mail', 190, 4], ['plan_down_mbps', 'Plan down (Mbps)', 10, 2], ['plan_up_mbps', 'Plan up (Mbps)', 10, 2],
                  ['monthly_cost', 'Monthly cost', 14, 2], ['currency', 'Currency (ISO)', 3, 2], ['contract_start', 'Contract start (YYYY-MM-DD)', 10, 2], ['contract_end', 'Contract end', 10, 2],
                  ['sla_availability_pct', 'SLA availability %', 10, 2], ['sla_min_outage_minutes', 'Ignore outages shorter than (min)', 6, 2],
                  ['test_window_start', 'Test window start (HH:MM)', 5, 2], ['test_window_end', 'Test window end', 5, 2], ['test_window_days', 'Test days (0=Sun, e.g. 1,2,3)', 13, 2],
                  ['test_max_concurrent', 'Tests at once', 2, 2], ['test_budget_mb', 'Monthly test budget (MB)', 9, 2]];
    foreach ($txt as [$k, $lbl, $max, $col]): $val = $c[$k] ?? ''; if (in_array($k, ['test_window_start', 'test_window_end'], true) && $val) { $val = substr((string)$val, 0, 5); } ?>
      <div class="col-md-<?= $col ?>"><label class="form-label small mb-1" for="ce-<?= $h($k) ?>"><?= $h($lbl) ?></label>
        <input class="form-control form-control-sm" name="<?= $h($k) ?>" id="ce-<?= $h($k) ?>" maxlength="<?= (int)$max ?>" value="<?= $h($val) ?>"<?= in_array($k, ['name', 'provider'], true) ? ' required' : '' ?>></div>
    <?php endforeach; ?>
    <div class="col-md-2"><label class="form-label small mb-1" for="ce-win">SLA window</label><select class="form-select form-select-sm" name="sla_window" id="ce-win">
      <?php foreach (['month', 'quarter', 'year'] as $w): ?><option value="<?= $w ?>"<?= $c['sla_window'] === $w ? ' selected' : '' ?>><?= ucfirst($w) ?></option><?php endforeach; ?></select></div>
    <div class="col-12"><label class="form-label small mb-1" for="ce-excl">SLA exclusions (contract wording, printed in reports)</label><textarea class="form-control form-control-sm" name="sla_exclusions" id="ce-excl" rows="2" maxlength="2000"><?= $v('sla_exclusions') ?></textarea></div>
    <div class="col-12"><label class="form-label small mb-1" for="ce-notes">Notes</label><textarea class="form-control form-control-sm" name="notes" id="ce-notes" rows="2" maxlength="2000"><?= $v('notes') ?></textarea></div>
    <div class="col-12 form-check ms-2"><input class="form-check-input" type="checkbox" name="test_consent" value="1" id="ce-consent"<?= (int)$c['test_consent'] ? ' checked' : '' ?>>
      <label class="form-check-label" for="ce-consent">The customer agreed to bandwidth tests on this circuit</label></div>
    <div class="col-12"><button class="btn btn-sm btn-primary">Save</button></div>
  </form>
  <form method="post" class="mt-2"<?= (int)$c['is_active'] ? ' data-confirm="Retire this circuit? Incidents and the test policy stop applying; history is kept."' : '' ?>><input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
    <input type="hidden" name="action" value="<?= (int)$c['is_active'] ? 'retire' : 'activate' ?>"><button class="btn btn-sm btn-outline-secondary"><?= (int)$c['is_active'] ? 'Retire circuit' : 'Reactivate circuit' ?></button></form>
</div></section>
<?php endif; ?>

<script type="application/json" id="circuit-data"><?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) ?></script>
<script src="/assets/vendor/chartjs-4.5.1/chart.umd.min.js"></script>
<script src="/assets/js/circuits.js?v=<?= rawurlencode(APP_VERSION) ?>"></script>
<?php include __DIR__ . '/inc/footer.php'; ?>
