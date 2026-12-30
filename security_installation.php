<?php
/**
 * Security Center > Installation: the local configuration health of THIS OPNManager installation (accounts and
 * second factors, administrative exposure settings, PHP hardening, the manager certificate, file permissions, keys,
 * backups, agents, credentials and the audit log). Managed firewalls are not assessed here: fleet exposure stays on the
 * Overview tab. The checks are read-only (inc/security/installation_posture.php) and make no network connection.
 *
 * Permissions, as traced in inc/permissions.php and the pages (3.149.x):
 *   - Host diagnostics today are administrator-only: system_update.php (PHP security section), diagnostics.php,
 *     logs.php, nginx_logs.php, system_backup.php and settings.php all call requireAdmin(); health.view (all roles)
 *     covers firewall health only, and report.view (all roles) firewall/customer reports, never the manager host.
 *   - This page reports installation-wide host posture, which no customer scope can narrow, so it has its own
 *     administrator-only capability security.installation (no existing capability fits precisely: security.manage
 *     is "change security settings", settings.manage is "edit settings", and this page also needs a read-and-export
 *     right). Viewing, exporting, rechecking and exceptions all require it. Technicians (scoped or not), read-only users
 *     and any non-staff role get 403 from require_permission(); the tab is hidden from them in the sub-navigation.
 *   - Writes (recheck, exception add/withdraw) also need a valid CSRF token. Views (at most one entry per user per 15
 *     minutes), exports, rechecks and exception changes are written to the audit log.
 *
 * Export: ?export=json returns the machine-readable report (schema opnmgr.installation-posture/1). It holds counts,
 * states, masked usernames and key-id prefixes only, never a secret, key, hash, TOTP secret or firewall address, and
 * it is only ever downloaded by the administrator: posture data is never transmitted anywhere.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/installation_posture.php';
requireLogin();
// A refusal is a real 403 (require_permission() redirects browsers to the dashboard), audited like require_permission().
if (!can('security.installation')) {
    audit_log('authz.denied', ['success' => false, 'message' => sprintf('Role "%s" denied capability "security.installation"', current_role() ?? 'anonymous'),
        'metadata' => ['capability' => 'security.installation']]);
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "403 Forbidden: the installation security report is for administrators.\n";
    exit;
}
require_permission('security.installation'); // the shared gate as well (a no-op here), so the analysis and readers see it

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$actor = (string)($_SESSION['username'] ?? 'unknown');
$notice = '';
$noticeType = 'success';
$refresh = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(400);
        [$notice, $noticeType] = ['Invalid CSRF token. Nothing was changed.', 'danger'];
    } elseif ($action === 'recheck') {
        $refresh = true;
        audit_log('security.installation_recheck', ['object_type' => 'installation_posture', 'message' => 'Installation posture rechecked']);
        $notice = 'Rechecked now.';
    } elseif ($action === 'exception_add') {
        $r = installation_posture_exception_add((string)($_POST['check_id'] ?? ''), (string)($_POST['scope'] ?? ''), (string)($_POST['reason'] ?? ''),
            (string)($_POST['owner'] ?? ''), (string)($_POST['expires'] ?? ''), $actor);
        [$notice, $noticeType] = $r['ok'] ? ['Exception recorded. The finding is shown as accepted until the expiry date.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'exception_revoke') {
        $r = installation_posture_exception_revoke((int)($_POST['id'] ?? 0), $actor, (string)($_POST['why'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? ['Exception withdrawn. The finding counts again.', 'success'] : [$r['error'], 'danger'];
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
}

$result = installation_posture_result($refresh);
$exceptions = installation_posture_exceptions();

if (($_GET['export'] ?? '') === 'json') {
    audit_log('security.installation_export', ['object_type' => 'installation_posture', 'message' => 'Installation posture exported (JSON)',
        'metadata' => ['format' => 'json', 'computed_at' => $result['generated_at']]]);
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="opnmanager-installation-posture-' . gmdate('Ymd-His') . '.json"');
    header('Cache-Control: no-store');
    echo json_encode(installation_posture_export($result, $exceptions), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

// A view is audited at most once per user per 15 minutes, so reloading does not flood the log.
try {
    $seen = db()->prepare("SELECT 1 FROM audit_log WHERE action = 'security.installation_view' AND user_id = ? AND occurred_at > NOW() - INTERVAL 15 MINUTE LIMIT 1");
    $seen->execute([(int)($_SESSION['user_id'] ?? 0)]);
    if ($seen->fetchColumn() === false) {
        audit_log('security.installation_view', ['object_type' => 'installation_posture', 'message' => 'Installation posture viewed']);
    }
} catch (Throwable $e) {
    error_log('OPNMGR: installation posture view audit failed: ' . $e->getMessage());
}

$checks = installation_posture_apply_exceptions($result['checks'], $exceptions);
$summary = installation_posture_summary($checks);
$statusLabel = installation_posture_statuses() + ['accepted' => 'Accepted (exception)'];
$statusTone = ['pass' => 'success', 'warn' => 'warning', 'fail' => 'danger', 'unknown' => 'neutral', 'not_applicable' => 'secondary', 'accepted' => 'info'];
$sevTone = ['critical' => 'danger', 'high' => 'danger', 'medium' => 'warning', 'low' => 'info', 'info' => 'neutral'];
$order = ['fail' => 0, 'warn' => 1, 'unknown' => 2, 'pass' => 3, 'not_applicable' => 4];
$sevOrder = array_flip(installation_posture_severities());
$open = array_values(array_filter($checks, fn($c) => in_array($c['status'], ['fail', 'warn'], true) && empty($c['exception'])));
usort($open, fn($a, $b) => [$order[$a['status']], $sevOrder[$a['severity']]] <=> [$order[$b['status']], $sevOrder[$b['severity']]]);
$groups = [];
foreach ($checks as $c) {
    $groups[$c['group']][] = $c;
}
$owners = db()->query("SELECT username FROM users WHERE is_active = 1 AND role IN ('admin', 'technician', 'readonly') ORDER BY username")->fetchAll(PDO::FETCH_COLUMN);
$csrf = csrf_token();
$slug = fn(string $id) => 'chk-' . preg_replace('/[^a-z0-9]+/', '-', $id);
$maxDate = date('Y-m-d', time() + INSTALLATION_POSTURE_MAX_EXCEPTION_DAYS * 86400);
$minDate = date('Y-m-d', time() + 86400);
$exState = ['active' => ['In force', 'success'], 'expired' => ['Expired', 'neutral'], 'revoked' => ['Withdrawn', 'neutral']];

$page_title = 'Installation security';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Installation security</h1>
  <div class="page-actions d-print-none">
    <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="recheck">
      <button class="btn btn-outline-secondary">Recheck now</button></form>
    <a class="btn btn-outline-secondary" href="/security_installation.php?export=json">Export JSON</a>
    <button type="button" class="btn btn-outline-secondary" data-print>Print</button>
  </div>
  <p class="page-description">The configuration health of this OPNManager installation: accounts, exposure settings, PHP, certificate, files, keys, backups,
    agents and audit log. Managed firewalls are assessed on the <a href="/security_center.php">Overview</a>. This report is not a compliance certification.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<section class="card mb-3" aria-labelledby="ip-about"><div class="card-body">
  <h2 class="h6" id="ip-about">About this report</h2>
  <dl class="row mb-0 small">
    <dt class="col-sm-3">Installation version</dt><dd class="col-sm-9"><?= $h($result['version']) ?></dd>
    <dt class="col-sm-3">Scope</dt><dd class="col-sm-9">This installation (the manager host and its settings), not the managed firewalls</dd>
    <dt class="col-sm-3">Computed</dt><dd class="col-sm-9"><?= $h($result['generated_at']) ?> UTC<?= !empty($result['cached']) ? ' (cached; up to ' . (int)(INSTALLATION_POSTURE_TTL / 60) . ' minutes old)' : '' ?></dd>
    <dt class="col-sm-3">Limitations</dt><dd class="col-sm-9"><ul class="mb-0 ps-3"><?php foreach (installation_posture_limitations() as $l): ?><li><?= $h($l) ?></li><?php endforeach; ?></ul></dd>
  </dl>
</div></section>

<div class="row g-3 mb-3">
  <?php foreach (['fail' => $summary['fail'], 'warn' => $summary['warn'], 'unknown' => $summary['unknown'], 'accepted' => $summary['accepted'], 'pass' => $summary['pass'], 'not_applicable' => $summary['not_applicable']] as $k => $n): ?>
  <div class="col-6 col-md-4 col-xl-2"><div class="card card-body h-100">
    <div class="small text-muted"><?= $h($statusLabel[$k]) ?></div><div class="fs-3 fw-semibold"><?= (int)$n ?></div></div></div>
  <?php endforeach; ?>
</div>

<section class="card mb-3" aria-labelledby="ip-open">
  <div class="card-body pb-0"><h2 class="h5" id="ip-open">Open findings</h2></div>
  <?php if (!$open): ?>
  <div class="card-body text-muted">No open warning or failure.<?= $summary['unknown'] ? ' ' . (int)$summary['unknown'] . ' check(s) could not be measured; see below.' : '' ?></div>
  <?php else: ?>
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <caption class="visually-hidden">Open findings, most serious first</caption>
    <thead><tr><th scope="col">Check</th><th scope="col">Status</th><th scope="col">Severity</th><th scope="col">Why</th></tr></thead>
    <tbody>
    <?php foreach ($open as $c): ?>
      <tr><th scope="row"><a href="#<?= $h($slug($c['id'])) ?>"><?= $h($c['title']) ?></a></th>
        <td><span class="status-badge tone-<?= $statusTone[$c['status']] ?>"><?= $h($statusLabel[$c['status']]) ?></span></td>
        <td><span class="status-badge tone-<?= $sevTone[$c['severity']] ?>"><?= $h(ucfirst($c['severity'])) ?></span></td>
        <td><?= $h($c['reason']) ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</section>

<?php foreach ($groups as $group => $list): usort($list, fn($a, $b) => $order[$a['status']] <=> $order[$b['status']]); ?>
<section class="mb-3" aria-labelledby="g-<?= $h(hash('sha256', $group)) ?>">
  <h2 class="h5" id="g-<?= $h(hash('sha256', $group)) ?>"><?= $h($group) ?></h2>
  <?php foreach ($list as $c): $st = !empty($c['exception']) ? 'accepted' : $c['status']; $sid = $slug($c['id']); ?>
  <article class="card mb-2" id="<?= $h($sid) ?>" aria-labelledby="<?= $h($sid) ?>-t"><div class="card-body">
    <div class="d-flex flex-wrap gap-2 align-items-center mb-2">
      <h3 class="h6 mb-0 me-auto" id="<?= $h($sid) ?>-t"><?= $h($c['title']) ?> <span class="small text-muted text-mono"><?= $h($c['id']) ?></span></h3>
      <span class="status-badge tone-<?= $statusTone[$st] ?>">Status: <?= $h($statusLabel[$st]) ?></span>
      <span class="status-badge tone-<?= $sevTone[$c['severity']] ?>">Severity: <?= $h(ucfirst($c['severity'])) ?></span>
    </div>
    <p class="mb-2"><?= $h($c['reason']) ?></p>
    <dl class="row small mb-2">
      <dt class="col-sm-4">Scope</dt><dd class="col-sm-8"><?= $h($c['scope']['label']) ?></dd>
      <?php foreach ($c['observed'] as $k => $v): ?><dt class="col-sm-4"><?= $h($k) ?></dt><dd class="col-sm-8"><?= $h(is_bool($v) ? ($v ? 'yes' : 'no') : $v) ?></dd><?php endforeach; ?>
      <dt class="col-sm-4">Observed at</dt><dd class="col-sm-8"><?= $h($c['observed_at']) ?></dd>
    </dl>
    <?php if ($c['steps']): ?><div class="small"><strong>Recommended steps</strong><ol class="mb-2"><?php foreach ($c['steps'] as $s): ?><li><?= $h($s) ?></li><?php endforeach; ?></ol></div><?php endif; ?>
    <dl class="row small text-muted mb-0">
      <dt class="col-sm-4">Verification</dt><dd class="col-sm-8"><?= $h($c['verification']) ?></dd>
      <dt class="col-sm-4">Rollback</dt><dd class="col-sm-8"><?= $h($c['rollback']) ?></dd>
      <dt class="col-sm-4">Recheck</dt><dd class="col-sm-8"><?= $h($c['recheck']) ?></dd>
    </dl>
    <?php if (!empty($c['exception'])): $e = $c['exception']; ?>
    <div class="alert alert-info small mt-2 mb-0">Accepted until <?= $h(substr((string)$e['expires_at'], 0, 10)) ?> (owner <?= $h($e['owner']) ?>, added by <?= $h($e['created_by']) ?>): <?= $h($e['reason']) ?></div>
    <?php elseif (!empty($c['exception_lapsed'])): ?>
    <div class="small text-warning mt-2">An exception for this finding expired on <?= $h(substr((string)$c['exception_lapsed']['expires_at'], 0, 10)) ?>; it counts again.</div>
    <?php endif; ?>
    <?php if (in_array($c['status'], ['warn', 'fail'], true) && empty($c['exception'])): ?>
    <details class="mt-2 d-print-none"><summary class="small">Accept with an exception</summary>
      <form method="post" class="row g-2 mt-1">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="exception_add">
        <input type="hidden" name="check_id" value="<?= $h($c['id']) ?>"><input type="hidden" name="scope" value="<?= $h($c['scope']['id']) ?>">
        <div class="col-md-6"><label class="form-label small mb-1" for="<?= $h($sid) ?>-reason">Reason</label>
          <textarea class="form-control form-control-sm" name="reason" id="<?= $h($sid) ?>-reason" required minlength="10" maxlength="500" rows="2"></textarea></div>
        <div class="col-6 col-md-3"><label class="form-label small mb-1" for="<?= $h($sid) ?>-owner">Owner</label>
          <select class="form-select form-select-sm" name="owner" id="<?= $h($sid) ?>-owner" required><?php foreach ($owners as $o): ?>
            <option value="<?= $h($o) ?>"<?= $o === $actor ? ' selected' : '' ?>><?= $h($o) ?></option><?php endforeach; ?></select></div>
        <div class="col-6 col-md-3"><label class="form-label small mb-1" for="<?= $h($sid) ?>-exp">Expires (max <?= (int)INSTALLATION_POSTURE_MAX_EXCEPTION_DAYS ?> days)</label>
          <input class="form-control form-control-sm" type="date" name="expires" id="<?= $h($sid) ?>-exp" required min="<?= $h($minDate) ?>" max="<?= $h($maxDate) ?>"></div>
        <div class="col-12"><button class="btn btn-sm btn-outline-secondary">Record exception</button></div>
      </form></details>
    <?php endif; ?>
  </div></article>
  <?php endforeach; ?>
</section>
<?php endforeach; ?>

<section class="card mb-3" aria-labelledby="ip-ex">
  <div class="card-body pb-0"><h2 class="h5" id="ip-ex">Exceptions</h2>
    <p class="small text-muted">Installation exceptions apply to this installation only and are kept after they expire or are withdrawn. Firewall exceptions are on
      <a href="/security_exceptions.php">Exceptions</a>.</p></div>
  <?php if (!$exceptions): ?><div class="card-body text-muted pt-0">None recorded.</div>
  <?php else: ?>
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <thead><tr><th scope="col">Check</th><th scope="col">Reason and owner</th><th scope="col">Expires</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($exceptions as $e): ?>
      <tr><td><span class="text-mono small"><?= $h($e['check_id']) ?></span><div class="small text-muted"><?= $h($e['scope']) ?></div></td>
        <td><?= $h($e['reason']) ?><div class="small text-muted"><?= $h($e['owner']) ?> · added by <?= $h($e['created_by']) ?> <?= $h(substr((string)$e['created_at'], 0, 10)) ?></div></td>
        <td><?= $h(substr((string)$e['expires_at'], 0, 10)) ?></td>
        <td><span class="status-badge tone-<?= $exState[$e['state']][1] ?>"><?= $h($exState[$e['state']][0]) ?></span>
          <?php if ($e['state'] === 'revoked'): ?><div class="small text-muted">by <?= $h($e['revoked_by']) ?> <?= $h(substr((string)$e['revoked_at'], 0, 10)) ?></div><?php endif; ?></td>
        <td class="text-end"><?php if ($e['state'] === 'active'): ?>
          <form method="post" class="d-inline d-print-none"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="exception_revoke">
            <input type="hidden" name="id" value="<?= (int)$e['id'] ?>">
            <button class="btn btn-sm btn-outline-secondary" data-confirm="Withdraw this exception? The finding counts again.">Withdraw</button></form>
        <?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</section>
<?php include __DIR__ . '/inc/footer.php'; ?>
