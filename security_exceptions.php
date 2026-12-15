<?php
/**
 * Security Center > Exceptions (3.105.0, roadmap seccenter.exceptions): every security exception in one list.
 *
 * Protections turned off on a firewall (security profile overrides), exposure findings accepted as risks, and
 * addresses on the manual allow list, with reason, owner, expiry and who added them. Each is withdrawn through its
 * own feature (inc/security/exceptions.php), with that feature's permission. New exceptions are still added where
 * the decision is made: on the profile, the exposure finding or the threat feeds page.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/scope.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/exposure.php';
require_once __DIR__ . '/inc/security/protections.php';
require_once __DIR__ . '/inc/security/feeds.php';
require_once __DIR__ . '/inc/security/exceptions.php';
require_permission('security.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$actor = (string)($_SESSION['username'] ?? 'unknown');
$notice = ''; $noticeType = 'success';
$exSources = security_exception_sources();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif (($_POST['action'] ?? '') === 'withdraw') {
        $src = (string)($_POST['source'] ?? '');
        if (!isset($exSources[$src])) {
            [$notice, $noticeType] = ['Unknown exception type.', 'danger'];
        } elseif (!can(security_exception_capability($src))) {
            [$notice, $noticeType] = ['You do not have permission to withdraw this kind of exception.', 'danger'];
        } else {
            $r = security_exception_withdraw($src, (int)($_POST['id'] ?? 0), $actor);
            [$notice, $noticeType] = $r['ok'] ? ['Exception withdrawn. ' . ($src === 'profile' ? 'The firewall\'s next plan includes the protection again.' : ($src === 'exposure' ? 'The finding counts toward the score again.' : 'The address can be blocked again.')), 'success']
                                              : [$r['error'], 'danger'];
        }
    }
}

[$sw, $sp] = scope_sql('customer_id');
$fq = db()->prepare("SELECT id FROM firewalls WHERE {$sw}");
$fq->execute($sp);
$fwIds = array_map('intval', $fq->fetchAll(PDO::FETCH_COLUMN));
$custScope = scope_customer_ids();
$state = in_array($_GET['state'] ?? '', ['active', 'expiring', 'ended', 'all'], true) ? (string)$_GET['state'] : 'active';
$source = isset($exSources[$_GET['type'] ?? '']) ? (string)$_GET['type'] : '';
$custFilter = (int)($_GET['customer'] ?? 0);

$all = security_exceptions_list(['firewall_ids' => $fwIds, 'customer_ids' => $custScope, 'limit' => 2000]);
$counts = ['active' => 0, 'expiring' => 0, 'ended' => 0, 'no_expiry' => 0];
foreach ($all as $e) {
    if ($e['state'] === 'ended') { $counts['ended']++; continue; }
    $counts['active']++;
    if ($e['state'] === 'expiring') { $counts['expiring']++; }
    if ($e['expires_at'] === null) { $counts['no_expiry']++; }
}
$exRows = array_values(array_filter($all, function ($e) use ($state, $source, $custFilter) {
    if ($source !== '' && $e['source'] !== $source) { return false; }
    if ($custFilter && $e['customer_id'] !== $custFilter && !($e['source'] === 'allow' && $e['customer_id'] === null)) { return false; }
    return $state === 'all' || ($state === 'active' ? $e['state'] !== 'ended' : $e['state'] === $state);
}));
$cq = db()->prepare('SELECT id, name FROM customers WHERE ' . str_replace('customer_id', 'id', $sw) . ' ORDER BY name');
$cq->execute($sp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
$csrf = csrf_token();
$tone = ['active' => 'success', 'expiring' => 'warning', 'ended' => 'neutral'];
$stateLabel = ['active' => 'In force', 'expiring' => 'Expires soon', 'ended' => 'Ended'];
$link = function (array $e): string {
    if ($e['source'] === 'exposure' && $e['firewall_id']) { return '/security_exposure.php?firewall=' . $e['firewall_id']; }
    if ($e['source'] === 'allow') { return '/security_feeds.php#manual'; }
    return '/security_profiles.php';
};
$qs = fn(array $over) => '?' . http_build_query(array_filter(array_merge(['state' => $state, 'type' => $source, 'customer' => $custFilter ?: ''], $over), fn($v) => $v !== '' && $v !== null));

$page_title = 'Exceptions';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Exceptions</h1>
  <?php if (can('report.view')): ?><div class="page-actions"><a class="btn btn-outline-secondary" href="/customer_reports.php?preset=security">Security report</a></div><?php endif; ?>
  <p class="page-description">Everything that is deliberately left out of protection: protections turned off on a firewall, exposure findings accepted as
    risks, and allowed addresses. Add new ones where you make the decision (the security profile, the exposure finding or the threat feeds page).</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice): ?><div class="alert alert-<?= $noticeType ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<div class="row g-3 mb-3">
  <?php foreach ([['In force', $counts['active'], 'active', ''], ['Expire within ' . security_exception_soon_days() . ' days', $counts['expiring'], 'expiring', $counts['expiring'] ? 'warning' : ''],
                  ['No expiry date', $counts['no_expiry'], 'active', $counts['no_expiry'] ? 'warning' : ''], ['Ended (expired or withdrawn)', $counts['ended'], 'ended', '']] as [$label, $n, $st, $t]): ?>
  <div class="col-6 col-lg-3"><a class="card card-body h-100 text-reset text-decoration-none" href="<?= $h($qs(['state' => $st])) ?>">
    <div class="small text-muted"><?= $h($label) ?></div><div class="fs-3 fw-semibold<?= $t ? ' text-' . $t : '' ?>"><?= (int)$n ?></div></a></div>
  <?php endforeach; ?>
</div>

<form method="get" class="d-flex flex-wrap gap-2 mb-3 align-items-end">
  <div><label class="form-label small mb-1" for="f-state">Show</label>
    <select class="form-select form-select-sm" name="state" id="f-state"><?php foreach (['active' => 'In force', 'expiring' => 'Expiring soon', 'ended' => 'Ended', 'all' => 'All'] as $k => $l): ?>
      <option value="<?= $k ?>"<?= $state === $k ? ' selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
  <div><label class="form-label small mb-1" for="f-type">Type</label>
    <select class="form-select form-select-sm" name="type" id="f-type"><option value="">All types</option><?php foreach ($exSources as $k => $l): ?>
      <option value="<?= $k ?>"<?= $source === $k ? ' selected' : '' ?>><?= $h($l) ?></option><?php endforeach; ?></select></div>
  <?php if (count($customers) > 1): ?>
  <div><label class="form-label small mb-1" for="f-cust">Customer</label>
    <select class="form-select form-select-sm" name="customer" id="f-cust"><option value="">All customers</option><?php foreach ($customers as $c): ?>
      <option value="<?= (int)$c['id'] ?>"<?= $custFilter === (int)$c['id'] ? ' selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
  <?php endif; ?>
  <button class="btn btn-sm btn-outline-secondary">Filter</button>
</form>

<section class="card" aria-label="Exceptions">
  <?php if (!$exRows): ?>
  <div class="card-body text-muted"><?= $all ? 'No exceptions match the filter.' : 'No exceptions. Nothing has been left out of protection.' ?></div>
  <?php else: ?>
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <thead><tr><th scope="col">Type</th><th scope="col">Applies to</th><th scope="col">What</th><th scope="col">Reason and owner</th><th scope="col">Expires</th><th scope="col">State</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($exRows as $e): ?>
      <tr>
        <td><?= $h($exSources[$e['source']]) ?></td>
        <td><?= $e['firewall_id'] ? $h($e['hostname']) . ($e['customer'] ? '<div class="small text-muted">' . $h($e['customer']) . '</div>' : '') : $h($e['customer'] ?: 'All customers') ?></td>
        <td><a href="<?= $h($link($e)) ?>"><?= $h($e['what']) ?></a><div class="small text-muted"><?= $h($e['detail']) ?></div></td>
        <td><?= $h($e['reason']) ?><div class="small text-muted"><?= $h($e['owner'] !== '' ? $e['owner'] : 'no owner') ?> · added by <?= $h($e['created_by']) ?> <?= $h(substr($e['created_at'], 0, 10)) ?></div></td>
        <td><?= $e['expires_at'] ? $h(substr($e['expires_at'], 0, 10)) : '<span class="text-warning">Never</span>' ?></td>
        <td><span class="status-badge tone-<?= $tone[$e['state']] ?>"><?= $h($stateLabel[$e['state']]) ?></span>
          <?php if ($e['state'] === 'ended'): ?><div class="small text-muted"><?= $h($e['ended_by'] === 'expired' ? 'expired' : 'withdrawn by ' . $e['ended_by']) ?></div><?php endif; ?></td>
        <td class="text-end"><?php if ($e['state'] !== 'ended' && can(security_exception_capability($e['source']))): ?>
          <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="withdraw">
            <input type="hidden" name="source" value="<?= $h($e['source']) ?>"><input type="hidden" name="id" value="<?= (int)$e['id'] ?>">
            <button class="btn btn-sm btn-outline-secondary" data-confirm="Withdraw this exception? <?= $h($e['source'] === 'allow' ? 'The address can be blocked again.' : ($e['source'] === 'profile' ? 'The firewall\'s next plan includes the protection again.' : 'The finding counts toward the score again.')) ?>">Withdraw</button></form>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</section>
<p class="small text-muted mt-2">Precedence: an allowed address is left out of IP reputation lists (an emergency block still applies, with a warning when it is placed); a protection turned off is
  left out of that firewall's next plan; an accepted risk stays listed on the exposure page but does not count toward the score.</p>
<?php include __DIR__ . '/inc/footer.php'; ?>
