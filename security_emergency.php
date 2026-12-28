<?php
/**
 * Security Center > Emergency blocking (3.98.0). Enter an address or network, choose where and for how long, give a
 * reason; review the firewalls it reaches, which are ready and any conflicts; then block. Each firewall's state is
 * shown until it confirms; undo is one click, and the block stays "Removing" until every firewall confirms the removal
 * (failed removals are retried automatically and can be retried here). Only firewalls in the user's customer scope are
 * listed under a block (inc/security/emergency.php). Linked from the dashboard, the Security Center, firewall and customer
 * pages, IP lookup and incidents with the address and scope filled in.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/emergency.php';
require_permission('security.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$can = can('security.emergency_block');
emergency_reconcile();
$notice = null;
$noticeType = 'info';
$preview = null;
$in = [
    'value' => trim((string)($_POST['value'] ?? $_GET['ip'] ?? '')),
    'scope_type' => (string)($_POST['scope_type'] ?? (isset($_GET['firewall_id']) ? 'firewall' : (isset($_GET['customer_id']) ? 'customer' : 'fleet'))),
    'scope_ids' => [],
    'duration' => (string)($_POST['duration'] ?? '1h'),
    'custom_minutes' => (int)($_POST['custom_minutes'] ?? 0),
    'reason' => (string)($_POST['reason'] ?? ''),
    'ticket' => (string)($_POST['ticket'] ?? ''),
];

// Firewalls and customers come from separate lists; the chosen scope decides which one counts.
$in['scope_ids'] = $_SERVER['REQUEST_METHOD'] === 'POST'
    ? array_map('intval', (array)($in['scope_type'] === 'firewall' ? ($_POST['firewall_ids'] ?? []) : ($_POST['customer_ids'] ?? [])))
    : array_values(array_filter([(int)($_GET['firewall_id'] ?? $_GET['customer_id'] ?? 0)]));

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif (!$can) {
        [$notice, $noticeType] = ['Your role does not permit emergency blocks.', 'danger'];
    } elseif ($action === 'preview') {
        $preview = emergency_preview($in);
    } elseif ($action === 'block') {
        $r = emergency_block_create($in);
        if ($r['ok']) {
            header('Location: /security_emergency.php?block=' . $r['id']);
            exit;
        }
        $preview = emergency_preview($in);
    } elseif ($action === 'undo') {
        $r = emergency_block_remove((int)($_POST['block_id'] ?? 0));
        [$notice, $noticeType] = $r['ok'] ? ['Undo sent. Each firewall confirms the removal below.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'retry') {
        $r = emergency_block_retry((int)($_POST['block_id'] ?? 0));
        [$notice, $noticeType] = $r['ok'] ? ['Removal sent again to ' . $r['queued'] . ' firewall(s). Each confirms below.', 'success'] : [$r['error'], 'danger'];
    }
}

$blocks = emergency_block_list(false, 50);
$pending = (bool)array_filter($blocks, fn($b) => array_filter($b['targets'], fn($t) => in_array($t['status'], ['queued', 'removing'], true)));
[$cw, $cp] = scope_sql('c.id');
$cq = db()->prepare("SELECT id, name FROM customers c WHERE {$cw} ORDER BY name");
$cq->execute($cp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
[$fw_w, $fw_p] = scope_sql('f.customer_id');
$fq = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$fw_w} ORDER BY c.name, f.hostname");
$fq->execute($fw_p);
$firewalls = $fq->fetchAll(PDO::FETCH_ASSOC);
$tone = ['enforced' => 'success', 'queued' => 'warning', 'removing' => 'warning', 'failed' => 'danger', 'refused' => 'danger', 'not_ready' => 'neutral',
         'remove_failed' => 'danger', 'removed' => 'neutral', 'expired' => 'neutral'];
$word = ['enforced' => 'Enforced', 'queued' => 'Waiting for the firewall', 'removing' => 'Removing', 'failed' => 'Failed', 'refused' => 'Refused',
         'not_ready' => 'Not ready', 'remove_failed' => 'Removal failed', 'removed' => 'Removed', 'expired' => 'Expired'];
$csrf = csrf_token();
$page_title = 'Emergency blocking';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Emergency blocking</h1>
  <p class="page-description">Block an address or network right away, on one firewall or many. It is enforced through a table on each firewall within a
    check-in (no configuration change), expires on the firewall itself, and can be undone at once. A firewall counts as blocking only after it confirms.</p>
</div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="alert"><?= $h($notice) ?></div><?php endif; ?>

<?php if ($can): ?>
<form method="post" class="card card-body mb-3 vstack gap-3" aria-labelledby="eb-title">
  <h2 class="section-title mb-0" id="eb-title">Block an address</h2>
  <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
  <div class="row g-3">
    <div class="col-md-4"><label class="form-label" for="eb-value">IP address or network</label>
      <input class="form-control font-monospace" id="eb-value" name="value" value="<?= $h($in['value']) ?>" required placeholder="203.0.113.7 or 198.51.100.0/24"></div>
    <div class="col-md-4"><label class="form-label" for="eb-dur">For</label>
      <select class="form-select" id="eb-dur" name="duration">
        <?php foreach (['15m' => '15 minutes', '1h' => '1 hour', '4h' => '4 hours', '24h' => '24 hours', '7d' => '7 days', 'custom' => 'Custom', 'permanent' => 'Permanent (administrators)'] as $k => $l): ?>
          <option value="<?= $k ?>" <?= $in['duration'] === $k ? 'selected' : '' ?> <?= $k === 'permanent' && !can('security.emergency_permanent') ? 'disabled' : '' ?>><?= $h($l) ?></option>
        <?php endforeach; ?></select></div>
    <div class="col-md-4"><label class="form-label" for="eb-mins">Custom minutes</label>
      <input class="form-control" id="eb-mins" name="custom_minutes" type="number" min="5" max="43200" value="<?= $in['custom_minutes'] ?: '' ?>"></div>
  </div>
  <fieldset><legend class="form-label fs-6">Where</legend>
    <div class="row g-2">
      <?php foreach (['firewall' => 'These firewalls', 'customer' => 'This customer', 'customers' => 'These customers', 'fleet' => 'All my firewalls'] as $k => $l): ?>
        <div class="col-auto form-check ms-2"><input class="form-check-input" type="radio" name="scope_type" id="eb-s-<?= $k ?>" value="<?= $k ?>" <?= $in['scope_type'] === $k ? 'checked' : '' ?>>
          <label class="form-check-label" for="eb-s-<?= $k ?>"><?= $h($l) ?></label></div>
      <?php endforeach; ?>
    </div>
    <div class="row g-2 mt-1">
      <div class="col-md-6"><label class="form-label small" for="eb-fw">Firewalls</label>
        <select class="form-select" id="eb-fw" multiple size="4" name="firewall_ids[]">
          <?php foreach ($firewalls as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $in['scope_type'] === 'firewall' && in_array((int)$f['id'], $in['scope_ids'], true) ? 'selected' : '' ?>><?= $h(($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname']) ?></option><?php endforeach; ?></select></div>
      <div class="col-md-6"><label class="form-label small" for="eb-cu">Customers</label>
        <select class="form-select" id="eb-cu" multiple size="4" name="customer_ids[]">
          <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>" <?= in_array($in['scope_type'], ['customer', 'customers'], true) && in_array((int)$c['id'], $in['scope_ids'], true) ? 'selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
    </div></fieldset>
  <div class="row g-3">
    <div class="col-md-8"><label class="form-label" for="eb-reason">Reason</label><input class="form-control" id="eb-reason" name="reason" value="<?= $h($in['reason']) ?>" required minlength="5" maxlength="500"></div>
    <div class="col-md-4"><label class="form-label" for="eb-ticket">Ticket (optional)</label><input class="form-control" id="eb-ticket" name="ticket" value="<?= $h($in['ticket']) ?>" maxlength="128"></div>
  </div>
  <?php if ($preview): ?>
  <div class="border rounded p-3" aria-live="polite">
    <?php if ($preview['errors']): ?><div class="alert alert-danger mb-2" role="alert"><ul class="mb-0"><?php foreach ($preview['errors'] as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
    <?php foreach ($preview['conflicts'] as $c): ?><div class="alert alert-warning mb-2 small"><?= $h($c) ?></div><?php endforeach; ?>
    <div class="small mb-2"><?= $preview['value'] !== '' ? 'Blocks <strong class="font-monospace">' . $h($preview['value']) . '</strong> ' . ($preview['permanent'] ? 'permanently' : 'until ' . $h($preview['expires_at'])) . ' on:' : '' ?></div>
    <ul class="list-unstyled small mb-0">
      <?php foreach ($preview['firewalls'] as $f): ?><li><?= $f['ready'] ? '<span class="status-badge tone-success">Ready</span>' : '<span class="status-badge tone-neutral">Not ready</span>' ?>
        <?= $h($f['hostname']) ?><?= $f['ready'] ? '' : ' <span class="text-muted">' . $h($f['reason']) . '</span>' ?></li><?php endforeach; ?>
    </ul>
  </div>
  <?php endif; ?>
  <div class="d-flex gap-2">
    <button class="btn btn-secondary" name="action" value="preview">Check</button>
    <?php if ($preview && $preview['ok']): ?><button class="btn btn-danger" name="action" value="block"><i class="fas fa-ban" aria-hidden="true"></i>Block now</button><?php endif; ?>
  </div>
</form>
<?php endif; ?>

<section class="card" aria-labelledby="ab-title"><div class="card-header"><h2 class="section-title mb-0" id="ab-title">Blocks</h2></div>
  <?php if (!$blocks): ?><div class="empty-state"><div class="empty-title">No emergency blocks</div></div><?php else: ?>
  <div class="table-responsive" role="region" aria-label="Emergency blocks" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Address</th><th scope="col">Until</th><th scope="col">Reason</th><th scope="col">Firewalls</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($blocks as $b): ?>
        <tr id="block-<?= (int)$b['id'] ?>" class="<?= $b['status'] === 'active' ? '' : 'text-muted' ?>">
          <td class="font-monospace"><?= $h($b['value']) ?><div class="small"><?= $h(ucfirst($b['status'])) ?> · <?= $h($b['created_by']) ?></div></td>
          <td class="small"><?= $b['expires_at'] ? $h($b['expires_at']) : 'Permanent' ?></td>
          <td class="small"><?= $h($b['reason']) ?><?= $b['ticket'] ? '<div class="text-muted">Ticket ' . $h($b['ticket']) . '</div>' : '' ?></td>
          <td class="small"><?php foreach ($b['targets'] as $t): ?><div><?php if ($t['status'] === 'remove_failed'): ?>
            <span class="status-badge tone-danger" title="<?= $h($t['detail']) ?>">Removal failed — still blocked on <?= $h($t['hostname']) ?></span>
            <div class="text-muted"><?= $h($t['last_error'] ?? '') ?> <?= $t['next_retry_at'] ? 'Next automatic retry ' . $h($t['next_retry_at']) . '.' : 'Automatic retries stopped after ' . (int)$t['remove_attempts'] . ' attempts.' ?></div>
            <?php else: ?><span class="status-badge tone-<?= $tone[$t['status']] ?? 'neutral' ?>" title="<?= $h($t['detail']) ?>"><?= $h($word[$t['status']] ?? $t['status']) ?></span>
            <?= $h($t['hostname']) ?><?php endif; ?></div><?php endforeach; ?></td>
          <td class="text-end"><?php if ($can && $b['can_manage'] && $b['status'] === 'active'): ?>
            <form method="post" data-confirm="Undo the emergency block on <?= $h($b['value']) ?>?"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
              <input type="hidden" name="action" value="undo"><input type="hidden" name="block_id" value="<?= (int)$b['id'] ?>">
              <button class="btn btn-sm btn-secondary">Undo</button></form>
            <?php elseif ($can && $b['can_manage'] && $b['status'] === 'removing' && array_filter($b['targets'], fn($t) => $t['status'] === 'remove_failed')): ?>
            <form method="post" data-confirm="Send the removal of <?= $h($b['value']) ?> again?"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
              <input type="hidden" name="action" value="retry"><input type="hidden" name="block_id" value="<?= (int)$b['id'] ?>">
              <button class="btn btn-sm btn-danger">Retry removal</button></form>
            <?php elseif ($can && !$b['can_manage'] && in_array($b['status'], ['active', 'removing'], true)): ?>
            <span class="small text-muted">Also covers firewalls outside your access</span><?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</section>
<?php if ($pending): ?><script nonce="<?= htmlspecialchars(csp_nonce()) ?>">opnmgrAutoReload(15000, { label: 'This page updates itself while blocks are applied,' });</script><?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
