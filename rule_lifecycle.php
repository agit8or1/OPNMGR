<?php
/**
 * Rule lifecycle (docs/RULE_LIFECYCLE.md): who owns each firewall rule and why, its periodic review, and temporary access.
 *
 *   GET  ?view=register[&customer=C]         the register of rule records in scope
 *   GET  ?view=queue[&customer=C]            the recertification queue, per customer
 *   GET  ?view=access[&customer=C]           temporary access; ?view=request&id=FW to request; ?view=grant&grant=N for one
 *   GET  ?view=rule&id=FW&kind=K&ref=R       the record of one rule (form, history, planner deployments, last use)
 *   GET  ?export=json|csv[&section=..][&customer=C]   evidence, scoped and redacted
 *   POST action=...                          see $actions: each action needs its own capability, then CSRF
 *
 * Read: rule.lifecycle.view. Record: rule.metadata.manage. Decide or delegate a review: rule.recertify (a removal is only
 * planned). Request temporary access: rule.access.request. Approve, reject, re-check: rule.access.approve. Every firewall
 * and record is limited to the user's customer scope (404 otherwise). Nothing here writes to a firewall: changes are
 * policy deployments, approved and applied through the policy pipeline.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/export_attachment.php';
require_once __DIR__ . '/inc/rule_lifecycle.php';
require_once __DIR__ . '/inc/rule_access.php';
require_permission('rule.lifecycle.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$src = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$str = fn(string $k, int $max = 200) => is_string($src[$k] ?? null) ? mb_substr(trim($src[$k]), 0, $max) : '';
$view = $str('view', 16) ?: 'register';
$customer = (int)($src['customer'] ?? 0);
if ($customer && !scope_can_customer($customer)) { $customer = 0; }
$fid = (int)($src['id'] ?? 0);
if ($fid) { require_firewall_scope($fid); }
$kind = $str('kind', 20);
$ref = $str('ref', 80);
$sec = isset(RLC_SECTIONS[$str('section', 8)]) ? $str('section', 8) : null;   // which copy of a rule that is in both OPNsense sections
$notFound = function (): void {
    http_response_code(404);
    exit('Not found');
};

// Evidence export (read): scoped and redacted.
$export = $str('export', 8);
if ($export !== '') {
    $data = rlc_export_data($customer ?: null);
    audit_log('rule.lifecycle.export', ['object_type' => 'rule_lifecycle', 'object_id' => $customer ? 'customer:' . $customer : 'scope',
        'customer_id' => $customer ?: null, 'message' => 'Rule lifecycle evidence exported as ' . ($export === 'csv' ? 'CSV' : 'JSON'),
        'metadata' => ['records' => count($data['records']), 'reviews' => count($data['reviews']), 'grants' => count($data['grants'])]]);
    header('Cache-Control: no-store, max-age=0');
    $stamp = gmdate('Ymd-His');
    if ($export === 'csv') {
        $section = in_array($str('section', 8), ['records', 'reviews', 'grants'], true) ? $str('section', 8) : 'records';
        send_report_attachment('rule-lifecycle-' . $section . '-' . $stamp . '.csv', rlc_export_csv($data, $section));
    } else {
        send_report_attachment('rule-lifecycle-' . $stamp . '.json', report_attachment_json($data));
    }
    exit;
}

$actions = ['save_meta' => 'rule.metadata.manage', 'renew' => 'rule.metadata.manage', 'archive' => 'rule.metadata.manage', 'open_review' => 'rule.metadata.manage',
            'delegate' => 'rule.recertify', 'decide' => 'rule.recertify',
            'access_request' => 'rule.access.request', 'access_replan' => 'rule.access.request', 'access_cancel' => 'rule.access.request',
            'access_approve' => 'rule.access.approve', 'access_reject' => 'rule.access.approve', 'access_recheck' => 'rule.access.approve',
            'access_plan_removal' => 'rule.access.approve'];
$errors = [];
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $str('action', 24);
    $need = $actions[$action] ?? 'rule.access.approve';
    require_permission($need);
    $grantId = (int)($_POST['grant'] ?? 0);
    $reviewId = (int)($_POST['review'] ?? 0);
    $metaId = (int)($_POST['meta'] ?? 0);
    $done = function (array $r, string $ok) use (&$msg, &$errors): void {
        if (!empty($r['ok'])) {
            $msg = $ok;
            return;
        }
        $errors = array_merge($errors, isset($r['errors']) ? (array)$r['errors'] : [(string)($r['error'] ?? 'Refused')]);
    };
    if (!isset($actions[$action])) {
        $errors[] = 'Unknown action';
    } elseif (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors[] = 'Invalid CSRF token. Reload the page and try again.';
    } elseif ($action === 'save_meta') {
        $done(rlc_meta_save($fid, $kind, $ref, $_POST, $sec), 'Rule record saved.');
    } elseif ($action === 'renew') {
        $done(rlc_meta_renew($metaId, $str('expires_on', 10), $str('renewal_note', 500)), 'Renewed.');
    } elseif ($action === 'archive') {
        $done(rlc_meta_archive($metaId), 'Record archived.');
    } elseif ($action === 'open_review') {
        $done(rlc_review_open($metaId), 'Review opened.');
    } elseif ($action === 'delegate') {
        $done(rlc_review_delegate($reviewId, (int)($_POST['delegate_to'] ?? 0)), 'Review delegated.');
    } elseif ($action === 'decide') {
        $r = rlc_review_decide($reviewId, $str('decision', 8), $str('note', 1000), $str('new_expires_on', 10));
        $done($r, 'Decision recorded.' . (!empty($r['deployment_id']) ? " The removal is planned as deployment #{$r['deployment_id']}; it needs approval before anything changes."
                                                                       : (!empty($r['ok']) && $r['error'] !== '' ? ' ' . $r['error'] . '.' : '')));
    } elseif ($action === 'access_request') {
        $r = rla_request($fid, $_POST);
        if ($r['ok']) { header('Location: /rule_lifecycle.php?view=grant&grant=' . $r['id']); exit; }
        $done($r, '');
        $view = 'request';
    } elseif ($action === 'access_replan') {
        $done(rla_replan($grantId), 'Re-planned.');
    } elseif ($action === 'access_cancel') {
        $done(rla_withdraw($grantId, 'cancelled', $str('note', 300)), 'Cancelled; nothing was applied.');
    } elseif ($action === 'access_approve') {
        $done(rla_approve($grantId), 'Approved: the activation starts at the start time and the reversion at expiry.');
    } elseif ($action === 'access_reject') {
        $done(rla_withdraw($grantId, 'rejected', $str('note', 300)), 'Rejected.');
    } elseif ($action === 'access_recheck') {
        $r = rla_recheck($grantId);
        $done($r, 'Re-checked: ' . ($r['state'] ?? '') . '.');
    } elseif ($action === 'access_plan_removal') {
        $r = rla_plan_removal($grantId);
        $done($r, 'Removal planned as deployment #' . ($r['deployment_id'] ?? 0) . '; review and approve it on the deployment page.');
    }
}

// What the chosen view shows, resolved before any output so a missing or out-of-scope object is a plain 404.
$fw = $meta = $obs = $g = null;
$both = false;   // the rule is in both OPNsense sections
$inv = ['ok' => false, 'error' => '', 'inventory' => [], 'backup_id' => 0, 'view' => []];
if ($view === 'rule') {
    $fw = $fid ? rlc_firewall($fid) : null;
    if (!$fw || !isset(RLC_KINDS[$kind]) || !rlc_valid_ref($ref)) { $notFound(); }
    $inv = rlc_load_inventory($fid);
    $obs = rlc_inventory_rule($inv['inventory'], $kind, $ref, $sec);
    $meta = rlc_meta_find($fid, $kind, $ref, $sec ?? $obs['section'] ?? null);
    if (!$meta && !$obs) { $notFound(); }
    $sec = $obs['section'] ?? $meta['section'];
    $both = rlc_in_both_sections($inv['inventory'], $kind, $ref);
} elseif ($view === 'request') {
    $fw = $fid ? platform_firewall($fid) : null;
    if (!$fw) { $notFound(); }
    $inv = rlc_load_inventory($fid);
} elseif ($view === 'grant') {
    $g = rla_get((int)($src['grant'] ?? 0));
    if (!$g) { $notFound(); }
}

$canMeta = can('rule.metadata.manage');
$canRecert = can('rule.recertify');
$canRequest = can('rule.access.request');
$canApprove = can('rule.access.approve');
$csrf = '<input type="hidden" name="csrf" value="' . $h(csrf_token()) . '">';
[$cw, $cp] = scope_sql('id');
$cq = db()->prepare("SELECT id, name FROM customers WHERE {$cw} ORDER BY name");
$cq->execute($cp);
$customers = $cq->fetchAll(PDO::FETCH_KEY_PAIR);
$kindLabel = fn(string $k) => RLC_KINDS[$k] ?? $k;
$today = date('Y-m-d');
$dueBadge = function (?string $due) use ($h, $today): string {
    if ($due === null || $due === '') { return '<span class="text-muted">none</span>'; }
    $cls = $due < $today ? 'text-bg-danger' : ($due <= date('Y-m-d', strtotime('+14 days')) ? 'text-bg-warning' : 'text-bg-light');
    return '<span class="badge ' . $cls . '">' . $h($due) . ($due < $today ? ' overdue' : '') . '</span>';
};
$statusBadge = function (string $s) use ($h): string {
    $cls = match ($s) {
        'active', 'revoked', 'decided' => 'text-bg-success', 'unresolved', 'activation_failed', 'missing' => 'text-bg-danger',
        'scheduled', 'activating', 'reverting', 'requested', 'pending' => 'text-bg-warning', default => 'text-bg-secondary',
    };
    return '<span class="badge ' . $cls . '">' . $h(str_replace('_', ' ', $s)) . '</span>';
};
$tabs = ['register' => 'Register', 'queue' => 'Review queue', 'access' => 'Temporary access'];
$customerForm = function (string $v) use ($h, $customers, $customer): string {
    $o = '<form method="get" action="/rule_lifecycle.php" class="row g-2 align-items-end mb-3" aria-label="Choose a customer"><input type="hidden" name="view" value="' . $h($v) . '">'
       . '<div class="col-sm-6 col-lg-4"><label class="form-label" for="rl-customer">Customer</label><select class="form-select" id="rl-customer" name="customer"><option value="">All customers in your scope</option>';
    foreach ($customers as $id => $name) { $o .= '<option value="' . (int)$id . '"' . ((int)$id === $customer ? ' selected' : '') . '>' . $h($name) . '</option>'; }
    return $o . '</select></div><div class="col-auto"><button class="btn btn-primary" type="submit">Show</button></div></form>';
};

header('Cache-Control: no-store, max-age=0');
$page_title = 'Rule lifecycle';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Rule lifecycle</h1>
  <div class="page-actions">
    <a class="btn btn-outline-primary btn-sm" href="/rule_lifecycle.php?<?= $h(http_build_query(array_filter(['export' => 'json', 'customer' => $customer ?: null]))) ?>"><i class="fas fa-file-export" aria-hidden="true"></i>Evidence (JSON)</a>
    <a class="btn btn-outline-primary btn-sm" href="/rule_lifecycle.php?<?= $h(http_build_query(array_filter(['export' => 'csv', 'section' => 'records', 'customer' => $customer ?: null]))) ?>"><i class="fas fa-file-csv" aria-hidden="true"></i>Records (CSV)</a>
  </div>
  <p class="page-description">Who owns each firewall rule and why, when it is reviewed, and temporary access with a pre-approved expiry. A ticket is a reference, never an authorisation; every change is a policy deployment that needs approval.</p>
</div>

<?php foreach ($errors as $e): ?><div class="alert alert-danger" role="alert"><?= $h($e) ?></div><?php endforeach; ?>
<?php if ($msg !== ''): ?><div class="alert alert-success" role="status"><?= $h($msg) ?></div><?php endif; ?>

<nav aria-label="Rule lifecycle"><ul class="nav nav-tabs mb-3">
<?php foreach ($tabs as $k => $label): ?>
  <li class="nav-item"><a class="nav-link<?= $view === $k ? ' active' : '' ?>"<?= $view === $k ? ' aria-current="page"' : '' ?> href="/rule_lifecycle.php?<?= $h(http_build_query(array_filter(['view' => $k, 'customer' => $customer ?: null]))) ?>"><?= $h($label) ?></a></li>
<?php endforeach; ?>
</ul></nav>

<?php if ($view === 'rule'):
    $use = rlc_last_use($fid, $kind, $ref, $sec);
    $owners = $canMeta ? rlc_staff_options($fid) : [];
    $tickets = $canMeta ? rlc_ticket_options($fid) : [];
    $v = fn(string $k) => $h($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'save_meta' && $errors ? ($_POST[$k] ?? '') : ($meta[$k] ?? ''));
?>
<h2 class="section-title"><?= $h($kindLabel($kind)) ?> on <?= $h($fw['hostname']) ?></h2>
<div class="card card-body mb-3">
  <dl class="row mb-0 small">
    <dt class="col-sm-3">Rule</dt><dd class="col-sm-9"><?= $h($obs['label'] ?? $meta['rule_label'] ?? '') ?> <span class="text-muted font-monospace"><?= $h($ref) ?></span></dd>
    <?php if ($both): $other = $sec === 'mvc' ? 'legacy' : 'mvc'; ?>
    <dt class="col-sm-3">Two copies</dt><dd class="col-sm-9">This rule is in both rule sections of the firewall under one ID. This page is about the copy in the <strong><?= $h(RLC_SECTIONS[$sec]) ?></strong>; <a href="/rule_lifecycle.php?<?= $h(http_build_query(['view' => 'rule', 'id' => $fid, 'kind' => $kind, 'ref' => $ref, 'section' => $other])) ?>">see the copy in the <?= $h(RLC_SECTIONS[$other]) ?></a>. Each has its own record.</dd>
    <?php endif; ?>
    <dt class="col-sm-3">In the newest backup</dt><dd class="col-sm-9"><?= $obs ? 'yes, backup #' . (int)$inv['backup_id'] . ', position ' . (int)$obs['position'] . ($obs['enabled'] ? '' : ' (disabled)') . ($obs['managed'] ? ' · managed by an OPNManager template' : '') : '<span class="badge text-bg-danger">not found</span>' ?></dd>
    <dt class="col-sm-3">Last observed use</dt><dd class="col-sm-9"><?= $h($use['text']) ?><?= $use['evidence'] ? '' : ' <span class="text-muted">(never read as unused)</span>' ?></dd>
    <?php if ($meta): ?>
    <dt class="col-sm-3">Record</dt><dd class="col-sm-9"><?= $statusBadge($meta['status']) ?> created by <?= $h($meta['created_by']) ?> <?= $h($meta['created_at']) ?><?= $meta['updated_at'] ? ', updated by ' . $h($meta['updated_by']) . ' ' . $h($meta['updated_at']) : '' ?></dd>
    <dt class="col-sm-3">Next review</dt><dd class="col-sm-9"><?= $dueBadge($meta['review_due_on']) ?> · expires <?= $dueBadge($meta['expires_on']) ?><?= $meta['renewed_at'] ? ' · renewed ' . $h($meta['renewed_at']) . ' by ' . $h($meta['renewed_by']) : '' ?></dd>
    <?php endif; ?>
  </dl>
</div>
<?php if ($canMeta): ?>
<form method="post" action="/rule_lifecycle.php" class="card card-body mb-3" aria-label="Rule record">
  <?= $csrf ?><input type="hidden" name="action" value="save_meta"><input type="hidden" name="view" value="rule">
  <input type="hidden" name="id" value="<?= $fid ?>"><input type="hidden" name="kind" value="<?= $h($kind) ?>"><input type="hidden" name="ref" value="<?= $h($ref) ?>"><input type="hidden" name="section" value="<?= $h($sec) ?>">
  <div class="row g-3">
    <div class="col-md-4"><label class="form-label" for="rl-owner">Owner (staff)</label>
      <select class="form-select" id="rl-owner" name="owner_user_id" required><option value="">Choose</option>
      <?php foreach ($owners as $id => $label): ?><option value="<?= (int)$id ?>"<?= (string)$id === (string)($meta['owner_user_id'] ?? '') ? ' selected' : '' ?>><?= $h($label) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-4"><label class="form-label" for="rl-approver">Approver (staff)</label>
      <select class="form-select" id="rl-approver" name="approver_user_id"><option value="">None recorded</option>
      <?php foreach ($owners as $id => $label): ?><option value="<?= (int)$id ?>"<?= (string)$id === (string)($meta['approver_user_id'] ?? '') ? ' selected' : '' ?>><?= $h($label) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-4"><label class="form-label" for="rl-interval">Review every (days)</label>
      <input class="form-control" type="number" min="7" max="1095" id="rl-interval" name="review_interval_days" value="<?= $v('review_interval_days') ?: (int)rlc_recert_settings()['interval_days'] ?>"></div>
    <div class="col-12"><label class="form-label" for="rl-just">Justification</label>
      <textarea class="form-control" id="rl-just" name="justification" rows="2" maxlength="4000" required><?= $v('justification') ?></textarea></div>
    <div class="col-12"><label class="form-label" for="rl-auth">Customer authorisation</label>
      <textarea class="form-control" id="rl-auth" name="customer_authorization" rows="2" maxlength="4000" aria-describedby="rl-auth-help"><?= $v('customer_authorization') ?></textarea>
      <div class="form-text" id="rl-auth-help">Who at the customer authorised the rule, when and how.</div></div>
    <div class="col-md-4"><label class="form-label" for="rl-tlink">ClientSt0r ticket</label>
      <select class="form-select" id="rl-tlink" name="ticket_link_id"><option value="">None, or a reference below</option>
      <?php foreach ($tickets as $id => $label): ?><option value="<?= (int)$id ?>"<?= (string)$id === (string)($meta['ticket_link_id'] ?? '') ? ' selected' : '' ?>><?= $h($label) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-3"><label class="form-label" for="rl-tref">Ticket reference</label><input class="form-control" id="rl-tref" name="ticket_ref" maxlength="64" value="<?= $v('ticket_ref') ?>"></div>
    <div class="col-md-5"><label class="form-label" for="rl-turl">Ticket link (https)</label><input class="form-control" id="rl-turl" name="ticket_url" maxlength="500" value="<?= $v('ticket_url') ?>"></div>
    <div class="col-md-4"><label class="form-label" for="rl-due">Next review</label><input class="form-control" type="date" id="rl-due" name="review_due_on" value="<?= $v('review_due_on') ?>"></div>
    <div class="col-md-4"><label class="form-label" for="rl-exp">Expires</label><input class="form-control" type="date" id="rl-exp" name="expires_on" value="<?= $v('expires_on') ?>"></div>
    <div class="col-md-4 d-flex align-items-end"><div class="form-check"><input class="form-check-input" type="checkbox" id="rl-notify" name="notify" value="1"<?= !$meta || (int)$meta['notify'] === 1 ? ' checked' : '' ?>><label class="form-check-label" for="rl-notify">Reminders raise incidents</label></div></div>
  </div>
  <p class="small text-muted mt-2 mb-2">A ticket is a reference only: it never authorises a change. Reminders follow alert policy mutes; maintenance windows only delay notifications.</p>
  <div><button class="btn btn-primary" type="submit"><?= $meta ? 'Save record' : 'Create record' ?></button></div>
</form>
<?php if ($meta && $meta['status'] !== 'archived'): ?>
<div class="row g-3 mb-3">
  <form method="post" action="/rule_lifecycle.php" class="col-md-8" aria-label="Renew">
    <?= $csrf ?><input type="hidden" name="action" value="renew"><input type="hidden" name="meta" value="<?= (int)$meta['id'] ?>"><input type="hidden" name="view" value="rule">
    <input type="hidden" name="id" value="<?= $fid ?>"><input type="hidden" name="kind" value="<?= $h($kind) ?>"><input type="hidden" name="ref" value="<?= $h($ref) ?>"><input type="hidden" name="section" value="<?= $h($sec) ?>">
    <div class="input-group"><label class="input-group-text" for="rl-renew">Renew until</label><input class="form-control" type="date" id="rl-renew" name="expires_on" required>
      <label class="visually-hidden" for="rl-renew-note">Reason for renewal</label><input class="form-control" id="rl-renew-note" name="renewal_note" maxlength="500" placeholder="why" required>
      <button class="btn btn-outline-primary" type="submit">Renew</button></div>
  </form>
  <div class="col-md-4 d-flex gap-2">
    <form method="post" action="/rule_lifecycle.php"><?= $csrf ?><input type="hidden" name="action" value="open_review"><input type="hidden" name="meta" value="<?= (int)$meta['id'] ?>"><input type="hidden" name="view" value="queue"><button class="btn btn-outline-secondary" type="submit">Open a review now</button></form>
    <form method="post" action="/rule_lifecycle.php"><?= $csrf ?><input type="hidden" name="action" value="archive"><input type="hidden" name="meta" value="<?= (int)$meta['id'] ?>"><button class="btn btn-outline-danger" type="submit">Archive record</button></form>
  </div>
</div>
<?php endif; ?>
<?php elseif ($meta): ?>
<div class="card card-body mb-3 small">
  <dl class="row mb-0">
    <dt class="col-sm-3">Owner</dt><dd class="col-sm-9"><?= $h($meta['owner_name'] ?? '—') ?></dd>
    <dt class="col-sm-3">Justification</dt><dd class="col-sm-9"><?= nl2br($h($meta['justification'])) ?></dd>
    <dt class="col-sm-3">Customer authorisation</dt><dd class="col-sm-9"><?= nl2br($h($meta['customer_authorization'] ?? '—')) ?></dd>
    <dt class="col-sm-3">Ticket</dt><dd class="col-sm-9"><?= $h($meta['ticket_ref'] ?? '—') ?> <span class="text-muted">(reference only)</span></dd>
    <dt class="col-sm-3">Approver</dt><dd class="col-sm-9"><?= $h($meta['approver_name'] ?? '—') ?> <?= $h($meta['approved_at'] ?? '') ?></dd>
  </dl>
</div>
<?php endif; ?>
<h3 class="section-title">Planner deployments of this rule</h3>
<?php $deps = rlc_deployment_history($fid, $ref, $both ? $sec : null); ?>
<?php if (!$deps): ?><p class="small text-muted">No rule editor deployment names this rule.</p><?php else: ?>
<div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col">Deployment</th><th scope="col">Operation</th><th scope="col">Status</th><th scope="col">Planned by</th><th scope="col">Approved by</th><th scope="col">Created</th></tr></thead><tbody>
<?php foreach ($deps as $d): ?><tr><td><a href="/policy_deploy.php?id=<?= (int)$d['id'] ?>">#<?= (int)$d['id'] ?></a></td><td><?= $h($d['operation']) ?></td><td><?= $h($d['status']) ?></td><td><?= $h($d['created_by']) ?></td><td><?= $h($d['approved_by'] ?? '—') ?></td><td><?= $h($d['created_at']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php endif; ?>
<?php if ($meta): ?>
<h3 class="section-title">History</h3>
<div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col">When</th><th scope="col">Event</th><th scope="col">Source</th><th scope="col">By</th><th scope="col">Detail</th></tr></thead><tbody>
<?php foreach (rlc_meta_history((int)$meta['id']) as $e): ?><tr><td><?= $h($e['created_at']) ?></td><td><?= $h($e['event']) ?></td><td><?= $h($e['source']) ?></td><td><?= $h($e['actor']) ?></td><td><?= $h($e['detail']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php endif; ?>
<p><a href="/rules.php?id=<?= $fid ?>">Back to the firewall rules</a></p>

<?php elseif ($view === 'queue'): ?>
<?= $customerForm('queue') ?>
<?php $queue = rlc_queue($customer ?: null, true, 500); $staff = []; ?>
<?php if (!$queue): ?><div class="card card-body text-muted">No reviews.</div><?php else: ?>
<div class="table-responsive"><table class="table table-sm align-middle"><thead><tr><th scope="col">Due</th><th scope="col">Customer</th><th scope="col">Firewall</th><th scope="col">Rule</th><th scope="col">Reason</th><th scope="col">Reviewer</th><th scope="col">Status</th><th scope="col">Decision</th></tr></thead><tbody>
<?php foreach ($queue as $r): ?>
  <tr>
    <td><?= $r['status'] === 'pending' ? $dueBadge($r['due_on']) : $h($r['due_on']) ?></td>
    <td><?= $h($r['customer_name'] ?? '—') ?></td>
    <td><?= $h($r['hostname']) ?></td>
    <td><a href="/rule_lifecycle.php?<?= $h(http_build_query(['view' => 'rule', 'id' => $r['firewall_id'], 'kind' => $r['rule_kind'], 'ref' => $r['rule_ref'], 'section' => $r['section']])) ?>"><?= $h($r['rule_label'] ?: $r['rule_ref']) ?></a><?= $h(rlc_section_note($r)) ?></td>
    <td><?= $h($r['reason']) ?><?= $r['escalated_at'] ? ' <span class="badge text-bg-danger">escalated</span>' : '' ?></td>
    <td><?= $h($r['delegate_name'] ?? $r['owner_name'] ?? '—') ?><?= $r['delegate_name'] ? ' <span class="text-muted">(delegated)</span>' : '' ?></td>
    <td><?= $statusBadge($r['status']) ?></td>
    <td>
    <?php if ($r['status'] !== 'pending'): ?>
      <?= $h($r['decision'] ?? '') ?> <?= $r['plan_deployment_id'] ? '<a href="/policy_deploy.php?id=' . (int)$r['plan_deployment_id'] . '">plan #' . (int)$r['plan_deployment_id'] . '</a>' : '' ?> <span class="text-muted small"><?= $h($r['decided_by'] ?? '') ?></span>
    <?php elseif ($canRecert): ?>
      <form method="post" action="/rule_lifecycle.php" class="d-flex flex-wrap gap-1 mb-1" aria-label="Decide review <?= (int)$r['id'] ?>">
        <?= $csrf ?><input type="hidden" name="action" value="decide"><input type="hidden" name="view" value="queue"><input type="hidden" name="review" value="<?= (int)$r['id'] ?>">
        <label class="visually-hidden" for="dec-<?= (int)$r['id'] ?>">Decision</label>
        <select class="form-select form-select-sm w-auto" id="dec-<?= (int)$r['id'] ?>" name="decision"><option value="keep">Keep</option><option value="change">Change</option><option value="remove">Remove (plan only)</option></select>
        <label class="visually-hidden" for="note-<?= (int)$r['id'] ?>">Reason</label><input class="form-control form-control-sm w-auto" id="note-<?= (int)$r['id'] ?>" name="note" maxlength="1000" placeholder="reason" required>
        <?php if ($r['reason'] === 'expiry'): ?><label class="visually-hidden" for="nx-<?= (int)$r['id'] ?>">New expiry</label><input class="form-control form-control-sm w-auto" type="date" id="nx-<?= (int)$r['id'] ?>" name="new_expires_on"><?php endif; ?>
        <button class="btn btn-sm btn-primary" type="submit">Record</button>
      </form>
      <?php $staff[$r['firewall_id']] ??= rlc_staff_options((int)$r['firewall_id'], 'rule.recertify'); ?>
      <form method="post" action="/rule_lifecycle.php" class="d-flex gap-1" aria-label="Delegate review <?= (int)$r['id'] ?>">
        <?= $csrf ?><input type="hidden" name="action" value="delegate"><input type="hidden" name="view" value="queue"><input type="hidden" name="review" value="<?= (int)$r['id'] ?>">
        <label class="visually-hidden" for="del-<?= (int)$r['id'] ?>">Delegate to</label>
        <select class="form-select form-select-sm w-auto" id="del-<?= (int)$r['id'] ?>" name="delegate_to"><?php foreach ($staff[$r['firewall_id']] as $id => $label): ?><option value="<?= (int)$id ?>"><?= $h($label) ?></option><?php endforeach; ?></select>
        <button class="btn btn-sm btn-outline-secondary" type="submit">Delegate</button>
      </form>
    <?php else: ?><span class="text-muted">—</span><?php endif; ?>
    </td>
  </tr>
<?php endforeach; ?>
</tbody></table></div>
<?php endif; ?>
<p class="small text-muted">Each review sends one reminder when it opens and one escalation when it is overdue; remove only plans a deployment. <a href="/rule_lifecycle.php?<?= $h(http_build_query(array_filter(['export' => 'csv', 'section' => 'reviews', 'customer' => $customer ?: null]))) ?>">Reviews (CSV)</a></p>

<?php elseif ($view === 'request'):
    $base = $inv;
    $ifaces = $base['ok'] ? $base['view']['interfaces'] : [];
    $tzq = db()->prepare('SELECT timezone FROM users WHERE id = ?');
    $tzq->execute([(int)($_SESSION['user_id'] ?? 0)]);
    $userTz = (string)($tzq->fetchColumn() ?: date_default_timezone_get());
    $pv = fn(string $k, string $d = '') => $h($_POST[$k] ?? $d);
?>
<h2 class="section-title">Request temporary access on <?= $h($fw['hostname']) ?></h2>
<?php if (!$canRequest): ?><div class="alert alert-info" role="note">Requesting temporary access needs rule.access.request.</div>
<?php elseif (!$base['ok']): ?><div class="alert alert-warning" role="alert"><?= $h($base['error']) ?></div>
<?php else: ?>
<form method="post" action="/rule_lifecycle.php" class="card card-body mb-3" aria-label="Temporary access request">
  <?= $csrf ?><input type="hidden" name="action" value="access_request"><input type="hidden" name="id" value="<?= $fid ?>">
  <div class="row g-3">
    <div class="col-md-4"><label class="form-label" for="ra-if">Interface</label><select class="form-select" id="ra-if" name="interface" required>
      <?php foreach ($ifaces as $k => $i): ?><option value="<?= $h($k) ?>"<?= ($_POST['interface'] ?? '') === $k ? ' selected' : '' ?>><?= $h($i['label'] ?? $k) ?> (<?= $h($k) ?>)</option><?php endforeach; ?></select></div>
    <div class="col-md-2"><label class="form-label" for="ra-proto">Protocol</label><select class="form-select" id="ra-proto" name="protocol">
      <?php foreach (['tcp', 'udp', 'tcp/udp', 'icmp', 'any'] as $p): ?><option<?= ($_POST['protocol'] ?? 'tcp') === $p ? ' selected' : '' ?>><?= $h($p) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-3"><label class="form-label" for="ra-src">Source (address, network or alias)</label><input class="form-control" id="ra-src" name="source" required value="<?= $pv('source') ?>"></div>
    <div class="col-md-3"><label class="form-label" for="ra-dst">Destination</label><input class="form-control" id="ra-dst" name="destination" value="<?= $pv('destination', 'any') ?>"></div>
    <div class="col-md-2"><label class="form-label" for="ra-port">Port</label><input class="form-control" id="ra-port" name="port" value="<?= $pv('port') ?>"></div>
    <div class="col-md-3"><label class="form-label" for="ra-start">Start (local time)</label><input class="form-control" type="datetime-local" id="ra-start" name="starts_local" required value="<?= $pv('starts_local') ?>"></div>
    <div class="col-md-4"><label class="form-label" for="ra-tz">Timezone</label><select class="form-select" id="ra-tz" name="timezone" required>
      <?php $selTz = (string)($_POST['timezone'] ?? $userTz); foreach (DateTimeZone::listIdentifiers() as $z): ?><option<?= $z === $selTz ? ' selected' : '' ?>><?= $h($z) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-3"><label class="form-label" for="ra-dur">Duration (minutes)</label><input class="form-control" type="number" min="<?= RLA_MIN_MINUTES ?>" max="<?= RLA_MAX_MINUTES ?>" id="ra-dur" name="duration_minutes" required value="<?= $pv('duration_minutes', '240') ?>"></div>
    <div class="col-12"><label class="form-label" for="ra-reason">Reason</label><textarea class="form-control" id="ra-reason" name="reason" rows="2" maxlength="1000" required><?= $pv('reason') ?></textarea></div>
    <div class="col-12"><label class="form-label" for="ra-auth">Customer authorisation</label><textarea class="form-control" id="ra-auth" name="customer_authorization" rows="2" maxlength="1000" required><?= $pv('customer_authorization') ?></textarea></div>
    <div class="col-md-4"><label class="form-label" for="ra-tref">Ticket reference</label><input class="form-control" id="ra-tref" name="ticket_ref" maxlength="64" value="<?= $pv('ticket_ref') ?>"></div>
    <div class="col-md-8"><label class="form-label" for="ra-turl">Ticket link (https)</label><input class="form-control" id="ra-turl" name="ticket_url" maxlength="500" value="<?= $pv('ticket_url') ?>"></div>
  </div>
  <p class="small text-muted mt-2 mb-2">The duration is elapsed time: across a daylight saving change the local end time shifts by an hour. A start time that does not exist or happens twice in the chosen timezone is refused. The expiry is never extended; a longer window is a new request.</p>
  <div><button class="btn btn-primary" type="submit">Plan the request</button></div>
</form>
<?php endif; ?>

<?php elseif ($view === 'grant'):
    $spec = json_decode((string)$g['rule_spec'], true) ?: [];
    $chg = fn(?string $j) => implode(', ', array_map(fn($c) => $c['op'] . ' ' . $c['kind'] . ' ' . $c['key'], json_decode((string)$j, true) ?: [])) ?: '—';
?>
<h2 class="section-title">Temporary access #<?= (int)$g['id'] ?> on <?= $h($g['hostname']) ?> <?= $statusBadge($g['status']) ?></h2>
<div class="card card-body mb-3 small">
  <dl class="row mb-0">
    <dt class="col-sm-3">Rule</dt><dd class="col-sm-9">pass <?= $h($spec['protocol'] ?? '') ?> from <?= $h($spec['source'] ?? '') ?> to <?= $h($spec['destination'] ?? '') ?><?= ($spec['port'] ?? '') !== '' ? ' port ' . $h($spec['port']) : '' ?> on <?= $h($spec['interface'] ?? '') ?></dd>
    <dt class="col-sm-3">Window (<?= $h($g['timezone']) ?>)</dt><dd class="col-sm-9"><?= $h(rla_format((int)$g['starts_epoch'], (string)$g['timezone'])) ?> to <?= $h(rla_format((int)$g['ends_epoch'], (string)$g['timezone'])) ?> (<?= (int)$g['duration_minutes'] ?> minutes)</dd>
    <dt class="col-sm-3">Window (UTC)</dt><dd class="col-sm-9"><?= $h(gmdate('Y-m-d H:i', (int)$g['starts_epoch'])) ?> to <?= $h(gmdate('Y-m-d H:i', (int)$g['ends_epoch'])) ?> UTC</dd>
    <dt class="col-sm-3">Requested</dt><dd class="col-sm-9"><?= $h($g['requested_by']) ?> <?= $h($g['requested_at']) ?> · <?= nl2br($h($g['reason'])) ?></dd>
    <dt class="col-sm-3">Customer authorisation</dt><dd class="col-sm-9"><?= nl2br($h($g['customer_authorization'])) ?></dd>
    <dt class="col-sm-3">Ticket</dt><dd class="col-sm-9"><?= $h($g['ticket_ref'] ?? '—') ?> <span class="text-muted">(reference only)</span></dd>
    <dt class="col-sm-3">Activation</dt><dd class="col-sm-9"><?= $g['activation_deployment_id'] ? '<a href="/policy_deploy.php?id=' . (int)$g['activation_deployment_id'] . '">deployment #' . (int)$g['activation_deployment_id'] . '</a>' : '—' ?> · <?= $h($chg($g['activation_changes'])) ?></dd>
    <dt class="col-sm-3">Reversion (pre-approved)</dt><dd class="col-sm-9"><?= $h($chg($g['reversion_changes'])) ?><?= $g['reversion_deployment_id'] ? ' · <a href="/policy_deploy.php?id=' . (int)$g['reversion_deployment_id'] . '">deployment #' . (int)$g['reversion_deployment_id'] . '</a>' : '' ?></dd>
    <dt class="col-sm-3">Approval</dt><dd class="col-sm-9"><?= $g['approved_by'] ? $h($g['approved_by']) . ' ' . $h($g['approved_at']) : 'not approved' ?> <span class="text-muted font-monospace"><?= $h(substr((string)($g['approval_hash'] ?: $g['binding_hash']), 0, 16)) ?></span></dd>
    <dt class="col-sm-3">Post-check</dt><dd class="col-sm-9"><?= $h($g['post_check_detail'] ?? '—') ?></dd>
    <dt class="col-sm-3">State</dt><dd class="col-sm-9"><?= $h($g['detail'] ?? '') ?><?= $g['unresolved_reason'] ? '<div class="text-danger">' . $h($g['unresolved_reason']) . '</div>' : '' ?><?= $g['revoked_confirmed_backup_id'] ? ' (confirmed by backup #' . (int)$g['revoked_confirmed_backup_id'] . ')' : '' ?></dd>
  </dl>
</div>
<div class="d-flex flex-wrap gap-2 mb-3">
<?php $btn = function (string $action, string $label, string $cls) use ($csrf, $g, $h): string {
    return '<form method="post" action="/rule_lifecycle.php">' . $csrf . '<input type="hidden" name="action" value="' . $h($action) . '"><input type="hidden" name="view" value="grant">'
         . '<input type="hidden" name="grant" value="' . (int)$g['id'] . '"><button class="btn ' . $cls . '" type="submit">' . $h($label) . '</button></form>';
}; ?>
<?php if ($g['status'] === 'requested' && $canApprove): ?><?= $btn('access_approve', 'Approve activation and reversion', 'btn-primary') ?><?= $btn('access_reject', 'Reject', 'btn-outline-danger') ?><?php endif; ?>
<?php if ($g['status'] === 'requested' && $canRequest): ?><?= $btn('access_replan', 'Re-plan', 'btn-outline-secondary') ?><?php endif; ?>
<?php if (in_array($g['status'], ['requested', 'scheduled'], true) && $canRequest): ?><?= $btn('access_cancel', 'Cancel', 'btn-outline-secondary') ?><?php endif; ?>
<?php if ($g['status'] === 'unresolved' && $canApprove): ?><?= $btn('access_recheck', 'Re-check now', 'btn-outline-primary') ?><?= $btn('access_plan_removal', 'Plan removal for review', 'btn-outline-danger') ?><?php endif; ?>
</div>

<?php else: /* register or access */ ?>
<?= $customerForm($view === 'access' ? 'access' : 'register') ?>
<?php if ($view === 'access'): $grants = rla_list($customer ?: null, 300); ?>
<?php if ($canRequest): ?>
<form method="get" action="/rule_lifecycle.php" class="row g-2 align-items-end mb-3" aria-label="Request temporary access"><input type="hidden" name="view" value="request">
  <div class="col-sm-6 col-lg-4"><label class="form-label" for="ra-fw">Firewall</label><select class="form-select" id="ra-fw" name="id">
  <?php [$fw_w, $fw_p] = scope_sql('customer_id'); $fq = db()->prepare("SELECT id, hostname FROM firewalls WHERE {$fw_w} ORDER BY hostname"); $fq->execute($fw_p);
        foreach ($fq->fetchAll(PDO::FETCH_KEY_PAIR) as $id => $hn): ?><option value="<?= (int)$id ?>"><?= $h($hn) ?></option><?php endforeach; ?></select></div>
  <div class="col-auto"><button class="btn btn-primary" type="submit">Request temporary access</button></div>
</form>
<?php endif; ?>
<?php if (!$grants): ?><div class="card card-body text-muted">No temporary access.</div><?php else: ?>
<div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col">#</th><th scope="col">Firewall</th><th scope="col">Window (UTC)</th><th scope="col">Requested by</th><th scope="col">Approved by</th><th scope="col">Status</th></tr></thead><tbody>
<?php foreach ($grants as $g): ?><tr><td><a href="/rule_lifecycle.php?view=grant&amp;grant=<?= (int)$g['id'] ?>">#<?= (int)$g['id'] ?></a></td><td><?= $h($g['hostname']) ?></td>
  <td><?= $h(gmdate('Y-m-d H:i', (int)$g['starts_epoch'])) ?> – <?= $h(gmdate('Y-m-d H:i', (int)$g['ends_epoch'])) ?></td><td><?= $h($g['requested_by']) ?></td><td><?= $h($g['approved_by'] ?? '—') ?></td><td><?= $statusBadge($g['status']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php endif; ?>
<?php else: $rows = rlc_register(['customer_id' => $customer], 1000); ?>
<?php if (!$rows): ?><div class="card card-body text-muted">No rule records yet. Open a firewall's rules and choose Ownership on a rule.</div><?php else: ?>
<div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col">Firewall</th><th scope="col">Kind</th><th scope="col">Rule</th><th scope="col">Owner</th><th scope="col">Next review</th><th scope="col">Expires</th><th scope="col">Ticket</th><th scope="col">Status</th></tr></thead><tbody>
<?php foreach ($rows as $m): ?><tr>
  <td><?= $h($m['hostname']) ?></td><td><?= $h($kindLabel($m['rule_kind'])) ?></td>
  <td><a href="/rule_lifecycle.php?<?= $h(http_build_query(['view' => 'rule', 'id' => $m['firewall_id'], 'kind' => $m['rule_kind'], 'ref' => $m['rule_ref'], 'section' => $m['section']])) ?>"><?= $h($m['rule_label'] ?: $m['rule_ref']) ?></a><?= $h(rlc_section_note($m)) ?></td>
  <td><?= $h($m['owner_name'] ?? '—') ?></td><td><?= $dueBadge($m['review_due_on']) ?><?= $m['review_id'] ? ' <span class="badge text-bg-info">in queue</span>' : '' ?></td><td><?= $dueBadge($m['expires_on']) ?></td>
  <td><?= $h($m['ticket_ref'] ?? '—') ?></td><td><?= $statusBadge($m['status']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>

<?php include __DIR__ . '/inc/footer.php'; ?>
