<?php
/**
 * Policy deployments: select a revision and targets, review each firewall's
 * concrete plan, approve it, run it.
 *
 *   ?revision=R            choose targets (with a quick preview per firewall)
 *   ?revision=R&preview=F  one firewall's plan without creating anything
 *   ?id=D                  a deployment: plans, blockers, approval, progress
 *   (none)                 list of deployments
 *
 * Every plan shows exactly which objects are created, modified (field by
 * field), adopted, reordered or removed, what is unsupported and what an
 * exception skips. Approval binds that plan; if the firewall's configuration
 * changes before execution the approval is voided and the plan is shown again.
 *
 * @since 3.79.0
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';

require_permission('template.view');

$h = fn($v) => htmlspecialchars((string)$v);
$message = '';
$depId = (int)($_GET['id'] ?? 0);
$revisionId = (int)($_GET['revision'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = '<div class="alert alert-danger">Invalid CSRF token.</div>';
    } else {
        $a = (string)($_POST['action'] ?? '');
        $out = null;
        switch ($a) {
            case 'plan':
                require_permission('template.manage');
                $r = policy_deployment_create((int)$_POST['revision_id'], (array)($_POST['firewalls'] ?? []), (string)($_POST['notes'] ?? ''));
                if ($r['ok']) { policy_deployment_request_fresh_backups((int)$r['id']); header('Location: policy_deploy.php?id=' . $r['id']); exit; }
                $out = $r;
                break;
            case 'push':
                // 3.136.0: "Push plan" = approve (when not yet approved) + apply, each with its own permission and checks.
                require_permission('template.apply');
                $pd = policy_deployment_get($depId);
                if ($pd && $pd['status'] === 'planned') { require_permission('template.approve'); }
                $out = policy_deployment_push($depId);
                break;
            case 'push_when_ready':
                // 3.143.0: push as soon as the fresh backup has arrived and the plan has no blocker (the reconciler does it).
                require_permission('template.apply');
                require_permission('template.approve');
                $out = policy_push_when_ready_request($depId);
                break;
            case 'push_firewall_revision':
                // 3.144.0: Push from Policy compliance (or any page that names a firewall and a revision); back to that page.
                require_permission('template.apply');
                require_permission('template.approve');
                $pfw = (int)($_POST['firewall_id'] ?? 0);
                $out = scope_can_firewall($pfw) ? policy_push_revision_to_firewall((int)($_POST['revision_id'] ?? 0), $pfw, 'Pushed from ' . substr((string)($_POST['from'] ?? 'compliance'), 0, 40))
                                                : ['ok' => false, 'error' => 'Firewall not found', 'deployment_id' => 0];
                $ret = (string)($_POST['return'] ?? '');
                if ($out['ok'] && preg_match('~^/(?!/)[A-Za-z0-9_./?=&#%-]*$~', $ret)) { header('Location: ' . $ret); exit; }
                if (!empty($out['deployment_id'])) { header('Location: policy_deploy.php?id=' . (int)$out['deployment_id']); exit; }
                break;
            case 'push_when_ready_cancel':
                require_permission('template.apply');
                $pd = policy_deployment_get($depId);
                $out = $pd && array_filter($pd['targets'], fn($t) => scope_can_firewall((int)$t['firewall_id'])) ? policy_push_when_ready_cancel($depId) : ['ok' => false, 'error' => 'Deployment not found'];
                if (($_POST['return'] ?? '') === 'firewall' && $pd && count($pd['targets']) === 1) {
                    header('Location: /firewall_details.php?id=' . (int)$pd['targets'][0]['firewall_id'] . '#security'); exit;
                }
                break;
            case 'refresh':
                // 3.136.0: one button for "the plan is old": a fresh backup is requested and the plan refreshes itself.
                require_permission('template.manage');
                $t = policy_target_get((int)$_POST['target_id']);
                if ($t && (int)$t['deployment_id'] === $depId && scope_can_firewall((int)$t['firewall_id'])) {
                    $state = policy_target_fresh_backup($t);
                    if ($state === 'fresh') { $out = policy_replan_target((int)$t['id']); $out['msg'] = 'The plan was refreshed from the newest backup.'; }
                    else { $out = ['ok' => $state !== 'failed', 'error' => 'A fresh backup could not be requested', 'msg' => 'A fresh backup was requested from the firewall; the plan refreshes by itself when it arrives (usually within a check-in).']; }
                } else {
                    $out = ['ok' => false, 'error' => 'Target not found'];
                }
                break;
            case 'approve':
                require_permission('template.approve');
                $out = policy_deployment_approve($depId);
                break;
            case 'execute':
                require_permission('template.apply');
                $out = policy_deployment_execute($depId);
                break;
            case 'schedule':
                // 3.112.0: start an approved deployment later (maintenance window); empty clears the schedule.
                require_permission('template.apply');
                $out = policy_deployment_schedule($depId, ($_POST['clear'] ?? '') === '1' ? null : (string)($_POST['scheduled_for'] ?? ''));
                if ($out['ok']) { $out['msg'] = $out['scheduled_for'] ? 'Scheduled for ' . $out['scheduled_for'] . '.' : 'Schedule cleared.'; }
                break;
            case 'cancel':
                require_permission('template.manage');
                $out = policy_deployment_cancel($depId);
                break;
            case 'replan':
                require_permission('template.manage');
                $t = policy_target_get((int)$_POST['target_id']);
                $out = ($t && (int)$t['deployment_id'] === $depId && scope_can_firewall((int)$t['firewall_id']))
                     ? policy_replan_target((int)$t['id']) : ['ok' => false, 'error' => 'Target not found'];
                break;
            case 'set_variable':
                // 3.146.1: a plan blocked by a value nobody has set ("management_sources has no value") says so and asks for
                // it here: saved for this firewall (or its customer), then the target is re-planned.
                require_permission('template.manage');
                $t = policy_target_get((int)($_POST['target_id'] ?? 0));
                $out = ($t && (int)$t['deployment_id'] === $depId && scope_can_firewall((int)$t['firewall_id']))
                     ? policy_set_missing_variable($t, (string)($_POST['name'] ?? ''), (string)($_POST['value'] ?? ''), (string)($_POST['scope'] ?? 'firewall'),
                                                   ($_POST['only_manager'] ?? '') === '1')
                     : ['ok' => false, 'error' => 'Target not found'];
                break;
            case 'allow_live':
                // 3.104.1: the "Preview only" blocker had no way forward on this page. An administrator allows OPNManager
                // to apply changes to this firewall (the lab designation, audited), and the target is re-planned.
                require_permission('settings.manage');
                $t = policy_target_get((int)$_POST['target_id']);
                if ($t && (int)$t['deployment_id'] === $depId && scope_can_firewall((int)$t['firewall_id'])) {
                    $lfw = platform_firewall((int)$t['firewall_id']);
                    platform_set_lab_firewall((int)$t['firewall_id'], true, (string)($lfw['hostname'] ?? ''));
                    $out = policy_replan_target((int)$t['id']);
                    if ($out['ok']) { $out['msg'] = 'Changes are now allowed on ' . ($lfw['hostname'] ?? 'this firewall') . '; the plan was re-checked (' . $out['status'] . ').'; }
                } else {
                    $out = ['ok' => false, 'error' => 'Target not found'];
                }
                break;
            case 'fresh_backup':
                require_permission('template.manage');
                $fid = (int)$_POST['firewall_id'];
                $out = scope_can_firewall($fid) ? policy_request_backup($fid, 'Fresh backup for a policy plan')
                                                : ['ok' => false, 'error' => 'Outside your scope'];
                if ($out['ok']) { $out['error'] = ''; $out['msg'] = 'Backup requested. The plan refreshes by itself when it arrives (next agent check-in).'; }
                break;
        }
        if ($out !== null) {
            $message = ($out['ok'] ?? false)
                ? '<div class="alert alert-success">' . $h($out['msg'] ?? 'Done.') . '</div>'
                : '<div class="alert alert-warning">' . $h($out['error'] ?? 'Failed') . '</div>';
        }
    }
}

/** One plan, rendered. */
function render_plan(array $plan, array $blockers, callable $h): string {
    $o = '';
    if ($blockers) {
        $o .= '<div class="alert alert-warning small py-2 mb-2"><strong>Not ready to push:</strong><ul class="mb-0">'
            . implode('', array_map(fn($b) => '<li>' . $h($b) . '</li>', $blockers)) . '</ul></div>';
    }
    foreach ($plan['warnings'] ?? [] as $w) {
        $o .= '<div class="small text-warning"><i class="fas fa-triangle-exclamation me-1"></i>' . $h($w) . '</div>';
    }
    if (!empty($plan['skipped'])) {
        $o .= '<div class="small text-muted mb-1">Skipped by exception: ' . implode(', ', array_map(fn($s) =>
            '<code>' . $h($s['key']) . '</code> (' . $h($s['reason']) . ', ' . $h($s['owner']) . ')', $plan['skipped'])) . '</div>';
    }
    if (!empty($plan['unsupported'])) {
        $o .= '<div class="small text-danger mb-1">Unsupported here: ' . implode(', ', array_map(fn($u) =>
            '<code>' . $h($u['key']) . '</code> ' . $h($u['reason']), $plan['unsupported'])) . '</div>';
    }
    if (empty($plan['changes'])) {
        return $o . '<div class="small text-muted">No changes.</div>';
    }
    $o .= '<table class="table table-sm small mb-0"><thead><tr><th scope="col">Change</th><th scope="col">Object</th><th scope="col">Details</th></tr></thead><tbody>';
    foreach ($plan['changes'] as $c) {
        $badge = ['create' => 'success', 'modify' => 'warning', 'adopt' => 'info', 'delete' => 'danger',
                  'reorder' => 'secondary'][$c['op']] ?? 'secondary';
        $details = '';
        if (!empty($c['fields'])) {
            foreach ($c['fields'] as $f => [$from, $to]) {
                $details .= '<div><code>' . $h($f) . '</code>: <span class="text-danger">' . $h($from ?? '∅') . '</span> &rarr; <span class="text-success">'
                          . $h($to ?? '∅') . '</span></div>';
            }
        } elseif (!empty($c['object'])) {
            $details = '<span class="font-monospace">' . $h(json_encode($c['object'], JSON_UNESCAPED_SLASHES)) . '</span>';
        }
        $o .= '<tr><td><span class="status-badge tone-' . $badge . '">' . $h($c['op']) . '</span></td><td>' . $h($c['kind']) . ' <code>' . $h($c['key'])
            . '</code><div class="text-muted">' . $h($c['identity']) . '</div></td><td>' . $details . '</td></tr>';
    }
    return $o . '</tbody></table>';
}

[$sw, $sp] = scope_sql('f.customer_id');

include __DIR__ . '/inc/header.php';
echo '<link rel="stylesheet" href="/assets/css/pages/policy_deploy.css?v=' . rawurlencode(APP_VERSION) . '">';
// One page header for the three views (a deployment, planning a revision, the list): each opens it with its own title.
$pdHeaderOpen = fn(): string => '<div class="page-header"><h1>';
?>
<div class="container-fluid">
<?php echo $message; ?>
<?php if ($depId > 0 && ($dep = policy_deployment_get($depId))):
    $dep['targets'] = array_values(array_filter($dep['targets'], fn($t) => scope_can_firewall((int)$t['firewall_id'])));
    // 3.136.0: a plan refreshes itself once the fresh backup it waited for has arrived.
    $pdRefreshed = false;
    foreach ($dep['targets'] as $pdT) {
        if (policy_target_refresh_from_newer_backup(policy_target_get((int)$pdT['id']) ?? $pdT)) { $pdRefreshed = true; }
    }
    if ($pdRefreshed) { $dep = policy_deployment_get($depId); $dep['targets'] = array_values(array_filter($dep['targets'], fn($t) => scope_can_firewall((int)$t['firewall_id']))); }
    $pdWaiting = [];
    foreach ($dep['targets'] as $pdT) {
        $pdB = in_array($pdT['status'], ['stale', 'blocked', 'planned'], true) ? policy_base_config((int)$pdT['firewall_id']) : ['ok' => true, 'fresh' => true];
        if (!($pdB['ok'] && $pdB['fresh'])) {
            $pq = db()->prepare("SELECT COUNT(*) FROM backups WHERE firewall_id = ? AND storage_path IS NULL AND description LIKE 'Fresh backup for a policy plan%' AND created_at > NOW() - INTERVAL 15 MINUTE");
            $pq->execute([(int)$pdT['firewall_id']]);
            $pdWaiting[(int)$pdT['id']] = (int)$pq->fetchColumn() > 0;
        }
    }
    $approvable = array_filter($dep['targets'], fn($t) => $t['status'] === 'planned' && (int)$t['approvable'] === 1);
    // Two-person approval (3.104.0): shown before anyone tries, enforced in policy_deployment_approve().
    $tpRev = policy_revision_get((int)$dep['revision_id']);
    $tp = policy_two_person_check($dep, $tpRev['content_decoded'] ?? [], policy_actor()); ?>
    <a href="policy_deploy.php" class="small text-muted"><i class="fas fa-arrow-left me-1"></i>Deployments</a>
    <?php $pdRemove = ($dep['mode'] ?? 'apply') === 'remove'; ?>
    <?= $pdHeaderOpen() ?><?php echo ($pdRemove ? 'Removal #' : 'Deployment #') . (int)$dep['id']; ?>: <?php echo $h($dep['template_name']); ?><?php if (!$pdRemove): ?> rev <?php echo (int)$dep['revision']; ?><?php endif; ?>
                <span class="status-badge tone-neutral"><?php echo $h($dep['status']); ?></span></h1>
        <div class="page-actions">
            <?php $pdCanPush = can('template.apply') && ($dep['status'] === 'approved' || ($dep['status'] === 'planned' && $approvable && can('template.approve') && $tp['allowed'])); ?>
            <?php if ($dep['status'] === 'planned' && $approvable && can('template.approve') && !$tp['allowed']): ?>
            <button class="btn btn-sm btn-warning" type="button" disabled title="<?php echo $h($tp['message']); ?>"><i class="fas fa-user-check me-1"></i>Needs another person to push</button>
            <?php elseif ($dep['status'] === 'planned' && empty($dep['push_when_ready_user_id']) && can('template.apply') && can('template.approve') && $tp['allowed']
                          && (array_filter($pdWaiting) || count($approvable) < count(array_filter($dep['targets'], fn($t) => $t['status'] !== 'skipped')))): ?>
            <form method="post" data-confirm="Push this plan as soon as it is ready? OPNManager waits for the fresh backup, rebuilds the plan and pushes it if it has no blocker. Each firewall takes a backup first and rolls back on its own if it stops checking in." data-confirm-label="Push when ready">
                <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="push_when_ready">
                <button class="btn btn-sm btn-danger"><i class="fas fa-paper-plane me-1" aria-hidden="true"></i>Push when ready</button></form>
            <?php elseif ($pdCanPush): ?>
            <form method="post" data-confirm="Push this plan to <?php echo $dep['status'] === 'approved' ? 'the approved firewalls' : count($approvable) . ' firewall(s)'; ?>? Each one takes a backup first, applies exactly the changes shown, is checked, and rolls back on its own if it stops checking in." data-confirm-label="Push plan">
                <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="push">
                <button class="btn btn-sm btn-danger"><i class="fas fa-paper-plane me-1" aria-hidden="true"></i>Push plan</button></form>
            <?php endif; ?>
            <?php if ($dep['status'] === 'approved' && can('template.apply')): ?>
            <?php if (!empty($dep['scheduled_for'])): ?>
            <form method="post" class="d-flex align-items-center gap-1"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                <input type="hidden" name="action" value="schedule"><input type="hidden" name="clear" value="1">
                <span class="status-badge tone-info" title="Started automatically then, with every check of an immediate apply"><i class="fas fa-clock me-1" aria-hidden="true"></i>Scheduled <?php echo $h(substr((string)$dep['scheduled_for'], 0, 16)); ?></span>
                <button class="btn btn-sm btn-outline-secondary">Unschedule</button></form>
            <?php else: ?>
            <form method="post" class="d-flex align-items-center gap-1"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                <input type="hidden" name="action" value="schedule">
                <label class="visually-hidden" for="sched-at">Apply at</label>
                <input type="datetime-local" class="form-control form-control-sm" id="sched-at" name="scheduled_for" required
                       min="<?php echo $h(date('Y-m-d\\TH:i', time() + 120)); ?>" max="<?php echo $h(date('Y-m-d\\TH:i', time() + 30 * 86400)); ?>">
                <button class="btn btn-sm btn-outline-danger" title="Apply automatically at this time (for example a maintenance window)"><i class="fas fa-clock me-1"></i>Schedule</button></form>
            <?php endif; ?>
            <?php if (!empty($dep['detail']) && str_starts_with((string)$dep['detail'], 'Scheduled start refused')): ?>
            <span class="small text-danger"><?php echo $h($dep['detail']); ?></span>
            <?php endif; ?>
            <?php endif; ?>
            <?php if (in_array($dep['status'], ['planned', 'approved', 'running', 'stopped'], true) && can('template.manage')): ?>
            <form method="post"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="cancel">
                <button class="btn btn-sm btn-outline-secondary">Cancel</button></form>
            <?php endif; ?>
        </div>
        <p class="page-description">Planned by <?php echo $h(implode(', ', policy_deployment_planners($dep)) ?: $dep['created_by']); ?> <?php echo $h($dep['created_at']); ?>
                <?php if ($dep['approved_by']): ?> · approved by <?php echo $h($dep['approved_by']); ?> <?php echo $h($dep['approved_at']); ?><?php endif; ?>
                <?php if ($dep['detail']): ?><br><?php echo $h($dep['detail']); ?><?php endif; ?></p>
    </div>
    <?php if (!empty($dep['push_when_ready_user_id']) && $dep['status'] === 'planned'): ?>
    <div class="alert alert-info small py-2 d-flex flex-wrap align-items-center gap-2" role="status"><span class="status-badge tone-warning status-pulse">Pushing when ready</span>
        <span>Asked <?php echo htmlspecialchars(substr((string)$dep['push_when_ready_at'], 11, 5), ENT_QUOTES, 'UTF-8'); ?>. It is pushed as soon as every firewall's fresh backup has arrived and its plan has no blocker (checked every two minutes; it gives up after 30 minutes). You can leave this page.</span>
        <?php if (can('template.apply')): ?><form method="post" class="ms-auto"><input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8'); ?>"><input type="hidden" name="action" value="push_when_ready_cancel">
            <button class="btn btn-sm btn-outline-secondary">Withdraw</button></form><?php endif; ?></div>
    <?php elseif (!empty($dep['push_when_ready_result']) && $dep['status'] === 'planned'): ?>
    <div class="alert alert-warning small py-2" role="status"><?php echo htmlspecialchars((string)$dep['push_when_ready_result'], ENT_QUOTES, 'UTF-8'); ?></div>
    <?php endif; ?>
    <?php if (isset($_GET['push_refused']) && !$tp['allowed']): ?>
    <div class="alert alert-warning small py-2" role="status">This plan was not pushed automatically: <?php echo htmlspecialchars((string)$tp['message'], ENT_QUOTES, 'UTF-8'); ?></div>
    <?php endif; ?>
    <div class="mb-3">
            <?php if ($tp['required'] && $dep['status'] === 'planned'): ?>
            <div class="alert alert-<?php echo $tp['allowed'] ? 'info' : 'warning'; ?> small mt-2 mb-0"><strong>Two-person approval.</strong>
                <?php echo $h($tp['mode'] === 'all' ? 'Every change needs approval by someone other than its planner.' : 'High-impact change (' . $tp['reason'] . '): it needs approval by someone other than its planner.'); ?>
                <?php echo $tp['allowed'] ? '' : 'You planned or re-planned it, so another approver must approve it.'; ?></div>
            <?php elseif ((int)($dep['two_person'] ?? 0) === 1): ?>
            <div class="small text-muted mt-1"><i class="fas fa-user-check me-1" aria-hidden="true"></i>Approved under two-person approval.</div>
            <?php endif; ?>
            <?php if (($dep['coordination'] ?? '') === 'all_or_nothing'): ?>
            <div class="alert alert-info small mt-2 mb-0"><strong>All or nothing.</strong> Every firewall below applies at the same time and waits
                (<em>awaiting peers</em>) until all are verified<?php echo !empty($dep['link_check']) ? ' and each reports a handshake on the tunnel' : ''; ?>;
                only then are they confirmed together. If one fails, or that does not happen before the recovery deadline, all of them are rolled back.</div>
            <?php endif; ?>
        </div>

    <?php foreach ($dep['targets'] as $t):
        $plan = json_decode((string)$t['plan_json'], true) ?: [];
        $blockers = json_decode((string)$t['blockers'], true) ?: [];
        $fw = platform_firewall((int)$t['firewall_id']) ?? []; ?>
    <div class="card mb-3">
        <div class="card-header d-flex justify-content-between align-items-center">
            <div>
                <strong><?php echo (int)$t['order_index'] + 1; ?>. <?php echo $h($t['hostname']); ?></strong>
                <span class="text-muted small"><?php echo $h(platform_summary($fw)); ?> · ring <?php echo $h($t['ring']); ?></span>
                <?php if ($t['ha_role'] !== 'standalone'): ?><span class="status-badge tone-info">HA <?php echo $h($t['ha_role']); ?></span><?php endif; ?>
                <span class="status-badge tone-neutral"><?php echo $h($t['status']); ?></span>
                <span class="small text-muted"><?php echo (int)$t['change_count']; ?> change(s)</span>
            </div>
            <div class="d-flex gap-1">
                <?php if (in_array($t['status'], ['stale', 'blocked', 'planned'], true) && can('template.manage')): ?>
                <form method="post"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="refresh">
                    <input type="hidden" name="target_id" value="<?php echo (int)$t['id']; ?>">
                    <button class="btn btn-sm btn-outline-primary py-0" title="Get a fresh backup from the firewall and rebuild the plan from it"><i class="fas fa-rotate me-1" aria-hidden="true"></i>Refresh plan</button></form>
                <?php endif; ?>
            </div>
        </div>
        <div class="card-body">
            <?php
            // Progress (3.137.0): the push steps, or the fresh-backup wait. Both helpers escape every value they print.
            $pdProg = !empty($pdWaiting[(int)$t['id']]) ? policy_fresh_backup_progress((int)$t['firewall_id']) : null;
            echo (string)policy_push_progress_html($t) . ($pdProg ? policy_fresh_backup_progress_html($pdProg, (string)$t['hostname']) : '');
            ?>
            <?php if (isset($pdWaiting[(int)$t['id']]) && !$pdProg): ?><div class="alert alert-info small py-2" role="status">This plan is built from an old backup. <strong>Refresh plan</strong> gets a fresh one and rebuilds it.</div><?php endif; ?>
            <?php if ($t['detail']): ?><div class="small mb-2"><?php echo $h($t['detail']); ?></div><?php endif; ?>
            <?php if ($t['ha_role'] === 'secondary_verify'): ?>
                <div class="small text-info mb-2">Not written: this member receives the synced sections from its HA primary and is verified by read-back.</div>
            <?php endif; ?>
            <div class="small text-muted mb-2 font-monospace">base backup #<?php echo (int)$t['base_backup_id']; ?>
                · fingerprint <?php echo $h(substr((string)$t['base_fingerprint'], 0, 16)); ?>
                · plan <?php echo $h(substr((string)$t['plan_hash'], 0, 16)); ?>
                <?php if ($t['approval_hash']): ?> · approved by <?php echo $h($t['approved_by']); ?><?php endif; ?>
                <?php if ($t['recovery_deadline']): ?> · recovery deadline <?php echo $h($t['recovery_deadline']); ?><?php endif; ?></div>
            <?php $pdMissing = in_array($t['status'], ['blocked', 'planned', 'stale'], true) && can('template.manage') ? policy_missing_variables($blockers, (int)$dep['revision_id']) : []; ?>
            <?php if ($pdMissing): $pdFw = platform_firewall((int)$t['firewall_id']) ?? []; ?>
            <div class="alert alert-warning small" role="status"><strong>This plan needs a value nobody has set yet.</strong>
            <?php foreach ($pdMissing as $mv): $mvId = 'mv-' . (int)$t['id'] . '-' . $mv['name']; ?>
                <form method="post" class="mt-2"><input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="action" value="set_variable"><input type="hidden" name="target_id" value="<?php echo htmlspecialchars((string)(int)$t['id'], ENT_QUOTES, 'UTF-8'); ?>">
                    <input type="hidden" name="name" value="<?php echo htmlspecialchars($mv['name'], ENT_QUOTES, 'UTF-8'); ?>">
                    <label class="form-label mb-1" for="<?php echo htmlspecialchars($mvId, ENT_QUOTES, 'UTF-8'); ?>"><code><?php echo htmlspecialchars($mv['name'], ENT_QUOTES, 'UTF-8'); ?></code>: <?php echo htmlspecialchars($mv['label'], ENT_QUOTES, 'UTF-8'); ?></label>
                    <div class="d-flex flex-wrap gap-2 align-items-center">
                        <input class="form-control form-control-sm w-auto" id="<?php echo htmlspecialchars($mvId, ENT_QUOTES, 'UTF-8'); ?>" name="value" size="40" placeholder="<?php echo str_starts_with($mv['type'], 'list:') ? '203.0.113.10, 198.51.100.0/24' : ''; ?>">
                        <?php if (!empty($pdFw['customer_id'])): ?><select class="form-select form-select-sm w-auto" name="scope" aria-label="Save for"><option value="firewall">for this firewall</option><option value="customer">for its customer</option></select><?php endif; ?>
                        <button class="btn btn-sm btn-primary">Save and rebuild the plan</button>
                        <?php if ($mv['name'] === 'management_sources'): ?><button class="btn btn-sm btn-outline-secondary" name="only_manager" value="1" title="Allow no one else from the internet; OPNManager keeps its access">Only OPNManager</button><?php endif; ?>
                    </div></form>
            <?php endforeach; ?></div>
            <?php endif; ?>
            <?php if (array_filter($blockers, fn($b) => str_starts_with($b, 'Preview only:')) && in_array($t['status'], ['blocked', 'planned', 'stale'], true)): ?>
            <div class="alert alert-info small">
                <strong>OPNManager is not yet allowed to change <?php echo $h($t['hostname']); ?>.</strong>
                Its change process (fresh backup, apply, read-back check, and automatic rollback if the firewall stops checking in) has not been
                validated on a real firewall yet, so plans for a firewall stay preview-only until an administrator allows changes on it.
                <?php if (can('settings.manage')): ?>
                <form method="post" class="mt-2" data-confirm="Allow OPNManager to apply approved changes to <?php echo $h($t['hostname']); ?>? Each change still needs approval, takes a backup first and rolls back automatically if the firewall stops checking in. You can withdraw this under Firewall > Capabilities." data-confirm-label="Allow changes">
                    <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="allow_live">
                    <input type="hidden" name="target_id" value="<?php echo (int)$t['id']; ?>">
                    <button class="btn btn-sm btn-primary"><i class="fas fa-unlock me-1" aria-hidden="true"></i>Allow changes on this firewall</button>
                    <a class="small ms-2" href="/firewall_capabilities.php?id=<?php echo (int)$t['firewall_id']; ?>">Firewall capabilities</a></form>
                <?php else: ?>
                <div class="mt-1">An administrator can allow it here or under Firewall &gt; Capabilities.</div>
                <?php endif; ?>
            </div>
            <?php endif; ?>
            <?php echo render_plan($plan, $blockers, $h); ?>
        </div>
    </div>
    <?php endforeach; ?>
    <?php if (array_filter($pdWaiting) || !empty($dep['push_when_ready_user_id']) || array_filter($dep['targets'], fn($x) => in_array($x['status'], ['approved', 'pre_backup', 'applying', 'verifying', 'awaiting_peers', 'confirming'], true) && $dep['status'] === 'running')): ?>
    <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">opnmgrAutoReload(10000, { label: 'This page updates itself while the push runs,' });</script>
    <?php endif; ?>

<?php elseif ($revisionId > 0 && ($rev = policy_revision_get($revisionId))):
    $tpl = policy_template_get((int)$rev['template_id']);
    $fwStmt = db()->prepare("SELECT f.*, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                              WHERE {$sw} ORDER BY FIELD(f.update_ring,'canary','pilot','production'), f.hostname");
    $fwStmt->execute($sp);
    $fws = $fwStmt->fetchAll(PDO::FETCH_ASSOC);
    $previewId = (int)($_GET['preview'] ?? 0); ?>
    <a href="policy_template.php?id=<?php echo (int)$rev['template_id']; ?>" class="small text-muted"><i class="fas fa-arrow-left me-1"></i><?php echo $h($tpl['name']); ?></a>
    <?= $pdHeaderOpen() ?>Deploy <?php echo $h($tpl['name']); ?> rev <?php echo (int)$rev['revision']; ?>
        <span class="status-badge tone-<?php echo $rev['status'] === 'published' ? 'success' : 'secondary'; ?>"><?php echo $h($rev['status']); ?></span></h1></div>

    <?php if ($previewId && scope_can_firewall($previewId) && ($pfw = platform_firewall($previewId))):
        $pv = policy_preview_firewall($pfw, $revisionId); ?>
    <div class="card mb-3">
        <div class="card-header"><strong>Preview: <?php echo $h($pfw['hostname']); ?></strong>
            <span class="small text-muted"><?php echo $h(platform_summary($pfw)); ?> ·
            base <?php echo $pv['base']['ok'] ? 'backup #' . (int)$pv['base']['backup']['id'] . ', ' . (int)$pv['base']['age_minutes'] . ' min old' : $h($pv['base']['error']); ?></span></div>
        <div class="card-body">
            <?php if ($pv['variable_sources']): ?><div class="small text-muted mb-2">Variables from: <?php
                echo implode(', ', array_map(fn($k, $v) => $h($k) . ' &larr; ' . $h($v), array_keys($pv['variable_sources']), $pv['variable_sources'])); ?></div><?php endif; ?>
            <?php echo render_plan($pv['plan'], $pv['blockers'], $h); ?>
        </div>
    </div>
    <?php endif; ?>

    <form method="post" class="card">
        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
        <input type="hidden" name="action" value="plan">
        <input type="hidden" name="revision_id" value="<?php echo (int)$revisionId; ?>">
        <div class="card-header"><strong>Targets</strong> <small class="text-muted">Plans are generated from each firewall's newest validated backup.
            Targets run one at a time in ring order; the first failure stops the rest.</small></div>
        <div class="table-responsive">
            <table class="table table-sm align-middle mb-0 small">
                <thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">Firewall</th><th scope="col">Customer</th><th scope="col">Platform</th><th scope="col">Ring</th><th scope="col">Template application</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                <tbody>
                <?php foreach ($fws as $f): $allow = platform_capability_allows($f, 'policy.apply'); ?>
                <tr>
                    <td><input type="checkbox" class="form-check-input" name="firewalls[]" value="<?php echo (int)$f['id']; ?>" aria-label="Select <?php echo $h($f['hostname']); ?>"></td>
                    <td><?php echo $h($f['hostname']); ?></td>
                    <td><?php echo $h($f['customer_name'] ?? '—'); ?></td>
                    <td><?php echo $h(platform_summary($f)); ?></td>
                    <td><?php echo $h($f['update_ring']); ?></td>
                    <td><?php echo $allow['allowed'] ? '<span class="status-badge tone-warning">lab: allowed</span>'
                        : '<span class="status-badge tone-neutral" title="' . $h($allow['reason']) . '">preview only</span>'; ?></td>
                    <td><a class="btn btn-sm btn-outline-primary py-0" href="?revision=<?php echo (int)$revisionId; ?>&preview=<?php echo (int)$f['id']; ?>">Preview</a></td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if (can('template.manage') && $rev['status'] === 'published'): ?>
        <div class="card-body d-flex gap-2">
            <input class="form-control form-control-sm" name="notes" placeholder="Change notes / ticket">
            <button class="btn btn-sm btn-primary text-nowrap"><i class="fas fa-eye me-1" aria-hidden="true"></i>View plan</button>
        </div>
        <?php endif; ?>
    </form>

<?php else:
    $rows = db()->prepare("SELECT d.*, t.name AS template_name, r.revision,
            (SELECT COUNT(*) FROM policy_deployment_targets x WHERE x.deployment_id = d.id) AS targets,
            (SELECT COUNT(*) FROM policy_deployment_targets x WHERE x.deployment_id = d.id AND x.status = 'succeeded') AS ok_targets
          FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id
          JOIN policy_template_revisions r ON r.id = d.revision_id
         WHERE EXISTS (SELECT 1 FROM policy_deployment_targets x JOIN firewalls f ON f.id = x.firewall_id
                        WHERE x.deployment_id = d.id AND {$sw})
         ORDER BY d.id DESC LIMIT 200");
    $rows->execute($sp);
    $rows = $rows->fetchAll(PDO::FETCH_ASSOC); ?>
    <?= $pdHeaderOpen() ?>Policy deployments</h1>
        <p class="page-description">Plans of a template revision against firewalls: approved, then applied one at a time in ring order.</p></div>
    <div class="card"><div class="table-responsive">
        <table class="table table-sm table-hover align-middle mb-0">
            <thead><tr><th scope="col">#</th><th scope="col">Template</th><th scope="col">Status</th><th scope="col">Targets</th><th scope="col">Planned</th><th scope="col">Approved</th></tr></thead>
            <tbody>
            <?php if (!$rows): ?><tr><td colspan="6" class="text-center text-muted py-4">No deployments yet. Open a template to plan one.</td></tr><?php endif; ?>
            <?php foreach ($rows as $r): ?>
            <tr>
                <td><a href="?id=<?php echo (int)$r['id']; ?>">#<?php echo (int)$r['id']; ?></a></td>
                <td><?php echo $h($r['template_name']); ?> rev <?php echo (int)$r['revision']; ?></td>
                <td><span class="status-badge tone-neutral"><?php echo $h($r['status']); ?></span></td>
                <td><?php echo (int)$r['ok_targets']; ?> / <?php echo (int)$r['targets']; ?></td>
                <td class="small"><?php echo $h($r['created_at']); ?> <?php echo $h($r['created_by']); ?></td>
                <td class="small"><?php echo $h($r['approved_at']); ?> <?php echo $h($r['approved_by']); ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div></div>
<?php endif; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
