<?php
/**
 * Change calendar (change.calendar): freezes and blackout windows, maintenance windows (notification muting only),
 * weekly update windows, scheduled deployments and their conflicts, deployments awaiting approval, expiring
 * exceptions and HA dependencies, in the signed-in user's customer scope. Library: inc/change_calendar.php.
 *
 * Viewing needs change.view. Recording or cancelling a freeze needs change.freeze; an emergency override (reason and
 * expiry, audited) needs change.override. Both are administrator capabilities, and every POST is CSRF-checked.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/change_calendar.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_permission('change.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $need = in_array($action, ['override', 'override_revoke'], true) ? 'change.override' : 'change.freeze';
    require_permission($need);
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif ($action === 'freeze') {
        $r = cal_freeze_create([
            'kind' => (string)($_POST['kind'] ?? 'freeze'), 'scope' => (string)($_POST['scope'] ?? ''),
            'scope_id' => (int)($_POST['scope_id'] ?? 0), 'starts_at' => (string)($_POST['starts_at'] ?? ''),
            'ends_at' => (string)($_POST['ends_at'] ?? ''), 'reason' => (string)($_POST['reason'] ?? ''),
        ]);
        [$notice, $noticeType] = $r['ok'] ? ['Recorded. Deployments covered by it cannot be scheduled or started without an emergency override.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'freeze_cancel') {
        $r = cal_freeze_cancel((int)($_POST['freeze_id'] ?? 0));
        [$notice, $noticeType] = $r['ok'] ? ['Cancelled.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'override') {
        $r = cal_override_create((int)($_POST['deployment_id'] ?? 0), (string)($_POST['reason'] ?? ''), (string)($_POST['expires_at'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? ['Emergency override recorded. It is audited and expires on its own.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'override_revoke') {
        $r = cal_override_revoke((int)($_POST['override_id'] ?? 0));
        [$notice, $noticeType] = $r['ok'] ? ['Override withdrawn.', 'success'] : [$r['error'], 'danger'];
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
}

$days = max(1, min(62, (int)($_GET['days'] ?? 14)));
$from = strtotime('today');
$cal = cal_entries($from, $from + $days * 86400);
$overrides = db()->query('SELECT o.*, d.status AS dep_status FROM change_overrides o JOIN policy_deployments d ON d.id = o.deployment_id
                           WHERE o.revoked_at IS NULL AND o.expires_at > NOW() ORDER BY o.expires_at')->fetchAll(PDO::FETCH_ASSOC);
$overrides = array_values(array_filter($overrides, fn($o) => policy_deployment_in_scope((int)$o['deployment_id'])));
$canFreeze = can('change.freeze');
$canOverride = can('change.override');
[$cw, $cp] = scope_sql('id');
$cs = db()->prepare("SELECT id, name FROM customers WHERE {$cw} ORDER BY name");
$cs->execute($cp);
$customers = $cs->fetchAll(PDO::FETCH_ASSOC);
$typeLabel = ['freeze' => 'Freeze', 'blackout' => 'Blackout', 'maintenance' => 'Maintenance (muting)', 'update_window' => 'Update window',
              'deployment' => 'Scheduled deployment', 'pending_review' => 'Awaiting approval', 'update_job' => 'Pending update',
              'exception_expiry' => 'Exception expires'];
$typeTone = ['freeze' => 'danger', 'blackout' => 'danger', 'maintenance' => 'neutral', 'update_window' => 'info', 'deployment' => 'pending',
             'pending_review' => 'warning', 'update_job' => 'info', 'exception_expiry' => 'warning'];

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1>Change calendar</h1>
        <p class="page-description">
            Freezes and blackout windows block scheduling and starting deployments on the firewalls they cover; only an administrator's
            emergency override (with a reason and an expiry, audited) lets one through. Maintenance windows only mute notifications:
            they neither permit nor block a change.
        </p>
    </div>
    <?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>

    <form method="get" class="row g-2 align-items-end mb-3">
        <div class="col-auto"><label class="form-label small mb-1" for="cal-days">Days ahead</label>
            <input class="form-control form-control-sm" id="cal-days" type="number" name="days" min="1" max="62" value="<?= (int)$days ?>"></div>
        <div class="col-auto"><button class="btn btn-sm btn-primary">Show</button></div>
    </form>

    <section class="card mb-3" aria-labelledby="cal-h"><div class="card-header"><h2 class="section-title mb-0" id="cal-h">Next <?= (int)$days ?> days</h2></div>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">Starts</th><th scope="col">Ends</th><th scope="col">Type</th><th scope="col">What</th><th scope="col">Effect / conflicts</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
            <?php if (!$cal['entries']): ?><tr><td colspan="6" class="text-center text-muted py-3">Nothing on the calendar.</td></tr><?php endif; ?>
            <?php foreach ($cal['entries'] as $e): ?>
                <tr><td class="small text-nowrap"><?= $h(date('D j M H:i', $e['start'])) ?></td>
                    <td class="small text-nowrap"><?= $e['end'] ? $h(date('D j M H:i', $e['end'])) : '&mdash;' ?></td>
                    <td><span class="status-badge tone-<?= $h($typeTone[$e['type']] ?? 'neutral') ?>"><?= $h($typeLabel[$e['type']] ?? $e['type']) ?></span></td>
                    <td class="small"><?php if ($e['type'] === 'deployment' || $e['type'] === 'pending_review'): ?><a href="/policy_deploy.php?id=<?= (int)$e['id'] ?>"><?= $h($e['title']) ?></a><?php else: ?><?= $h($e['title']) ?><?php endif; ?>
                        <?= !empty($e['scope']) ? '<div class="text-muted">' . $h($e['scope']) . (!empty($e['scope_id']) ? ' #' . (int)$e['scope_id'] : '') . '</div>' : '' ?>
                        <?= !empty($e['by']) ? '<div class="text-muted">by ' . $h($e['by']) . '</div>' : '' ?></td>
                    <td class="small"><?= $h($e['effect'] ?? '') ?>
                        <?php if (!empty($e['overlaps'])): ?><div class="text-warning">Overlaps <?= (int)$e['overlaps'] ?> other freeze(s)</div><?php endif; ?>
                        <?php if (($e['conflict'] ?? '') === 'blocked'): ?><div class="text-danger">Blocked: <?= $h($e['conflict_reason']) ?></div>
                        <?php elseif (($e['conflict'] ?? '') === 'override'): ?><div class="text-warning">Allowed by override: <?= $h($e['conflict_reason']) ?></div><?php endif; ?>
                        <?php foreach ($e['ha'] ?? [] as $gap): ?><div class="text-warning"><?= $h($gap) ?></div><?php endforeach; ?></td>
                    <td class="text-end text-nowrap">
                        <?php if ($canFreeze && in_array($e['type'], ['freeze', 'blackout'], true)): ?>
                            <form method="post" data-confirm="Cancel this <?= $h($e['type']) ?>? Deployments it blocks become possible again.">
                                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="freeze_cancel">
                                <input type="hidden" name="freeze_id" value="<?= (int)$e['id'] ?>"><button class="btn btn-sm btn-outline-secondary">Cancel</button></form>
                        <?php endif; ?>
                    </td></tr>
            <?php endforeach; ?>
            </tbody></table></div>
        <div class="card-body small text-muted border-top"><?php foreach ($cal['notes'] as $n): ?><div><?= $h($n) ?></div><?php endforeach; ?></div>
    </section>

    <div class="row g-3 mb-3">
        <div class="col-lg-6"><section class="card h-100" aria-labelledby="cal-ha-h"><div class="card-header"><h2 class="section-title mb-0" id="cal-ha-h">HA dependencies</h2></div>
            <div class="card-body">
            <?php if (!$cal['ha']): ?><p class="text-muted mb-0">No linked HA pairs.</p><?php else: ?>
                <p class="small">Change both members of a pair together: the deployment planner writes only the sync source and verifies the partner by read-back.</p>
                <ul class="small mb-0"><?php foreach ($cal['ha'] as $p): ?><li><?= $h($p['hostname']) ?> &harr; <?= $h($p['peer_hostname']) ?></li><?php endforeach; ?></ul>
            <?php endif; ?></div></section></div>
        <div class="col-lg-6"><section class="card h-100" aria-labelledby="cal-ov-h"><div class="card-header"><h2 class="section-title mb-0" id="cal-ov-h">Active emergency overrides</h2></div>
            <div class="card-body">
            <?php if (!$overrides): ?><p class="text-muted mb-0">None.</p><?php else: ?><ul class="small mb-0">
                <?php foreach ($overrides as $o): ?><li>Deployment <a href="/policy_deploy.php?id=<?= (int)$o['deployment_id'] ?>">#<?= (int)$o['deployment_id'] ?></a>
                    until <?= $h($o['expires_at']) ?> by <?= $h($o['created_by_username']) ?>: <?= $h($o['reason']) ?>
                    <?php if ($canOverride): ?><form method="post" class="d-inline" data-confirm="Withdraw this override?"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>">
                        <input type="hidden" name="action" value="override_revoke"><input type="hidden" name="override_id" value="<?= (int)$o['id'] ?>">
                        <button class="btn btn-sm btn-link p-0">withdraw</button></form><?php endif; ?></li>
                <?php endforeach; ?></ul><?php endif; ?></div></section></div>
    </div>

    <?php if ($canFreeze || $canOverride): ?>
    <div class="row g-3 mb-3">
        <?php if ($canFreeze): ?>
        <div class="col-lg-6"><section class="card h-100" aria-labelledby="cal-new-h"><div class="card-header"><h2 class="section-title mb-0" id="cal-new-h">Record a freeze or blackout</h2></div>
            <div class="card-body"><form method="post" class="row g-2">
                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="freeze">
                <div class="col-md-6"><label class="form-label small" for="cal-kind">Kind</label>
                    <select class="form-select form-select-sm" id="cal-kind" name="kind"><?php foreach (CAL_FREEZE_KINDS as $k => $l): ?><option value="<?= $h($k) ?>"><?= $h($l) ?></option><?php endforeach; ?></select></div>
                <div class="col-md-6"><label class="form-label small" for="cal-scope">Covers</label>
                    <select class="form-select form-select-sm" id="cal-scope" name="scope"><option value="customer">A customer</option><option value="site">A site (id)</option>
                        <option value="firewall">A firewall (id)</option><option value="fleet">The whole fleet</option></select></div>
                <div class="col-md-6"><label class="form-label small" for="cal-cust">Customer</label>
                    <select class="form-select form-select-sm" id="cal-cust" name="scope_id"><?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select>
                    <div class="form-text">For a site or a firewall, its id goes here instead.</div></div>
                <div class="col-md-6"><label class="form-label small" for="cal-reason">Reason</label><input class="form-control form-control-sm" id="cal-reason" name="reason" maxlength="255" required></div>
                <div class="col-md-6"><label class="form-label small" for="cal-start">Starts</label><input class="form-control form-control-sm" id="cal-start" type="datetime-local" name="starts_at" required></div>
                <div class="col-md-6"><label class="form-label small" for="cal-end">Ends</label><input class="form-control form-control-sm" id="cal-end" type="datetime-local" name="ends_at" required></div>
                <div class="col-12"><button class="btn btn-sm btn-outline-danger">Record</button></div>
            </form></div></section></div>
        <?php endif; ?>
        <?php if ($canOverride): ?>
        <div class="col-lg-6"><section class="card h-100" aria-labelledby="cal-ovr-h"><div class="card-header"><h2 class="section-title mb-0" id="cal-ovr-h">Emergency override</h2></div>
            <div class="card-body"><form method="post" class="row g-2" data-confirm="Let this deployment through every freeze until the expiry? This is audited.">
                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="override">
                <div class="col-md-4"><label class="form-label small" for="cal-dep">Deployment id</label><input class="form-control form-control-sm" id="cal-dep" name="deployment_id" inputmode="numeric" required></div>
                <div class="col-md-8"><label class="form-label small" for="cal-oexp">Expires (at most <?= (int)CAL_OVERRIDE_MAX_HOURS ?> hours)</label><input class="form-control form-control-sm" id="cal-oexp" type="datetime-local" name="expires_at" required></div>
                <div class="col-12"><label class="form-label small" for="cal-oreason">Emergency reason</label><input class="form-control form-control-sm" id="cal-oreason" name="reason" maxlength="512" required></div>
                <div class="col-12"><button class="btn btn-sm btn-outline-warning">Record override</button></div>
            </form></div></section></div>
        <?php endif; ?>
    </div>
    <?php endif; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
