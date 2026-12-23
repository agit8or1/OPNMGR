<?php
/**
 * Template compliance: per firewall and template, the desired revision, the
 * last applied revision, the actual state of the managed objects, authorized
 * exceptions and out-of-band changes, next to the whole-config drift status.
 *
 * Nothing here corrects drift. A drifted firewall is brought back by planning
 * and approving a deployment, like any other change.
 *
 * @since 3.79.0
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';

require_permission('template.view');

$h = fn($v) => htmlspecialchars((string)$v);
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = '<div class="alert alert-danger">Invalid CSRF token.</div>';
    } else {
        require_permission('template.manage');
        [$w, $p] = scope_sql('f.customer_id');
        $ids = isset($_POST['firewall_id']) ? [(int)$_POST['firewall_id']] : null;
        if ($ids === null) {
            $s = db()->prepare("SELECT f.id FROM firewalls f WHERE {$w}");
            $s->execute($p);
            $ids = array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
        }
        $n = 0;
        foreach ($ids as $fid) {
            if (scope_can_firewall($fid)) { policy_evaluate_compliance($fid); $n++; }
        }
        $message = '<div class="alert alert-info">Evaluated ' . $n . ' firewall(s).</div>';
    }
}

$rows = policy_compliance_overview();
// ?firewall=N narrows the list to one firewall (3.112.0: linked from the Security overview's Settings column).
$onlyFw = (int)($_GET['firewall'] ?? 0);
if ($onlyFw > 0) {
    $rows = array_values(array_filter($rows, fn($r) => (int)$r['firewall_id'] === $onlyFw));
}
$counts = array_count_values(array_column($rows, 'compliance'));
require_once __DIR__ . '/inc/security/profiles.php';   // push states per row (3.144.0)

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1>Template Compliance</h1>
        <?php if (can('template.manage')): ?>
        <div class="page-actions"><form method="post"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
            <button class="btn btn-sm btn-outline-secondary"><i class="fas fa-rotate me-1"></i>Evaluate all</button></form></div>
        <?php endif; ?>
        <p class="page-description">Re-plans each effective template against the newest backup. <em>Pending</em>: the desired revision has not been applied yet.
            <em>Drifted</em>: it was applied, and the managed objects have since been changed on the firewall (out of band). Nothing is corrected automatically.</p>
    </div>
    <?php echo $message; ?>

    <div class="row g-2 mb-3">
        <?php foreach (['compliant', 'pending', 'drifted', 'exception', 'conflict', 'invalid', 'unknown'] as $st): ?>
        <div class="col-6 col-md">
            <div class="card h-100"><div class="card-body py-2">
                <div class="text-muted small"><?php echo ucfirst($st); ?></div>
                <div class="fs-4"><span class="status-badge tone-<?php echo policy_compliance_badge($st); ?>"><?php echo (int)($counts[$st] ?? 0); ?></span></div>
            </div></div>
        </div>
        <?php endforeach; ?>
    </div>

    <div class="card">
        <div class="table-responsive">
            <table class="table table-sm table-hover align-middle mb-0">
                <thead><tr><th scope="col">Firewall</th><th scope="col">Customer / site</th><th scope="col">Template</th><th scope="col">Desired</th><th scope="col">Last applied</th>
                    <th scope="col">State</th><th scope="col">Out of band</th><th scope="col">Details</th><th scope="col">Config drift</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                <tbody>
                <?php if (!$rows): ?><tr><td colspan="10" class="text-center text-muted py-4">Nothing evaluated yet. Assign a template, then evaluate.</td></tr><?php endif; ?>
                <?php foreach ($rows as $r): $d = json_decode((string)$r['detail'], true) ?: []; ?>
                <tr>
                    <td><a href="firewall_details.php?id=<?php echo (int)$r['firewall_id']; ?>"><?php echo $h($r['hostname']); ?></a>
                        <div class="small text-muted"><?php echo $h($r['platform_family'] ?? 'unknown'); ?> <?php echo $h($r['platform_os_version']); ?></div></td>
                    <td class="small"><?php echo $h($r['customer_name'] ?: 'Unassigned'); ?><?php if ($r['site_name']): ?> / <?php echo $h($r['site_name']); ?><?php endif; ?></td>
                    <td><a href="policy_template.php?id=<?php echo (int)$r['template_id']; ?>"><?php echo $h($r['template_name']); ?></a>
                        <?php if (!empty($d['scope'])): ?><div class="small text-muted">via <?php echo $h($d['scope']); ?></div><?php endif; ?></td>
                    <td><?php echo $r['desired_revision'] ? 'rev ' . (int)$r['desired_revision'] : '—'; ?></td>
                    <td><?php echo $r['applied_revision'] ? 'rev ' . (int)$r['applied_revision'] . '<div class="small text-muted">' . $h($r['last_applied_at']) . '</div>' : '—'; ?></td>
                    <td><span class="status-badge tone-<?php echo policy_compliance_badge($r['compliance']); ?>"><?php echo $h($r['compliance']); ?></span></td>
                    <td><?php echo (int)$r['out_of_band_changes'] ?: '—'; ?></td>
                    <td class="small">
                        <?php if (!empty($d['reason'])): ?><?php echo $h($d['reason']); ?><?php endif; ?>
                        <?php foreach (array_slice($d['changes'] ?? [], 0, 5) as $c): ?>
                            <div><span class="status-badge tone-neutral"><?php echo $h($c['op']); ?></span> <?php echo $h($c['kind'] . ' ' . $c['key']); ?></div>
                        <?php endforeach; ?>
                        <?php if (count($d['changes'] ?? []) > 5): ?><div class="text-muted">+<?php echo count($d['changes']) - 5; ?> more</div><?php endif; ?>
                        <?php foreach ($d['exceptions'] ?? [] as $e): ?>
                            <div class="text-muted">exception <code><?php echo $h($e['key']); ?></code> (<?php echo $h($e['owner']); ?><?php echo $e['expires_at'] ? ', until ' . $h($e['expires_at']) : ''; ?>)</div>
                        <?php endforeach; ?>
                        <?php foreach ($d['blockers'] ?? [] as $b): ?><div class="text-warning"><?php echo $h($b); ?></div><?php endforeach; ?>
                    </td>
                    <td><a class="small" href="config_drift.php?firewall=<?php echo (int)$r['firewall_id']; ?>"><?php echo $h($r['drift_status'] ?? 'unknown'); ?></a></td>
                    <td class="text-end text-nowrap">
                        <?php $pst = security_profile_push_states([(int)$r['firewall_id']], [(int)$r['firewall_id'] => [(int)$r['template_id']]])[(int)$r['firewall_id']] ?? null; ?>
                        <?php if ($pst && in_array($pst['state'], ['waiting', 'pushing'], true)): ?>
                        <a class="status-badge tone-warning status-pulse text-decoration-none" href="policy_deploy.php?id=<?php echo (int)$pst['deployment_id']; ?>">Pushing</a>
                        <?php elseif (in_array($r['compliance'], ['pending', 'drifted'], true) && $r['desired_revision_id']): ?>
                        <?php if (can('template.approve') && can('template.apply')): ?>
                        <form method="post" action="policy_deploy.php" class="d-inline" data-confirm="Push <?php echo $h($r['template_name']); ?> to <?php echo $h($r['hostname']); ?>? OPNManager gets a fresh backup, builds the plan and pushes it if it has no blocker. The firewall takes a backup first and rolls back on its own if it stops checking in." data-confirm-label="Push">
                            <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>"><input type="hidden" name="action" value="push_firewall_revision">
                            <input type="hidden" name="firewall_id" value="<?php echo (int)$r['firewall_id']; ?>"><input type="hidden" name="revision_id" value="<?php echo (int)$r['desired_revision_id']; ?>">
                            <input type="hidden" name="from" value="Policy compliance"><input type="hidden" name="return" value="<?php echo htmlspecialchars('/policy_compliance.php' . ($onlyFw > 0 ? '?firewall=' . $onlyFw : ''), ENT_QUOTES, 'UTF-8'); ?>">
                            <button class="btn btn-sm btn-primary py-0"><i class="fas fa-paper-plane me-1" aria-hidden="true"></i>Push</button></form>
                        <?php endif; ?>
                        <a class="btn btn-sm btn-outline-secondary py-0" href="policy_deploy.php?revision=<?php echo (int)$r['desired_revision_id']; ?>&preview=<?php echo (int)$r['firewall_id']; ?>">Preview</a>
                        <?php endif; ?>
                        <?php if (can('template.manage')): ?>
                        <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                            <input type="hidden" name="firewall_id" value="<?php echo (int)$r['firewall_id']; ?>">
                            <button class="btn btn-sm btn-outline-secondary py-0" title="Re-evaluate"><i class="fas fa-rotate"></i></button></form>
                        <?php endif; ?>
                    </td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
