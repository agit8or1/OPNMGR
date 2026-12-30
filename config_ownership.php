<?php
/**
 * Configuration ownership (drift.ownership): for one firewall, every difference between the approved baseline and the
 * latest backup, classified as planned, local emergency change, accepted exception, unexpected or unresolved; the
 * desired plan of any pending deployment as the third side; signs of another manager writing the configuration; and
 * the decisions staff recorded. Library: inc/change_ownership.php.
 *
 * Viewing needs drift.view. Every POST needs drift.acknowledge and a valid CSRF token; adopting into the baseline also
 * needs drift.set_baseline. Nothing on this page sends anything to a firewall: a revert is a draft proposal only.
 * A firewall outside the user's customer scope answers like a missing one.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/change_ownership.php';
require_permission('drift.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$fid = (int)($_GET['firewall'] ?? $_POST['firewall_id'] ?? 0);
if ($fid <= 0) {
    header('Location: /config_drift.php');
    exit;
}
require_firewall_scope($fid);

$notice = null;
$noticeType = 'info';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_permission('drift.acknowledge');
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif ($action === 'classify') {
        $r = own_classify($fid, (string)($_POST['diff_hash'] ?? ''), (string)($_POST['classification'] ?? ''), (string)($_POST['reason'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? ['Classification recorded.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'exception') {
        $r = own_exception_add($fid, (string)($_POST['path'] ?? ''), (string)($_POST['owner'] ?? ''), (string)($_POST['reason'] ?? ''), (string)($_POST['expires_at'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? ['Exception recorded until its expiry.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'exception_revoke') {
        $r = own_exception_revoke($fid, (int)($_POST['decision_id'] ?? 0));
        [$notice, $noticeType] = $r['ok'] ? ['Exception withdrawn.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'adopt') {
        if (!can('drift.set_baseline')) {
            http_response_code(403);
            [$notice, $noticeType] = ['Your role does not permit changing the baseline.', 'danger'];
        } else {
            $r = own_adopt($fid, (string)($_POST['set_hash'] ?? ''), (string)($_POST['reason'] ?? ''));
            [$notice, $noticeType] = $r['ok'] ? ['Adopted ' . (int)$r['adopted'] . ' difference(s): the latest configuration is now the baseline.', 'success'] : [$r['error'], 'danger'];
        }
    } elseif ($action === 'revert') {
        $hashes = is_array($_POST['diff'] ?? null) ? $_POST['diff'] : [];
        $r = own_propose_revert($fid, $hashes, (string)($_POST['reason'] ?? ''));
        [$notice, $noticeType] = $r['ok']
            ? ['Draft revert #' . (int)$r['id'] . ' recorded (' . ($r['verified'] ? 'verified: only the selected paths change' : 'NOT verified, review by hand') . ', '
               . (int)$r['preserved'] . ' other local edit(s) kept). Nothing was sent to the firewall.', $r['verified'] ? 'success' : 'warning']
            : [$r['error'], 'danger'];
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
}

$fw = db()->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
$fw->execute([$fid]);
$fwRow = $fw->fetch(PDO::FETCH_ASSOC) ?: ['id' => $fid, 'hostname' => '#' . $fid];
$a = own_analyse($fid);
$hist = db()->prepare("SELECT * FROM config_ownership_decisions WHERE firewall_id = ? ORDER BY id DESC LIMIT 50");
$hist->execute([$fid]);
$history = $hist->fetchAll(PDO::FETCH_ASSOC);
$canAct = can('drift.acknowledge');
$canAdopt = can('drift.set_baseline');
$tone = ['planned' => 'success', 'accepted_exception' => 'info', 'local_emergency' => 'warning', 'unexpected' => 'danger', 'unresolved' => 'pending'];

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1>Configuration ownership</h1>
        <div class="page-actions"><a class="btn btn-sm btn-outline-secondary" href="/config_drift.php?firewall=<?= (int)$fid ?>">Back to drift</a></div>
        <p class="page-description">
            <?= $h($fwRow['hostname']) ?>: who or what made each difference from the approved baseline, compared with the desired plan
            of any pending deployment. Decisions are recorded; nothing here sends anything to the firewall.
        </p>
    </div>
    <?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>

    <?php if (!$a['ok']): ?>
        <div class="alert alert-warning"><?= $h($a['error']) ?></div>
    <?php else: ?>
    <div class="row g-2 mb-3">
        <?php foreach (OWN_CLASSES as $k => $label): ?>
        <div class="col-6 col-md"><div class="card h-100"><div class="card-body py-2">
            <div class="text-muted small"><?= $h($label) ?></div>
            <div class="fs-4"><span class="status-badge tone-<?= $h($tone[$k]) ?>"><?= (int)$a['counts'][$k] ?></span></div>
        </div></div></div>
        <?php endforeach; ?>
    </div>
    <p class="small text-muted">Baseline: backup #<?= (int)$a['baseline']['backup_id'] ?> (set <?= $h($a['baseline']['set_at']) ?> by <?= $h($a['baseline']['set_by_username'] ?: 'system') ?>).
        Latest observed: backup #<?= (int)$a['observed']['id'] ?> (<?= $h($a['observed']['uploaded_at'] ?: $a['observed']['created_at']) ?>).
        <?= $a['truncated'] ? 'Only the first ' . OWN_DIFF_LIMIT . ' differences are shown.' : '' ?></p>

    <?php if ($a['concurrent']): ?>
    <section class="card mb-3" aria-labelledby="own-conc-h"><div class="card-header"><h2 class="section-title mb-0" id="own-conc-h">Possible concurrent ownership</h2></div>
        <div class="card-body"><ul class="mb-0">
        <?php foreach ($a['concurrent'] as $c): ?>
            <li><span class="status-badge tone-warning"><?= $h($c['confidence']) ?></span> <?= $h($c['manager']) ?>
                <ul class="small text-muted"><?php foreach ($c['evidence'] as $ev): ?><li><?= $h($ev) ?></li><?php endforeach; ?></ul></li>
        <?php endforeach; ?></ul></div></section>
    <?php endif; ?>

    <?php foreach ($a['desired'] as $d): ?>
    <div class="alert alert-<?= $d['stale'] ? 'warning' : 'info' ?> small">
        Desired plan: deployment <a href="/policy_deploy.php?id=<?= (int)$d['deployment_id'] ?>">#<?= (int)$d['deployment_id'] ?></a> (target <?= $h($d['status']) ?>)
        would change <?= count($d['entries']) ?> path(s) of the latest configuration.
        <?= $d['stale'] ? 'It was planned from backup #' . (int)$d['base_backup_id'] . ', and the firewall has changed since: re-plan before approving.' : '' ?>
        <?= $d['error'] !== '' ? $h($d['error']) : '' ?>
    </div>
    <?php endforeach; ?>

    <section class="card mb-3" aria-labelledby="own-diff-h"><div class="card-header"><h2 class="section-title mb-0" id="own-diff-h">Differences from the baseline</h2></div>
    <?php if (!$a['items']): ?>
        <div class="card-body"><p class="mb-0">The latest configuration matches the baseline.</p></div>
    <?php else: ?>
        <form method="post" id="own-revert">
        <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= (int)$fid ?>"><input type="hidden" name="action" value="revert">
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">Path</th><th scope="col">Change</th><th scope="col">Baseline &rarr; observed</th>
                <th scope="col">Ownership</th><th scope="col">Evidence</th></tr></thead><tbody>
            <?php foreach ($a['items'] as $i): ?>
            <tr><td><?php if ($canAct && $i['class'] !== 'planned'): ?><input class="form-check-input" type="checkbox" name="diff[]" value="<?= $h($i['hash']) ?>" aria-label="Select <?= $h($i['path']) ?>"><?php endif; ?></td>
                <td><code><?= $h($i['path']) ?></code></td>
                <td class="small"><?= $h($i['change']) ?></td>
                <td class="small"><?= $i['from'] !== null ? $h($i['from']) : '<span class="text-muted">&mdash;</span>' ?> &rarr; <?= $i['to'] !== null ? $h($i['to']) : '<span class="text-muted">&mdash;</span>' ?></td>
                <td><span class="status-badge tone-<?= $h($tone[$i['class']]) ?>"><?= $h(OWN_CLASSES[$i['class']]) ?></span>
                    <?php if ($i['plan_touches']): ?><div class="small text-warning">Pending deployment #<?= $h(implode(', #', $i['plan_touches'])) ?> also changes this path</div><?php endif; ?></td>
                <td class="small text-muted"><?= $h($i['why']) ?><?= $i['actor'] ? ' (' . $h($i['actor']) . ')' : '' ?>
                    <div class="text-muted">id <?= $h(substr($i['hash'], 0, 12)) ?></div></td></tr>
            <?php endforeach; ?>
            </tbody></table></div>
        <?php if ($canAct): ?>
        <div class="card-body border-top">
            <div class="row g-2 align-items-end">
                <div class="col-md-8"><label class="form-label small mb-1" for="own-revert-reason">Propose a revert of the selected differences (draft only; every other local edit is kept)</label>
                    <input class="form-control form-control-sm" id="own-revert-reason" name="reason" maxlength="512" placeholder="Why these should go back to the baseline"></div>
                <div class="col-md-4"><button class="btn btn-sm btn-outline-warning">Create draft revert</button></div>
            </div>
        </div>
        <?php endif; ?>
        </form>
    <?php endif; ?>
    </section>

    <?php if ($canAct && $a['items']): ?>
    <div class="row g-3 mb-3">
        <div class="col-lg-4"><section class="card h-100" aria-labelledby="own-class-h"><div class="card-header"><h2 class="section-title mb-0" id="own-class-h">Classify a difference</h2></div>
            <div class="card-body"><form method="post">
                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= (int)$fid ?>"><input type="hidden" name="action" value="classify">
                <label class="form-label small" for="own-c-hash">Difference</label>
                <select class="form-select form-select-sm mb-2" id="own-c-hash" name="diff_hash">
                    <?php foreach ($a['items'] as $i): if ($i['class'] === 'planned') { continue; } ?>
                        <option value="<?= $h($i['hash']) ?>"><?= $h($i['path'] . ' (' . $i['change'] . ', ' . substr($i['hash'], 0, 8) . ')') ?></option>
                    <?php endforeach; ?></select>
                <label class="form-label small" for="own-c-class">As</label>
                <select class="form-select form-select-sm mb-2" id="own-c-class" name="classification">
                    <option value="local_emergency">Local emergency change</option><option value="unexpected">Unexpected</option></select>
                <label class="form-label small" for="own-c-reason">Reason</label>
                <input class="form-control form-control-sm mb-2" id="own-c-reason" name="reason" maxlength="512" required>
                <button class="btn btn-sm btn-outline-primary">Record</button>
            </form></div></section></div>
        <div class="col-lg-4"><section class="card h-100" aria-labelledby="own-exc-h"><div class="card-header"><h2 class="section-title mb-0" id="own-exc-h">Time-limited exception</h2></div>
            <div class="card-body"><form method="post">
                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= (int)$fid ?>"><input type="hidden" name="action" value="exception">
                <label class="form-label small" for="own-e-path">Path (and everything under it)</label>
                <input class="form-control form-control-sm mb-2" id="own-e-path" name="path" maxlength="255" required placeholder="e.g. filter/rule">
                <label class="form-label small" for="own-e-owner">Owner</label>
                <input class="form-control form-control-sm mb-2" id="own-e-owner" name="owner" maxlength="128" required>
                <label class="form-label small" for="own-e-reason">Reason</label>
                <input class="form-control form-control-sm mb-2" id="own-e-reason" name="reason" maxlength="512" required>
                <label class="form-label small" for="own-e-exp">Expires (at most <?= (int)OWN_EXCEPTION_MAX_DAYS ?> days)</label>
                <input class="form-control form-control-sm mb-2" id="own-e-exp" name="expires_at" type="datetime-local" required>
                <button class="btn btn-sm btn-outline-primary">Record exception</button>
            </form></div></section></div>
        <?php if ($canAdopt): ?>
        <div class="col-lg-4"><section class="card h-100" aria-labelledby="own-adopt-h"><div class="card-header"><h2 class="section-title mb-0" id="own-adopt-h">Reviewed adoption</h2></div>
            <div class="card-body"><form method="post" data-confirm="Make the latest configuration the approved baseline? Every difference listed becomes part of it.">
                <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= (int)$fid ?>"><input type="hidden" name="action" value="adopt">
                <input type="hidden" name="set_hash" value="<?= $h($a['set_hash']) ?>">
                <p class="small">Makes backup #<?= (int)$a['observed']['id'] ?> the baseline, recording exactly the <?= count($a['items']) ?> difference(s) above as reviewed.
                    Refused if the configuration changes before you submit.</p>
                <label class="form-label small" for="own-a-reason">Review note</label>
                <input class="form-control form-control-sm mb-2" id="own-a-reason" name="reason" maxlength="255" required>
                <button class="btn btn-sm btn-outline-success">Adopt into baseline</button>
            </form></div></section></div>
        <?php endif; ?>
    </div>
    <?php endif; ?>
    <?php endif; ?>

    <section class="card mb-3" aria-labelledby="own-hist-h"><div class="card-header"><h2 class="section-title mb-0" id="own-hist-h">Decisions</h2></div>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">When</th><th scope="col">Decision</th><th scope="col">Path</th><th scope="col">By</th><th scope="col">Reason</th><th scope="col">Status</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
            <?php if (!$history): ?><tr><td colspan="7" class="text-center text-muted py-3">No decisions recorded.</td></tr><?php endif; ?>
            <?php foreach ($history as $d): $detail = json_decode((string)$d['detail_json'], true) ?: []; ?>
                <tr><td class="small text-nowrap"><?= $h($d['created_at']) ?></td>
                    <td class="small"><?= $h(str_replace('_', ' ', $d['action'])) ?><?= $d['classification'] ? ': ' . $h(OWN_CLASSES[$d['classification']] ?? $d['classification']) : '' ?>
                        <?= $d['action'] === 'revert_proposal' ? '<div class="text-muted">' . ($detail['verified'] ?? false ? 'verified' : 'not verified') . ', ' . count($detail['operations'] ?? []) . ' operation(s), ' . count($detail['preserved'] ?? []) . ' kept</div>' : '' ?></td>
                    <td class="small"><code><?= $h($d['path'] ?? '') ?></code></td>
                    <td class="small"><?= $h($d['created_by_username']) ?><?= $d['owner'] ? '<div class="text-muted">owner ' . $h($d['owner']) . '</div>' : '' ?></td>
                    <td class="small"><?= $h($d['reason']) ?><?= $d['expires_at'] ? '<div class="text-muted">until ' . $h($d['expires_at']) . '</div>' : '' ?></td>
                    <td class="small"><?= $h($d['status']) ?></td>
                    <td class="text-end"><?php if ($canAct && $d['action'] === 'exception' && $d['status'] === 'active'): ?>
                        <form method="post" data-confirm="Withdraw this exception?"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>">
                            <input type="hidden" name="firewall_id" value="<?= (int)$fid ?>"><input type="hidden" name="action" value="exception_revoke">
                            <input type="hidden" name="decision_id" value="<?= (int)$d['id'] ?>"><button class="btn btn-sm btn-outline-secondary">Withdraw</button></form>
                    <?php endif; ?></td></tr>
            <?php endforeach; ?>
            </tbody></table></div>
    </section>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
