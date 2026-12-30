<?php
/**
 * Incident timeline (incident.timeline): one chronological, UTC-normalised view of everything recorded around an
 * incident: configuration revisions, deployments, audit events, certificate expiry, VPN and gateway changes, HA,
 * monitoring gaps, probes and tickets. Read-only. Library: inc/incident_timeline.php.
 *
 * Needs alert.view; an incident outside the user's customer scope answers like a missing one.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/incident_timeline.php';
require_permission('alert.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$id = (int)($_GET['incident'] ?? 0);
$hours = (int)($_GET['hours'] ?? 6);
$tl = $id > 0 ? itl_build($id, $hours) : null;
if ($tl === null) {
    http_response_code(404);
}
$asJson = ($_GET['format'] ?? '') === 'json';
if ($asJson && $tl !== null) {
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="incident-' . $id . '-timeline.json"');
    $export = $tl;
    unset($export['gaps']['beats']);
    echo json_encode($export, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

$kindLabel = ['incident' => 'Incident', 'config' => 'Config revision', 'deployment' => 'Deployment', 'audit' => 'Audit', 'vpn' => 'VPN',
              'gateway' => 'Gateway', 'ha' => 'HA', 'certificate' => 'Certificate', 'probe' => 'Probe', 'ticket' => 'Ticket', 'gap' => 'Monitoring gap'];
$stateTone = ['degraded' => 'warning', 'healthy' => 'success', 'recovered' => 'success'];
$roleLabel = ['upstream' => 'upstream', 'downstream' => 'downstream symptom', 'own' => 'this incident'];

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1>Incident timeline</h1>
        <?php if ($tl !== null): ?>
        <div class="page-actions">
            <a class="btn btn-sm btn-outline-secondary" href="/incidents.php?incident=<?= (int)$id ?>#incident-detail">Incident</a>
            <a class="btn btn-sm btn-outline-secondary" href="?incident=<?= (int)$id ?>&amp;hours=<?= (int)$hours ?>&amp;format=json">Export JSON</a>
        </div>
        <?php endif; ?>
        <p class="page-description">
            Everything recorded around one incident, in UTC. Each entry keeps the time as stored and how uncertain it is.
            A cause is <strong>confirmed</strong> only when a deployment to the same firewall was still inside its confirmation
            window when the problem began; anything else is <strong>correlated</strong>. Nothing here changes an incident.
        </p>
    </div>

    <?php if ($tl === null): ?>
        <div class="alert alert-warning">Incident not found.</div>
    <?php else: $inc = $tl['incident']; ?>
    <div class="card mb-3"><div class="card-body">
        <div class="row g-3">
            <div class="col-md-6">
                <h2 class="h5 mb-1"><?= $h($inc['title']) ?></h2>
                <div class="small text-muted"><code><?= $h($inc['alert_type']) ?></code>
                    <?= $inc['hostname'] ? ' on ' . $h($inc['hostname']) : '' ?><?= $inc['customer_name'] ? ' (' . $h($inc['customer_name']) . ')' : '' ?></div>
                <form method="get" class="row g-2 align-items-end mt-2">
                    <input type="hidden" name="incident" value="<?= (int)$id ?>">
                    <div class="col-auto"><label class="form-label small mb-1" for="tl-hours">Look back (hours)</label>
                        <input class="form-control form-control-sm" id="tl-hours" name="hours" type="number" min="1" max="72" value="<?= (int)max(1, min(72, $hours)) ?>"></div>
                    <div class="col-auto"><button class="btn btn-sm btn-primary">Show</button></div>
                </form>
            </div>
            <div class="col-md-6">
                <table class="table table-sm mb-0"><tbody>
                    <tr><th scope="row">Last known healthy</th>
                        <td><?= $tl['healthy'] ? '<code>' . $h($tl['healthy']['at_utc']) . '</code> <span class="small text-muted">' . $h($tl['healthy']['why']) . '</span>' : '<span class="text-muted">not in the window</span>' ?></td></tr>
                    <tr><th scope="row">First observed degraded</th>
                        <td><code><?= $h($tl['degraded']['at_utc']) ?></code> <span class="small text-muted"><?= $h($tl['degraded']['why']) ?></span></td></tr>
                    <tr><th scope="row">Recovered</th>
                        <td><?= $inc['rs'] ? '<code>' . $h(itl_utc((int)$inc['rs'])) . '</code>' : '<span class="text-warning">still open</span>' ?></td></tr>
                    <tr><th scope="row">Clocks</th>
                        <td class="small">Manager zone <?= $h($tl['clock']['manager_tz']) ?>; telemetry is received within <?= (int)$tl['clock']['interval_s'] ?> s of the change;
                            firewall clock offset <?= $tl['clock']['firewall_skew_s'] === null ? 'not measured' : (int)$tl['clock']['firewall_skew_s'] . ' s (last measured)' ?></td></tr>
                </tbody></table>
            </div>
        </div>
    </div></div>

    <?php if ($tl['group'] && $tl['group']['kind'] === 'upstream'): $g = $tl['group']; ?>
    <section class="card mb-3" aria-labelledby="tl-group-h"><div class="card-header"><h2 class="section-title mb-0" id="tl-group-h"><?= $h($g['title']) ?></h2></div>
        <div class="card-body p-0"><table class="table table-sm mb-0">
            <thead><tr><th scope="col">Incident</th><th scope="col">Firewall</th><th scope="col">Role</th><th scope="col">Why</th></tr></thead><tbody>
            <?php foreach ($g['rows'] as $m): ?>
                <tr><td><a href="?incident=<?= (int)$m['id'] ?>"><?= $h($m['row']['title'] ?? ('#' . $m['id'])) ?></a></td>
                    <td><?= $h($m['row']['hostname'] ?? '') ?></td>
                    <td><span class="status-badge tone-<?= $m['role'] === 'upstream' ? 'warning' : 'neutral' ?>"><?= $h($roleLabel[$m['role']] ?? $m['role']) ?></span></td>
                    <td class="small text-muted"><?= $h($m['why']) ?></td></tr>
            <?php endforeach; ?>
            </tbody></table>
            <p class="small text-muted m-2">Grouped for reading only: every incident keeps its own notifications and state. Only this customer's incidents are considered.</p>
        </div>
    </section>
    <?php endif; ?>

    <div class="row g-3 mb-3">
        <div class="col-lg-6">
            <section class="card h-100" aria-labelledby="tl-cause-h"><div class="card-header"><h2 class="section-title mb-0" id="tl-cause-h">Possible causes</h2></div>
                <div class="card-body">
                <?php if (!$tl['causes']): ?>
                    <p class="text-muted mb-0">Nothing recorded before the degradation explains it.</p>
                <?php else: ?><ul class="list-unstyled mb-0">
                    <?php foreach ($tl['causes'] as $c): ?>
                        <li class="mb-2"><span class="status-badge tone-<?= $c['level'] === 'confirmed' ? 'danger' : 'neutral' ?>"><?= $h($c['level']) ?></span>
                            <?= $h($c['title']) ?><?= $c['actor'] ? ' <span class="small">by ' . $h($c['actor']) . ' (audit)</span>' : '' ?>
                            <div class="small text-muted"><?= $h($c['evidence']) ?></div></li>
                    <?php endforeach; ?></ul>
                <?php endif; ?>
                </div></section>
        </div>
        <div class="col-lg-6">
            <section class="card h-100" aria-labelledby="tl-diff-h"><div class="card-header"><h2 class="section-title mb-0" id="tl-diff-h">Configuration between healthy and degraded</h2></div>
                <div class="card-body">
                <?php $d = $tl['config_diff']; ?>
                <?php if ($d === null): ?><p class="text-muted mb-0">No firewall on this incident.</p>
                <?php elseif ($d['error'] !== ''): ?><p class="text-muted mb-0"><?= $h($d['error']) ?></p>
                <?php elseif ($d['from_backup'] === $d['to_backup']): ?><p class="mb-0">No configuration change recorded (backup #<?= (int)$d['from_backup'] ?> throughout).</p>
                <?php elseif (!$d['entries']): ?><p class="mb-0">Backups #<?= (int)$d['from_backup'] ?> and #<?= (int)$d['to_backup'] ?> are the same configuration.</p>
                <?php else: ?>
                    <p class="small">Backup #<?= (int)$d['from_backup'] ?> &rarr; #<?= (int)$d['to_backup'] ?><?= $d['truncated'] ? ' (first entries only)' : '' ?></p>
                    <ul class="small mb-0"><?php foreach (array_slice($d['entries'], 0, 40) as $e): ?>
                        <li><code><?= $h($e['path']) ?></code> <?= $h($e['change']) ?><?= $e['from'] !== null ? ': ' . $h($e['from']) : '' ?><?= $e['to'] !== null ? ' &rarr; ' . $h($e['to']) : '' ?></li>
                    <?php endforeach; ?></ul>
                <?php endif; ?>
                </div></section>
        </div>
    </div>

    <section class="card mb-3" aria-labelledby="tl-events-h"><div class="card-header"><h2 class="section-title mb-0" id="tl-events-h">Timeline (<?= count($tl['events']) ?> entries, <?= $h(itl_utc($tl['from'])) ?> to <?= $h(itl_utc($tl['to'])) ?>)</h2></div>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">UTC</th><th scope="col">&plusmn;</th><th scope="col">Source</th><th scope="col">What</th><th scope="col">Actor</th><th scope="col">Stored as</th></tr></thead><tbody>
            <?php if (!$tl['events']): ?><tr><td colspan="6" class="text-center text-muted py-3">Nothing recorded in this window.</td></tr><?php endif; ?>
            <?php foreach ($tl['events'] as $e): ?>
                <tr><td class="text-nowrap"><code><?= $h($e['at_utc']) ?></code></td>
                    <td class="small text-muted text-nowrap"><?= $e['clock_uncertainty_s'] > 0 ? (int)$e['clock_uncertainty_s'] . ' s' : 'exact' ?></td>
                    <td><span class="status-badge tone-<?= $h($stateTone[$e['state'] ?? ''] ?? 'neutral') ?>"><?= $h($kindLabel[$e['kind']] ?? $e['kind']) ?></span></td>
                    <td class="small"><?php if (!empty($e['ref'])): ?><a href="<?= $h($e['ref']) ?>"><?= $h($e['title']) ?></a><?php else: ?><?= $h($e['title']) ?><?php endif; ?>
                        <?php if (!empty($e['gap_to_utc'])): ?><span class="text-muted">until <?= $h($e['gap_to_utc']) ?></span><?php endif; ?></td>
                    <td class="small"><?= $e['actor'] ? $h($e['actor']) : '<span class="text-muted">&mdash;</span>' ?></td>
                    <td class="small text-muted text-nowrap"><?= $h($e['source_time']) ?> (<?= $h($e['source_clock']) ?>)</td></tr>
            <?php endforeach; ?>
            </tbody></table></div>
    </section>

    <?php if ($tl['recovery']): ?>
    <section class="card mb-3" aria-labelledby="tl-rec-h"><div class="card-header"><h2 class="section-title mb-0" id="tl-rec-h">Recovery evidence</h2></div>
        <div class="card-body"><ul class="small mb-0"><?php foreach ($tl['recovery'] as $e): ?>
            <li><code><?= $h($e['at_utc']) ?></code> <?= $h($e['title']) ?></li><?php endforeach; ?></ul></div></section>
    <?php endif; ?>
    <?php endif; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
