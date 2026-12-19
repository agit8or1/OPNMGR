<?php
/**
 * Fleet Updates.
 *
 * What every managed firewall is running, what is available, and the campaigns
 * rolling updates out in rings.
 *
 * Rings are a rollout mechanism, not customer tiers. Progression is manual
 * unless a campaign explicitly enables auto-progress, and a ring with any
 * failure never counts as clean.
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/fleet_updates.php';
require_once __DIR__ . '/inc/window_updates.php';

require_permission('firewall.view');

$message   = '';
$canUpdate = can('update.install');
$canRing   = can('update.schedule');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = '<div class="alert alert-danger">Invalid CSRF token.</div>';
    } elseif (isset($_POST['set_ring'])) {
        if (!$canRing) {
            $message = '<div class="alert alert-danger">Your role does not permit changing rings.</div>';
        } else {
            $r = scope_can_firewall((int)$_POST['firewall_id'])
                ? set_update_ring((int)$_POST['firewall_id'], (string)$_POST['ring'])
                : ['ok' => false, 'error' => 'Firewall not found'];
            $message = $r['ok']
                ? '<div class="alert alert-success">Ring updated.</div>'
                : '<div class="alert alert-danger">' . htmlspecialchars($r['error']) . '</div>';
        }
    } elseif (isset($_POST['create_campaign'])) {
        if (!$canUpdate) {
            $message = '<div class="alert alert-danger">Your role does not permit starting updates.</div>';
        } else {
            $targets = array_map('intval', (array)($_POST['targets'] ?? []));
            $outside = array_filter($targets, fn($id) => !scope_can_firewall($id));
            $r = $outside
                ? ['ok' => false, 'error' => 'Firewall not found', 'id' => 0]
                : campaign_create($_POST, $targets);
            $message = $r['ok']
                ? '<div class="alert alert-success">Campaign created. Start a ring when you are ready.</div>'
                : '<div class="alert alert-danger">' . htmlspecialchars($r['error']) . '</div>';
        }
    } elseif (isset($_POST['start_ring'])) {
        if (!$canUpdate) {
            $message = '<div class="alert alert-danger">Your role does not permit starting updates.</div>';
        } else {
            $cid = (int)$_POST['campaign_id'];
            $r = !campaign_in_scope($cid) ? ['ok' => false, 'error' => 'Campaign not found'] : campaign_start_ring($cid, (string)$_POST['ring'],
                                     ['override_reason' => (string)($_POST['override_reason'] ?? '')]);
            if ($r['ok']) {
                $d = campaign_dispatch($cid);
                $message = sprintf(
                    '<div class="alert alert-success">Ring started: %d dispatched, %d held, %d skipped.%s</div>',
                    $d['dispatched'], $d['held'], $d['skipped'],
                    $d['notes'] ? '<br><small>' . htmlspecialchars(implode('; ', array_slice($d['notes'], 0, 5))) . '</small>' : ''
                );
            } else {
                $message = '<div class="alert alert-' . (!empty($r['held']) ? 'warning' : 'danger') . '">'
                         . htmlspecialchars($r['error']) . '</div>';
            }
        }
    } elseif (isset($_POST['schedule_window'])) {
        // 3.130.0: install on the selected firewalls in each one's next maintenance window (inc/window_updates.php).
        if (!$canUpdate) {
            $message = '<div class="alert alert-danger">Your role does not permit starting updates.</div>';
        } else {
            $targets = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['targets'] ?? [])))));
            $done = 0;
            $errors = [];
            foreach ($targets as $fid) {
                $r = scope_can_firewall($fid) ? wu_schedule($fid, !empty($_POST['wu_reboot'])) : ['ok' => false, 'error' => 'Firewall not found'];
                $r['ok'] ? $done++ : $errors[] = $r['error'];
            }
            $message = !$targets ? '<div class="alert alert-warning">Select at least one firewall.</div>'
                : '<div class="alert alert-' . ($errors ? 'warning' : 'success') . '">'
                  . sprintf('%d scheduled for the next maintenance window.', $done)
                  . ($errors ? '<br><small>' . htmlspecialchars(implode('; ', array_slice($errors, 0, 5))) . '</small>' : '') . '</div>';
        }
    } elseif (isset($_POST['cancel_window'])) {
        $jid = (int)$_POST['job_id'];
        $own = db()->prepare('SELECT firewall_id FROM window_update_jobs WHERE id = ?');
        $own->execute([$jid]);
        $fid = (int)$own->fetchColumn();
        $r = $canUpdate && $fid && scope_can_firewall($fid) ? wu_cancel($jid) : ['ok' => false, 'error' => 'Job not found'];
        $message = $r['ok'] ? '<div class="alert alert-success">Maintenance-window update cancelled.</div>'
                            : '<div class="alert alert-danger">' . htmlspecialchars($r['error']) . '</div>';
    } elseif (isset($_POST['dispatch']) && (!$canUpdate || !campaign_in_scope((int)$_POST['campaign_id']))) {
        $message = '<div class="alert alert-danger">Campaign not found.</div>';
    } elseif (isset($_POST['dispatch'])) {
        $cid = (int)$_POST['campaign_id'];
        campaign_reconcile($cid);
        $d = campaign_dispatch($cid);
        $message = sprintf('<div class="alert alert-info">%d dispatched, %d held, %d skipped.</div>',
                           $d['dispatched'], $d['held'], $d['skipped']);
    }
}

$filters = array_filter([
    'ring'         => $_GET['ring'] ?? '',
    'customer_id'  => $_GET['customer'] ?? '',
    'updates_only' => !empty($_GET['updates_only']),
]);
$fleet = fleet_update_overview($filters);

// Maintenance-window updates for the firewalls listed: window, automatic policy, current job. Two fixed queries,
// filtered here to the listed (scoped) firewalls, so no SQL is built from the request.
$wuRows = [];
if ($fleet) {
    $listed = array_flip(array_map(fn($f) => (int)$f['id'], $fleet));
    $jobs = [];
    foreach (db()->query("SELECT * FROM window_update_jobs WHERE status IN ('pending','dispatched','reboot_wait','rebooting')")->fetchAll(PDO::FETCH_ASSOC) as $j) {
        $jobs[(int)$j['firewall_id']] = $j;
    }
    foreach (db()->query(wu_row_sql() . ' ORDER BY f.hostname')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        if (!isset($listed[(int)$r['id']])) {
            continue;
        }
        $win = wu_window_from_row($r);
        $job = $jobs[(int)$r['id']] ?? null;
        if ($win || $job) {
            $wuRows[] = ['row' => $r, 'win' => $win, 'state' => $win ? wu_window_state($win) : null, 'policy' => wu_policy_from_row($r), 'job' => $job];
        }
    }
}

$campaigns = db()->query(
    'SELECT * FROM update_campaigns ORDER BY FIELD(status,"running","paused","draft","completed","cancelled"), created_at DESC LIMIT 25'
)->fetchAll(PDO::FETCH_ASSOC);

$campaigns = array_values(array_filter($campaigns, fn($c) => campaign_in_scope((int)$c['id'])));
foreach ($campaigns as &$c) {
    campaign_reconcile((int)$c['id']);
    $c['rings'] = campaign_ring_summary((int)$c['id']);
}
unset($c);

[$cw, $cp] = scope_sql('id');
$cs = db()->prepare("SELECT id, name FROM customers WHERE {$cw} ORDER BY name");
$cs->execute($cp);
$customers = $cs->fetchAll(PDO::FETCH_ASSOC);

$counts = ['total' => count($fleet), 'available' => 0, 'reboot' => 0, 'offline' => 0];
foreach ($fleet as $f) {
    if ((int)$f['updates_available'] === 1) $counts['available']++;
    if ((int)$f['reboot_required'] === 1)   $counts['reboot']++;
    if ($f['status'] !== 'online')          $counts['offline']++;
}

function ring_badge(string $r): string {
    return match ($r) { 'canary' => 'warning text-dark', 'pilot' => 'info', default => 'secondary' };
}

include __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="page-header"><h1>Fleet Updates</h1>
        <p class="page-description">
            Rings are a rollout mechanism &mdash; canary, then pilot, then production &mdash; not customer tiers.
            HA pairs are never updated simultaneously.
        </p>
    </div>

    <?php echo $message; ?>

    <div class="row g-2 mb-3">
        <?php foreach ([
            ['Managed', $counts['total'], 'secondary'],
            ['Updates available', $counts['available'], 'warning'],
            ['Reboot required', $counts['reboot'], 'danger'],
            ['Offline', $counts['offline'], 'danger'],
        ] as [$label, $n, $colour]): ?>
        <div class="col-6 col-md-3">
            <div class="card h-100"><div class="card-body py-2">
                <div class="text-muted small"><?php echo $label; ?></div>
                <div class="fs-4 text-<?php echo $n > 0 ? $colour : 'success'; ?>"><?php echo (int)$n; ?></div>
            </div></div>
        </div>
        <?php endforeach; ?>
    </div>

    <?php if ($campaigns): ?>
    <div class="card mb-3">
        <div class="card-header py-2"><strong class="small">Campaigns</strong></div>
        <div class="table-responsive">
            <table class="table table-sm mb-0 align-middle">
                <thead><tr><th scope="col">Name</th><th scope="col">Status</th><th scope="col">Ring</th><th scope="col">Progress</th><th scope="col">Options</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                <tbody>
                <?php foreach ($campaigns as $c): ?>
                    <tr>
                        <td class="small">
                            <?php echo htmlspecialchars($c['name']); ?>
                            <div class="text-muted"><?php echo htmlspecialchars($c['created_by_username'] ?: 'system'); ?>
                                &middot; <?php echo htmlspecialchars($c['operation']); ?></div>
                        </td>
                        <td><span class="status-badge tone-<?php echo $c['status'] === 'running' ? 'primary' : 'secondary'; ?>">
                            <?php echo htmlspecialchars($c['status']); ?></span></td>
                        <td><?php if ($c['current_ring']): ?>
                            <span class="status-badge tone-<?php echo ring_badge($c['current_ring']); ?>">
                                <?php echo htmlspecialchars($c['current_ring']); ?></span>
                            <?php else: ?><span class="text-muted">—</span><?php endif; ?></td>
                        <td class="small">
                            <?php foreach (UPDATE_RINGS as $ring):
                                $s = $c['rings'][$ring];
                                if ($s['total'] === 0) continue; ?>
                                <div>
                                    <span class="status-badge tone-<?php echo ring_badge($ring); ?>"><?php echo $ring; ?></span>
                                    <span class="text-success"><?php echo $s['succeeded']; ?> ok</span>
                                    <?php if ($s['failed']): ?><span class="text-danger"><?php echo $s['failed']; ?> failed</span><?php endif; ?>
                                    <?php if ($s['dispatched']): ?><span class="text-primary"><?php echo $s['dispatched']; ?> running</span><?php endif; ?>
                                    <?php if ($s['holding']): ?><span class="text-warning"><?php echo $s['holding']; ?> held</span><?php endif; ?>
                                    <?php if ($s['pending']): ?><span class="text-muted"><?php echo $s['pending']; ?> pending</span><?php endif; ?>
                                    <span class="text-muted">/ <?php echo $s['total']; ?></span>
                                    <?php $clean = campaign_ring_is_clean((int)$c['id'], $ring); ?>
                                    <span class="text-muted small">(<?php echo htmlspecialchars($clean['reason']); ?>)</span>
                                    <?php if ((int)$c['customer_checks'] === 1):
                                        $gate = cc_ring_gate((int)$c['id'], $ring);
                                        if ($gate['state'] !== 'none'): ?>
                                    <div class="ms-2 text-xs">
                                        <i class="fas fa-route me-1"></i>client paths:
                                        <span class="status-badge tone-<?php echo ['pass' => 'success', 'waiting' => 'info', 'stale' => 'warning text-dark', 'fail' => 'danger'][$gate['state']] ?? 'secondary'; ?>">
                                            <?php echo htmlspecialchars($gate['state']); ?></span>
                                        <?php foreach ($gate['targets'] as $te):
                                            foreach ($te['checks'] as $ck):
                                                if (!$ck['required'] || $ck['state'] === 'pass') continue; ?>
                                            <div class="<?php echo $ck['state'] === 'fail' ? 'text-danger' : 'text-warning'; ?>">
                                                <?php echo htmlspecialchars($te['hostname'] . ' → ' . $ck['probe'] . ': ' . $ck['path']
                                                    . ' (' . $ck['label'] . ') ' . $ck['state'] . ($ck['detail'] !== '' ? ' — ' . $ck['detail'] : '')); ?>
                                            </div>
                                        <?php endforeach; endforeach; ?>
                                    </div>
                                    <?php endif; endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </td>
                        <td class="small text-muted">
                            <?php echo (int)$c['auto_progress'] ? 'auto-progress' : 'manual'; ?><br>
                            <?php echo (int)$c['ha_safe'] ? 'HA-safe' : '<span class="text-danger">HA-safe OFF</span>'; ?>
                            <?php if ((int)$c['customer_checks'] === 1): ?><br><a href="/customer_checks.php">customer checks</a><?php endif; ?>
                        </td>
                        <td class="text-end text-nowrap">
                            <?php if ($canUpdate && !in_array($c['status'], ['completed','cancelled'], true)): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                <input type="hidden" name="campaign_id" value="<?php echo (int)$c['id']; ?>">
                                <select name="ring" class="form-select form-select-sm d-inline-block w-auto" aria-label="Ring">
                                    <?php foreach (UPDATE_RINGS as $r): ?>
                                        <option value="<?php echo $r; ?>"><?php echo $r; ?></option>
                                    <?php endforeach; ?>
                                </select>
                                <?php if ((int)$c['customer_checks'] === 1): ?>
                                <input type="text" name="override_reason" class="form-control form-control-sm d-inline-block input-w-medium"
                                       maxlength="200" placeholder="Override reason (if held)" title="Only needed to start a ring over failing or stale customer checks. Audited.">
                                <?php endif; ?>
                                <button class="btn btn-sm btn-primary" name="start_ring"
                                        data-confirm="Start this ring? Updates will be dispatched to eligible firewalls.">Start ring</button>
                                <button class="btn btn-sm btn-outline-secondary" name="dispatch" title="Re-check held targets">Refresh</button>
                            </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php endif; ?>

    <div class="card mb-3">
        <div class="card-header py-2"><strong class="small">Maintenance-window updates</strong></div>
        <?php if (!$wuRows): ?>
            <div class="card-body small text-muted">
                No firewall listed here has a maintenance window. Set a weekly window on a <a href="/sites.php">site</a> or
                <a href="/customers.php">customer</a> to schedule updates in it or install them automatically.
            </div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm align-middle mb-0">
                <thead><tr>
                    <th scope="col">Firewall</th><th scope="col">Window</th><th scope="col">Opens</th>
                    <th scope="col">Automatic</th><th scope="col">Update in progress or waiting</th>
                </tr></thead>
                <tbody>
                <?php foreach ($wuRows as $w): $r = $w['row']; $job = $w['job']; ?>
                    <tr>
                        <td class="small"><a href="firewall_details.php?id=<?php echo (int)$r['id']; ?>#commands"><?php echo htmlspecialchars($r['hostname']); ?></a></td>
                        <td class="small"><?php echo htmlspecialchars(wu_describe_window($w['win'])); ?></td>
                        <td class="small text-nowrap"><?php
                            if (!$w['state']) { echo '—'; }
                            elseif ($w['state']['open']) { echo '<span class="status-badge tone-success">Open</span> until ' . htmlspecialchars(wu_when($w['state']['closes_at'])); }
                            else { echo htmlspecialchars(wu_when($w['state']['next_open'])); } ?></td>
                        <td class="small"><?php echo $w['policy']['auto'] ? '<span class="status-badge tone-warning">On</span>' : 'Off'; ?>
                            <?php if ($w['policy']['auto']): ?><span class="text-muted text-xs">(<?php echo htmlspecialchars($w['policy']['auto_source']); ?><?php echo $w['policy']['reboot'] ? ', reboot if required' : ''; ?>)</span><?php endif; ?></td>
                        <td class="small">
                            <?php if ($job): ?>
                                <span class="status-badge tone-<?php echo htmlspecialchars(wu_status_tone($job['status'])); ?>"><?php echo htmlspecialchars(wu_status_label($job['status'])); ?></span>
                                <?php echo htmlspecialchars($job['kind']); ?>
                                <?php if ($job['hold_reason']): ?><div class="text-muted text-xs"><?php echo htmlspecialchars($job['hold_reason']); ?></div><?php endif; ?>
                                <?php if ($canUpdate && in_array($job['status'], ['pending', 'reboot_wait'], true)): ?>
                                <form method="post" class="d-inline" data-confirm="Cancel this maintenance-window update?">
                                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                    <input type="hidden" name="job_id" value="<?php echo (int)$job['id']; ?>">
                                    <button class="btn btn-sm btn-link p-0 ms-1" name="cancel_window">Cancel</button>
                                </form>
                                <?php endif; ?>
                            <?php else: ?><span class="text-muted">—</span><?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>

    <form method="post" id="fleetForm">
    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">

    <div class="card">
        <div class="card-header py-2 d-flex justify-content-between align-items-center flex-wrap gap-2">
            <strong class="small">Fleet</strong>
            <div class="d-flex gap-2 align-items-center">
                <select name="ring_filter" class="form-select form-select-sm w-auto" aria-label="Show ring"
                        data-navigate-param="ring">
                    <option value="">All rings</option>
                    <?php foreach (UPDATE_RINGS as $r): ?>
                        <option value="<?php echo $r; ?>" <?php echo ($_GET['ring'] ?? '') === $r ? 'selected' : ''; ?>>
                            <?php echo ucfirst($r); ?></option>
                    <?php endforeach; ?>
                </select>
                <a class="btn btn-sm btn-outline-secondary"
                   href="?<?php echo !empty($_GET['updates_only']) ? '' : 'updates_only=1'; ?>">
                    <?php echo !empty($_GET['updates_only']) ? 'Show all' : 'Only with updates'; ?>
                </a>
            </div>
        </div>
        <div class="table-responsive">
            <table class="table table-sm table-hover align-middle mb-0">
                <thead><tr>
                    <th scope="col" class="col-w-xs"><input type="checkbox" id="selAll" class="form-check-input" aria-label="Select all firewalls"></th>
                    <th scope="col">Firewall</th><th scope="col">Customer / Site</th><th scope="col">Ring</th>
                    <th scope="col">Current</th><th scope="col">Available</th><th scope="col">Agent</th>
                    <th scope="col">Update</th><th scope="col">Reboot</th><th scope="col">HA</th><th scope="col">Last attempt</th>
                </tr></thead>
                <tbody>
                <?php if (!$fleet): ?>
                    <tr><td colspan="11" class="text-center text-muted py-4">No firewalls match.</td></tr>
                <?php else: foreach ($fleet as $f): ?>
                    <tr>
                        <td><input type="checkbox" name="targets[]" value="<?php echo (int)$f['id']; ?>" class="form-check-input row-sel" aria-label="Select <?php echo htmlspecialchars((string)($f['hostname'] ?? ('firewall ' . $f['id']))); ?>"></td>
                        <td class="small">
                            <span class="status-badge tone-<?php echo $f['status'] === 'online' ? 'success' : 'danger'; ?> me-1" aria-hidden="true">&nbsp;</span><span class="visually-hidden"><?php echo $f['status'] === 'online' ? 'Online' : 'Offline'; ?>:</span>
                            <a href="firewall_details.php?id=<?php echo (int)$f['id']; ?>"><?php echo htmlspecialchars($f['hostname']); ?></a>
                        </td>
                        <td class="small text-muted">
                            <?php echo htmlspecialchars($f['customer_name'] ?: 'Unassigned'); ?>
                            <?php if ($f['site_name']): ?>/ <?php echo htmlspecialchars($f['site_name']); ?><?php endif; ?>
                        </td>
                        <td>
                            <?php if ($canRing): ?>
                            <select class="form-select form-select-sm ring-select w-auto" data-fw="<?php echo (int)$f['id']; ?>" aria-label="Update ring for <?php echo htmlspecialchars($f['hostname'] ?? ''); ?>">
                                <?php foreach (UPDATE_RINGS as $r): ?>
                                    <option value="<?php echo $r; ?>" <?php echo $f['update_ring'] === $r ? 'selected' : ''; ?>>
                                        <?php echo ucfirst($r); ?></option>
                                <?php endforeach; ?>
                            </select>
                            <?php else: ?>
                                <span class="status-badge tone-<?php echo ring_badge($f['update_ring']); ?>">
                                    <?php echo htmlspecialchars($f['update_ring']); ?></span>
                            <?php endif; ?>
                        </td>
                        <td class="small"><?php echo htmlspecialchars(substr((string)($f['current_version'] ?: $f['version']), 0, 18) ?: '—'); ?></td>
                        <td class="small"><?php echo htmlspecialchars(substr((string)$f['available_version'], 0, 18) ?: '—'); ?></td>
                        <td class="small text-muted"><?php echo htmlspecialchars($f['agent_version'] ?: '—'); ?></td>
                        <td><?php echo (int)$f['updates_available'] === 1
                                ? '<span class="status-badge tone-warning">available</span>'
                                : '<span class="text-muted small">up to date</span>'; ?></td>
                        <td><?php echo (int)$f['reboot_required'] === 1
                                ? '<span class="status-badge tone-danger">required</span>' : ''; ?></td>
                        <td class="small">
                            <?php if ((int)$f['carp_enabled'] === 1): ?>
                                <span class="status-badge tone-<?php echo $f['carp_state'] === 'MASTER' ? 'primary' : 'secondary'; ?>">
                                    <?php echo htmlspecialchars($f['carp_state'] ?: 'INIT'); ?></span>
                                <?php if ($f['ha_peer_hostname']): ?>
                                    <div class="text-muted text-xs">
                                        ↔ <?php echo htmlspecialchars($f['ha_peer_hostname']); ?></div>
                                <?php endif; ?>
                            <?php else: ?><span class="text-muted">—</span><?php endif; ?>
                        </td>
                        <td class="small text-muted">
                            <?php if ($f['last_update_attempt_at']): ?>
                                <?php echo htmlspecialchars($f['last_update_result'] ?: '—'); ?>
                                <div class="text-xs"><?php echo htmlspecialchars($f['last_update_attempt_at']); ?></div>
                            <?php else: ?>—<?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>

        <?php if ($canUpdate): ?>
        <div class="card-footer">
            <div class="row g-2 align-items-end">
                <div class="col-md-3">
                    <label class="form-label small mb-1">Campaign name</label>
                    <input aria-label="Campaign name" type="text" name="name" class="form-control form-control-sm"
                           placeholder="e.g. OPNsense 26.7.2 rollout">
                </div>
                <div class="col-md-2">
                    <label class="form-label small mb-1">Operation</label>
                    <select aria-label="Operation" name="operation" class="form-select form-select-sm">
                        <option value="check">Check for updates</option>
                        <option value="install">Install updates</option>
                    </select>
                </div>
                <div class="col-md-2">
                    <label class="form-label small mb-1">Target version</label>
                    <input aria-label="Target version" type="text" name="target_version" class="form-control form-control-sm" placeholder="optional">
                </div>
                <div class="col-md-3">
                    <div class="form-check form-check-inline">
                        <input class="form-check-input" type="checkbox" name="ha_safe" id="haSafe" value="1" checked>
                        <label class="form-check-label small" for="haSafe">HA-safe</label>
                    </div>
                    <div class="form-check form-check-inline">
                        <input class="form-check-input" type="checkbox" name="respect_maintenance" id="respMw" value="1" checked>
                        <label class="form-check-label small" for="respMw">Respect maintenance</label>
                    </div>
                    <div class="form-check form-check-inline">
                        <input class="form-check-input" type="checkbox" name="auto_progress" id="autoProg" value="1">
                        <label class="form-check-label small" for="autoProg">Auto-progress rings</label>
                    </div>
                    <div class="form-check form-check-inline" title="Hold the next ring and the second CARP member while a required customer check fails or goes stale">
                        <input class="form-check-input" type="checkbox" name="customer_checks" id="custChecks" value="1">
                        <label class="form-check-label small" for="custChecks">Customer path checks</label>
                    </div>
                </div>
                <div class="col-md-2 d-grid">
                    <button class="btn btn-primary btn-sm" name="create_campaign"
                            data-confirm="Create a campaign over the selected firewalls?">
                        Create campaign
                    </button>
                </div>
            </div>
            <div class="form-text">
                Creating a campaign does not dispatch anything. Start a ring when you are ready.
            </div>
            <div class="row g-2 align-items-center mt-2 pt-2 border-top">
                <div class="col-md-8 small">
                    <strong>Or in the maintenance window:</strong> install on each selected firewall when its site's or customer's
                    weekly window next opens (HA partners one at a time).
                    <div class="form-check form-check-inline ms-2">
                        <input class="form-check-input" type="checkbox" name="wu_reboot" id="wuRebootFleet" value="1">
                        <label class="form-check-label small" for="wuRebootFleet">Reboot in the window if required</label>
                    </div>
                </div>
                <div class="col-md-4 d-grid">
                    <button class="btn btn-outline-primary btn-sm" name="schedule_window"
                            data-confirm="Install updates on the selected firewalls in their next maintenance window?">
                        Install in next window
                    </button>
                </div>
            </div>
        </div>
        <?php endif; ?>
    </div>
    </form>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  var all = document.getElementById('selAll');
  if (all) {
    all.addEventListener('change', function () {
      document.querySelectorAll('.row-sel').forEach(function (c) { c.checked = all.checked; });
    });
  }
  // Ring changes post immediately rather than riding on the campaign form,
  // which would otherwise submit a ring change as part of creating a campaign.
  document.querySelectorAll('.ring-select').forEach(function (sel) {
    sel.addEventListener('change', function () {
      var f = document.createElement('form');
      f.method = 'post';
      f.innerHTML = '<input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">' +
                    '<input type="hidden" name="firewall_id" value="' + sel.dataset.fw + '">' +
                    '<input type="hidden" name="ring" value="' + sel.value + '">' +
                    '<input type="hidden" name="set_ring" value="1">';
      document.body.appendChild(f);
      f.submit();
    });
  });
})();
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
