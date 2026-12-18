<?php
/**
 * Firewall Health.
 *
 * OPNsense-specific health across the fleet: gateways, VPN tunnels, CARP/HA,
 * services and certificate expiry.
 *
 * Only what an agent actually reported is shown. A firewall running an agent
 * older than AGENT_HEALTH_MIN_VERSION reports no health sections and appears as
 * "not reporting" rather than as a wall of false failures.
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/firewall_health.php';

require_permission('health.view');

$summary    = health_fleet_summary();
$thresholds = health_thresholds();
$flapping   = health_gateway_flapping();
$expiring   = health_expiring_certificates();
$focus      = (int)($_GET['firewall'] ?? 0);
if ($focus > 0) {
    require_firewall_scope($focus);
}
[$scope_where, $scope_params] = scope_sql('f.customer_id');

// Fleet list with a per-firewall health roll-up.
$fleet = [];
try {
    $fleetStmt = db()->prepare("
        SELECT f.id, f.hostname, f.status, f.agent_version, f.last_checkin,
               f.carp_enabled, f.carp_state, f.carp_sync_status,
               c.name AS customer_name, s.name AS site_name,
               (SELECT COUNT(*) FROM firewall_gateways g
                 WHERE g.firewall_id = f.id AND LOWER(g.status) IN ('down','force_down')) AS gw_down,
               (SELECT COUNT(*) FROM firewall_gateways g WHERE g.firewall_id = f.id) AS gw_total,
               (SELECT COUNT(*) FROM firewall_vpn_tunnels v
                 WHERE v.firewall_id = f.id AND v.enabled = 1
                   AND LOWER(v.status) NOT IN ('up','connected','idle')) AS vpn_down,
               (SELECT COUNT(*) FROM firewall_vpn_tunnels v WHERE v.firewall_id = f.id) AS vpn_total,
               (SELECT COUNT(*) FROM firewall_services sv
                 WHERE sv.firewall_id = f.id AND sv.enabled = 1 AND sv.running = 0) AS svc_stopped,
               (SELECT COUNT(*) FROM firewall_services sv WHERE sv.firewall_id = f.id) AS svc_total,
               (SELECT MIN(ct.days_remaining) FROM firewall_certificates ct
                 WHERE ct.firewall_id = f.id AND ct.days_remaining IS NOT NULL AND " . health_cert_in_use_sql('ct') . ") AS cert_min_days,
               (SELECT COUNT(*) FROM firewall_certificates ct WHERE ct.firewall_id = f.id) AS cert_total
          FROM firewalls f
          LEFT JOIN customers c ON c.id = f.customer_id
          LEFT JOIN sites s ON s.id = f.site_id
         WHERE {$scope_where}
         ORDER BY f.hostname
    ");
    $fleetStmt->execute($scope_params);
    $fleet = $fleetStmt->fetchAll(PDO::FETCH_ASSOC);
    // Monitored tunnels only (3.101.4): the per-firewall "down" badge counts tunnels whose alert is on.
    require_once __DIR__ . '/inc/vpn/alerts.php';
    $monitored = vpn_monitored_down(array_map(fn($r) => (int)$r['id'], $fleet));
    foreach ($fleet as &$fr) { $fr['vpn_down'] = $monitored[(int)$fr['id']] ?? 0; }
    unset($fr);
} catch (Throwable $e) {
    error_log('firewall_health.php: ' . $e->getMessage());
}

$detail = null;
if ($focus > 0) {
    $stmt = db()->prepare('SELECT id, hostname, agent_version, platform_family FROM firewalls WHERE id = ?');
    $stmt->execute([$focus]);
    $fw = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($fw) {
        $detail = ['firewall' => $fw, 'health' => health_for_firewall($focus)];
    }
}

/** Colour for a severity word. */
function hb(string $sev): string {
    return match ($sev) {
        'critical', 'expired' => 'danger',
        'high'                => 'danger',
        'warning', 'medium'   => 'warning text-dark',
        'ok'                  => 'success',
        default               => 'secondary',
    };
}

/** Bytes to a short human string. */
function h_bytes(?int $n): string {
    if ($n === null) return '—';
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $i = 0;
    $v = (float)$n;
    while ($v >= 1024 && $i < count($units) - 1) { $v /= 1024; $i++; }
    return round($v, $i ? 1 : 0) . ' ' . $units[$i];
}

/** Relative age of a timestamp. */
function h_age(?string $ts): string {
    if (!$ts) return 'never';
    $d = time() - strtotime($ts);
    if ($d < 90)    return 'just now';
    if ($d < 3600)  return (int)($d / 60) . 'm ago';
    if ($d < 86400) return (int)($d / 3600) . 'h ago';
    return (int)($d / 86400) . 'd ago';
}

include __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="page-header"><h1>Firewall Health</h1>
        <p class="page-description">
            Gateways, VPN tunnels, CARP/HA, services and certificate expiry, as reported by the agent.
        </p>
    </div>

    <div class="row g-2 mb-3">
        <?php foreach ([
            ['Gateways down',     $summary['gateways_down'],    'danger',          'gateway'],
            ['Gateways degraded', $summary['gateways_warn'],    'warning',         'gateway'],
            ['VPN tunnels down',  $summary['vpn_down'],         'danger',          'vpn'],
            ['Services stopped',  $summary['services_stopped'], 'warning',         'service'],
            ['Certs expired',     $summary['certs_expired'],    'danger',          'cert'],
            ['Certs expiring',    $summary['certs_expiring'],   'warning',         'cert'],
            ['CARP not settled',  $summary['carp_init'],        'secondary',       'carp'],
        ] as [$label, $n, $colour, $_k]): ?>
        <div class="col-6 col-md-3 col-xl">
            <div class="card h-100"><div class="card-body py-2">
                <div class="text-muted small"><?php echo $label; ?></div>
                <div class="fs-4 text-<?php echo $n > 0 ? $colour : 'success'; ?>"><?php echo (int)$n; ?></div>
            </div></div>
        </div>
        <?php endforeach; ?>
    </div>

    <?php if ($flapping): ?>
    <div class="alert alert-warning">
        <strong><i class="fas fa-wave-square me-1"></i>Flapping gateways</strong>
        <div class="small mt-1">A gateway changing state repeatedly is often more urgent than one cleanly down.</div>
        <ul class="mb-0 small mt-2">
            <?php foreach ($flapping as $f): ?>
                <li>
                    <?php echo htmlspecialchars($f['hostname']); ?> &middot;
                    <?php echo htmlspecialchars($f['gateway_name']); ?> &mdash;
                    <?php echo (int)$f['transitions']; ?> transitions in 24h
                    (last <?php echo htmlspecialchars(h_age($f['last_change'])); ?>)
                </li>
            <?php endforeach; ?>
        </ul>
    </div>
    <?php endif; ?>

    <?php if ($expiring): ?>
    <div class="card mb-3">
        <div class="card-header py-2">
            <strong class="small">Certificates expiring within <?php echo (int)$thresholds['cert_medium']; ?> days</strong>
        </div>
        <div class="table-responsive">
            <table class="table table-sm mb-0 align-middle">
                <thead><tr>
                    <th scope="col">Firewall</th><th scope="col">Customer</th><th scope="col">Certificate</th><th scope="col">Issuer</th>
                    <th scope="col">Expires</th><th scope="col">Days</th>
                </tr></thead>
                <tbody>
                <?php foreach ($expiring as $c):
                    $sev = health_cert_severity($c['days_remaining'] === null ? null : (int)$c['days_remaining']); ?>
                    <tr>
                        <td class="small"><?php echo htmlspecialchars($c['hostname']); ?></td>
                        <td class="small text-muted"><?php echo htmlspecialchars($c['customer_name'] ?: '—'); ?></td>
                        <td class="small"><?php echo htmlspecialchars($c['name'] ?: $c['refid']); ?></td>
                        <td class="small text-muted"><?php echo htmlspecialchars(substr((string)$c['issuer'], 0, 48)); ?></td>
                        <td class="small text-muted"><?php echo htmlspecialchars((string)$c['not_after']); ?></td>
                        <td><span class="status-badge tone-<?php echo hb($sev); ?>">
                            <?php echo (int)$c['days_remaining'] < 0
                                ? 'expired ' . abs((int)$c['days_remaining']) . 'd ago'
                                : (int)$c['days_remaining'] . 'd'; ?>
                        </span></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php endif; ?>

    <?php $agents = agent_health_fleet(); ?>
    <div class="card mb-3">
        <div class="card-header py-2"><strong class="small">Agent health</strong></div>
        <div class="table-responsive">
            <table class="table table-sm mb-0 align-middle">
                <thead><tr>
                    <th scope="col">Firewall</th><th scope="col">Agent</th><th scope="col">Last check-in</th><th scope="col">Auth</th>
                    <th scope="col">Signing</th><th scope="col">Clock skew</th><th scope="col">Last update</th>
                </tr></thead>
                <tbody>
                <?php foreach ($agents as $a): ?>
                    <tr>
                        <td class="small"><?php echo htmlspecialchars($a['hostname']); ?>
                            <span class="text-muted"><?php echo htmlspecialchars($a['customer_name'] ?: ''); ?></span></td>
                        <td class="small">
                            <?php echo htmlspecialchars($a['agent_version'] ?: 'unknown'); ?>
                            <?php if ($a['outdated']): ?>
                                <span class="status-badge tone-warning" title="Latest is <?php echo htmlspecialchars($a['latest_agent_version']); ?>">outdated</span>
                            <?php endif; ?>
                        </td>
                        <td class="small">
                            <?php echo htmlspecialchars(h_age($a['last_checkin'])); ?>
                            <?php if ($a['overdue']): ?>
                                <span class="status-badge tone-danger">overdue</span>
                            <?php endif; ?>
                        </td>
                        <td class="small">
                            <?php if ((int)$a['agent_auth_failures'] > 0): ?>
                                <span class="status-badge tone-danger"><?php echo (int)$a['agent_auth_failures']; ?> failures</span>
                            <?php elseif ((int)$a['api_key_confirmed'] === 1): ?>
                                <span class="status-badge tone-success">key pinned</span>
                            <?php else: ?>
                                <span class="status-badge tone-neutral" title="Still authenticating on hardware_id alone">bootstrapping</span>
                            <?php endif; ?>
                        </td>
                        <td class="small">
                            <?php echo (int)$a['agent_signing_supported'] === 1
                                ? '<span class="status-badge tone-success">signed</span>'
                                : '<span class="text-muted">not yet</span>'; ?>
                        </td>
                        <td class="small">
                            <?php if ($a['agent_clock_skew_seconds'] === null): ?>
                                <span class="text-muted">—</span>
                            <?php else: ?>
                                <span class="<?php echo $a['clock_skewed'] ? 'text-danger' : 'text-muted'; ?>">
                                    <?php echo (int)$a['agent_clock_skew_seconds']; ?>s</span>
                            <?php endif; ?>
                        </td>
                        <td class="small text-muted">
                            <?php echo htmlspecialchars($a['last_update_result'] ?: '—'); ?>
                            <?php if ($a['last_update_error']): ?>
                                <div class="text-danger text-xs">
                                    <?php echo htmlspecialchars(substr($a['last_update_error'], 0, 60)); ?></div>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="card mb-4">
        <div class="card-header py-2"><strong class="small">Fleet</strong></div>
        <div class="table-responsive">
            <table class="table table-sm table-hover align-middle mb-0">
                <thead><tr>
                    <th scope="col">Firewall</th><th scope="col">Customer / Site</th><th scope="col">Gateways</th><th scope="col">VPN</th>
                    <th scope="col">Services</th><th scope="col">Certificates</th><th scope="col">HA</th><th scope="col">Agent</th><th scope="col"><span class="visually-hidden">Actions</span></th>
                </tr></thead>
                <tbody>
                <?php if (!$fleet): ?>
                    <tr><td colspan="9" class="text-center text-muted py-4">No firewalls.</td></tr>
                <?php else: foreach ($fleet as $row):
                    $reports = ((int)$row['gw_total'] + (int)$row['vpn_total'] + (int)$row['svc_total'] + (int)$row['cert_total']) > 0;
                    $certSev = health_cert_severity($row['cert_min_days'] === null ? null : (int)$row['cert_min_days']);
                ?>
                    <tr>
                        <td>
                            <span class="status-badge tone-<?php echo $row['status'] === 'online' ? 'success' : 'danger'; ?> me-1">&nbsp;</span>
                            <a href="firewall_details.php?id=<?php echo (int)$row['id']; ?>">
                                <?php echo htmlspecialchars($row['hostname']); ?>
                            </a>
                        </td>
                        <td class="small text-muted">
                            <?php echo htmlspecialchars($row['customer_name'] ?: 'Unassigned'); ?>
                            <?php if ($row['site_name']): ?>/ <?php echo htmlspecialchars($row['site_name']); ?><?php endif; ?>
                        </td>
                        <?php if (!$reports): ?>
                            <td colspan="5" class="small text-muted">
                                Not reporting health &mdash; agent
                                <?php echo htmlspecialchars($row['agent_version'] ?: 'unknown'); ?>
                                (requires <?php echo htmlspecialchars(AGENT_HEALTH_MIN_VERSION); ?>+)
                            </td>
                        <?php else: ?>
                            <td class="small">
                                <?php if ((int)$row['gw_down'] > 0): ?>
                                    <span class="status-badge tone-danger"><?php echo (int)$row['gw_down']; ?> down</span>
                                <?php elseif ((int)$row['gw_total'] > 0): ?>
                                    <span class="status-badge tone-success"><?php echo (int)$row['gw_total']; ?> up</span>
                                <?php else: ?><span class="text-muted">—</span><?php endif; ?>
                            </td>
                            <td class="small">
                                <?php if ((int)$row['vpn_down'] > 0): ?>
                                    <span class="status-badge tone-danger"><?php echo (int)$row['vpn_down']; ?> down</span>
                                <?php elseif ((int)$row['vpn_total'] > 0): ?>
                                    <span class="status-badge tone-success"><?php echo (int)$row['vpn_total']; ?> up</span>
                                <?php else: ?><span class="text-muted">none</span><?php endif; ?>
                            </td>
                            <td class="small">
                                <?php if ((int)$row['svc_stopped'] > 0): ?>
                                    <span class="status-badge tone-warning"><?php echo (int)$row['svc_stopped']; ?> stopped</span>
                                <?php elseif ((int)$row['svc_total'] > 0): ?>
                                    <span class="status-badge tone-success"><?php echo (int)$row['svc_total']; ?> ok</span>
                                <?php else: ?><span class="text-muted">—</span><?php endif; ?>
                            </td>
                            <td class="small">
                                <?php if ($row['cert_min_days'] === null): ?>
                                    <span class="text-muted">—</span>
                                <?php else: ?>
                                    <span class="status-badge tone-<?php echo hb($certSev); ?>">
                                        <?php echo (int)$row['cert_min_days'] < 0 ? 'expired' : (int)$row['cert_min_days'] . 'd'; ?>
                                    </span>
                                <?php endif; ?>
                            </td>
                            <td class="small">
                                <?php if ($row['carp_enabled']): ?>
                                    <span class="status-badge tone-<?php echo $row['carp_state'] === 'MASTER' ? 'primary' : ($row['carp_state'] === 'BACKUP' ? 'secondary' : 'warning text-dark'); ?>">
                                        <?php echo htmlspecialchars($row['carp_state'] ?: 'INIT'); ?>
                                    </span>
                                <?php else: ?><span class="text-muted">—</span><?php endif; ?>
                            </td>
                        <?php endif; ?>
                        <td class="small text-muted"><?php echo htmlspecialchars($row['agent_version'] ?: '—'); ?></td>
                        <td class="text-end">
                            <a class="btn btn-sm btn-outline-primary" href="?firewall=<?php echo (int)$row['id']; ?>">Detail</a>
                        </td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <?php if ($detail): $h = $detail['health']; ?>
    <div class="card">
        <div class="card-header d-flex justify-content-between align-items-center">
            <strong><?php echo htmlspecialchars($detail['firewall']['hostname']); ?></strong>
            <a class="btn btn-sm btn-outline-secondary" href="firewall_health.php">Close</a>
        </div>
        <div class="card-body">
            <?php if (!$h['gateways'] && !$h['vpn'] && !$h['services'] && !$h['certificates'] && !$h['carp']): ?>
                <p class="text-muted mb-0">
                    This firewall has not reported health telemetry. It requires agent
                    <?php echo htmlspecialchars(AGENT_HEALTH_MIN_VERSION); ?> or later
                    (currently <?php echo htmlspecialchars($detail['firewall']['agent_version'] ?: 'unknown'); ?>).
                </p>
            <?php endif; ?>

            <?php if ($h['gateways']): ?>
            <h6 class="small text-uppercase text-muted">Gateways</h6>
            <div class="table-responsive mb-3">
                <table class="table table-sm mb-0">
                    <thead><tr><th scope="col">Name</th><th scope="col">Interface</th><th scope="col">Address</th><th scope="col">Status</th>
                               <th scope="col">Latency</th><th scope="col">Loss</th><th scope="col">Default</th></tr></thead>
                    <tbody>
                    <?php foreach ($h['gateways'] as $g): $sev = health_gateway_severity($g); ?>
                        <tr>
                            <td class="small"><?php echo htmlspecialchars($g['name']); ?></td>
                            <td class="small text-muted"><?php echo htmlspecialchars($g['interface'] ?: '—'); ?></td>
                            <td class="small font-monospace"><?php echo htmlspecialchars($g['address'] ?: '—'); ?></td>
                            <td><span class="status-badge tone-<?php echo hb($sev); ?>"
                                      title="<?php echo htmlspecialchars($g['status']); ?>">
                                    <?php echo htmlspecialchars(health_gateway_label($g['status'])); ?></span></td>
                            <td class="small"><?php echo $g['latency_ms'] !== null ? htmlspecialchars($g['latency_ms']) . ' ms' : '—'; ?></td>
                            <td class="small"><?php echo $g['loss_percent'] !== null ? htmlspecialchars($g['loss_percent']) . ' %' : '—'; ?></td>
                            <td class="small"><?php echo $g['is_default'] ? '<i class="fas fa-check text-success"></i>' : ''; ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php endif; ?>

            <?php if ($h['vpn']): ?>
            <h6 class="small text-uppercase text-muted">VPN tunnels</h6>
            <div class="table-responsive mb-3">
                <table class="table table-sm mb-0">
                    <thead><tr><th scope="col">Type</th><th scope="col">Name</th><th scope="col">Peer / endpoint</th><th scope="col">Status</th>
                               <th scope="col">Handshake</th><th scope="col">RX</th><th scope="col">TX</th></tr></thead>
                    <tbody>
                    <?php foreach ($h['vpn'] as $v): ?>
                        <tr>
                            <td class="small"><span class="status-badge tone-neutral"><?php echo htmlspecialchars($v['vpn_type']); ?></span></td>
                            <td class="small"><?php echo htmlspecialchars($v['name']); ?></td>
                            <td class="small text-muted">
                                <?php echo htmlspecialchars($v['endpoint'] ?: $v['peer'] ?: '—'); ?>
                            </td>
                            <?php
                            // idle is a WireGuard peer that is quiet, not one
                            // that has failed - amber, and not counted as down.
                            $vState = strtolower((string)$v['status']);
                            $vClass = in_array($vState, ['up', 'connected'], true) ? 'success'
                                    : ($vState === 'idle' ? 'warning text-dark' : 'danger');
                            ?>
                            <td><span class="status-badge tone-<?php echo $vClass; ?>"
                                      title="<?php echo $vState === 'idle'
                                          ? 'No handshake recently, but within the window a working peer can be quiet for'
                                          : ''; ?>">
                                <?php echo htmlspecialchars($v['status']); ?></span></td>
                            <td class="small text-muted"><?php echo htmlspecialchars(h_age($v['latest_handshake'])); ?></td>
                            <td class="small"><?php echo h_bytes($v['rx_bytes'] === null ? null : (int)$v['rx_bytes']); ?></td>
                            <td class="small"><?php echo h_bytes($v['tx_bytes'] === null ? null : (int)$v['tx_bytes']); ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php endif; ?>

            <div class="row">
                <?php if ($h['services']): ?>
                <div class="col-md-6 mb-3">
                    <h6 class="small text-uppercase text-muted">Services</h6>
                    <table class="table table-sm mb-0">
                        <tbody>
                        <?php foreach ($h['services'] as $s): ?>
                            <tr>
                                <td class="small"><?php echo htmlspecialchars($s['name']); ?>
                                    <span class="text-muted"><?php echo htmlspecialchars($s['description'] ?: ''); ?></span></td>
                                <td class="text-end">
                                    <span class="status-badge tone-<?php echo $s['running'] ? 'success' : 'warning text-dark'; ?>">
                                        <?php echo $s['running'] ? 'running' : 'stopped'; ?>
                                    </span>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php endif; ?>

                <?php if ($h['carp']): ?>
                <div class="col-md-6 mb-3">
                    <h6 class="small text-uppercase text-muted">CARP / HA</h6>
                    <table class="table table-sm mb-0">
                        <thead><tr><th scope="col">VHID</th><th scope="col">Interface</th><th scope="col">Address</th><th scope="col">State</th></tr></thead>
                        <tbody>
                        <?php foreach ($h['carp'] as $c): ?>
                            <tr>
                                <td class="small"><?php echo htmlspecialchars($c['vhid']); ?></td>
                                <td class="small text-muted"><?php echo htmlspecialchars($c['interface'] ?: '—'); ?></td>
                                <td class="small font-monospace"><?php echo htmlspecialchars($c['address'] ?: '—'); ?></td>
                                <td><span class="status-badge tone-<?php echo $c['state'] === 'MASTER' ? 'primary' : ($c['state'] === 'BACKUP' ? 'secondary' : 'warning text-dark'); ?>">
                                    <?php echo htmlspecialchars($c['state']); ?></span></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php endif; ?>
            </div>

            <?php if ($h['certificates']): ?>
            <h6 class="small text-uppercase text-muted">Certificates</h6>
            <div class="table-responsive">
                <table class="table table-sm mb-0">
                    <thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Issuer</th><th scope="col">Expires</th><th scope="col">Days remaining</th></tr></thead>
                    <tbody>
                    <?php foreach ($h['certificates'] as $c):
                        $certUsed = health_cert_in_use($c);
                        $sev = health_cert_severity($c['days_remaining'] === null ? null : (int)$c['days_remaining']); ?>
                        <tr>
                            <td class="small"><?php echo htmlspecialchars($c['name'] ?: $c['refid']); ?></td>
                            <td class="small text-muted"><?php echo htmlspecialchars($c['cert_type'] ?: '—'); ?></td>
                            <td class="small text-muted"><?php echo htmlspecialchars(substr((string)$c['issuer'], 0, 60) ?: '—'); ?></td>
                            <td class="small text-muted"><?php echo htmlspecialchars($c['not_after'] ?: '—'); ?></td>
                            <td>
                                <?php if ($c['days_remaining'] === null): ?>
                                    <span class="text-muted">unknown</span>
                                <?php elseif (!$certUsed): ?>
                                    <span class="status-badge tone-neutral" title="The firewall reports this certificate is not in use, so its expiry is not checked">not in use</span>
                                <?php else: ?>
                                    <span class="status-badge tone-<?php echo hb($sev); ?>">
                                        <?php echo (int)$c['days_remaining'] < 0
                                            ? 'expired ' . abs((int)$c['days_remaining']) . 'd ago'
                                            : (int)$c['days_remaining'] . ' days'; ?>
                                    </span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <p class="small text-muted mt-2 mb-0">
                Certificate metadata only. Private key material is never collected or stored.
            </p>
            <?php endif; ?>
            <?php if (can('cert.manage') && ($detail['firewall']['platform_family'] ?? 'opnsense') !== 'pfsense'): ?>
            <p class="small mt-2 mb-0">
                <a href="/firewall_acme.php?firewall_id=<?php echo (int)$detail['firewall']['id']; ?>"><i class="fas fa-certificate" aria-hidden="true"></i> Issue and renew this firewall's certificate with ACME</a>
            </p>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>
</div>

<?php include __DIR__ . '/inc/footer.php'; ?>
