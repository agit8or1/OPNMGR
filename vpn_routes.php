<?php
/**
 * Routes: a read-only, per-firewall routing view (IPv4 and IPv6).
 *
 *   GET ?firewall=N
 *
 * Built from the stored configuration snapshot (connected prefixes, default
 * gateways, static routes, and the routes WireGuard, OpenVPN and IPsec imply)
 * plus the gateway telemetry the agent reports. Agent 1.9.6 also reports the
 * live kernel routing table (inc/vpn/routes_live.php): it is shown beside the
 * configured routes, and differences (a configured or VPN-implied route the
 * kernel does not have, another gateway or interface) are flagged. For older
 * agents the page says the table is not reported by that agent version.
 * Nothing here contacts a firewall.
 *
 * A firewall outside the user's customer scope gets the same answer as one
 * that does not exist.
 *
 * @since 3.121.0
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/vpn.php';

require_permission('vpn.view');

$fid = (int)($_GET['firewall'] ?? 0);
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$res = vpn_routing_for_firewall($fid, $fw);
$view = $res['view'];
$fam = (string)($_GET['family'] ?? '');
$fam = in_array($fam, ['4', '6'], true) ? (int)$fam : null;
$routes = $view ? array_values(array_filter($view['routes'], fn($r) => $fam === null || $r['family'] === $fam)) : [];
$kt = $view['kernel_table'] ?? null;
$kroutes = $kt ? array_values(array_filter($kt['routes'], fn($k) => $fam === null || $k['af'] === $fam)) : [];
$kdiff = $kt ? array_values(array_filter($kt['differences'], fn($d) => $fam === null || $d['family'] === $fam)) : [];
$liveLabel = ['present' => ['In kernel', 'text-bg-success'], 'different' => ['Different path', 'text-bg-warning'],
              'covered' => ['Covered', 'text-bg-info'], 'missing' => ['Missing', 'text-bg-danger'],
              'unknown' => ['Unknown', 'text-bg-light'], 'policy' => ['Not a route', 'text-bg-secondary'],
              'absent' => ['Not in kernel', 'text-bg-secondary'], 'present_anyway' => ['In kernel anyway', 'text-bg-info']];

$srcLabel = ['connected' => 'Connected', 'default' => 'Default', 'static' => 'Static', 'wireguard' => 'WireGuard',
             'openvpn' => 'OpenVPN', 'ipsec' => 'IPsec'];
$instLabel = ['yes' => ['Configured', 'text-bg-success'], 'policy' => ['IPsec policy', 'text-bg-info'],
              'no' => ['Not installed', 'text-bg-warning'], 'disabled' => ['Disabled', 'text-bg-secondary'],
              'unknown' => ['Decided at runtime', 'text-bg-light']];

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1><i class="fas fa-route me-2" aria-hidden="true"></i>Routes: <?= $h($fw['hostname']) ?></h1>
        <div class="page-actions">
            <a class="btn btn-sm btn-outline-primary" href="/firewall_details.php?id=<?= (int)$fid ?>"><i class="fas fa-server me-1" aria-hidden="true"></i>Firewall</a>
            <a class="btn btn-sm btn-outline-primary" href="/vpn_topology.php"><i class="fas fa-project-diagram me-1" aria-hidden="true"></i>VPN topology</a>
        </div>
        <p class="page-description">
            What the stored configuration routes, IPv4 and IPv6, including the routes VPN tunnels imply. No firewall is contacted.
            <?php if ($res['config_time']): ?><span class="text-muted">Configuration snapshot: <?= $h($res['config_time']) ?>.</span><?php endif; ?>
        </p></div>

    <?php if ($kt): ?>
    <div class="alert <?= $kt['stale'] ? 'alert-warning' : 'alert-info' ?>" role="note" id="kernel-note">
        <i class="fas fa-info-circle me-1" aria-hidden="true"></i>Live kernel routing table reported by the agent at <?= $h($kt['collected_at']) ?>
        (<?= (int)$kt['counts']['ipv4'] ?> IPv4, <?= (int)$kt['counts']['ipv6'] ?> IPv6 entries).
        <?php if ($kt['stale']): ?><strong>Stale:</strong> no newer report for over <?= (int)VPN_KROUTES_STALE_MIN ?> minutes; the firewall may have changed since.<?php endif; ?>
        <?php if ($kt['truncated']): ?><strong>Cut short:</strong> the firewall had <?= (int)$kt['total'] ?> entries and only the first <?= (int)VPN_KROUTES_MAX ?> are kept, so a route not listed is reported as unknown, not missing.<?php endif; ?>
        <?php if ($kt['rejected']): ?><?= (int)$kt['rejected'] ?> reported entries were not valid and were discarded.<?php endif; ?>
    </div>
    <?php else: ?>
    <div class="alert alert-info" role="note" id="kernel-note">
        <i class="fas fa-info-circle me-1" aria-hidden="true"></i><?= $h($res['kernel_note'] ?? VPN_ROUTES_KERNEL_NOTE) ?>
    </div>
    <?php endif; ?>

    <?php if (!$res['ok']): ?>
        <div class="alert alert-warning">No routing view: <?= $h($res['error']) ?></div>
    <?php else: ?>

    <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
        <div class="btn-group btn-group-sm" role="group" aria-label="Address family">
            <?php foreach (['' => 'All', 4 => 'IPv4', 6 => 'IPv6'] as $k => $l):
                $href = '/vpn_routes.php?firewall=' . (int)$fid . ($k ? '&family=' . (int)$k : '');
                $active = ($k === '' ? null : $k) === $fam; ?>
                <a class="btn btn-outline-primary<?= $active ? ' active' : '' ?>" href="<?= $h($href) ?>"<?= $active ? ' aria-current="page"' : '' ?>><?= $h($l) ?></a>
            <?php endforeach; ?>
        </div>
        <span class="small text-muted"><?= (int)$view['counts']['ipv4'] ?> IPv4, <?= (int)$view['counts']['ipv6'] ?> IPv6 entries</span>
    </div>

    <?php if ($kt): ?>
    <div id="route-differences" class="card p-3 border mb-3">
        <h2 class="h6 fw-bold mb-2"><i class="fas fa-code-compare me-1" aria-hidden="true"></i>Configuration against the kernel</h2>
        <?php if (!$kdiff): ?>
            <p class="small mb-0"><span class="badge text-bg-success">No differences</span> Every route the configuration installs<?= $fam ? ' for IPv' . (int)$fam : '' ?> is in the kernel routing table<?= $kt['truncated'] ? ' or could not be checked (the table was cut short)' : '' ?>.</p>
        <?php else: ?>
            <ul class="small mb-0">
            <?php foreach ($kdiff as $d): ?>
                <li><span class="badge <?= $d['kind'] === 'different_path' ? 'text-bg-warning' : 'text-bg-danger' ?>"><?= $h(['configured_route_missing' => 'Configured route missing', 'vpn_route_missing' => 'VPN route missing', 'different_path' => 'Different path'][$d['kind']] ?? $d['kind']) ?></span>
                    <?= $h($d['text']) ?></li>
            <?php endforeach; ?>
            </ul>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <div class="card mb-3"><div class="table-responsive">
        <table class="table table-sm table-hover mb-0 align-middle" id="routes-table">
            <thead><tr><th scope="col">Family</th><th scope="col">Destination</th><th scope="col">Source</th><th scope="col">Gateway / via</th><th scope="col">Interface</th><th scope="col">Tunnel</th><th scope="col">Status</th><?= $kt ? '<th scope="col">Kernel</th>' : '' ?><th scope="col">Note</th></tr></thead>
            <tbody>
            <?php if (!$routes): ?>
                <tr><td colspan="<?= $kt ? 9 : 8 ?>" class="text-muted">The configuration defines no routes<?= $fam ? ' for IPv' . (int)$fam : '' ?>.</td></tr>
            <?php endif; ?>
            <?php foreach ($routes as $r): [$il, $ic] = $instLabel[$r['installed']] ?? [$r['installed'], 'text-bg-light']; ?>
                <tr>
                    <td>IPv<?= (int)$r['family'] ?></td>
                    <td><code><?= $h($r['destination']) ?></code></td>
                    <td><?= $h($srcLabel[$r['source']] ?? $r['source']) ?><?= $r['basis'] === 'inferred' ? ' <span class="small text-muted">(inferred)</span>' : '' ?></td>
                    <td><?= $r['gateway'] ? $h($r['gateway']) . ' ' : '' ?><?= $r['via'] ? '<code>' . $h($r['via']) . '</code>' : '' ?></td>
                    <td><?= $h($r['interface'] ?? '') ?></td>
                    <td><?= $h($r['tunnel'] ?? '') ?></td>
                    <td><span class="badge <?= $h($ic) ?>"><?= $h($il) ?></span></td>
                    <?php if ($kt): [$ll, $lc] = $liveLabel[$r['live']['status'] ?? 'unknown'] ?? ['Unknown', 'text-bg-light']; ?>
                    <td><span class="badge <?= $h($lc) ?>"><?= $h($ll) ?></span><?= !empty($r['live']['note']) ? '<div class="small text-muted">' . $h($r['live']['note']) . '</div>' : '' ?></td>
                    <?php endif; ?>
                    <td class="small"><?= $h($r['note'] ?? '') ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div></div>

    <?php if ($kt): ?>
    <h2 class="h5">Live kernel routing table</h2>
    <p class="small text-muted">As reported by the agent (netstat -rn<?= $kt['source'] === 'netstat-text' ? ', plain-text fallback' : '' ?>); includes routes learned at runtime that the configuration does not show.</p>
    <div class="card mb-3"><div class="table-responsive">
        <table class="table table-sm table-hover mb-0 align-middle" id="kernel-table">
            <thead><tr><th scope="col">Family</th><th scope="col">Destination</th><th scope="col">Gateway</th><th scope="col">Flags</th><th scope="col">Interface</th><th scope="col">In configuration</th></tr></thead>
            <tbody>
            <?php if (!$kroutes): ?>
                <tr><td colspan="6" class="text-muted">No kernel routes<?= $fam ? ' for IPv' . (int)$fam : '' ?>.</td></tr>
            <?php endif; ?>
            <?php foreach ($kroutes as $k): ?>
                <tr>
                    <td>IPv<?= (int)$k['af'] ?></td>
                    <td><code><?= $h($k['dst']) ?></code><?= $k['scope'] !== null ? ' <span class="small text-muted">%' . $h($k['scope']) . '</span>' : '' ?></td>
                    <td><?= $k['gw'] !== null ? '<code>' . $h($k['gw']) . '</code>' : '' ?></td>
                    <td><code><?= $h($k['flags']) ?></code></td>
                    <td><?= $h($k['if'] ?? '') ?></td>
                    <td class="small"><?= $k['in_config'] ? $h(implode(', ', array_map(fn($x) => $srcLabel[$x] ?? $x, $k['in_config']))) : '<span class="text-muted">not in configuration</span>' ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div></div>
    <?php endif; ?>

    <h2 class="h5">Gateways</h2>
    <p class="small text-muted">Address and family from the configuration; status, latency and loss from the agent's last report.</p>
    <div class="card mb-3"><div class="table-responsive">
        <table class="table table-sm mb-0 align-middle" id="gateways-table">
            <thead><tr><th scope="col">Name</th><th scope="col">Family</th><th scope="col">Address</th><th scope="col">Interface</th><th scope="col">Default</th><th scope="col">Status (agent)</th><th scope="col">Latency / loss</th><th scope="col">Reported</th></tr></thead>
            <tbody>
            <?php if (!$view['gateways']): ?>
                <tr><td colspan="8" class="text-muted">The configuration defines no gateways.</td></tr>
            <?php endif; ?>
            <?php foreach ($view['gateways'] as $g): ?>
                <tr>
                    <td><?= $h($g['name']) ?></td>
                    <td><?= $g['family'] ? 'IPv' . (int)$g['family'] : '<span class="text-muted">unknown</span>' ?></td>
                    <td><?= $g['address'] ? '<code>' . $h($g['address']) . '</code>' : '<span class="text-muted">dynamic</span>' ?></td>
                    <td><?= $h($g['interface_label'] ?? '') ?></td>
                    <td><?= $g['default'] ? 'Yes' : 'No' ?><?= $g['rt_default'] !== null ? ' <span class="small text-muted">(agent: ' . ($g['rt_default'] ? 'default' : 'not default') . ')</span>' : '' ?></td>
                    <td><?= $g['rt_status'] !== null ? $h($g['rt_status']) : '<span class="text-muted">not reported</span>' ?></td>
                    <td><?= $g['rt_latency_ms'] !== null ? $h($g['rt_latency_ms']) . ' ms' : '' ?><?= $g['rt_loss_percent'] !== null ? ' / ' . $h($g['rt_loss_percent']) . '%' : '' ?></td>
                    <td class="small"><?= $h($g['rt_updated_at'] ?? '') ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div></div>

    <?php if ($view['skipped']): ?>
    <h2 class="h5">Not shown</h2>
    <p class="small text-muted">Entries in the configuration that are not valid IPv4 or IPv6 addresses or networks. They are listed rather than guessed at.</p>
    <ul class="small" id="skipped-list">
        <?php foreach ($view['skipped'] as $s): ?>
            <li><?= $h($s['source']) ?>: <code><?= $h($s['value']) ?></code>: <?= $h($s['reason']) ?></li>
        <?php endforeach; ?>
    </ul>
    <?php endif; ?>
    <?php endif; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
