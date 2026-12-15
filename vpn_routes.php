<?php
/**
 * Routes: a read-only, per-firewall routing view (IPv4 and IPv6).
 *
 *   GET ?firewall=N
 *
 * Built from the stored configuration snapshot (connected prefixes, default
 * gateways, static routes, and the routes WireGuard, OpenVPN and IPsec imply)
 * plus the gateway telemetry the agent reports. The live kernel routing table
 * is not collected, and the page says so. Nothing here contacts a firewall.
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
$res = vpn_routing_for_firewall($fid);
$view = $res['view'];
$fam = (string)($_GET['family'] ?? '');
$fam = in_array($fam, ['4', '6'], true) ? (int)$fam : null;
$routes = $view ? array_values(array_filter($view['routes'], fn($r) => $fam === null || $r['family'] === $fam)) : [];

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

    <div class="alert alert-info" role="note" id="kernel-note">
        <i class="fas fa-info-circle me-1" aria-hidden="true"></i><?= $h(VPN_ROUTES_KERNEL_NOTE) ?>
    </div>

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

    <div class="card mb-3"><div class="table-responsive">
        <table class="table table-sm table-hover mb-0 align-middle" id="routes-table">
            <thead><tr><th>Family</th><th>Destination</th><th>Source</th><th>Gateway / via</th><th>Interface</th><th>Tunnel</th><th>Status</th><th>Note</th></tr></thead>
            <tbody>
            <?php if (!$routes): ?>
                <tr><td colspan="8" class="text-muted">The configuration defines no routes<?= $fam ? ' for IPv' . (int)$fam : '' ?>.</td></tr>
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
                    <td class="small"><?= $h($r['note'] ?? '') ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div></div>

    <h2 class="h5">Gateways</h2>
    <p class="small text-muted">Address and family from the configuration; status, latency and loss from the agent's last report.</p>
    <div class="card mb-3"><div class="table-responsive">
        <table class="table table-sm mb-0 align-middle" id="gateways-table">
            <thead><tr><th>Name</th><th>Family</th><th>Address</th><th>Interface</th><th>Default</th><th>Status (agent)</th><th>Latency / loss</th><th>Reported</th></tr></thead>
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
