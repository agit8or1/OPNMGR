<?php
/**
 * The VPN tab on a firewall's details page (3.93.0): this firewall's WireGuard, IPsec and OpenVPN endpoints from its
 * latest configuration snapshot matched to the agent's runtime telemetry, with the computed state, peer, networks,
 * last handshake and traffic, with links to diagnostics and the topology. Below it, WireGuard remote access (VPN
 * Manager, 3.95.0): set up, clients, rotate, revoke, remove.
 */

require_once __DIR__ . '/vpn.php';

if (!function_exists('vpn_firewall_panel')) {
    /** @return array{endpoints: array, counts: array, device: array, error: ?string} */
    function vpn_firewall_panel_data(array $fw): array
    {
        try {
            $device = vpn_collect_device($fw);
            $eps = vpn_build_endpoints($device);
        } catch (Throwable $e) {
            return ['endpoints' => [], 'counts' => [], 'device' => [], 'error' => 'VPN data could not be read: ' . $e->getMessage()];
        }
        $counts = ['total' => 0, 'up' => 0, 'attention' => 0];
        foreach ($eps as &$ep) {
            $st = vpn_endpoint_state($ep, ['telemetry_at' => $device['telemetry_at'] ?? null]);
            $ep['state'] = $st;
            $counts['total']++;
            $counts['up'] += $st['state'] === 'up' ? 1 : 0;
            $counts['attention'] += in_array($st['state'], ['down', 'degraded', 'stale'], true) ? 1 : 0;
        }
        unset($ep);
        return ['endpoints' => $eps, 'counts' => $counts, 'device' => $device, 'error' => null];
    }

    function vpn_panel_bytes($n): string
    {
        if ($n === null || $n === '') {
            return '-';
        }
        $n = (float)$n;
        foreach (['B', 'KB', 'MB', 'GB', 'TB'] as $u) {
            if ($n < 1024) {
                return ($u === 'B' ? (string)(int)$n : number_format($n, 1)) . ' ' . $u;
            }
            $n /= 1024;
        }
        return number_format($n, 1) . ' PB';
    }

    /** Render the tab body. */
    function vpn_firewall_panel(array $fw): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $d = vpn_firewall_panel_data($fw);
        $meta = vpn_state_meta();
        $tone = ['success' => 'success', 'warning' => 'warning', 'info' => 'info', 'danger' => 'danger', 'secondary' => 'neutral'];
        $proto = ['wireguard' => 'WireGuard', 'ipsec' => 'IPsec', 'openvpn' => 'OpenVPN'];
        $id = (int)$fw['id'];
        ?>
        <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
          <h3 class="section-title mb-0">VPN</h3>
          <?php if (!$d['error']): ?>
            <span class="status-badge tone-neutral"><?= (int)$d['counts']['total'] ?> tunnel<?= $d['counts']['total'] === 1 ? '' : 's' ?></span>
            <?php if ($d['counts']['up']): ?><span class="status-badge tone-success"><?= (int)$d['counts']['up'] ?> up</span><?php endif; ?>
            <?php if ($d['counts']['attention']): ?><span class="status-badge tone-danger"><?= (int)$d['counts']['attention'] ?> need attention</span><?php endif; ?>
          <?php endif; ?>
          <div class="ms-auto d-flex gap-2">
            <?php if (function_exists('can') && can('vpn.diagnose')): ?><a class="btn btn-sm btn-secondary" href="/vpn_diagnostics.php?firewall=<?= $id ?>"><i class="fas fa-stethoscope" aria-hidden="true"></i>Diagnostics</a><?php endif; ?>
            <a class="btn btn-sm btn-secondary" href="/vpn_topology.php"><i class="fas fa-diagram-project" aria-hidden="true"></i>Topology</a>
          </div>
        </div>
        <?php if ($d['error']): ?>
          <div class="error-state" role="alert"><?= $h($d['error']) ?></div>
        <?php elseif (!$d['endpoints']): ?>
          <div class="empty-state"><div class="empty-icon"><i class="fas fa-network-wired" aria-hidden="true"></i></div>
            <div class="empty-title">No VPN tunnels on this firewall</div>
            <div>Neither its latest configuration backup nor its agent reports a WireGuard, IPsec or OpenVPN tunnel.</div></div>
        <?php else: ?>
        <div class="table-responsive" role="region" aria-label="VPN tunnels on this firewall" tabindex="0">
          <table class="table mb-0">
            <thead><tr><th scope="col">Tunnel</th><th scope="col">State</th><th scope="col">Role</th><th scope="col">Peer</th>
              <th scope="col">Networks</th><th scope="col">Last handshake</th><th scope="col" class="num text-end">Received / sent</th></tr></thead>
            <tbody>
            <?php foreach ($d['endpoints'] as $ep):
                $st = $ep['state']['state'] ?? 'unknown';
                $m = $meta[$st] ?? $meta['unknown'];
                $rt = $ep['runtime'] ?? null;
                $peer = $ep['remote_ids']['host'] ?? ($rt['endpoint'] ?? null);
                $nets = array_slice(array_merge((array)($ep['remote_networks'] ?? []), (array)($ep['allowed_ips'] ?? [])), 0, 4);
            ?>
              <tr>
                <td><span class="fw-medium"><?= $h($ep['name'] ?? '') ?></span><div class="small text-muted"><?= $h($proto[$ep['protocol']] ?? $ep['protocol']) ?><?= ($ep['config_present'] ?? true) === false ? ' · telemetry only' : '' ?></div></td>
                <td><span class="status-badge tone-<?= $tone[$m['class']] ?? 'neutral' ?>" title="<?= $h($ep['state']['reason'] ?? '') ?>"><?= $h($m['label']) ?></span>
                  <?php if (!empty($ep['state']['reason'])): ?><div class="small text-muted"><?= $h($ep['state']['reason']) ?></div><?php endif; ?></td>
                <td class="small"><?= $h(ucwords(str_replace('_', ' ', (string)($ep['role'] ?? 'unknown')))) ?></td>
                <td class="small font-monospace"><?= $peer ? $h($peer) : '<span class="text-muted">-</span>' ?></td>
                <td class="small font-monospace"><?= $nets ? $h(implode(', ', $nets)) : '<span class="text-muted">-</span>' ?></td>
                <td class="small"><?= !empty($rt['latest_handshake']) ? $h($rt['latest_handshake']) : '<span class="text-muted">-</span>' ?></td>
                <td class="small num text-end text-nowrap"><?= $rt ? $h(vpn_panel_bytes($rt['rx_bytes'] ?? null) . ' / ' . vpn_panel_bytes($rt['tx_bytes'] ?? null)) : '-' ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <p class="small text-muted mt-2 mb-0">From the latest configuration backup<?= !empty($d['device']['config_time']) ? ' (' . $h($d['device']['config_time']) . ')' : '' ?> and the agent's telemetry<?= !empty($d['device']['telemetry_at']) ? ' (' . $h($d['device']['telemetry_at']) . ')' : '' ?>. No secrets are read or shown.</p>
        <?php endif; ?>
        <?php vpn_remote_access_panel($fw); ?>
        <?php
    }

    /** WireGuard remote access on this firewall (VPN Manager, 3.95.0). */
    function vpn_remote_access_panel(array $fw): void
    {
        require_once __DIR__ . '/remote_access.php';
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $can = function_exists('can') && can('vpn.configure');
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        $hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="firewall_id" value="' . $id . '">';
        echo '<section class="mt-4" aria-labelledby="ra-title"><div class="d-flex align-items-center gap-2 mb-2">'
           . '<h3 class="section-title mb-0" id="ra-title">Remote access (WireGuard)</h3></div>';
        $family = platform_adapter($fw)->family();
        if ($family !== 'opnsense') {
            echo '<div class="empty-state">' . ($family === 'pfsense'
                ? 'WireGuard remote access is available on OPNsense firewalls; pfSense is not supported yet.'
                : 'The platform of this firewall is not verified yet (it is recorded at the agent\'s first check-in). Remote access needs a verified OPNsense firewall.')
               . '</div></section>';
            return;
        }
        try {
            $srv = vpn_ra_server($id);
        } catch (Throwable $e) {
            echo '<div class="error-state" role="alert">Remote access needs the 3.95.0 database migration (scripts/migrate.php).</div></section>';
            return;
        }
        if (!$srv) {
            echo '<p class="text-muted small">Give people secure access to this site\'s network from their laptops and phones. '
               . 'OPNManager creates the WireGuard instance, the firewall rules and each client\'s configuration; every change is '
               . 'planned against the firewall\'s latest backup and applied only after approval, with automatic rollback.</p>';
            if (!$can) {
                echo '<p class="small mb-0">Ask an administrator or technician to set it up.</p></section>';
                return;
            }
            $sg = vpn_ra_suggest($fw);
            foreach ($sg['notes'] as $n) { echo '<div class="alert alert-info small">' . $h($n) . '</div>'; }
            ?>
            <form method="post" action="/vpn_remote_access.php" class="card card-body vstack gap-3 content-narrow">
              <?= $hidden ?><input type="hidden" name="action" value="create">
              <div class="row g-3">
                <div class="col-md-6"><label class="form-label" for="ra-name">Name</label>
                  <input class="form-control" id="ra-name" name="name" value="<?= $h($sg['name']) ?>" maxlength="64" required></div>
                <div class="col-md-6"><label class="form-label" for="ra-endpoint">Clients connect to</label>
                  <input class="form-control" id="ra-endpoint" name="endpoint_host" value="<?= $h($sg['endpoint_host']) ?>" required placeholder="vpn.example.com or the WAN address">
                  <div class="form-text">A DNS name keeps working if the WAN address changes.</div></div>
                <div class="col-md-3"><label class="form-label" for="ra-port">UDP port</label>
                  <input class="form-control" id="ra-port" name="listen_port" type="number" min="1024" max="65535" value="<?= (int)$sg['listen_port'] ?>" required></div>
                <div class="col-md-5"><label class="form-label" for="ra-cidr">Client address pool</label>
                  <input class="form-control" id="ra-cidr" name="tunnel_cidr" value="<?= $h($sg['tunnel_cidr']) ?>" required>
                  <div class="form-text">Overlaps no network on this firewall.</div></div>
                <div class="col-md-4"><label class="form-label" for="ra-wan">WAN interface</label>
                  <input class="form-control" id="ra-wan" name="wan_interface" value="<?= $h($sg['wan_interface']) ?>" required></div>
                <div class="col-12"><fieldset><legend class="form-label fs-6">What clients reach</legend>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ra-split" value="split" checked>
                    <label class="form-check-label" for="ra-split">Only these networks (split tunnel)</label></div>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ra-full" value="full">
                    <label class="form-check-label" for="ra-full">Everything, including the internet, through this firewall (full tunnel)</label></div></fieldset>
                  <label class="form-label mt-2" for="ra-nets">Networks (split tunnel)</label>
                  <input class="form-control" id="ra-nets" name="allowed_networks" value="<?= $h(implode(', ', $sg['allowed_networks'])) ?>"></div>
                <div class="col-md-6"><label class="form-label" for="ra-dns">DNS servers for clients</label>
                  <input class="form-control" id="ra-dns" name="peer_dns" value="<?= $h($sg['peer_dns']) ?>" placeholder="optional"></div>
              </div>
              <div><button class="btn btn-primary"><i class="fas fa-shield-halved" aria-hidden="true"></i>Plan remote access</button>
                <span class="small text-muted ms-2">Creates a plan to review; nothing is sent to the firewall yet.</span></div>
            </form>
            <?php
            echo '</section>';
            return;
        }

        $dep = vpn_ra_last_deployment($srv);
        $clients = vpn_ra_clients((int)$srv['id'], true);
        $hs = [];
        try {
            $q = db()->prepare("SELECT peer, latest_handshake FROM firewall_vpn_tunnels WHERE firewall_id = ? AND vpn_type = 'wireguard'");
            $q->execute([$id]);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $hs[(string)$r['peer']] = $r['latest_handshake']; }
        } catch (Throwable $e) {}
        $nets = json_decode((string)$srv['allowed_networks'], true) ?: [];
        ?>
        <dl class="row small mb-2 content-narrow">
          <dt class="col-sm-3">Instance</dt><dd class="col-sm-9"><?= $h($srv['name']) ?> · UDP <?= (int)$srv['listen_port'] ?> on <?= $h($srv['wan_interface']) ?></dd>
          <dt class="col-sm-3">Clients connect to</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['endpoint_host']) ?>:<?= (int)$srv['listen_port'] ?></dd>
          <dt class="col-sm-3">Address pool</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['tunnel_cidr']) ?></dd>
          <dt class="col-sm-3">Clients reach</dt><dd class="col-sm-9"><?= $srv['access_mode'] === 'full' ? 'Everything (full tunnel)' : $h(implode(', ', $nets)) ?></dd>
          <dt class="col-sm-3">Last change</dt><dd class="col-sm-9"><?php if ($dep): ?>
            <a href="/policy_deploy.php?id=<?= (int)$dep['id'] ?>">Deployment #<?= (int)$dep['id'] ?></a>:
            <?= $h(str_replace('_', ' ', (string)($dep['target_status'] ?: $dep['status']))) ?>
            <?php if (in_array($dep['target_status'], ['planned', 'blocked', 'stale'], true)): ?><span class="status-badge tone-warning">not applied yet</span><?php endif; ?>
            <?php $bl = json_decode((string)($dep['blockers'] ?? ''), true) ?: []; if ($bl): ?><div class="text-muted mt-1"><?= $h(mb_strimwidth((string)$bl[0], 0, 220, '…')) ?></div><?php endif; ?>
          <?php else: ?><span class="text-muted">none</span><?php endif; ?></dd>
        </dl>
        <div class="table-responsive" role="region" aria-label="Remote-access clients" tabindex="0">
          <table class="table mb-2">
            <thead><tr><th scope="col">Client</th><th scope="col">Owner</th><th scope="col">Address</th><th scope="col">Status</th><th scope="col">Last handshake</th>
              <th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
            <?php if (!$clients): ?><tr><td colspan="6" class="text-muted">No clients yet.</td></tr><?php endif; ?>
            <?php foreach ($clients as $c): $active = $c['status'] === 'active'; ?>
              <tr class="<?= $active ? '' : 'text-muted' ?>">
                <td class="fw-medium"><?= $h($c['name']) ?><?= (int)$c['key_version'] > 1 ? ' <span class="small text-muted">keys v' . (int)$c['key_version'] . '</span>' : '' ?></td>
                <td class="small"><?= $h($c['owner'] ?? '') ?></td>
                <td class="small font-monospace"><?= $h($c['tunnel_ip']) ?></td>
                <td><?= $active ? '<span class="status-badge tone-success">Active</span>' : '<span class="status-badge tone-neutral">Revoked</span>' ?></td>
                <td class="small"><?= $active && !empty($hs[$c['public_key']]) ? $h($hs[$c['public_key']]) : '<span class="text-muted">-</span>' ?></td>
                <td class="text-end text-nowrap"><?php if ($active && $can): ?>
                  <form method="post" action="/vpn_remote_access.php" class="d-inline" data-confirm="Issue new keys for <?= $h($c['name']) ?>? The current configuration stops working once the change is applied.">
                    <?= $hidden ?><input type="hidden" name="action" value="rotate_client"><input type="hidden" name="client_id" value="<?= (int)$c['id'] ?>">
                    <button class="icon-button" title="New keys" aria-label="New keys for <?= $h($c['name']) ?>"><i class="fas fa-rotate" aria-hidden="true"></i></button></form>
                  <form method="post" action="/vpn_remote_access.php" class="d-inline" data-confirm="Revoke <?= $h($c['name']) ?>? It loses access once the change is applied." data-confirm-danger>
                    <?= $hidden ?><input type="hidden" name="action" value="revoke_client"><input type="hidden" name="client_id" value="<?= (int)$c['id'] ?>">
                    <button class="icon-button" title="Revoke" aria-label="Revoke <?= $h($c['name']) ?>"><i class="fas fa-ban" aria-hidden="true"></i></button></form>
                <?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <?php if ($can): ?>
        <form method="post" action="/vpn_remote_access.php" class="row g-2 align-items-end mb-3 content-narrow">
          <?= $hidden ?><input type="hidden" name="action" value="add_client">
          <div class="col-md-5"><label class="form-label" for="ra-cname">New client</label>
            <input class="form-control" id="ra-cname" name="name" maxlength="64" required placeholder="e.g. Alice laptop"></div>
          <div class="col-md-4"><label class="form-label" for="ra-cowner">Belongs to</label>
            <input class="form-control" id="ra-cowner" name="owner" maxlength="128" placeholder="optional"></div>
          <div class="col-md-auto"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i>Add client</button></div>
        </form>
        <form method="post" action="/vpn_remote_access.php" class="mt-3" data-confirm="Remove remote access from <?= $h($fw['hostname']) ?>? The instance, every client and both rules are deleted once the change is applied." data-confirm-danger>
          <?= $hidden ?><input type="hidden" name="action" value="remove">
          <button class="btn btn-sm btn-outline-danger"><i class="fas fa-trash" aria-hidden="true"></i>Remove remote access</button>
        </form>
        <?php endif; ?>
        <p class="small text-muted mt-2 mb-0">Changes are applied through the policy pipeline (approve, then apply, with backup and automatic rollback).
          Connecting two sites comes next in the VPN Manager.</p>
        </section>
        <?php
    }
}
