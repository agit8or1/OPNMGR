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
        require_once __DIR__ . '/alerts.php';
        $counts = ['total' => 0, 'up' => 0, 'attention' => 0, 'unmonitored' => 0];
        foreach ($eps as &$ep) {
            $st = vpn_endpoint_state($ep, ['telemetry_at' => $device['telemetry_at'] ?? null]);
            $ep['state'] = $st;
            $counts['total']++;
            $counts['up'] += $st['state'] === 'up' ? 1 : 0;
            if (in_array($st['state'], ['down', 'degraded', 'stale'], true)) {
                // Only monitored tunnels need attention (3.101.4): a client that is offline is normal.
                $rt = $ep['runtime'] ?? null;
                $mon = $rt ? vpn_alert_state((int)$fw['id'], $rt['vpn_type'] . '/' . $rt['name'])['enabled'] : ($ep['role'] ?? '') === 'site_to_site';
                $counts[$mon ? 'attention' : 'unmonitored']++;
            }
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
        require_once __DIR__ . '/alerts.php';
        $canAlert = function_exists('can') && can('alert.manage');
        ?>
        <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
          <h2 class="section-title h3 mb-0">VPN</h2>
          <?php if (!$d['error']): ?>
            <span class="status-badge tone-neutral"><?= (int)$d['counts']['total'] ?> tunnel<?= $d['counts']['total'] === 1 ? '' : 's' ?></span>
            <?php if ($d['counts']['up']): ?><span class="status-badge tone-success"><?= (int)$d['counts']['up'] ?> up</span><?php endif; ?>
            <?php if ($d['counts']['attention']): ?><span class="status-badge tone-danger"><?= (int)$d['counts']['attention'] ?> need attention</span><?php endif; ?>
            <?php if (!empty($d['counts']['unmonitored'])): ?><span class="status-badge tone-neutral" title="Down, but their alert is off (clients by default)"><?= (int)$d['counts']['unmonitored'] ?> down, not monitored</span><?php endif; ?>
          <?php endif; ?>
          <div class="ms-auto d-flex gap-2">
            <?php if (function_exists('can') && can('vpn.diagnose')): ?><a class="btn btn-sm btn-secondary" href="/vpn_diagnostics.php?firewall=<?= $id ?>"><i class="fas fa-stethoscope" aria-hidden="true"></i>Diagnostics</a><?php endif; ?>
            <a class="btn btn-sm btn-secondary" href="/vpn_topology.php"><i class="fas fa-diagram-project" aria-hidden="true"></i>Topology</a>
            <?php if (!function_exists('can') || can('vpn.view')): ?><a class="btn btn-sm btn-secondary" href="/vpn_routes.php?firewall=<?= (int)$id ?>"><i class="fas fa-route" aria-hidden="true"></i>Routes</a><?php endif; ?>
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
              <th scope="col">Networks</th><th scope="col">Last handshake</th><th scope="col" class="num text-end">Received / sent</th>
              <th scope="col" title="Raise an incident when this tunnel goes down">Alert if down</th></tr></thead>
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
                <td class="small text-nowrap"><?php if ($rt):
                    $akey = $rt['vpn_type'] . '/' . $rt['name'];
                    $as = vpn_alert_state($id, $akey);
                    $why = ['tunnel' => 'set for this tunnel', 'firewall' => 'firewall setting', 'role' => 'default for ' . str_replace('_', ' ', $as['role']),
                            'global' => 'global setting', 'none' => 'default'][$as['source']] ?? '';
                    if ($canAlert): ?>
                  <div class="form-check form-switch mb-0 vpn-alert" data-key="<?= $h($akey) ?>">
                    <input class="form-check-input" type="checkbox" role="switch" id="va-<?= $h(md5($akey)) ?>" <?= $as['enabled'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="va-<?= $h(md5($akey)) ?>"><span class="visually-hidden">Alert when <?= $h($ep['name'] ?? $akey) ?> is down</span><span class="va-why text-muted"><?= $h($why) ?></span></label>
                    <button type="button" class="btn btn-link btn-sm p-0 ms-1 va-reset<?= $as['source'] === 'tunnel' ? '' : ' d-none' ?>">use default</button>
                  </div>
                  <?php else: ?><?= $as['enabled'] ? 'On' : 'Off' ?> <span class="text-muted">(<?= $h($why) ?>)</span><?php endif; ?>
                <?php else: ?><span class="text-muted">-</span><?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <?php if ($canAlert): ?>
        <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
        (function () {
          var csrf = <?= json_encode(function_exists('csrf_token') ? csrf_token() : '') ?>;
          function send(box, choice) {
            var body = new URLSearchParams({ csrf: csrf, firewall_id: '<?= $id ?>', key: box.dataset.key, choice: choice });
            fetch('/vpn_alert.php', { method: 'POST', body: body, credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (j) {
              if (!j.ok) { box.querySelector('.va-why').textContent = j.error || 'Not saved'; box.querySelector('input').checked = !box.querySelector('input').checked; return; }
              box.querySelector('input').checked = !!j.enabled;
              var why = { tunnel: 'set for this tunnel', firewall: 'firewall setting', role: 'default for ' + String(j.role).replace('_', ' '), global: 'global setting', none: 'default' };
              box.querySelector('.va-why').textContent = why[j.source] || '';
              box.querySelector('.va-reset').classList.toggle('d-none', j.source !== 'tunnel');
            });
          }
          document.querySelectorAll('.vpn-alert').forEach(function (box) {
            box.querySelector('input').addEventListener('change', function (e) { send(box, e.target.checked ? 'on' : 'off'); });
            box.querySelector('.va-reset').addEventListener('click', function () { send(box, 'default'); });
          });
        })();
        </script>
        <?php endif; ?>
        <p class="small text-muted mt-2 mb-0">From the latest configuration backup<?= !empty($d['device']['config_time']) ? ' (' . $h($d['device']['config_time']) . ')' : '' ?> and the agent's telemetry<?= !empty($d['device']['telemetry_at']) ? ' (' . $h($d['device']['telemetry_at']) . ')' : '' ?>. No secrets are read or shown.</p>
        <?php endif; ?>
        <?php vpn_hand_made_panel($fw); ?>
        <?php require_once __DIR__ . '/hand_made_other_panel.php'; vpn_hand_made_other_panel($fw); ?>
        <?php vpn_remote_access_panel($fw); ?>
        <?php require_once __DIR__ . '/openvpn_panel.php'; vpn_openvpn_panel($fw); ?>
        <?php require_once __DIR__ . '/ipsec_ra_panel.php'; vpn_ipsec_ra_panel($fw); ?>
        <?php vpn_site_to_site_panel($fw); ?>
        <?php require_once __DIR__ . '/ipsec_panel.php'; vpn_ipsec_panel($fw); ?>
        <?php require_once __DIR__ . '/openvpn_s2s_panel.php'; vpn_ovpns2s_panel($fw); ?>
        <?php
    }

    /** WireGuard peers set up by hand on the firewall, with an Edit action (VPN Manager). */
    function vpn_hand_made_panel(array $fw): void
    {
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return;
        }
        require_once __DIR__ . '/hand_made.php';
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $list = vpn_hm_peers($fw);
        if (!$list['ok'] || !$list['peers']) {
            return;
        }
        $can = function_exists('can') && can('vpn.configure');
        $dep = vpn_hm_last_deployment($fw);
        ?>
        <section class="mt-4" aria-labelledby="hm-title">
          <h3 class="section-title" id="hm-title">WireGuard peers set up on the firewall</h3>
          <p class="small text-muted">Made by hand on the firewall, not by OPNManager. Their allowed IPs, endpoint, keepalive, name and state can be edited here;
            keys are never changed.<?php if ($dep): ?> Last edit: <a href="/policy_deploy.php?id=<?= (int)$dep['id'] ?>">deployment #<?= (int)$dep['id'] ?></a>
            (<?= $h(str_replace('_', ' ', (string)$dep['status'])) ?>).<?php endif; ?></p>
          <?php if ($can): ?><p class="small"><a class="btn btn-sm btn-secondary" href="/vpn_clients.php?firewall_id=<?= $id ?>" id="hm-add-client"><i class="fas fa-user-plus" aria-hidden="true"></i>Add a client</a>
            <span class="text-muted ms-1">to one of these WireGuard instances, with new keys and its configuration shown once.</span></p><?php endif; ?>
          <div class="table-responsive" role="region" aria-label="WireGuard peers set up on the firewall" tabindex="0">
            <table class="table mb-0">
              <thead><tr><th scope="col">Peer</th><th scope="col">Instance</th><th scope="col">Allowed IPs</th><th scope="col">Endpoint</th>
                <th scope="col">Keepalive</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
              <tbody>
              <?php foreach ($list['peers'] as $p): ?>
                <tr class="<?= $p['enabled'] ? '' : 'text-muted' ?>">
                  <td class="fw-medium"><?= $h($p['name']) ?><?= $p['enabled'] ? '' : ' <span class="status-badge tone-neutral">Disabled</span>' ?></td>
                  <td class="small"><?= $p['instances'] ? $h(implode(', ', $p['instances'])) : '<span class="text-muted">-</span>' ?></td>
                  <td class="small font-monospace"><?= $h(implode(', ', $p['tunneladdress'])) ?></td>
                  <td class="small font-monospace"><?= $p['serveraddress'] !== '' ? $h($p['serveraddress'] . ($p['serverport'] !== '' ? ':' . $p['serverport'] : '')) : '<span class="text-muted">-</span>' ?></td>
                  <td class="small"><?= $p['keepalive'] !== '' ? $h($p['keepalive']) . ' s' : '<span class="text-muted">off</span>' ?></td>
                  <td class="text-end"><?php if ($can): ?><a class="btn btn-sm btn-secondary" href="/vpn_hand_made.php?firewall_id=<?= $id ?>&amp;uuid=<?= $h(rawurlencode($p['uuid'])) ?>"
                    aria-label="Edit <?= $h($p['name']) ?>"><i class="fas fa-pen" aria-hidden="true"></i>Edit</a><?php endif; ?></td>
                </tr>
              <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        </section>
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
            <?php if (in_array($dep['target_status'], ['planned', 'blocked', 'stale'], true)): ?><span class="status-badge tone-warning status-pulse">not applied yet</span><?php endif; ?>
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
        <p class="small text-muted mt-2 mb-0">Changes are applied through the policy pipeline (approve, then apply, with backup and automatic rollback).</p>
        </section>
        <?php
    }

    /** WireGuard site-to-site links of this firewall (VPN Manager, 3.96.0). */
    function vpn_site_to_site_panel(array $fw): void
    {
        require_once __DIR__ . '/site_to_site.php';
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $can = function_exists('can') && can('vpn.configure');
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        echo '<section class="mt-4" aria-labelledby="s2s-title"><h3 class="section-title" id="s2s-title">Site-to-site links (WireGuard)</h3>';
        if (platform_adapter($fw)->family() !== 'opnsense') {
            echo '<div class="empty-state">Site-to-site links are available between verified OPNsense firewalls.</div></section>';
            return;
        }
        try {
            $links = vpn_s2s_links_for($id);
        } catch (Throwable $e) {
            echo '<div class="error-state" role="alert">Site-to-site links need the 3.96.0 database migration (scripts/migrate.php).</div></section>';
            return;
        }
        $hs = [];
        try {
            $q = db()->prepare("SELECT peer, latest_handshake FROM firewall_vpn_tunnels WHERE firewall_id = ? AND vpn_type = 'wireguard'");
            $q->execute([$id]);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $hs[(string)$r['peer']] = $r['latest_handshake']; }
        } catch (Throwable $e) {}
        if ($links): ?>
        <div class="table-responsive" role="region" aria-label="Site-to-site links" tabindex="0">
          <table class="table mb-3">
            <thead><tr><th scope="col">Link</th><th scope="col">Other site</th><th scope="col">Networks here</th><th scope="col">Networks there</th>
              <th scope="col">Last change</th><th scope="col">Last handshake</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
            <?php foreach ($links as $l):
                $me = (int)$l['a_firewall_id'] === $id ? 'a' : 'b';
                $them = $me === 'a' ? 'b' : 'a';
                $dep = vpn_s2s_last_deployment($l);
                $states = $dep ? array_unique(array_column($dep['targets'], 'status')) : [];
            ?>
              <tr>
                <td class="fw-medium"><?= $h($l['name']) ?><div class="small text-muted font-monospace"><?= $h($l['tunnel_cidr']) ?></div></td>
                <td><a href="/firewall_details.php?id=<?= (int)$l["{$them}_firewall_id"] ?>#vpn"><?= $h($l["{$them}_hostname"]) ?></a>
                  <div class="small text-muted font-monospace"><?= $h($l["{$them}_endpoint"]) ?>:<?= (int)$l["{$them}_port"] ?></div></td>
                <td class="small font-monospace"><?= $h(implode(', ', json_decode((string)$l["{$me}_networks"], true) ?: [])) ?></td>
                <td class="small font-monospace"><?= $h(implode(', ', json_decode((string)$l["{$them}_networks"], true) ?: [])) ?></td>
                <td class="small"><?php if ($dep): ?><a href="/policy_deploy.php?id=<?= (int)$dep['id'] ?>">#<?= (int)$dep['id'] ?></a>
                  <?= $h(implode(', ', array_map(fn($s) => str_replace('_', ' ', (string)$s), $states))) ?><?php endif; ?></td>
                <td class="small"><?= !empty($hs[$l["{$them}_public_key"]]) ? $h($hs[$l["{$them}_public_key"]]) : '<span class="text-muted">-</span>' ?></td>
                <td class="text-end"><?php if ($can): ?>
                  <form method="post" action="/vpn_site_to_site.php" data-confirm="Remove the link <?= $h($l['name']) ?> from both firewalls? Traffic between the sites stops once applied." data-confirm-danger>
                    <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $id ?>">
                    <input type="hidden" name="action" value="remove"><input type="hidden" name="link_id" value="<?= (int)$l['id'] ?>">
                    <button class="icon-button" title="Remove link" aria-label="Remove link <?= $h($l['name']) ?>"><i class="fas fa-link-slash" aria-hidden="true"></i></button></form>
                <?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <?php else: ?>
        <p class="small text-muted">Connect this site's network with another managed site over an encrypted WireGuard tunnel. Both firewalls are
          changed together and rolled back together if the tunnel does not come up.</p>
        <?php endif;
        if (!$can) {
            echo '</section>';
            return;
        }
        // Step 1: choose the other firewall. Step 2 (?s2s_peer=): settings suggested from both backups.
        $linked = [];
        foreach ($links as $l) { $linked[(int)$l['a_firewall_id']] = true; $linked[(int)$l['b_firewall_id']] = true; }
        [$sw, $sp] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                             WHERE f.platform_family = 'opnsense' AND f.platform_verified_at IS NOT NULL AND f.id <> ? AND {$sw} ORDER BY c.name, f.hostname");
        $q->execute(array_merge([$id], $sp));
        $candidates = array_values(array_filter($q->fetchAll(PDO::FETCH_ASSOC), fn($c) => !isset($linked[(int)$c['id']])));
        $peerId = (int)($_GET['s2s_peer'] ?? 0);
        $peer = null;
        foreach ($candidates as $c) { if ((int)$c['id'] === $peerId) { $peer = platform_firewall($peerId); } }
        if (!$candidates) {
            echo '<p class="small text-muted mb-0">No other verified OPNsense firewall in your scope to connect to.</p></section>';
            return;
        }
        if (!$peer): ?>
        <form method="get" action="/firewall_details.php" class="row g-2 align-items-end content-narrow">
          <input type="hidden" name="id" value="<?= $id ?>">
          <div class="col-md-7"><label class="form-label" for="s2s-peer">Connect to another location</label>
            <select class="form-select" id="s2s-peer" name="s2s_peer" required><option value="">Choose a firewall</option>
              <?php foreach ($candidates as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h(($c['customer_name'] ? $c['customer_name'] . ' / ' : '') . $c['hostname']) ?></option><?php endforeach; ?>
            </select></div>
          <div class="col-md-auto"><button class="btn btn-secondary">Next</button></div>
        </form>
        <?php else:
            $sg = vpn_s2s_suggest($fw, $peer);
            foreach ($sg['notes'] as $n) { echo '<div class="alert alert-info small">' . $h($n) . '</div>'; }
        ?>
        <form method="post" action="/vpn_site_to_site.php" class="card card-body vstack gap-3" id="s2s-form" aria-label="Connect two locations">
          <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $id ?>">
          <input type="hidden" name="action" value="create"><input type="hidden" name="peer_id" value="<?= (int)$peer['id'] ?>">
          <div class="row g-3">
            <div class="col-md-6"><label class="form-label" for="s2s-name">Link name</label><input class="form-control" id="s2s-name" name="name" value="<?= $h($sg['name']) ?>" maxlength="64" required></div>
            <div class="col-md-6"><label class="form-label" for="s2s-cidr">Transfer network (/30)</label><input class="form-control" id="s2s-cidr" name="tunnel_cidr" value="<?= $h($sg['tunnel_cidr']) ?>" required>
              <div class="form-text">Overlaps nothing on either firewall.</div></div>
          </div>
          <div class="row g-3">
            <?php foreach (['a' => $fw, 'b' => $peer] as $s => $f): ?>
            <fieldset class="col-md-6"><legend class="fs-6 fw-semibold"><?= $s === 'a' ? 'This site' : 'Other site' ?>: <?= $h($f['hostname']) ?></legend>
              <label class="form-label" for="s2s-<?= $s ?>-ep">Public address (WAN)</label>
              <input class="form-control mb-2" id="s2s-<?= $s ?>-ep" name="<?= $s ?>_endpoint" value="<?= $h($sg["{$s}_endpoint"]) ?>" required>
              <div class="row g-2 mb-2"><div class="col-6"><label class="form-label" for="s2s-<?= $s ?>-port">UDP port</label>
                <input class="form-control" id="s2s-<?= $s ?>-port" name="<?= $s ?>_port" type="number" min="1024" max="65535" value="<?= (int)$sg["{$s}_port"] ?>" required></div>
                <div class="col-6"><label class="form-label" for="s2s-<?= $s ?>-wan">WAN interface</label>
                <input class="form-control" id="s2s-<?= $s ?>-wan" name="<?= $s ?>_wan_interface" value="wan" required></div></div>
              <label class="form-label" for="s2s-<?= $s ?>-nets">Networks the other site reaches</label>
              <input class="form-control" id="s2s-<?= $s ?>-nets" name="<?= $s ?>_networks" value="<?= $h(implode(', ', $sg["{$s}_networks"])) ?>" required>
            </fieldset>
            <?php endforeach; ?>
          </div>
          <div class="d-flex gap-2 align-items-center"><button class="btn btn-primary"><i class="fas fa-link" aria-hidden="true"></i>Plan the link</button>
            <a class="btn btn-secondary" href="/firewall_details.php?id=<?= $id ?>#vpn">Cancel</a>
            <span class="small text-muted">Plans both firewalls together; nothing is sent until it is approved.</span></div>
        </form>
        <?php endif; ?>
        </section>
        <?php
    }
}
