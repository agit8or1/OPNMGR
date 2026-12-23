<?php
/**
 * OpenVPN remote access on a firewall's VPN tab (VPN Manager, 3.101.0), beside the WireGuard panel. Actions post to
 * vpn_openvpn.php; nothing here writes to the firewall.
 */

require_once __DIR__ . '/openvpn_remote_access.php';

if (!function_exists('vpn_openvpn_panel')) {
    function vpn_openvpn_panel(array $fw): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $can = function_exists('can') && can('vpn.configure');
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        $hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="firewall_id" value="' . $id . '">';
        echo '<section class="mt-4" aria-labelledby="ovpn-title"><div class="d-flex align-items-center gap-2 mb-2">'
           . '<h3 class="section-title mb-0" id="ovpn-title">Remote access (OpenVPN)</h3></div>';
        $family = platform_adapter($fw)->family();
        if ($family !== 'opnsense') {
            echo '<div class="empty-state">' . ($family === 'pfsense'
                ? 'OpenVPN remote access is available on OPNsense firewalls; pfSense is not supported yet.'
                : 'The platform of this firewall is not verified yet. OpenVPN remote access needs a verified OPNsense firewall.') . '</div></section>';
            return;
        }
        try {
            $srv = vpn_ovpn_server($id);
        } catch (Throwable $e) {
            echo '<div class="error-state" role="alert">OpenVPN remote access needs the 3.101.0 database migration (scripts/migrate.php).</div></section>';
            return;
        }
        if (!$srv) {
            echo '<p class="text-muted small">For people whose devices or policies need OpenVPN, or who should also sign in with a user name, '
               . 'password and one-time code. OPNManager creates the certificate authority, the server, the firewall rules and each '
               . 'person\'s profile; every change is planned against the latest backup and applied only after approval.</p>';
            if (!$can) {
                echo '<p class="small mb-0">Ask an administrator or technician to set it up.</p></section>';
                return;
            }
            $sg = vpn_ovpn_suggest($fw);
            $auth = vpn_ovpn_auth_servers($fw);
            foreach ($sg['notes'] as $n) { echo '<div class="alert alert-info small">' . $h($n) . '</div>'; }
            ?>
            <details class="card card-body content-narrow"><summary class="fw-medium">Set up OpenVPN remote access</summary>
            <form method="post" action="/vpn_openvpn.php" class="vstack gap-3 mt-3">
              <?= $hidden ?><input type="hidden" name="action" value="create">
              <div class="row g-3">
                <div class="col-md-6"><label class="form-label" for="ov-name">Name</label>
                  <input class="form-control" id="ov-name" name="name" value="<?= $h($sg['name']) ?>" maxlength="64" required></div>
                <div class="col-md-6"><label class="form-label" for="ov-endpoint">Clients connect to</label>
                  <input class="form-control" id="ov-endpoint" name="endpoint_host" value="<?= $h($sg['endpoint_host']) ?>" required></div>
                <div class="col-md-3"><label class="form-label" for="ov-proto">Protocol</label>
                  <select class="form-select" id="ov-proto" name="protocol"><option value="udp">UDP (faster)</option><option value="tcp">TCP (passes strict networks)</option></select></div>
                <div class="col-md-3"><label class="form-label" for="ov-port">Port</label>
                  <input class="form-control" id="ov-port" name="listen_port" type="number" min="1" max="65535" value="<?= (int)$sg['listen_port'] ?>" required></div>
                <div class="col-md-3"><label class="form-label" for="ov-cidr">Client address pool</label>
                  <input class="form-control" id="ov-cidr" name="tunnel_cidr" value="<?= $h($sg['tunnel_cidr']) ?>" required></div>
                <div class="col-md-3"><label class="form-label" for="ov-wan">WAN interface</label>
                  <input class="form-control" id="ov-wan" name="wan_interface" value="<?= $h($sg['wan_interface']) ?>" required></div>
                <div class="col-12"><fieldset><legend class="form-label fs-6">What clients reach</legend>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ov-split" value="split" checked>
                    <label class="form-check-label" for="ov-split">Only these networks (split tunnel)</label></div>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ov-full" value="full">
                    <label class="form-check-label" for="ov-full">Everything, including the internet (full tunnel)</label></div></fieldset>
                  <label class="form-label mt-2" for="ov-nets">Networks (split tunnel)</label>
                  <input class="form-control" id="ov-nets" name="allowed_networks" value="<?= $h(implode(', ', $sg['allowed_networks'])) ?>"></div>
                <div class="col-md-6"><label class="form-label" for="ov-dns">DNS servers for clients</label>
                  <input class="form-control" id="ov-dns" name="peer_dns" value="<?= $h($sg['peer_dns']) ?>" placeholder="optional"></div>
                <div class="col-md-6"><label class="form-label" for="ov-domain">DNS domain</label>
                  <input class="form-control" id="ov-domain" name="dns_domain" value="<?= $h($sg['dns_domain']) ?>" placeholder="optional"></div>
                <div class="col-12"><fieldset><legend class="form-label fs-6">Also require a user name and password</legend>
                  <?php foreach ($auth as $i => $a): ?>
                  <div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="auth_servers[]" id="ov-auth-<?= $i ?>" value="<?= $h($a) ?>">
                    <label class="form-check-label" for="ov-auth-<?= $i ?>"><?= $h($a) ?></label></div>
                  <?php endforeach; ?>
                  <div class="form-text">Authentication servers configured on this firewall (LDAP, RADIUS, or one with a one-time password for MFA). Leave all
                    unticked for certificate only. The certificate is always required; this adds a second factor checked by the firewall.</div></fieldset></div>
              </div>
              <div><button class="btn btn-primary"><i class="fas fa-shield-halved" aria-hidden="true"></i>Plan OpenVPN remote access</button>
                <span class="small text-muted ms-2">Creates a plan to review; nothing is sent to the firewall yet.</span></div>
            </form></details>
            <?php
            echo '</section>';
            return;
        }

        $dep = vpn_ovpn_last_deployment($srv);
        $clients = vpn_ovpn_clients((int)$srv['id'], true);
        $nets = json_decode((string)$srv['allowed_networks'], true) ?: [];
        $tel = null;
        try {
            $q = db()->prepare("SELECT status, updated_at FROM firewall_vpn_tunnels WHERE firewall_id = ? AND vpn_type = 'openvpn' AND name = ?");
            $q->execute([$id, $srv['name']]);
            $tel = $q->fetch(PDO::FETCH_ASSOC) ?: null;
        } catch (Throwable $e) {}
        ?>
        <dl class="row small mb-2 content-narrow">
          <dt class="col-sm-3">Server</dt><dd class="col-sm-9"><?= $h($srv['name']) ?> · <?= strtoupper($h($srv['protocol'])) ?> <?= (int)$srv['listen_port'] ?> on <?= $h($srv['wan_interface']) ?>
            <?= $tel ? ' · <span class="status-badge tone-' . ($tel['status'] === 'up' ? 'success' : 'neutral') . '">' . $h($tel['status']) . '</span>' : '' ?></dd>
          <dt class="col-sm-3">Clients connect to</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['endpoint_host']) ?>:<?= (int)$srv['listen_port'] ?></dd>
          <dt class="col-sm-3">Address pool</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['tunnel_cidr']) ?></dd>
          <dt class="col-sm-3">Clients reach</dt><dd class="col-sm-9"><?= $srv['access_mode'] === 'full' ? 'Everything (full tunnel)' : $h(implode(', ', $nets)) ?></dd>
          <dt class="col-sm-3">Sign-in</dt><dd class="col-sm-9"><?= $srv['auth_servers'] ? 'Certificate, plus user name and password (' . $h($srv['auth_servers']) . ')' : 'Certificate only' ?></dd>
          <dt class="col-sm-3">Last change</dt><dd class="col-sm-9"><?php if ($dep): ?>
            <a href="/policy_deploy.php?id=<?= (int)$dep['id'] ?>">Deployment #<?= (int)$dep['id'] ?></a>: <?= $h(str_replace('_', ' ', (string)($dep['target_status'] ?: $dep['status']))) ?>
            <?php if (in_array($dep['target_status'], ['planned', 'blocked', 'stale'], true)): ?><span class="status-badge tone-warning status-pulse">not applied yet</span><?php endif; ?>
            <?php $bl = json_decode((string)($dep['blockers'] ?? ''), true) ?: []; if ($bl): ?><div class="text-muted mt-1"><?= $h(mb_strimwidth((string)$bl[0], 0, 220, '…')) ?></div><?php endif; ?>
          <?php else: ?><span class="text-muted">none</span><?php endif; ?></dd>
        </dl>
        <div class="table-responsive" role="region" aria-label="OpenVPN clients" tabindex="0">
          <table class="table mb-2">
            <thead><tr><th scope="col">Client</th><th scope="col">Owner</th><th scope="col">Certificate</th><th scope="col">Expires</th><th scope="col">Status</th>
              <th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
            <?php if (!$clients): ?><tr><td colspan="6" class="text-muted">No clients yet.</td></tr><?php endif; ?>
            <?php foreach ($clients as $c):
              $active = $c['status'] === 'active';
              $expired = $c['expires_at'] && strtotime((string)$c['expires_at']) < time(); ?>
              <tr class="<?= $active ? '' : 'text-muted' ?>">
                <td class="fw-medium"><?= $h($c['name']) ?></td>
                <td class="small"><?= $h($c['owner'] ?? '') ?></td>
                <td class="small font-monospace"><?= $h($c['common_name']) ?></td>
                <td class="small"><?= $c['expires_at'] ? $h(substr((string)$c['expires_at'], 0, 10)) : '<span class="text-muted">' . VPN_OVPN_CLIENT_DAYS . ' days</span>' ?></td>
                <td><?= !$active ? '<span class="status-badge tone-neutral">Revoked</span>' : ($expired ? '<span class="status-badge tone-warning">Expired</span>' : '<span class="status-badge tone-success">Active</span>') ?></td>
                <td class="text-end text-nowrap"><?php if ($active && $can): ?>
                  <form method="post" action="/vpn_openvpn.php" class="d-inline" data-confirm="Issue a new certificate for <?= $h($c['name']) ?>? The current profile stops working once the change is applied.">
                    <?= $hidden ?><input type="hidden" name="action" value="reissue_client"><input type="hidden" name="client_id" value="<?= (int)$c['id'] ?>">
                    <button class="icon-button" title="New certificate (lost device)" aria-label="New certificate for <?= $h($c['name']) ?>"><i class="fas fa-rotate" aria-hidden="true"></i></button></form>
                  <form method="post" action="/vpn_openvpn.php" class="d-inline" data-confirm="Revoke <?= $h($c['name']) ?>? It loses access once the change is applied." data-confirm-danger>
                    <?= $hidden ?><input type="hidden" name="action" value="revoke_client"><input type="hidden" name="client_id" value="<?= (int)$c['id'] ?>">
                    <button class="icon-button" title="Revoke" aria-label="Revoke <?= $h($c['name']) ?>"><i class="fas fa-ban" aria-hidden="true"></i></button></form>
                <?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <?php if ($can): ?>
        <form method="post" action="/vpn_openvpn.php" class="row g-2 align-items-end mb-3 content-narrow">
          <?= $hidden ?><input type="hidden" name="action" value="add_client">
          <div class="col-md-4"><label class="form-label" for="ov-cname">New client</label>
            <input class="form-control" id="ov-cname" name="name" maxlength="64" required placeholder="e.g. Alice laptop"></div>
          <div class="col-md-3"><label class="form-label" for="ov-cowner">Belongs to</label>
            <input class="form-control" id="ov-cowner" name="owner" maxlength="128" placeholder="optional"></div>
          <div class="col-md-3"><label class="form-label" for="ov-cexp">Expires</label>
            <input class="form-control" id="ov-cexp" name="expires" type="date" min="<?= date('Y-m-d') ?>"></div>
          <div class="col-md-auto"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i>Add client</button></div>
        </form>
        <form method="post" action="/vpn_openvpn.php" class="mt-3" data-confirm="Remove OpenVPN remote access from <?= $h($fw['hostname']) ?>? The server, its certificates, every client and both rules are deleted once the change is applied." data-confirm-danger>
          <?= $hidden ?><input type="hidden" name="action" value="remove">
          <button class="btn btn-sm btn-outline-danger"><i class="fas fa-trash" aria-hidden="true"></i>Remove OpenVPN remote access</button>
        </form>
        <?php endif; ?>
        <p class="small text-muted mt-2 mb-0">Revoked and reissued certificates are refused by the server once the change is applied; certificates also stop
          working on their expiry date.</p>
        </section>
        <?php
    }
}
