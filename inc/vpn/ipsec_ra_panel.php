<?php
/**
 * IPsec remote access (road warrior) on a firewall's VPN tab, beside the OpenVPN panel. Actions post to
 * vpn_ipsec_ra.php; nothing here writes to the firewall. The CA certificate is public and offered for download here;
 * passwords are never shown here (only once, when a user is added).
 */

require_once __DIR__ . '/ipsec_remote_access.php';

if (!function_exists('vpn_ipsec_ra_panel')) {
    function vpn_ipsec_ra_panel(array $fw): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $can = function_exists('can') && can('vpn.configure');
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        $hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="firewall_id" value="' . $id . '">';
        echo '<section class="mt-4" aria-labelledby="ipsecra-title"><h3 class="section-title" id="ipsecra-title">Remote access (IPsec IKEv2)</h3>';
        if (platform_adapter($fw)->family() !== 'opnsense') {
            echo '<div class="empty-state">IPsec remote access is available on verified OPNsense firewalls.</div></section>';
            return;
        }
        try {
            $srv = vpn_ipsec_ra_server($id);
        } catch (Throwable $e) {
            echo '<div class="error-state" role="alert">IPsec remote access needs the 0059 database migration (scripts/migrate.php).</div></section>';
            return;
        }
        if (!$srv) {
            echo '<p class="text-muted small">For people who connect with the VPN client built into Windows, macOS, iOS or Android: IKEv2, the firewall '
               . 'proves itself with a certificate and each person signs in with a user name and password. OPNsense keeps the passwords in its '
               . 'configuration; every change is planned against the latest backup and applied only after approval.</p>';
            if (!$can) {
                echo '<p class="small mb-0">Ask an administrator or technician to set it up.</p></section>';
                return;
            }
            $sg = vpn_ipsec_ra_suggest($fw);
            foreach ($sg['notes'] as $n) { echo '<div class="alert alert-info small">' . $h($n) . '</div>'; }
            ?>
            <details class="card card-body content-narrow"><summary class="fw-medium">Set up IPsec remote access</summary>
            <form method="post" action="/vpn_ipsec_ra.php" class="vstack gap-3 mt-3" id="ipsecra-new">
              <?= $hidden ?><input type="hidden" name="action" value="create">
              <div class="row g-3">
                <div class="col-md-6"><label class="form-label" for="ira-name">Name</label>
                  <input class="form-control" id="ira-name" name="name" value="<?= $h($sg['name']) ?>" maxlength="64" required></div>
                <div class="col-md-6"><label class="form-label" for="ira-host">Server address</label>
                  <input class="form-control" id="ira-host" name="endpoint_host" value="<?= $h($sg['endpoint_host']) ?>" required placeholder="vpn.example.com">
                  <div class="form-text">What clients type in. It becomes the server's identity and certificate name, so prefer a DNS name.</div></div>
                <div class="col-md-4"><label class="form-label" for="ira-pool">Client address pool</label>
                  <input class="form-control" id="ira-pool" name="pool_cidr" value="<?= $h($sg['pool_cidr']) ?>" required></div>
                <div class="col-md-4"><label class="form-label" for="ira-dns">DNS servers for clients</label>
                  <input class="form-control" id="ira-dns" name="peer_dns" value="<?= $h($sg['peer_dns']) ?>" placeholder="optional"></div>
                <div class="col-md-4"><label class="form-label" for="ira-wan">WAN interface</label>
                  <input class="form-control" id="ira-wan" name="wan_interface" value="<?= $h($sg['wan_interface']) ?>" required></div>
                <div class="col-12"><fieldset><legend class="form-label fs-6">What clients reach</legend>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ira-split" value="split" checked>
                    <label class="form-check-label" for="ira-split">Only these networks (split tunnel)</label></div>
                  <div class="form-check"><input class="form-check-input" type="radio" name="access_mode" id="ira-full" value="full">
                    <label class="form-check-label" for="ira-full">Everything, including the internet (full tunnel; needs an outbound NAT rule for the pool)</label></div></fieldset>
                  <label class="form-label mt-2" for="ira-nets">Networks (split tunnel)</label>
                  <input class="form-control" id="ira-nets" name="local_networks" value="<?= $h(implode(', ', $sg['local_networks'])) ?>"></div>
                <div class="col-md-6"><label class="form-label" for="ira-prop">Encryption</label><select class="form-select" id="ira-prop" name="proposal">
                  <?php foreach (VPN_IPSEC_PROPOSALS as $k => $p): ?><option value="<?= $h($k) ?>"<?= $k === $sg['proposal'] ? ' selected' : '' ?>><?= $h($p['label']) ?></option><?php endforeach; ?></select>
                  <div class="form-text">Compatible works with the clients built into Windows, macOS and iOS; Modern needs a client that offers it (strongSwan).</div></div>
              </div>
              <div><button class="btn btn-primary"><i class="fas fa-shield-halved" aria-hidden="true"></i>Plan IPsec remote access</button>
                <span class="small text-muted ms-2">Creates a plan to review; nothing is sent to the firewall yet.</span></div>
            </form></details>
            <?php
            echo '</section>';
            return;
        }

        $dep = vpn_ipsec_ra_last_deployment($srv);
        $users = vpn_ipsec_ra_users((int)$srv['id']);
        $nets = json_decode((string)$srv['local_networks'], true) ?: [];
        ?>
        <dl class="row small mb-2 content-narrow">
          <dt class="col-sm-3">Connection</dt><dd class="col-sm-9"><?= $h($srv['name']) ?> · IKEv2, certificate + user name and password (EAP-MSCHAPv2)</dd>
          <dt class="col-sm-3">Server address</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['endpoint_host']) ?></dd>
          <dt class="col-sm-3">Address pool</dt><dd class="col-sm-9 font-monospace"><?= $h($srv['pool_cidr']) ?><?= $srv['peer_dns'] ? ' · DNS ' . $h($srv['peer_dns']) : '' ?></dd>
          <dt class="col-sm-3">Clients reach</dt><dd class="col-sm-9"><?= $srv['access_mode'] === 'full' ? 'Everything (full tunnel)' : $h(implode(', ', $nets)) ?></dd>
          <dt class="col-sm-3">Last change</dt><dd class="col-sm-9"><?php if ($dep): ?>
            <a href="/policy_deploy.php?id=<?= (int)$dep['id'] ?>">Deployment #<?= (int)$dep['id'] ?></a>: <?= $h(str_replace('_', ' ', (string)($dep['target_status'] ?: $dep['status']))) ?>
            <?php if (in_array($dep['target_status'], ['planned', 'blocked', 'stale'], true)): ?><span class="status-badge tone-warning status-pulse">not applied yet</span><?php endif; ?>
          <?php else: ?><span class="text-muted">none</span><?php endif; ?></dd>
        </dl>
        <details class="mb-2 content-narrow"><summary class="small">CA certificate for client devices</summary>
          <p class="small text-muted mt-2 mb-1">Install it as a trusted root on each device (it signed the firewall's certificate). It contains no secret.</p>
          <textarea class="form-control font-monospace small" id="ipsecra-ca" rows="4" readonly spellcheck="false" aria-label="CA certificate"><?= $h($srv['ca_cert']) ?></textarea>
          <button type="button" class="btn btn-sm btn-secondary mt-2" id="ipsecra-ca-dl"><i class="fas fa-download" aria-hidden="true"></i>Download CA certificate</button>
        </details>
        <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
        document.getElementById('ipsecra-ca-dl').addEventListener('click', function () {
          var a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([document.getElementById('ipsecra-ca').value], { type: 'application/x-x509-ca-cert' }));
          a.download = 'opnmanager-ipsec-ca.crt';
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
        });
        </script>
        <div class="table-responsive" role="region" aria-label="IPsec remote access users" tabindex="0">
          <table class="table mb-2">
            <thead><tr><th scope="col">User name</th><th scope="col">Belongs to</th><th scope="col">Added</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
            <?php if (!$users): ?><tr><td colspan="4" class="text-muted">No users yet.</td></tr><?php endif; ?>
            <?php foreach ($users as $u): ?>
              <tr><td class="fw-medium font-monospace"><?= $h($u['username']) ?></td><td class="small"><?= $h($u['owner'] ?? '') ?></td>
                <td class="small"><?= $h(substr((string)$u['created_at'], 0, 10)) ?></td>
                <td class="text-end"><?php if ($can): ?>
                  <form method="post" action="/vpn_ipsec_ra.php" class="d-inline" data-confirm="Remove <?= $h($u['username']) ?>? They lose access once the change is applied." data-confirm-danger>
                    <?= $hidden ?><input type="hidden" name="action" value="remove_user"><input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                    <button class="icon-button" title="Remove user" aria-label="Remove <?= $h($u['username']) ?>"><i class="fas fa-user-minus" aria-hidden="true"></i></button></form>
                <?php endif; ?></td></tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <?php if ($can): ?>
        <form method="post" action="/vpn_ipsec_ra.php" class="row g-2 align-items-end mb-3 content-narrow">
          <?= $hidden ?><input type="hidden" name="action" value="add_user">
          <div class="col-md-4"><label class="form-label" for="ira-user">New user name</label>
            <input class="form-control" id="ira-user" name="username" maxlength="64" required pattern="[A-Za-z0-9][A-Za-z0-9._@\-]{0,63}" placeholder="e.g. alice"></div>
          <div class="col-md-4"><label class="form-label" for="ira-owner">Belongs to</label>
            <input class="form-control" id="ira-owner" name="owner" maxlength="128" placeholder="optional"></div>
          <div class="col-md-auto"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i>Add user</button></div>
          <div class="col-12 form-text">A strong password is generated and shown once.</div>
        </form>
        <form method="post" action="/vpn_ipsec_ra.php" data-confirm="Remove IPsec remote access from <?= $h($fw['hostname']) ?>? The connection, its certificates, every user and the rules are deleted once the change is applied." data-confirm-danger>
          <?= $hidden ?><input type="hidden" name="action" value="remove">
          <button class="btn btn-sm btn-outline-danger"><i class="fas fa-trash" aria-hidden="true"></i>Remove IPsec remote access</button>
        </form>
        <?php endif; ?>
        </section>
        <?php
    }
}
