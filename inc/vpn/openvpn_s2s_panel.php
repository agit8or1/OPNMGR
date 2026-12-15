<?php
/**
 * OpenVPN site-to-site links on a firewall's VPN tab (VPN Manager). Step 1 chooses the other side (a managed firewall,
 * or a device outside OPNManager); step 2 (?ovpns2s_peer=ID|external) shows settings suggested from the backups. This
 * firewall is the server side of a link it creates. Actions post to vpn_openvpn_s2s.php.
 */

require_once __DIR__ . '/openvpn_site_to_site.php';

if (!function_exists('vpn_ovpns2s_panel')) {
    function vpn_ovpns2s_panel(array $fw): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $can = function_exists('can') && can('vpn.configure');
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        echo '<section class="mt-4" aria-labelledby="ovpns2s-title"><h3 class="section-title" id="ovpns2s-title">Site-to-site links (OpenVPN)</h3>';
        if (platform_adapter($fw)->family() !== 'opnsense') {
            echo '<div class="empty-state">OpenVPN links are available on verified OPNsense firewalls.</div></section>';
            return;
        }
        try {
            $links = vpn_ovpns2s_links_for($id);
        } catch (Throwable $e) {
            echo '<div class="error-state" role="alert">OpenVPN links need the database migration 0060 (scripts/migrate.php).</div></section>';
            return;
        }
        $tel = [];
        try {
            $q = db()->prepare("SELECT name, status FROM firewall_vpn_tunnels WHERE firewall_id = ? AND vpn_type = 'openvpn'");
            $q->execute([$id]);
            $tel = $q->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {}
        if ($links): ?>
        <div class="table-responsive" role="region" aria-label="OpenVPN links" tabindex="0"><table class="table mb-2">
          <thead><tr><th scope="col">Link</th><th scope="col">Other side</th><th scope="col">Networks here</th><th scope="col">Networks there</th>
            <th scope="col">Last change</th><th scope="col">Status</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
          <?php foreach ($links as $l):
            $me = (int)$l['a_firewall_id'] === $id ? 'a' : 'b';
            $them = $me === 'a' ? 'b' : 'a';
            $dep = vpn_ovpns2s_last_deployment($l);
            $up = array_filter($tel, fn($t) => stripos((string)$t['name'], (string)$l['name']) !== false); $up = $up ? reset($up)['status'] : null; ?>
            <tr><td class="fw-medium"><?= $h($l['name']) ?><div class="small text-muted">This firewall is the <?= $me === 'a' ? 'server' : 'client' ?> · UDP <?= (int)$l['listen_port'] ?> · <?= $h($l['tunnel_cidr']) ?></div></td>
              <td class="small"><?php if ($l['mode'] === 'external'): ?><?= $h($l['b_label']) ?><div class="text-muted">outside OPNManager (client)</div>
                <?php else: ?><a href="/firewall_details.php?id=<?= (int)$l["{$them}_firewall_id"] ?>#vpn"><?= $h($l["{$them}_hostname"]) ?></a><?php endif; ?></td>
              <td class="small font-monospace"><?= $h(implode(', ', json_decode((string)$l["{$me}_networks"], true) ?: [])) ?></td>
              <td class="small font-monospace"><?= $h(implode(', ', json_decode((string)$l["{$them}_networks"], true) ?: [])) ?></td>
              <td class="small"><?= $dep ? '<a href="/policy_deploy.php?id=' . (int)$dep['id'] . '">#' . (int)$dep['id'] . '</a> ' . $h(str_replace('_', ' ', (string)$dep['status'])) : '-' ?></td>
              <td><?= $up ? '<span class="status-badge tone-' . (in_array(strtolower((string)$up), ['up', 'connected', 'established'], true) ? 'success' : 'danger') . '">' . $h($up) . '</span>' : '<span class="text-muted small">not reported</span>' ?></td>
              <td class="text-end"><?php if ($can): ?>
                <form method="post" action="/vpn_openvpn_s2s.php" class="d-inline" data-confirm="Remove the OpenVPN link <?= $h($l['name']) ?>? It is deleted from <?= $l['mode'] === 'managed' ? 'both firewalls' : 'this firewall' ?> once the change is applied." data-confirm-danger>
                  <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $id ?>"><input type="hidden" name="action" value="remove"><input type="hidden" name="link_id" value="<?= (int)$l['id'] ?>">
                  <button class="icon-button" title="Remove link" aria-label="Remove <?= $h($l['name']) ?>"><i class="fas fa-link-slash" aria-hidden="true"></i></button></form><?php endif; ?></td></tr>
          <?php endforeach; ?>
        </tbody></table></div>
        <?php else: ?>
        <p class="small text-muted">Connect this site to another managed site, or to a router that speaks OpenVPN, with certificates from a certificate
          authority made for the link alone. This firewall is the server. Between two managed firewalls both are changed together and rolled back together
          if the tunnel does not come up.</p>
        <?php endif;
        if (!$can) { echo '</section>'; return; }
        [$sw, $sp] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                             WHERE f.platform_family = 'opnsense' AND f.platform_verified_at IS NOT NULL AND f.id <> ? AND {$sw} ORDER BY c.name, f.hostname");
        $q->execute(array_merge([$id], $sp));
        $candidates = $q->fetchAll(PDO::FETCH_ASSOC);
        $pick = (string)($_GET['ovpns2s_peer'] ?? '');
        $peer = null;
        if (ctype_digit($pick)) { foreach ($candidates as $c) { if ((int)$c['id'] === (int)$pick) { $peer = platform_firewall((int)$pick); } } }
        if (!$peer && $pick !== 'external'): ?>
        <form method="get" action="/firewall_details.php" class="row g-2 align-items-end content-narrow">
          <input type="hidden" name="id" value="<?= $id ?>">
          <div class="col-md-7"><label class="form-label" for="ovpns2s-peer">New OpenVPN link to</label>
            <select class="form-select" id="ovpns2s-peer" name="ovpns2s_peer" required><option value="">Choose</option>
              <option value="external">A device outside OPNManager (router with an OpenVPN client)</option>
              <?php foreach ($candidates as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h(($c['customer_name'] ? $c['customer_name'] . ' / ' : '') . $c['hostname']) ?></option><?php endforeach; ?>
            </select></div>
          <div class="col-md-auto"><button class="btn btn-secondary">Next</button></div>
        </form>
        <?php else:
        $sg = vpn_ovpns2s_suggest($fw, $peer); ?>
        <form method="post" action="/vpn_openvpn_s2s.php" class="card card-body vstack gap-3 content-narrow" id="ovpns2s-new">
          <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $id ?>"><input type="hidden" name="action" value="create">
          <input type="hidden" name="peer_id" value="<?= $peer ? (int)$peer['id'] : 0 ?>">
          <?php foreach ($sg['notes'] as $n): ?><div class="alert alert-warning small mb-0" role="alert"><?= $h($n) ?></div><?php endforeach; ?>
          <div class="row g-3">
            <div class="col-md-6"><label class="form-label" for="os-name">Name</label><input class="form-control" id="os-name" name="name" value="<?= $h($sg['name']) ?>" maxlength="64" required></div>
            <div class="col-md-3"><label class="form-label" for="os-port">UDP port</label><input class="form-control" id="os-port" name="listen_port" type="number" min="1" max="65535" value="<?= (int)$sg['listen_port'] ?>" required></div>
            <div class="col-md-3"><label class="form-label" for="os-tun">Transfer network</label><input class="form-control" id="os-tun" name="tunnel_cidr" value="<?= $h($sg['tunnel_cidr']) ?>" required>
              <div class="form-text">A private /30.</div></div>
            <div class="col-md-6"><label class="form-label" for="os-aep">This firewall's public address</label><input class="form-control" id="os-aep" name="a_endpoint" value="<?= $h($sg['a_endpoint']) ?>" required>
              <div class="form-text">The other side connects here; this firewall is the server.</div></div>
            <div class="col-md-6"><label class="form-label" for="os-anet">Networks here</label><input class="form-control" id="os-anet" name="a_networks" value="<?= $h(implode(', ', $sg['a_networks'])) ?>" required></div>
            <?php if (!$peer): ?>
            <div class="col-md-6"><label class="form-label" for="os-label">Other device</label><input class="form-control" id="os-label" name="b_label" maxlength="128" required placeholder="e.g. Branch router"></div>
            <?php endif; ?>
            <div class="col-md-6"><label class="form-label" for="os-bnet">Networks <?= $peer ? 'at ' . $h($peer['hostname']) : 'behind the other device' ?></label>
              <input class="form-control" id="os-bnet" name="b_networks" value="<?= $h(implode(', ', $sg['b_networks'])) ?>" required></div>
          </div>
          <div><button class="btn btn-primary"><i class="fas fa-link" aria-hidden="true"></i>Plan the link</button>
            <a class="btn btn-link" href="/firewall_details.php?id=<?= $id ?>#vpn">Cancel</a>
            <span class="small text-muted"><?= $peer ? 'Both firewalls are planned together; nothing is sent before approval.' : 'The other device\'s profile, with its private key, is shown once on the next page.' ?></span></div>
        </form>
        <?php endif;
        echo '</section>';
    }
}
