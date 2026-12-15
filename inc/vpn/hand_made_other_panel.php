<?php
/**
 * IPsec tunnels and OpenVPN instances set up by hand on the firewall, on its VPN tab, with an Edit action that opens
 * vpn_hand_made_tunnel.php (VPN Manager, roadmap vpn.hand_made_other). Nothing secret is read or shown.
 */

require_once __DIR__ . '/hand_made_other.php';

if (!function_exists('vpn_hand_made_other_panel')) {
    function vpn_hand_made_other_panel(array $fw): void
    {
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return;
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $list = vpn_hmo_tunnels($fw);
        if (!$list['ok'] || (!$list['ipsec'] && !$list['openvpn'])) {
            return;
        }
        $can = function_exists('can') && can('vpn.configure');
        $rows = [];
        foreach ($list['ipsec'] as $t) {
            $nets = array_map(fn($k) => implode(', ', $k['local'] ?? [$k['local_label']]) . ' to ' . implode(', ', $k['remote'] ?? [$k['remote_label']]), $t['children']);
            $rows[] = ['IPsec' . ($t['layout'] === 'legacy' ? ' (legacy)' : ''), $t, $t['remote_host'], implode('; ', $nets)];
        }
        foreach ($list['openvpn'] as $t) {
            $peer = $t['role'] === 'server' ? 'server, ' . $t['proto'] . '/' . $t['port'] : $t['remote_host'] . ($t['remote_port'] !== '' ? ':' . $t['remote_port'] : '');
            $rows[] = ['OpenVPN ' . $t['role'] . ($t['layout'] === 'legacy' ? ' (legacy)' : ''), $t, $peer, implode(', ', $t['remote_networks'])];
        }
        ?>
        <section class="mt-4" aria-labelledby="hmo-title">
          <h3 class="section-title" id="hmo-title">IPsec and OpenVPN tunnels set up on the firewall</h3>
          <p class="small text-muted">Made by hand on the firewall, not by OPNManager. Their state, description, remote gateway and networks can be edited here,
            and an IPsec pre-shared key replaced; certificates, identities and ports are never changed.</p>
          <div class="table-responsive" role="region" aria-label="IPsec and OpenVPN tunnels set up on the firewall" tabindex="0">
            <table class="table mb-0">
              <thead><tr><th scope="col">Tunnel</th><th scope="col">Kind</th><th scope="col">Remote</th><th scope="col">Networks</th>
                <th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
              <tbody>
              <?php foreach ($rows as [$kind, $t, $peer, $nets]): $name = $t['name'] !== '' ? $t['name'] : $t['ref']; ?>
                <tr class="<?= $t['enabled'] ? '' : 'text-muted' ?>">
                  <td class="fw-medium"><?= $h($name) ?><?= $t['enabled'] ? '' : ' <span class="status-badge tone-neutral">Disabled</span>' ?></td>
                  <td class="small"><?= $h($kind) ?></td>
                  <td class="small font-monospace"><?= $peer !== '' ? $h($peer) : '<span class="text-muted">-</span>' ?></td>
                  <td class="small font-monospace"><?= $nets !== '' ? $h($nets) : '<span class="text-muted">-</span>' ?></td>
                  <td class="text-end"><?php if ($can): ?><a class="btn btn-sm btn-secondary" href="/vpn_hand_made_tunnel.php?firewall_id=<?= $id ?>&amp;ref=<?= $h(rawurlencode($t['ref'])) ?>"
                    aria-label="Edit <?= $h($name) ?>"><i class="fas fa-pen" aria-hidden="true"></i>Edit</a><?php endif; ?></td>
                </tr>
              <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        </section>
        <?php
    }
}
