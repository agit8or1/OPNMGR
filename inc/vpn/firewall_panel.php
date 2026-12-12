<?php
/**
 * The VPN tab on a firewall's details page (3.93.0): this firewall's WireGuard, IPsec and OpenVPN endpoints from its
 * latest configuration snapshot matched to the agent's runtime telemetry, with the computed state, peer, networks,
 * last handshake and traffic. Read-only; links to diagnostics and the topology. Creating and changing tunnels is the
 * VPN Manager (not built yet), which will start from this tab.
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
        <div class="alert alert-secondary small mt-3 mb-0">
          Creating remote-access users, connecting two sites and changing tunnels from here is part of the VPN Manager,
          which is not built yet. Until then, tunnels are configured on the firewall itself.
        </div>
        <?php
    }
}
