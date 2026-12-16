<?php
/**
 * VPN client setup (vpn_clients.php): every VPN configured on a firewall, by type, and which of them a client can be
 * added to here (3.127.0).
 *
 * Sources: OPNManager's remote-access servers (database), the WireGuard instances in the newest backup
 * (vpn_hm_instances) and the firewall's tunnels as the VPN tab shows them (vpn_firewall_panel_data: newest backup and
 * the agent's telemetry), so a VPN set up by hand on the firewall is listed even where OPNManager cannot add clients
 * to it, each with the reason.
 */
require_once __DIR__ . '/hand_made.php';
require_once __DIR__ . '/hand_made_users.php';
require_once __DIR__ . '/firewall_panel.php';

if (!function_exists('vpn_wizard_inventory')) {
    /**
     * Rows per type: ['wireguard' => [...], 'openvpn' => [...], 'ipsec' => [...]] and 'error' (tunnels unreadable).
     * Row: key (the wizard's type parameter when a client can be added, else null), name, where, detail, state
     * [label, tone], note.
     *
     * @param array $servers  OPNManager's remote-access servers, keyed by type (vpn_clients.php), WireGuard with
     *                        'config_uuid' (its instance uuid) so the instance is not listed twice
     * @param array $handMade vpn_hm_instances() of the firewall
     * @param array $hmu      vpn_hmu_servers() of the firewall: hand-made OpenVPN and IPsec remote-access servers
     */
    function vpn_wizard_inventory(array $fw, array $servers, array $handMade, array $hmu = []): array
    {
        $out = ['wireguard' => [], 'openvpn' => [], 'ipsec' => [], 'error' => null];
        $eps = [];
        try {
            $d = vpn_firewall_panel_data($fw);
            $eps = $d['endpoints'];
            $out['error'] = $d['error'];
        } catch (Throwable $e) {
            $out['error'] = 'The firewall\'s tunnels could not be read';
        }
        $meta = vpn_state_meta();
        $tone = ['success' => 'success', 'warning' => 'warning', 'info' => 'info', 'danger' => 'danger', 'secondary' => 'neutral'];
        $roles = function (array $list): string {
            $c = array_count_values(array_map(fn($e) => (string)($e['role'] ?? 'unknown'), $list));
            $parts = [];
            foreach (['remote_access' => 'remote-access peer', 'site_to_site' => 'site-to-site peer', 'unknown' => 'peer of unknown role'] as $r => $noun) {
                if (!empty($c[$r])) { $parts[] = $c[$r] . ' ' . $noun . ($c[$r] === 1 ? '' : 's'); }
            }
            return implode(', ', $parts);
        };

        // Managed remote-access servers: a client is added through their own pages.
        foreach ($servers as $key => $s) {
            if (isset($out[$key])) {
                $out[$key][] = ['key' => $key, 'name' => $s['name'], 'where' => $s['where'],
                                'detail' => (int)$s['clients'] . ' ' . $s['noun'] . ($s['clients'] === 1 ? '' : 's'),
                                'state' => $s['state'], 'note' => 'Set up by OPNManager'];
            }
        }

        // WireGuard instances in the newest backup, with their peers' roles from the tunnel list.
        $wgByInstance = [];
        foreach ($eps as $e) {
            if (($e['protocol'] ?? '') === 'wireguard') {
                $wgByInstance[(string)($e['details']['instance_name'] ?? '')][] = $e;
            }
        }
        foreach ($handMade['instances'] ?? [] as $i) {
            $out['wireguard'][] = ['key' => 'wg:' . $i['uuid'], 'name' => $i['name'], 'where' => 'port ' . $i['port'] . ($i['pool'] ? ' · ' . $i['pool'] : ''),
                                   'detail' => $roles($wgByInstance[$i['name']] ?? []) ?: $i['peer_count'] . ' peers',
                                   'state' => ['Set up on the firewall', 'neutral'], 'note' => ''];
        }
        $raUuid = (string)($servers['wireguard']['config_uuid'] ?? '');
        $why = [
            'managed'      => ['Site-to-site link set up by OPNManager', 'It connects networks, not people: no clients.'],
            'site_to_site' => ['Site-to-site link', 'Every peer has an endpoint: it connects networks, not people, so no clients are added to it.'],
            'disabled'     => ['Disabled on the firewall', 'Enable it on the firewall to add clients to it.'],
            'no_key'       => ['No key in the backup', 'The newest backup has no public key for it, so a client configuration cannot be made.'],
        ];
        foreach ($handMade['others'] ?? [] as $o) {
            if ($o['reason'] === 'managed' && $o['uuid'] === $raUuid) {
                continue;   // OPNManager's remote-access server, listed above
            }
            [$label, $note] = $why[$o['reason']] ?? ['Not available', ''];
            $out['wireguard'][] = ['key' => null, 'name' => $o['name'], 'where' => 'port ' . $o['port'],
                                   'detail' => $roles($wgByInstance[$o['name']] ?? []) ?: $o['peer_count'] . ' peers',
                                   'state' => [$label, 'neutral'], 'note' => $note];
        }

        // Hand-made OpenVPN and IPsec remote-access servers: users are added where the server's sign-in allows it.
        $listed = [];
        foreach (['openvpn' => 'ovpn', 'ipsec' => 'ipsec'] as $p => $prefix) {
            foreach ($hmu[$p] ?? [] as $s) {
                $listed[$p][$p === 'openvpn' ? (string)($s['vpnid'] ?? '') : (str_starts_with($s['ref'], 'ikeid:') ? substr($s['ref'], 6) : $s['ref'])] = true;
                $how = $p === 'ipsec' ? 'user name and password' : trim(($s['needs_cert'] ? 'client certificate' : '') . (!empty($s['local_user']) ? ($s['needs_cert'] ? ' and ' : '') . 'user name and password' : ''));
                $out[$p][] = ['key' => $s['ok'] ? $prefix . ':' . $s['ref'] : null, 'name' => $s['name'],
                              'where' => $p === 'openvpn' && isset($s['proto']) ? strtoupper($s['proto']) . ' ' . $s['port'] : '',
                              'detail' => 'Remote access' . ($s['ok'] && $how !== '' ? ' · ' . $how : ''),
                              'state' => $s['ok'] ? ['Set up on the firewall', 'neutral'] : [empty($s['enabled']) ? 'Disabled on the firewall' : 'Not supported here', 'neutral'],
                              'note' => $s['ok'] ? '' : $s['reason']];
            }
        }

        // Other OpenVPN and IPsec tunnels: listed; site-to-site links take no clients.
        foreach ($eps as $e) {
            $p = (string)($e['protocol'] ?? '');
            if (!in_array($p, ['openvpn', 'ipsec'], true)) {
                continue;
            }
            $id = (string)preg_replace('/^(server-|client-|p1-|rt-)/', '', (string)substr(strrchr((string)$e['key'], '|') ?: '', 1));
            $managed = policy_wg_is_owned($id, []) || ($p === 'openvpn' && in_array($id, $hmu['managed_openvpn_ids'] ?? [], true));
            $role = (string)($e['role'] ?? 'unknown');
            if (isset($listed[$p][$id])) {
                continue;   // a hand-made remote-access server, listed above
            }
            if ($managed && $role === 'remote_access' && isset($servers[$p])) {
                continue;   // OPNManager's remote-access server, listed above
            }
            $st = $e['state']['state'] ?? 'unknown';
            $m = $meta[$st] ?? $meta['unknown'];
            $peer = $e['remote_ids']['host'] ?? (($e['runtime'] ?? [])['endpoint'] ?? null);
            $note = match (true) {
                $role === 'site_to_site' => ($managed ? 'Set up by OPNManager. ' : '') . 'A site-to-site link connects networks, not people: no clients.',
                $role === 'remote_access' => 'Set up on the firewall. Its users are added on the firewall; adding them here works for servers OPNManager set up.',
                default => 'Its role could not be told from the configuration.',
            };
            if (($e['config_present'] ?? true) === false) {
                $note = 'Reported by the agent, not in the newest backup. ' . $note;
            }
            $out[$p][] = ['key' => null, 'name' => (string)($e['name'] ?? ''), 'where' => $peer ? (string)$peer : '',
                          'detail' => ucfirst(str_replace('_', ' ', $role)) . (empty($e['enabled']) ? ' · disabled' : ''),
                          'state' => [$m['label'], $tone[$m['class']] ?? 'neutral'], 'note' => $note];
        }
        return $out;
    }
}
