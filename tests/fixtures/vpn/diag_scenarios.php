<?php
/**
 * Synthetic VPN diagnostics scenarios for tests/vpn_ipv6_diagnostics_test.php (vpn.ipv6_routes).
 *
 * Each scenario is a list of "device" arrays (vpn_collect_device() shape) of two WireGuard firewalls, A and B.
 * dg_scenarios(4) builds the IPv4 form of every scenario, dg_scenarios(6) the IPv6 form of the same fault and
 * dg_scenarios(46) a dual-stack form: the IPv4 fault plus a consistent IPv6 configuration on top.
 *
 * Addresses: WAN endpoints from 203.0.113.0/24, IPv6 from 2001:db8::/32 only. The IPv4 LANs and tunnels use
 * RFC 1918 space, as the other VPN suites do, because the diagnostics treat documentation ranges as public (WAN)
 * addresses and would not regard them as protected networks.
 *
 * The IPv4 findings of dg_scenarios(4) were recorded with the diagnostics as they were before IPv6 was judged
 * (3.121.1) in tests/fixtures/vpn/diag_ipv4_golden.json; the suite proves they are unchanged.
 */

if (!function_exists('dg_scenarios')) {
    function dg_ifc(string $dev, ?string $ip4, int $bits4, ?string $ip6, int $bits6, string $descr): array {
        return ['name' => $dev, 'device' => $dev, 'descr' => $descr, 'enabled' => true,
                'ipv4' => $ip4, 'subnet' => $ip4 ? (string)$bits4 : null, 'network' => $ip4 ? vpn_cidr_norm($ip4 . '/' . $bits4) : null,
                'ipv6' => $ip6, 'subnetv6' => $ip6 ? (string)$bits6 : null, 'network6' => $ip6 ? vpn_net_norm($ip6 . '/' . $bits6) : null];
    }

    /**
     * One WireGuard firewall.
     * $s: lan4, lan6 (address with bits, or null), tun4, tun6 (instance addresses), peer (allowed IPs of the one peer),
     *     peer_key, own_key, peer_ep (endpoint host), routes, gateways, disable_routes, filter_rules
     */
    function dg_dev(int $id, string $host, array $s): array {
        $lan4 = $s['lan4'] ?? null; $lan6 = $s['lan6'] ?? null;
        [$l4, $b4] = $lan4 ? explode('/', $lan4) : [null, 0];
        [$l6, $b6] = $lan6 ? explode('/', $lan6) : [null, 0];
        $tun = array_values(array_filter([$s['tun4'] ?? null, $s['tun6'] ?? null]));
        $t4 = $s['tun4'] ?? null; $t6 = $s['tun6'] ?? null;
        $cfg = [
            'interfaces' => [
                'wan'  => dg_ifc('em0', $s['wan'], 24, null, 0, 'WAN'),
                'lan'  => dg_ifc('em1', $l4, (int)$b4, $l6, (int)$b6, 'LAN'),
                'opt2' => dg_ifc('wg0', $t4 ? explode('/', $t4)[0] : null, $t4 ? (int)explode('/', $t4)[1] : 0,
                                 $t6 ? explode('/', $t6)[0] : null, $t6 ? (int)explode('/', $t6)[1] : 0, 'WG'),
            ],
            'routes' => $s['routes'] ?? [],
            'gateways' => array_merge([
                ['name' => 'WAN_GW', 'interface' => 'wan', 'gateway' => '203.0.113.1', 'ipprotocol' => 'inet', 'default' => true],
                ['name' => 'WAN_GW6', 'interface' => 'wan', 'gateway' => '2001:db8:0:1::1', 'ipprotocol' => 'inet6', 'default' => true],
                ['name' => 'WG_GW', 'interface' => 'opt2', 'gateway' => $t4 ? dg_peer_tun($t4) : null, 'ipprotocol' => 'inet', 'default' => false],
                ['name' => 'WG_GW6', 'interface' => 'opt2', 'gateway' => $t6 ? dg_peer_tun($t6) : null, 'ipprotocol' => 'inet6', 'default' => false],
            ], $s['gateways'] ?? []),
            'nat' => ['port_forwards' => [], 'outbound' => ['mode' => 'automatic', 'rules' => []], 'one_to_one' => $s['one_to_one'] ?? []],
            'filter_rules' => $s['filter_rules'] ?? [], 'alias_names' => [],
            'vpn' => [
                'wireguard' => [
                    'instances' => [['id' => 'wg0', 'name' => 'wg0', 'interface' => 'wg0', 'enabled' => true, 'public_key' => $s['own_key'],
                                     'listen_port' => '51820', 'addresses' => $tun, 'mtu' => '', 'disable_routes' => !empty($s['disable_routes']), 'peer_ids' => []]],
                    'peers' => [['id' => 'p' . $id, 'name' => 'to-' . $s['peer_name'], 'enabled' => true, 'public_key' => $s['peer_key'], 'has_psk' => false,
                                 'allowed_ips' => $s['peer'], 'endpoint' => $s['peer_ep'], 'endpoint_port' => '51820', 'keepalive' => '25', 'instance' => 'wg0']],
                ],
                'ipsec' => ['phase1' => [], 'phase2' => [], 'connections' => []],
                'openvpn' => ['servers' => [], 'clients' => []],
            ],
        ];
        return ['id' => $id, 'hostname' => $host, 'customer_id' => 1, 'customer_name' => 'Acme', 'site_id' => null, 'site_name' => null,
                'platform' => 'opnsense', 'platform_label' => 'OPNsense', 'wan_ip' => $s['wan'], 'telemetry_at' => null, 'config' => $cfg,
                'config_time' => '2026-12-01 00:00:00', 'runtime' => [], 'activity' => []];
    }

    /** The other end of a two-address tunnel: .1 <-> .2, ::1 <-> ::2. */
    function dg_peer_tun(string $tun): string {
        $ip = explode('/', $tun)[0];
        $sep = str_contains($ip, ':') ? '::' : '.';
        $cut = strrpos($ip, $sep);
        return substr($ip, 0, $cut) . $sep . (substr($ip, $cut + strlen($sep)) === '1' ? '2' : '1');
    }

    /**
     * The fault scenarios, by name. $fam: 4, 6 or 46 (IPv4 fault plus a consistent IPv6 layer).
     * @return array<string,array{0:array,1:array}>
     */
    function dg_scenarios(int $fam): array {
        $K_A = 'DGAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa='; $K_B = 'DGBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=';
        // Per family: LAN A, LAN B, tunnel A, tunnel B, tunnel host of A/B, an unrelated network, a route's next hop gateway names.
        $v4 = ['lanA' => '10.31.0.1/24', 'lanB' => '10.32.0.1/24', 'netA' => '10.31.0.0/24', 'netB' => '10.32.0.0/24',
               'tunA' => '10.99.0.1/30', 'tunB' => '10.99.0.2/30', 'hostA' => '10.99.0.1/32', 'hostB' => '10.99.0.2/32',
               'other' => '10.77.0.0/24', 'sub' => '10.32.0.128/25', 'wan_gw' => 'WAN_GW', 'wg_gw' => 'WG_GW'];
        $v6 = ['lanA' => '2001:db8:a::1/64', 'lanB' => '2001:db8:b::1/64', 'netA' => '2001:db8:a::/64', 'netB' => '2001:db8:b::/64',
               'tunA' => '2001:db8:ff::1/64', 'tunB' => '2001:db8:ff::2/64', 'hostA' => '2001:db8:ff::1/128', 'hostB' => '2001:db8:ff::2/128',
               'other' => '2001:db8:77::/48', 'sub' => '2001:db8:b:0:8000::/65', 'wan_gw' => 'WAN_GW6', 'wg_gw' => 'WG_GW6'];

        // $mut(A, B, family values) -> [A, B] with the fault applied to one family.
        $faults = [
            'consistent' => fn($a, $b, $v) => [$a, $b],
            // Both sites use the same LAN and a tunnel joins them.
            'overlap_domain' => function ($a, $b, $v) {
                $b['lan'] = $v['lanA']; $a['peer'] = [$v['hostB'], $v['netA']]; $b['peer'] = [$v['hostA'], $v['netA']];
                return [$a, $b];
            },
            // A peer's AllowedIPs contain a prefix of the firewall's own LAN.
            'self_overlap' => function ($a, $b, $v) { $a['peer'][] = vpn_net_norm($v['lanA']); return [$a, $b]; },
            // A omits B's tunnel address and B's LAN; sends an unrelated network.
            'allowedips_mismatch' => function ($a, $b, $v) { $a['peer'] = [$v['other']]; return [$a, $b]; },
            // A static route for B's LAN goes out the WAN gateway.
            'route_conflict' => function ($a, $b, $v) {
                $a['routes'][] = ['network' => $v['netB'], 'gateway' => $v['wan_gw'], 'enabled' => true, 'description' => 'stale'];
                return [$a, $b];
            },
            // "Disable routes" on A's instance and no static route into the tunnel.
            'route_missing' => function ($a, $b, $v) { $a['disable_routes'] = true; return [$a, $b]; },
            // ... and with the static route present: no finding.
            'route_present' => function ($a, $b, $v) {
                $a['disable_routes'] = true;
                $a['routes'][] = ['network' => $v['netB'], 'gateway' => $v['wg_gw'], 'enabled' => true, 'description' => 'into the tunnel'];
                return [$a, $b];
            },
            // A route into WireGuard for a network no peer allows.
            'route_not_in_allowedips' => function ($a, $b, $v) {
                $a['routes'][] = ['network' => $v['other'], 'gateway' => $v['wg_gw'], 'enabled' => true, 'description' => 'x'];
                return [$a, $b];
            },
            // A route for a prefix inside the allowed network is fine.
            'route_inside_allowedips' => function ($a, $b, $v) {
                $a['routes'][] = ['network' => $v['sub'], 'gateway' => $v['wg_gw'], 'enabled' => true, 'description' => 'part of B'];
                return [$a, $b];
            },
            // B sends replies for A's LAN out of its WAN.
            'asymmetric_return' => function ($a, $b, $v) {
                $b['routes'][] = ['network' => $v['netA'], 'gateway' => $v['wan_gw'], 'enabled' => true, 'description' => 'wrong way'];
                return [$a, $b];
            },
            // A block rule on the tunnel interface before any pass rule.
            'policy_block_first' => function ($a, $b, $v) {
                $a['filter_rules'] = [
                    ['id' => 'blk', 'section' => 'legacy', 'order' => 0, 'action' => 'block', 'enabled' => true, 'quick' => true, 'interface' => ['opt2'],
                     'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => 'any', 'source' => ['net' => $v['netB']], 'destination' => ['net' => $v['netA']], 'floating' => false],
                    ['id' => 'pass', 'section' => 'legacy', 'order' => 1, 'action' => 'pass', 'enabled' => true, 'quick' => true, 'interface' => ['opt2'],
                     'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => 'any', 'source' => ['net' => 'any'], 'destination' => ['net' => 'any'], 'floating' => false],
                ];
                return [$a, $b];
            },
        ];

        $base = function (array $v) {
            return [
                ['lan' => $v['lanA'], 'tun' => $v['tunA'], 'peer' => [$v['hostB'], $v['netB']], 'routes' => [], 'filter_rules' => []],
                ['lan' => $v['lanB'], 'tun' => $v['tunB'], 'peer' => [$v['hostA'], $v['netA']], 'routes' => [], 'filter_rules' => []],
            ];
        };
        $out = [];
        foreach ($faults as $name => $fault) {
            [$a4, $b4] = $base($v4); [$a6, $b6] = $base($v6);
            if ($fam === 4 || $fam === 46) { [$a4, $b4] = $fault($a4, $b4, $v4); }
            if ($fam === 6) { [$a6, $b6] = $fault($a6, $b6, $v6); }
            $with4 = $fam !== 6; $with6 = $fam !== 4;
            $mk = function (int $id, string $host, array $x4, array $x6, string $own, string $peerKey, string $wan, string $peerWan, string $peerName)
                    use ($with4, $with6, $fam) {
                return dg_dev($id, $host, [
                    'wan' => $wan, 'lan4' => $with4 ? $x4['lan'] : null, 'lan6' => $with6 ? $x6['lan'] : null,
                    'tun4' => $with4 ? $x4['tun'] : null, 'tun6' => $with6 ? $x6['tun'] : null,
                    'peer' => array_merge($with4 ? $x4['peer'] : [], $with6 ? $x6['peer'] : []),
                    'routes' => array_merge($with4 ? $x4['routes'] : [], $with6 ? $x6['routes'] : []),
                    'filter_rules' => $fam === 6 ? $x6['filter_rules'] : $x4['filter_rules'],
                    'disable_routes' => !empty($fam === 6 ? ($x6['disable_routes'] ?? false) : ($x4['disable_routes'] ?? false)),
                    'own_key' => $own, 'peer_key' => $peerKey, 'peer_ep' => $peerWan, 'peer_name' => $peerName]);
            };
            $out[$name] = [
                $mk(9301, 'dg-a', $a4, $a6, $K_A, $K_B, '203.0.113.31', '203.0.113.32', 'dg-b'),
                $mk(9302, 'dg-b', $b4, $b6, $K_B, $K_A, '203.0.113.32', '203.0.113.31', 'dg-a'),
            ];
        }
        return $out;
    }

    /** The findings of one scenario, reduced to what the golden file records. */
    function dg_findings(array $devices): array {
        $f = vpn_diagnose(vpn_build_topology($devices, [], ['now' => 1765000000]), $devices, ['now' => 1765000000]);
        return array_map(fn($x) => ['id' => $x['id'], 'type' => $x['type'], 'severity' => $x['severity'], 'title' => $x['title'],
                                    'evidence' => $x['evidence']], $f);
    }
}
