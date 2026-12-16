<?php
/**
 * Synthetic VPN fleets for the topology scale suites (vpn.topology_scale): tests/vpn_topology_scale_test.php and
 * tests/perf_fleet_test.php.
 *
 *   vfleet_random($seed, $n)  a small fleet drawn from deliberately tiny pools, so that keys, addresses (shared NAT
 *                             addresses included), IKE identities, phase 2 selectors, OpenVPN tunnel networks and
 *                             protected networks repeat across firewalls: real matches, one-way matches, ties,
 *                             contradicted WireGuard keys, "REDACTED" keys, IPv4, IPv6 and dual-stack, overlapping
 *                             prefixes of every length (including /0), firewalls without a configuration, duplicate
 *                             hostnames and telemetry-only tunnels. Deterministic for a seed (mt_rand).
 *   vfleet_random_pairings()  operator pair / un-pair / classify rows over a built fleet's endpoint keys.
 *   vfleet_hub_spoke($n)      a large fleet of real site-to-site tunnels (WireGuard, IPsec and OpenVPN hubs with spokes,
 *                             unique keys and addresses), for operation-count guards that must grow linearly.
 *
 * Addresses are documentation and private ranges only: WAN in 198.18.0.0/15, IPv6 in 2001:db8::/32, LANs in
 * RFC 1918 space, names under example.net. The devices have the vpn_collect_device() shape.
 */
require_once dirname(__DIR__, 2) . '/inc/vpn/topology.php';

if (!function_exists('vfleet_ifc')) {
    function vfleet_ifc(string $dev, ?string $ip4, int $bits4, ?string $ip6, int $bits6, string $descr): array {
        return ['name' => $dev, 'device' => $dev, 'descr' => $descr, 'enabled' => true,
                'ipv4' => $ip4, 'subnet' => $ip4 ? (string)$bits4 : null, 'network' => $ip4 ? vpn_cidr_norm($ip4 . '/' . $bits4) : null,
                'ipv6' => $ip6, 'subnetv6' => $ip6 ? (string)$bits6 : null, 'network6' => $ip6 ? vpn_net_norm($ip6 . '/' . $bits6) : null];
    }

    /** An empty configuration slice with the given interfaces and VPN sections. */
    function vfleet_cfg(array $interfaces, array $wg, array $ipsec, array $ovpn, array $routes = [], array $gateways = []): array {
        return ['interfaces' => $interfaces, 'routes' => $routes, 'gateways' => $gateways,
                'nat' => ['port_forwards' => [], 'outbound' => ['mode' => 'automatic', 'rules' => []], 'one_to_one' => []],
                'filter_rules' => [], 'alias_names' => [],
                'vpn' => ['wireguard' => $wg + ['instances' => [], 'peers' => []],
                          'ipsec' => $ipsec + ['phase1' => [], 'phase2' => [], 'connections' => []],
                          'openvpn' => $ovpn + ['servers' => [], 'clients' => []]]];
    }

    function vfleet_device($id, string $host, ?array $cfg, array $extra = []): array {
        return $extra + ['id' => $id, 'hostname' => $host, 'customer_id' => 1 + (is_int($id) ? $id % 3 : 0), 'customer_name' => 'Example',
            'site_id' => null, 'site_name' => null, 'platform' => 'opnsense', 'platform_label' => 'OPNsense', 'wan_ip' => null,
            'telemetry_at' => '2026-12-01 00:00:00', 'config' => $cfg, 'config_time' => '2026-12-01 00:00:00', 'runtime' => [], 'activity' => []];
    }

    /**
     * A random small fleet. $n firewalls; pools scale with $n so that values repeat.
     * @return array[] devices
     */
    function vfleet_random(int $seed, int $n): array {
        mt_srand($seed);
        $r = fn(int $a, int $b) => mt_rand($a, $b);
        $pick = fn(array $l) => $l[mt_rand(0, count($l) - 1)];
        $chance = fn(int $pct) => mt_rand(1, 100) <= $pct;

        $wan4 = []; $wan6 = [];
        for ($i = 0, $m = max(2, intdiv($n * 2, 3)); $i < $m; $i++) {     // fewer than firewalls: shared (NAT) addresses
            $wan4[] = sprintf('198.18.%d.%d', intdiv($i, 200), 1 + $i % 200);
            $wan6[] = sprintf('2001:db8:ffff::%x', 1 + $i);
        }
        $keys = ['REDACTED', ''];
        for ($i = 0, $m = max(3, $n); $i < $m; $i++) { $keys[] = base64_encode(str_pad('vfleet-key-' . $i, 32, '.')); }
        $nets4 = ['10.0.0.0/8', '10.1.0.0/16', '10.1.2.0/24', '10.1.2.128/25', '10.1.2.5/32', '192.168.1.0/24', '172.16.5.0/24',
                  '0.0.0.0/0', '10.9.0.0/24', '10.9.0.0/23', '192.168.0.0/16'];
        $nets6 = ['2001:db8::/32', '2001:db8:1::/48', '2001:db8:1:2::/64', '2001:db8:1:2::5/128', '::/0', 'fd00::/8',
                  '2001:db8:9::/64', '2001:0db8:0001::/48'];
        $tun4 = ['10.99.0.1/30', '10.99.0.2/30', '10.99.1.1/24', '10.99.1.2/24', '10.99.2.1/24'];
        $tun6 = ['2001:db8:ff::1/64', '2001:db8:ff::2/64', '2001:db8:fe::1/64', 'fd99::1/64', 'fd99::2/64'];
        $ids = ['fqdn:a.example.net', 'fqdn:b.example.net', 'keyid:x', 'myaddress', 'peeraddress', 'user@example.net', 'A.EXAMPLE.NET', ''];
        $ovTun4 = ['10.88.0.0/24', '10.88.1.0/30', '', '10.88.0.0/24'];
        $ovTun6 = ['2001:db8:ee::/64', 'fd88::/64', '', ''];
        $hostOf = function (bool $v6) use ($pick, $wan4, $wan6, $chance) {
            if ($chance(15)) { return $pick(['vpn.example.net', 'peer.example.net']); }
            return $v6 ? '[' . $pick($wan6) . ']' : $pick($wan4);
        };
        $tunHost = fn(string $t) => explode('/', $t)[0];

        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $id = $chance(10) ? 1000 + $r(0, 50) * 7 + $i : 10 + $i;   // ids not in hostname order
            $host = $chance(8) && $out ? $out[$r(0, count($out) - 1)]['hostname'] : sprintf('vf-%03d.example.net', $i);
            if ($chance(6)) { $out[] = vfleet_device($id, $host, null, ['config_error' => 'No backup']); continue; }
            $w4 = $pick($wan4); $w6 = $chance(40) ? $pick($wan6) : null;
            $lan4 = $pick(['10.1.2.1', '192.168.1.1', '10.9.0.1', sprintf('10.%d.%d.1', 20 + $i % 50, $r(0, 3))]);
            $lan6 = $chance(45) ? $pick(['2001:db8:1:2::1', '2001:db8:9::1', sprintf('2001:db8:%x::1', 100 + $i)]) : null;
            $t4 = $chance(80) ? $pick($tun4) : null; $t6 = $chance(40) ? $pick($tun6) : null;
            $ifs = ['wan' => vfleet_ifc('em0', $w4, 24, $w6, 64, 'WAN'),
                    'lan' => vfleet_ifc('em1', $lan4, $chance(80) ? 24 : 16, $lan6, 64, 'LAN'),
                    'opt2' => vfleet_ifc('wg0', $t4 ? $tunHost($t4) : null, 24, $t6 ? $tunHost($t6) : null, 64, 'WG')];

            $wg = ['instances' => [], 'peers' => []];
            if ($chance(75)) {
                $wg['instances'][] = ['id' => 'wg0', 'name' => 'wg0', 'interface' => 'wg0', 'enabled' => $chance(95), 'public_key' => $pick($keys),
                    'listen_port' => $pick(['51820', '51821', '']), 'addresses' => array_values(array_filter([$t4, $t6])),
                    'mtu' => $pick(['', '1420', '1500']), 'disable_routes' => $chance(15), 'peer_ids' => []];
                for ($p = 0, $pn = $r(0, 4); $p < $pn; $p++) {
                    $allowed = [];
                    if ($chance(60)) { $allowed[] = $tunHost($pick($tun4)) . '/32'; }
                    if ($chance(35)) { $allowed[] = $tunHost($pick($tun6)) . '/128'; }
                    for ($k = 0, $kn = $r(0, 2); $k < $kn; $k++) { $allowed[] = $chance(65) ? $pick($nets4) : $pick($nets6); }
                    $ep = $chance(30) ? null : $hostOf($chance(30));
                    $out_pk = $pick($keys);
                    $wg['peers'][] = ['id' => "p{$p}", 'name' => $chance(85) ? "peer-{$p}" : '', 'enabled' => $chance(92), 'public_key' => $out_pk,
                        'has_psk' => $chance(30), 'allowed_ips' => $allowed, 'endpoint' => $ep, 'endpoint_port' => $ep ? $pick(['51820', '51821', '']) : '',
                        'keepalive' => $pick(['', '25']), 'instance' => $chance(90) ? 'wg0' : null];
                }
            }

            $ipsec = ['phase1' => [], 'phase2' => [], 'connections' => []];
            for ($p = 1, $pn = $chance(55) ? $r(1, 3) : 0; $p <= $pn; $p++) {
                $mobile = $chance(10);
                $ipsec['phase1'][] = ['ikeid' => (string)$p, 'enabled' => $chance(92), 'iketype' => 'ikev2', 'interface' => 'wan',
                    'remote_gateway' => $mobile ? '' : ($chance(80) ? $pick(array_merge($wan4, $wan6)) : $pick(['%any', '203.0.113.9'])),
                    'auth_method' => 'pre_shared_key', 'my_id' => $pick($ids), 'peer_id' => $pick($ids), 'mobile' => $mobile,
                    'has_psk' => true, 'description' => $chance(80) ? "ipsec-{$p}" : ''];
                for ($q = 0, $qn = $r(0, 3); $q < $qn; $q++) {
                    $v6 = $chance(30);
                    $ipsec['phase2'][] = ['ikeid' => (string)$p, 'uniqid' => "u{$p}{$q}", 'reqid' => null, 'enabled' => $chance(90),
                        'mode' => $v6 ? 'tunnel6' : 'tunnel',
                        'local' => $chance(20) ? ['type' => 'lan', 'cidr' => null] : ['type' => 'network', 'cidr' => $v6 ? $pick($nets6) : $pick($nets4)],
                        'remote' => ['type' => 'network', 'cidr' => $v6 ? $pick($nets6) : $pick($nets4)],
                        'nat_local' => $chance(10) ? ['cidr' => '10.200.0.0/24'] : null, 'description' => "p2-{$q}"];
                }
            }
            for ($c = 0, $cn = $chance(25) ? $r(1, 2) : 0; $c < $cn; $c++) {
                $children = [];
                for ($q = 0, $qn = $r(0, 2); $q < $qn; $q++) {
                    $children[] = ['enabled' => $chance(90), 'mode' => 'tunnel', 'description' => "ch{$q}",
                        'local_ts' => [$chance(70) ? $pick($nets4) : $pick($nets6)], 'remote_ts' => [$chance(70) ? $pick($nets4) : $pick($nets6)]];
                }
                $ipsec['connections'][] = ['id' => sprintf('c%04d-%d', $i, $c), 'enabled' => $chance(90), 'description' => $chance(70) ? "conn-{$c}" : '',
                    'version' => '2', 'remote_addrs' => [$chance(85) ? $pick(array_merge($wan4, $wan6)) : '%any'], 'local_addrs' => [$w4],
                    'local_ids' => array_values(array_filter([$pick($ids)])), 'children' => $children];
            }

            $ovpn = ['servers' => [], 'clients' => []];
            foreach (['servers' => 'server', 'clients' => 'client'] as $list => $role) {
                for ($o = 1, $on = $chance(40) ? $r(1, 2) : 0; $o <= $on; $o++) {
                    $loc = []; $rem = [];
                    for ($k = 0, $kn = $r(0, 2); $k < $kn; $k++) { $loc[] = $chance(70) ? $pick($nets4) : $pick($nets6); }
                    for ($k = 0, $kn = $r(0, 2); $k < $kn; $k++) { $rem[] = $chance(70) ? $pick($nets4) : $pick($nets6); }
                    $ovpn[$list][] = ['id' => (string)$o, 'vpnid' => (string)$o, 'role' => $role, 'enabled' => $chance(92),
                        'mode' => $pick(['p2p_tls', 'server_tls_user', 'p2p_shared_key', 'tun']), 'protocol' => $pick(['UDP4', 'UDP6', 'TCP4']),
                        'port' => $pick(['1194', '1195']), 'remote' => $role === 'client' ? [$chance(80) ? $hostOf($chance(25)) : 'ovpn.example.net'] : [],
                        'interface' => 'wan', 'tunnel_network' => $pick($ovTun4), 'tunnel_network6' => $pick($ovTun6),
                        'local_networks' => $loc, 'remote_networks' => $rem, 'local_networks6' => [], 'remote_networks6' => [],
                        'description' => $chance(75) ? "ovpn-{$role}-{$o}" : ''];
                }
            }

            $runtime = [];
            for ($t = 0, $tn = $r(0, 3); $t < $tn; $t++) {
                $type = $pick(['wireguard', 'ipsec', 'openvpn']);
                $runtime[] = ['vpn_type' => $type, 'name' => $pick(['wg0:peer-0', 'wg0:peer-1', 'con1', 'ipsec-1', 'ovpns1', 'ovpnc1', 'rt-' . $t]),
                    'peer' => $type === 'wireguard' ? $pick($keys) : null, 'endpoint' => $chance(50) ? $pick($wan4) . ':51820' : null,
                    'status' => $pick(['up', 'down', 'established', '']), 'enabled' => 1,
                    'latest_handshake' => $chance(50) ? '2026-12-01 00:00:00' : null, 'rx_bytes' => $r(0, 9), 'tx_bytes' => $r(0, 9)];
            }
            $out[] = vfleet_device($id, $host, vfleet_cfg($ifs, $wg, $ipsec, $ovpn),
                ['wan_ip' => $chance(30) ? $pick($wan4) : null, 'runtime' => $runtime]);
        }
        return $out;
    }

    /** Operator decisions over the endpoint keys of a fleet (some keys unknown, some pairs repeated). */
    function vfleet_random_pairings(int $seed, array $devices): array {
        mt_srand($seed * 7919 + 1);
        $keys = [];
        foreach ($devices as $d) { foreach (vpn_build_endpoints($d) as $e) { $keys[] = $e['key']; } }
        if (count($keys) < 2) { return []; }
        $rows = [];
        for ($i = 0, $m = mt_rand(0, 6); $i < $m; $i++) {
            $a = $keys[mt_rand(0, count($keys) - 1)]; $b = $keys[mt_rand(0, count($keys) - 1)];
            $kind = ['pair', 'unpair', 'unpair', 'classify'][mt_rand(0, 3)];
            if (mt_rand(1, 10) === 1) { $b = 'fw999|wireguard|unknown'; }
            $rows[] = ['id' => $i + 1, 'kind' => $kind, 'endpoint_a' => $a, 'endpoint_b' => $kind === 'classify' ? null : $b,
                       'classification' => $kind === 'classify' ? ['site_to_site', 'remote_access', 'unknown', 'external'][mt_rand(0, 3)] : null,
                       'created_by' => mt_rand(0, 1) ? 'vfleet' : '', 'note' => mt_rand(0, 1) ? 'test' : ''];
        }
        return $rows;
    }

    /**
     * $n firewalls in groups of ten: one hub and nine spokes, each spoke joined to its hub by a real site-to-site
     * tunnel - WireGuard (keys in both directions, endpoint, tunnel addresses), IPsec (mutual gateways, identities,
     * mirrored selectors) or OpenVPN (client to server address and port, same tunnel network, mirrored networks),
     * by group. Every value is unique to its tunnel, as in a real fleet.
     */
    function vfleet_hub_spoke(int $n): array {
        $out = [];
        $wan = fn(int $i) => sprintf('198.18.%d.%d', intdiv($i, 250), 1 + $i % 250);
        $lan = fn(int $i) => sprintf('10.%d.%d.0/24', intdiv($i, 250), $i % 250);
        $key = fn(string $s) => base64_encode(str_pad('hs-' . $s, 32, '.'));
        for ($i = 0; $i < $n; $i++) {
            $g = intdiv($i, 10); $hub = $g * 10; $isHub = $i === $hub;
            $proto = ['wireguard', 'ipsec', 'openvpn'][$g % 3];
            $lanIp = preg_replace('~0/24$~', '1', $lan($i));
            $ifs = ['wan' => vfleet_ifc('em0', $wan($i), 24, null, 0, 'WAN'), 'lan' => vfleet_ifc('em1', $lanIp, 24, null, 0, 'LAN')];
            $wg = []; $ipsec = []; $ovpn = [];
            $spokes = $isHub ? range($hub + 1, min($n - 1, $hub + 9)) : [];
            $tunAddr = fn(int $s, bool $hubSide) => sprintf('172.%d.%d.%d', 16 + intdiv($s, 16384) % 16, intdiv($s, 64) % 256, ($s % 64) * 4 + ($hubSide ? 1 : 2));
            if ($proto === 'wireguard') {
                $peers = [];
                foreach ($isHub ? $spokes : [$i] as $s) {
                    $peers[] = ['id' => "p{$s}", 'name' => "to-{$s}", 'enabled' => true, 'public_key' => $isHub ? $key("wg{$s}") : $key("wg{$hub}"),
                        'has_psk' => false, 'allowed_ips' => [$tunAddr($s, !$isHub) . '/32', $lan($isHub ? $s : $hub)],
                        'endpoint' => $isHub ? null : $wan($hub), 'endpoint_port' => $isHub ? '' : '51820', 'keepalive' => '25', 'instance' => 'wg0'];
                }
                $addrs = $isHub ? array_map(fn($s) => $tunAddr($s, true) . '/30', $spokes ?: [$i]) : [$tunAddr($i, false) . '/30'];
                $wg = ['instances' => [['id' => 'wg0', 'name' => 'wg0', 'interface' => 'wg0', 'enabled' => true, 'public_key' => $key("wg{$i}"),
                    'listen_port' => '51820', 'addresses' => $addrs, 'mtu' => '', 'disable_routes' => false, 'peer_ids' => []]], 'peers' => $peers];
            } elseif ($proto === 'ipsec') {
                $p1 = []; $p2 = [];
                foreach ($isHub ? $spokes : [$i] as $k => $s) {
                    $ike = (string)($k + 1);
                    $other = $isHub ? $s : $hub;
                    $p1[] = ['ikeid' => $ike, 'enabled' => true, 'iketype' => 'ikev2', 'interface' => 'wan', 'remote_gateway' => $wan($other),
                        'auth_method' => 'pre_shared_key', 'my_id' => "fqdn:fw{$i}.example.net", 'peer_id' => "fqdn:fw{$other}.example.net",
                        'mobile' => false, 'has_psk' => true, 'description' => "to-{$other}"];
                    $p2[] = ['ikeid' => $ike, 'uniqid' => "u{$ike}", 'reqid' => null, 'enabled' => true, 'mode' => 'tunnel',
                        'local' => ['type' => 'network', 'cidr' => $lan($i)], 'remote' => ['type' => 'network', 'cidr' => $lan($other)],
                        'nat_local' => null, 'description' => 'lan'];
                }
                $ipsec = ['phase1' => $p1, 'phase2' => $p2];
            } else {
                $srv = []; $cli = [];
                foreach ($isHub ? $spokes : [$i] as $s) {
                    $o = ['id' => (string)$s, 'vpnid' => (string)$s, 'role' => $isHub ? 'server' : 'client', 'enabled' => true, 'mode' => 'p2p_tls',
                        'protocol' => 'UDP4', 'port' => (string)(20000 + $s), 'remote' => $isHub ? [] : [$wan($hub)], 'interface' => 'wan',
                        'tunnel_network' => sprintf('10.250.%d.%d/30', intdiv($s, 64) % 256, ($s % 64) * 4), 'tunnel_network6' => '',
                        'local_networks' => [$lan($i)], 'remote_networks' => [$lan($isHub ? $s : $hub)], 'local_networks6' => [], 'remote_networks6' => [],
                        'description' => "ovpn-{$s}"];
                    if ($isHub) { $srv[] = $o; } else { $cli[] = $o; }
                }
                $ovpn = ['servers' => $srv, 'clients' => $cli];
            }
            $out[] = vfleet_device($i + 1, sprintf('hs-%04d.example.net', $i), vfleet_cfg($ifs, $wg, $ipsec, $ovpn), ['customer_id' => 1 + $g % 7]);
        }
        return $out;
    }
}
