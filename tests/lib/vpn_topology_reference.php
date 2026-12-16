<?php
/**
 * REFERENCE IMPLEMENTATION - do not use in product code, do not "fix".
 *
 * Verbatim copies of vpn_match_endpoints(), vpn_build_topology() (inc/vpn/topology.php) and vpn_diagnose()
 * (inc/vpn/diagnostics.php) as they were at 3.124.0 (main 40d8298), before vpn.topology_scale replaced their
 * pairwise loops with indexed lookups. Only the function names differ (vpn_ref_*), and vpn_ref_build_topology()
 * calls vpn_ref_match_endpoints(). The shared helpers (vpn_pair_score(), vpn_build_endpoints(), ...) are the live
 * ones, which that change did not touch.
 *
 * tests/vpn_topology_scale_test.php runs this reference and the live code on the same inputs and requires
 * byte-identical output. It is quadratic (and the one-sided WireGuard check cubic) in the number of endpoints:
 * keep the inputs it is given small enough for CI.
 */
require_once dirname(__DIR__, 2) . '/inc/vpn/topology.php';
require_once dirname(__DIR__, 2) . '/inc/vpn/diagnostics.php';

if (!function_exists('vpn_ref_match_endpoints')) {
    /**
     * @param array[] $endpoints all endpoints, keyed by endpoint key
     * @param array   $devices   id => device
     * @param array   $idx       vpn_pairings_index()
     * @return array{links:array, ambiguous:array, suggestions:array}
     */
    function vpn_ref_match_endpoints(array $endpoints, array $devices, array $idx): array {
        $owners = [];
        $addresses = [];
        foreach ($devices as $id => $d) {
            $addresses[$id] = vpn_device_addresses($d);
            foreach ($addresses[$id] as $ad) { $owners[$ad] = ($owners[$ad] ?? 0) + 1; }
        }
        $cands = [];                       // key => [ [other, score, evidence] ]
        $byKey = $endpoints;
        $keys = array_keys($endpoints);
        $n = count($keys);
        // Pairwise, but only within a protocol and between endpoints with configuration: vpn_pair_score() gives 0 to
        // any other pair, which is below VPN_SUGGEST_THRESHOLD. Pairs are visited in the same order as before (i, then
        // increasing j), so candidate lists and ties come out identical; device addresses are computed once per device
        // instead of twice per pair (performance review 2026-12-15).
        $same = [];                        // protocol => positions (ascending) of endpoints with configuration
        foreach ($keys as $pos => $k) {
            if (!empty($endpoints[$k]['config_present'])) { $same[$endpoints[$k]['protocol']][] = $pos; }
        }
        $after = [];                       // position => index of the next entry in its protocol list
        foreach ($same as $list) { foreach ($list as $ix => $pos) { $after[$pos] = $ix + 1; } }
        for ($i = 0; $i < $n; $i++) {
            if (!isset($after[$i])) { continue; }
            $list = $same[$endpoints[$keys[$i]]['protocol']];
            for ($jx = $after[$i], $m = count($list); $jx < $m; $jx++) {
                $j = $list[$jx];
                $a = $endpoints[$keys[$i]]; $b = $endpoints[$keys[$j]];
                if ($a['firewall_id'] === $b['firewall_id'] || $a['protocol'] !== $b['protocol']) { continue; }
                [$x, $y] = vpn_pair_key($a['key'], $b['key']);
                if (isset($idx['unpair'][$x . "\0" . $y])) { continue; }
                $r = vpn_pair_score($a, $b, $devices[$a['firewall_id']], $devices[$b['firewall_id']], $owners, $addresses);
                if ($r['score'] < VPN_SUGGEST_THRESHOLD) { continue; }
                $cands[$a['key']][] = ['other' => $b['key'], 'score' => $r['score'], 'evidence' => $r['evidence']];
                $cands[$b['key']][] = ['other' => $a['key'], 'score' => $r['score'], 'evidence' => $r['evidence']];
            }
        }

        $links = []; $used = [];
        // Operator pairings first: they win and make both ends exclusive.
        foreach ($idx['pair'] as $row) {
            $a = $row['endpoint_a']; $b = $row['endpoint_b'];
            if (!isset($byKey[$a], $byKey[$b]) || isset($used[$a]) || isset($used[$b])) { continue; }
            $ev = ['Paired by an operator' . (!empty($row['created_by']) ? ' (' . $row['created_by'] . ')' : '')
                   . (!empty($row['note']) ? ': ' . $row['note'] : '') . '.'];
            $auto = vpn_pair_score($byKey[$a], $byKey[$b], $devices[$byKey[$a]['firewall_id']], $devices[$byKey[$b]['firewall_id']], $owners);
            foreach ($auto['evidence'] as $e) { $ev[] = 'Configuration also shows: ' . $e; }
            $links[] = ['a' => $a, 'b' => $b, 'basis' => 'manual', 'score' => max(100, $auto['score']),
                        'evidence' => $ev, 'confidence' => 'operator'];
            $used[$a] = $used[$b] = true;
        }

        $best = [];
        foreach ($cands as $k => $list) {
            if (isset($used[$k])) { continue; }
            $list = array_values(array_filter($list, fn($c) => !isset($used[$c['other']])));
            usort($list, fn($p, $q) => $q['score'] <=> $p['score']);
            $best[$k] = $list;
        }
        $ambiguous = []; $suggestions = [];
        foreach ($best as $k => $list) {
            if (!$list) { continue; }
            $top = $list[0];
            $ok = $top['score'] >= VPN_PAIR_THRESHOLD
               && (!isset($list[1]) || $top['score'] - $list[1]['score'] >= VPN_PAIR_MARGIN)
               && isset($best[$top['other']][0]) && $best[$top['other']][0]['other'] === $k
               && (!isset($best[$top['other']][1]) || $best[$top['other']][0]['score'] - $best[$top['other']][1]['score'] >= VPN_PAIR_MARGIN);
            if ($ok) {
                if (strcmp($k, $top['other']) < 0) {
                    $ev = $top['evidence'];
                    $links[] = ['a' => $k, 'b' => $top['other'], 'basis' => 'inferred', 'score' => $top['score'],
                                'evidence' => $ev, 'confidence' => $top['score'] >= 100 ? 'high' : ($top['score'] >= 80 ? 'medium' : 'low')];
                }
                continue;
            }
            $ambiguous[$k] = array_map(fn($c) => ['key' => $c['other'], 'score' => $c['score'], 'evidence' => $c['evidence']], $list);
        }
        return ['links' => $links, 'ambiguous' => $ambiguous];
    }
}

if (!function_exists('vpn_ref_build_topology')) {
    /**
     * Build the full model from devices.
     *
     * @param array[] $devices  see vpn_collect_device()
     * @param array[] $pairings rows of vpn_peer_pairings
     * @param array   $opts     now, probes (endpoint key => {outcome, at}), thresholds
     */
    function vpn_ref_build_topology(array $devices, array $pairings = [], array $opts = []): array {
        $now = $opts['now'] ?? time();
        $idx = vpn_pairings_index($pairings);
        $thr = $opts['thresholds'] ?? vpn_thresholds();
        $byId = [];
        foreach ($devices as $d) { $byId[$d['id']] = $d; }

        $endpoints = [];
        foreach ($byId as $d) {
            foreach (vpn_build_endpoints($d) as $ep) {
                if (isset($idx['classify'][$ep['key']])) {
                    $c = $idx['classify'][$ep['key']];
                    if (in_array($c, ['site_to_site', 'remote_access', 'unknown'], true)) { $ep['role'] = $c; }
                    $ep['classified'] = $c; $ep['role_source'] = 'operator';
                    $ep['role_reason'] = 'Classified by an operator as ' . str_replace('_', ' ', $c) . '.';
                }
                $ep['state'] = vpn_endpoint_state($ep, [
                    'now' => $now, 'thresholds' => $thr, 'telemetry_at' => $d['telemetry_at'] ?? null,
                    'probe' => $opts['probes'][$ep['key']] ?? null,
                ]);
                $endpoints[$ep['key']] = $ep;
            }
        }

        $match = vpn_ref_match_endpoints($endpoints, $byId, $idx);
        $tunnels = []; $inLink = [];
        $mk = function (array $eps) {
            $k = array_column($eps, 'key'); sort($k);
            return substr(sha1(implode('~', $k)), 0, 12);
        };

        foreach ($match['links'] as $l) {
            $a = $endpoints[$l['a']]; $b = $endpoints[$l['b']];
            $inLink[$a['key']] = $inLink[$b['key']] = true;
            $observed = false;
            if ($l['basis'] !== 'manual') {
                foreach ([$a, $b] as $e) {
                    $r = $e['runtime'] ?? null;
                    if ($r && (vpn_ts($r['latest_handshake'] ?? null) !== null
                        || in_array(strtolower((string)($r['status'] ?? '')), ['up', 'connected', 'established'], true))) { $observed = true; }
                }
            }
            $relationship = $l['basis'] === 'manual' ? 'manual' : ($observed ? 'observed' : 'inferred');
            $sa = $a['state']; $sb = $b['state'];
            $combined = vpn_combine_states($sa['state'], $sb['state']);
            $kind = ($a['role'] === 'remote_access' && $b['role'] === 'remote_access') ? 'remote_access' : 'site_to_site';
            $tunnels[] = [
                'id' => $mk([$a, $b]), 'kind' => $kind, 'protocol' => $a['protocol'],
                'name' => $a['firewall_name'] . ' <-> ' . $b['firewall_name'],
                'relationship' => $relationship, 'match_score' => $l['score'], 'confidence' => $l['confidence'],
                'a' => $a, 'b' => $b, 'state' => $combined, 'state_a' => $sa, 'state_b' => $sb,
                'partial' => false, 'evidence' => $l['evidence'],
                'firewall_ids' => [$a['firewall_id'], $b['firewall_id']],
            ];
        }

        foreach ($endpoints as $key => $e) {
            if (isset($inLink[$key])) { continue; }
            $kind = null; $evidence = []; $relationship = 'inferred'; $conf = 'medium';
            $classified = $e['classified'] ?? null;
            if ($classified === 'external') {
                $kind = 'external'; $relationship = 'manual'; $evidence[] = 'Marked as an external peer by an operator.'; $conf = 'operator';
            } elseif ($e['role'] === 'remote_access') {
                $kind = 'remote_access'; $evidence[] = 'Role: ' . $e['role_reason'] . '.';
            } elseif (isset($match['ambiguous'][$key])) {
                $kind = 'ambiguous'; $conf = 'low';
                $evidence[] = 'Several managed endpoints could be the other end, or the evidence is not decisive; nothing was merged.';
                foreach (array_slice($match['ambiguous'][$key], 0, 4) as $c) {
                    $o = $endpoints[$c['key']] ?? null;
                    $evidence[] = sprintf('Candidate: %s / %s (score %d). %s', $o['firewall_name'] ?? '?', $o['name'] ?? '?', $c['score'], implode(' ', $c['evidence']));
                }
            } elseif (!$e['config_present']) {
                $kind = 'unknown'; $conf = 'low'; $evidence[] = $e['role_reason'] . '.';
            } else {
                $host = $e['remote_ids']['host'] ?? null;
                $managedAddr = false;
                if ($host) {
                    foreach ($byId as $d) {
                        if ($d['id'] !== $e['firewall_id'] && in_array($host, vpn_device_addresses($d), true)) { $managedAddr = true; }
                    }
                }
                $hasIdentity = $host || !empty($e['remote_ids']['public_key']) || !empty($e['remote_ids']['gateway']);
                if ($managedAddr) {
                    $kind = 'ambiguous'; $conf = 'low';
                    $evidence[] = 'The remote address belongs to a managed firewall but no key, identity or selector confirms it is the other end of this tunnel. Pair it manually if it is.';
                } elseif ($hasIdentity) {
                    $kind = 'external'; $evidence[] = 'No managed endpoint matches the remote identity; treated as an external (unmanaged) peer. Its state is not observable.';
                } else {
                    $kind = 'unknown'; $conf = 'low'; $evidence[] = 'The configuration names no remote endpoint or key.';
                }
            }
            $tunnels[] = [
                'id' => $mk([$e]), 'kind' => $kind, 'protocol' => $e['protocol'],
                'name' => $e['firewall_name'] . ' / ' . $e['name'],
                'relationship' => $relationship, 'match_score' => 0, 'confidence' => $conf,
                'a' => $e, 'b' => null, 'state' => $e['state']['state'], 'state_a' => $e['state'], 'state_b' => null,
                'partial' => true, 'evidence' => $evidence, 'firewall_ids' => [$e['firewall_id']],
            ];
        }

        foreach ($tunnels as &$t) {
            $t['customer_ids'] = []; $t['site_ids'] = []; $t['platforms'] = [];
            foreach ($t['firewall_ids'] as $fid) {
                $d = $byId[$fid];
                $t['customer_ids'][] = $d['customer_id'] ?? null; $t['site_ids'][] = $d['site_id'] ?? null;
                $t['platforms'][] = $d['platform'] ?? 'unknown';
            }
            $t['collected'] = [];
            foreach (['a' => 0, 'b' => 1] as $side => $i) {
                if (empty($t[$side])) { continue; }
                $d = $byId[$t['firewall_ids'][$i] ?? $t['firewall_ids'][0]];
                $t['collected'][$side] = [
                    'config_time' => $d['config_time'] ?? null, 'telemetry_at' => $d['telemetry_at'] ?? null,
                    'source' => $t[$side]['source'],
                ];
            }
        }
        unset($t);
        usort($tunnels, fn($x, $y) => strcmp($x['name'], $y['name']));

        return [
            'generated_at' => $now,
            'tunnels' => $tunnels,
            'devices' => array_values(array_map(fn($d) => [
                'id' => $d['id'], 'hostname' => $d['hostname'] ?? '', 'customer_id' => $d['customer_id'] ?? null,
                'customer_name' => $d['customer_name'] ?? null, 'site_id' => $d['site_id'] ?? null,
                'site_name' => $d['site_name'] ?? null, 'platform' => $d['platform'] ?? 'unknown',
                'platform_label' => $d['platform_label'] ?? ($d['platform'] ?? 'unknown'),
                'config_time' => $d['config_time'] ?? null, 'config_error' => $d['config_error'] ?? null,
                'has_config' => !empty($d['config']), 'telemetry_at' => $d['telemetry_at'] ?? null,
            ], $byId)),
            'endpoints' => $endpoints,
            'ambiguous' => $match['ambiguous'],
        ];
    }
}

if (!function_exists('vpn_ref_diagnose')) {
    /**
     * @param array $topology vpn_build_topology()
     * @param array $devices  devices by id (or list)
     * @return array[] findings, most severe first
     */
    function vpn_ref_diagnose(array $topology, array $devices, array $opts = []): array {
        $now = $opts['now'] ?? time();
        $byId = [];
        foreach ($devices as $d) { $byId[$d['id']] = $d; }
        $F = [];
        $epTunnel = [];
        foreach ($topology['tunnels'] as $t) {
            $epTunnel[$t['a']['key']] = $t['id'];
            if ($t['b']) { $epTunnel[$t['b']['key']] = $t['id']; }
        }
        $name = fn($id) => $byId[$id]['hostname'] ?? ('#' . $id);
        $cfgOf = fn($id) => $byId[$id]['config'] ?? null;

        // ---- data gaps ------------------------------------------------------
        foreach ($byId as $id => $d) {
            if (empty($d['config'])) {
                $F[] = vpn_finding(['type' => 'data_gap', 'severity' => 'info', 'key' => "nocfg$id",
                    'title' => $name($id) . ': no configuration snapshot',
                    'explanation' => 'Without a parsed backup this firewall contributes only runtime telemetry; configuration-based checks and peer matching skip it.',
                    'evidence' => [$d['config_error'] ?? 'No backup available.'], 'basis' => 'observed', 'confidence' => 'high',
                    'limitation' => 'Topology for this firewall is partial.', 'next_step' => 'Take a configuration backup from the firewall, then refresh the topology.',
                    'affected' => ['firewalls' => [$id]], 'freshness' => vpn_freshness($byId, [$id])]);
            }
        }

        // ---- subnet overlap within routing domains --------------------------
        // Family-aware since vpn.ipv6_routes: IPv4 and IPv6 prefixes are each
        // compared within their own family (vpn_net_overlap(), inet_pton bytes),
        // so an IPv6 prefix is never compared with an IPv4 one.
        $comps = vpn_diag_components($topology);
        foreach ($comps as $members) {
            if (count($members) < 2) { continue; }
            $custs = array_unique(array_filter(array_map(fn($id) => $byId[$id]['customer_id'] ?? null, $members)));
            if (count($custs) > 1) {
                $F[] = vpn_finding(['type' => 'cross_customer_domain', 'severity' => 'warning', 'key' => 'cc' . implode(',', $members),
                    'title' => 'A tunnel joins firewalls of different customers',
                    'explanation' => 'These firewalls are in one routing domain, so subnet reuse across them stops being harmless and customer separation depends entirely on tunnel policy.',
                    'evidence' => array_map(fn($id) => $name($id) . ' (customer ' . ($byId[$id]['customer_name'] ?? 'unassigned') . ')', $members),
                    'basis' => 'configured', 'confidence' => 'high', 'limitation' => 'Intentional shared-services links are possible.',
                    'next_step' => 'Confirm the link is intended and review the filter rules on the tunnel interfaces.',
                    'affected' => ['firewalls' => $members], 'freshness' => vpn_freshness($byId, $members)]);
            }
            foreach ([4, 6] as $fam) {
                $nets = [];
                foreach ($members as $id) {
                    foreach (vpn_diag_protected($cfgOf($id), $fam) as $n) { $nets[] = $n + ['fw' => $id]; }
                }
                $cnt = count($nets);
                for ($i = 0; $i < $cnt; $i++) {
                    for ($j = $i + 1; $j < $cnt; $j++) {
                        $x = $nets[$i]; $y = $nets[$j];
                        if ($x['fw'] === $y['fw'] || !vpn_net_overlap($x['network'], $y['network'])) { continue; }
                        $nat = [];
                        foreach ([$x['fw'], $y['fw']] as $fid) {
                            foreach (($cfgOf($fid)['nat']['one_to_one'] ?? []) as $o) {
                                if (!empty($o['enabled']) && (vpn_net_overlap((string)($o['internal'] ?? ''), $x['network']) || vpn_net_overlap((string)($o['external'] ?? ''), $x['network']))) {
                                    $nat[] = $name($fid) . ' has 1:1 NAT for ' . ($o['internal'] ?? '?') . ' -> ' . ($o['external'] ?? '?');
                                }
                            }
                        }
                        foreach ($topology['endpoints'] as $ep) {
                            if (in_array($ep['firewall_id'], [$x['fw'], $y['fw']], true)) {
                                foreach ($ep['selectors'] as $s) {
                                    if (!empty($s['nat_local'])) { $nat[] = $name($ep['firewall_id']) . ' phase 2 translates local ' . $s['nat_local']; }
                                }
                            }
                        }
                        $F[] = vpn_finding(['type' => 'subnet_overlap', 'severity' => $nat ? 'info' : 'critical', 'key' => $x['fw'] . $x['network'] . $y['fw'] . $y['network'],
                            'title' => sprintf('Overlapping subnets in one routing domain: %s %s vs %s %s', $name($x['fw']), $x['network'], $name($y['fw']), $y['network']),
                            'explanation' => 'These firewalls are joined by tunnels, so a host in one range cannot be told apart from a host in the other when traffic is routed between sites.'
                                . ($nat ? ' NAT is configured, which may already translate one side.' : ''),
                            'evidence' => array_merge([
                                sprintf('%s interface %s: %s', $name($x['fw']), $x['iface'], $x['network']),
                                sprintf('%s interface %s: %s', $name($y['fw']), $y['iface'], $y['network']),
                                'Routing domain: ' . implode(', ', array_map($name, $members))], $nat),
                            'basis' => 'configured', 'confidence' => $nat ? 'low' : 'high',
                            'limitation' => 'Only tunnels the topology matched are treated as connections; routed links through external devices are not seen.'
                                . ($fam === 6 ? ' IPv6 prefixes assigned at runtime (DHCPv6, SLAAC, tracking) are not in the configuration and are not compared.' : ''),
                            'next_step' => 'Run a traceroute' . ($fam === 6 ? ' (IPv6)' : '') . ' from each site to a host in the overlapping range, or plan NAT / renumbering.',
                            'affected' => ['firewalls' => [$x['fw'], $y['fw']], 'tunnels' => []],
                            'freshness' => vpn_freshness($byId, [$x['fw'], $y['fw']])]);
                    }
                }
            }
        }
        // A remote network that overlaps a local one on the SAME firewall.
        foreach ($topology['endpoints'] as $ep) {
            $cfg = $cfgOf($ep['firewall_id']);
            if (!$cfg || !$ep['config_present'] || !$ep['enabled']) { continue; }
            foreach ([4, 6] as $fam) {
                $local = array_column(vpn_diag_protected($cfg, $fam), 'network');
                foreach (vpn_ep_fam($ep, 'remote_networks', $fam) as $r) {
                    foreach ($local as $l) {
                        if (!vpn_net_overlap($r, $l)) { continue; }
                        $nat = array_filter($ep['selectors'], fn($s) => !empty($s['nat_local']));
                        $F[] = vpn_finding(['type' => 'subnet_overlap', 'severity' => $nat ? 'info' : 'critical',
                            'key' => $ep['key'] . $r . $l,
                            'title' => sprintf('%s: tunnel "%s" routes %s, which overlaps local %s', $ep['firewall_name'], $ep['name'], $r, $l),
                            'explanation' => 'The firewall would be asked to reach the same range both locally and through the tunnel.',
                            'evidence' => [($ep['protocol'] === 'wireguard' ? 'AllowedIPs' : 'Remote network') . ' ' . $r, 'Local interface network ' . $l],
                            'basis' => 'configured', 'confidence' => $ep['local_networks_basis'] === 'configured' ? 'high' : 'medium',
                            'limitation' => 'The local network list is inferred from interface addresses for WireGuard/OpenVPN.',
                            'next_step' => 'Compare against the remote site\'s actual LAN and the firewall routing table.',
                            'affected' => ['firewalls' => [$ep['firewall_id']], 'tunnels' => array_filter([$epTunnel[$ep['key']] ?? null])],
                            'freshness' => vpn_freshness($byId, [$ep['firewall_id']])]);
                    }
                }
            }
        }

        $warned = [];
        // ---- routes ---------------------------------------------------------
        foreach ($topology['endpoints'] as $ep) {
            $cfg = $cfgOf($ep['firewall_id']);
            if (!$cfg || !$ep['config_present'] || !$ep['enabled'] || $ep['role'] === 'remote_access') { continue; }
            $gw = [];
            foreach (($cfg['gateways'] ?? []) as $g) { $gw[(string)$g['name']] = $g; }
            $tunnelIfs = $ep['tunnel_ifaces'];
            $tid = $epTunnel[$ep['key']] ?? null;
            foreach ([4, 6] as $fam) {
            // Static routes of this family only: an IPv6 route is never judged against an IPv4 network.
            $routes = array_filter($cfg['routes'] ?? [], fn($r) => !empty($r['enabled']) && vpn_diag_family($r['network'] ?? '') === $fam);
            $v6 = $fam === 6 ? ' (IPv6)' : '';
            foreach (vpn_ep_fam($ep, 'remote_networks', $fam) as $n) {
                if (vpn_net_is_host($n)) { continue; }
                foreach ($routes as $r) {
                    if (!vpn_net_overlap($r['network'], $n)) { continue; }
                    $g = $gw[$r['gateway']] ?? null;
                    $ifc = $g['interface'] ?? null;
                    if ($g && $ifc && !in_array($ifc, $tunnelIfs, true) && !in_array($ifc, ['wireguard', 'ipsec', 'openvpn', 'enc0'], true)) {
                        $F[] = vpn_finding(['type' => 'route_conflict', 'severity' => 'warning', 'key' => $ep['key'] . $n . $r['network'],
                            'title' => sprintf('%s: static route for %s bypasses tunnel "%s"', $ep['firewall_name'], $r['network'], $ep['name']),
                            'explanation' => 'A static route sends traffic for a network the tunnel is meant to carry out through a different gateway, so replies or requests may leave the tunnel.',
                            'evidence' => [sprintf('Tunnel remote network %s', $n), sprintf('Static route %s via gateway %s (interface %s)', $r['network'], $r['gateway'], $ifc)],
                            'basis' => 'configured', 'confidence' => 'high',
                            'limitation' => 'Static routes only; dynamic routing (FRR/OSPF/BGP) and policy-based routing rules are not evaluated.',
                            'next_step' => 'Run a traceroute' . $v6 . ' to a host in ' . $n . ' to see which path it takes.',
                            'probe' => $fam === 4 ? ['method' => 'traceroute', 'target' => vpn_first_host($n)] : null,
                            'affected' => ['firewalls' => [$ep['firewall_id']], 'tunnels' => array_filter([$tid])],
                            'freshness' => vpn_freshness($byId, [$ep['firewall_id']])]);
                    }
                }
                if ($ep['protocol'] === 'wireguard' && !empty($ep['details']['disable_routes'])) {
                    $covered = false;
                    foreach ($routes as $r) {
                        $g = $gw[$r['gateway']] ?? null;
                        if (vpn_net_contains($r['network'], $n) && $g && in_array($g['interface'] ?? '', $tunnelIfs, true)) { $covered = true; }
                    }
                    if (!$covered) {
                        $F[] = vpn_finding(['type' => 'route_missing', 'severity' => 'warning', 'key' => $ep['key'] . $n,
                            'title' => sprintf('%s: no route to %s through WireGuard "%s"', $ep['firewall_name'], $n, $ep['name']),
                            'explanation' => 'The WireGuard instance is set not to install routes for AllowedIPs, and no static route sends this network into the tunnel.',
                            'evidence' => ['Instance option "disable routes" is on', 'AllowedIPs contain ' . $n, 'No static route to ' . $n . ' via a tunnel gateway'],
                            'basis' => 'configured', 'confidence' => 'medium',
                            'limitation' => 'Routes added by scripts or dynamic routing are not visible in the snapshot.',
                            'next_step' => 'Check the live routing table (Interfaces > Diagnostics > Routes, or the Routes page when the agent reports it) for ' . $n . '.',
                            'probe' => $fam === 4 ? ['method' => 'traceroute', 'target' => vpn_first_host($n)] : null,
                            'affected' => ['firewalls' => [$ep['firewall_id']], 'tunnels' => array_filter([$tid])],
                            'freshness' => vpn_freshness($byId, [$ep['firewall_id']])]);
                    }
                }
            }
            if ($ep['protocol'] === 'wireguard') {
                // A route into the tunnel for a network that no peer on the instance allows.
                $allowed = [];
                foreach ($topology['endpoints'] as $o) {
                    if ($o['firewall_id'] === $ep['firewall_id'] && $o['protocol'] === 'wireguard' && $o['instance'] === $ep['instance']) {
                        $allowed = array_merge($allowed, vpn_ep_fam($o, 'allowed_ips', $fam));
                    }
                }
                foreach ($routes as $r) {
                    $g = $gw[$r['gateway']] ?? null;
                    if ($g && in_array($g['interface'] ?? '', $tunnelIfs, true) && !vpn_net_list_overlaps($allowed, $r['network'])
                        && !isset($warned[$ep['firewall_id'] . $r['network']])) {
                        $warned[$ep['firewall_id'] . $r['network']] = true;
                        $F[] = vpn_finding(['type' => 'route_not_in_allowedips', 'severity' => 'warning', 'key' => $ep['firewall_id'] . $r['network'],
                            'title' => sprintf('%s: static route %s enters WireGuard but no peer allows it', $ep['firewall_name'], $r['network']),
                            'explanation' => 'WireGuard only sends a packet to a peer whose AllowedIPs contain the destination, so traffic routed here is dropped.',
                            'evidence' => ['Static route ' . $r['network'] . ' via ' . $r['gateway'],
                                           ($fam === 6 ? 'IPv6 AllowedIPs' : 'AllowedIPs') . ' on instance ' . $ep['instance'] . ': ' . implode(', ', $allowed)],
                            'basis' => 'configured', 'confidence' => 'high', 'limitation' => 'Based on the configuration snapshot only.',
                            'next_step' => 'Add the network to the correct peer\'s AllowedIPs (or remove the stale route) after checking with the site owner.',
                            'affected' => ['firewalls' => [$ep['firewall_id']], 'tunnels' => array_filter([$tid])],
                            'freshness' => vpn_freshness($byId, [$ep['firewall_id']])]);
                    }
                }
            }
            }
        }

        // ---- paired-tunnel checks -------------------------------------------
        foreach ($topology['tunnels'] as $t) {
            if ($t['b'] === null) { continue; }
            $a = $t['a']; $b = $t['b'];
            $ids = [$a['firewall_id'], $b['firewall_id']];
            $aff = ['firewalls' => $ids, 'tunnels' => [$t['id']]];
            $fresh = vpn_freshness($byId, $ids);
            $nm = $t['name'];
            if ($t['protocol'] === 'wireguard') {
                foreach ([[$a, $b], [$b, $a]] as [$x, $y]) {
                  foreach ([4, 6] as $fam) {
                    $v6 = $fam === 6 ? 'IPv6 ' : '';
                    // IPv6 is judged only where Y takes part in IPv6 on this tunnel (an IPv6 tunnel address or IPv6
                    // AllowedIPs): an IPv4-only peer next to a dual-stack one is a choice, not a fault.
                    $yDoes = $fam === 4 || vpn_ep_fam($y, 'tunnel_ips', 6) || vpn_ep_fam($y, 'allowed_ips', 6);
                    // X's view of Y: what X sends to Y, and whether Y can answer.
                    $own = array_filter(array_merge(vpn_ep_fam($y, 'local_networks', $fam),
                                                    array_map(fn($ip) => (string)vpn_net_norm($ip), vpn_ep_fam($y, 'tunnel_ips', $fam))));
                    // Y's own IPv6 LAN prefix may be assigned at runtime (DHCPv6, SLAAC, tracking) and so absent from
                    // its configuration; "Y has no such network" cannot be concluded then.
                    $yKnown = $fam === 4 || !vpn_diag_runtime_ipv6($cfgOf($y['firewall_id']));
                    foreach (vpn_ep_fam($x, 'remote_networks', $fam) as $n) {
                        if (vpn_net_is_host($n) && !vpn_net_list_covers($own, $n)) {
                            // A bare host route: judged below only if network-sized.
                            continue;
                        }
                        if ($yKnown && !vpn_net_list_overlaps($own, $n) && !vpn_net_list_overlaps(vpn_ep_fam($y, 'remote_networks', $fam), $n)) {
                            $F[] = vpn_finding(['type' => 'wg_allowedips_mismatch', 'severity' => 'warning', 'key' => $x['key'] . $n,
                                'title' => sprintf('%s sends %s to %s, which has no such network', $x['firewall_name'], $n, $y['firewall_name']),
                                'explanation' => 'The AllowedIPs entry points at a range that does not exist on the other managed firewall (by its interfaces, tunnel addresses or its own peer entries).',
                                'evidence' => [sprintf('%s peer %sAllowedIPs: %s', $x['firewall_name'], $v6, implode(', ', vpn_ep_fam($x, 'allowed_ips', $fam))),
                                               sprintf('%s %slocal networks: %s', $y['firewall_name'], $v6, implode(', ', vpn_ep_fam($y, 'local_networks', $fam)) ?: 'none inferred')],
                                'basis' => 'configured', 'confidence' => 'medium',
                                'limitation' => 'The far side\'s networks are inferred from its interface addresses; networks behind a further router would not show.',
                                'next_step' => 'Confirm the intended remote network with the site, then compare AllowedIPs on both ends.',
                                'affected' => $aff, 'freshness' => $fresh]);
                        }
                    }
                    // Y's AllowedIPs for X must include X's tunnel address, or replies are dropped.
                    foreach ($yDoes ? vpn_ep_fam($x, 'tunnel_ips', $fam) : [] as $ip) {
                        if (!vpn_net_list_covers(vpn_ep_fam($y, 'allowed_ips', $fam), (string)vpn_net_norm($ip))) {
                            $F[] = vpn_finding(['type' => 'wg_allowedips_mismatch', 'severity' => 'critical', 'key' => 'tip' . $y['key'] . $ip,
                                'title' => sprintf('%s does not allow %s\'s tunnel address %s', $y['firewall_name'], $x['firewall_name'], $ip),
                                'explanation' => 'Packets from the peer\'s tunnel address (including tunnel-IP pings and monitoring) arrive from a source the AllowedIPs do not cover, so WireGuard drops them even when the handshake succeeds.',
                                'evidence' => [sprintf('%s peer entry for %s has %sAllowedIPs: %s', $y['firewall_name'], $x['firewall_name'], $v6, implode(', ', vpn_ep_fam($y, 'allowed_ips', $fam))),
                                               sprintf('%s interface address %s', $x['firewall_name'], $ip)],
                                'basis' => 'configured', 'confidence' => 'high', 'limitation' => 'Both configurations must be current.',
                                'next_step' => 'Ping' . ($fam === 6 ? ' (IPv6)' : '') . ' the peer\'s tunnel address from each side.',
                                'probe' => $fam === 4 ? ['method' => 'icmp', 'target' => $ip] : null,
                                'affected' => $aff, 'freshness' => $fresh]);
                        }
                    }
                    // Expected symmetry: X exchanges site networks with Y, but Y's primary LAN is not allowed back.
                    $xHasNet = array_filter(vpn_ep_fam($x, 'remote_networks', $fam), fn($n) => !vpn_net_is_host($n));
                    if ($xHasNet) {
                        foreach (vpn_diag_protected($cfgOf($x['firewall_id']), $fam) as $ln) {
                            if ($ln['iface'] !== 'lan') { continue; }
                            if (!vpn_net_list_overlaps(vpn_ep_fam($y, 'allowed_ips', $fam), $ln['network']) && !vpn_net_list_overlaps(vpn_ep_fam($y, 'remote_networks', $fam), $ln['network'])) {
                                $F[] = vpn_finding(['type' => 'wg_allowedips_mismatch', 'severity' => 'warning', 'key' => 'lan' . $y['key'] . $ln['network'],
                                    'title' => sprintf('%s: %s\'s LAN %s is not in AllowedIPs', $y['firewall_name'], $x['firewall_name'], $ln['network']),
                                    'explanation' => sprintf('%s routes site networks through this tunnel, but %s does not allow %s\'s LAN back, so site-to-site traffic from that LAN would be dropped at %s.', $x['firewall_name'], $y['firewall_name'], $x['firewall_name'], $y['firewall_name']),
                                    'evidence' => [sprintf('%s %sAllowedIPs: %s', $y['firewall_name'], $v6, implode(', ', vpn_ep_fam($y, 'allowed_ips', $fam))), 'Missing: ' . $ln['network']],
                                    'basis' => 'configured', 'confidence' => 'low',
                                    'limitation' => 'Whether that LAN is meant to be reachable is not recorded in the configuration; confirm intent.',
                                    'next_step' => 'Confirm whether ' . $ln['network'] . ' should be reachable from ' . $y['firewall_name'] . '.',
                                    'affected' => $aff, 'freshness' => $fresh]);
                            }
                        }
                    }
                  }
                }
            }

            if ($t['protocol'] === 'ipsec' && $a['selectors'] && $b['selectors']) {
                $m = vpn_selectors_mirror($a['selectors'], $b['selectors']);
                if ($m !== 'exact') {
                    $fmt = fn($ep) => implode('; ', array_map(fn($s) => implode(',', $s['local']) . ' -> ' . implode(',', $s['remote']), $ep['selectors']));
                    $F[] = vpn_finding(['type' => 'ipsec_selector_mismatch', 'severity' => 'critical', 'key' => $t['id'],
                        'title' => sprintf('IPsec phase 2 selectors do not mirror: %s', $nm),
                        'explanation' => 'Each side\'s local network must equal the other side\'s remote network. A mismatch makes the child SA fail to install (or install for only part of the traffic) even though phase 1 is established. IKEv2 traffic-selector narrowing can hide part of this.',
                        'evidence' => [sprintf('%s: %s', $a['firewall_name'], $fmt($a)), sprintf('%s: %s', $b['firewall_name'], $fmt($b)),
                                       $m === 'partial' ? 'Some selectors mirror; others do not.' : 'No selector has a mirror on the other side.'],
                        'basis' => 'configured', 'confidence' => 'high',
                        'limitation' => 'NAT-translated selectors (BINAT) are compared as configured, not as translated.',
                        'next_step' => 'Compare the child SA in the IPsec status on both firewalls; probe a host in each protected network.',
                        'affected' => $aff, 'freshness' => $fresh]);
                }
            }

            // ---- state-based: one-sided establishment, one-way counters -------
            $healthy = ['up', 'idle', 'degraded'];
            $sa = $t['state_a']['state']; $sb = $t['state_b']['state'];
            if ((in_array($sa, $healthy, true) && in_array($sb, ['down', 'disabled'], true))
             || (in_array($sb, $healthy, true) && in_array($sa, ['down', 'disabled'], true))) {
                $F[] = vpn_finding(['type' => 'one_sided', 'severity' => 'warning', 'key' => 'st' . $t['id'],
                    'title' => sprintf('Established on one side only: %s', $nm),
                    'explanation' => 'One firewall reports the tunnel working while the other reports it down or disabled. The tunnel cannot carry traffic both ways.',
                    'evidence' => [sprintf('%s: %s - %s', $a['firewall_name'], $sa, $t['state_a']['reason']), sprintf('%s: %s - %s', $b['firewall_name'], $sb, $t['state_b']['reason'])],
                    'basis' => 'observed', 'confidence' => 'medium',
                    'limitation' => 'Each side\'s telemetry may have a different age.',
                    'next_step' => 'Run a coordinated probe from both ends to see which direction fails.',
                    'affected' => $aff, 'freshness' => $fresh]);
            }
            $ra = $a['runtime'] ?? null; $rb = $b['runtime'] ?? null;
            if ($ra && $rb && $t['protocol'] === 'wireguard'
                && $t['state_a']['state'] !== 'stale' && $t['state_b']['state'] !== 'stale') {
                foreach ([[$a, $b, $ra, $rb], [$b, $a, $rb, $ra]] as [$x, $y, $rx, $ry]) {
                    if ((int)($rx['tx_bytes'] ?? 0) > 4096 && (int)($ry['rx_bytes'] ?? 0) === 0) {
                        $F[] = vpn_finding(['type' => 'asymmetric_routing', 'severity' => 'warning', 'key' => 'ow' . $x['key'],
                            'title' => sprintf('%s transmits but %s receives nothing', $x['firewall_name'], $y['firewall_name']),
                            'explanation' => 'Encrypted packets leave one end and never arrive at the other; typical of an upstream block, wrong endpoint, or the return path taking another route.',
                            'evidence' => [sprintf('%s tx %d B', $x['firewall_name'], $rx['tx_bytes']), sprintf('%s rx %d B', $y['firewall_name'], $ry['rx_bytes'])],
                            'basis' => 'observed', 'confidence' => 'low',
                            'limitation' => 'Counters are cumulative since the interface came up and sampled at different times.',
                            'next_step' => 'Probe in both directions and check the UDP port is reachable on the receiving WAN.',
                            'affected' => $aff, 'freshness' => $fresh]);
                    }
                }
            }
            // The far side returns via a non-tunnel gateway (each family against its own routes).
            foreach ([[$a, $b], [$b, $a]] as [$x, $y]) {
                $cy = $cfgOf($y['firewall_id']);
                if (!$cy) { continue; }
                $gw = [];
                foreach (($cy['gateways'] ?? []) as $g) { $gw[(string)$g['name']] = $g; }
                foreach (($cy['routes'] ?? []) as $r) {
                    $fam = vpn_diag_family($r['network'] ?? '');
                    if (empty($r['enabled']) || $fam === null) { continue; }
                    foreach (vpn_ep_fam($x, 'local_networks', $fam) as $ln) {
                        if (!vpn_net_overlap($r['network'], $ln)) { continue; }
                        $ifc = $gw[$r['gateway']]['interface'] ?? null;
                        if ($ifc && !in_array($ifc, $y['tunnel_ifaces'], true) && !in_array($ifc, ['wireguard', 'ipsec', 'openvpn', 'enc0'], true)) {
                            $F[] = vpn_finding(['type' => 'asymmetric_routing', 'severity' => 'warning', 'key' => 'rt' . $y['key'] . $r['network'],
                                'title' => sprintf('%s returns traffic for %s via %s instead of the tunnel', $y['firewall_name'], $ln, $ifc),
                                'explanation' => 'Requests may arrive through the tunnel while replies leave by another interface: apparent asymmetric routing.',
                                'evidence' => [sprintf('%s static route %s via %s (%s)', $y['firewall_name'], $r['network'], $r['gateway'], $ifc), sprintf('%s protected network %s', $x['firewall_name'], $ln)],
                                'basis' => 'inferred', 'confidence' => 'medium',
                                'limitation' => 'Dynamic routing and policy routing are not evaluated.',
                                'next_step' => 'Traceroute' . ($fam === 6 ? ' (IPv6)' : '') . ' from ' . $y['firewall_name'] . ' to a host in ' . $ln . '.',
                                'probe' => $fam === 4 ? ['method' => 'traceroute', 'target' => vpn_first_host($ln)] : null,
                                'affected' => $aff, 'freshness' => $fresh]);
                        }
                    }
                }
            }
        }

        // ---- one-sided configuration (independent of pairing) ---------------
        foreach ($topology['endpoints'] as $ep) {
            if (!$ep['config_present'] || !$ep['enabled']) { continue; }
            if ($ep['protocol'] === 'wireguard' && !empty($ep['remote_ids']['public_key'])) {
                foreach ($topology['endpoints'] as $o) {
                    if ($o['firewall_id'] === $ep['firewall_id'] || $o['protocol'] !== 'wireguard') { continue; }
                    if (($o['local_ids']['public_key'] ?? null) !== $ep['remote_ids']['public_key']) { continue; }
                    $back = false;
                    foreach ($topology['endpoints'] as $p) {
                        if ($p['firewall_id'] === $o['firewall_id'] && $p['protocol'] === 'wireguard'
                            && ($p['remote_ids']['public_key'] ?? null) === ($ep['local_ids']['public_key'] ?? '-')) { $back = true; }
                    }
                    if (!$back) {
                        $F[] = vpn_finding(['type' => 'one_sided', 'severity' => 'warning', 'key' => 'cfg' . $ep['key'],
                            'title' => sprintf('%s has a peer for %s, but %s has none for it', $ep['firewall_name'], $o['firewall_name'], $o['firewall_name']),
                            'explanation' => 'WireGuard authenticates both ways. Without a peer entry carrying this firewall\'s public key, the far side rejects the handshake.',
                            'evidence' => [sprintf('%s peer "%s" uses the public key of %s\'s interface', $ep['firewall_name'], $ep['name'], $o['firewall_name']),
                                           sprintf('%s has no peer with %s\'s public key', $o['firewall_name'], $ep['firewall_name'])],
                            'basis' => 'configured', 'confidence' => 'high',
                            'limitation' => 'Based on configuration snapshots that may differ in age.',
                            'next_step' => 'Check the peer list on ' . $o['firewall_name'] . ' and the age of its configuration snapshot.',
                            'affected' => ['firewalls' => [$ep['firewall_id'], $o['firewall_id']], 'tunnels' => array_filter([$epTunnel[$ep['key']] ?? null])],
                            'freshness' => vpn_freshness($byId, [$ep['firewall_id'], $o['firewall_id']])]);
                    }
                }
            }
        }

        // ---- NAT, policy, MTU per endpoint ---------------------------------
        foreach ($topology['endpoints'] as $ep) {
            $cfg = $cfgOf($ep['firewall_id']);
            if (!$cfg || !$ep['config_present'] || !$ep['enabled']) { continue; }
            $tid = $epTunnel[$ep['key']] ?? null;
            $aff = ['firewalls' => [$ep['firewall_id']], 'tunnels' => array_filter([$tid])];
            $fresh = vpn_freshness($byId, [$ep['firewall_id']]);
            $ifs = $ep['tunnel_ifaces'];

            // NAT on tunnel traffic without a covering no-NAT rule.
            $rules = $cfg['nat']['outbound']['rules'] ?? [];
            foreach ($rules as $i => $r) {
                if (!empty($r['nonat']) || empty($r['enabled']) || !in_array((string)$r['interface'], $ifs, true)) { continue; }
                $covered = false;
                foreach (array_slice($rules, 0, $i) as $p) {
                    if (!empty($p['nonat']) && !empty($p['enabled']) && in_array((string)$p['interface'], array_merge($ifs, ['']), true)) { $covered = true; }
                }
                if ($covered) { continue; }
                $F[] = vpn_finding(['type' => 'nat_interference', 'severity' => 'warning', 'key' => $ep['key'] . $i,
                    'title' => sprintf('%s: outbound NAT translates traffic leaving tunnel interface %s', $ep['firewall_name'], $r['interface']),
                    'explanation' => 'Traffic crossing "' . $ep['name'] . '" is source-translated, so the far side sees the tunnel address instead of the real client. Selectors, AllowedIPs, and return routing that expect the original source can then fail.',
                    'evidence' => [sprintf('Outbound NAT rule #%d on %s (mode %s): %s', $i + 1, $r['interface'], $cfg['nat']['outbound']['mode'] ?? '?', $r['description'] ?? 'no description'),
                                   'No earlier enabled no-NAT rule on that interface'],
                    'basis' => 'configured', 'confidence' => in_array($cfg['nat']['outbound']['mode'] ?? '', ['manual', 'hybrid', 'advanced'], true) ? 'high' : 'medium',
                    'limitation' => 'Rule matching on source/destination is not evaluated; automatic NAT is not expanded.',
                    'next_step' => 'Review the outbound NAT rule; add a no-NAT rule for the tunnel networks if translation is not intended.',
                    'affected' => $aff, 'freshness' => $fresh]);
            }
            foreach (($cfg['nat']['one_to_one'] ?? []) as $o) {
                if (!empty($o['enabled']) && in_array((string)$o['interface'], $ifs, true)) {
                    $F[] = vpn_finding(['type' => 'nat_interference', 'severity' => 'info', 'key' => $ep['key'] . '11' . ($o['external'] ?? ''),
                        'title' => sprintf('%s: 1:1 NAT on tunnel interface %s', $ep['firewall_name'], $o['interface']),
                        'explanation' => '1:1 NAT rewrites addresses on this tunnel; peers must use the translated addresses.',
                        'evidence' => [sprintf('%s <-> %s', $o['internal'] ?? '?', $o['external'] ?? '?')],
                        'basis' => 'configured', 'confidence' => 'medium', 'limitation' => 'Informational.',
                        'next_step' => 'Confirm both ends agree on the translated ranges.', 'affected' => $aff, 'freshness' => $fresh]);
                }
            }

            // MTU / MSS: possible only.
            if ($ep['protocol'] === 'wireguard' && ($ep['details']['mtu'] ?? '') !== '' && (int)$ep['details']['mtu'] > 1420) {
                $F[] = vpn_finding(['type' => 'mtu_mss', 'severity' => 'info', 'key' => 'mtu' . $ep['key'],
                    'title' => sprintf('%s: WireGuard MTU %d is above the usual 1420', $ep['firewall_name'], (int)$ep['details']['mtu']),
                    'explanation' => 'WireGuard adds about 80 bytes over IPv4 (more over IPv6 or PPPoE). A larger interface MTU can fragment or black-hole large packets while small pings and handshakes still work. This is a possibility to confirm, not a finding of fault.',
                    'evidence' => ['Configured MTU ' . $ep['details']['mtu']],
                    'basis' => 'inferred', 'confidence' => 'low',
                    'limitation' => 'The path MTU is not known from configuration. Confirm with a don\'t-fragment ping of increasing size.',
                    'next_step' => 'Send a don\'t-fragment ICMP probe at size 1372 and 1420 across the tunnel and compare.',
                    'probe' => ['method' => 'icmp', 'target' => null, 'size' => 1372],
                    'affected' => $aff, 'freshness' => $fresh]);
            }

            // Policy on the tunnel interface.
            if (!$cfg['filter_rules']) { continue; }
            $onTunnel = array_values(array_filter($cfg['filter_rules'], fn($r) => !empty($r['enabled'])
                && (array_intersect($r['interface'] ?? [], $ifs) || (!empty($r['floating']) && empty($r['interface'])))));
            if (!$onTunnel) {
                $F[] = vpn_finding(['type' => 'policy', 'severity' => 'warning', 'key' => 'nopass' . $ep['key'],
                    'title' => sprintf('%s: no firewall rules on tunnel interface(s) %s', $ep['firewall_name'], implode(', ', $ifs)),
                    'explanation' => 'Traffic arriving from the tunnel is denied by default when no rule passes it.',
                    'evidence' => ['Rules scanned: ' . count($cfg['filter_rules']), 'Interfaces checked: ' . implode(', ', $ifs)],
                    'basis' => 'configured', 'confidence' => 'medium',
                    'limitation' => 'Interface-group membership and automatic rules (e.g. OPNsense VPN defaults) are not resolved.',
                    'next_step' => 'Open the rule list for the tunnel interface, then probe a protected host to see whether it answers.',
                    'affected' => $aff, 'freshness' => $fresh]);
                continue;
            }
            foreach ($onTunnel as $r) {
                if (strtolower((string)$r['action']) === 'pass') { break; }   // first pass ends the "blocked before any pass" window
                // Both families: vpn_net_overlap() compares a rule's IPv6 network with IPv6 tunnel networks only.
                $nets = array_merge($ep['remote_networks'], $ep['local_networks'],
                                    vpn_ep_fam($ep, 'remote_networks', 6), vpn_ep_fam($ep, 'local_networks', 6));
                $src = $r['source']['net'] ?? 'any';
                $dstNet = $r['destination']['net'] ?? 'any';
                $dstHit = $dstNet === 'any' || (vpn_net($dstNet) && vpn_net_list_overlaps($nets, $dstNet));
                $broad = in_array(strtolower((string)($r['protocol'] ?? 'any')), ['any', ''], true) && empty($r['destination']['port']);
                if (($src === 'any' || vpn_net_list_overlaps($nets, (string)$src)) && $dstHit && $broad) {
                    $F[] = vpn_finding(['type' => 'policy', 'severity' => 'warning', 'key' => 'blk' . $ep['key'] . ($r['id'] ?? ''),
                        'title' => sprintf('%s: a block rule precedes any pass rule on %s', $ep['firewall_name'], implode('/', $ifs)),
                        'explanation' => 'The rule "' . ($r['description'] ?? $r['id'] ?? '?') . '" can match tunnel traffic before a pass rule is reached.',
                        'evidence' => [sprintf('Rule %s: %s %s -> %s port %s', $r['id'] ?? '', $r['action'], $src, $r['destination']['net'] ?? 'any', $r['destination']['port'] ?? 'any')],
                        'basis' => 'configured', 'confidence' => 'medium',
                        'limitation' => 'Protocol/port narrowing, aliases and schedules are not fully evaluated.',
                        'next_step' => 'Use the guided diagnostic with the real destination and port; it evaluates the rules for that flow.',
                        'affected' => $aff, 'freshness' => $fresh]);
                    break;
                }
            }

        }

        $rank = ['critical' => 0, 'warning' => 1, 'info' => 2];
        usort($F, fn($x, $y) => [$rank[$x['severity']], $x['title']] <=> [$rank[$y['severity']], $y['title']]);
        $seen = []; $out = [];
        foreach ($F as $f) { if (!isset($seen[$f['id']])) { $seen[$f['id']] = true; $out[] = $f; } }
        return $out;
    }
}

