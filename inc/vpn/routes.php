<?php
/**
 * Per-firewall routing view, IPv4 and IPv6, derived from the stored
 * configuration snapshot (vpn.ipv6_routes, 3.121.0).
 *
 * What it shows is what the configuration says should be routed:
 *
 *   connected   statically addressed interface prefixes (IPv4 and IPv6)
 *   default     gateways marked as the default in the configuration
 *   static      System > Routes entries, with their gateway resolved
 *   wireguard   AllowedIPs of enabled peers, which WireGuard installs as
 *               routes unless the instance has "disable routes" set
 *   openvpn     tunnel networks and the remote networks an instance routes
 *   ipsec       phase 2 / child remote selectors: kernel policies, not
 *               routing-table entries, and labelled as such
 *
 * It is not the kernel routing table. Agent 1.9.6 reports that separately
 * (inc/vpn/routes_live.php); when it is stored, vpn_routing_view() sets it
 * beside these routes and marks each one present, missing, covered or
 * different there. Without it the page says why instead of presenting
 * configuration as observation. Dynamic routing (FRR), DHCP/SLAAC-learned
 * routes and routes added by scripts appear only in the live table. Every
 * address is validated with filter_var() and canonicalised with
 * inet_pton()/inet_ntop() (vpn_net()); anything that fails is listed as
 * skipped with the reason, never guessed at.
 *
 * vpn_routing_view() is pure (fixture-testable); vpn_routing_for_firewall()
 * reads the cached slice and the gateway telemetry. Neither contacts a
 * firewall.
 *
 * @since 3.121.0
 */

require_once __DIR__ . '/util.php';
require_once __DIR__ . '/endpoints.php';

const VPN_ROUTES_KERNEL_NOTE = 'No live kernel routing table is available for this firewall, so everything below is derived from the stored '
    . 'configuration snapshot; routes learned from DHCP, router advertisements, dynamic routing (FRR/OSPF/BGP) or scripts do not appear.';

if (!function_exists('vpn_route_iface_label')) {
    /** "opt2 (WG)" style label for a logical interface name or a device name. */
    function vpn_route_iface_label(array $cfg, ?string $nameOrDevice): ?string {
        if ($nameOrDevice === null || $nameOrDevice === '') { return null; }
        $ifaces = $cfg['interfaces'] ?? [];
        if (isset($ifaces[$nameOrDevice])) {
            $d = (string)($ifaces[$nameOrDevice]['descr'] ?? '');
            return $nameOrDevice . ($d !== '' && strcasecmp($d, $nameOrDevice) !== 0 ? ' (' . $d . ')' : '');
        }
        foreach ($ifaces as $name => $if) {
            if ((string)($if['device'] ?? '') === $nameOrDevice) {
                $d = (string)($if['descr'] ?? '');
                return $nameOrDevice . ' = ' . $name . ($d !== '' && strcasecmp($d, (string)$name) !== 0 ? ' (' . $d . ')' : '');
            }
        }
        return $nameOrDevice;
    }
}

if (!function_exists('vpn_route_gateway_family')) {
    /** 4 / 6 from a gateway's ipprotocol, else from its address, else null. */
    function vpn_route_gateway_family(array $g): ?int {
        $p = strtolower((string)($g['ipprotocol'] ?? ''));
        if ($p === 'inet6') { return 6; }
        if ($p === 'inet') { return 4; }
        return vpn_ip_family($g['gateway'] ?? null);
    }
}

if (!function_exists('vpn_routing_view')) {
    /**
     * @param array $cfg        the VPN config slice (vpn_slice_from_model())
     * @param array      $gatewaysRt firewall_gateways rows (agent telemetry), optional
     * @param array|null $kernel     the live kernel table (vpn_kroutes_for_firewall()), optional: when given, each
     *                               route gets a 'live' status and kernel_table carries the comparison
     * @return array{routes:array, gateways:array, skipped:array, counts:array, kernel_table:?array, kernel_note:string}
     */
    function vpn_routing_view(array $cfg, array $gatewaysRt = [], ?array $kernel = null): array {
        $routes = []; $skipped = [];
        $add = function (array $r) use (&$routes) {
            $routes[] = $r + ['via' => null, 'gateway' => null, 'interface' => null, 'device' => null, 'tunnel' => null,
                              'installed' => 'yes', 'note' => null, 'basis' => 'configured'];
        };
        // The kernel names devices (igc0, wg0, ovpns1), the configuration logical interfaces (wan, opt2).
        $devOf = fn($name) => ($name !== null && isset($cfg['interfaces'][$name]['device']) && $cfg['interfaces'][$name]['device'] !== '')
            ? (string)$cfg['interfaces'][$name]['device'] : null;

        // ---- gateways -----------------------------------------------------
        $rt = [];
        foreach ($gatewaysRt as $g) { $rt[(string)($g['name'] ?? '')] = $g; }
        $gws = []; $gwRows = [];
        foreach (($cfg['gateways'] ?? []) as $g) {
            $name = (string)($g['name'] ?? '');
            if ($name === '') { continue; }
            $fam = vpn_route_gateway_family($g);
            $raw = trim((string)($g['gateway'] ?? ''));
            $addr = vpn_ip_canon($raw);
            if ($raw !== '' && $addr === null && strtolower($raw) !== 'dynamic') {
                $skipped[] = ['source' => 'gateway', 'value' => $name . ' ' . $raw, 'reason' => 'gateway address is not a valid IPv4 or IPv6 address'];
            }
            if ($addr !== null && $fam !== null && vpn_ip_family($addr) !== $fam) {
                $skipped[] = ['source' => 'gateway', 'value' => $name . ' ' . $raw, 'reason' => 'address family does not match the gateway\'s IP protocol'];
                $addr = null;
            }
            $gws[$name] = ['name' => $name, 'family' => $fam, 'address' => $addr, 'dynamic' => $addr === null,
                           'interface' => $g['interface'] ?? null, 'default' => !empty($g['default'])];
            $r = $rt[$name] ?? null;
            $gwRows[] = $gws[$name] + [
                'interface_label' => vpn_route_iface_label($cfg, $g['interface'] ?? null),
                'monitor' => vpn_ip_canon($g['monitor'] ?? null),
                'rt_status' => $r['status'] ?? null, 'rt_address' => isset($r['address']) ? (vpn_ip_canon($r['address']) ?? null) : null,
                'rt_default' => $r !== null ? !empty($r['is_default']) : null,
                'rt_latency_ms' => $r['latency_ms'] ?? null, 'rt_loss_percent' => $r['loss_percent'] ?? null,
                'rt_updated_at' => $r['updated_at'] ?? null,
            ];
        }

        // ---- connected ----------------------------------------------------
        foreach (($cfg['interfaces'] ?? []) as $name => $if) {
            if (vpn_iface_kind((string)$name, $if) === 'loopback') { continue; }
            $label = vpn_route_iface_label($cfg, (string)$name);
            $on = !empty($if['enabled']);
            if (!empty($if['network']) && ($n = vpn_net($if['network'])) && $n['family'] === 4) {
                $add(['family' => 4, 'destination' => $n['text'], 'source' => 'connected', 'interface' => $label, 'device' => $devOf((string)$name),
                      'installed' => $on ? 'yes' : 'disabled', 'note' => $on ? null : 'interface is disabled']);
            }
            $n6 = $if['network6'] ?? null;
            if ($n6 !== null && $n6 !== '' && ($n = vpn_net($n6)) && $n['family'] === 6 && vpn_ip6_is_routable($n['text'])) {
                $add(['family' => 6, 'destination' => $n['text'], 'source' => 'connected', 'interface' => $label, 'device' => $devOf((string)$name),
                      'installed' => $on ? 'yes' : 'disabled', 'note' => $on ? null : 'interface is disabled']);
            } elseif (str_contains((string)($if['ipv6'] ?? ''), ':') && vpn_ip_canon($if['ipv6']) === null) {
                $skipped[] = ['source' => 'interface ' . $name, 'value' => (string)$if['ipv6'], 'reason' => 'IPv6 address is not a valid address'];
            } elseif ($on && in_array(strtolower((string)($if['ipv6'] ?? '')), ['dhcp6', 'slaac', 'track6', '6rd', '6to4', 'pppoe'], true)) {
                $add(['family' => 6, 'destination' => '(assigned at runtime)', 'source' => 'connected', 'interface' => $label,
                      'installed' => 'unknown', 'basis' => 'runtime',
                      'note' => 'IPv6 is configured as ' . strtolower((string)$if['ipv6']) . '; the prefix is learned at runtime and is not in the configuration']);
            }
        }

        // ---- default routes -----------------------------------------------
        foreach ([4, 6] as $fam) {
            $fgw = array_values(array_filter($gws, fn($g) => $g['family'] === $fam));
            if (!$fgw) { continue; }
            $def = array_values(array_filter($fgw, fn($g) => $g['default']));
            $dest = $fam === 4 ? '0.0.0.0/0' : '::/0';
            if ($def) {
                foreach ($def as $i => $g) {
                    $add(['family' => $fam, 'destination' => $dest, 'source' => 'default', 'gateway' => $g['name'],
                          'via' => $g['address'] ?? 'dynamic', 'interface' => vpn_route_iface_label($cfg, $g['interface']),
                          'device' => $devOf($g['interface']), 'installed' => $i === 0 ? 'yes' : 'unknown',
                          'note' => count($def) > 1 ? 'several gateways are marked default; the firewall picks one at runtime' : null]);
                }
            } else {
                $add(['family' => $fam, 'destination' => $dest, 'source' => 'default', 'installed' => 'unknown', 'basis' => 'runtime',
                      'note' => 'no gateway is marked default in the configuration; the firewall chooses one at runtime by priority']);
            }
        }

        // ---- static routes ------------------------------------------------
        foreach (($cfg['routes'] ?? []) as $r) {
            $raw = (string)($r['network'] ?? '');
            $n = vpn_net($raw);
            if (!$n) {
                $skipped[] = ['source' => 'static route', 'value' => $raw, 'reason' => 'not a valid IPv4 or IPv6 network'];
                continue;
            }
            $gname = (string)($r['gateway'] ?? '');
            $g = $gws[$gname] ?? null;
            $installed = empty($r['enabled']) ? 'disabled' : 'yes';
            $note = null;
            if ($installed === 'yes' && $g === null) {
                $installed = 'no'; $note = 'gateway "' . $gname . '" is not defined in the configuration';
            } elseif ($installed === 'yes' && $g['family'] !== null && $g['family'] !== $n['family']) {
                $installed = 'no'; $note = sprintf('IPv%d route through an IPv%d gateway: not installable', $n['family'], $g['family']);
            }
            $desc = trim((string)($r['description'] ?? ''));
            $add(['family' => $n['family'], 'destination' => $n['text'], 'source' => 'static', 'gateway' => $gname !== '' ? $gname : null,
                  'via' => $g ? ($g['address'] ?? 'dynamic') : null, 'interface' => $g ? vpn_route_iface_label($cfg, $g['interface']) : null,
                  'device' => $g ? $devOf($g['interface']) : null,
                  'installed' => $installed, 'note' => $note ?? ($desc !== '' ? $desc : null)]);
        }

        // ---- WireGuard ----------------------------------------------------
        $wg = $cfg['vpn']['wireguard'] ?? [];
        $insts = $wg['instances'] ?? [];
        foreach (($wg['peers'] ?? []) as $p) {
            $inst = null;
            foreach ($insts as $i) {
                if (($p['instance'] ?? null) !== null && in_array((string)$p['instance'],
                        [(string)($i['interface'] ?? ''), (string)($i['id'] ?? ''), (string)($i['name'] ?? '')], true)) { $inst = $i; break; }
            }
            if ($inst === null && count($insts) === 1) { $inst = $insts[0]; }
            $on = !empty($p['enabled']) && ($inst === null || !empty($inst['enabled']));
            $noRoutes = !empty($inst['disable_routes']);
            $dev = $inst['interface'] ?? ($p['instance'] ?? null);
            foreach (($p['allowed_ips'] ?? []) as $a) {
                $n = vpn_net((string)$a);
                if (!$n) {
                    $skipped[] = ['source' => 'WireGuard AllowedIPs', 'value' => (string)$a, 'reason' => 'not a valid IPv4 or IPv6 network'];
                    continue;
                }
                $add(['family' => $n['family'], 'destination' => $n['text'], 'source' => 'wireguard',
                      'interface' => vpn_route_iface_label($cfg, $dev), 'device' => $dev !== null ? (string)$dev : null, 'tunnel' => (string)($p['name'] ?? ''),
                      'installed' => !$on ? 'disabled' : ($noRoutes ? 'no' : 'yes'),
                      'note' => !$on ? 'peer or instance is disabled'
                          : ($noRoutes ? 'instance has "disable routes" set: WireGuard does not install this; a static route must' : null)]);
            }
        }

        // ---- OpenVPN ------------------------------------------------------
        $ov = $cfg['vpn']['openvpn'] ?? [];
        foreach (['servers' => 'server', 'clients' => 'client'] as $list => $role) {
            foreach (($ov[$list] ?? []) as $o) {
                $id = ($o['vpnid'] ?? '') !== '' ? $o['vpnid'] : ($o['id'] ?? '?');
                $dev = ($role === 'server' ? 'ovpns' : 'ovpnc') . $id;
                $on = !empty($o['enabled']);
                $name = ($o['description'] ?? '') !== '' ? (string)$o['description'] : 'OpenVPN ' . $role . ' ' . $id;
                $base = ['source' => 'openvpn', 'interface' => vpn_route_iface_label($cfg, $dev), 'device' => $dev, 'tunnel' => $name,
                         'installed' => $on ? 'yes' : 'disabled', 'note' => $on ? null : 'instance is disabled'];
                foreach ([$o['tunnel_network'] ?? null, $o['tunnel_network6'] ?? null] as $tn) {
                    if ($tn === null || trim((string)$tn) === '') { continue; }
                    $n = vpn_net((string)$tn);
                    if (!$n) { $skipped[] = ['source' => 'OpenVPN tunnel network', 'value' => (string)$tn, 'reason' => 'not a valid IPv4 or IPv6 network']; continue; }
                    $add(array_merge($base, ['family' => $n['family'], 'destination' => $n['text'],
                                            'note' => $on ? 'tunnel network (connected on the instance interface)' : 'instance is disabled']));
                }
                foreach (array_merge($o['remote_networks'] ?? [], $o['remote_networks6'] ?? []) as $rn) {
                    $n = vpn_net((string)$rn);
                    if (!$n) { $skipped[] = ['source' => 'OpenVPN remote network', 'value' => (string)$rn, 'reason' => 'not a valid IPv4 or IPv6 network']; continue; }
                    $row = array_merge($base, ['family' => $n['family'], 'destination' => $n['text']]);
                    if ($on && $role === 'server' && !str_starts_with((string)($o['mode'] ?? ''), 'p2p')) {
                        $row['note'] = 'multi-client server: reaches a client only with a matching client-specific override (iroute)';
                        $row['basis'] = 'inferred';
                    }
                    $add($row);
                }
            }
        }

        // ---- IPsec (policies, not routes) ---------------------------------
        $ip = $cfg['vpn']['ipsec'] ?? [];
        $p1 = [];
        foreach (($ip['phase1'] ?? []) as $p) { $p1[(string)($p['ikeid'] ?? '')] = $p; }
        foreach (($ip['phase2'] ?? []) as $p2) {
            $ph1 = $p1[(string)($p2['ikeid'] ?? '')] ?? null;
            $mode = (string)($p2['mode'] ?? '');
            $raw = $p2['remote']['cidr'] ?? null;
            if ($raw === null) {
                $t = $p2['remote']['type'] ?? null;
                $raw = $t ? ($cfg['interfaces'][$t][$mode === 'tunnel6' ? 'network6' : 'network'] ?? null) : null;
            }
            if ($raw === null || $raw === '') { continue; }
            $n = vpn_net((string)$raw);
            if (!$n) { $skipped[] = ['source' => 'IPsec phase 2 remote', 'value' => (string)$raw, 'reason' => 'not a valid IPv4 or IPv6 network']; continue; }
            $on = !empty($p2['enabled']) && ($ph1 === null || !empty($ph1['enabled']));
            $name = (string)(($p2['description'] ?? '') !== '' ? $p2['description'] : (($ph1['description'] ?? '') !== '' ? $ph1['description'] : 'IPsec ' . ($p2['ikeid'] ?? '?')));
            $add(['family' => $n['family'], 'destination' => $n['text'], 'source' => 'ipsec', 'tunnel' => $name,
                  'interface' => 'enc0', 'via' => vpn_host_canon($ph1['remote_gateway'] ?? null),
                  'installed' => !$on ? 'disabled' : ($mode === 'vti' || $mode === 'route-based' ? 'no' : 'policy'),
                  'note' => !$on ? 'phase 1 or phase 2 is disabled'
                      : ($mode === 'vti' || $mode === 'route-based'
                          ? 'route-based (VTI) phase 2: traffic follows static or dynamic routes, not this selector'
                          : 'IPsec policy (kernel security policy), not a routing-table entry')]);
        }
        foreach (($ip['connections'] ?? []) as $c) {
            $cname = (string)(($c['description'] ?? '') !== '' ? $c['description'] : 'IPsec ' . substr((string)($c['id'] ?? ''), 0, 8));
            foreach (($c['children'] ?? []) as $ch) {
                foreach (($ch['remote_ts'] ?? []) as $ts) {
                    $n = vpn_net((string)$ts);
                    if (!$n) { $skipped[] = ['source' => 'IPsec child remote_ts', 'value' => (string)$ts, 'reason' => 'not a valid IPv4 or IPv6 network']; continue; }
                    $on = !empty($ch['enabled']) && !empty($c['enabled']);
                    $add(['family' => $n['family'], 'destination' => $n['text'], 'source' => 'ipsec', 'tunnel' => $cname,
                          'interface' => 'enc0', 'via' => vpn_host_canon($c['remote_addrs'][0] ?? null),
                          'installed' => $on ? 'policy' : 'disabled',
                          'note' => $on ? 'IPsec policy (kernel security policy), not a routing-table entry' : 'connection or child is disabled']);
                }
            }
        }

        // ---- the same destination from more than one source ----------------
        $byDest = [];
        foreach ($routes as $i => $r) {
            if ($r['destination'][0] === '(' || !in_array($r['installed'], ['yes', 'policy'], true)) { continue; }
            $byDest[$r['destination']][] = $i;
        }
        foreach ($byDest as $idx) {
            if (count($idx) < 2) { continue; }
            foreach ($idx as $i) {
                $others = [];
                foreach ($idx as $j) {
                    if ($j !== $i) { $others[] = $routes[$j]['source'] . ($routes[$j]['tunnel'] ? ' "' . $routes[$j]['tunnel'] . '"' : ''); }
                }
                $routes[$i]['note'] = trim(($routes[$i]['note'] ? $routes[$i]['note'] . '; ' : '') . 'also routed by ' . implode(', ', array_unique($others)));
            }
        }

        $order = ['connected' => 0, 'default' => 1, 'static' => 2, 'wireguard' => 3, 'openvpn' => 4, 'ipsec' => 5];
        usort($routes, function ($x, $y) use ($order) {
            $nx = vpn_net($x['destination']); $ny = vpn_net($y['destination']);
            return [$x['family'], $order[$x['source']] ?? 9, $nx['first'] ?? '', $nx['bits'] ?? 0]
               <=> [$y['family'], $order[$y['source']] ?? 9, $ny['first'] ?? '', $ny['bits'] ?? 0];
        });
        $counts = ['ipv4' => 0, 'ipv6' => 0];
        foreach ($routes as $r) { $counts[$r['family'] === 6 ? 'ipv6' : 'ipv4']++; }
        $view = ['routes' => $routes, 'gateways' => $gwRows, 'skipped' => $skipped, 'counts' => $counts,
                 'kernel_table' => null, 'kernel_note' => VPN_ROUTES_KERNEL_NOTE];
        if ($kernel !== null && !empty($kernel['routes'])) {
            require_once __DIR__ . '/routes_live.php';
            $cmp = vpn_kroutes_compare($view, $kernel);
            foreach ($view['routes'] as $i => &$r) { $r['live'] = $cmp['configured'][$i] ?? ['status' => 'unknown', 'note' => null]; }
            unset($r);
            $view['kernel_table'] = ['collected_at' => $kernel['collected_at'] ?? null, 'source' => $kernel['source'] ?? null,
                                     'total' => (int)($kernel['total'] ?? count($kernel['routes'])), 'truncated' => !empty($kernel['truncated']),
                                     'rejected' => (int)($kernel['rejected'] ?? 0), 'stale' => !empty($kernel['stale']),
                                     'routes' => $cmp['kernel'], 'differences' => $cmp['differences'], 'counts' => $cmp['counts']];
            $view['kernel_note'] = 'Live kernel routing table reported by the agent' . (!empty($kernel['collected_at']) ? ' at ' . $kernel['collected_at'] : '') . '.';
        }
        return $view;
    }
}

if (!function_exists('vpn_routing_for_firewall')) {
    /**
     * The routing view of one firewall from its cached configuration slice
     * and gateway telemetry. The caller has already checked the customer
     * scope. Never contacts the firewall.
     *
     * @return array{ok:bool, error:string, view:?array, config_time:?string, backup_id:?int}
     */
    function vpn_routing_for_firewall(int $firewallId, ?array $firewall = null): array {
        require_once __DIR__ . '/routes_live.php';
        $cfg = vpn_config_slice($firewallId);
        $kernel = vpn_kroutes_for_firewall($firewallId);
        $note = $kernel ? null : vpn_kroutes_not_reported_text($firewall ?? (platform_firewall($firewallId) ?? []));
        if (!$cfg['ok']) {
            return ['ok' => false, 'error' => $cfg['error'], 'view' => null, 'config_time' => null, 'backup_id' => null,
                    'kernel' => $kernel, 'kernel_note' => $note];
        }
        $rt = [];
        try {
            $g = db()->prepare('SELECT name, interface, address, status, latency_ms, loss_percent, is_default, updated_at
                                  FROM firewall_gateways WHERE firewall_id = ? ORDER BY name');
            $g->execute([$firewallId]);
            $rt = $g->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {}
        $view = vpn_routing_view($cfg['slice'] ?? [], $rt, $kernel);
        if ($note !== null) { $view['kernel_note'] = $note; }
        return ['ok' => true, 'error' => '', 'view' => $view, 'config_time' => $cfg['config_time'], 'backup_id' => $cfg['backup_id'],
                'kernel' => $kernel, 'kernel_note' => $view['kernel_note']];
    }
}
