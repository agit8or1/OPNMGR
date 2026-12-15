<?php
/**
 * IPv6 tunnels and the per-firewall routing view (vpn.ipv6_routes, 3.121.0).
 *
 * Real code throughout: the configuration parser, endpoint extraction,
 * topology matching, diagnostics, the payload, the routing view, the page
 * (rendered through tests/runner.php) and the topology API. The firewall side
 * is two synthetic config.xml fixtures written with documentation ranges only
 * (2001:db8::/32, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_v6
 *   DB_NAME=opnsense_fw_test_v6 php tests/vpn_ipv6_routes_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/vpn/vpn.php';
require_once TEST_ROOT . '/inc/scope.php';

$FIX = TEST_ROOT . '/tests/fixtures/configs/';
$HQ_XML = file_get_contents($FIX . 'opnsense-ipv6-hq-synthetic.xml');
$BR_XML = file_get_contents($FIX . 'opnsense-ipv6-branch-synthetic.xml');

// Any PHP warning or notice raised by the code under test is a failure.
$warnings = [];
set_error_handler(function (int $no, string $msg, string $file, int $line) use (&$warnings) {
    if (str_contains($file, '/vendor/')) { return false; }
    $warnings[] = basename($file) . ':' . $line . ' ' . $msg;
    return true;
});

function v6_slice(string $xml): array {
    $m = platform_normalize_config($xml);
    return vpn_slice_from_model($m);
}
function v6_dev(int $id, string $host, array $cfg, array $extra = []): array {
    return $extra + ['id' => $id, 'hostname' => $host, 'customer_id' => 1, 'customer_name' => 'Acme', 'site_id' => null, 'site_name' => null,
        'platform' => 'opnsense', 'platform_label' => 'OPNsense', 'wan_ip' => null, 'telemetry_at' => null, 'config' => $cfg,
        'config_time' => date('Y-m-d H:i:s'), 'runtime' => [], 'activity' => []];
}
function v6_ep(array $eps, string $protocol, string $name): ?array {
    foreach ($eps as $e) { if ($e['protocol'] === $protocol && $e['name'] === $name) { return $e; } }
    return null;
}
function v6_routes(array $view, string $source, ?int $family = null): array {
    return array_values(array_filter($view['routes'], fn($r) => $r['source'] === $source && ($family === null || $r['family'] === $family)));
}
function v6_route(array $view, string $source, string $dest): ?array {
    foreach ($view['routes'] as $r) { if ($r['source'] === $source && $r['destination'] === $dest) { return $r; } }
    return null;
}

// ===========================================================================
T::group('Address handling: validated with filter_var, canonicalised with inet_pton');

T::eq('2001:db8::1', vpn_ip_canon('2001:DB8:0:0:0:0:0:1'), 'upper case, uncompressed IPv6 is canonicalised');
T::eq('2001:db8:a::1', vpn_ip_canon('2001:0db8:000a::1'), 'leading zeros are dropped');
T::eq('192.0.2.7', vpn_ip_canon(' 192.0.2.7 '), 'IPv4 passes through');
foreach (['2001:db8::zz', 'fe80::1%em0', '192.0.2.256', '2001:db8::1::2', '', 'not-an-ip', '::ffff:192.0.2.1/']
         as $bad) {
    T::eq(null, vpn_ip_canon($bad), "refused: '{$bad}'");
}
T::eq(6, vpn_ip_family('2001:db8::1'), 'family 6');
T::eq(4, vpn_ip_family('198.51.100.1'), 'family 4');

$n = vpn_net('2001:DB8:A:0:1::5/48');
T::eq('2001:db8:a::/48', $n['text'], 'host bits are cleared and the network canonicalised');
T::eq('2001:db8:a:0:1::5', $n['addr'], 'the address keeps its host part, canonical');
T::eq(6, $n['family'], 'family recorded');
T::eq('2001:db8::5/128', vpn_net_norm('2001:db8::5'), 'a bare IPv6 address is a /128');
T::eq('192.0.2.5/32', vpn_net_norm('192.0.2.5'), 'a bare IPv4 address is a /32');
T::eq('::/0', vpn_net_norm('::/0'), 'the IPv6 default route');
T::eq('2001:db8:a:8000::/49', vpn_net_norm('2001:db8:a:ffff::1/49'), 'a prefix length that is not a multiple of 8');
foreach (['2001:db8::/129', '192.0.2.0/33', '2001:db8::/-1', '2001:db8::/6a', '2001:db8::zz/64', '/64', '2001:db8::/0064']
         as $bad) {
    T::eq(null, vpn_net($bad), "refused prefix: '{$bad}'");
}
T::ok(vpn_net_overlap('2001:db8:a::/48', '2001:db8:a:5::/64'), 'IPv6 overlap');
T::ok(!vpn_net_overlap('2001:db8:a::/48', '2001:db8:b::/48'), 'disjoint IPv6 prefixes do not overlap');
T::ok(!vpn_net_overlap('::/0', '0.0.0.0/0'), 'different families never overlap');
T::ok(vpn_net_contains('2001:db8::/32', '2001:db8:ffff::/48'), 'IPv6 containment');
T::ok(!vpn_net_contains('2001:db8:ffff::/48', '2001:db8::/32'), 'not the other way round');
T::ok(vpn_net_contains('198.51.100.0/24', '198.51.100.64/26'), 'IPv4 containment through the same helper');
T::ok(vpn_net_is_host('2001:db8::1/128') && vpn_net_is_host('192.0.2.1') && !vpn_net_is_host('2001:db8::/64'), 'host prefixes');
T::eq(['192.0.2.0/24', '2001:db8:a::/64', '2001:db8:b::/64'],
      vpn_net_list(['2001:DB8:B::/64', '192.0.2.9/24', 'junk', '2001:db8:a::1/64', '2001:db8:b:0::/64']),
      'lists are canonical, de-duplicated and sorted, IPv4 first; junk is dropped');
T::eq(['2001:db8:a::/64'], vpn_net_list(['192.0.2.0/24', '2001:db8:a::/64'], 6), 'a family filter');
T::ok(!vpn_ip6_is_routable('fe80::/64') && !vpn_ip6_is_routable('::1/128') && !vpn_ip6_is_routable('ff02::/16')
      && vpn_ip6_is_routable('2001:db8::/64') && vpn_ip6_is_routable('fd00:1::/64'), 'link-local, loopback and multicast are not site networks; ULA is');
T::eq(null, vpn_cidr_norm('2001:db8::/64'), 'the IPv4-only vpn_cidr helpers still refuse IPv6');

// ===========================================================================
T::group('Configuration model: IPv6 prefixes and OpenVPN IPv6 networks');

$hqM = platform_normalize_config($HQ_XML);
$brM = platform_normalize_config($BR_XML);
T::ok($hqM['ok'] && $brM['ok'], 'both fixtures parse');
T::eq('2001:db8:a::/64', $hqM['interfaces']['lan']['network6'], 'LAN IPv6 prefix from ipaddrv6/subnetv6, canonical');
T::eq('2001:db8:0:1::/64', $hqM['interfaces']['wan']['network6'], 'WAN IPv6 prefix');
T::eq(null, $hqM['interfaces']['opt2']['network6'], 'track6 has no prefix in the configuration');
T::eq(null, $hqM['interfaces']['opt3']['network6'], 'an invalid IPv6 address yields no prefix');
T::eq('2001:db8:ee:0::/64', $hqM['vpn']['openvpn']['servers'][0]['tunnel_network6'], 'legacy tunnel_networkv6 is read');
T::eq(['2001:db8:b::/64'], $hqM['vpn']['openvpn']['servers'][0]['remote_networks6'], 'legacy remote_networkv6 is read');
$mvc = array_values(array_filter($brM['vpn']['openvpn']['servers'], fn($s) => ($s['source'] ?? '') === 'mvc'))[0] ?? [];
T::eq('2001:DB8:DD::/64', $mvc['tunnel_network6'] ?? null, 'MVC server_ipv6 is read (raw; canonicalised downstream)');
T::eq(VPN_SLICE_REV, v6_slice($HQ_XML)['slice_rev'], 'the cached slice carries its shape revision');

// ===========================================================================
T::group('Endpoints: IPv6 tunnel addresses, AllowedIPs, selectors and tunnel networks');

$hqCfg = v6_slice($HQ_XML);
$brCfg = v6_slice($BR_XML);
$hq = v6_dev(9101, 'hq6', $hqCfg);
$br = v6_dev(9102, 'branch6', $brCfg);
$hqEps = vpn_build_endpoints($hq);
$brEps = vpn_build_endpoints($br);

$wg = v6_ep($hqEps, 'wireguard', 'branch6');
T::eq(['2001:db8:ff::/64'], $wg['tunnel_nets6'], 'IPv6 tunnel network of the instance');
T::eq(['2001:db8:ff::1'], $wg['tunnel_ips6'], 'IPv6 tunnel address of the instance');
T::eq(['2001:db8:ff::2/128'], $wg['peer_tunnel_ips6'], 'the peer\'s IPv6 tunnel address is recognised as such');
T::eq(['2001:db8:b::/64'], $wg['remote_networks6'], 'the IPv6 site network is a remote network, canonical');
T::eq(['2001:db8:a::/64'], $wg['local_networks6'], 'the IPv6 LAN is inferred as a local network even though its IPv4 address is public-looking');
T::eq(['192.0.2.128/25', '198.51.100.2/32'], $wg['allowed_ips'], 'the IPv4 AllowedIPs field still holds IPv4 only');
T::ok(!array_filter(array_merge($wg['allowed_ips'], $wg['remote_networks'], $wg['local_networks']), fn($x) => str_contains($x, ':')),
      'no IPv6 leaks into the IPv4 fields the diagnostics read');
T::eq('2001:db8:0:2::20', $wg['remote_ids']['host'], 'the IPv6 endpoint is canonicalised');
$brWg = v6_ep($brEps, 'wireguard', 'hq6');
T::eq('2001:db8:0:1::10', $brWg['remote_ids']['host'], 'a bracketed IPv6 endpoint is canonicalised too');
T::eq('remote_access', v6_ep($hqEps, 'wireguard', 'phone6')['role'], 'a peer with only an IPv6 /128 and no endpoint is a roaming client');

$v6only = v6_dev(9103, 'v6only', ['interfaces' => [], 'routes' => [], 'gateways' => [], 'vpn' => ['wireguard' => [
    'instances' => [['id' => 'wg0', 'name' => 'wg0', 'interface' => 'wg0', 'enabled' => true, 'public_key' => 'K1', 'listen_port' => '51820',
                     'addresses' => ['2001:db8:f0::1/64'], 'mtu' => '', 'disable_routes' => false, 'peer_ids' => []]],
    'peers' => [['id' => 'p', 'name' => 'site', 'enabled' => true, 'public_key' => 'K2', 'has_psk' => false,
                 'allowed_ips' => ['2001:db8:f0::2/128', '2001:db8:f1::/56'], 'endpoint' => null, 'endpoint_port' => null,
                 'keepalive' => '', 'instance' => 'wg0']]],
    'ipsec' => ['phase1' => [], 'phase2' => [], 'connections' => []], 'openvpn' => ['servers' => [], 'clients' => []]]]);
T::eq('site_to_site', vpn_build_endpoints($v6only)[0]['role'], 'an IPv6-only peer routing a network is site-to-site (was remote access: IPv6 was ignored)');

$ips = v6_ep($hqEps, 'ipsec', 'ipsec-v6');
T::eq([['local' => ['2001:db8:a::/64'], 'remote' => ['2001:db8:b::/64']], ['local' => ['192.0.2.0/25'], 'remote' => ['192.0.2.128/25']]],
      array_map(fn($s) => ['local' => $s['local'], 'remote' => $s['remote']], $ips['selectors']),
      'IPv6 phase 2 selectors are kept (interface-type local resolves to the interface IPv6 prefix), canonical');
T::eq('2001:db8:0:2::20', $ips['remote_ids']['gateway'], 'the IPv6 remote gateway is canonical');
T::eq(['2001:db8:b::/64'], $ips['remote_networks6'], 'IPsec IPv6 remote network');
T::eq(['192.0.2.128/25'], $ips['remote_networks'], 'IPsec IPv4 remote network unchanged');

$ov = v6_ep($hqEps, 'openvpn', 'ovpn-v6');
T::eq(['2001:db8:ee::/64'], $ov['tunnel_nets6'], 'OpenVPN IPv6 tunnel network, canonical');
T::eq('2001:db8:ee::/64', $ov['details']['tunnel_network6'], 'and in the details');
$mvcEp = v6_ep($brEps, 'openvpn', 'ovpn-mvc-v6');
T::eq(['2001:db8:dd::/64'], $mvcEp['tunnel_nets6'], 'MVC server_ipv6 becomes the IPv6 tunnel network');
T::eq(['2001:db8:a::/64'], $mvcEp['remote_networks6'], 'IPv6 entries of an MVC route list are split out');
T::eq(['192.0.2.0/25'], $mvcEp['remote_networks'], 'IPv4 entries stay in the IPv4 field');
T::ok(in_array('2001:db8:0:1::10', vpn_device_addresses($hq), true), 'the device owns its static IPv6 WAN address');
T::ok(!in_array('::1', vpn_device_addresses($hq), true), 'loopback is not an identifying address');

// ===========================================================================
T::group('Topology: IPv6 evidence pairs the two sides');

$topo = vpn_build_topology([$hq, $br], [], ['now' => time()]);
$linked = fn(string $proto) => array_values(array_filter($topo['tunnels'], fn($t) => $t['protocol'] === $proto && $t['b'] !== null));
T::eq(1, count($linked('wireguard')), 'the WireGuard pair is linked');
T::eq(1, count($linked('ipsec')), 'the IPsec pair is linked');
$ipsecT = $linked('ipsec')[0] ?? ['evidence' => []];
T::ok((bool)array_filter($ipsecT['evidence'], fn($e) => str_contains($e, 'Remote gateways point at each other')),
      'IPsec gateways given as IPv6 literals in different spellings match the other firewall\'s address');
T::ok(in_array('Phase 2 selectors mirror exactly.', $ipsecT['evidence'], true), 'IPv6 and IPv4 selectors mirror exactly');
$ovT = array_values(array_filter($linked('openvpn'), fn($t) => in_array('ovpn-v6', [$t['a']['name'], $t['b']['name']], true)));
T::eq(1, count($ovT), 'the OpenVPN client is linked to its server');

// IPv6-only evidence, without IPv4 help.
$ovA = ['key' => 'a', 'firewall_id' => 1, 'protocol' => 'openvpn', 'kind' => 'ovpn_server', 'config_present' => true,
        'remote_ids' => ['host' => null], 'details' => ['protocol' => 'UDP6', 'port' => '1194'], 'tunnel_nets' => [], 'tunnel_nets6' => ['2001:db8:ee::/64'],
        'remote_networks' => [], 'local_networks' => [], 'remote_networks6' => ['2001:db8:b::/64'], 'local_networks6' => ['2001:db8:a::/64']];
$ovB = ['key' => 'b', 'firewall_id' => 2, 'kind' => 'ovpn_client', 'tunnel_nets6' => ['2001:db8:ee::/64'],
        'remote_networks6' => ['2001:db8:a::/64'], 'local_networks6' => ['2001:db8:b::/64']] + $ovA;
$sc = vpn_pair_score($ovA, $ovB, v6_dev(1, 'a', []), v6_dev(2, 'b', []));
T::ok(in_array('Same IPv6 tunnel network on both instances.', $sc['evidence'], true), 'an IPv6-only OpenVPN tunnel network is evidence');
T::ok(in_array('Remote and local networks mirror.', $sc['evidence'], true), 'IPv6 remote/local networks mirror');
$wgA = ['key' => 'a', 'firewall_id' => 1, 'protocol' => 'wireguard', 'config_present' => true, 'remote_ids' => ['public_key' => ''], 'local_ids' => ['public_key' => ''],
        'tunnel_ips' => [], 'peer_tunnel_ips' => [], 'tunnel_ips6' => ['2001:db8:ff::1'], 'peer_tunnel_ips6' => ['2001:db8:ff::2/128']];
$wgB = ['key' => 'b', 'firewall_id' => 2, 'tunnel_ips6' => ['2001:db8:ff::2'], 'peer_tunnel_ips6' => ['2001:db8:ff::1/128']] + $wgA;
$sc = vpn_pair_score($wgA, $wgB, v6_dev(1, 'a', []), v6_dev(2, 'b', []));
T::ok(in_array("Each side's AllowedIPs contain the other side's IPv6 tunnel address.", $sc['evidence'], true), 'IPv6 WireGuard tunnel addresses are evidence');

$findings = vpn_diagnose($topo, [$hq, $br]);
T::ok(is_array($findings), 'the diagnostics run over IPv6-bearing endpoints');

$pub = vpn_endpoint_public($wg + ['state' => [], 'source' => 'config_snapshot', 'runtime' => null]);
T::eq(['192.0.2.128/25', '2001:db8:b::/64'], $pub['remote_networks'], 'the page shows IPv4 and IPv6 remote networks together');
T::ok(in_array('2001:db8:ff::1/128', $pub['tunnel_addresses'], true), 'and the IPv6 tunnel address');
T::eq(['ipv4', 'ipv6'], $pub['families'], 'the endpoint is labelled dual-stack');
$payload = vpn_payload($topo, $findings);
$linkOk = (bool)$payload['tunnels'];
foreach ($payload['tunnels'] as $t) {
    foreach ($t['firewall_ids'] as $fid) { $linkOk = $linkOk && ($t['links']['routes'][$fid] ?? '') === '/vpn_routes.php?firewall=' . $fid; }
}
T::ok($linkOk, 'each tunnel links to its firewalls\' routing views');

// ===========================================================================
T::group('Routing view: derived from the configuration, IPv4 and IPv6');

$view = vpn_routing_view($hqCfg, [['name' => 'WAN_GW6', 'status' => 'online', 'address' => '2001:DB8:0:1::1', 'is_default' => 1,
                                   'latency_ms' => '3.10', 'loss_percent' => '0.00', 'updated_at' => '2026-12-15 10:00:00']]);
T::eq(null, $view['kernel_table'], 'no kernel routing table is presented');
T::ok(str_contains($view['kernel_note'], 'No live kernel routing table is available'), 'and the view says why (none was given)');
T::ok(v6_route($view, 'connected', '2001:db8:a::/64') !== null, 'connected IPv6 LAN prefix');
T::ok(v6_route($view, 'connected', '2001:db8:0:1::/64') !== null, 'connected IPv6 WAN prefix');
T::ok(v6_route($view, 'connected', '192.0.2.0/25') !== null, 'connected IPv4 LAN');
T::ok(!array_filter($view['routes'], fn($r) => in_array($r['destination'], ['::1/128', '127.0.0.0/8'], true)), 'loopback is not listed');
$tr = array_values(array_filter(v6_routes($view, 'connected', 6), fn($r) => $r['destination'] === '(assigned at runtime)'));
T::ok($tr && $tr[0]['installed'] === 'unknown' && str_contains($tr[0]['note'], 'track6'), 'a track6 interface is shown as decided at runtime, not invented');
$d6 = v6_route($view, 'default', '::/0');
T::eq(['WAN_GW6', '2001:db8:0:1::1', 'yes'], [$d6['gateway'] ?? null, $d6['via'] ?? null, $d6['installed'] ?? null], 'IPv6 default via the default IPv6 gateway, canonical');
T::eq('203.0.113.1', v6_route($view, 'default', '0.0.0.0/0')['via'] ?? null, 'IPv4 default via the IPv4 gateway');
$s6 = v6_route($view, 'static', '2001:db8:c::/48');
T::eq(['yes', 'WAN_GW6'], [$s6['installed'] ?? null, $s6['gateway'] ?? null], 'an IPv6 static route, canonical (was written 2001:DB8:C::/48)');
T::eq('no', v6_route($view, 'static', '2001:db8:d::/48')['installed'] ?? null, 'an IPv6 route through an IPv4 gateway is flagged as not installable');
T::eq('disabled', v6_route($view, 'static', '2001:db8:e::/48')['installed'] ?? null, 'a disabled static route is shown as disabled');
$skippedVals = array_column($view['skipped'], 'value');
foreach (['2001:db8::zz/64', '192.0.2.200/129', 'not-a-net/64', '2001:db8::zz'] as $bad) {
    T::ok(in_array($bad, $skippedVals, true), "invalid entry listed as skipped, not guessed: {$bad}");
}
T::eq('yes', v6_route($view, 'wireguard', '2001:db8:b::/64')['installed'] ?? null, 'WireGuard installs its IPv6 AllowedIPs');
T::eq('policy', v6_route($view, 'ipsec', '2001:db8:b::/64')['installed'] ?? null, 'IPsec IPv6 selector is a policy, not a route');
T::ok(str_contains(v6_route($view, 'ipsec', '2001:db8:b::/64')['note'] ?? '', 'not a routing-table entry'), 'and says so');
T::ok(v6_route($view, 'openvpn', '2001:db8:ee::/64') !== null, 'OpenVPN IPv6 tunnel network');
T::ok(str_contains(v6_route($view, 'wireguard', '2001:db8:b::/64')['note'] ?? '', 'also routed by'), 'the same destination from several sources is pointed out');
$g6 = array_values(array_filter($view['gateways'], fn($g) => $g['name'] === 'WAN_GW6'))[0] ?? [];
T::eq([6, '2001:db8:0:1::1', 'online', true], [$g6['family'] ?? null, $g6['address'] ?? null, $g6['rt_status'] ?? null, $g6['rt_default'] ?? null],
      'gateway rows join configuration and agent telemetry');
T::ok($view['counts']['ipv6'] > 0 && $view['counts']['ipv4'] > 0, 'both families counted');

$bview = vpn_routing_view($brCfg);
T::eq('no', v6_route($bview, 'wireguard', '2001:db8:a::/64')['installed'] ?? null, '"disable routes" on the instance: WireGuard installs nothing');
$bd = v6_route($bview, 'default', '::/0');
T::eq('unknown', $bd['installed'] ?? null, 'no default gateway marked: chosen at runtime, not guessed');
$mr = array_values(array_filter(v6_routes($bview, 'openvpn', 6), fn($r) => $r['destination'] === '2001:db8:a::/64' && $r['interface'] === 'ovpns2'));
T::ok($mr && str_contains($mr[0]['note'], 'iroute'), 'a multi-client OpenVPN server route is marked as needing an override');

// ===========================================================================
T::group('Routes page and topology API: scope, escaping, no PHP errors');

$made = ['users' => [], 'customers' => [], 'firewalls' => []];
$TMP = sys_get_temp_dir() . '/opnmgr-v6-' . getmypid();
@mkdir($TMP, 0700, true);
register_shutdown_function(function () use (&$made, $TMP) {
    foreach ($made['firewalls'] as $f) {
        foreach (['vpn_config_cache', 'firewall_gateways', 'backups', 'audit_log'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$f]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$f]);
    }
    foreach ($made['users'] as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    foreach ($made['customers'] as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
$customer = function (string $name) use (&$made): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
};
$firewall = function (string $host, int $cust, string $xml) use (&$made, $TMP): int {
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family, platform_verified_at)
                   VALUES (?, "198.51.100.60", ?, "online", ?, "opnsense", NOW())')->execute([$host, bin2hex(random_bytes(16)), $cust]);
    $id = $made['firewalls'][] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'v6 test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
};
$csrf = str_repeat('c', 64);
$user = function (string $role, array $scope = []) use (&$made, $csrf): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__v6_' . $role . bin2hex(random_bytes(3)), $role]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    if ($scope) { scope_set_customers($id, $scope); }
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
};

$acme = $customer('__v6_Acme__');
$birch = $customer('__v6_Birch__');
// A hostile description and hostname prove the page escapes what it prints.
$evilXml = str_replace('<descr>to the lab, IPv6</descr>', '<descr>&lt;img src=x onerror=alert(1)&gt;</descr>', $HQ_XML);
$fwA = $firewall('hq6-<b>acme</b>', $acme, $evilXml);
$fwB = $firewall('__v6_fw_birch__', $birch, $BR_XML);
db()->prepare('INSERT INTO firewall_gateways (firewall_id, name, interface, address, status, is_default) VALUES (?, "WAN_GW6", "wan", "2001:db8:0:1::1", "online", 1)')
    ->execute([$fwA]);
$tech = $user('technician', [$acme]);
$admin = $user('admin');

$page = fn(array $sess, $fw, array $extra = []) => call_endpoint('vpn_routes.php', ['method' => 'GET', 'get' => ['firewall' => (string)$fw] + $extra, 'session' => $sess]);
$p = $page($tech, $fwA);
T::eq(200, $p['status'], 'the scoped technician opens their customer\'s routing view');
T::ok(str_contains($p['body'], '2001:db8:c::/48') && str_contains($p['body'], '::/0') && str_contains($p['body'], '192.0.2.0/25'),
      'IPv4 and IPv6 routes are listed');
T::ok(str_contains($p['body'], 'The live kernel routing table is not reported by this firewall&#039;s agent version (unknown)'), 'the page says plainly that the kernel table is not reported by that agent version');
T::ok(str_contains($p['body'], '&lt;img src=x onerror=alert(1)&gt;') && !str_contains($p['body'], '<img src=x'), 'a route description is escaped');
T::ok(str_contains($p['body'], 'hq6-&lt;b&gt;acme&lt;/b&gt;') && !str_contains($p['body'], '<b>acme</b>'), 'the hostname is escaped');
T::ok(str_contains($p['body'], 'Not installed') && str_contains($p['body'], 'IPsec policy'), 'status labels render');
T::ok(str_contains($p['body'], '2001:db8::zz/64'), 'skipped entries are listed (escaped as text)');
foreach (['Warning:', 'Notice:', 'Fatal error', 'Deprecated:', 'Uncaught'] as $err) {
    T::ok(!str_contains($p['body'], $err) && !str_contains((string)($p['stderr'] ?? ''), $err), "no '{$err}' in the routes page");
}
$p6 = $page($tech, $fwA, ['family' => '6']);
T::ok(str_contains($p6['body'], '2001:db8:c::/48') && !str_contains($p6['body'], '<code>192.0.2.0/25</code>'), 'the IPv6 filter shows IPv6 only');

$denied = $page($tech, $fwB);
$missing = $page($tech, 999999999);
T::eq(404, $denied['status'], 'another customer\'s firewall is refused');
T::eq([$missing['status'], trim($missing['body'])], [$denied['status'], trim($denied['body'])], 'out of scope gets exactly the answer a missing firewall gets');
T::ok(!str_contains($denied['body'], '2001:db8:a::/64'), 'and nothing of its routes');
T::eq(404, $page($admin, 999999999)['status'], 'a missing firewall is 404 for an admin too');
T::eq(200, $page($admin, $fwB)['status'], 'an unrestricted admin opens either firewall');

$api = call_endpoint('api/vpn_topology.php', ['method' => 'GET', 'session' => $tech, 'headers' => ['Accept' => 'application/json']]);
T::ok(!empty($api['json']['success']), 'the topology API answers the scoped technician');
$nets = [];
foreach ($api['json']['tunnels'] ?? [] as $t) {
    foreach (['a', 'b'] as $s) { if (!empty($t[$s])) { $nets = array_merge($nets, $t[$s]['remote_networks'], $t[$s]['local_networks']); } }
}
T::ok(in_array('2001:db8:b::/64', $nets, true), 'IPv6 networks reach the topology payload');
T::ok(!array_filter($api['json']['devices'] ?? [], fn($d) => (int)$d['id'] === $fwB), 'the other customer\'s firewall is not in the payload');
T::ok(!str_contains((string)($api['stderr'] ?? ''), 'Warning') && !str_contains((string)($api['stderr'] ?? ''), 'Fatal'), 'the API raised no PHP warnings');

T::eq([], $warnings, 'no PHP warnings or notices from the code under test');
restore_error_handler();

exit(T::summary());
