<?php
/**
 * IPv6 in the VPN diagnostics findings (vpn.ipv6_routes): overlaps, AllowedIPs mismatches and route conflicts are
 * judged per address family, with prefix arithmetic on inet_pton bytes.
 *
 *  1. The prefix helpers (vpn_net_contains / vpn_net_overlap) against an independent bit-string reference, including
 *     prefix lengths that are not multiples of 8, /0 and /128, and mixed families.
 *  2. IPv4 is unchanged: every IPv4 scenario of tests/fixtures/vpn/diag_scenarios.php, and the IPv4 configuration
 *     fixtures alone, in pairs and all together, give exactly the findings recorded with the diagnostics as they were
 *     before (tests/fixtures/vpn/diag_ipv4_golden.json, diag_ipv4_fixtures_golden.json).
 *  3. The same faults written in IPv6 are found; consistent IPv6 configurations raise nothing; dual-stack adds only
 *     the genuine IPv6 finding; prefixes assigned at runtime and IPv4-only peers are not judged.
 *
 * No database writes. Documentation ranges for IPv6 (2001:db8::/32) and WAN addresses; RFC 1918 IPv4 LANs as in the
 * other VPN suites.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_routes && DB_NAME=opnsense_fw_test_routes php tests/vpn_ipv6_diagnostics_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/vpn/vpn.php';
require_once TEST_ROOT . '/tests/fixtures/vpn/diag_scenarios.php';

$warnings = [];
set_error_handler(function (int $no, string $msg, string $file, int $line) use (&$warnings) {
    if (str_contains($file, '/vendor/')) { return false; }
    $warnings[] = basename($file) . ':' . $line . ' ' . $msg;
    return true;
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('Prefix arithmetic on inet_pton bytes, against a bit-string reference');
/** Reference: the address as a string of 0/1 characters, from inet_pton bytes. */
function bits_of(string $ip): string {
    $out = '';
    foreach (str_split(inet_pton($ip)) as $byte) { $out .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT); }
    return $out;
}
function ref_contains(string $outer, string $inner): bool {
    [$oa, $ob] = explode('/', $outer); [$ia, $ib] = explode('/', $inner);
    if (strlen(bits_of($oa)) !== strlen(bits_of($ia)) || (int)$ib < (int)$ob) { return false; }
    return substr(bits_of($oa), 0, (int)$ob) === substr(bits_of($ia), 0, (int)$ob);
}
function ref_overlap(string $a, string $b): bool { return ref_contains($a, $b) || ref_contains($b, $a); }

foreach ([
    ['2001:db8::/32', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128', true, 'the last address of a /32'],
    ['2001:db8::/32', '2001:db9::/128', false, 'the first address after a /32'],
    ['2001:db8:a::/47', '2001:db8:b::/48', true, 'a /47 holds the odd /48 next to it'],
    ['2001:db8:b::/47', '2001:db8:c::/48', false, '... but not the one after (bit 47 differs)'],
    ['2001:db8:0:0:8000::/65', '2001:db8::8000:0:0:1/128', true, 'a /65 (upper half of a /64)'],
    ['2001:db8:0:0:8000::/65', '2001:db8::7fff:ffff:ffff:ffff/128', false, 'the lower half is outside the /65'],
    ['2001:db8::/127', '2001:db8::1/128', true, 'a /127 holds ::1'],
    ['2001:db8::/127', '2001:db8::2/128', false, 'and not ::2'],
    ['::/0', '2001:db8::1/128', true, '::/0 holds every IPv6 address'],
    ['::/0', '192.0.2.1/32', false, '... and no IPv4 one'],
    ['0.0.0.0/0', '2001:db8::/32', false, '0.0.0.0/0 holds no IPv6 prefix'],
    ['2001:db8::1/128', '2001:db8::1/128', true, 'a /128 holds itself'],
    ['2001:db8::1/128', '2001:db8::/64', false, 'a /128 does not hold its /64'],
    ['198.51.100.0/23', '198.51.101.128/25', true, 'IPv4 through the same helper: a /23 holds the upper /25 of its second /24'],
    ['198.51.100.0/24', '198.51.101.0/25', false, 'IPv4: and a /24 does not hold the next /24'],
] as [$o, $i, $want, $why]) {
    T::eq($want, vpn_net_contains($o, $i), "contains: {$why}");
    T::eq($want, ref_contains((string)vpn_net_norm($o), (string)vpn_net_norm($i)), "reference agrees: {$why}");
}
T::ok(!vpn_net_overlap('2001:db8::/64', '2001:db8:0:1::/64'), 'adjacent /64s do not overlap');
T::ok(vpn_net_overlap('2001:db8:0:1::/64', '2001:db8::/48') && vpn_net_overlap('2001:db8::/48', '2001:db8:0:1::/64'), 'overlap is symmetric');
T::ok(!vpn_net_overlap('2001:db8::/32', 'junk') && !vpn_net_contains('junk', '2001:db8::/32') && !vpn_net_overlap('2001:db8::zz/64', '2001:db8::/32'),
      'anything that is not a prefix overlaps nothing');
T::ok(!vpn_net_overlap('::ffff:192.0.2.0/120', '192.0.2.0/24'), 'an IPv4-mapped IPv6 prefix is IPv6, not the IPv4 network');

// Randomised against the reference: prefixes in 2001:db8::/32 with lengths across the whole range.
mt_srand(20261215);
$agree = 0; $n = 0; $firstBad = null;
for ($k = 0; $k < 1500; $k++) {
    $mk = function () {
        $words = ['2001', 'db8'];
        for ($w = 0; $w < 6; $w++) { $words[] = dechex(mt_rand(0, 3) === 0 ? mt_rand(0, 0xffff) : mt_rand(0, 3)); }
        return implode(':', $words) . '/' . mt_rand(32, 128);
    };
    $a = (string)vpn_net_norm($mk()); $b = (string)vpn_net_norm($mk());
    $n++;
    if (vpn_net_contains($a, $b) === ref_contains($a, $b) && vpn_net_overlap($a, $b) === ref_overlap($a, $b)) { $agree++; }
    elseif ($firstBad === null) { $firstBad = "{$a} / {$b}"; }
}
T::eq($n, $agree, "1500 random IPv6 prefix pairs: containment and overlap agree with the bit-string reference" . ($firstBad ? " (first disagreement {$firstBad})" : ''));

T::eq(['2001:db8:a::/64'], vpn_ep_fam(['remote_networks6' => ['2001:db8:a::/64', '192.0.2.0/24', 'junk']], 'remote_networks', 6), 'vpn_ep_fam: the *6 field, IPv6 entries only');
T::eq(['10.1.0.0/24'], vpn_ep_fam(['remote_networks' => ['10.1.0.0/24', '2001:db8::/32']], 'remote_networks', 4), 'vpn_ep_fam: the IPv4 field, IPv4 entries only');
T::eq([], vpn_ep_fam([], 'allowed_ips', 6), 'vpn_ep_fam: an endpoint without the field');

// ---------------------------------------------------------------------------------------------------------------------
T::group('IPv4 findings are unchanged');
$golden = json_decode((string)file_get_contents(TEST_ROOT . '/tests/fixtures/vpn/diag_ipv4_golden.json'), true);
$v4 = dg_scenarios(4);
T::eq(array_keys($golden), array_keys($v4), 'every IPv4 scenario has a recorded result');
foreach ($v4 as $name => $devs) {
    T::eq($golden[$name] ?? null, dg_findings($devs), "IPv4 scenario {$name}: identical findings (ids, titles, evidence)");
}
$fx = TEST_ROOT . '/tests/fixtures/configs/';
$files = ['opnsense-26.7-edge-sanitized.xml', 'opnsense-26.7-home-sanitized.xml', 'pfsense-ce-2.7.2-synthetic.xml', 'pfsense-plus-25.07-synthetic.xml'];
$devs = [];
foreach ($files as $i => $f) {
    $m = platform_normalize_config((string)file_get_contents($fx . $f));
    $devs[] = ['id' => 100 + $i, 'hostname' => $f, 'customer_id' => 1, 'customer_name' => 'A', 'site_id' => null, 'site_name' => null,
        'platform' => $m['platform'] ?? 'opnsense', 'platform_label' => 'x', 'wan_ip' => null, 'telemetry_at' => null,
        'config' => vpn_slice_from_model($m), 'config_time' => '2026-01-01 00:00:00', 'runtime' => [], 'activity' => []];
}
$sets = [];
foreach ($devs as $d) { $sets[] = [$d]; }
for ($i = 0; $i < 4; $i++) { for ($k = $i + 1; $k < 4; $k++) { $sets[] = [$devs[$i], $devs[$k]]; } }
$sets[] = $devs;
$fgold = json_decode((string)file_get_contents(TEST_ROOT . '/tests/fixtures/vpn/diag_ipv4_fixtures_golden.json'), true);
$same = 0;
foreach ($sets as $s) {
    $key = implode('+', array_column($s, 'hostname'));
    $got = array_map(fn($x) => [$x['id'], $x['type'], $x['severity'], $x['title'], $x['evidence']],
                     vpn_diagnose(vpn_build_topology($s, [], ['now' => 1700000000]), $s, ['now' => 1700000000]));
    if (($fgold[$key] ?? null) === $got) { $same++; } else { T::eq($fgold[$key] ?? null, $got, "configuration fixtures {$key}"); }
}
T::eq(count($sets), $same, 'the real and synthetic IPv4 configuration fixtures, alone, in pairs and together: identical findings (' . count($sets) . ' sets)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The same faults in IPv6 are found');
$v6 = dg_scenarios(6);
$f6 = [];
foreach ($v6 as $name => $d) { $f6[$name] = dg_findings($d); }
$types = fn(array $f) => array_values(array_unique(array_column($f, 'type')));
$titles = fn(array $f) => implode(' | ', array_column($f, 'title'));
T::eq([], $f6['consistent'], 'a consistent IPv6-only tunnel raises nothing');
T::eq([], $f6['route_present'], '"disable routes" with a static IPv6 route into the tunnel raises nothing');
T::eq([], $f6['route_inside_allowedips'], 'an IPv6 route for a /65 inside an allowed /64 raises nothing (prefix math, not text)');

T::ok(in_array('Overlapping subnets in one routing domain: dg-a 2001:db8:a::/64 vs dg-b 2001:db8:a::/64', array_column($f6['overlap_domain'], 'title'), true),
      'the same IPv6 LAN at both ends of a tunnel is an overlap');
T::eq('critical', $f6['overlap_domain'][0]['severity'] ?? null, 'critical, as for IPv4');
T::ok(in_array('dg-a: tunnel "to-dg-b" routes 2001:db8:a::/64, which overlaps local 2001:db8:a::/64', array_column($f6['self_overlap'], 'title'), true),
      'IPv6 AllowedIPs overlapping the firewall\'s own IPv6 LAN');
$am = array_column($f6['allowedips_mismatch'], 'severity', 'title');
T::eq('critical', $am['dg-a does not allow dg-b\'s tunnel address 2001:db8:ff::2'] ?? null, 'a missing IPv6 peer tunnel address is critical');
T::ok(isset($am['dg-a sends 2001:db8:77::/48 to dg-b, which has no such network']), 'an IPv6 network the far side does not have');
T::ok(isset($am['dg-a: dg-b\'s LAN 2001:db8:b::/64 is not in AllowedIPs']), 'the far side\'s IPv6 LAN missing from AllowedIPs');
T::ok(in_array('dg-a: static route for 2001:db8:b::/64 bypasses tunnel "to-dg-b"', array_column($f6['route_conflict'], 'title'), true),
      'an IPv6 static route sending a tunnel network out the WAN is a route conflict');
T::ok(in_array('dg-a: no route to 2001:db8:b::/64 through WireGuard "to-dg-b"', array_column($f6['route_missing'], 'title'), true),
      '"disable routes" with no IPv6 route into the tunnel');
T::ok(in_array('dg-a: static route 2001:db8:77::/48 enters WireGuard but no peer allows it', array_column($f6['route_not_in_allowedips'], 'title'), true),
      'an IPv6 route into WireGuard that no peer allows');
T::ok(in_array('dg-b returns traffic for 2001:db8:a::/64 via wan instead of the tunnel', array_column($f6['asymmetric_return'], 'title'), true),
      'the far side returning IPv6 traffic through its WAN');
T::eq(['policy'], $types($f6['policy_block_first']), 'an IPv6 block rule before any pass rule on the tunnel interface');
foreach ($v6 as $name => $d) {
    if ($name === 'consistent') { continue; }
    T::eq(count($golden[$name]), count($f6[$name]), "IPv6 scenario {$name}: as many findings as its IPv4 twin ({$titles($f6[$name])})");
}
$all6 = [];
foreach ($v6 as $d) { foreach (vpn_diagnose(vpn_build_topology($d, [], ['now' => 1765000000]), $d, ['now' => 1765000000]) as $f) { $all6[] = $f; } }
T::eq([], array_values(array_filter(array_column($all6, 'probe'))), 'IPv6 findings offer no probe (the VPN probe is IPv4 only)');
$all4 = [];
foreach ($v4 as $d) { foreach (vpn_diagnose(vpn_build_topology($d, [], ['now' => 1765000000]), $d, ['now' => 1765000000]) as $f) { $all4[] = $f; } }
T::ok(count(array_filter(array_column($all4, 'probe'))) >= 5, 'IPv4 findings keep their probes');
T::ok(!array_filter($all6, fn($f) => (bool)array_filter($f['evidence'], fn($e) => (bool)preg_match('/\b10\.\d+\.\d+\.\d+/', $e))),
      'IPv6-only scenarios: no IPv4 address in any evidence');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Dual stack: an IPv4 fault plus a consistent IPv6 layer adds nothing false');
foreach (dg_scenarios(46) as $name => $d) {
    $ids = array_column(dg_findings($d), 'title', 'id');
    $extra = array_diff_key($ids, array_column($golden[$name], 'title', 'id'));
    $expect = in_array($name, ['route_missing', 'route_present'], true)
        ? ['dg-a: no route to 2001:db8:b::/64 through WireGuard "to-dg-b"']   // "disable routes" applies to IPv6 too, and only IPv4 has a route
        : [];
    T::eq($expect, array_values($extra), "dual-stack {$name}: the IPv4 findings, plus only the genuine IPv6 ones");
    T::eq([], array_values(array_diff_key(array_column($golden[$name], 'title', 'id'), $ids)), "dual-stack {$name}: no IPv4 finding lost");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('IPv6 is not judged where the configuration cannot say');
// B's LAN takes its IPv6 prefix from DHCPv6 prefix delegation: "B has no such network" cannot be concluded.
[$a, $b] = dg_scenarios(6)['allowedips_mismatch'];
$b['config']['interfaces']['lan']['ipv6'] = 'track6';
$b['config']['interfaces']['lan']['network6'] = null;
$t = array_column(dg_findings([$a, $b]), 'title');
T::ok(!array_filter($t, fn($x) => str_contains($x, 'which has no such network')), 'a far side with a runtime-assigned IPv6 LAN: no "no such network" finding');
T::ok(in_array('dg-a does not allow dg-b\'s tunnel address 2001:db8:ff::2', $t, true), 'the tunnel-address check still runs (both tunnel addresses are configured)');
// A carries IPv6 on the tunnel, B only IPv4: B's missing IPv6 is a choice, not a fault.
[$a, $b] = dg_scenarios(46)['consistent'];
$b['config']['vpn']['wireguard']['instances'][0]['addresses'] = ['10.99.0.2/30'];
$b['config']['vpn']['wireguard']['peers'][0]['allowed_ips'] = ['10.99.0.1/32', '10.31.0.0/24'];
$b['config']['interfaces']['lan']['ipv6'] = null; $b['config']['interfaces']['lan']['network6'] = null;
$a['config']['vpn']['wireguard']['peers'][0]['allowed_ips'] = ['10.99.0.2/32', '10.32.0.0/24'];
$t = dg_findings([$a, $b]);
T::eq([], array_column($t, 'title'), 'a dual-stack firewall with an IPv4-only peer raises no IPv6 finding');
// IPsec: an IPv6 static route for an IPv6 phase 2 remote network out of the WAN.
$hqM = platform_normalize_config((string)file_get_contents($fx . 'opnsense-ipv6-hq-synthetic.xml'));
$hq = dg_dev(1, 'hq6', ['wan' => '203.0.113.9', 'peer' => [], 'own_key' => 'K', 'peer_key' => 'L', 'peer_ep' => null, 'peer_name' => 'n']);
$hq['config'] = vpn_slice_from_model($hqM);
$base = array_column(dg_findings([$hq]), 'title');
$hq['config']['routes'][] = ['network' => '2001:db8:b::/56', 'gateway' => 'WAN_GW6', 'enabled' => true, 'description' => 'stale'];
$after = array_column(dg_findings([$hq]), 'title');
$new = array_values(array_diff($after, $base));
T::ok(in_array('hq6: static route for 2001:db8:b::/56 bypasses tunnel "ipsec-v6"', $new, true),
      'IPsec: an IPv6 static route covering an IPv6 phase 2 remote network, out of the WAN, is a route conflict');
T::ok(!array_filter($new, fn($x) => str_contains($x, '192.0.2')), 'and it is not compared with the IPv4 selectors');

T::eq([], $warnings, 'no PHP warnings or notices from the code under test');
restore_error_handler();
exit(T::summary());
