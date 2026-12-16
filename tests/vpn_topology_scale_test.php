<?php
/**
 * VPN topology at fleet scale (vpn.topology_scale): the indexed matching and the indexed diagnostics produce exactly
 * what the old pairwise code produced.
 *
 * tests/lib/vpn_topology_reference.php keeps verbatim copies of vpn_match_endpoints(), vpn_build_topology() and
 * vpn_diagnose() as they were before the change (renamed vpn_ref_*). Every comparison below serializes both results
 * and requires the bytes to be identical (order of tunnels, links, candidates and findings included):
 *
 *   - every configuration fixture in tests/fixtures/configs, alone and all together, and every scenario of
 *     tests/fixtures/vpn/diag_scenarios.php (IPv4, IPv6 and dual-stack);
 *   - 400 random fleets (tests/lib/vpn_random_fleet.php) with values drawn from tiny pools so that keys, shared NAT
 *     addresses, identities, selectors, tunnel networks and overlapping prefixes repeat: real, one-way, tied and
 *     ambiguous matches, with operator pair / un-pair / classify rows;
 *   - vpn_match_endpoints() on hand-damaged endpoints (nulls, floats, nested arrays, string firewall ids, unknown
 *     protocols), where the index cannot read a value and must fall back to comparing with every endpoint;
 *   - a 300-firewall hub-and-spoke fleet of real tunnels, and its matching work grows linearly.
 *
 * The seeded 100/300-firewall fleets are compared in tests/perf_fleet_test.php; the 1,000-firewall comparison is
 * recorded in docs/PERFORMANCE.md. No database is used.
 *
 *   php tests/vpn_topology_scale_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/vpn/collect.php';
require_once TEST_ROOT . '/tests/lib/vpn_topology_reference.php';
require_once TEST_ROOT . '/tests/lib/vpn_random_fleet.php';
require_once TEST_ROOT . '/tests/fixtures/vpn/diag_scenarios.php';

const VTS_NOW = 1800000000;

/** Old and new topology, then old and new findings on the (identical) topology; returns [same topology, same findings, topology]. */
function vts_compare(array $devices, array $pairings = []): array
{
    $opts = ['now' => VTS_NOW, 'probes' => []];
    $old = vpn_ref_build_topology($devices, $pairings, $opts);
    $new = vpn_build_topology($devices, $pairings, $opts);
    $sameTopo = serialize($old) === serialize($new);
    $sameFind = serialize(vpn_ref_diagnose($old, $devices, ['now' => VTS_NOW])) === serialize(vpn_diagnose($new, $devices, ['now' => VTS_NOW]));
    return [$sameTopo, $sameFind, $new];
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Fixtures');
$fixtureDevs = [];
foreach (glob(TEST_ROOT . '/tests/fixtures/configs/*.xml') as $i => $file) {
    $m = platform_normalize_config((string)file_get_contents($file));
    $fixtureDevs[] = vfleet_device(100 + $i, basename($file, '.xml'), vpn_slice_from_model($m), ['platform' => $m['platform'] ?? 'opnsense']);
}
T::ok(count($fixtureDevs) >= 6, 'every configuration fixture parsed (' . count($fixtureDevs) . ')');
foreach ($fixtureDevs as $d) {
    [$t, $f] = vts_compare([$d]);
    T::ok($t && $f, "{$d['hostname']}: identical topology and findings");
}
[$t, $f, $topo] = vts_compare($fixtureDevs);
$linked = count(array_filter($topo['tunnels'], fn($x) => $x['b'] !== null));
T::ok($t && $f, "all fixtures as one fleet: identical topology and findings ({$linked} matched tunnels, " . count($topo['ambiguous']) . ' ambiguous endpoints)');
T::ok($linked >= 2, 'the fixture fleet contains matched tunnels, so matching is really exercised');

$scen = 0; $bad = [];
foreach ([4, 6, 46] as $fam) {
    foreach (dg_scenarios($fam) as $name => $devs) {
        [$t, $f] = vts_compare($devs);
        $scen++;
        if (!$t || !$f) { $bad[] = "{$fam}/{$name}"; }
    }
}
T::ok($scen >= 30 && !$bad, "diagnostics scenarios (IPv4, IPv6, dual-stack): identical for all {$scen}" . ($bad ? ' - differ: ' . implode(', ', $bad) : ''));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Random fleets');
$bad = []; $stats = ['links' => 0, 'manual' => 0, 'ambiguous' => 0, 'ties' => 0, 'v6' => 0, 'findings' => 0, 'endpoints' => 0];
for ($seed = 1; $seed <= 400; $seed++) {
    $devs = vfleet_random($seed, 3 + $seed % 23);
    $pair = $seed % 3 === 0 ? vfleet_random_pairings($seed, $devs) : [];
    [$t, $f, $topo] = vts_compare($devs, $pair);
    if (!$t || !$f) { $bad[] = $seed . ($t ? ' (findings)' : ' (topology)'); }
    foreach ($topo['tunnels'] as $x) {
        if ($x['b'] !== null) { $stats['links']++; if ($x['relationship'] === 'manual') { $stats['manual']++; } }
        if (vpn_net_list(array_merge($x['a']['remote_networks6'] ?? [], $x['a']['tunnel_nets6'] ?? []), 6)) { $stats['v6']++; }
    }
    foreach ($topo['ambiguous'] as $list) {
        $stats['ambiguous']++;
        if (isset($list[1]) && $list[0]['score'] === $list[1]['score']) { $stats['ties']++; }
    }
    $stats['endpoints'] += count($topo['endpoints']);
}
printf("  random fleets: %d endpoints, %d matched tunnels (%d by operators), %d ambiguous endpoints (%d with tied candidates), %d with IPv6\n",
    $stats['endpoints'], $stats['links'], $stats['manual'], $stats['ambiguous'], $stats['ties'], $stats['v6']);
T::ok(!$bad, '400 random fleets: identical topology and findings' . ($bad ? ' - differ for seeds ' . implode(', ', array_slice($bad, 0, 10)) : ''));
T::ok($stats['links'] >= 100 && $stats['manual'] >= 5 && $stats['ambiguous'] >= 100 && $stats['ties'] >= 20 && $stats['v6'] >= 100,
      'the random fleets exercise inferred and operator links, ambiguity, tied candidates and IPv6');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Damaged endpoints');
// Endpoints that never come out of vpn_build_endpoints() but can be handed to vpn_match_endpoints(): values the index
// cannot read must make it compare that endpoint with every other of its protocol, so results, warnings and errors
// stay those of the old code.
set_error_handler(fn() => true, E_WARNING | E_NOTICE | E_DEPRECATED);
$damage = [
    fn($e) => ['remote_networks' => [null]] + $e,
    fn($e) => ['local_networks' => [1.5, '10.1.2.0/24']] + $e,
    fn($e) => ['tunnel_nets' => [['10.88.0.0/24']]] + $e,
    fn($e) => ['remote_ids' => ['public_key' => ['x']] + $e['remote_ids']] + $e,
    fn($e) => ['remote_ids' => ['host' => 1.0] + $e['remote_ids']] + $e,
    fn($e) => ['remote_ids' => ['ids' => [null]] + $e['remote_ids']] + $e,
    fn($e) => ['selectors' => [['local' => null, 'remote' => ['10.0.0.0/8']]]] + $e,
    fn($e) => ['firewall_id' => (string)$e['firewall_id']] + $e,
    fn($e) => ['protocol' => 'gre', 'kind' => 'ovpn_client'] + $e,
    fn($e) => ['tunnel_ips' => [true]] + $e,
    fn($e) => ['peer_tunnel_ips' => ['10.99.0.2/32', 7]] + $e,
];
$bad = []; $runs = 0; $errors = 0;
for ($seed = 1; $seed <= 120; $seed++) {
    $devs = vfleet_random(5000 + $seed, 4 + $seed % 9);
    $byId = []; $eps = [];
    foreach ($devs as $d) { $byId[$d['id']] = $d; foreach (vpn_build_endpoints($d) as $e) { $eps[$e['key']] = $e; } }
    if (!$eps) { continue; }
    mt_srand($seed);
    $keys = array_keys($eps);
    for ($k = 0, $m = mt_rand(1, 3); $k < $m; $k++) {
        $key = $keys[mt_rand(0, count($keys) - 1)];
        $eps[$key] = $damage[mt_rand(0, count($damage) - 1)]($eps[$key]);
    }
    $idx = vpn_pairings_index(vfleet_random_pairings($seed, $devs));
    $run = function (callable $fn) use ($eps, $byId, $idx) {
        try { return serialize($fn($eps, $byId, $idx)); } catch (Throwable $e) { return get_class($e) . ': ' . $e->getMessage(); }
    };
    $o = $run('vpn_ref_match_endpoints'); $n = $run('vpn_match_endpoints');
    $runs++;
    if (!str_starts_with($o, 'a:')) { $errors++; }
    if ($o !== $n) { $bad[] = $seed; }
}
restore_error_handler();
T::ok($runs >= 100 && !$bad, "{$runs} fleets with damaged endpoints: identical matching, errors included ({$errors} raised the same error)" . ($bad ? ' - differ for seeds ' . implode(', ', $bad) : ''));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Hub and spoke at scale');
$hs = vfleet_hub_spoke(300);
$st = null;
[$t, $f, $topo] = vts_compare($hs);
vpn_build_topology($hs, [], ['now' => VTS_NOW], $st);
$links = array_filter($topo['tunnels'], fn($x) => $x['b'] !== null);
$protos = array_count_values(array_column(array_column($links, 'a'), 'protocol'));
ksort($protos);
T::ok($t && $f, '300 firewalls of real tunnels: identical topology and findings');
T::eq(270, count($links), 'every spoke is matched to its hub (270 tunnels: ' . json_encode($protos) . ')');
T::ok(!$topo['ambiguous'], 'and nothing is ambiguous');
// A spoke shares its hub's key, address or server address with all nine tunnel ends on the hub, so nine pairs per
// spoke are worth scoring; the old code scored every pair of endpoints of a protocol on two firewalls (47,250 here).
T::eq(270 * 9, $st['scored'], 'only each spoke against the nine tunnel ends of its hub is scored (' . $st['scored'] . ')');
T::ok($st['probes'] <= 3 * $st['endpoints'], "index lookups stay linear: {$st['probes']} for {$st['endpoints']} endpoints");

exit(T::summary());
