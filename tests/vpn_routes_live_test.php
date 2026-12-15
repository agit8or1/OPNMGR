<?php
/**
 * The live kernel routing table (vpn.ipv6_routes, agent 1.9.6, migration 0070).
 *
 * Agent side: health_collect.py's netstat parsers (libxo JSON and the plain-text fallback) on synthetic output shaped
 * after FreeBSD's netstat (route.c field names; no firewall runs 1.9.6 yet, so nothing here was captured from a
 * device), and collect_routes() end to end with a fake netstat on PATH: the cadence (unchanged table not re-sent,
 * re-sent after ten minutes or when it changes), the text fallback and the 2000-entry cap.
 * Manager side: validation of every field (vpn_kroute_entry / vpn_kroutes_normalise), ingestion through the real,
 * signed check-in endpoint, the comparison with the configured routes, and the Routes page as a scoped technician
 * (escaping, customer scope, older agents, pfSense, stale and truncated tables).
 *
 * Documentation ranges only (2001:db8::/32, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_routes && DB_NAME=opnsense_fw_test_routes php tests/vpn_routes_live_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/vpn/vpn.php';
require_once TEST_ROOT . '/inc/scope.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$warnings = [];
set_error_handler(function (int $no, string $msg, string $file, int $line) use (&$warnings) {
    if (str_contains($file, '/vendor/')) { return false; }
    $warnings[] = basename($file) . ':' . $line . ' ' . $msg;
    return true;
});

$TMP = sys_get_temp_dir() . '/opnmgr-kroutes-' . getmypid();
@mkdir($TMP, 0700, true);
$F = []; $C = []; $U = [];
register_shutdown_function(function () use (&$F, &$C, &$U, $TMP) {
    exec('rm -rf ' . escapeshellarg($TMP));
    foreach ($F as $id) {
        foreach (['firewall_route_tables', 'vpn_config_cache', 'firewall_gateways', 'backups', 'firewall_agents', 'agent_request_nonces',
                  'audit_log', 'system_logs', 'firewall_commands'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($U as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    foreach ($C as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
});

$py = trim((string)shell_exec('command -v python3'));
$collector = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py';
$fx = TEST_ROOT . '/tests/fixtures/agent';
$src = (string)file_get_contents($collector);
file_put_contents("{$TMP}/h.py", <<<PY
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("hc", sys.argv[1]); hc = importlib.util.module_from_spec(spec); spec.loader.exec_module(hc)
op, arg = sys.argv[2], sys.argv[3]
text = open(arg).read() if arg.startswith("/") else arg
print(json.dumps(hc.parse_netstat_json(text) if op == "json" else hc.parse_netstat_text(text)))
PY);
$parse = fn(string $op, string $arg) => json_decode((string)shell_exec(escapeshellarg($py) . ' -I ' . escapeshellarg("{$TMP}/h.py") . ' '
    . escapeshellarg($collector) . ' ' . escapeshellarg($op) . ' ' . escapeshellarg($arg) . ' 2>&1'), true);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Agent: netstat parsers');
$j = $parse('json', "{$fx}/netstat-rn-libxo.json");
T::ok(is_array($j) && count($j) === 24, 'libxo JSON: 24 routes (10 IPv4, 14 IPv6)');
T::eq([10, 14], [count(array_filter($j ?? [], fn($r) => $r['af'] === 4)), count(array_filter($j ?? [], fn($r) => $r['af'] === 6))], 'families from "Internet" / "Internet6"');
T::eq(['af' => 4, 'dst' => 'default', 'gw' => '203.0.113.1', 'flags' => 'UGS', 'if' => 'em0'], $j[0] ?? null, 'fields: destination, gateway, flags, interface-name');
T::ok(in_array(['af' => 6, 'dst' => 'fe80::%em1/64', 'gw' => 'link#2', 'flags' => 'U', 'if' => 'em1'], $j ?? [], true), 'a scoped link-local prefix is passed through raw (the manager validates it)');
$t = $parse('text', "{$fx}/netstat-rnW.txt");
T::eq($j, $t, 'plain-text fallback (netstat -rnW) gives exactly the same routes');
T::eq(null, $parse('json', 'netstat: illegal option -- -'), 'an error message is not a table (None)');
T::eq(null, $parse('json', '{"statistics": {}}'), 'JSON without rt-family is not a table');
T::eq(null, $parse('json', ''), 'no output is not a table');
T::eq(null, $parse('text', 'netstat: kvm not available'), 'text without a Destination header is not a table');
T::eq([], $parse('json', '{"statistics": {"route-information": {"route-table": {"rt-family": [{"address-family": "Netgraph", "rt-entry": [{"destination": "x"}]}]}}}}'),
      'other address families are ignored');
$long = $parse('json', json_encode(['statistics' => ['route-information' => ['route-table' => ['rt-family' => [['address-family' => 'Internet',
    'rt-entry' => [['destination' => str_repeat('1', 300), 'gateway' => str_repeat('g', 300), 'flags' => str_repeat('U', 40), 'interface-name' => str_repeat('i', 90)]]]]]]]]));
T::eq([80, 80, 16, 32], [strlen($long[0]['dst'] ?? ''), strlen($long[0]['gw'] ?? ''), strlen($long[0]['flags'] ?? ''), strlen($long[0]['if'] ?? '')], 'every field is clamped on the agent');
T::ok(str_contains($src, '["netstat", "-rn", "-W", "--libxo", "json"], timeout=TIMEOUT') && str_contains($src, '["netstat", "-rnW"], timeout=TIMEOUT'),
      'numeric netstat (-n: no DNS lookups), JSON first then text, each with a timeout');
T::ok(str_contains($src, '("routes", collect_routes)'), 'reported in the check-in as health.routes');
T::ok(str_contains($src, 'ROUTES_MAX = 2000') && str_contains($src, 'ROUTES_INTERVAL = 600'), 'capped at 2000 entries, at most every ten minutes unless it changes');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Agent: collect_routes cadence, fallback and cap');
@mkdir("{$TMP}/bin", 0700);
@mkdir("{$TMP}/state", 0700);
// The fake netstat prints the file named in {$TMP}/mode: json, text (JSON rejected) or big.
$fake = "#!/bin/sh\necho \"\$*\" >> {$TMP}/netstat.calls\nmode=\$(cat {$TMP}/mode)\n"
      . "case \"\$*\" in\n"
      . "  *libxo*) if [ \"\$mode\" = text ]; then echo 'netstat: illegal option -- -' >&2; exit 1; fi; cat {$TMP}/table.json ;;\n"
      . "  *) cat " . escapeshellarg("{$fx}/netstat-rnW.txt") . " ;;\n"
      . "esac\n";
file_put_contents("{$TMP}/bin/netstat", $fake);
chmod("{$TMP}/bin/netstat", 0700);
copy("{$fx}/netstat-rn-libxo.json", "{$TMP}/table.json");
file_put_contents("{$TMP}/mode", 'json');
$collect = fn() => json_decode((string)shell_exec('OPNMGR_AGENT_STATE_DIR=' . escapeshellarg("{$TMP}/state") . ' PATH=' . escapeshellarg("{$TMP}/bin:/usr/bin:/bin")
    . ' ' . escapeshellarg($py) . ' -I -c ' . escapeshellarg('import importlib.util,json,sys; s=importlib.util.spec_from_file_location("hc",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.collect_routes()))')
    . ' ' . escapeshellarg($collector) . ' 2>&1'), true);
$r1 = $collect();
T::ok(is_array($r1) && count($r1['routes']) === 24 && $r1['source'] === 'netstat-json' && $r1['total'] === 24 && $r1['truncated'] === false
      && preg_match('/^[0-9a-f]{64}$/', (string)$r1['hash']), 'first collection reports the table: JSON source, total, not truncated, sha256 hash');
T::ok(is_int($r1['collected_at'] ?? null) && abs($r1['collected_at'] - time()) < 60, 'with its collection time');
T::eq(null, $collect(), 'an unchanged table is not sent again within ten minutes (the manager keeps the last one)');
$st = json_decode((string)file_get_contents("{$TMP}/state/routes_state.json"), true);
$st['reported_at'] -= 601;
file_put_contents("{$TMP}/state/routes_state.json", json_encode($st));
$r2 = $collect();
T::ok(is_array($r2) && $r2['hash'] === $r1['hash'], 'after ten minutes the same table is reported again');
$tbl = json_decode((string)file_get_contents("{$TMP}/table.json"), true);
$tbl['statistics']['route-information']['route-table']['rt-family'][0]['rt-entry'][] = ['destination' => '198.51.100.0/27', 'gateway' => '203.0.113.1', 'flags' => 'UGS', 'interface-name' => 'em0'];
file_put_contents("{$TMP}/table.json", json_encode($tbl));
$r3 = $collect();
T::ok(is_array($r3) && count($r3['routes']) === 25 && $r3['hash'] !== $r1['hash'], 'a changed table is reported at once');
file_put_contents("{$TMP}/mode", 'text');
@unlink("{$TMP}/state/routes_state.json");
$r4 = $collect();
T::ok(is_array($r4) && $r4['source'] === 'netstat-text' && count($r4['routes']) === 24, 'when --libxo is refused, the plain-text table is used');
$calls = file("{$TMP}/netstat.calls", FILE_IGNORE_NEW_LINES) ?: [];
T::ok(in_array('-rn -W --libxo json', $calls, true) && in_array('-rnW', $calls, true), 'netstat was called as -rn -W --libxo json, then -rnW');
// More than 2000 routes: cut, counted, flagged.
$many = [];
for ($i = 0; $i < 2500; $i++) { $many[] = ['destination' => sprintf('2001:db8:%x::/48', $i), 'gateway' => 'link#5', 'flags' => 'US', 'interface-name' => 'wg0']; }
file_put_contents("{$TMP}/table.json", json_encode(['statistics' => ['route-information' => ['route-table' => ['rt-family' => [['address-family' => 'Internet6', 'rt-entry' => $many]]]]]]));
file_put_contents("{$TMP}/mode", 'json');
@unlink("{$TMP}/state/routes_state.json");
$big = $collect();
T::ok(is_array($big) && count($big['routes']) === 2000 && $big['total'] === 2500 && $big['truncated'] === true, '2500 routes: 2000 sent, total 2500, marked truncated');
file_put_contents("{$TMP}/mode", 'text');
file_put_contents("{$TMP}/bin/netstat", "#!/bin/sh\necho 'netstat: kvm_open failed' >&2\nexit 1\n");
@unlink("{$TMP}/state/routes_state.json");
T::eq(null, $collect(), 'when netstat fails entirely the section is omitted (nothing is concluded)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Manager: validation of every reported field');
$e = fn(array $x) => vpn_kroute_entry($x + ['af' => 6, 'dst' => '2001:db8:a::/64', 'gw' => 'link#2', 'flags' => 'U', 'if' => 'em1']);
T::eq(['af' => 6, 'dst' => '2001:db8:a::/64', 'gw' => 'link#2', 'gw_kind' => 'link', 'flags' => 'U', 'if' => 'em1', 'scope' => null, 'host' => false], $e([]), 'a plain IPv6 prefix');
T::eq('0.0.0.0/0', $e(['af' => 4, 'dst' => 'default', 'gw' => '203.0.113.1'])['dst'] ?? null, '"default" is 0.0.0.0/0 for IPv4');
T::eq('::/0', $e(['dst' => 'default'])['dst'] ?? null, 'and ::/0 for IPv6');
T::eq(['fe80::/64', 'em1'], [$e(['dst' => 'fe80::%em1/64'])['dst'] ?? null, $e(['dst' => 'fe80::%em1/64'])['scope'] ?? null], 'a zone is split off and kept as the scope');
T::eq(['2001:db8:a:0:1::/80', true], [$e(['dst' => '2001:DB8:A:0:1:0:0:0/80'])['dst'] ?? null, $e(['dst' => '2001:db8::5'])['host'] ?? null], 'canonical (inet_pton/inet_ntop); a bare address is a host route');
T::eq(['2001:db8:0:1::1', 'ip'], [$e(['gw' => '2001:DB8:0:1:0:0:0:1'])['gw'] ?? null, $e(['gw' => '2001:db8:0:1::1'])['gw_kind'] ?? null], 'gateway address canonical');
T::eq('fe80::1', $e(['dst' => 'default', 'gw' => 'fe80::1%em0'])['gw'] ?? null, 'a scoped link-local gateway');
T::eq('00:0d:b9:aa:bb:cc', $e(['gw' => '00:0D:B9:AA:BB:CC'])['gw'] ?? null, 'a MAC gateway (ARP-style entry), lower case');
$noGw = $e(['gw' => '']);
T::eq([true, null, 'none'], [is_array($noGw), is_array($noGw) ? $noGw['gw'] : 'refused', is_array($noGw) ? $noGw['gw_kind'] : 'refused'], 'no gateway');
foreach ([
    'unknown family' => ['af' => 5], 'family as a word' => ['af' => 'inet6'], 'IPv4 prefix claimed as IPv6' => ['dst' => '192.0.2.0/24'],
    'IPv6 prefix claimed as IPv4' => ['af' => 4, 'dst' => '2001:db8::/32'], 'prefix length 129' => ['dst' => '2001:db8::/129'],
    'prefix length with a sign' => ['dst' => '2001:db8::/+64'], 'not an address' => ['dst' => '2001:db8::zz/64'],
    'shell characters in the zone' => ['dst' => 'fe80::%em0;reboot/64'], 'a zone on IPv4' => ['af' => 4, 'dst' => '192.0.2.1%em0'],
    'abbreviated classful IPv4' => ['af' => 4, 'dst' => '10/8'], 'markup as destination' => ['dst' => '<script>alert(1)</script>'],
    'over-long destination' => ['dst' => '2001:db8::/64' . str_repeat(' ', 80)], 'markup as gateway' => ['gw' => '<b>gw</b>'],
    'hostname as gateway' => ['gw' => 'router.example'], 'flags with spaces' => ['flags' => 'U G'], 'flags as a list' => ['flags' => ['U']],
    'interface with shell characters' => ['if' => 'em0;reboot'], 'interface too long' => ['if' => str_repeat('a', 33)],
    'destination as a number' => ['dst' => 42], 'empty destination' => ['dst' => ''],
] as $why => $bad) {
    T::eq(null, $e($bad), "refused: {$why}");
}
T::eq(null, vpn_kroute_entry('2001:db8::/64'), 'refused: not an object');

$rep = fn(array $routes, array $extra = []) => $extra + ['collected_at' => time() - 30, 'source' => 'netstat-json', 'hash' => str_repeat('a', 64), 'total' => count($routes), 'truncated' => false, 'routes' => $routes];
$agentRoutes = $j;   // what the agent would send for the fixture
$n = vpn_kroutes_normalise($rep($agentRoutes));
T::ok($n !== null && count($n['routes']) === 24 && $n['rejected'] === 0 && !$n['truncated'], 'the fixture table is accepted whole');
T::eq(null, vpn_kroutes_normalise($rep([])), 'an empty table is not plausible and changes nothing');
T::eq(null, vpn_kroutes_normalise(['routes' => 'x']), 'routes not a list: changes nothing');
T::eq(null, vpn_kroutes_normalise(['routes' => ['a' => ['af' => 4, 'dst' => 'default']]]), 'routes keyed like an object: changes nothing');
T::eq(null, vpn_kroutes_normalise($rep([['af' => 4, 'dst' => 'junk'], ['af' => 9]])), 'no valid entry at all: changes nothing');
$mixed = vpn_kroutes_normalise($rep(array_merge($agentRoutes, [['af' => 6, 'dst' => '<img src=x>', 'gw' => '', 'flags' => 'U', 'if' => 'em1'],
                                                              ['af' => 4, 'dst' => '192.0.2.0/24', 'gw' => '"><svg>', 'flags' => 'U', 'if' => 'em1']])));
T::eq([24, 2], [count($mixed['routes'] ?? []), $mixed['rejected'] ?? null], 'invalid entries are dropped and counted, the valid ones kept');
$future = vpn_kroutes_normalise($rep($agentRoutes, ['collected_at' => time() + 86400 * 30, 'source' => 'bash -c x', 'hash' => 'zz']));
T::ok(abs(strtotime($future['collected_at']) - time()) < 60 && $future['source'] === 'unknown' && $future['hash'] === null,
      'an implausible time is replaced by now; an unknown source and a malformed hash are not stored as given');
$many = [];
for ($i = 0; $i < 2600; $i++) { $many[] = ['af' => 6, 'dst' => sprintf('2001:db8:%x::/48', $i), 'gw' => 'link#5', 'flags' => 'US', 'if' => 'wg0']; }
$cut = vpn_kroutes_normalise($rep($many, ['total' => 2600]));
T::ok(count($cut['routes']) === VPN_KROUTES_MAX && $cut['truncated'] && $cut['total'] === 2600, 'the manager caps at 2000 entries too and marks the table truncated');
$cut2 = vpn_kroutes_normalise($rep(array_slice($many, 0, 2000), ['total' => 2500, 'truncated' => true]));
T::ok($cut2['truncated'] && $cut2['total'] === 2500, 'an agent-side cut is kept as reported');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Ingestion through the signed check-in');
foreach (['Alpha', 'Bravo'] as $nm) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__kr ' . $nm . ' ' . bin2hex(random_bytes(3))]);
    $C[$nm] = (int)db()->lastInsertId();
}
$HQ_XML = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-ipv6-hq-synthetic.xml');
$mkfw = function (string $tag, int $cid, ?string $agent = '1.9.6', string $family = 'opnsense', ?string $flavor = null, ?string $host = null) use (&$F, $TMP, $HQ_XML) {
    $hw = md5('kr-' . $tag . random_bytes(6));
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed, api_key_issued_at,
                   status, customer_id, platform_family, agent_flavor, agent_version, platform_verified_at, last_checkin) VALUES (?,?,?,?,?,1,NOW(),"online",?,?,?,?,NOW(),NOW())')
        ->execute([$host ?? ('__kr_' . $tag . '_' . bin2hex(random_bytes(2)) . '.example'), $hw, '198.51.100.31', opnmgr_encrypt($key), opnmgr_encrypt($secret), $cid, $family, $flavor, $agent]);
    $id = (int)db()->lastInsertId();
    $F[$tag] = $id;
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $HQ_XML);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'routes test', strlen($HQ_XML), $path, hash('sha256', $HQ_XML)]);
    return ['id' => $id, 'hw' => $hw, 'key' => $key, 'secret' => $secret];
};
$checkin = function (array $fw, array $payload) {
    $body = json_encode(array_merge(['hardware_id' => $fw['hw'], 'agent_version' => '1.9.6', 'opnsense_version' => '26.7.11'], $payload));
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $fw['secret']);
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $fw['key'], 'X-OPNMGR-Timestamp' => $ts,
                                                                               'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
};
$row = fn(int $id) => db()->query("SELECT * FROM firewall_route_tables WHERE firewall_id = {$id}")->fetch(PDO::FETCH_ASSOC) ?: null;

$a1 = $mkfw('a1', $C['Alpha'], '1.9.6', 'opnsense', null, 'hq6-<b>kr</b>');
$r = $checkin($a1, ['health' => ['routes' => $rep($agentRoutes)]]);
T::eq(200, $r['status'], 'check-in accepted (' . substr((string)$r['body'], 0, 100) . ')');
$stored = $row($a1['id']);
T::ok($stored && (int)$stored['stored_count'] === 24 && $stored['source'] === 'netstat-json' && (int)$stored['truncated'] === 0, 'the table is stored: 24 entries');
T::ok(!str_contains((string)$stored['routes'], '%') && str_contains((string)$stored['routes'], '"scope":"em1"'), 'stored canonical: zones kept apart from the prefix');
$checkin($a1, ['health' => ['gateways' => []]]);
T::eq(24, (int)$row($a1['id'])['stored_count'], 'a check-in without the section (unchanged table) keeps the stored one');
foreach ([['routes' => 'x'], ['routes' => []], ['routes' => [['af' => 4, 'dst' => '<x>']]], 'not-an-object'] as $bad) {
    $checkin($a1, ['health' => ['routes' => $bad]]);
}
T::eq(24, (int)$row($a1['id'])['stored_count'], 'malformed tables change nothing');
$hostile = $rep(array_merge($agentRoutes, [['af' => 6, 'dst' => '2001:db8::/64', 'gw' => '<script>', 'flags' => 'U', 'if' => 'em1'],
                                           ['af' => 4, 'dst' => '192.0.2.0/24', 'gw' => 'link#1', 'flags' => 'U', 'if' => '"><img src=x onerror=alert(1)>']]));
$checkin($a1, ['health' => ['routes' => $hostile]]);
$stored = $row($a1['id']);
T::ok((int)$stored['rejected_count'] === 2 && !preg_match('/[<>"\']script|onerror/', (string)$stored['routes']), 'hostile entries are rejected and counted, never stored');
$checkin($a1, ['health' => ['routes' => $rep($many, ['total' => 2600])]]);
$stored = $row($a1['id']);
T::ok((int)$stored['stored_count'] === 2000 && (int)$stored['truncated'] === 1 && (int)$stored['total_reported'] === 2600, 'an oversized table is stored capped and marked truncated');
$checkin($a1, ['health' => ['routes' => $rep($agentRoutes)]]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Configuration against the kernel');
$res = vpn_routing_for_firewall($a1['id']);
$view = $res['view'];
$live = function (string $source, string $dest) use ($view) {
    foreach ($view['routes'] as $r) { if ($r['source'] === $source && $r['destination'] === $dest) { return $r['live'] ?? null; } }
    return null;
};
T::ok($res['ok'] && is_array($view['kernel_table']) && count($view['kernel_table']['routes']) === 24, 'the routing view carries the live table');
T::eq('present', $live('connected', '192.0.2.0/25')['status'] ?? null, 'connected IPv4 LAN is in the kernel on its device');
T::eq('present', $live('connected', '2001:db8:a::/64')['status'] ?? null, 'connected IPv6 LAN too');
T::eq('present', $live('default', '0.0.0.0/0')['status'] ?? null, 'IPv4 default via the configured gateway');
T::eq('present', $live('default', '::/0')['status'] ?? null, 'IPv6 default via a link-local router address is not called a different gateway');
T::eq('different', $live('static', '198.51.100.128/26')['status'] ?? null, 'a static route the kernel sends through another gateway is flagged');
T::ok(str_contains($live('static', '198.51.100.128/26')['note'] ?? '', '203.0.113.254'), 'with the kernel\'s gateway');
T::eq('missing', $live('static', '2001:db8:c::/48')['status'] ?? null, 'a configured IPv6 static route absent from the kernel is missing');
T::eq('missing', $live('openvpn', '198.51.100.64/30')['status'] ?? null, 'a VPN-implied route absent from the kernel is missing');
T::eq('present', $live('wireguard', '2001:db8:b::/64')['status'] ?? null, 'a WireGuard AllowedIPs route on wg0 is present');
T::eq('different', $live('openvpn', '2001:db8:b::/64')['status'] ?? null, 'the same prefix expected on ovpns1 but routed on wg0 is a different path');
T::eq('covered', $live('wireguard', '2001:db8:ff::2/128')['status'] ?? null, 'a host route covered by a broader kernel prefix is covered, not missing');
T::eq('present_anyway', $live('static', '2001:db8:d::/48')['status'] ?? null, 'a route the configuration cannot install but the kernel has is pointed out');
T::eq('absent', $live('static', '2001:db8:e::/48')['status'] ?? null, 'a disabled route not in the kernel is as expected');
T::eq('policy', $live('ipsec', '2001:db8:b::/64')['status'] ?? null, 'IPsec selectors are policies, not expected in the table');
$kinds = array_count_values(array_column($view['kernel_table']['differences'], 'kind'));
ksort($kinds);
T::eq(['configured_route_missing' => 1, 'different_path' => 2, 'vpn_route_missing' => 1], $kinds,
      'differences: one configured route missing, one VPN route missing, two different paths');
$k5 = array_values(array_filter($view['kernel_table']['routes'], fn($k) => $k['dst'] === '2001:db8:5::/64'))[0] ?? null;
T::eq([], $k5['in_config'] ?? null, 'a runtime-learned prefix (track6) is listed as not in the configuration');
$kd = array_values(array_filter($view['kernel_table']['routes'], fn($k) => $k['dst'] === '0.0.0.0/0'))[0] ?? null;
T::eq(['default'], $kd['in_config'] ?? null, 'kernel rows say which configured source they match');
// A truncated table never yields "missing".
$tr = vpn_kroutes_for_firewall($a1['id']);
$tr['truncated'] = true;
$tv = vpn_routing_view(vpn_config_slice($a1['id'])['slice'], [], $tr);
$miss = array_values(array_filter($tv['routes'], fn($r) => ($r['live']['status'] ?? '') === 'missing'));
T::eq([], $miss, 'with a truncated table, absence is "unknown", not "missing"');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Routes page: live table, differences, older agents, scope and escaping');
$mkuser = function (string $role, array $scope = []) use (&$U): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__kr_' . $role . bin2hex(random_bytes(3)), $role]);
    $id = $U[] = (int)db()->lastInsertId();
    if ($scope) { scope_set_customers($id, $scope); }
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)];
};
$tech = $mkuser('technician', [$C['Alpha']]);
$page = fn(array $sess, $fw, array $extra = []) => call_endpoint('vpn_routes.php', ['method' => 'GET', 'get' => ['firewall' => (string)$fw] + $extra, 'session' => $sess]);
$p = $page($tech, $a1['id']);
T::eq(200, $p['status'], 'the scoped technician opens the page');
T::ok(str_contains($p['body'], 'id="kernel-table"') && str_contains($p['body'], 'Live kernel routing table reported by the agent at'), 'the live table is shown');
T::ok(str_contains($p['body'], 'id="route-differences"') && str_contains($p['body'], 'VPN route missing') && str_contains($p['body'], 'Configured route missing')
      && str_contains($p['body'], 'Different path'), 'differences are flagged by kind');
T::ok(str_contains($p['body'], '198.51.100.64/30 should be routed into OpenVPN'), 'the VPN-implied route missing is named');
T::ok(str_contains($p['body'], '2001:db8:c::/48 (static route) is configured but not in the kernel routing table'), 'the configured route missing is named');
T::ok(str_contains($p['body'], '<th scope="col">Kernel</th>') && str_contains($p['body'], 'In kernel') && str_contains($p['body'], 'Covered'), 'each configured route shows its kernel status');
T::ok(str_contains($p['body'], '<code>fe80::/64</code> <span class="small text-muted">%em1</span>'), 'scoped link-local rows show their zone');
T::ok(str_contains($p['body'], 'hq6-&lt;b&gt;kr&lt;/b&gt;') && !str_contains($p['body'], '<b>kr</b>'), 'the hostname is escaped');
T::ok(!str_contains($p['body'], 'not reported by this firewall'), 'no "not reported" note when a table exists');
$p6 = $page($tech, $a1['id'], ['family' => '6']);
T::ok(str_contains($p6['body'], '<code>2001:db8:5::/64</code>') && !str_contains($p6['body'], '<code>203.0.113.0/24</code>'), 'the IPv6 filter applies to the live table');
T::ok(!str_contains($p6['body'], '198.51.100.64/30 should be routed'), 'and to the differences');
foreach (['Warning:', 'Notice:', 'Fatal error', 'Deprecated:', 'Uncaught'] as $err) {
    T::ok(!str_contains($p['body'], $err) && !str_contains((string)($p['stderr'] ?? ''), $err), "no '{$err}' in the page");
}
// Stale and truncated tables say so.
db()->prepare('UPDATE firewall_route_tables SET collected_at = NOW() - INTERVAL 2 HOUR, truncated = 1, total_reported = 2600, rejected_count = 3 WHERE firewall_id = ?')->execute([$a1['id']]);
$p = $page($tech, $a1['id']);
T::ok(str_contains($p['body'], 'Stale:') && str_contains($p['body'], 'Cut short:') && str_contains($p['body'], 'the firewall had 2600 entries')
      && str_contains($p['body'], '3 reported entries were not valid'), 'a stale, cut-short table is labelled as such');
// Other firewalls: older agent, pfSense, 1.9.6 without a table yet, another customer.
$old = $mkfw('old', $C['Alpha'], '1.9.5');
$p = $page($tech, $old['id']);
T::ok(str_contains($p['body'], 'is not reported by this firewall&#039;s agent version (1.9.5); agent 1.9.6 or later reports it'), 'an older agent: the page says its version does not report the table');
T::ok(!str_contains($p['body'], 'id="kernel-table"') && !str_contains($p['body'], '<th>Kernel</th>'), 'and shows no live columns');
$pf = $mkfw('pf', $C['Alpha'], '1.0.2', 'pfsense', 'pfsense-agent');
T::ok(str_contains($page($tech, $pf['id'])['body'], 'not reported by the pfSense agent'), 'pfSense: the pfSense agent does not report it');
$new = $mkfw('new', $C['Alpha'], '1.9.6');
T::ok(str_contains($page($tech, $new['id'])['body'], 'Agent 1.9.6 reports the kernel routing table, but none has arrived yet'), '1.9.6 without a table yet says so');
$b1 = $mkfw('b1', $C['Bravo']);
$checkin($b1, ['health' => ['routes' => $rep($agentRoutes)]]);
$denied = $page($tech, $b1['id']);
$missing = $page($tech, 999999999);
T::eq(404, $denied['status'], 'another customer\'s firewall is refused');
T::eq([$missing['status'], trim($missing['body'])], [$denied['status'], trim($denied['body'])], 'out of scope gets exactly the answer a missing firewall gets');
T::ok(!str_contains($denied['body'], '2001:db8:5::/64'), 'and nothing of its live table');

T::eq([], $warnings, 'no PHP warnings or notices from the code under test');
restore_error_handler();
exit(T::summary());
