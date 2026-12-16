<?php
/**
 * Security Center threat-intelligence engine (3.88.0).
 *
 * Normalisation and special-use screening, every parser, and the refresh pipeline against a simulated feed server
 * (the SECURITY_FEED_TRANSPORT seam): last-known-good kept on empty, malformed, oversized and failed refreshes;
 * unexpectedly large changes held (a held download neither confirms the active data nor is stored twice); approve,
 * reject and roll back; conditional GET; credentials never logged; quota; catalog safety defaults applied on insert only;
 * SSRF and redirect checks on the real transport; manual lists; lookup / block explanation.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/security_feeds_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/security/feeds.php';

$cleanup = function () {
    try {
        db()->exec("DELETE v FROM security_feed_versions v JOIN security_feed_providers p ON p.id = v.provider_id WHERE p.slug LIKE 'test-%'");
        db()->exec("DELETE e FROM security_feed_events e JOIN security_feed_providers p ON p.id = e.provider_id WHERE p.slug LIKE 'test-%'");
        db()->exec("DELETE FROM security_feed_providers WHERE slug LIKE 'test-%'");
        db()->exec("DELETE FROM security_manual_entries WHERE reason LIKE '__test__%'");
    } catch (Throwable $e) {
    }
};
$cleanup();
register_shutdown_function($cleanup);

// ---------------------------------------------------------------------------------------------------
T::group('Normalisation and special-use screening');
$n = fn($s, $priv = false) => security_net_normalize($s, $priv);
T::ok($n('1.10.16.0/20')['value'] === '1.10.16.0/20', 'IPv4 CIDR kept');
T::ok($n('8.8.8.8')['value'] === '8.8.8.8/32', 'bare IPv4 becomes /32');
T::ok($n('2a00:1450:4001:0000::/48')['value'] === '2a00:1450:4001::/48', 'IPv6 compressed canonically');
T::ok(!$n('1.10.16.5/20')['ok'] && str_contains($n('1.10.16.5/20')['reason'], 'host bits'), 'host bits in a prefix refused');
foreach (['0.0.0.0/0' => 'default', '10.1.2.3' => 'private', '192.168.1.0/24' => 'private', '127.0.0.1' => 'loopback', '169.254.1.1' => 'link-local',
          '100.64.1.1' => 'carrier-grade', '224.0.0.1' => 'multicast', '192.0.2.10' => 'documentation', '255.255.255.255' => 'reserved',
          '::/0' => 'default', 'fe80::1' => 'link-local', 'fd00::1' => 'unique-local', '2001:db8::1' => 'documentation', 'ff02::1' => 'multicast',
          '::ffff:8.8.8.8' => 'IPv4-mapped', '8.0.0.0/7' => 'broader', '2400::/12' => 'broader', '0.0.0.0/8' => 'this-network'] as $in => $why) {
    $r = $n($in);
    T::ok(!$r['ok'] && stripos($r['reason'], $why) !== false, "{$in} refused ({$why})");
}
T::ok(!$n('8.0.0.0/4')['ok'], 'a prefix that contains a special-use range is refused');
T::ok($n('10.0.0.0/8', true)['ok'] && $n('192.168.1.5', true)['value'] === '192.168.1.5/32', 'allow lists may contain private space');
T::ok(!$n('0.0.0.0/0', true)['ok'], 'even an allow list cannot contain a default route');
T::ok(!$n('1.2.3.4/33')['ok'] && !$n('1.2.3')['ok'] && !$n('1.2.3.4; DROP')['ok'] && !$n('')['ok'], 'garbage refused');
T::ok(security_net_contains('1.10.16.0/20', '1.10.20.7/32') && !security_net_contains('1.10.16.0/20', '1.10.32.1/32'), 'containment');
T::ok(!security_net_contains('1.0.0.0/8', '2001:4860::1/128'), 'families never mix');
T::eq('203.0.113.5/32', security_net_parse_lookup('203.0.113.5/24'), 'lookup input with host bits falls back to the address');

// ---------------------------------------------------------------------------------------------------
T::group('Parsers');
$p = security_feed_parse('plain', "; Spamhaus header\n; Last-Modified: x\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n10.0.0.0/8 ; bogus\n# c\n\n; EOF\n", ['ipv4']);
T::eq(['1.10.16.0/20', '2.56.192.0/22'], array_keys($p['entries']), 'plain: comments and trailing ; text ignored');
T::ok($p['rejected'] === 1 && str_contains($p['sample'][0]['reason'], 'private'), 'plain: a private range in a public feed is refused and counted');
$p = security_feed_parse('spamhaus_json', "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL256894\",\"rir\":\"apnic\"}\n{\"type\":\"metadata\",\"timestamp\":1,\"size\":2,\"records\":1}\n", ['ipv4']);
T::ok(array_keys($p['entries']) === ['1.10.16.0/20'] && $p['lines'] === 1 && $p['rejected'] === 0, 'spamhaus_json: metadata line skipped');
$p = security_feed_parse('dshield', "# comment\nStart\tEnd\tNetblock\tAttacks\tName\n45.148.10.0\t45.148.10.255\t24\t9000\tX\tNL\tabuse@x\nnonsense\n", ['ipv4']);
T::ok(array_keys($p['entries']) === ['45.148.10.0/24'] && $p['rejected'] === 1, 'dshield: header skipped, rows become /24, bad rows refused');
$p = security_feed_parse('csv_first', "ip,first_seen\n\"185.220.101.1\",2026-12-01\n", ['ipv4']);
T::eq(['185.220.101.1/32'], array_keys($p['entries']), 'csv_first: header skipped');
$p = security_feed_parse('abuseipdb_json', json_encode(['meta' => [], 'data' => [['ipAddress' => '185.220.101.1', 'abuseConfidenceScore' => 100],
    ['ipAddress' => '2a0b:f4c2::1', 'abuseConfidenceScore' => 60], ['ipAddress' => '45.1.1.1', 'abuseConfidenceScore' => 90]]]), ['ipv4', 'ipv6'], 75);
T::ok(isset($p['entries']['185.220.101.1/32'], $p['entries']['45.1.1.1/32']) && !isset($p['entries']['2a0b:f4c2::1/128']), 'abuseipdb: confidence threshold applied');
T::eq(100, $p['entries']['185.220.101.1/32'], 'abuseipdb: confidence kept');
$p = security_feed_parse('plain', "2a0b:f4c2::1\n185.220.101.1\n", ['ipv4']);
T::ok(count($p['entries']) === 1 && str_contains($p['sample'][0]['reason'], 'not a declared data type'), 'an IPv6 entry in an IPv4-only feed is refused');
$p = security_feed_parse('domain_list', "0.0.0.0 evil.example.com\nMalware.EXAMPLE.net.\n1.2.3.4\nfoo.local\nbad_label-.com\n", ['domain']);
T::eq(['evil.example.com', 'malware.example.net'], array_keys($p['entries']), 'domain_list: hosts form, case and trailing dot; IPs, special-use and invalid names refused');
$p = security_feed_parse('url_list', "http://198.51.100.9/x.exe\nftp://x/y\nnot a url\n", ['url']);
T::ok(array_keys($p['entries']) === ['http://198.51.100.9/x.exe'] && $p['rejected'] === 2, 'url_list: URLs stay URLs (never turned into an address)');
$p = security_feed_parse('url_list', "http://198.51.100.9/x.exe\n", ['ipv4']);
T::ok(!$p['entries'], 'a URL feed is not accepted as an IP feed');

// ---------------------------------------------------------------------------------------------------
T::group('Refresh pipeline (simulated feed server)');
// Every hop is resolved and pinned before the seam is called: example hosts resolve to a public documentation-free address,
// *.internal.example.org to a private one and *.loopback.example.org to loopback. Literal addresses resolve to themselves.
$GLOBALS['OPNMGR_INTEGRATION_RESOLVER'] = function (string $host): array {
    $h = trim($host, '[]');
    if (filter_var($h, FILTER_VALIDATE_IP)) {
        return [$h];
    }
    if (str_ends_with($h, 'internal.example.org')) {
        return ['10.0.0.5'];
    }
    if (str_ends_with($h, 'loopback.example.org')) {
        return ['127.0.0.1'];
    }
    return ['93.184.216.34'];
};
$srv = ['status' => 200, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => ''];
$seen = [];
$GLOBALS['SECURITY_FEED_TRANSPORT'] = function (string $url, array $headers, int $max) use (&$srv, &$seen) {
    $seen[] = ['url' => $url, 'headers' => $headers];
    if (is_callable($srv)) {
        return $srv($url, $headers);
    }
    return $srv;
};
$mk = function (array $over = []) {
    $d = array_merge(['slug' => 'test-' . bin2hex(random_bytes(4)), 'name' => 'Test feed', 'format' => 'plain', 'data_types' => 'ipv4',
        'source_url' => 'https://feeds.example.org/list.txt', 'enabled' => 1, 'max_change_pct' => 50, 'auth_type' => 'none', 'auth_name' => ''], $over);
    db()->prepare('INSERT INTO security_feed_providers (slug, name, format, data_types, source_url, enabled, max_change_pct, auth_type, auth_name, min_refresh_minutes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 15)')
        ->execute([$d['slug'], $d['name'], $d['format'], $d['data_types'], $d['source_url'], $d['enabled'], $d['max_change_pct'], $d['auth_type'], $d['auth_name']]);
    return (int)db()->lastInsertId();
};
$list = fn(int $n, int $off = 0) => implode("\n", array_map(fn($i) => '45.' . intdiv($i, 250) . '.' . ($i % 250) . '.0/24', range($off, $off + $n - 1))) . "\n";
$fid = $mk();
$srv = ['status' => 200, 'body' => $list(100), 'headers' => ['etag' => '"v1"', 'last-modified' => 'Sat, 12 Dec 2026 10:00:00 GMT'], 'truncated' => false, 'error' => ''];
$r = security_feed_refresh($fid);
T::eq('updated', $r['outcome'], 'first refresh activates version 1');
$act = security_feed_active_version($fid);
T::ok($act && (int)$act['entry_count'] === 100 && (int)$act['ipv4_count'] === 100, 'version 1 active with 100 IPv4 entries');
$prov = security_feed_get($fid);
T::ok($prov['etag'] === '"v1"' && (int)$prov['consecutive_failures'] === 0 && $prov['last_success_at'] && $prov['next_refresh_at'], 'ETag, success time and next refresh recorded');

$r = security_feed_refresh($fid);
T::eq('unchanged', $r['outcome'], 'identical download: unchanged, no new version');
$h = end($seen)['headers'];
T::ok(in_array('If-None-Match: "v1"', $h, true) && in_array('If-Modified-Since: Sat, 12 Dec 2026 10:00:00 GMT', $h, true), 'conditional GET headers sent');
$srv = ['status' => 304, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => ''];
T::eq('not_modified', security_feed_refresh($fid)['outcome'], 'HTTP 304 keeps the dataset');

$srv = ['status' => 200, 'body' => "\n# nothing today\n", 'headers' => [], 'truncated' => false, 'error' => ''];
$r = security_feed_refresh($fid);
T::eq('rejected', $r['outcome'], 'an empty refresh is rejected');
T::eq(100, (int)security_feed_active_version($fid)['entry_count'], 'the last-known-good dataset stays active after an empty refresh');
T::eq(1, (int)security_feed_get($fid)['consecutive_failures'], 'a rejected refresh counts as a failure');
T::eq('failing', security_feed_health(security_feed_get($fid), security_feed_active_version($fid))['state'], 'health: failing, last-known-good in use');

$srv = ['status' => 200, 'body' => "<html><body>Maintenance</body></html>\n" . str_repeat("<p>oops</p>\n", 30) . "45.0.0.0/24\n", 'headers' => [], 'truncated' => false, 'error' => ''];
T::eq('rejected', security_feed_refresh($fid)['outcome'], 'an HTML error page (mostly malformed lines) is rejected');
T::eq(100, (int)security_feed_active_version($fid)['entry_count'], 'still the last-known-good dataset');

$srv = ['status' => 200, 'body' => $list(100), 'headers' => [], 'truncated' => true, 'error' => ''];
$r = security_feed_refresh($fid);
T::ok($r['outcome'] === 'failed' && str_contains($r['detail'], 'larger than'), 'an oversized response fails instead of being truncated');
$srv = ['status' => 503, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => ''];
T::eq('failed', security_feed_refresh($fid)['outcome'], 'HTTP 503 fails');
$srv = ['status' => 429, 'body' => '', 'headers' => ['x-ratelimit-limit' => '5', 'x-ratelimit-remaining' => '0', 'x-ratelimit-reset' => '3600'], 'truncated' => false, 'error' => ''];
$r = security_feed_refresh($fid);
T::ok($r['outcome'] === 'failed' && str_contains($r['detail'], '429'), 'rate limiting reported');
$prov = security_feed_get($fid);
T::ok((int)$prov['quota_limit'] === 5 && (int)$prov['quota_remaining'] === 0 && $prov['quota_reset_at'], 'quota headers recorded');
T::ok(strtotime($prov['next_refresh_at']) > time() + 15 * 60, 'failures back off');

$beforeHeld = security_feed_get($fid);
$srv = ['status' => 200, 'body' => $list(100, 1000), 'headers' => ['etag' => '"v-held"', 'last-modified' => 'Sun, 13 Dec 2026 10:00:00 GMT'], 'truncated' => false, 'error' => ''];
$r = security_feed_refresh($fid);
T::eq('held', $r['outcome'], 'a 200% change is held for review');
T::eq(100, (int)security_feed_active_version($fid)['entry_count'], 'the held dataset is not used');
// A held download must not confirm the active dataset: it keeps the active data's validators and success time.
$afterHeld = security_feed_get($fid);
T::ok($afterHeld['etag'] === $beforeHeld['etag'] && $afterHeld['last_modified'] === $beforeHeld['last_modified'],
    'a held refresh does not store the held content\'s ETag / Last-Modified');
T::eq($beforeHeld['last_success_at'], $afterHeld['last_success_at'], 'a held refresh does not count as confirming the active dataset (staleness keeps running)');
T::eq(0, (int)$afterHeld['consecutive_failures'], 'a held refresh is not a failure');
$r = security_feed_refresh($fid);
$h = end($seen)['headers'];
T::ok(!in_array('If-None-Match: "v-held"', $h, true) && in_array('If-None-Match: ' . $beforeHeld['etag'], $h, true),
    'the next request is conditional on the active data, so the provider cannot answer 304 for the held content');
T::ok($r['outcome'] === 'held' && str_contains($r['detail'], 'identical to held version'), 'the same held content again: reported, not stored twice');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM security_feed_versions WHERE provider_id = {$fid} AND status = 'held'")->fetchColumn(), 'one held version, not one per refresh');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM security_feed_events WHERE provider_id = {$fid} AND kind = 'held'")->fetchColumn(), 'one held event, not one per refresh');
db()->exec("UPDATE security_feed_providers SET last_success_at = NOW() - INTERVAL 100 HOUR, stale_after_hours = 72, stale_action = 'suspend' WHERE id = {$fid}");
security_feed_refresh($fid);
$eff = security_feed_effective(security_feed_get($fid));
T::ok(!$eff['entries'] && str_contains($eff['reason'], 'stale'), 'held for longer than the stale limit: a suspend feed stops using the unconfirmed data');
db()->exec("UPDATE security_feed_providers SET last_success_at = NOW(), stale_action = 'keep' WHERE id = {$fid}");
$__e = security_feed_effective(security_feed_get($fid));
T::ok(array_key_exists('45.0.0.0/24', $__e['entries']), 'enforcement still sees the old data');
$heldV = (int)db()->query("SELECT id FROM security_feed_versions WHERE provider_id = {$fid} AND status = 'held'")->fetchColumn();
$a = security_feed_activate_version($heldV, 'tester');
T::ok($a['ok'] && $a['kind'] === 'activated', 'an administrator approves the held version');
T::ok(array_key_exists('45.4.0.0/24', security_feed_effective(security_feed_get($fid))['entries']), 'the approved dataset is now in use');
$v1 = (int)db()->query("SELECT id FROM security_feed_versions WHERE provider_id = {$fid} AND version = 1")->fetchColumn();
$a = security_feed_activate_version($v1, 'tester');
T::ok($a['ok'] && $a['kind'] === 'rolled_back', 'roll back to version 1');
T::eq(1, (int)security_feed_active_version($fid)['version'], 'version 1 is active again');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM security_feed_versions WHERE provider_id = {$fid} AND status = 'active'")->fetchColumn(), 'exactly one active version');
$srv = ['status' => 200, 'body' => $list(100, 2000), 'headers' => [], 'truncated' => false, 'error' => ''];
security_feed_refresh($fid);
$heldV = (int)db()->query("SELECT id FROM security_feed_versions WHERE provider_id = {$fid} AND status = 'held'")->fetchColumn();
T::ok(security_feed_reject_version($heldV, 'tester')['ok'], 'a held version can be rejected');
T::eq(1, (int)security_feed_active_version($fid)['version'], 'rejecting does not change the active dataset');
T::ok(!security_feed_activate_version($heldV, 'tester')['ok'], 'a rejected version cannot be activated');
$srv = ['status' => 200, 'body' => $list(110), 'headers' => [], 'truncated' => false, 'error' => ''];
$r = security_feed_refresh($fid);
T::ok($r['outcome'] === 'updated' && str_contains($r['detail'], '+10 / -0'), 'a normal update reports additions and removals');
T::eq(0, (int)security_feed_get($fid)['consecutive_failures'], 'success resets the failure count');
db()->exec("UPDATE settings SET value = '3' WHERE name = 'security_feed_versions_kept'");
for ($i = 0; $i < 4; $i++) {
    $srv = ['status' => 200, 'body' => $list(111 + $i), 'headers' => [], 'truncated' => false, 'error' => ''];
    security_feed_refresh($fid);
}
db()->exec("UPDATE settings SET value = '10' WHERE name = 'security_feed_versions_kept'");
T::eq(3, (int)db()->query("SELECT COUNT(*) FROM security_feed_versions WHERE provider_id = {$fid}")->fetchColumn(), 'old versions pruned to the configured count');
T::ok(security_feed_active_version($fid) !== null, 'pruning never removes the active version');

// stale handling
db()->exec("UPDATE security_feed_providers SET last_success_at = NOW() - INTERVAL 100 HOUR, stale_after_hours = 72 WHERE id = {$fid}");
T::eq('stale', security_feed_health(security_feed_get($fid), security_feed_active_version($fid))['state'], 'health: stale');
T::ok(count(security_feed_effective(security_feed_get($fid))['entries']) > 0, 'stale + keep: last-known-good still used');
db()->exec("UPDATE security_feed_providers SET stale_action = 'suspend' WHERE id = {$fid}");
$eff = security_feed_effective(security_feed_get($fid));
T::ok(!$eff['entries'] && str_contains($eff['reason'], 'stale'), 'stale + suspend: data no longer used, with a reason');
db()->exec("UPDATE security_feed_providers SET enabled = 0 WHERE id = {$fid}");
T::eq('skipped', security_feed_refresh($fid)['outcome'], 'a disabled feed is not refreshed by the scheduler');
T::ok(!in_array($fid, security_feed_due(), true), 'a disabled feed is never due');

// first refresh rejected: nothing active
$f2 = $mk();
$srv = ['status' => 200, 'body' => "", 'headers' => [], 'truncated' => false, 'error' => ''];
security_feed_refresh($f2);
T::eq('failed', security_feed_health(security_feed_get($f2), null)['state'], 'never succeeded: failed, no dataset');
$srv = ['status' => 304, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => ''];
T::eq('failed', security_feed_refresh($f2, 'system', true)['outcome'], '304 with nothing stored is a failure');

// redirects
$f3 = $mk(['source_url' => 'https://feeds.example.org/a']);
$srv = function ($url) use ($list) {
    return $url === 'https://feeds.example.org/a'
        ? ['status' => 302, 'headers' => ['location' => 'https://cdn.example.org/b'], 'body' => '']
        : ['status' => 200, 'headers' => [], 'body' => $list(5)];
};
T::eq('updated', security_feed_refresh($f3)['outcome'], 'an https redirect is followed (and re-validated)');
$srv = fn($url) => ['status' => 301, 'headers' => ['location' => 'http://cdn.example.org/b'], 'body' => ''];
$r = security_feed_refresh($f3, 'system', true);
T::ok($r['outcome'] === 'failed' && str_contains($r['detail'], 'HTTPS'), 'a redirect to plain http is refused');
$srv = fn($url) => ['status' => 302, 'headers' => ['location' => 'https://feeds.example.org/a'], 'body' => ''];
T::ok(str_contains(security_feed_refresh($f3, 'system', true)['detail'], 'too many redirects'), 'redirect loops stop');

// credentials
$f4 = $mk(['auth_type' => 'header', 'auth_name' => 'Key', 'format' => 'abuseipdb_json', 'data_types' => 'ipv4,ipv6']);
$r = security_feed_refresh($f4);
T::ok($r['outcome'] === 'failed' && str_contains($r['detail'], 'API key'), 'a feed that needs a key fails clearly without one');
$secret = 'k_' . bin2hex(random_bytes(12));
$cr = security_feed_set_credential($f4, $secret, 'tester');
if (!$cr['ok']) {
    T::ok(false, 'credential tests need an encryption key: ' . $cr['error']);
} else {
    $srv = ['status' => 200, 'body' => json_encode(['data' => [['ipAddress' => '185.220.101.1', 'abuseConfidenceScore' => 100]]]), 'headers' => [], 'truncated' => false, 'error' => ''];
    T::eq('updated', security_feed_refresh($f4)['outcome'], 'refresh with the stored key');
    T::ok(in_array('Key: ' . $secret, end($seen)['headers'], true), 'the key is sent in the configured header');
    T::ok(!str_contains((string)db()->query("SELECT credential_enc FROM security_feed_providers WHERE id = {$f4}")->fetchColumn(), $secret), 'the key is stored encrypted');
    $f5 = $mk(['auth_type' => 'query', 'auth_name' => 'auth', 'source_url' => 'https://feeds.example.org/q']);
    security_feed_set_credential($f5, $secret, 'tester');
    $srv = ['status' => 500, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => 'connection reset for https://feeds.example.org/q?auth=' . $secret];
    security_feed_refresh($f5);
    T::ok(str_contains(end($seen)['url'], 'auth=' . $secret), 'query-string credential is sent');
    $logged = db()->query("SELECT CONCAT_WS(' ', COALESCE(last_error, '')) FROM security_feed_providers WHERE id = {$f5}")->fetchColumn()
        . implode(' ', db()->query("SELECT detail FROM security_feed_events WHERE provider_id IN ({$f4}, {$f5})")->fetchAll(PDO::FETCH_COLUMN))
        . implode(' ', db()->query("SELECT CONCAT(COALESCE(message,''), COALESCE(metadata,'')) FROM audit_log WHERE action LIKE 'security.feed%' ORDER BY id DESC LIMIT 20")->fetchAll(PDO::FETCH_COLUMN));
    T::ok(!str_contains($logged, $secret), 'no credential appears in errors, feed history or the audit log');
}

// settings gate
$f6 = $mk(['enabled' => 0]);
T::ok(!security_feed_update_settings($f6, ['enabled' => 1], 'tester')['ok'], 'enabling needs the terms confirmation');
T::ok(security_feed_update_settings($f6, ['enabled' => 1, 'license_ack' => 1, 'refresh_minutes' => 1], 'tester')['ok'], 'enable with confirmation');
$prov = security_feed_get($f6);
T::ok($prov['license_acknowledged_by'] === 'tester' && (int)$prov['refresh_minutes'] >= 15, 'confirmation recorded; refresh floor enforced');
T::ok(in_array($f6, security_feed_due(), true), 'a newly enabled feed is due immediately');

// ---------------------------------------------------------------------------------------------------
T::group('Real transport: SSRF and scheme checks (no network)');
$saved = $GLOBALS['SECURITY_FEED_TRANSPORT'];
unset($GLOBALS['SECURITY_FEED_TRANSPORT']);
$r = security_feed_http('https://127.0.0.1/list.txt', [], 1000, 5);
T::ok(!$r['ok'] && str_contains($r['error'], 'blocked'), 'a loopback feed URL is refused before connecting');
$r = security_feed_http('https://10.1.2.3/list.txt', [], 1000, 5);
T::ok(!$r['ok'] && str_contains($r['error'], 'blocked'), 'a private feed URL is refused');
$r = security_feed_http('http://feeds.example.org/list.txt', [], 1000, 5);
T::ok(!$r['ok'] && str_contains($r['error'], 'https'), 'plain http is refused');
$GLOBALS['SECURITY_FEED_TRANSPORT'] = $saved;

// ---------------------------------------------------------------------------------------------------
T::group('Redirects never carry credentials to another origin');
$hdrSecret = 'k_' . bin2hex(random_bytes(8)) . '+/=';   // + / = make the encoded forms differ from the raw value
$hops = function (array $map) {
    // $map: url => response; anything else is a 200 with a small list.
    return function ($url) use ($map) {
        return $map[$url] ?? ['status' => 200, 'headers' => [], 'body' => "45.0.0.0/24\n"];
    };
};
/** What the simulated server saw on request $i (url or headers), or null when that request never happened. */
$hopSeen = fn(array $seen, int $i, string $k) => $seen[$i][$k] ?? null;
$redir = fn(string $to, int $code = 302) => ['status' => $code, 'headers' => ['location' => $to], 'body' => ''];
$authHeaders = ['Accept: */*', 'Key: ' . $hdrSecret, 'Authorization: Bearer ' . $hdrSecret, 'Cookie: session=' . $hdrSecret,
    'If-None-Match: "v7"', 'If-Modified-Since: Sat, 12 Dec 2026 10:00:00 GMT'];

$seen = [];
$srv = $hops(['https://feeds.example.org/a' => $redir('https://cdn.example.net/b')]);
$r = security_feed_http('https://feeds.example.org/a', $authHeaders, 100000, 30, false, [$hdrSecret]);
T::ok($r['ok'] && count($seen) === 2 && $seen[1]['url'] === 'https://cdn.example.net/b', 'a cross-origin redirect is followed for an unauthenticated download');
$second = implode("\n", (array)$hopSeen($seen, 1, 'headers'));
T::ok(!str_contains($second, $hdrSecret), 'the second origin receives no credential at all');
T::ok(!preg_match('/^Key:/mi', $second), "the provider's key header is dropped on a cross-origin redirect");
T::ok(!preg_match('/^Authorization:/mi', $second), 'Authorization is dropped on a cross-origin redirect');
T::ok(!preg_match('/^Cookie:/mi', $second), 'Cookie is dropped on a cross-origin redirect');
T::eq(['Accept: */*', 'If-None-Match: "v7"', 'If-Modified-Since: Sat, 12 Dec 2026 10:00:00 GMT'], $hopSeen($seen, 1, 'headers'),
    'only Accept and the conditional-GET headers follow to another origin');
T::eq($authHeaders, $hopSeen($seen, 0, 'headers'), 'the first hop sends the headers unchanged');

$seen = [];
$srv = $hops(['https://feeds.example.org/a' => $redir('https://feeds.example.org:8443/b')]);
security_feed_http('https://feeds.example.org/a', $authHeaders, 100000, 30, false, [$hdrSecret]);
T::ok(isset($seen[1]) && !str_contains(implode("\n", $seen[1]['headers']), $hdrSecret), 'another port is another origin: credential dropped');

$seen = [];
$srv = $hops(['https://feeds.example.org/a' => $redir('https://cdn.example.net/b'), 'https://cdn.example.net/b' => $redir('https://feeds.example.org/c')]);
security_feed_http('https://feeds.example.org/a', $authHeaders, 100000, 30, false, [$hdrSecret]);
T::ok(count($seen) === 3 && !str_contains(implode("\n", $seen[2]['headers']), $hdrSecret), 'a credential dropped once is not restored when a later hop returns to the origin');

$seen = [];
$srv = $hops(['https://feeds.example.org/a' => $redir('/b'), 'https://feeds.example.org/b' => $redir('https://FEEDS.example.org:443/c')]);
$r = security_feed_http('https://feeds.example.org/a', $authHeaders, 100000, 30, false, [$hdrSecret]);
T::ok($r['ok'] && count($seen) === 3 && $seen[1]['headers'] === $authHeaders && $seen[2]['headers'] === $authHeaders,
    'same-origin redirects (relative, explicit default port, host case) keep the credential so authenticated feeds still work');

// Provider level: header-authenticated and query-authenticated feeds.
if (!empty($cr['ok'])) {
    $seen = [];
    $srv = $hops(['https://api.example.org/v2/blacklist' => $redir('https://cdn.example.net/blacklist.json')]);
    $srv0 = $srv;
    $srv = function ($url) use ($srv0) {
        return $url === 'https://cdn.example.net/blacklist.json'
            ? ['status' => 200, 'headers' => [], 'body' => json_encode(['data' => [['ipAddress' => '185.220.101.7', 'abuseConfidenceScore' => 100]]])]
            : $srv0($url);
    };
    db()->prepare('UPDATE security_feed_providers SET source_url = ? WHERE id = ?')->execute(['https://api.example.org/v2/blacklist', $f4]);
    $r = security_feed_refresh($f4, 'system', true);
    T::ok(in_array('Key: ' . $secret, (array)$hopSeen($seen, 0, 'headers'), true), 'header-authenticated feed: the key goes to the provider');
    T::ok(isset($seen[1]) && !str_contains(implode("\n", $seen[1]['headers']), $secret), 'header-authenticated feed: the key does not follow a redirect to a CDN on another host');

    $seen = [];
    $srv = $hops(['https://feeds.example.org/q?auth=' . $secret => $redir('https://cdn.example.net/list.txt')]);
    $r = security_feed_refresh($f5, 'system', true);
    T::ok($r['outcome'] === 'failed' && str_contains($r['detail'], 'API key in the URL') && count($seen) === 1,
        'query-authenticated feed: a redirect to another origin is refused before contacting it');
    $seen = [];
    $srv = $hops(['https://feeds.example.org/q?auth=' . $secret => $redir('https://cdn.example.net/list.txt?auth=' . $secret)]);
    $r = security_feed_refresh($f5, 'system', true);
    T::ok($r['outcome'] === 'failed' && count($seen) === 1, 'query-authenticated feed: a redirect that would carry the key elsewhere is refused');
    $seen = [];
    $srv = $hops(['https://feeds.example.org/q?auth=' . $secret => $redir('/q2?auth=' . $secret)]);
    $r = security_feed_refresh($f5, 'system', true);
    T::ok($r['outcome'] !== 'failed' && count($seen) === 2 && ($seen[1]['url'] ?? null) === 'https://feeds.example.org/q2?auth=' . $secret,
        'query-authenticated feed: a same-origin redirect still works');
    $seen = [];
    $srv = ['status' => 404, 'headers' => [], 'body' => '', 'error' => ''];
    db()->prepare("UPDATE security_feed_providers SET source_url = 'https://feeds.example.org/m-{YYYY-MM}.txt' WHERE id = ?")->execute([$f5]);
    $t = security_feed_test($f5, 'tester');
    T::ok(!$t['ok'] && !str_contains($t['detail'], $secret) && count($seen) === 2 && str_contains($seen[0]['url'], 'auth=' . $secret),
        'Test connection on a monthly dataset sends the key to the provider and reports no secret');
} else {
    T::ok(false, 'provider-level redirect tests need an encryption key');
}

// Location resolution (RFC 3986).
$follow = function (string $from, string $loc) use (&$srv, &$seen, $redir, $hopSeen) {
    $seen = [];
    $srv = fn($url) => $url === $from ? $redir($loc) : ['status' => 200, 'headers' => [], 'body' => "45.0.0.0/24\n"];
    $r = security_feed_http($from, ['Accept: */*'], 100000, 30);
    return [$r, $hopSeen($seen, 1, 'url')];
};
T::eq('https://cdn.example.net/x', $follow('https://feeds.example.org/dir/a', '//cdn.example.net/x')[1], 'protocol-relative Location goes to the named host');
T::eq('https://feeds.example.org/dir/b', $follow('https://feeds.example.org/dir/a', 'b')[1], 'path-relative Location resolves against the directory');
T::eq('https://feeds.example.org/c?x=1', $follow('https://feeds.example.org/dir/a', '../c?x=1')[1], 'dot segments are removed');
T::eq('https://feeds.example.org/dir/a?page=2', $follow('https://feeds.example.org/dir/a?page=1', '?page=2')[1], 'query-only Location keeps the path');
T::eq('https://feeds.example.org/z', $follow('https://feeds.example.org/dir/a', '/z#frag')[1], 'absolute-path Location; the fragment is not sent');
T::eq('https://cdn.example.net/y', $follow('https://feeds.example.org/a', 'HTTPS://cdn.example.net/y')[1], 'absolute Location with an upper-case scheme');

[$r, $next] = $follow('https://feeds.example.org/a', 'http://cdn.example.net/b');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'redirect to a non-HTTPS URL refused'), 'https to http downgrade refused, with an explicit error');
[$r, $next] = $follow('https://feeds.example.org/a', '//cdn.example.net:80/b');
T::ok($r['ok'] && $next === 'https://cdn.example.net:80/b', 'a protocol-relative Location inherits https (never downgrades)');
[$r, $next] = $follow('https://feeds.example.org/a', 'ftp://cdn.example.net/b');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'non-HTTPS'), 'other schemes refused');
[$r, $next] = $follow('https://feeds.example.org/a', 'https://user:pw@cdn.example.net/b');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'credentials'), 'userinfo in a Location is refused');
[$r, $next] = $follow('https://feeds.example.org/a', '//evil@cdn.example.net/b');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'credentials'), 'userinfo in a protocol-relative Location is refused');
[$r, $next] = $follow('https://feeds.example.org/a', '/\\cdn.example.net/b');
T::ok(!$r['ok'] && $next === null, 'a backslash Location is refused');
[$r, $next] = $follow('https://feeds.example.org/a', '/' . str_repeat('a', 3000));
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'longer than'), 'an over-long Location is refused');

// Every hop is SSRF-checked before it is contacted.
[$r, $next] = $follow('https://feeds.example.org/a', 'https://127.0.0.1/x');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'blocked'), 'a redirect to a loopback address is refused before connecting');
[$r, $next] = $follow('https://feeds.example.org/a', 'https://files.internal.example.org/x');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'blocked'), 'a redirect to a host that resolves to a private address is refused');
[$r, $next] = $follow('https://feeds.example.org/a', 'https://[::1]/x');
T::ok(!$r['ok'] && $next === null && str_contains($r['error'], 'blocked'), 'a redirect to IPv6 loopback is refused');
$seen = [];
$r = security_feed_http('https://feeds.loopback.example.org/a', ['Accept: */*'], 1000, 5);
T::ok(!$r['ok'] && $seen === [] && str_contains($r['error'], 'blocked'), 'the first hop is pinned too: a name resolving to loopback is refused');

// Limits.
$seen = [];
$srv = fn($url) => $redir('https://feeds.example.org/r' . (count($seen) + 1));
$r = security_feed_http('https://feeds.example.org/r0', ['Accept: */*'], 1000, 30);
T::ok(!$r['ok'] && str_contains($r['error'], 'too many redirects') && count($seen) === 4, 'at most 3 redirects are followed (4 requests)');
$seen = [];
$srv = function ($url) use (&$seen, $redir) {
    usleep(600000);
    return count($seen) < 3 ? $redir('https://feeds.example.org/s' . count($seen)) : ['status' => 200, 'headers' => [], 'body' => "45.0.0.0/24\n"];
};
$r = security_feed_http('https://feeds.example.org/s', ['Accept: */*'], 1000, 1);
T::ok(!$r['ok'] && str_contains($r['error'], 'did not finish within 1 seconds') && count($seen) === 2, 'the timeout is a deadline for the whole download, redirects included');

// Errors and the returned URL never carry a secret.
$seen = [];
$qUrl = 'https://feeds.example.org/q?auth=' . rawurlencode($hdrSecret);
$srv = ['status' => 0, 'headers' => [], 'body' => '', 'error' => "connection reset for {$qUrl} key={$hdrSecret} enc=" . urlencode($hdrSecret) . ' lc=' . strtolower(rawurlencode($hdrSecret))];
$r = security_feed_http($qUrl, ['Accept: */*'], 1000, 5, false, [$hdrSecret]);
$blob = $r['error'] . ' ' . $r['url'];
T::ok(!$r['ok'] && $r['error'] !== '', 'a transport error is reported');
T::ok(!str_contains($blob, $hdrSecret) && stripos($blob, rawurlencode($hdrSecret)) === false && stripos($blob, urlencode($hdrSecret)) === false,
    'the error and the returned url carry the secret in no form (raw, %-encoded either case, +-encoded)');
$srv = $hops([$qUrl => $redir('https://cdn.example.net/x?auth=' . rawurlencode($hdrSecret))]);
$r = security_feed_http($qUrl, ['Accept: */*'], 1000, 5, false, [$hdrSecret]);
T::ok(!$r['ok'] && !str_contains($r['error'] . $r['url'], $hdrSecret) && stripos($r['error'] . $r['url'], rawurlencode($hdrSecret)) === false,
    'a refused redirect names no secret');

// The real transport: TLS verified, curl never follows redirects itself, https only, address pinned, no proxy.
if (function_exists('security_feed_curl_options')) {
    $o = security_feed_curl_options(['host' => 'feeds.example.org', 'port' => 443], '93.184.216.34', ['Accept: */*'], 30);
    T::ok($o[CURLOPT_SSL_VERIFYPEER] === true && $o[CURLOPT_SSL_VERIFYHOST] === 2, 'TLS certificate and host name are verified');
    T::ok($o[CURLOPT_FOLLOWLOCATION] === false && $o[CURLOPT_MAXREDIRS] === 0 && $o[CURLOPT_REDIR_PROTOCOLS] === 0, 'curl follows no redirect on its own');
    T::ok($o[CURLOPT_PROTOCOLS] === CURLPROTO_HTTPS && $o[CURLOPT_PROXY] === '', 'https only, no proxy');
    T::eq(['feeds.example.org:443:93.184.216.34'], $o[CURLOPT_RESOLVE], 'the checked address is pinned');
    T::ok($o[CURLOPT_CONNECTTIMEOUT] === 15 && $o[CURLOPT_TIMEOUT] === 30, 'connect timeout and per-hop timeout set');
    T::ok(!isset($o[CURLOPT_COOKIEFILE]) && !isset($o[CURLOPT_COOKIEJAR]), 'no cookie engine: nothing is replayed between hops');
} else {
    T::ok(false, 'the real transport exposes its curl options for inspection');
}
$srv = ['status' => 200, 'body' => '', 'headers' => [], 'truncated' => false, 'error' => ''];

// ---------------------------------------------------------------------------------------------------
T::group('Custom feeds');
$c = security_feed_save_custom(['name' => 'x', 'source_url' => 'http://feeds.example.org/x', 'format' => 'plain', 'data_types' => ['ipv4']], 'tester');
T::ok(!$c['ok'], 'custom feed over http refused');
$c = security_feed_save_custom(['name' => 'x', 'source_url' => 'https://u:p@feeds.example.org/x', 'format' => 'plain', 'data_types' => ['ipv4']], 'tester');
T::ok(!$c['ok'], 'credentials in a custom feed URL refused');
$c = security_feed_save_custom(['name' => 'x', 'source_url' => 'https://feeds.example.org/x', 'format' => 'plain', 'data_types' => ['domain']], 'tester');
T::ok(!$c['ok'], 'a domain data type needs the domain format');
$c = security_feed_save_custom(['name' => '__test__ custom', 'source_url' => 'https://feeds.example.org/x', 'format' => 'plain', 'data_types' => ['ipv4', 'ipv6'], 'category' => 'custom'], 'tester');
T::ok($c['ok'], 'valid custom feed saved');
$cp = security_feed_get($c['id']);
T::ok(!(int)$cp['enabled'] && $cp['commercial_use'] === 'own_terms' && !(int)$cp['builtin'], 'custom feeds start disabled');
db()->prepare('UPDATE security_feed_providers SET slug = ? WHERE id = ?')->execute(['test-custom-' . $c['id'], $c['id']]);

// ---------------------------------------------------------------------------------------------------
T::group('Built-in catalog');
// Start without the NetAPI row so its insert-only defaults are exercised (a previous run changes them below).
db()->exec("DELETE FROM security_feed_providers WHERE slug = 'netapi-compromised-ips'");
security_feed_sync_builtins();
security_feed_sync_builtins();
$b = db()->query("SELECT slug, enabled, commercial_use, redistribution FROM security_feed_providers WHERE builtin = 1")->fetchAll(PDO::FETCH_ASSOC);
T::ok(count($b) === count(security_feed_builtin_catalog()), 'every built-in present once (idempotent)');
T::ok(!array_filter($b, fn($x) => (int)$x['enabled']), 'built-ins ship disabled');
$by = array_column($b, null, 'slug');
T::ok($by['abuseipdb-blacklist']['redistribution'] === 'not_allowed' && $by['feodo-recommended']['redistribution'] === 'allowed', 'licensing recorded per feed');
foreach (security_feed_builtin_catalog() as $slug => $f) {
    if (!str_starts_with($f['source_url'], 'https://')) {
        T::ok(false, "{$slug} uses https");
    }
}
T::ok(true, 'every built-in source is https');
// Catalog safety defaults (GitHub issue 102): applied on insert only, never over an administrator's choice.
$np = db()->query("SELECT * FROM security_feed_providers WHERE slug = 'netapi-compromised-ips'")->fetch(PDO::FETCH_ASSOC);
T::ok($np && !(int)$np['enabled'] && $np['format'] === 'plain' && $np['data_types'] === 'ipv4' && (int)$np['refresh_minutes'] === 60,
    'NetAPI compromised IPs is built in, disabled, plain IPv4, hourly');
T::ok($np && (int)$np['stale_after_hours'] === 24 && $np['stale_action'] === 'suspend' && (int)$np['max_entries'] === 200000 && (int)$np['max_change_pct'] === 50,
    'NetAPI: a 48-hour list stops being used after 24 hours without a successful refresh');
T::ok($np && $np['license_url'] === 'https://netapi.com/compromised-ips/' && str_contains($np['license_name'], 'CC BY 4.0')
    && str_contains($np['attribution'], 'https://netapi.com/compromised-ips/'), 'NetAPI: CC BY 4.0 with the required link to the attribution page');
$sp = db()->query("SELECT stale_after_hours, stale_action, max_change_pct FROM security_feed_providers WHERE slug = 'spamhaus-drop-v4'")->fetch(PDO::FETCH_ASSOC);
T::ok($sp && (int)$sp['stale_after_hours'] === 72 && $sp['stale_action'] === 'keep' && (int)$sp['max_change_pct'] === 50, 'a feed without catalog defaults keeps the column defaults');
db()->exec("UPDATE security_feed_providers SET stale_after_hours = 6, stale_action = 'keep', max_change_pct = 20 WHERE slug = 'netapi-compromised-ips'");
security_feed_sync_builtins();
$np = db()->query("SELECT stale_after_hours, stale_action, max_change_pct FROM security_feed_providers WHERE slug = 'netapi-compromised-ips'")->fetch(PDO::FETCH_ASSOC);
T::ok((int)$np['stale_after_hours'] === 6 && $np['stale_action'] === 'keep' && (int)$np['max_change_pct'] === 20, 'catalog defaults never overwrite an administrator\'s settings');
db()->exec("DELETE FROM security_feed_providers WHERE slug = 'netapi-compromised-ips'");
security_feed_sync_builtins();
// The published format (one bare IPv4 address per line, no comments, LF, final newline) through the plain parser.
$p = security_feed_parse('plain', "45.1.2.3\n45.1.2.4\n45.1.2.3\n45.1.3.1\n", ['ipv4']);
T::ok(array_keys($p['entries']) === ['45.1.2.3/32', '45.1.2.4/32', '45.1.3.1/32'] && $p['rejected'] === 0 && $p['lines'] === 4,
    'NetAPI format: bare addresses become /32, a repeated line is stored once');

// ---------------------------------------------------------------------------------------------------
T::group('Manual lists and lookup');
$m = security_manual_add('block', '10.1.1.1', '__test__ x', null, null, null, 'tester');
T::ok(!$m['ok'], 'a private address cannot be added to the block list');
$m = security_manual_add('block', '198.18.0.1', '__test__ x', null, null, null, 'tester');
T::ok(!$m['ok'], 'a benchmarking address cannot be added to the block list');
$m = security_manual_add('block', '45.0.0.7', '', null, null, null, 'tester');
T::ok(!$m['ok'], 'a reason is required');
$m = security_manual_add('block', '45.0.0.7', '__test__ attacker', null, 'T-1', '-1 hour', 'tester');
T::ok(!$m['ok'], 'expiry in the past refused');
$m = security_manual_add('block', '45.0.0.7', '__test__ attacker', null, 'T-1', '+2 days', 'tester');
T::ok($m['ok'] && $m['value'] === '45.0.0.7/32', 'block entry added');
T::ok(!security_manual_add('block', '45.0.0.7/32', '__test__ again', null, null, null, 'tester')['ok'], 'duplicate refused');
$a = security_manual_add('allow', '192.168.10.0/24', '__test__ office', null, null, null, 'tester');
T::ok($a['ok'], 'private space may be allow-listed');

$fid2 = $mk(['name' => 'Lookup feed']);
$srv = ['status' => 200, 'body' => "45.0.0.0/24\n46.1.0.0/16\n", 'headers' => [], 'truncated' => false, 'error' => ''];
security_feed_refresh($fid2);
$srv = ['status' => 200, 'body' => "46.1.0.0/16\n47.2.0.0/16\n", 'headers' => [], 'truncated' => false, 'error' => ''];
db()->exec("UPDATE security_feed_providers SET max_change_pct = 100 WHERE id = {$fid2}");
security_feed_refresh($fid2);
$res = security_lookup('45.0.0.7');
$hit = array_values(array_filter($res['feeds'], fn($f) => $f['provider_id'] === $fid2))[0] ?? null;
T::ok($hit !== null && !$hit['in_active'] && $hit['not_in_use_reason'] === 'listed only in earlier versions', 'lookup: listed only in an earlier version is reported as such');
T::ok(count($res['manual']) === 1 && $res['manual'][0]['ticket'] === 'T-1', 'lookup: manual block entry with ticket');
$res = security_lookup('46.1.200.3');
$hit = array_values(array_filter($res['feeds'], fn($f) => $f['provider_id'] === $fid2))[0] ?? null;
T::ok($hit && $hit['in_use'] && $hit['entries'] === ['46.1.0.0/16'] && $hit['first_seen'] && $hit['last_seen'], 'lookup: active entry, first and last seen');
T::ok(security_lookup('192.168.10.5')['special'] === 'private (RFC 1918)' && count(security_lookup('192.168.10.5')['allow']) === 1, 'lookup: special-use range and allow entry explained');
T::ok(!security_lookup('not-an-ip')['valid'], 'lookup: invalid input');
T::ok(security_manual_revoke($m['id'], 'tester')['ok'] && !security_lookup('45.0.0.7')['manual'], 'revoked entries no longer match');
T::ok(!security_manual_revoke($m['id'], 'tester')['ok'], 'revoking twice fails');

// ---------------------------------------------------------------------------------------------------
T::group('Pages');
$csrf = str_repeat('c', 64);
$users = [];
foreach (['admin', 'readonly', 'technician'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__secfeed_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $users[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
register_shutdown_function(function () use ($users) {
    foreach ($users as $u) {
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
});
foreach (['security_center.php', 'security_feeds.php', 'security_lookup.php'] as $page) {
    $r = call_endpoint($page, ['method' => 'GET', 'session' => $users['admin'], 'get' => ['q' => '46.1.200.3']]);
    T::ok($r['status'] === 200 && !preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']), "{$page} renders for an administrator");
}
$r = call_endpoint('security_lookup.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['q' => '46.1.200.3']]);
T::ok(str_contains($r['body'], 'Lookup feed') && str_contains($r['body'], '46.1.0.0/16'), 'lookup page explains the match');
$r = call_endpoint('security_tools.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok(str_contains($r['body'], '<em>Not measured</em>') && !preg_match('/Blocked connections[^<]*<[^>]*>\s*0\b/', $r['body']), 'unmeasured data is labelled, never shown as zero');
$r = call_endpoint('security_feeds.php', ['method' => 'GET', 'session' => $users['readonly']]);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'name="action" value="refresh"') && !str_contains($r['body'], 'value="manual_add"'), 'read-only users see feeds but no actions');
$denied = fn($r) => in_array($r['status'], [302, 403], true) && !str_contains($r['body'], 'alert-success');
$evBefore = (int)db()->query("SELECT COUNT(*) FROM security_feed_events WHERE provider_id = {$fid2}")->fetchColumn();
$r = call_endpoint('security_feeds.php', ['session' => $users['readonly'], 'post' => ['csrf' => $csrf, 'action' => 'refresh', 'id' => $fid2]]);
T::ok($denied($r) && (int)db()->query("SELECT COUNT(*) FROM security_feed_events WHERE provider_id = {$fid2}")->fetchColumn() === $evBefore,
    'read-only users cannot refresh a feed (server-side; nothing happened)');
$r = call_endpoint('security_feeds.php', ['session' => $users['technician'], 'post' => ['csrf' => $csrf, 'action' => 'settings', 'id' => $fid2]]);
T::ok($denied($r) && (int)security_feed_get($fid2)['enabled'] === 1, 'technicians cannot change feed settings (feed still enabled)');
$r = call_endpoint('security_feeds.php', ['session' => $users['technician'], 'post' => ['csrf' => $csrf, 'action' => 'credential', 'id' => $fid2, 'secret' => 'x']]);
T::ok($denied($r) && security_feed_get($fid2)['credential_enc'] === null, 'technicians cannot set feed credentials');
$r = call_endpoint('security_feeds.php', ['session' => $users['technician'], 'post' => ['csrf' => $csrf, 'action' => 'manual_add', 'list_kind' => 'block',
    'value' => '45.9.9.9', 'reason' => '__test__ tech']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Added 45.9.9.9/32'), 'technicians can add a manual block entry');
$r = call_endpoint('security_feeds.php', ['session' => $users['admin'], 'post' => ['csrf' => 'wrong', 'action' => 'refresh', 'id' => $fid2]]);
T::ok(str_contains($r['body'], 'Invalid CSRF token'), 'CSRF enforced');

// 3.104.3: an enabled feed with a last success time ("updated ... ago") crashed the page in production (timeAgo was not
// loaded); every earlier render here had feeds that had never succeeded.
db()->prepare('UPDATE security_feed_providers SET enabled = 1, last_success_at = DATE_SUB(NOW(), INTERVAL 2 HOUR) WHERE id = ?')->execute([$fid2]);
$r = call_endpoint('security_feeds.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok($r['status'] === 200 && !preg_match('/(Fatal error|Uncaught|Warning|Notice):/', $r['body'] . ($r['stderr'] ?? '')) && str_contains($r['body'], 'updated 2'),
      'the feeds page renders a feed that has downloaded successfully ("updated 2h ago")');

exit(T::summary());
