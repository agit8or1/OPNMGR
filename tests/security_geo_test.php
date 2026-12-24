<?php
/**
 * Security Center geographic restrictions (3.90.0).
 *
 * Range -> CIDR and complement arithmetic (IPv4 and IPv6, exact coverage), streaming dataset parsing, the refresh
 * pipeline against a simulated DB-IP server (previous-month fallback, unchanged, held on large change or vanished
 * country, rejected when malformed or too small, approve), per-country CIDRs with cache, country lookup, list
 * composition (allow mode = complement that keeps special-use, protected and allow-listed addresses out; block mode),
 * the geo_restriction component on all four fixtures (no negated rules: an empty table fails open), refusals, the
 * list endpoint, the lookup, the wizard, pages and permissions.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/security_geo_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/geoip.php';

$made = ['fw' => [], 'tpl' => [], 'users' => []];
$savedMin = security_setting('security_geo_min_ranges', '100000');
$cleanup = function () use (&$made, $savedMin) {
    try {
        db()->exec('DELETE FROM security_geo_cache');
        db()->exec('DELETE FROM security_geo_datasets');
        db()->exec("UPDATE security_feed_providers SET enabled = 0, consecutive_failures = 0, last_error = NULL WHERE slug = 'dbip-country-lite'");
        db()->exec("DELETE FROM security_manual_entries WHERE reason LIKE '__gtest__%'");
        db()->prepare("UPDATE settings SET value = ? WHERE name = 'security_geo_min_ranges'")->execute([$savedMin]);
        foreach ($made['tpl'] as $t) {
            db()->exec("DELETE t FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id WHERE d.template_id = {$t}");
            db()->exec("DELETE FROM policy_deployments WHERE template_id = {$t}");
            db()->exec("DELETE FROM policy_template_revisions WHERE template_id = {$t}");
            db()->exec("DELETE FROM policy_templates WHERE id = {$t}");
            db()->exec("DELETE FROM security_rep_fetches WHERE template_id = {$t}");
        }
        db()->exec("DELETE FROM policy_templates WHERE name LIKE '__gtest__%'");
        foreach ($made['fw'] as $f) { db()->exec("DELETE FROM firewalls WHERE id = {$f}"); }
        foreach ($made['users'] as $u) { db()->exec("DELETE FROM users WHERE id = {$u}"); }
    } catch (Throwable $e) {
        echo 'cleanup: ' . $e->getMessage() . "\n";
    }
};
register_shutdown_function($cleanup);
$cleanup();
db()->exec("UPDATE settings SET value = '5' WHERE name = 'security_geo_min_ranges'");
security_feed_sync_builtins();

/** Number of addresses covered by a list of CIDRs of one family, as a float (exact for IPv4). */
$size = function (array $cidrs, int $bits) {
    $n = 0.0;
    foreach ($cidrs as $c) { $n += 2 ** ($bits - (int)explode('/', $c)[1]); }
    return $n;
};

// ---------------------------------------------------------------------------------------------------
T::group('Range and complement arithmetic');
$r = fn($a, $b) => security_geo_range_to_cidrs(inet_pton($a), inet_pton($b));
T::eq(['1.0.0.0/24'], $r('1.0.0.0', '1.0.0.255'), 'an aligned range is one CIDR');
T::eq(['1.0.0.1/32', '1.0.0.2/31', '1.0.0.4/31', '1.0.0.6/32'], $r('1.0.0.1', '1.0.0.6'), 'an unaligned range splits minimally');
T::eq(['0.0.0.0/0'], $r('0.0.0.0', '255.255.255.255'), 'the whole IPv4 space');
T::eq(['2600::/16'], $r('2600::', '2600:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), 'an IPv6 /16');
T::eq(['2a00::1/128', '2a00::2/127'], $r('2a00::1', '2a00::3'), 'small IPv6 range');
T::eq(['255.255.255.255/32'], $r('255.255.255.255', '255.255.255.255'), 'last address (no overflow)');
$keep = [security_geo_cidr_range('10.0.0.0/8'), security_geo_cidr_range('192.168.0.0/16'), security_geo_cidr_range('10.1.0.0/16')];
$comp = security_geo_complement($keep, 4);
T::ok($size($comp, 32) + 2 ** 24 + 2 ** 16 === 2.0 ** 32, 'complement + kept = the whole space (overlapping keeps merged)');
T::ok(!array_filter($comp, fn($c) => security_net_contains($c, '10.200.1.1/32') || security_net_contains($c, '192.168.5.5/32')), 'kept ranges are not in the complement');
T::ok((bool)array_filter($comp, fn($c) => security_net_contains($c, '11.0.0.1/32')), 'other addresses are');
T::eq(['::/0'], security_geo_complement([], 16), 'complement of nothing is everything');
T::eq([], security_geo_complement([security_geo_cidr_range('0.0.0.0/0')], 4), 'complement of everything is nothing');

// ---------------------------------------------------------------------------------------------------
T::group('Dataset refresh');
$csv = function (array $extra = [], array $drop = []) {
    $rows = ['start_ip,end_ip,country',
        '1.0.1.0,1.0.3.255,CN', '3.0.0.0,3.255.255.255,US', '5.1.0.0,5.1.255.255,DE', '6.0.0.0,6.0.0.255,ZZ', '8.8.8.0,8.8.8.255,US',
        '24.48.0.0,24.48.255.255,CA', '2600::,2600:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US', '2a00:1000::,2a00:1fff:ffff:ffff:ffff:ffff:ffff:ffff,DE'];
    $rows = array_values(array_filter(array_merge($rows, $extra), fn($l) => !in_array(explode(',', $l)[2] ?? '', $drop, true)));
    return gzencode(implode("\n", $rows) . "\n");
};
$srv = ['body' => $csv(), 'months' => [date('Y-m') => true]];
$seen = [];
// Each download hop is resolved and pinned before the seam is called; keep that off the network.
$GLOBALS['OPNMGR_INTEGRATION_RESOLVER'] = fn(string $host) => ['93.184.216.34'];
$GLOBALS['SECURITY_FEED_TRANSPORT'] = function (string $url) use (&$srv, &$seen) {
    $seen[] = $url;
    foreach ($srv['months'] as $m => $_) {
        if (str_contains($url, "dbip-country-lite-{$m}.csv.gz")) {
            return ['status' => 200, 'headers' => [], 'body' => $srv['body']];
        }
    }
    return ['status' => 404, 'headers' => [], 'body' => ''];
};
T::eq('skipped', security_geo_refresh()['outcome'], 'disabled dataset is not downloaded by the scheduler');
db()->exec("UPDATE security_feed_providers SET enabled = 1 WHERE slug = 'dbip-country-lite'");
$res = security_geo_refresh();
T::eq('updated', $res['outcome'], 'first download activates a dataset');
$a = security_geo_active();
T::ok($a && (int)$a['ranges'] === 7 && (int)$a['ipv4_ranges'] === 5 && (int)$a['ipv6_ranges'] === 2 && (int)$a['unresolved'] === 1, 'ranges counted; ZZ counted as unresolved and not stored');
T::eq(['CA' => 1, 'CN' => 1, 'DE' => 2, 'US' => 3], json_decode($a['countries'], true), 'per-country counts');
T::eq('unchanged', security_geo_refresh()['outcome'], 'the same month is not downloaded again');
$srv['months'] = [date('Y-m', strtotime('first day of last month')) => true];
db()->exec('UPDATE security_geo_datasets SET source_month = "2000-01"');
$res = security_geo_refresh();
T::ok(in_array($res['outcome'], ['unchanged', 'updated'], true) && str_contains(end($seen), date('Y-m', strtotime('first day of last month'))), "falls back to last month's file when this month's is not published");
$srv['months'] = [date('Y-m') => true];
db()->exec('UPDATE security_geo_datasets SET source_month = "2000-01"');
$srv['body'] = $csv([], ['CA']);
$res = security_geo_refresh();
T::ok($res['outcome'] === 'held' || $res['outcome'] === 'updated', 'refresh with a country removed ran');
db()->exec('UPDATE security_geo_datasets SET source_month = "2000-01"');
// a country with >= 50 ranges disappearing is held
$many = [];
for ($i = 0; $i < 60; $i++) { $many[] = "31.{$i}.0.0,31.{$i}.255.255,FR"; }
$srv['body'] = $csv($many);
db()->exec("UPDATE security_feed_providers SET max_change_pct = 10000 WHERE slug = 'dbip-country-lite'");
security_geo_refresh(force: true);
db()->exec('UPDATE security_geo_datasets SET source_month = "2000-01"');
$srv['body'] = $csv();
$res = security_geo_refresh(force: true);
T::ok($res['outcome'] === 'held' && str_contains($res['detail'], 'FR'), 'a country with many ranges vanishing is held for review');
T::ok(isset(json_decode((string)security_geo_active()['countries'], true)['FR']), 'the previous dataset stays active');
db()->exec("UPDATE security_feed_providers SET max_change_pct = 20 WHERE slug = 'dbip-country-lite'");
$srv['body'] = $csv($many);
db()->exec('UPDATE security_geo_datasets SET source_month = "2000-01"');
$srv['body'] = $csv(array_merge($many, array_map(fn($i) => "32.{$i}.0.0,32.{$i}.255.255,GB", range(0, 59))));
$res = security_geo_refresh(force: true);
T::ok($res['outcome'] === 'held' && str_contains($res['detail'], '%'), 'a large change in size is held');
$held = (int)db()->query('SELECT id FROM security_geo_datasets WHERE status = "held" ORDER BY id DESC LIMIT 1')->fetchColumn();
T::ok(security_geo_activate($held, 'tester')['ok'] && (int)security_geo_active()['id'] === $held, 'an administrator approves the held dataset');
$srv['body'] = gzencode("start,end,cc\n" . str_repeat("garbage,line,XX\n", 50) . "3.0.0.0,3.255.255.255,US\n");
$res = security_geo_refresh(force: true);
T::ok($res['outcome'] === 'failed' && str_contains($res['detail'], 'rejected'), 'a malformed file is rejected');
T::eq($held, (int)security_geo_active()['id'], 'the last-known-good dataset stays active');
db()->exec("UPDATE settings SET value = '1000' WHERE name = 'security_geo_min_ranges'");
$srv['body'] = $csv();
T::ok(str_contains(security_geo_refresh(force: true)['detail'], 'at least 1000'), 'a suspiciously small file is rejected');
db()->exec("UPDATE settings SET value = '5' WHERE name = 'security_geo_min_ranges'");
$srv['body'] = '';
T::eq('failed', security_geo_refresh(force: true)['outcome'], 'an empty download fails');
// Back to the base dataset for the rest of the suite.
db()->exec('DELETE FROM security_geo_cache');
db()->exec('DELETE FROM security_geo_datasets');
$srv['body'] = $csv();
security_geo_refresh(force: true);
$a = security_geo_active();

// ---------------------------------------------------------------------------------------------------
T::group('Countries, cache and lookup');
$us = security_geo_cidrs((int)$a['id'], ['US']);
T::ok(in_array('3.0.0.0/8', $us, true) && in_array('8.8.8.0/24', $us, true) && in_array('2600::/16', $us, true), 'US CIDRs (IPv4 and IPv6)');
T::ok((int)db()->query('SELECT COUNT(*) FROM security_geo_cache')->fetchColumn() === 1, 'cached');
T::eq($us, security_geo_cidrs((int)$a['id'], ['us']), 'cached result reused (case-insensitive selection)');
T::eq('US', security_geo_country_of('8.8.8.8'), 'country of an IPv4 address');
T::eq('DE', security_geo_country_of('2a00:1abc::1'), 'country of an IPv6 address');
T::eq(null, security_geo_country_of('6.0.0.9'), 'an unresolved (ZZ) range has no country');
T::eq(null, security_geo_country_of('9.9.9.9'), 'an address not in the dataset has no country');

// ---------------------------------------------------------------------------------------------------
T::group('List composition');
db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status) VALUES (?, ?, ?, ?, "online")')
    ->execute(['__gtest_fw__', '5.1.2.3', '5.1.2.3', hash('md5', random_bytes(8))]);
$fw = (int)db()->lastInsertId();
$made['fw'][] = $fw;
security_manual_add('allow', '24.48.1.1', '__gtest__ partner', null, null, null, 'tester');
$allowUs = security_geo_compose($fw, ['mode' => 'allow', 'countries' => ['US']]);
$in = fn(array $list, string $ip) => (bool)array_filter($list, fn($e) => security_net_contains($e, $ip));
$e = $allowUs['entries'];
T::ok(!$in($e, '3.1.2.3/32') && !$in($e, '2600:1::1/128'), 'allow US: US addresses are not blocked');
T::ok($in($e, '5.1.9.9/32') && $in($e, '1.0.2.1/32') && $in($e, '2a00:1001::1/128'), 'allow US: other countries are blocked (IPv4 and IPv6)');
T::ok($in($e, '6.0.0.9/32') && $in($e, '9.9.9.9/32'), 'allow US: public addresses with no country are blocked');
T::ok(!$in($e, '10.1.1.1/32') && !$in($e, '192.168.1.1/32') && !$in($e, 'fe80::1/128') && !$in($e, '100.64.0.1/32'), 'allow US: private and special-use ranges are never blocked');
T::ok(!$in($e, '5.1.2.3/32'), "allow US: the firewall's own address (in Germany) is never blocked");
T::ok(!$in($e, '24.48.1.1/32') && $in($e, '24.48.1.2/32'), 'allow US: a manual allow entry is not blocked; its neighbour is');
foreach (function_exists('policy_manager_ips') ? policy_manager_ips() : [] as $mip) {
    T::ok(!$in($e, $mip . (str_contains($mip, ':') ? '/128' : '/32')), "allow US: manager address {$mip} is never blocked");
}
$blockDe = security_geo_compose($fw, ['mode' => 'block', 'countries' => ['DE']]);
T::ok($in($blockDe['entries'], '5.1.9.9/32') && !$in($blockDe['entries'], '5.1.2.3/32') && !$in($blockDe['entries'], '3.1.1.1/32'), 'block DE: Germany blocked except the firewall itself; others not');
T::ok(!$in($blockDe['entries'], '9.9.9.9/32'), 'block mode: unresolved addresses are not blocked');
$t0 = microtime(true);
security_geo_compose($fw, ['mode' => 'allow', 'countries' => ['US']]);
T::ok(microtime(true) - $t0 < 1.0, 'complement served from cache on the second request');

// ---------------------------------------------------------------------------------------------------
T::group('geo_restriction rendering (all four fixtures)');
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$fixtures = ['opnsense-26.7-edge-sanitized.xml' => ['opnsense', 'mvc'], 'opnsense-26.7-home-sanitized.xml' => ['opnsense', 'mvc'],
             'pfsense-ce-2.7.2-synthetic.xml' => ['pfsense', 'legacy'], 'pfsense-plus-25.07-synthetic.xml' => ['pfsense', 'legacy']];
$mk = function (array $over = []) {
    $v = policy_validate_content(['variables' => [], 'components' => [array_merge(['key' => 'geo_rdp', 'type' => 'geo_restriction', 'name' => 'OPNMGR_GEO_RDP',
        'mode' => 'allow', 'countries' => ['US', 'CA'], 'interfaces' => ['wan'], 'ports' => ['3389', '443'], 'protocol' => 'tcp', 'purpose' => 'RDP for US/CA staff'], $over)]]);
    if (!$v['ok']) { throw new RuntimeException(implode('; ', $v['errors'])); }
    return $v['content'];
};
$ctx = fn(array $content, string $family) => ['template_id' => 9202, 'firewall_id' => $fw, 'revision_id' => 1, 'content_hash' => hash('sha256', policy_canonical_json($content)),
    'content' => $content, 'family' => $family, 'manager_ips' => ['10.50.0.5'], 'exceptions' => [], 'mappings' => [], 'tracked' => [], 'values' => []];
foreach ($fixtures as $file => [$family, $dialect]) {
    $xml = file_get_contents("{$FIX}/{$file}");
    $content = $mk();
    $p = policy_plan($xml, $ctx($content, $family));
    T::ok($p['ok'] && !$p['blockers'], "[{$file}] plan succeeds (management path proven safe)" . ($p['errors'] || $p['blockers'] ? ': ' . implode('; ', array_merge($p['errors'], $p['blockers'])) : ''));
    if (!$p['ok']) { continue; }
    $x = new DOMXPath((function ($s) { $d = new DOMDocument(); $d->loadXML($s); return $d; })($p['xml']));
    $aliasPath = $dialect === 'mvc' ? '//OPNsense/Firewall/Alias/aliases/alias' : '/pfsense/aliases/alias';
    T::ok($x->query($aliasPath . '[name="OPNMGR_GEO_RDP" and type="urltable"]')->length === 1, "[{$file}] URL-table alias");
    T::ok($x->query($aliasPath . '[name="OPNMGR_GEO_RDP_PORTS" and type="port"]')->length === 1, "[{$file}] port alias for several services");
    $rulePath = $dialect === 'mvc' ? '//OPNsense/Firewall/Filter/rules/rule[contains(description, "outside the allowed countries")]' : '/pfsense/filter/rule[contains(descr, "outside the allowed countries")]';
    $rules = $x->query($rulePath);
    T::ok($rules->length === 1, "[{$file}] one block rule");
    if ($rules->length === 1) {
        $rule = $rules->item(0);
        $neg = $dialect === 'mvc' ? $x->evaluate('string(source_not)', $rule) === '1' : $x->query('source/not', $rule)->length > 0;
        T::ok(!$neg, "[{$file}] the rule is never negated (an empty table blocks nothing)");
        T::eq('OPNMGR_GEO_RDP', $dialect === 'mvc' ? $x->evaluate('string(source_net)', $rule) : $x->evaluate('string(source/address)', $rule), "[{$file}] source is the served block list");
    }
    T::eq(0, policy_plan($p['xml'], $ctx($content, $family))['change_count'], "[{$file}] converges");
    $mon = policy_plan($xml, $ctx($mk(['monitor' => true]), $family));
    T::ok($mon['ok'] && !array_filter($mon['changes'], fn($c) => $c['kind'] === 'rule'), "[{$file}] monitor: no rule");
}
$xml = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$p = policy_plan($xml, $ctx($mk(['direction' => 'outbound']), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'inbound traffic only'), 'an outbound allow list is refused');
$p = policy_plan($xml, $ctx($mk(['countries' => ['QQ']]), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'not a country code'), 'an invalid country is refused');
$p = policy_plan($xml, $ctx($mk(['ports' => ['443'], 'protocol' => 'any']), 'opnsense'));
T::ok(!$p['ok'], 'ports without tcp/udp refused');
T::ok(!policy_validate_content(['variables' => [], 'components' => [['key' => 'g', 'type' => 'geo_restriction', 'name' => 'X', 'countries' => ['US'], 'interfaces' => ['wan']]]])['ok'],
    'a business purpose is required');
db()->exec('UPDATE security_geo_datasets SET status = "superseded" WHERE status = "active"');
$p = policy_plan($xml, $ctx($mk(), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'no geolocation dataset'), 'no active dataset: plan refused');
db()->exec('UPDATE security_geo_datasets SET status = "active" WHERE id = ' . (int)$a['id']);

// ---------------------------------------------------------------------------------------------------
T::group('Endpoint and lookup');
db()->prepare('INSERT INTO policy_templates (name, created_by) VALUES (?, "tester")')->execute(['__gtest__ tpl']);
$tid = (int)db()->lastInsertId();
$made['tpl'][] = $tid;
$content = $mk();
db()->prepare('INSERT INTO policy_template_revisions (template_id, revision, status, content, content_hash, created_by) VALUES (?, 1, "published", ?, ?, "tester")')
    ->execute([$tid, json_encode($content), hash('sha256', policy_canonical_json($content))]);
$rid = (int)db()->lastInsertId();
db()->prepare('INSERT INTO policy_deployments (template_id, revision_id, created_by) VALUES (?, ?, "tester")')->execute([$tid, $rid]);
db()->prepare('INSERT INTO policy_deployment_targets (deployment_id, firewall_id, status) VALUES (?, ?, "succeeded")')->execute([(int)db()->lastInsertId(), $fw]);
$r = call_endpoint('api/security_rep_list.php', ['method' => 'GET', 'get' => ['f' => $fw, 'k' => "{$tid}.geo_rdp", 't' => security_rep_token($fw, $tid, 'geo_rdp')]]);
$lines = array_filter(explode("\n", $r['body']));
T::ok($r['status'] === 200 && $in($lines, '5.1.9.9/32') && !$in($lines, '3.1.1.1/32') && !$in($lines, '10.1.1.1/32') && !$in($lines, '5.1.2.3/32'),
    'endpoint serves the complement list (Germany blocked; US, private and the firewall itself not)');
db()->exec('UPDATE security_geo_datasets SET status = "superseded"');
T::eq(404, call_endpoint('api/security_rep_list.php', ['method' => 'GET', 'get' => ['f' => $fw, 'k' => "{$tid}.geo_rdp", 't' => security_rep_token($fw, $tid, 'geo_rdp')]])['status'],
    'without an active dataset nothing is served (the firewall keeps its last table)');
db()->exec('UPDATE security_geo_datasets SET status = "active" WHERE id = ' . (int)$a['id']);
$lk = security_lookup('5.1.9.9');
T::ok((bool)array_filter($lk['enforcement'], fn($x) => $x['blocked'] && str_contains($x['text'], 'only US, CA')), 'lookup: blocked by the geographic restriction');
$lk = security_lookup('3.3.3.3');
T::ok((bool)array_filter($lk['enforcement'], fn($x) => !$x['blocked'] && str_contains($x['text'], 'Not blocked by')), 'lookup: an allowed country is not blocked');

// ---------------------------------------------------------------------------------------------------
T::group('Wizard');
T::ok(!security_geo_save_template(['preset' => 'us', 'purpose' => 'x', 'template_name' => '__gtest__ w'], 'tester')['ok'], 'business confirmation required');
T::ok(!security_geo_save_template(['preset' => 'us', 'confirm_business' => 1, 'purpose' => '', 'template_name' => '__gtest__ w'], 'tester')['ok'], 'purpose required');
T::ok(!security_geo_save_template(['preset' => 'selected', 'countries' => [], 'confirm_business' => 1, 'purpose' => 'x', 'template_name' => '__gtest__ w'], 'tester')['ok'], 'countries required');
$w = security_geo_save_template(['preset' => 'us_ca', 'confirm_business' => 1, 'purpose' => 'VPN users in North America', 'ports' => '1194', 'service_key' => 'vpn', 'template_name' => '__gtest__ w'], 'tester');
T::ok($w['ok'], 'US and Canada preset saved');
if ($w['ok']) {
    $made['tpl'][] = $w['template_id'];
    $c = policy_revision_get($w['revision_id'])['content_decoded']['components'][0];
    T::ok($c['mode'] === 'allow' && $c['countries'] === ['US', 'CA'] && $c['ports'] === ['1194'] && $c['protocol'] === 'tcp/udp' && $c['key'] === 'geo_vpn', 'component as chosen');
    $w2 = security_geo_save_template(['preset' => 'custom', 'countries' => ['CN', 'KP'], 'confirm_business' => 1, 'purpose' => 'No business with these', 'service_key' => 'block', 'template_name' => '__gtest__ w'], 'tester');
    $comps = policy_revision_get($w2['revision_id'])['content_decoded']['components'];
    T::ok($w2['ok'] && count($comps) === 2 && $comps[1]['mode'] === 'block', 'a second service is added to the same draft (block mode for custom)');
    T::eq(0, (int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE template_id = {$w['template_id']}")->fetchColumn(), 'never assigned automatically');
}

// ---------------------------------------------------------------------------------------------------
T::group('Pages');
$csrf = str_repeat('e', 64);
$users = [];
foreach (['admin', 'readonly', 'technician'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__gtest_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    $users[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
$r = call_endpoint('security_geo.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok($r['status'] === 200 && !preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']) && str_contains($r['body'], 'IP Geolocation by DB-IP'), 'page renders with the required attribution');
$r = call_endpoint('security_lookup.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['q' => '5.1.9.9']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Germany (DE)') && str_contains($r['body'], 'IP Geolocation by DB-IP'), 'lookup shows the country with attribution');
$r = call_endpoint('security_geo.php', ['session' => $users['technician'], 'post' => ['csrf' => $csrf, 'action' => 'disable']]);
T::ok(in_array($r['status'], [302, 403], true) && (int)security_geo_provider()['enabled'] === 1, 'technicians cannot disable the dataset');
$r = call_endpoint('security_geo.php', ['session' => $users['readonly'], 'post' => ['csrf' => $csrf, 'action' => 'save_template', 'preset' => 'us', 'confirm_business' => 1, 'purpose' => 'x', 'template_name' => '__gtest__ ro']]);
T::ok(in_array($r['status'], [302, 403], true) && !db()->query("SELECT COUNT(*) FROM policy_templates WHERE name = '__gtest__ ro'")->fetchColumn(), 'read-only users cannot save');
$r = call_endpoint('security_geo.php', ['session' => $users['admin'], 'post' => ['csrf' => $csrf, 'action' => 'queue_refresh']]);
T::ok(str_contains($r['body'], 'queued') && strtotime((string)security_geo_provider()['next_refresh_at']) <= time() + 5, 'Download now queues the job (no 30 MB download in a web request)');

// 3.101.3: the Test button on Threat intelligence requested the URL template itself ("{YYYY-MM}") and got HTTP 404.
$gp = security_geo_provider();
$seen = [];
$srv['months'] = [date('Y-m') => true];
$t = security_feed_test((int)$gp['id'], 'tester');
T::ok($t['ok'] && str_contains($t['detail'], date('Y-m')) && !array_filter($seen, fn($u) => str_contains($u, '{YYYY-MM}')),
    "Test requests this month's file, never the template: " . $t['detail']);
$seen = [];
$srv['months'] = [date('Y-m', strtotime('first day of last month')) => true];
$t = security_feed_test((int)$gp['id'], 'tester');
T::ok($t['ok'] && count($seen) === 2 && str_contains($t['detail'], date('Y-m', strtotime('first day of last month'))), "early in a month, last month's file is tested");
$srv['months'] = [];
$t = security_feed_test((int)$gp['id'], 'tester');
T::ok(!$t['ok'] && $t['detail'] === 'HTTP 404', 'when neither is published the reason is given: ' . $t['detail']);

// ---------------------------------------------------------------------------------------------------------------------
T::group('The threat feeds page manages the dataset too (3.104.1)');
$gp = security_geo_provider();
db()->prepare('UPDATE security_feed_providers SET enabled = 0, license_acknowledged_at = NULL, license_acknowledged_by = NULL, next_refresh_at = NULL WHERE id = ?')->execute([(int)$gp['id']]);
$r = security_feed_update_settings((int)$gp['id'], ['enabled' => 1], 'tester');
T::ok(!$r['ok'] && str_contains($r['error'], 'terms'), 'enabling still needs the licence terms confirmed');
$r = security_feed_update_settings((int)$gp['id'], ['enabled' => 1, 'license_ack' => 1], 'tester');
$gp = security_geo_provider();
T::ok($r['ok'] && (int)$gp['enabled'] === 1 && $gp['license_acknowledged_at'] && strtotime((string)$gp['next_refresh_at']) <= time() + 5 && str_contains($r['message'] ?? '', 'within 15 minutes'),
      'enabling it from the threat feeds page works (it used to be refused) and queues the download');
db()->prepare('UPDATE security_feed_providers SET next_refresh_at = DATE_ADD(NOW(), INTERVAL 7 DAY) WHERE id = ?')->execute([(int)$gp['id']]);
$r = security_feed_refresh((int)$gp['id'], 'tester', true);
T::ok($r['outcome'] === 'queued' && strtotime((string)security_geo_provider()['next_refresh_at']) <= time() + 5, 'Refresh on that page queues the download instead of "skipped"');
T::eq('skipped', security_feed_refresh((int)$gp['id'], 'system', false)['outcome'], 'the feed job itself still leaves the dataset to the geolocation job');
db()->prepare('UPDATE security_feed_providers SET enabled = 0 WHERE id = ?')->execute([(int)$gp['id']]);
$r = security_feed_refresh((int)$gp['id'], 'tester', true);
T::ok($r['outcome'] === 'skipped' && str_contains($r['detail'], 'enable'), 'a disabled dataset says to enable it first');
db()->prepare('UPDATE security_feed_providers SET enabled = 1 WHERE id = ?')->execute([(int)$gp['id']]);

T::group('Feed health of the country dataset (3.130.1)');
// Its versions live in security_geo_datasets, not security_feed_versions: every feed list said "Not downloaded yet".
require_once TEST_ROOT . '/inc/dashboard/data.php';
$gp = security_geo_provider();
$ga = security_geo_active();
db()->prepare('UPDATE security_feed_providers SET enabled = 1, consecutive_failures = 0, last_success_at = NOW() WHERE id = ?')->execute([(int)$gp['id']]);
$gp = security_geo_provider();
T::ok($ga !== null, 'precondition: a dataset is active');
T::eq('ok', security_feed_health($gp)['state'], 'with an active dataset the feed is healthy, not "Not downloaded yet"');
T::eq((int)$ga['ranges'], (int)(security_feed_geo_version($gp)['active']['entry_count'] ?? -1), 'its entry count is the number of ranges');
T::eq(null, security_feed_geo_version(['id' => 1, 'data_types' => 'ipv4']), 'other feeds are not affected');
$r = call_endpoint('security_feeds.php', ['method' => 'GET', 'session' => $users['admin']]);
$row = substr($r['body'], (int)strpos($r['body'], 'DB-IP IP to Country Lite'), 1500);
T::ok($r['status'] === 200 && !str_contains($row, 'Not downloaded yet') && str_contains($row, number_format((int)$ga['ranges']) . ' ranges'),
      'the threat feeds page shows it as downloaded, with its ranges');
$_SESSION = $users['admin'];
$feeds = array_values(array_filter((array)dashboard_feed_rows(), fn($f) => $f['geo']));
T::ok($feeds && $feeds[0]['state'] === 'ok' && $feeds[0]['entries'] === (int)$ga['ranges'], 'the dashboard feed widget too');
$_SESSION = [];
db()->prepare('UPDATE security_feed_providers SET last_success_at = NOW() - INTERVAL 4 DAY WHERE id = ?')->execute([(int)$gp['id']]);
T::eq('ok', security_feed_health(security_geo_provider())['state'], 'refreshed weekly: not stale four days after the last refresh (stale after 72 hours applied to a weekly feed)');
T::eq(336, security_feed_stale_hours(security_geo_provider()), 'stale after two refresh intervals at the least: 14 days');
db()->prepare('UPDATE security_feed_providers SET last_success_at = NOW() - INTERVAL 15 DAY WHERE id = ?')->execute([(int)$gp['id']]);
T::eq('stale', security_feed_health(security_geo_provider())['state'], 'stale after 15 days without a refresh');
T::eq(24, security_feed_stale_hours(['stale_after_hours' => 24, 'refresh_minutes' => 60, 'min_refresh_minutes' => 60]), 'an hourly feed keeps its own 24-hour setting');
db()->prepare('UPDATE security_feed_providers SET last_success_at = NOW() WHERE id = ?')->execute([(int)$gp['id']]);
db()->prepare('UPDATE security_geo_datasets SET status = "held" WHERE id = ?')->execute([(int)$ga['id']]);
T::eq('held', security_feed_health(security_geo_provider())['state'], 'a held dataset shows as held');
db()->prepare('UPDATE security_geo_datasets SET status = "active" WHERE id = ?')->execute([(int)$ga['id']]);

T::group('Destinations, trusted networks and VPN-only (3.113.0)');
$xmlG = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
// The template's own rules; the management guard (3.134.0) leads every block and is tested in policy_render_test.
$rules = fn(array $p) => array_values(array_map(fn($c) => $c['object'], array_filter($p['changes'] ?? [], fn($c) => ($c['kind'] ?? '') === 'rule' && !str_starts_with((string)($c['key'] ?? ''), 'opnmgr_mgmt_guard'))));
$aliasesOf = fn(array $p) => array_column(array_map(fn($c) => $c['object'], array_filter($p['changes'] ?? [], fn($c) => ($c['kind'] ?? '') === 'alias')), 'type', 'name');
// Trusted networks are left out of the served list, in both modes.
$trustAllow = security_geo_compose($fw, ['mode' => 'allow', 'countries' => ['US'], 'trusted_networks' => ['5.1.9.0/24']]);
$trustBlock = security_geo_compose($fw, ['mode' => 'block', 'countries' => ['DE'], 'trusted_networks' => ['5.1.9.9']]);
T::ok(!$in($trustAllow['entries'], '5.1.9.9/32') && $in($trustAllow['entries'], '5.1.8.1/32'), 'allow mode: a trusted network is not blocked; its neighbour is');
T::ok(!$in($trustBlock['entries'], '5.1.9.9/32') && $in($trustBlock['entries'], '5.1.9.10/32'), 'block mode: a trusted address is not blocked; its neighbour is');
$pD = policy_plan($xmlG, $ctx($mk(['destinations' => ['10.0.0.20']]), 'opnsense'));
$rD = $rules($pD)[0] ?? [];
T::ok($pD['ok'] && $rD['destination'] === '10.0.0.20' && $rD['source'] === 'OPNMGR_GEO_RDP', 'one protected destination goes straight into the rule');
$pD2 = policy_plan($xmlG, $ctx($mk(['destinations' => ['10.0.0.20', '10.0.5.0/24']]), 'opnsense'));
T::ok($pD2['ok'] && ($aliasesOf($pD2)['OPNMGR_GEO_RDP_DST'] ?? '') === 'network' && ($rules($pD2)[0]['destination'] ?? '') === 'OPNMGR_GEO_RDP_DST', 'several become a network alias');
// VPN only: every internet source blocked for the service; trusted networks passed first; no country list needed.
$pV = policy_plan($xmlG, $ctx($mk(['countries' => [], 'vpn_only' => true, 'ports' => ['3389'], 'trusted_networks' => ['203.0.113.0/24'], 'destinations' => ['10.0.0.20']]), 'opnsense'));
$rv = $rules($pV);
T::ok($pV['ok'] && count($rv) === 2, 'VPN only: a pass rule for trusted networks and a block rule' . ($pV['errors'] ? ': ' . implode('; ', $pV['errors']) : ''));
T::ok(($rv[0]['action'] ?? '') === 'pass' && $rv[0]['source'] === '203.0.113.0/24' && ($rv[1]['action'] ?? '') === 'block' && $rv[1]['source'] === 'any'
      && $rv[1]['destination'] === '10.0.0.20' && $rv[1]['destination_port'] === '3389', 'trusted first, then every other source blocked for that service');
T::ok(!isset($aliasesOf($pV)['OPNMGR_GEO_RDP']), 'VPN only serves no country list');
$pVnoPort = policy_plan($xmlG, $ctx($mk(['countries' => [], 'vpn_only' => true, 'ports' => []]), 'opnsense'));
T::ok(!$pVnoPort['ok'] && (bool)array_filter($pVnoPort['errors'], fn($e) => str_contains($e, 'cut off the VPN itself')), 'VPN only without a port is refused (it would cut off the VPN itself)');
$pNoCountry = policy_plan($xmlG, $ctx($mk(['countries' => []]), 'opnsense'));
T::ok(!$pNoCountry['ok'] && (bool)array_filter($pNoCountry['errors'], fn($e) => str_contains($e, 'select at least one country')), 'outside VPN-only, countries are still required');

T::group('Legacy GeoIP page retired (3.113.1)');
$legacyBefore = (int)db()->query('SELECT COUNT(*) FROM geoip_blocks')->fetchColumn();
if ($legacyBefore === 0) {
    $r = call_endpoint('geoip_blocking.php', ['method' => 'GET', 'session' => $users['admin']]);
    T::ok($r['status'] === 302 && trim($r['body']) === '', 'with no stored rules it sends people to Geographic restrictions');
    db()->exec("INSERT INTO geoip_blocks (country_code, country_name, action, description, enabled) VALUES ('RU', 'Russia', 'block', '__gtest__', 1), ('CN', 'China', 'block', '__gtest__', 1), ('US', 'United States', 'allow', '__gtest__', 1)");
    $r = call_endpoint('geoip_blocking.php', ['method' => 'GET', 'session' => $users['admin']]);
    T::ok($r['status'] === 200 && str_contains($r['body'], 'never applied') && str_contains($r['body'], 'preset=custom&amp;countries%5B0%5D=CN&amp;countries%5B1%5D=RU')
          && str_contains($r['body'], 'preset=selected&amp;countries%5B0%5D=US'), 'stored rules are listed with links that open the enforced form prefilled');
    db()->exec("DELETE FROM geoip_blocks WHERE description = '__gtest__'");
} else {
    T::ok(true, 'skipped: this test database already holds legacy rules');
}
$r = call_endpoint('security_geo.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['preset' => 'custom', 'countries' => ['CN', 'RU']]]);
T::ok(str_contains($r['body'], 'value="custom" id="pr-custom" checked') && str_contains($r['body'], '<option value="CN" selected') && str_contains($r['body'], '<option value="RU" selected'),
      'the Geographic restrictions form takes the preset and countries from the link');
$r = call_endpoint('geoip_blocking.php', ['method' => 'GET', 'session' => $users['readonly']]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'Stored rules'), 'still administrators only');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Reading a large dataset is linear (3.146.2)');
// Found on the lab firewall: security_geo_each() re-copied the rest of each 256 KiB chunk after every line, so the
// real 711,225-range dataset took over 100 s, every geo list request hit PHP's 30 s limit before its result was
// cached, and pfSense received HTTP 500 and an empty alias (the rule was skipped as unresolvable).
$rows = [];
for ($i = 0; $i < 120000; $i++) {
    $a = long2ip(167772160 + $i * 4); $b = long2ip(167772160 + $i * 4 + 3);
    $rows[] = "{$a},{$b}," . ($i % 2 ? 'DE' : 'FR');
}
$plain = implode("\n", $rows) . "\n";
T::ok(strlen($plain) > 3 * 262144, 'precondition: the data spans several 256 KiB chunks (' . strlen($plain) . ' bytes)');
$pidG = (int)db()->query("SELECT id FROM security_feed_providers WHERE slug = 'dbip-country-lite'")->fetchColumn();
db()->prepare("INSERT INTO security_geo_datasets (provider_id, version, status, ranges, ipv4_ranges, ipv6_ranges, unresolved, countries, sha256, data, source_month, reason, fetched_at)
               VALUES (?, 9999, 'held', ?, ?, 0, 0, '{}', ?, ?, '2000-01', 'linear read test', NOW())")
    ->execute([$pidG, count($rows), count($rows), hash('sha256', $plain), gzcompress($plain, 6)]);
$dsBig = (int)db()->lastInsertId();
$seen = 0; $first = $last = null; $bad = 0;
$t0 = microtime(true);
security_geo_each($dsBig, function ($a, $b, $cc) use (&$seen, &$first, &$last, &$bad) {
    $first ??= inet_ntop($a); $last = inet_ntop($b); $seen++;
    if ($a === false || $b === false || strlen($cc) !== 2) { $bad++; }
    return true;
});
$took = microtime(true) - $t0;
db()->prepare('DELETE FROM security_geo_datasets WHERE id = ?')->execute([$dsBig]);
T::ok($seen === count($rows) && $bad === 0, "every row is read intact across chunk boundaries ({$seen} of " . count($rows) . ')');
T::ok($first === '10.0.0.0' && $last === long2ip(167772160 + 119999 * 4 + 3), 'first and last rows are right');
T::ok($took < 3.0, sprintf('and in linear time (%.2f s for %d rows; the quadratic reader took far longer)', $took, count($rows)));
$stop = 0;
security_geo_each((int)db()->query("SELECT MAX(id) FROM security_geo_datasets")->fetchColumn(), function () use (&$stop) { $stop++; return $stop < 3 ? true : false; });
T::ok($stop <= 3, 'returning false still stops the walk');

exit(T::summary());
