<?php
/**
 * Security Center IP reputation enforcement (3.89.0).
 *
 * CIDR subtraction; list composition (feeds, manual entries, allow holes, protected manager/firewall addresses,
 * customer-specific feeds, delivery terms); the ip_reputation policy component rendered against all four config
 * fixtures (URL-table alias + top block rules, monitor mode, convergence, token redaction, undeliverable feeds and
 * missing interfaces refused); the firewall list endpoint (token, deployment state, fetch evidence); the lookup's
 * enforcement explanation; the template builder; pages and permissions.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/security_reputation_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/reputation.php';

$made = ['fw' => [], 'cust' => [], 'tpl' => [], 'users' => []];
$cleanup = function () use (&$made) {
    try {
        db()->exec("DELETE v FROM security_feed_versions v JOIN security_feed_providers p ON p.id = v.provider_id WHERE p.slug LIKE 'rtest-%'");
        db()->exec("DELETE e FROM security_feed_events e JOIN security_feed_providers p ON p.id = e.provider_id WHERE p.slug LIKE 'rtest-%'");
        db()->exec("DELETE FROM security_feed_providers WHERE slug LIKE 'rtest-%'");
        db()->exec("DELETE FROM security_manual_entries WHERE reason LIKE '__rtest__%'");
        foreach ($made['tpl'] as $t) {
            db()->exec("DELETE t FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id WHERE d.template_id = {$t}");
            db()->exec("DELETE FROM policy_deployments WHERE template_id = {$t}");
            db()->exec("DELETE FROM policy_template_revisions WHERE template_id = {$t}");
            db()->exec("DELETE FROM policy_templates WHERE id = {$t}");
            db()->exec("DELETE FROM security_rep_fetches WHERE template_id = {$t}");
        }
        foreach ($made['fw'] as $f) { db()->exec("DELETE FROM firewalls WHERE id = {$f}"); }
        foreach ($made['cust'] as $c) { db()->exec("DELETE FROM customers WHERE id = {$c}"); }
        foreach ($made['users'] as $u) { db()->exec("DELETE FROM users WHERE id = {$u}"); }
        db()->exec("DELETE FROM policy_templates WHERE name LIKE '__rtest__%'");
    } catch (Throwable $e) {
        echo 'cleanup: ' . $e->getMessage() . "\n";
    }
};
register_shutdown_function($cleanup);

// --- fixtures ---------------------------------------------------------------------------------------------------
$feed = function (string $slug, array $entries, array $over = []) {
    $d = array_merge(['name' => $slug, 'builtin' => 0, 'redistribution' => 'own_terms', 'list_kind' => 'block', 'customer_id' => null,
        'data_types' => 'ipv4,ipv6', 'enabled' => 1, 'category' => 'reputation', 'risk' => 'high'], $over);
    db()->prepare('INSERT INTO security_feed_providers (slug, name, builtin, redistribution, list_kind, customer_id, data_types, enabled, category, risk,
                       source_url, last_success_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "https://feeds.example.org/x", NOW())')
        ->execute(['rtest-' . $slug, $d['name'], $d['builtin'], $d['redistribution'], $d['list_kind'], $d['customer_id'], $d['data_types'],
                   $d['enabled'], $d['category'], $d['risk']]);
    $id = (int)db()->lastInsertId();
    $text = security_feed_serialize(array_fill_keys($entries, null));
    db()->prepare('INSERT INTO security_feed_versions (provider_id, version, status, entry_count, sha256, data, fetched_at, activated_at)
                   VALUES (?, 1, "active", ?, ?, ?, NOW(), NOW())')->execute([$id, count($entries), hash('sha256', $text), gzcompress($text)]);
    return $id;
};
db()->prepare('INSERT INTO customers (name) VALUES (?), (?)')->execute(['__rtest__ A', '__rtest__ B']);
$custA = (int)db()->query("SELECT id FROM customers WHERE name = '__rtest__ A'")->fetchColumn();
$custB = (int)db()->query("SELECT id FROM customers WHERE name = '__rtest__ B'")->fetchColumn();
$made['cust'] = [$custA, $custB];
db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id) VALUES (?, ?, ?, ?, "online", ?)')
    ->execute(['__rtest_fw__', '45.10.0.9', '45.10.0.9', hash('md5', random_bytes(8)), $custA]);
$fw = (int)db()->lastInsertId();
$made['fw'][] = $fw;

// ---------------------------------------------------------------------------------------------------
T::group('CIDR subtraction');
T::eq(['45.0.0.0/25', '45.0.0.128/26', '45.0.0.192/27', '45.0.0.224/28', '45.0.0.240/29', '45.0.0.248/30', '45.0.0.252/31', '45.0.0.255/32'],
    security_rep_subtract_all(['45.0.0.0/24'], ['45.0.0.254/32']), 'one address removed from a /24 leaves 8 networks');
T::eq([], security_rep_subtract('45.0.0.0/24', '45.0.0.0/16'), 'a hole covering the network removes it');
T::eq(['46.0.0.0/24'], security_rep_subtract('46.0.0.0/24', '45.0.0.0/16'), 'disjoint networks are unchanged');
T::eq(['2a0b:4000::/19'], security_rep_subtract('2a0b:4000::/19', '2a0b:8000::/17'), 'IPv6 disjoint unchanged');
$v6 = security_rep_subtract_all(['2a0b::/16'], ['2a0b:ff00::/24']);
T::ok(count($v6) === 8 && !array_diff(['2a0b::/17', '2a0b:8000::/18', '2a0b:c000::/19', '2a0b:e000::/20', '2a0b:f000::/21', '2a0b:f800::/22', '2a0b:fc00::/23', '2a0b:fe00::/24'], $v6)
    && !array_filter($v6, fn($n) => security_net_contains($n, '2a0b:ff00::1/128')), 'IPv6 split around a hole');

// ---------------------------------------------------------------------------------------------------
T::group('List composition');
$fA = $feed('a', ['45.0.0.0/24', '45.10.0.0/24', '2a0b:4000::/32', '47.0.0.0/16']);
$fUnclear = $feed('unclear', ['48.0.0.0/24'], ['builtin' => 1, 'redistribution' => 'unclear']);
$fOtherCust = $feed('custb', ['49.0.0.0/24'], ['customer_id' => $custB]);
$fCustA = $feed('custa', ['50.0.0.0/24'], ['customer_id' => $custA]);
$fAllow = $feed('allow', ['47.0.128.0/17'], ['list_kind' => 'allow']);
$fDomain = $feed('dom', ['evil.example.com'], ['data_types' => 'domain']);
security_manual_add('block', '51.1.1.1', '__rtest__ manual', null, null, null, 'tester');
security_manual_add('block', '52.1.1.1', '__rtest__ other customer', $custB, null, null, 'tester');
security_manual_add('allow', '45.0.0.7', '__rtest__ partner', $custA, null, null, 'tester');
$comp = ['key' => 'rep', 'type' => 'ip_reputation', 'feeds' => ['rtest-a', 'rtest-unclear', 'rtest-custb', 'rtest-custa', 'rtest-dom'], 'include_manual' => true];
$c = security_rep_compose($fw, $comp);
$e = $c['entries'];
T::ok(in_array('2a0b:4000::/32', $e, true) && in_array('50.0.0.0/24', $e, true), 'feed and own-customer feed entries included (IPv4 and IPv6)');
T::ok(!in_array('48.0.0.0/24', $e, true) && (bool)array_filter($c['excluded_feeds'], fn($x) => str_contains($x['reason'], 'redistribution: unclear')), 'built-in feed with unclear redistribution excluded, with reason');
T::ok(!in_array('49.0.0.0/24', $e, true) && (bool)array_filter($c['excluded_feeds'], fn($x) => str_contains($x['reason'], 'another customer')), "another customer's feed excluded");
T::ok((bool)array_filter($c['excluded_feeds'], fn($x) => str_contains($x['reason'], 'no IP data')), 'domain feed excluded (never turned into IPs)');
T::ok(in_array('51.1.1.1/32', $e, true) && !in_array('52.1.1.1/32', $e, true), "global manual entries included, another customer's not");
T::ok(!in_array('45.10.0.0/24', $e, true) && in_array('45.10.0.0/24', $c['protected_removed'], true), "an entry covering the firewall's own address is removed");
T::ok(!in_array('45.0.0.0/24', $e, true) && in_array('45.0.0.0/30', $e, true) && !array_filter($e, fn($x) => security_net_contains($x, '45.0.0.7/32')),
    'an allow entry splits the covering network; the allowed address is not listed');
T::ok(in_array('47.0.0.0/17', $e, true) && !in_array('47.0.0.0/16', $e, true), 'an allow-list feed carves its range out');
$c2 = security_rep_compose($fw, ['feeds' => ['rtest-a'], 'include_manual' => false]);
T::ok(!in_array('51.1.1.1/32', $c2['entries'], true), 'manual entries only when included');
db()->exec("UPDATE security_feed_providers SET redistribution_confirmed_at = NOW(), redistribution_confirmed_by = 'tester' WHERE id = {$fUnclear}");
T::ok(in_array('48.0.0.0/24', security_rep_compose($fw, $comp)['entries'], true), 'administrator-confirmed redistribution makes the feed deliverable');
db()->exec("UPDATE security_feed_providers SET redistribution_confirmed_at = NULL, redistribution_confirmed_by = NULL WHERE id = {$fUnclear}");
db()->exec("UPDATE security_feed_providers SET enabled = 0 WHERE id = {$fCustA}");
T::ok(!in_array('50.0.0.0/24', security_rep_compose($fw, $comp)['entries'], true), 'a disabled feed is not delivered');
db()->exec("UPDATE security_feed_providers SET enabled = 1 WHERE id = {$fCustA}");

// ---------------------------------------------------------------------------------------------------
T::group('Policy component rendering (all four fixtures)');
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$fixtures = ['opnsense-26.7-edge-sanitized.xml' => ['opnsense', 'opt4', 'mvc'], 'opnsense-26.7-home-sanitized.xml' => ['opnsense', 'lan', 'mvc'],
             'pfsense-ce-2.7.2-synthetic.xml' => ['pfsense', 'lan', 'legacy'], 'pfsense-plus-25.07-synthetic.xml' => ['pfsense', 'lan', 'legacy']];
$mkContent = function (array $over = []) {
    $v = policy_validate_content(['variables' => [], 'components' => [array_merge(['key' => 'rep', 'type' => 'ip_reputation', 'name' => 'OPNMGR_REP',
        'feeds' => ['rtest-a'], 'direction' => 'both', 'wan_interfaces' => ['wan'], 'lan_interfaces' => ['lan'], 'update_hours' => '6'], $over)]]);
    if (!$v['ok']) { throw new RuntimeException(implode('; ', $v['errors'])); }
    return $v['content'];
};
$ctxFor = fn(array $content, string $family) => ['template_id' => 9101, 'firewall_id' => $fw, 'revision_id' => 1, 'content_hash' => hash('sha256', policy_canonical_json($content)),
    'content' => $content, 'family' => $family, 'manager_ips' => ['10.50.0.5'], 'exceptions' => [], 'mappings' => [], 'tracked' => [], 'values' => []];
foreach ($fixtures as $file => [$family, $lan, $dialect]) {
    $xml = file_get_contents("{$FIX}/{$file}");
    $content = $mkContent(['lan_interfaces' => [$lan]]);
    $p = policy_plan($xml, $ctxFor($content, $family));
    T::ok($p['ok'] && !$p['blockers'], "[{$file}] plan succeeds" . ($p['errors'] || $p['blockers'] ? ': ' . implode('; ', array_merge($p['errors'], $p['blockers'])) : ''));
    if (!$p['ok']) { continue; }
    $doc = new DOMDocument();
    $doc->loadXML($p['xml']);
    $xp = new DOMXPath($doc);
    $aliasPath = $dialect === 'mvc' ? '//OPNsense/Firewall/Alias/aliases/alias[name="OPNMGR_REP"]' : '/pfsense/aliases/alias[name="OPNMGR_REP"]';
    $alias = $xp->query($aliasPath)->item(0);
    T::ok($alias !== null && $xp->evaluate('string(type)', $alias) === 'urltable', "[{$file}] URL-table alias created");
    $url = $alias ? $xp->evaluate($dialect === 'mvc' ? 'string(content)' : 'string(url)', $alias) : '';
    T::ok(str_contains($url, '/api/security_rep_list.php?f=' . $fw . '&k=9101.rep&t=' . security_rep_token($fw, 9101, 'rep')), "[{$file}] alias points at the firewall's tokenised list URL");
    T::eq($dialect === 'mvc' ? '0.25' : '1', $alias ? $xp->evaluate('string(updatefreq)', $alias) : '', "[{$file}] refresh interval (" . ($dialect === 'mvc' ? 'fractional days' : 'whole days') . ')');
    $rulesIn = $xp->query($dialect === 'mvc' ? '//OPNsense/Firewall/Filter/rules/rule[contains(description, "block inbound")]' : '/pfsense/filter/rule[contains(descr, "block inbound")]');
    $rulesOut = $xp->query($dialect === 'mvc' ? '//OPNsense/Firewall/Filter/rules/rule[contains(description, "block outbound")]' : '/pfsense/filter/rule[contains(descr, "block outbound")]');
    T::ok($rulesIn->length === 1 && $rulesOut->length === 1, "[{$file}] one inbound and one outbound block rule");
    $json = json_encode(policy_plan_public($p));
    T::ok(!str_contains($json, security_rep_token($fw, 9101, 'rep')) && str_contains($json, 't=[redacted]'), "[{$file}] the stored plan never contains the list token");
    T::eq(0, policy_plan($p['xml'], $ctxFor($content, $family))['change_count'], "[{$file}] re-planning converges");
    $mon = policy_plan($xml, $ctxFor($mkContent(['lan_interfaces' => [$lan], 'mode' => 'monitor']), $family));
    T::ok($mon['ok'] && count(array_filter($mon['changes'], fn($ch) => $ch['kind'] === 'rule')) === 0
        && count(array_filter($mon['changes'], fn($ch) => $ch['kind'] === 'alias')) === 1, "[{$file}] monitor mode: alias only, no rules");
}
$xml = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$p = policy_plan($xml, $ctxFor($mkContent(['feeds' => ['rtest-unclear']]), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'redistribution'), 'a feed that may not be re-served blocks the plan');
$p = policy_plan($xml, $ctxFor($mkContent(['feeds' => ['rtest-nope']]), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'unknown feed'), 'an unknown feed blocks the plan');
$p = policy_plan($xml, $ctxFor($mkContent(['wan_interfaces' => ['opt99']]), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'opt99'), 'a missing interface blocks the plan');
$p = policy_plan($xml, $ctxFor($mkContent(['direction' => 'outbound', 'lan_interfaces' => []]), 'opnsense'));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'outbound blocking needs'), 'outbound without internal interfaces refused');
$ctxNoFw = $ctxFor($mkContent(), 'opnsense');
unset($ctxNoFw['firewall_id']);
T::ok(!policy_plan($xml, $ctxNoFw)['ok'], 'without a concrete firewall there is no list URL, so no plan');
T::ok(in_array('alias:opnmgr_rep', policy_owned_objects($mkContent()), true), 'the alias is owned (cross-template conflicts detected)');
$guard = ['blockers' => []];
policy_plan_management_path([
    ['kind' => 'alias', 'name' => 'X_URL', 'alias_type' => 'urltable', 'content' => ['https://example.org/l.txt']],
    ['kind' => 'rule', 'key' => 'r', 'action' => 'block', 'source' => 'X_URL', 'destination' => 'any', 'destination_port' => ''],
], [], ['10.50.0.5'], $guard);
T::ok(count($guard['blockers']) === 1, 'management-path guard: a URL table without the reputation guarantee could contain the manager');
$guard = ['blockers' => []];
policy_plan_management_path([
    ['kind' => 'alias', 'name' => 'X_URL', 'alias_type' => 'urltable', 'content' => ['https://example.org/l.txt']],
    ['kind' => 'rule', 'key' => 'r', 'action' => 'block', 'source' => 'any', 'destination' => 'X_URL', 'destination_port' => ''],
], [], ['10.50.0.5'], $guard);
T::ok(count($guard['blockers']) === 1, 'management-path guard: a block to an unknown URL table is still refused');

// ---------------------------------------------------------------------------------------------------
T::group('Firewall list endpoint');
db()->prepare('INSERT INTO policy_templates (name, created_by) VALUES (?, "tester")')->execute(['__rtest__ tpl']);
$tid = (int)db()->lastInsertId();
$made['tpl'][] = $tid;
$content = $mkContent();
db()->prepare('INSERT INTO policy_template_revisions (template_id, revision, status, content, content_hash, created_by) VALUES (?, 1, "published", ?, ?, "tester")')
    ->execute([$tid, json_encode($content), hash('sha256', policy_canonical_json($content))]);
$rid = (int)db()->lastInsertId();
db()->prepare('INSERT INTO policy_deployments (template_id, revision_id, created_by) VALUES (?, ?, "tester")')->execute([$tid, $rid]);
$did = (int)db()->lastInsertId();
db()->prepare('INSERT INTO policy_deployment_targets (deployment_id, firewall_id, status) VALUES (?, ?, "planned")')->execute([$did, $fw]);
$targetId = (int)db()->lastInsertId();
$tok = security_rep_token($fw, $tid, 'rep');
$get = fn(array $q) => call_endpoint('api/security_rep_list.php', ['method' => 'GET', 'get' => $q]);
T::eq(404, $get(['f' => $fw, 'k' => "{$tid}.rep", 't' => $tok])['status'], 'not deployed yet (target only planned): 404');
db()->exec("UPDATE policy_deployment_targets SET status = 'succeeded' WHERE id = {$targetId}");
$r = $get(['f' => $fw, 'k' => "{$tid}.rep", 't' => $tok]);
T::ok($r['status'] === 200 && str_contains($r['body'], "47.0.0.0/17\n") && str_contains($r['body'], '2a0b:4000::/32'), 'deployed: the composed list is served');
T::ok(!str_contains($r['body'], '45.10.0.0/24') && !preg_match('/[a-z]{3,}/i', str_replace(['::', ':'], '', $r['body'])), 'no protected address, no comments or text');
$fx = db()->query("SELECT * FROM security_rep_fetches WHERE firewall_id = {$fw} AND template_id = {$tid}")->fetch(PDO::FETCH_ASSOC);
T::ok($fx && (int)$fx['entry_count'] > 0 && (int)$fx['fetch_count'] === 1, 'the fetch is recorded as evidence');
T::eq(404, $get(['f' => $fw, 'k' => "{$tid}.rep", 't' => str_repeat('0', 64)])['status'], 'wrong token: 404');
T::eq(404, $get(['f' => $fw + 1, 'k' => "{$tid}.rep", 't' => $tok])['status'], "another firewall's id with this token: 404");
T::eq(404, $get(['f' => $fw, 'k' => "{$tid}.other", 't' => security_rep_token($fw, $tid, 'other')])['status'], 'valid token for a component that does not exist: 404');
T::eq(404, $get(['f' => 'x', 'k' => '1.rep', 't' => $tok])['status'], 'malformed input: 404');
T::eq(404, call_endpoint('api/security_rep_list.php', ['post' => ['f' => $fw]])['status'], 'POST refused');

// ---------------------------------------------------------------------------------------------------
T::group('Lookup enforcement and overview');
$res = security_lookup('47.0.5.5');
T::ok((bool)array_filter($res['enforcement'], fn($x) => $x['blocked'] && str_contains($x['text'], '__rtest_fw__') && str_contains($x['text'], 'last fetched')),
    'lookup: blocked on the firewall, with fetch evidence');
$res = security_lookup('45.0.0.7');
T::ok(!array_filter($res['enforcement'], fn($x) => $x['blocked'] && $x['firewall_id'] === $fw), 'lookup: an allow-listed address is not reported as blocked');
$deps = array_filter(security_rep_deployments(), fn($d) => $d['firewall_id'] === $fw);
T::ok(count($deps) === 1 && array_values($deps)[0]['fetched_at'] !== null, 'deployments list the firewall with its last fetch');

// ---------------------------------------------------------------------------------------------------
T::group('Template builder');
$r = security_rep_save_template(['template_name' => '__rtest__ builder', 'feeds' => ['rtest-unclear'], 'direction' => 'inbound', 'wan_interfaces' => 'wan'], 'tester');
T::ok(!$r['ok'] && str_contains($r['error'], 'redistribution'), 'builder refuses an undeliverable feed');
T::ok(!security_rep_save_template(['template_name' => '__rtest__ builder', 'feeds' => []], 'tester')['ok'], 'builder needs a feed');
$r = security_rep_save_template(['template_name' => '__rtest__ builder', 'feeds' => ['rtest-a'], 'direction' => 'both', 'wan_interfaces' => 'wan', 'lan_interfaces' => 'lan, opt1', 'log' => 1, 'include_manual' => 1], 'tester');
T::ok($r['ok'], 'builder creates the template with a draft');
if ($r['ok']) {
    $made['tpl'][] = $r['template_id'];
    $rev = policy_revision_get($r['revision_id']);
    $cmp = $rev['content_decoded']['components'][0] ?? [];
    T::ok($rev['status'] === 'draft' && $cmp['type'] === 'ip_reputation' && $cmp['lan_interfaces'] === ['lan', 'opt1'], 'draft holds the component');
    $r2 = security_rep_save_template(['template_name' => '__rtest__ builder', 'feeds' => ['rtest-a'], 'mode' => 'monitor', 'wan_interfaces' => 'wan'], 'tester');
    T::ok($r2['ok'] && $r2['revision_id'] === $r['revision_id'], 'saving again updates the same draft');
    T::eq('monitor', policy_revision_get($r2['revision_id'])['content_decoded']['components'][0]['mode'], 'the change is in the draft');
}

// ---------------------------------------------------------------------------------------------------
T::group('Pages');
$csrf = str_repeat('d', 64);
$users = [];
foreach (['admin', 'readonly', 'technician'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__rtest_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    $users[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
foreach (['security_reputation.php', 'security_center.php', 'security_lookup.php'] as $page) {
    $r = call_endpoint($page, ['method' => 'GET', 'session' => $users['admin'], 'get' => ['q' => '47.0.5.5']]);
    T::ok($r['status'] === 200 && !preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']), "{$page} renders");
}
$r = call_endpoint('security_lookup.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['q' => '47.0.5.5']]);
T::ok(str_contains($r['body'], 'Blocked on __rtest_fw__'), 'lookup page shows enforcement');
$r = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok(str_contains($r['body'], 'Protected by a profile') && str_contains($r['body'], 'aria-label="Protection by firewall"'), 'overview shows protection status per firewall');
$r = call_endpoint('security_reputation.php', ['method' => 'GET', 'session' => $users['readonly']]);
T::ok($r['status'] === 200 && str_contains($r['body'], '<fieldset disabled'), 'read-only users see the configuration disabled');
// 3.104.2: one step on the page: select feeds (off ones too, for administrators), firewalls and direction, confirm the
// feeds' terms once, and "Plan protection" enables the feeds, publishes and assigns the template and opens the plan.
$deps = fn() => (int)db()->query("SELECT COUNT(*) FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE t.name = '__rtest__ page'")->fetchColumn();
$post = fn(array $u, array $in) => call_endpoint('security_reputation.php', ['session' => $u, 'post' => $in + ['csrf' => $csrf, 'action' => 'protect', 'template_name' => '__rtest__ page',
    'wan_interfaces' => 'wan', 'firewall_ids' => [$fw]]]);
$r = $post($users['readonly'], ['feeds' => ['rtest-a']]);
T::ok(in_array($r['status'], [302, 403], true) && $deps() === 0, 'read-only users cannot plan protection (server-side)');
db()->prepare('UPDATE security_feed_providers SET enabled = 0, license_acknowledged_at = NULL, license_acknowledged_by = NULL, redistribution_confirmed_at = NULL, redistribution_confirmed_by = NULL WHERE id = ?')->execute([$fUnclear]);
db()->prepare("UPDATE security_feed_providers SET builtin = 1, redistribution = 'unclear' WHERE id = ?")->execute([$fUnclear]);
$r = call_endpoint('security_reputation.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok(preg_match('~value="rtest-unclear" id="f-\d+" data-state="enable"([^>]*)>~', $r['body'], $mm) && !str_contains($mm[1], 'disabled') && str_contains($r['body'], 'turned on when you plan'),
      'administrators can tick a feed that is off (no greyed box); it is turned on when they plan');
$r = call_endpoint('security_reputation.php', ['method' => 'GET', 'session' => $users['technician']]);
T::ok((bool)preg_match('~value="rtest-unclear" id="f-\d+" data-state="enable"\s+disabled~', $r['body']) && str_contains($r['body'], 'an administrator can turn it on'),
      'technicians see that an administrator can turn it on');
$r = $post($users['technician'], ['feeds' => ['rtest-unclear'], 'terms_ack' => 1]);
T::ok($deps() === 0 && !(int)security_feed_get($fUnclear)['enabled'] && str_contains($r['body'], 'needs the threat-feed permission'), 'and cannot turn it on by posting');
$r = $post($users['admin'], ['feeds' => ['rtest-unclear']]);
T::ok($deps() === 0 && !(int)security_feed_get($fUnclear)['enabled'] && str_contains($r['body'], "Confirm that the selected feeds"), 'turning a feed on needs the one terms confirmation');
$r = $post($users['admin'], ['feeds' => ['rtest-unclear'], 'terms_ack' => 1, 'firewall_ids' => []]);
T::ok($deps() === 0 && !(int)security_feed_get($fUnclear)['enabled'], 'without firewalls nothing is enabled or planned');
$r = $post($users['admin'], ['feeds' => ['rtest-unclear', 'rtest-a'], 'terms_ack' => 1, 'direction' => 'inbound']);
$after = security_feed_get($fUnclear);
T::ok((int)$after['enabled'] && $after['license_acknowledged_at'] && $after['redistribution_confirmed_at'], 'the off feed is enabled, its terms and permission to serve it recorded');
T::ok($r['status'] === 302 && $deps() === 1, 'and the deployment is planned (the page redirects to the plan)');
$tplId = (int)db()->query("SELECT id FROM policy_templates WHERE name = '__rtest__ page'")->fetchColumn();
$made['tpl'][] = $tplId;
$pubRev = (int)db()->query("SELECT COUNT(*) FROM policy_template_revisions WHERE template_id = {$tplId} AND status = 'published'")->fetchColumn();
$asg = (int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE template_id = {$tplId} AND scope_type = 'firewall' AND scope_id = {$fw} AND is_active = 1")->fetchColumn();
T::ok($pubRev === 1 && $asg === 1, 'the template is published and assigned to the firewall');
$r = $post($users['admin'], ['feeds' => ['rtest-a'], 'direction' => 'both']);
$asg = (int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE template_id = {$tplId} AND scope_type = 'firewall' AND scope_id = {$fw} AND is_active = 1")->fetchColumn();
T::ok($deps() === 2 && $asg === 1, 'planning again replaces the earlier assignment at that firewall');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'security.reputation.protect'")->fetchColumn(), 'planning is audited');
db()->exec("DELETE FROM policy_assignments WHERE template_id = {$tplId}");
db()->prepare("UPDATE security_feed_providers SET auth_type = 'header', credential_enc = NULL WHERE id = ?")->execute([$fUnclear]);
T::eq('key', security_rep_feed_state(security_feed_get($fUnclear))['state'], 'a feed needing an API key that has none is not selectable');
db()->prepare("UPDATE security_feed_providers SET auth_type = 'none' WHERE id = ?")->execute([$fUnclear]);
$r = call_endpoint('security_reputation.php', ['session' => $users['admin'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw_redistribution', 'id' => $fUnclear]]);
T::ok(security_feed_get($fUnclear)['redistribution_confirmed_at'] === null, 'an administrator can withdraw the permission to serve a feed');

// Terms that say "not allowed" are never overridden by the page's general confirmation.
db()->prepare("UPDATE security_feed_providers SET redistribution = 'not_allowed', enabled = 0, redistribution_confirmed_at = NULL WHERE id = ?")->execute([$fUnclear]);
T::eq('no', security_rep_feed_state(security_feed_get($fUnclear))['state'], 'a feed whose terms forbid serving it to firewalls cannot be selected');
$r = $post($users['admin'], ['feeds' => ['rtest-unclear'], 'terms_ack' => 1]);
T::ok(!(int)security_feed_get($fUnclear)['enabled'] && str_contains($r['body'], 'do not allow serving'), 'and posting it anyway is refused');
// Threat feeds page: Turn on / Turn off, and the per-feed licence confirmation.
$r = call_endpoint('security_feeds.php', ['session' => $users['technician'], 'post' => ['csrf' => $csrf, 'action' => 'confirm_redistribution', 'id' => $fUnclear, 'ack' => 1]]);
T::ok(security_feed_get($fUnclear)['redistribution_confirmed_at'] === null, 'technicians cannot confirm permission to serve a feed');
call_endpoint('security_feeds.php', ['session' => $users['admin'], 'post' => ['csrf' => $csrf, 'action' => 'confirm_redistribution', 'id' => $fUnclear, 'ack' => 1]]);
T::ok(security_feed_get($fUnclear)['redistribution_confirmed_at'] !== null && security_rep_feed_state(security_feed_get($fUnclear))['state'] === 'enable',
      'an administrator with a licence confirms it for that feed on the feeds page; it becomes selectable');
db()->prepare('UPDATE security_feed_providers SET license_acknowledged_at = NULL WHERE id = ?')->execute([$fUnclear]);
$r = call_endpoint('security_feeds.php', ['session' => $users['admin'], 'post' => ['csrf' => $csrf, 'action' => 'toggle', 'id' => $fUnclear, 'on' => 1, 'license_ack' => 1]]);
$f = security_feed_get($fUnclear);
T::ok((int)$f['enabled'] && $f['license_acknowledged_at'] !== null && str_contains($r['body'], 'is on'), 'Turn on enables the feed and records the terms confirmation');
$r = call_endpoint('security_feeds.php', ['session' => $users['admin'], 'post' => ['csrf' => $csrf, 'action' => 'toggle', 'id' => $fUnclear]]);
T::ok(!(int)security_feed_get($fUnclear)['enabled'] && str_contains($r['body'], 'is off'), 'Turn off disables it');
$r = call_endpoint('security_feeds.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok(str_contains($r['body'], 'Not for serving to firewalls') && str_contains($r['body'], '>Turn on<') && !str_contains($r['body'], 'redistribution: not allowed'), 'the feeds page states terms in plain words with a Turn on button');

T::group('Minimum confidence, protected destinations and services (3.112.0)');
// A scored feed: entries with confidence values, as AbuseIPDB provides.
db()->prepare('INSERT INTO security_feed_providers (slug, name, builtin, redistribution, list_kind, data_types, enabled, category, risk, source_url, last_success_at)
               VALUES ("rtest-scored", "rtest scored", 0, "own_terms", "block", "ipv4", 1, "reputation", "high", "https://feeds.example.org/s", NOW())')->execute();
$scoredId = (int)db()->lastInsertId();
$scored = security_feed_serialize(['60.0.0.1/32' => 95, '60.0.0.2/32' => 60, '60.0.0.3/32' => 20, '60.0.0.4/32' => null]);
db()->prepare('INSERT INTO security_feed_versions (provider_id, version, status, entry_count, sha256, data, fetched_at, activated_at)
               VALUES (?, 1, "active", 4, ?, ?, NOW(), NOW())')->execute([$scoredId, hash('sha256', $scored), gzcompress($scored)]);
$e0 = security_rep_compose($fw, ['feeds' => ['rtest-scored'], 'include_manual' => false]);
$e75 = security_rep_compose($fw, ['feeds' => ['rtest-scored'], 'include_manual' => false, 'min_confidence' => '75']);
T::eq(4, count($e0['entries']), 'no minimum: every entry');
T::ok(in_array('60.0.0.1/32', $e75['entries'], true) && in_array('60.0.0.4/32', $e75['entries'], true) && count($e75['entries']) === 2 && $e75['below_confidence'] === 2,
      'minimum 75: scored entries below it are dropped and counted; unscored entries are kept');
$xmlH = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$objs = function (array $over) use ($mkContent, $ctxFor, $xmlH) {
    $p = policy_plan($xmlH, $ctxFor($mkContent(array_merge(['direction' => 'inbound', 'lan_interfaces' => []], $over)), 'opnsense'));
    // The template's own objects; the management guard (3.134.0) is tested in policy_render_test.
    return [$p, array_values(array_filter($p['changes'] ?? [], fn($c) => in_array($c['kind'] ?? '', ['rule', 'alias'], true) && !str_starts_with((string)($c['key'] ?? ''), 'opnmgr_mgmt_guard')))];
};
[$p1, $c1] = $objs([]);
$in1 = array_values(array_filter($c1, fn($c) => ($c['kind'] ?? '') === 'rule'))[0]['object'] ?? [];
T::ok($p1['ok'] && ($in1['destination'] ?? '') === 'any' && ($in1['destination_port'] ?? 'x') === '' && ($in1['protocol'] ?? '') === 'any', 'nothing selected: the inbound rule covers everything, as before');
[$p2, $c2] = $objs(['protect_networks' => ['10.0.0.20'], 'ports' => ['443'], 'protocol' => 'tcp']);
$in2 = array_values(array_filter($c2, fn($c) => ($c['kind'] ?? '') === 'rule'))[0]['object'] ?? [];
T::ok($p2['ok'] && $in2['destination'] === '10.0.0.20' && $in2['destination_port'] === '443' && $in2['protocol'] === 'tcp', 'one destination and one port go straight into the rule');
[$p3, $c3] = $objs(['protect_networks' => ['10.0.0.20', '10.0.5.0/24'], 'ports' => ['443', '8000-8100']]);
$aliases = array_column(array_map(fn($c) => $c['object'], array_filter($c3, fn($c) => ($c['kind'] ?? '') === 'alias')), 'type', 'name');
$in3 = array_values(array_filter($c3, fn($c) => ($c['kind'] ?? '') === 'rule'))[0]['object'] ?? [];
T::ok($p3['ok'] && ($aliases['OPNMGR_REP_DST'] ?? '') === 'network' && ($aliases['OPNMGR_REP_PORTS'] ?? '') === 'port'
      && $in3['destination'] === 'OPNMGR_REP_DST' && $in3['destination_port'] === 'OPNMGR_REP_PORTS' && $in3['protocol'] === 'tcp/udp',
      'several destinations and ports become a network alias and a port alias');
T::eq(0, policy_plan($p3['xml'], $ctxFor($mkContent(['direction' => 'inbound', 'lan_interfaces' => [], 'protect_networks' => ['10.0.0.20', '10.0.5.0/24'], 'ports' => ['443', '8000-8100']]), 'opnsense'))['change_count'],
      're-planning converges');
[$pBad] = $objs(['protect_networks' => ['10.0.0.0/33'], 'ports' => ['70000']]);
T::ok(!$pBad['ok'] && $pBad['errors'], 'an invalid network or port stops the plan with the reason');

exit(T::summary());
