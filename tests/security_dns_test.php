<?php
/**
 * Security Center DNS filtering (3.106.0), against the disposable database and the sanitised configuration fixtures.
 *
 * Proves: the dns_blocklist component renders one Unbound blocklist policy (OPNsense/unboundplus/dnsbl/blocklist) with
 * the chosen OPNsense lists, the tokenised feed URL, the domains to block and allow, the client networks and the
 * answer mode; the OPNManager server's name is always allowed and cannot be blocked; re-planning converges; removing
 * the component removes the policy; unknown lists, unusable feeds and bad domains block the plan; Unbound being off
 * blocks it; OPNsense before 25.7 (single blocklist) and pfSense are refused with a reason; the stored plan never
 * contains the list token; the list endpoint serves the selected domain feeds minus allowed domains and the manager's
 * name; the security profile protection compiles to the component; the page plans a deployment in one step with
 * the template permission and is read-only without it; two-person approval treats DNS filtering as high impact.
 *
 *   DB_NAME=opnsense_fw_test php tests/security_dns_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/dns.php';
require_once TEST_ROOT . '/inc/security/protections.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tag = '__dnstest' . bin2hex(random_bytes(2));
$made = ['fw' => [], 'cust' => [], 'users' => []];
register_shutdown_function(function () use (&$made, $tag) {
    db()->exec("DELETE v FROM security_feed_versions v JOIN security_feed_providers p ON p.id = v.provider_id WHERE p.slug LIKE '{$tag}%'");
    db()->exec("DELETE FROM security_feed_providers WHERE slug LIKE '{$tag}%'");
    foreach (db()->query("SELECT id FROM policy_templates WHERE name LIKE '{$tag}%' OR name = 'Security Center: DNS filtering'")->fetchAll(PDO::FETCH_COLUMN) as $t) {
        db()->exec("DELETE t FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id WHERE d.template_id = {$t}");
        foreach (['policy_deployments', 'policy_assignments', 'policy_template_revisions', 'security_rep_fetches'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = {$t}"); }
        db()->exec("DELETE FROM policy_templates WHERE id = {$t}");
    }
    foreach ($made['fw'] as $f) { foreach (['policy_deployment_targets', 'audit_log', 'policy_firewall_state'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE firewall_id = {$f}"); } db()->exec("DELETE FROM firewalls WHERE id = {$f}"); }
    foreach ($made['cust'] as $c) { db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    foreach ($made['users'] as $u) { db()->exec("DELETE FROM users WHERE id = {$u}"); }
});

db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(["{$tag} Customer"]);
$cust = $made['cust'][] = (int)db()->lastInsertId();
db()->prepare("INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id) VALUES (?, '45.20.0.9', '45.20.0.9', ?, 'online', ?)")
    ->execute(["{$tag}-fw", bin2hex(random_bytes(8)), $cust]);
$fw = $made['fw'][] = (int)db()->lastInsertId();
$feed = function (string $slug, array $entries, array $over = []) use ($tag) {
    $d = array_merge(['builtin' => 0, 'redistribution' => 'own_terms', 'list_kind' => 'block', 'data_types' => 'domain', 'enabled' => 1], $over);
    db()->prepare('INSERT INTO security_feed_providers (slug, name, builtin, redistribution, list_kind, data_types, format, enabled, category, risk, source_url, last_success_at, stale_after_hours)
                   VALUES (?, ?, ?, ?, ?, ?, "domain_list", ?, "malware_url", "high", "https://feeds.invalid/d.txt", NOW(), 48)')
        ->execute(["{$tag}-{$slug}", "{$tag} {$slug}", $d['builtin'], $d['redistribution'], $d['list_kind'], $d['data_types'], $d['enabled']]);
    $id = (int)db()->lastInsertId();
    $text = security_feed_serialize(array_fill_keys($entries, null));
    db()->prepare('INSERT INTO security_feed_versions (provider_id, version, status, entry_count, sha256, data, fetched_at, activated_at) VALUES (?, 1, "active", ?, ?, ?, NOW(), NOW())')
        ->execute([$id, count($entries), hash('sha256', $text), gzcompress($text)]);
    db()->prepare('UPDATE security_feed_providers SET current_version_id = LAST_INSERT_ID() WHERE id = ?')->execute([$id]);
    return $id;
};
$mgrHost = strtolower((string)parse_url(opnmgr_server_url(), PHP_URL_HOST));
$feed('mal', ['evil.example.net', 'phish.example.org', 'good.partner.example.com', 'cdn.partner.example.com']);
$feed('unclear', ['x.example.net'], ['builtin' => 1, 'redistribution' => 'unclear']);
$feed('ips', ['45.0.0.0/24'], ['data_types' => 'ipv4']);

T::group('Rendering');
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$mk = function (array $over = []) use ($tag) {
    $v = policy_validate_content(['variables' => [], 'components' => [array_merge(['key' => 'dnsf', 'type' => 'dns_blocklist', 'lists' => ['hgz012', 'nac'],
        'feeds' => ["{$tag}-mal"], 'block_domains' => ['bad.example.net'], 'allow_domains' => ['partner.example.com'], 'source_nets' => ['192.168.10.0/24'],
        'nxdomain' => true, 'description' => 'Test DNS filtering'], $over)]]);
    if (!$v['ok']) { throw new RuntimeException(implode('; ', $v['errors'])); }
    return $v['content'];
};
$ctx = fn(array $content, string $family = 'opnsense') => ['template_id' => 9201, 'firewall_id' => $fw, 'revision_id' => 1, 'content_hash' => hash('sha256', policy_canonical_json($content)),
    'content' => $content, 'family' => $family, 'manager_ips' => ['10.50.0.5'], 'exceptions' => [], 'mappings' => [], 'tracked' => [], 'values' => []];
$bl = function (string $xml): ?DOMElement {
    $doc = new DOMDocument(); $doc->loadXML($xml);
    $n = (new DOMXPath($doc))->query('//OPNsense/unboundplus/dnsbl/blocklist[contains(description, "Test DNS filtering")]');
    $e = $n->length === 1 ? $n->item(0) : null;
    return $e instanceof DOMElement ? $e : null;
};
$txt = fn(?DOMElement $n, string $f) => $n ? trim((string)($n->getElementsByTagName($f)->item(0)->textContent ?? '')) : '';
foreach (['opnsense-26.7-home-sanitized.xml', 'opnsense-26.7-edge-sanitized.xml'] as $file) {
    $xml = file_get_contents("{$FIX}/{$file}");
    $p = policy_plan($xml, $ctx($mk()));
    T::ok($p['ok'] && !$p['blockers'], "[{$file}] plan succeeds" . ($p['errors'] || $p['blockers'] ? ': ' . implode('; ', array_merge($p['errors'], $p['blockers'])) : ''));
    if (!$p['ok']) { continue; }
    $n = $bl($p['xml']);
    T::ok($n !== null && $n->getAttribute('uuid') !== '', "[{$file}] one blocklist policy with a uuid");
    T::eq('1', $txt($n, 'enabled'), "[{$file}] enabled");
    T::eq('hgz012,nac', $txt($n, 'type'), "[{$file}] the chosen OPNsense lists");
    T::ok(str_contains($txt($n, 'lists'), '/api/security_rep_list.php?f=' . $fw . '&k=9201.dnsf&t=' . security_rep_token($fw, 9201, 'dnsf')), "[{$file}] the feed list is the firewall's tokenised URL");
    T::eq('bad.example.net', $txt($n, 'blocklists'), "[{$file}] blocked domains");
    T::ok(str_contains($txt($n, 'allowlists'), 'partner.example.com') && ($mgrHost === '' || str_contains($txt($n, 'allowlists'), $mgrHost)), "[{$file}] allowed domains include the OPNManager server's name");
    T::eq('192.168.10.0/24', $txt($n, 'source_nets'), "[{$file}] client networks");
    T::eq('1', $txt($n, 'nxdomain'), "[{$file}] answers no such domain");
    T::ok(in_array('dnsresolver', $p['sync_items'], true), "[{$file}] HA sync item is the DNS resolver");
    $doc = new DOMDocument(); $doc->loadXML($p['xml']);
    $job = (new DOMXPath($doc))->query('//OPNsense/cron/jobs/job[command="unbound dnsbl"]');
    T::ok($job->length === 1 && $job->item(0) instanceof DOMElement && str_contains($job->item(0)->textContent, 'Refresh DNS blocklists') && $job->item(0)->getElementsByTagName('enabled')->item(0)->textContent === '1',
          "[{$file}] a daily cron job refreshes the blocklists");
    T::eq(['unbound_dnsbl'], policy_post_actions_for_plan($p), "[{$file}] the apply runs Unbound's blocklist update after installing");
    T::ok((bool)array_filter($p['warnings'], fn($w) => str_contains($w, 'Force DNS through the firewall')), "[{$file}] the plan says clients must use the firewall for DNS");
    $pub = json_encode(policy_plan_public($p));
    T::ok(!str_contains($pub, security_rep_token($fw, 9201, 'dnsf')), "[{$file}] the stored plan never contains the list token");
    T::eq(0, policy_plan($p['xml'], $ctx($mk()))['change_count'], "[{$file}] re-planning converges");
    $p2 = policy_plan($p['xml'], $ctx($mk(['lists' => ['hgz013']])));
    T::ok($p2['ok'] && $txt($bl($p2['xml']), 'type') === 'hgz013' && $p2['change_count'] === 1, "[{$file}] a changed list updates the same policy");
    $other = policy_validate_content(['variables' => [], 'components' => [['key' => 'dns', 'type' => 'dns_servers', 'servers' => ['9.9.9.9']]]])['content'];
    $p3 = policy_plan($p['xml'], $ctx($other));
    T::ok($p3['ok'] && $bl($p3['xml']) === null && (bool)array_filter($p3['changes'], fn($c) => $c['op'] === 'delete' && $c['kind'] === 'dnsbl')
          && (bool)array_filter($p3['changes'], fn($c) => $c['op'] === 'delete' && $c['kind'] === 'cron'), "[{$file}] removing the component removes the policy and its refresh job");
    T::eq(['unbound_dnsbl'], policy_post_actions_for_plan($p3), "[{$file}] ... and the apply reloads the blocklists so none stays loaded");
}
$p = policy_plan($home, $ctx($mk(['lists' => ['nosuch']])));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), "'nosuch' is not a DNS blocklist"), 'an unknown list blocks the plan');
$p = policy_plan($home, $ctx($mk(['feeds' => ["{$tag}-unclear"]])));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'terms do not clearly allow'), 'a built-in feed that may not be re-served blocks the plan');
$p = policy_plan($home, $ctx($mk(['feeds' => ["{$tag}-ips"]])));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'no domain data'), 'an IP feed cannot be a DNS blocklist');
$p = policy_plan($home, $ctx($mk(['block_domains' => ['localhost']])));
T::ok(!$p['ok'], 'a special-use domain cannot be blocked');
if ($mgrHost !== '' && str_contains($mgrHost, '.')) {
    $parent = implode('.', array_slice(explode('.', $mgrHost), -2));
    $p = policy_plan($home, $ctx($mk(['block_domains' => [$parent]])));
    T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'would block the OPNManager server'), 'blocking the manager\'s domain is refused');
}
$p = policy_plan($home, $ctx($mk(['lists' => [], 'feeds' => [], 'block_domains' => []])));
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'at least one'), 'an empty policy is refused');
$off = preg_replace('#(<unboundplus[^>]*>\s*<general>\s*<enabled>)1(</enabled>)#', '${1}0${2}', $home, 1, $cnt);
T::eq(1, $cnt, 'fixture edit: Unbound turned off');
$p = policy_plan($off, $ctx($mk()));
T::ok((bool)array_filter($p['blockers'], fn($b) => str_contains($b, 'Unbound DNS is not enabled')), 'Unbound off: the plan is blocked with the reason');
$legacy = str_replace('<dnsbl/>', '<dnsbl><enabled>0</enabled><type/><lists/></dnsbl>', $home);
$p = policy_plan($legacy, $ctx($mk()));
T::ok((bool)array_filter($p['blockers'], fn($b) => str_contains($b, 'before 25.7')), 'OPNsense before 25.7 (one blocklist) is refused with the reason');
$pf = file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml");
$p = policy_plan($pf, $ctx($mk(), 'pfsense'));
T::ok((bool)array_filter($p['blockers'], fn($b) => str_contains($b, 'pfBlockerNG')), 'pfSense is refused with the reason');

T::group('Apply script');
require_once TEST_ROOT . '/inc/platform/adapters.php';
$opnA = platform_adapter(['platform_family' => 'opnsense']);
$pfA = platform_adapter(['platform_family' => 'pfsense']);
$args = ['target_id' => 1, 'firewall_id' => $fw, 'token' => str_repeat('a', 64), 'base_sha' => str_repeat('b', 64), 'artifact_sha' => str_repeat('c', 64), 'window' => 300];
$withDns = policy_build_apply_script($opnA, $args + ['post_actions' => ['unbound_dnsbl']]);
$without = policy_build_apply_script($opnA, $args);
T::ok(substr_count($withDns, "daemon -f /bin/sh -c \"/usr/local/sbin/configctl template reload") === 2, 'with DNS filtering the apply and the recovery both run the blocklist update, detached (3.137.0)');
T::ok(!str_contains($without, 'configctl unbound dnsbl'), 'other plans do not');
T::ok(!str_contains(policy_build_apply_script($opnA, $args + ['post_actions' => ['rm -rf /']]), 'rm -rf'), 'only allowlisted follow-up actions are accepted');
T::ok(!str_contains(policy_build_apply_script($pfA, $args + ['post_actions' => ['unbound_dnsbl']]), 'configctl'), 'and only on the platform that has them');

T::group('Domain list served to the firewall');
$comp = $mk()['components'][0];
$c = security_dns_compose($fw, $comp);
T::ok(in_array('evil.example.net', $c['entries'], true) && in_array('phish.example.org', $c['entries'], true), 'feed domains are served');
T::ok(!in_array('good.partner.example.com', $c['entries'], true) && !in_array('cdn.partner.example.com', $c['entries'], true), 'allowed domains (and their subdomains) are removed');
$c = security_dns_compose($fw, ['feeds' => ["{$tag}-unclear", "{$tag}-ips"]]);
T::ok(!$c['entries'] && count($c['excluded_feeds']) === 2, 'feeds that may not be served, or have no domains, are excluded with reasons');
if ($mgrHost !== '') {
    $mfeed = $feed('mgr', [$mgrHost, 'ok.example.net']);
    $c = security_dns_compose($fw, ['feeds' => ["{$tag}-mgr"]]);
    T::ok(!in_array($mgrHost, $c['entries'], true) && in_array('ok.example.net', $c['entries'], true), "the OPNManager server's name is never served as blocked");
}
// Through the endpoint, once deployed.
$t = policy_template_create("{$tag} tpl", 'test', $mk());
$rid = (int)$t['revision_id'];
policy_revision_publish($rid);
db()->prepare("INSERT INTO policy_deployments (template_id, revision_id, status, created_by, created_at) VALUES (?, ?, 'completed', 'test', NOW())")->execute([$t['id'], $rid]);
$dep = (int)db()->lastInsertId();
db()->prepare("INSERT INTO policy_deployment_targets (deployment_id, firewall_id, order_index, status) VALUES (?, ?, 0, 'succeeded')")->execute([$dep, $fw]);
$q = ['f' => (string)$fw, 'k' => $t['id'] . '.dnsf', 't' => security_rep_token($fw, (int)$t['id'], 'dnsf')];
$r = call_endpoint('api/security_rep_list.php', ['method' => 'GET', 'get' => $q]);
T::ok($r['status'] === 200 && str_contains($r['body'], "evil.example.net\n") && !str_contains($r['body'], 'partner.example.com'), 'the endpoint serves the domain list');
T::ok((int)db()->query("SELECT COUNT(*) FROM security_rep_fetches WHERE firewall_id = {$fw} AND template_id = {$t['id']}")->fetchColumn() === 1, 'the fetch is recorded');
$r = call_endpoint('api/security_rep_list.php', ['method' => 'GET', 'get' => ['t' => str_repeat('0', 64)] + $q]);
T::eq(404, $r['status'], 'a wrong token is 404');

T::group('Security profile protection');
$settings = security_profile_normalize(['dns_filtering' => ['mode' => 'enforce', 'options' => ['size' => 'mini']]]);
$comp = security_profile_compile($settings);
$dc = array_values(array_filter($comp['content']['components'] ?? [], fn($c) => $c['type'] === 'dns_blocklist'));
T::ok($comp['ok'] && count($dc) === 1 && $dc[0]['lists'] === ['hgz013'], 'the profile protection compiles to one DNS blocklist with the chosen size (mini: hgz013)');
T::ok(policy_validate_content($comp['content'])['ok'], '... and the content validates');
$bp = security_builtin_profiles();
T::ok($bp['enhanced']['settings']['dns_filtering']['mode'] === 'enforce' && $bp['standard']['settings']['dns_filtering']['mode'] === 'off', 'Enhanced and Strict include DNS filtering; Standard does not');

T::group('Page and permissions');
foreach (['admin' => 'admin', 'ro' => 'readonly'] as $k => $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "enc:v1:test-fixture-enrolled")')->execute(["{$tag}_{$k}", $role]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    $U[$k] = ['user_id' => $id, 'username' => "{$tag}_{$k}", 'role' => $role, 'session_version' => 0, 'twofa_verified' => true, 'login_time' => time(),
              'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
}
$r = call_endpoint('security_dns.php', ['method' => 'GET', 'session' => $U['ro']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Threat Intelligence Feeds - Medium') && preg_match('/<fieldset\s+disabled/', $r['body']), 'read-only users see the page with the form disabled');
$post = ['csrf' => str_repeat('d', 64), 'action' => 'protect', 'lists' => ['hgz012'], 'firewall_ids' => [$fw], 'block_domains' => "bad.example.net\nworse.example.net"];
$r = call_endpoint('security_dns.php', ['session' => $U['ro'], 'post' => $post]);
T::ok((int)db()->query("SELECT COUNT(*) FROM policy_templates WHERE name = 'Security Center: DNS filtering'")->fetchColumn() === 0 && !str_contains((string)$r['body'], 'policy_deploy.php'), 'read-only users cannot plan');
$r = call_endpoint('security_dns.php', ['session' => $U['admin'], 'post' => ['firewall_ids' => []] + $post]);
T::ok(str_contains($r['body'], 'Choose the firewalls'), 'no firewall chosen: refused with a message');
$r = call_endpoint('security_dns.php', ['session' => $U['admin'], 'post' => $post]);
$depId = (int)db()->query("SELECT d.id FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE t.name = 'Security Center: DNS filtering' ORDER BY d.id DESC LIMIT 1")->fetchColumn();
T::ok($r['status'] === 302 && $depId > 0, 'Plan protection saves, publishes, assigns and redirects to the plan');
$tc = json_decode((string)db()->query("SELECT r.content FROM policy_template_revisions r JOIN policy_templates t ON t.id = r.template_id WHERE t.name = 'Security Center: DNS filtering' AND r.status = 'published'")->fetchColumn(), true);
T::eq(['bad.example.net', 'worse.example.net'], $tc['components'][0]['block_domains'] ?? null, 'the blocked domains from the form are in the published template');
T::ok((int)db()->query("SELECT COUNT(*) FROM policy_assignments a JOIN policy_templates t ON t.id = a.template_id WHERE t.name = 'Security Center: DNS filtering' AND a.scope_type = 'firewall' AND a.scope_id = {$fw} AND a.is_active = 1")->fetchColumn() === 1, 'assigned to the firewall');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'security.dns.protect' AND object_id = '{$depId}'")->fetchColumn() === 1, 'audited');
T::eq('DNS filtering', policy_deployment_impact(['components' => [['type' => 'dns_blocklist']]], 1), 'two-person approval counts DNS filtering as high impact');
$r = call_endpoint('security_tools.php', ['method' => 'GET', 'session' => $U['ro']]);
T::ok(str_contains($r['body'], '/security_dns.php'), 'More security tools links DNS filtering');

exit(T::summary());
