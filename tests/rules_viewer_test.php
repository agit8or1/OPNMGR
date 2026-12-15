<?php
/**
 * Read-only firewall rule viewer (roadmap: policy.rules_ui).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/rules_viewer_test.php
 *
 * Before this there was no rules page: rules were visible only through config
 * search and the AI rule digest. rules.php shows filter rules (OPNsense MVC and
 * legacy, pfSense), port forwards, outbound and 1:1 NAT from the newest stored
 * backup, with aliases and interface names resolved. This suite pins
 *
 *   - parsing of the three synthetic fixtures under tests/fixtures/rules/;
 *   - ordering (MVC by <sequence>, legacy in document order, floating first);
 *   - alias resolution, nested aliases included;
 *   - disabled rules, negation, and OPNsense's <not>0</not> placeholders;
 *   - escaping of firewall-supplied text in the page and in the CSV;
 *   - access: config.search plus the firewall's customer scope, via call_endpoint.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

$tmp = sys_get_temp_dir() . '/opnmgr-rules-viewer-' . getmypid();
mkdir($tmp, 0700, true);
// backup_storage_root() caches the setting on first use, so set it first.
$prevSetting = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_storage_path'")->fetchColumn();
db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")->execute([$tmp . '/store']);

require_once TEST_ROOT . '/inc/backup_storage.php';
require_once TEST_ROOT . '/inc/rules_viewer.php';

$fx = fn(string $name) => (string)file_get_contents(TEST_ROOT . '/tests/fixtures/rules/' . $name);
$find = function (array $rows, string $descr): ?array {
    foreach ($rows as $r) {
        if (($r['description'] ?? '') === $descr) {
            return $r;
        }
    }
    return null;
};

// ---------------------------------------------------------------------------------------------------
T::group('OPNsense: rules in the MVC section, legacy <filter/> empty');
$v = rules_viewer_build($fx('opnsense-mvc.xml'));
T::ok($v['ok'] && $v['platform'] === 'opnsense', 'the MVC fixture parses as OPNsense');
T::eq(6, count($v['filter']), 'all six MVC rules are read although <filter/> is empty');
T::eq([RULES_VIEWER_FLOATING, 'wan', 'lan', 'opt1'], array_keys($v['groups']), 'groups: floating first, then interfaces in configuration order');
T::eq(['Old block (disabled)', 'Allow trusted to web', 'GUI'], array_column($v['groups']['wan']['rules'], 'description'),
    'WAN rules follow <sequence> (100, 300, 400), not document order');
T::eq([2, 4, 5], array_column($v['groups']['wan']['rules'], 'position'), 'positions are the evaluation order within the MVC section');
$float = $v['groups'][RULES_VIEWER_FLOATING]['rules'][0];
T::ok($float['description'] === 'Floating ICMP' && !$float['quick'] && $float['interfaces'] === ['wan', 'lan'],
    'a multi-interface MVC rule is floating, keeps quick=0 and both interfaces');
$old = $find($v['filter'], 'Old block (disabled)');
T::ok($old !== null && $old['enabled'] === false, 'an <enabled>0</enabled> rule is disabled');
$web = $find($v['filter'], 'Allow trusted to web');
T::ok($web['source']['nets'][0]['alias'] && $web['source']['nets'][0]['raw'] === 'Trusted', 'source alias Trusted is recognised');
T::ok($web['destination']['ports'][0]['alias'] && $web['destination']['ports'][0]['raw'] === 'WebPorts', 'a port alias is recognised');
T::eq(['198.51.100.0/24', '192.0.2.10', '192.0.2.11'], rules_viewer_alias_members('Trusted', $v['aliases']),
    'a nested alias (Trusted contains WebServers) resolves to its addresses');
T::eq(['80', '443'], $v['aliases']['WebPorts']['content'], 'port alias contents are kept in order');
T::ok($v['aliases']['Blocklist']['enabled'] === false && $v['aliases']['Blocklist']['content'] === ['https://lists.example.invalid/drop.txt'],
    'a disabled URL table alias keeps its URL (MVC stores it as content) and state');
$gui = $find($v['filter'], 'GUI');
T::eq('This firewall', $gui['destination']['nets'][0]['label'], '(self) is shown as This firewall');
$lan = $find($v['filter'], '<script>alert(1)</script> LAN out');
T::eq('Office LAN net', $lan['source']['text'], 'an interface network uses the interface description');
$guest = $find($v['filter'], '=HYPERLINK("http://x.invalid")');
T::ok($guest['destination']['not'] && $guest['destination']['text'] === '! Office LAN address', 'a negated interface address (lanip) is resolved and marked');
T::eq('WAN_DHCP', $guest['gateway'], 'policy-routing gateway is kept');
T::eq(['App server HTTPS', 'Old web forward'], array_column($v['nat']['port_forwards'], 'description'), 'port forwards follow <sequence>');
$pf = $v['nat']['port_forwards'][0];
T::ok($pf['enabled'] && !$pf['source']['not'] && $pf['source']['text'] === 'any', '<network/> and <not>0</not> placeholders mean any, not negated');
T::ok($pf['destination']['text'] === 'WAN address' && $pf['destination']['port_text'] === '8443' && $pf['target']['text'] === '192.168.10.20'
    && $pf['target']['port_text'] === '443', 'port forward: WAN address:8443 to 192.168.10.20:443');
T::ok($v['nat']['port_forwards'][1]['enabled'] === false && $v['nat']['port_forwards'][1]['target']['nets'][0]['alias'],
    'a disabled port forward to an alias target');
T::eq('hybrid', $v['nat']['outbound']['mode'], 'outbound NAT mode');
$sn = $v['nat']['outbound']['rules'][0] ?? [];
T::ok(($sn['section'] ?? '') === 'mvc' && $sn['source']['text'] === 'Office LAN net' && $sn['target']['text'] === 'WAN address',
    'MVC outbound (snatrules) rule is read');
T::ok(count($v['nat']['one_to_one']) === 1 && $v['nat']['one_to_one'][0]['external'] === '203.0.113.50', 'MVC 1:1 rule is read');
T::ok((bool)array_filter($v['warnings'], fn($w) => str_contains($w, '<npt>')), 'an unread rule section (NPTv6) is reported, not silently skipped');

// ---------------------------------------------------------------------------------------------------
T::group('OPNsense: legacy <filter> rules');
$l = rules_viewer_build($fx('opnsense-legacy.xml'));
T::ok($l['ok'] && count($l['filter']) === 4, 'four legacy rules are read when the MVC section is empty');
T::eq([RULES_VIEWER_FLOATING, 'Internal', 'wan'], array_keys($l['groups']), 'floating, then the interface group, then interfaces');
T::eq('Internal (group)', $l['groups']['Internal']['label'], 'an interface group is labelled');
T::eq(['SSH from admins', 'Disabled catch-all'], array_column($l['groups']['wan']['rules'], 'description'), 'legacy rules keep document order');
T::ok($find($l['filter'], 'Disabled catch-all')['enabled'] === false, '<disabled>1</disabled> is disabled');
T::eq('Internet address', $find($l['filter'], 'SSH from admins')['destination']['text'], 'wanip resolves to the WAN description');
T::eq(['192.0.2.40', '192.0.2.41'], $l['aliases']['MgmtHosts']['content'], 'legacy alias contents');
T::eq('out', $l['groups'][RULES_VIEWER_FLOATING]['rules'][0]['direction'], 'floating rule direction');
T::eq('advanced', $l['nat']['outbound']['mode'], 'manual outbound mode');
T::ok(count($l['nat']['outbound']['rules']) === 2 && $l['nat']['outbound']['rules'][1]['nonat'] && !$l['nat']['outbound']['rules'][1]['enabled'],
    'legacy outbound rules: a disabled no-NAT rule');
T::eq('interface address', $l['nat']['outbound']['rules'][0]['target']['text'], 'an empty outbound target is the interface address');
T::ok($l['nat']['one_to_one'][0]['internal']['text'] === '172.16.5.77', 'legacy 1:1');
T::eq([], $l['warnings'], 'no warnings for empty MVC sections');

// ---------------------------------------------------------------------------------------------------
T::group('pfSense: legacy format');
$p = rules_viewer_build($fx('pfsense.xml'));
T::ok($p['ok'] && $p['platform'] === 'pfsense', 'the pfSense fixture parses as pfSense');
T::eq([RULES_VIEWER_FLOATING, 'lan'], array_keys($p['groups']), 'a <floating>yes</floating> rule on one interface is still floating');
T::ok($find($p['filter'], 'Default allow LAN (disabled)')['enabled'] === false, 'an empty <disabled></disabled> disables a rule');
T::eq(['192.0.2.53', '192.0.2.54'], rules_viewer_alias_members('DnsServers', $p['aliases']), 'space-separated pfSense alias');
$mail = $p['nat']['port_forwards'][0];
T::ok($mail['source']['not'] && $mail['source']['text'] === '! 203.0.113.0/24', 'pfSense <not></not> negates');
T::ok($mail['destination']['ports'][0]['alias'] && $mail['destination']['port_text'] === 'MailPorts', 'port alias on a port forward');
T::ok($p['nat']['one_to_one'][0]['enabled'] === false, 'pfSense <disabled/> 1:1');
T::eq('automatic', $p['nat']['outbound']['mode'], 'automatic outbound mode, no manual rules');

// ---------------------------------------------------------------------------------------------------
T::group('Sanitized real OPNsense 26.7 configurations (tests/fixtures/configs)');
$edge = rules_viewer_build((string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-edge-sanitized.xml'));
T::ok($edge['ok'] && count($edge['filter']) === 67 && !array_filter($edge['filter'], fn($r) => $r['section'] !== 'mvc'),
    'edge: all 67 MVC rules are read (its <filter/> is empty)');
T::eq(67, array_sum(array_map(fn($g) => count($g['rules']), $edge['groups'])), 'edge: every rule lands in exactly one group');
$home = rules_viewer_build((string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml'));
T::ok($home['ok'] && count($home['filter']) === 10 && count($home['nat']['port_forwards']) === 1, 'home: 10 legacy rules and one port forward');
T::ok(!$home['nat']['port_forwards'][0]['source']['not'] && $home['nat']['port_forwards'][0]['destination']['port_text'] === '32400',
    'home: the migrated port forward with <not>0</not> is not shown as negated (platform_legacy_endpoint read isset() as negation)');

// ---------------------------------------------------------------------------------------------------
T::group('Filtering, CSV and bad input');
$f = rules_viewer_filter_view($v, 'lan', '');
T::eq([RULES_VIEWER_FLOATING, 'lan'], array_keys($f['groups']), 'the LAN filter keeps LAN rules and floating rules that include LAN');
T::eq(0, count($f['nat']['port_forwards']), 'the LAN filter drops WAN port forwards');
$s = rules_viewer_filter_view($v, '', '192.0.2.11');
T::eq(['Allow trusted to web'], array_column($s['filter'], 'description'), 'text search matches an address inside an alias (nested)');
T::eq(['Old web forward'], array_column($s['nat']['port_forwards'], 'description'), 'and a port forward whose target alias holds it');
$s = rules_viewer_filter_view($v, '', 'gui');
T::eq(['GUI'], array_column($s['filter'], 'description'), 'text search is case-insensitive on descriptions');
$csv = rules_viewer_csv($v);
T::ok(str_starts_with($csv, 'kind,interface,section,position,enabled,action'), 'CSV has a header row');
T::ok(str_contains($csv, "\"'=HYPERLINK(\"\"http://x.invalid\"\")\"") && !preg_match('/,=HYPERLINK/', $csv), 'CSV neutralises formula injection');
T::eq(1 + 6 + 2 + 1 + 1, count(array_filter(explode("\n", trim($csv)))), 'CSV: header + 6 filter + 2 forwards + 1 outbound + 1 one-to-one');
T::ok(!rules_viewer_build('<opnsense><filter>')['ok'], 'malformed XML is refused');
T::ok(!rules_viewer_build('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]><opnsense/>')['ok'], 'a DTD is refused');
T::ok(!rules_viewer_build('<router/>')['ok'], 'an unknown root is refused');

// ---------------------------------------------------------------------------------------------------
T::group('Page: access and scope');
$made = ['users' => [], 'customers' => [], 'firewalls' => []];
register_shutdown_function(function () use (&$made, $tmp, $prevSetting) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['config_baselines', 'config_drift', 'backups', 'audit_log'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    if ($prevSetting === false) {
        db()->exec("DELETE FROM settings WHERE `name` = 'backup_storage_path'");
    } else {
        db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'backup_storage_path'")->execute([$prevSetting]);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});
$csrf = str_repeat('c', 64);
$user = function (string $role) use (&$made, $csrf): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__rv_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
};
$customer = function (string $name) use (&$made): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
};
$firewall = function (string $host, int $customer, string $family) use (&$made): int {
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family) VALUES (?, "198.51.100.70", ?, "online", ?, ?)')
        ->execute([$host, md5($host . random_bytes(4)), $customer, $family]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
};
$store = function (int $fwId, string $xml) use ($tmp): int {
    $f = tempnam($tmp, 'cfg');
    file_put_contents($f, $xml);
    return (int)store_firewall_backup($fwId, $f, 'config.xml')['backup_id'];
};

$cA = $customer('__rv_customer_a__');
$cB = $customer('__rv_customer_b__');
$fwA = $firewall('__rv_fw_a__', $cA, 'opnsense');
$fwB = $firewall('__rv_fw_b__', $cB, 'pfsense');
$fwEmpty = $firewall('__rv_fw_empty__', $cA, 'opnsense');
$bA = $store($fwA, $fx('opnsense-mvc.xml'));
$store($fwB, $fx('pfsense.xml'));
T::ok($bA > 0, 'backups stored for the test firewalls');

$admin = $user('admin');
$ro = $user('readonly');
$tech = $user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$tech['user_id'], $cA]);
$get = fn(array $sess, array $q) => call_endpoint('rules.php', ['method' => 'GET', 'session' => $sess, 'get' => $q]);

$r = $get($admin, ['id' => $fwA]);
$body = $r['body'];
T::ok($r['status'] === 200 && str_contains($body, 'Firewall rules') && str_contains($body, 'Allow trusted to web'), 'an administrator sees the rules page');
T::ok(str_contains($body, 'page-header') && str_contains($body, 'app-sidebar'), 'the page draws the shell and a page header');
T::ok(str_contains($body, 'backup #' . $bA) && str_contains($body, 'not the live state'), 'the page names the backup and says it is not live state');
T::ok(!str_contains($body, '<script>alert(1)</script>') && str_contains($body, '&lt;script&gt;alert(1)&lt;/script&gt;'), 'a rule description is escaped');
T::ok(!str_contains($body, '<b>WiFi</b>') && str_contains($body, 'Guest &lt;b&gt;WiFi&lt;/b&gt;'), 'an interface description is escaped');
T::ok(!str_contains($body, '<img src=x') && str_contains($body, '&lt;img src=x onerror=alert(2)&gt;'), 'an alias description is escaped');
T::ok(str_contains($body, 'class="rv-alias"') && str_contains($body, '198.51.100.0/24, 192.0.2.10, 192.0.2.11'), 'an alias expands, nested members on hover');
T::ok(str_contains($body, 'rv-disabled'), 'disabled rules are marked for greying');
T::ok(str_contains($body, 'Office LAN net') && str_contains($body, 'This firewall'), 'interface networks and (self) are named');
T::ok(str_contains($body, 'App server HTTPS') && str_contains($body, 'Outbound office') && str_contains($body, 'Mail host'), 'port forward, outbound and 1:1 NAT are shown');
T::ok(str_contains($body, '&lt;npt&gt;'), 'the unread-section warning is shown (escaped)');
T::ok(!preg_match('/\sstyle=["\']|<style/i', (string)file_get_contents(TEST_ROOT . '/rules.php')), 'rules.php has no inline styles or style blocks');

$r = $get($admin, ['id' => $fwA, 'iface' => 'lan']);
T::ok(str_contains($r['body'], 'LAN out') && !str_contains($r['body'], 'Allow trusted to web') && str_contains($r['body'], 'Floating ICMP'),
    'the interface filter narrows the page (LAN plus floating rules that include it)');
$r = $get($admin, ['id' => $fwA, 'q' => '192.0.2.11']);
T::ok(str_contains($r['body'], 'Allow trusted to web') && !str_contains($r['body'], '>GUI<'), 'text search narrows the page');

$r = $get($admin, ['id' => $fwA, 'export' => 'csv', 'iface' => 'wan']);
T::ok(str_starts_with($r['body'], 'kind,interface,section') && str_contains($r['body'], 'Allow trusted to web') && !str_contains($r['body'], 'LAN out'),
    'CSV export honours the interface filter');
$s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'config.rules_export' AND firewall_id = ?");
$s->execute([$fwA]);
T::ok((int)$s->fetchColumn() === 1, 'a CSV export is audited');

$r = $get($admin, ['id' => $fwB]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'pfSense') && str_contains($r['body'], 'Floating: never telnet') && str_contains($r['body'], 'Mail in'),
    'a pfSense firewall renders from its legacy configuration');

$r = $get($ro, ['id' => $fwA]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Allow trusted to web'), 'a readonly user may view (as in configuration search)');

$r = $get($tech, ['id' => $fwA]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Allow trusted to web'), "a technician scoped to customer A sees A's firewall");
$r = $get($tech, ['id' => $fwB]);
T::ok($r['status'] === 404 && !str_contains($r['body'], 'Mail in'), "and gets 404 for customer B's firewall");
$r = $get($tech, ['id' => $fwB, 'export' => 'csv']);
T::ok($r['status'] === 404 && !str_contains($r['body'], 'Mail in'), 'the CSV export is scoped the same way');
$s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.scope_denied' AND user_id = ?");
$s->execute([$tech['user_id']]);
T::ok((int)$s->fetchColumn() >= 1, 'the scope denial is audited');

$r = $get($admin, ['id' => $fwEmpty]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'No configuration backup with a readable file') && !str_contains($r['body'], 'Export CSV'),
    'a firewall without a backup says so and offers no export');
$r = $get($admin, ['id' => 999999999]);
T::eq(404, $r['status'], 'an unknown firewall is 404');
$r = call_endpoint('rules.php', ['method' => 'GET', 'get' => ['id' => $fwA]]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'Allow trusted to web'), 'a signed-out request sees no rules');

$details = (string)file_get_contents(TEST_ROOT . '/firewall_details.php');
T::ok(str_contains($details, 'href="/rules.php?id=<?php echo (int)$firewall[\'id\']; ?>"') && str_contains($details, "can('config.search')"),
    'firewall details has a Rules tab linking to the viewer, behind the same capability');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $ro, 'get' => ['id' => $fwA]]);
T::ok(str_contains($d['body'], '/rules.php?id=' . $fwA), 'the Rules tab renders on firewall details');

exit(T::summary());
