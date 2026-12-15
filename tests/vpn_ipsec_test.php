<?php
/**
 * VPN Manager: IPsec site-to-site links (3.102.0), against the disposable database and the sanitized OPNsense 26.7
 * fixtures. No firewall is contacted.
 *
 * Proves: validation; a link between two managed firewalls is one all-or-nothing deployment whose link check waits for
 * the connection to be reported up on both; each side's plan writes a Swanctl connection, local and remote PSK
 * authentication with mirrored identities, one child with mirrored traffic selectors, the shared key, IPsec enabled,
 * aliases and an enc0 rule; planning is idempotent; the key never reaches a stored plan; a link to an outside device
 * deploys to one firewall and hands over its settings once; collisions block (same peer, overlapping networks, legacy
 * tunnel, automatic IPsec rules off, missing section); removal deletes exactly what was created; pfSense is refused;
 * pages and permissions.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_ipsec_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/ipsec.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'vpn-ipsec-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-ipsec-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (db()->query("SELECT template_id FROM vpn_ipsec_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$t); }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$t);
        }
        db()->exec("DELETE FROM vpn_ipsec_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})");
        foreach (['firewall_vpn_tunnels', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})");
        }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function ip_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function ip_fw(string $xml, string $wan, string $family = 'opnsense'): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'ip-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
function ip_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function ip_x(string $xml): DOMXPath { $d = new DOMDocument(); $d->loadXML($xml); return new DOMXPath($d); }

ip_setting('policy_manager_source_ips', '10.50.0.5');
ip_setting('policy_max_backup_age_minutes', '60');
ip_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$homeB = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>)#s', '${1}10.40.0.1${2}', $home, 1);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$ok = ['name' => 'HQ-Branch', 'proposal' => 'modern', 'a_endpoint' => '81.2.69.10', 'a_networks' => '10.0.0.0/24', 'b_endpoint' => 'branch.example.net', 'b_networks' => '10.40.0.0/24'];
T::ok(vpn_ipsec_validate($ok, 'managed')['ok'], 'valid settings pass');
T::ok(!vpn_ipsec_validate(['b_networks' => '10.0.0.0/25'] + $ok, 'managed')['ok'], 'overlapping site networks are refused');
T::ok(!vpn_ipsec_validate(['b_networks' => '0.0.0.0/0'] + $ok, 'managed')['ok'] && !vpn_ipsec_validate(['b_networks' => '2001:db8::/48'] + $ok, 'managed')['ok'],
    'a default route and IPv6 networks are refused');
T::ok(!vpn_ipsec_validate($ok, 'external')['ok'] && vpn_ipsec_validate(['b_label' => 'Azure gateway'] + $ok, 'external')['ok'], 'an outside device must be named');
$k = vpn_ipsec_psk();
T::ok(strlen($k) >= 43 && preg_match('/^[A-Za-z0-9_-]+$/', $k) && $k !== vpn_ipsec_psk(), 'keys are long, random, and safe to type into any device');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Two managed firewalls: one all-or-nothing deployment');
$fA = ip_fw($home, '81.2.69.10');
$fB = ip_fw($homeB, '81.2.69.20');
$r = vpn_ipsec_create(platform_firewall($fA), platform_firewall($fB), ['a_endpoint' => '81.2.69.10', 'b_endpoint' => '81.2.69.20', 'b_networks' => '10.40.0.0/24'] + $ok);
T::ok($r['ok'] && $r['psk'] === '' && !$r['peer_settings'], 'created; no key is handed out for two managed firewalls: ' . implode('; ', $r['errors']));
$dep = db()->query('SELECT * FROM policy_deployments WHERE id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$checks = json_decode((string)$dep['link_check'], true);
T::ok($dep['coordination'] === 'all_or_nothing' && count($checks) === 2 && $checks[0]['vpn_type'] === 'ipsec' && $checks[0]['name'] === 'HQ-Branch',
    'both firewalls are planned together, and the tunnel must be reported up on both before confirming');
$link = vpn_ipsec_link((int)$r['link_id']);
$tpl = (int)$link['template_id'];
$u = policy_ipsec_uuids($tpl, 'ipsec_' . (int)$link['id']);
$pA = ip_plan($fA, $r['deployment_id']);
$pB = ip_plan($fB, $r['deployment_id']);
T::ok($pA['ok'] && !$pA['blockers'] && $pB['ok'] && !$pB['blockers'], 'both sides plan cleanly: ' . json_encode(array_merge($pA['blockers'], $pA['errors'], $pB['blockers'], $pB['errors'])));
$xa = ip_x($pA['xml']);
$xb = ip_x($pB['xml']);
$f = fn(DOMXPath $x, string $path) => $x->evaluate("string({$path})");
T::ok($f($xa, "//Swanctl/Connections/Connection[@uuid='{$u['conn']}']/remote_addrs") === '81.2.69.20' && $f($xa, "//Swanctl/Connections/Connection[@uuid='{$u['conn']}']/version") === '2'
      && $f($xa, "//Swanctl/Connections/Connection[@uuid='{$u['conn']}']/proposals") === 'aes256gcm16-sha256-x25519',
    'side A: IKEv2 connection to side B with the modern proposal');
T::ok($f($xa, "//Swanctl/locals/local[@uuid='{$u['local']}']/id") === '81.2.69.10' && $f($xa, "//Swanctl/remotes/remote[@uuid='{$u['remote']}']/id") === '81.2.69.20'
      && $f($xb, "//Swanctl/locals/local[@uuid='{$u['local']}']/id") === '81.2.69.20' && $f($xb, "//Swanctl/remotes/remote[@uuid='{$u['remote']}']/id") === '81.2.69.10'
      && $f($xa, "//Swanctl/locals/local[@uuid='{$u['local']}']/connection") === $u['conn'],
    'identities are mirrored between the sides, and attached to the connection');
T::ok($f($xa, "//Swanctl/children/child[@uuid='{$u['child']}']/local_ts") === '10.0.0.0/24' && $f($xa, "//Swanctl/children/child[@uuid='{$u['child']}']/remote_ts") === '10.40.0.0/24'
      && $f($xb, "//Swanctl/children/child[@uuid='{$u['child']}']/local_ts") === '10.40.0.0/24' && $f($xb, "//Swanctl/children/child[@uuid='{$u['child']}']/remote_ts") === '10.0.0.0/24'
      && $f($xa, "//Swanctl/children/child[@uuid='{$u['child']}']/mode") === 'tunnel'
      && $f($xa, "//Swanctl/children/child[@uuid='{$u['child']}']/start_action") === 'start' && $f($xb, "//Swanctl/children/child[@uuid='{$u['child']}']/start_action") === 'trap',
    'traffic selectors are mirrored; side A starts the tunnel, side B answers');
$keyA = $f($xa, "//IPsec/preSharedKeys/preSharedKey[@uuid='{$u['psk']}']/Key");
T::ok($keyA !== '' && $keyA === $f($xb, "//IPsec/preSharedKeys/preSharedKey[@uuid='{$u['psk']}']/Key") && $keyA === opnmgr_decrypt($link['psk_enc'])
      && $f($xa, "//IPsec/preSharedKeys/preSharedKey[@uuid='{$u['psk']}']/ident") === '81.2.69.10' && $f($xa, "//IPsec/preSharedKeys/preSharedKey[@uuid='{$u['psk']}']/keyType") === 'PSK',
    'both sides get the same key for their pair of identities');
T::ok($f($xa, '//IPsec/general/enabled') === '1', 'IPsec is switched on');
T::ok($xa->query('//alias[name="OPNMGR_IPSEC_' . (int)$link['id'] . '_REMOTE"]')->length === 1
      && $xa->query('//OPNsense/Firewall/Filter/rules/rule[interface="enc0" and contains(description, "IPsec link HQ-Branch")]')->length === 1,
    'aliases of both sites and a rule on the IPsec interface');
$wanRule = fn(DOMXPath $x, string $port) => $x->query('//OPNsense/Firewall/Filter/rules/rule[protocol="UDP" and destination_port="' . $port . '" and contains(description, "IPsec link HQ-Branch")]');
T::ok($wanRule($xa, '500')->length === 1 && $wanRule($xa, '4500')->length === 1 && $wanRule($xb, '500')->length === 1 && $wanRule($xb, '4500')->length === 1,
    'each side opens IKE and NAT-T on its WAN itself (OPNsense\'s automatic IPsec rules do not cover Swanctl connections, 3.116.0)');
T::ok($f($xa, '(//OPNsense/Firewall/Filter/rules/rule[destination_port="500" and contains(description, "IPsec link HQ-Branch")])[1]/source_net') === '81.2.69.20'
      && $f($xb, '(//OPNsense/Firewall/Filter/rules/rule[destination_port="4500" and contains(description, "IPsec link HQ-Branch")])[1]/source_net') === '81.2.69.10',
    'the WAN rules accept only the other site\'s address');
T::ok($f($xa, "//Swanctl/Connections/Connection[@uuid='{$u['conn']}']/encap") === '1', 'UDP encapsulation is forced, so ESP needs no WAN rule');
$again = ip_plan($fA, $r['deployment_id'], $pA['xml']);
T::ok($again['ok'] && $again['change_count'] === 0, 'planning against the applied configuration changes nothing');
T::ok(!str_contains(json_encode(policy_plan_public($pA)), $keyA), 'the key never appears in a stored plan');
T::ok(opnmgr_is_encrypted($link['psk_enc']), 'the key is stored encrypted');
T::ok(!vpn_ipsec_create(platform_firewall($fA), platform_firewall($fB), ['a_endpoint' => '81.2.69.10', 'b_endpoint' => '81.2.69.20', 'b_networks' => '10.40.0.0/24'] + $ok)['ok'],
    'the same two firewalls cannot be linked twice');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The link check');
$since = date('Y-m-d H:i:s', time() - 30);
T::ok(!policy_link_check_status($checks, $since)['ok'], 'not confirmed before the agents report the connection');
foreach ([$fA, $fB] as $fx) {
    db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status, enabled, updated_at) VALUES (?, 'ipsec', 'con1 HQ-Branch', 'up', 1, NOW())")->execute([$fx]);
}
T::ok(policy_link_check_status($checks, $since)['ok'], 'confirmed once both report it up after the apply');
T::ok(!policy_link_check_status($checks, date('Y-m-d H:i:s', time() + 60))['ok'], 'a report from before the apply does not count');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A device outside OPNManager');
$fC = ip_fw($home, '81.2.69.30');
$e = vpn_ipsec_create(platform_firewall($fC), null, ['name' => 'To-Azure', 'a_endpoint' => '81.2.69.30', 'b_endpoint' => '20.50.60.70', 'b_networks' => '172.20.0.0/16',
                                                     'b_label' => 'Azure VPN gateway'] + $ok);
T::ok($e['ok'] && strlen($e['psk']) >= 43 && $e['peer_settings']['Remote gateway (this firewall)'] === '81.2.69.30'
      && $e['peer_settings']['Local networks'] === '172.20.0.0/16' && $e['peer_settings']['Phase 2 (ESP)'] === 'aes256gcm16-x25519',
    'the key and the other device\'s settings are handed over once');
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$e['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::eq([$fC], array_map('intval', $targets), 'only the managed firewall is deployed to');
$pe = ip_plan($fC, $e['deployment_id']);
T::ok($pe['ok'] && !$pe['blockers'] && str_contains($pe['xml'], '<remote_addrs>20.50.60.70</remote_addrs>'), 'its side is planned');
T::ok(!str_contains((string)db()->query("SELECT GROUP_CONCAT(message, metadata) FROM audit_log WHERE action LIKE 'vpn.ipsec.%'")->fetchColumn(), $e['psk']), 'the key is not audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Collisions');
$lr = vpn_ipsec_link((int)$e['link_id']);
$ue = policy_ipsec_uuids((int)$lr['template_id'], 'ipsec_' . (int)$lr['id']);
$other = str_replace('<Connections/>', '<Connections><Connection uuid="aaaaaaaa-1111-4222-8333-444444444444"><enabled>1</enabled><remote_addrs>20.50.60.70</remote_addrs><description>Old tunnel</description></Connection></Connections>', $home);
T::ok(str_contains(implode(' ', ip_plan($fC, $e['deployment_id'], $other)['blockers']), "'Old tunnel' on this firewall already connects to 20.50.60.70"), 'another connection to the same peer blocks');
$norules = preg_replace('#<disablevpnrules>[^<]*</disablevpnrules>|<disablevpnrules/>#', '<disablevpnrules>1</disablevpnrules>', $home, 1, $nr);
T::ok($nr === 1 && str_contains(implode(' ', ip_plan($fC, $e['deployment_id'], $norules)['blockers']), 'automatic IPsec rules are disabled'), 'automatic IPsec WAN rules switched off block, with what to do');
$overlap = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>.*?<subnet>)[^<]+(</subnet>)#s', '${1}172.20.5.1${2}24${3}', $home, 1);
T::ok(str_contains(implode(' ', ip_plan($fC, $e['deployment_id'], $overlap)['blockers']), "overlaps this firewall's lan network"), "the other site's network overlapping a local interface blocks");
$noSw = preg_replace('#<Swanctl version="[^"]*"[^>]*>.*?</Swanctl>#s', '', $home, 1);
T::ok(str_contains(implode(' ', ip_plan($fC, $e['deployment_id'], $noSw)['blockers']), 'no IPsec connections section'), 'a configuration without the Swanctl section is blocked');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removal and platforms');
$applied = $pe['xml'];
$rm = vpn_ipsec_remove($lr);
$pd = ip_plan($fC, $rm['deployment_id'], $applied);
$xd = ip_x($pd['xml']);
T::ok($pd['ok'] && $xd->query("//*[@uuid='" . implode("' or @uuid='", array_values($ue)) . "']")->length === 0, 'removal deletes the connection, both authentications, the child and the key');
T::ok($xd->query('//alias[starts-with(name, "OPNMGR_IPSEC_' . (int)$lr['id'] . '")]')->length === 0 && $xd->query('//rule[contains(description, "IPsec link To-Azure")]')->length === 0,
    'and its aliases and rule');
$fP = ip_fw($home, '81.2.69.40', 'pfsense');
T::ok(!vpn_ipsec_create(platform_firewall($fP), null, ['b_label' => 'x'] + $ok)['ok'], 'pfSense is refused with a reason');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ip_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('i', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$fU = ip_fw($home, '81.2.69.50');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fA]]);
T::ok(str_contains($pg['body'], 'Site-to-site links (IPsec)') && str_contains($pg['body'], 'HQ-Branch') && str_contains($pg['body'], 'value="external"'),
    'the VPN tab lists the link and offers a new one, to a managed firewall or an outside device');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU, 'ipsec_peer' => 'external']]);
T::ok(str_contains($pg['body'], 'id="ipsec-new"') && str_contains($pg['body'], 'name="b_label"'), 'step 2 for an outside device asks for its name, address and networks');
$post = ['csrf' => str_repeat('i', 64), 'firewall_id' => $fU, 'action' => 'create', 'peer_id' => 0, 'name' => 'To-Partner', 'proposal' => 'compatible',
         'a_endpoint' => '81.2.69.50', 'a_networks' => '10.0.0.0/24', 'b_label' => 'Partner router', 'b_endpoint' => '20.50.60.80', 'b_networks' => '172.21.0.0/16'];
$n = (int)db()->query('SELECT COUNT(*) FROM vpn_ipsec_links')->fetchColumn();
$ro = call_endpoint('vpn_ipsec.php', ['session' => $U['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && (int)db()->query('SELECT COUNT(*) FROM vpn_ipsec_links')->fetchColumn() === $n, 'read-only users cannot create a link (server-side)');
$ad = call_endpoint('vpn_ipsec.php', ['session' => $U['admin'], 'post' => $post]);
$new = db()->query("SELECT * FROM vpn_ipsec_links WHERE name = 'To-Partner'")->fetch(PDO::FETCH_ASSOC);
T::ok($new && str_contains($ad['body'], opnmgr_decrypt($new['psk_enc'])) && str_contains($ad['body'], 'aes256-sha256-modp2048') && str_contains($ad['body'], 'Review the plan'),
    'an administrator creates it and sees the key and the device settings once');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Partner router') && !str_contains($pg['body'], opnmgr_decrypt($new['psk_enc'])), 'the VPN tab lists it, never the key');
$rm = call_endpoint('vpn_ipsec.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('i', 64), 'firewall_id' => $fU, 'action' => 'remove', 'link_id' => $new['id']]]);
T::eq('removed', db()->query('SELECT status FROM vpn_ipsec_links WHERE id = ' . (int)$new['id'])->fetchColumn(), 'and removes it from the page');

exit(T::summary());
