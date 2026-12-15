<?php
/**
 * VPN Manager: IPsec remote access (road warrior), against the disposable database and the sanitized OPNsense 26.7
 * fixtures. No firewall is contacted.
 *
 * Proves: validation; the server certificate carries the endpoint as subject alternative name and serverAuth; the plan
 * writes the CA without its key, the server certificate, a Swanctl pool with DNS, an IKEv2 responder connection with the
 * pool and forced UDP encapsulation, pubkey local and eap-mschapv2 remote authentication, a child with the networks (or
 * 0.0.0.0/0), one EAP secret per user, the aliases, the enc0 rule and the WAN IKE/NAT-T rules; planning is idempotent;
 * passwords and keys are stored encrypted and never reach a stored plan or the audit log; collisions block; removing a
 * user or the whole server deletes exactly what was created; pfSense is refused; pages and permissions.
 *
 *   DB_NAME=opnsense_fw_test php tests/ipsec_remote_access_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/ipsec_remote_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'ipsec-ra-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-ipsecra-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (db()->query("SELECT id, template_id FROM vpn_ipsec_ra_servers WHERE firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_ASSOC) as $s) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$s['template_id']); }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$s['template_id']);
            db()->exec('DELETE FROM vpn_ipsec_ra_users WHERE server_id = ' . (int)$s['id']);
        }
        db()->exec("DELETE FROM vpn_ipsec_ra_servers WHERE firewall_id IN ({$ids})");
        foreach (['backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})");
        }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function ipra_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function ipra_fw(string $xml, string $wan, string $family = 'opnsense'): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'ra-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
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
function ipra_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function ipra_x(string $xml): DOMXPath { $d = new DOMDocument(); $d->loadXML($xml); return new DOMXPath($d); }

ipra_setting('policy_manager_source_ips', '10.50.0.5');
ipra_setting('policy_max_backup_age_minutes', '60');
ipra_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$ok = ['name' => 'Road-Warriors', 'endpoint_host' => 'vpn.example.com', 'pool_cidr' => '10.78.0.0/24', 'peer_dns' => '10.0.0.1',
       'access_mode' => 'split', 'local_networks' => '10.0.0.0/24', 'proposal' => 'compatible', 'wan_interface' => 'wan'];
$val = vpn_ipsec_ra_validate($ok);
T::ok($val['ok'], 'valid settings pass: ' . implode('; ', $val['errors']));
T::ok(!vpn_ipsec_ra_validate(['pool_cidr' => '10.78.0.1/24'] + $ok)['ok'] && !vpn_ipsec_ra_validate(['pool_cidr' => '10.0.0.0/8'] + $ok)['ok'],
    'a pool that is not network-aligned, or wider than /16, is refused');
T::ok(!vpn_ipsec_ra_validate(['local_networks' => ''] + $ok)['ok'], 'a split tunnel needs at least one network');
T::ok(!vpn_ipsec_ra_validate(['local_networks' => '0.0.0.0/0'] + $ok)['ok'], 'a default route is the full tunnel option, not a network');
T::ok(!vpn_ipsec_ra_validate(['local_networks' => '10.78.0.0/25'] + $ok)['ok'], 'a network overlapping the pool is refused');
T::ok(!vpn_ipsec_ra_validate(['endpoint_host' => 'not a host'] + $ok)['ok'] && !vpn_ipsec_ra_validate(['endpoint_host' => '2001:db8::1'] + $ok)['ok'],
    'the server address must be an IPv4 address or a DNS name');
T::ok(!vpn_ipsec_ra_validate(['peer_dns' => 'dns.example'] + $ok)['ok'], 'client DNS must be addresses');
T::ok(!vpn_ipsec_ra_validate(['proposal' => 'weak'] + $ok)['ok'], 'only the offered encryption sets');
$full = vpn_ipsec_ra_validate(['access_mode' => 'full'] + $ok);
T::ok($full['ok'] && $full['values']['local_networks'] === [], 'a full tunnel ignores the network list');
$pw = vpn_ipsec_ra_password();
T::ok(strlen($pw) === 24 && preg_match('/^[A-Za-z0-9]+$/', $pw) && $pw !== vpn_ipsec_ra_password(), 'passwords are long, random and easy to type');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Setting up');
$fA = ipra_fw($home, '203.0.113.10');
$sg = vpn_ipsec_ra_suggest(platform_firewall($fA));
T::ok(array_key_exists('pool_cidr', $sg) && vpn_wg_pool($sg['pool_cidr']) !== null && $sg['local_networks'] !== [] && $sg['notes'] === [],
    'suggested from the backup: a free pool and the LAN networks');
$r = vpn_ipsec_ra_create(platform_firewall($fA), $ok);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'created and planned as a deployment: ' . implode('; ', $r['errors']));
$srv = vpn_ipsec_ra_server($fA);
T::ok(!vpn_ipsec_ra_create(platform_firewall($fA), $ok)['ok'], 'only one IPsec remote access server per firewall');
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::eq([$fA], array_map('intval', $targets), 'only this firewall is deployed to');
$cert = openssl_x509_parse((string)$srv['server_cert']);
T::ok(is_array($cert) && str_contains((string)($cert['extensions']['subjectAltName'] ?? ''), 'DNS:vpn.example.com')
      && str_contains((string)($cert['extensions']['extendedKeyUsage'] ?? ''), 'TLS Web Server Authentication')
      && openssl_x509_verify((string)$srv['server_cert'], openssl_pkey_get_public((string)$srv['ca_cert'])) === 1,
    'the server certificate names the server address, is for server authentication and is signed by the CA');
T::ok(opnmgr_is_encrypted($srv['ca_key_enc']) && opnmgr_is_encrypted($srv['server_key_enc']), 'the CA and server keys are stored encrypted');
$tplType = db()->query('SELECT managed_by FROM policy_templates WHERE id = ' . (int)$srv['template_id'])->fetchColumn();
T::eq('vpn_ipsec_ra', $tplType, "the firewall's own template is managed by the VPN tab");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Users');
$a1 = vpn_ipsec_ra_add_user($srv, 'alice', 'Alice Example');
$a2 = vpn_ipsec_ra_add_user($srv, 'bob@corp.example');
T::ok($a1['ok'] && strlen($a1['password']) === 24 && $a2['ok'], 'users are added, each with a generated password: ' . implode('; ', array_merge($a1['errors'], $a2['errors'])));
T::ok(!vpn_ipsec_ra_add_user($srv, 'ALICE')['ok'], 'user names are unique (ignoring case)');
T::ok(!vpn_ipsec_ra_add_user($srv, 'bad name')['ok'] && !vpn_ipsec_ra_add_user($srv, '-x')['ok'], 'user names are checked');
T::ok(array_key_exists('Server address', $a1['settings']) && $a1['settings']['Server address'] === 'vpn.example.com'
      && $a1['settings']['User name'] === 'alice' && !in_array($a1['password'], $a1['settings'], true),
    'client setup instructions name the server and the user; the password is separate');
$stored = db()->query('SELECT password_enc FROM vpn_ipsec_ra_users WHERE server_id = ' . (int)$srv['id'])->fetchAll(PDO::FETCH_COLUMN);
T::ok(count($stored) === 2 && !array_filter($stored, fn($p) => !opnmgr_is_encrypted($p) || str_contains($p, $a1['password']) || str_contains($p, $a2['password'])),
    'passwords are stored encrypted, never in plaintext');
T::eq($a1['password'], opnmgr_decrypt((string)db()->query("SELECT password_enc FROM vpn_ipsec_ra_users WHERE username = 'alice'")->fetchColumn()), 'and decrypt to what was shown');
$audit = (string)db()->query("SELECT GROUP_CONCAT(CONCAT(message, IFNULL(metadata, ''))) FROM audit_log WHERE action LIKE 'vpn.ipsec_ra.%'")->fetchColumn();
T::ok(str_contains($audit, 'user added: alice') && !str_contains($audit, $a1['password']) && !str_contains($audit, $a2['password']),
    'every action is audited, without the password');
$rev = db()->query('SELECT content FROM policy_template_revisions WHERE id = (SELECT revision_id FROM policy_deployments WHERE id = ' . (int)$a2['deployment_id'] . ')')->fetchColumn();
T::ok($rev !== false && !str_contains((string)$rev, $a1['password']) && !str_contains((string)$rev, 'PRIVATE KEY') && str_contains((string)$rev, 'bob@corp.example'),
    'the revision names the users but holds no password or key');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The plan');
$u = policy_ipsec_ra_uuids((int)$srv['template_id'], VPN_IPSEC_RA_COMPONENT_KEY, ['alice', 'bob@corp.example']);
$p = ipra_plan($fA, $a2['deployment_id']);
T::ok($p['ok'] && !$p['blockers'] && $p['xml'], 'plans cleanly against the 26.7 configuration: ' . json_encode(array_merge($p['blockers'], $p['errors'])));
$x = ipra_x((string)$p['xml']);
$f = fn(string $path) => $x->evaluate("string({$path})");
$conn = "//OPNsense/Swanctl/Connections/Connection[@uuid='{$u['conn']}']";
T::ok($f("{$conn}/version") === '2' && $f("{$conn}/remote_addrs") === '' && $f("{$conn}/mobike") === '1' && $f("{$conn}/encap") === '1'
      && $f("{$conn}/pools") === $u['pool'] && $f("{$conn}/send_cert") === 'always' && $f("{$conn}/enabled") === '1'
      && $f("{$conn}/proposals") === 'aes256-sha256-modp2048',
    'an IKEv2 responder for any client address, MOBIKE, UDP encapsulation forced, the pool, the certificate always sent');
$pool = "//OPNsense/Swanctl/Pools/Pool[@uuid='{$u['pool']}']";
T::ok($f("{$pool}/addrs") === '10.78.0.0/24' && $f("{$pool}/dns") === '10.0.0.1' && $f("{$pool}/enabled") === '1'
      && preg_match('/^[0-9a-zA-Z,_\-:]+$/', $f("{$pool}/name")), 'the pool hands out addresses and the DNS server; its name fits the model');
$certRef = $f("//cert[@uuid='{$u['cert']}']/refid");
$loc = "//OPNsense/Swanctl/locals/local[@uuid='{$u['local']}']";
T::ok($f("{$loc}/auth") === 'pubkey' && $f("{$loc}/id") === 'vpn.example.com' && $f("{$loc}/certs") === $certRef && preg_match('/^[0-9a-f]{13}$/', $certRef)
      && $f("{$loc}/connection") === $u['conn'], 'the firewall proves itself with its certificate, identity = the server address');
$rem = "//OPNsense/Swanctl/remotes/remote[@uuid='{$u['remote']}']";
T::ok($f("{$rem}/auth") === 'eap-mschapv2' && $f("{$rem}/eap_id") === '%any' && $f("{$rem}/connection") === $u['conn'],
    'clients sign in with EAP-MSCHAPv2, identity asked from the client');
$ch = "//OPNsense/Swanctl/children/child[@uuid='{$u['child']}']";
T::ok($f("{$ch}/local_ts") === '10.0.0.0/24' && $f("{$ch}/remote_ts") === '' && $f("{$ch}/mode") === 'tunnel' && $f("{$ch}/start_action") === 'none'
      && $f("{$ch}/esp_proposals") === 'aes256-sha256-modp2048', 'the child offers the LAN networks (split tunnel) and waits for clients');
T::ok($x->query("//ca[@uuid='{$u['ca']}']")->length === 1 && $f("//ca[@uuid='{$u['ca']}']/prv") === ''
      && base64_decode($f("//ca[@uuid='{$u['ca']}']/crt")) === $srv['ca_cert'] && $f("//cert[@uuid='{$u['cert']}']/caref") === $f("//ca[@uuid='{$u['ca']}']/refid"),
    'the CA is written without its key, the server certificate refers to it');
T::eq(opnmgr_decrypt($srv['server_key_enc']), base64_decode($f("//cert[@uuid='{$u['cert']}']/prv")), 'the server key is written with its certificate');
$eap = fn(string $who) => "//OPNsense/IPsec/preSharedKeys/preSharedKey[@uuid='{$u['users'][$who]}']";
T::ok($f($eap('alice') . '/keyType') === 'EAP' && $f($eap('alice') . '/ident') === 'alice' && $f($eap('alice') . '/Key') === $a1['password']
      && $f($eap('alice') . '/remote_ident') === '' && $f($eap('bob@corp.example') . '/Key') === $a2['password'],
    'one EAP secret per user, with that user\'s password');
$sid = (int)$srv['id'];
T::ok($x->query("//OPNsense/Firewall/Alias/aliases/alias[name='OPNMGR_IPSEC_RA_{$sid}_POOL' and content='10.78.0.0/24']")->length === 1
      && $x->query("//OPNsense/Firewall/Alias/aliases/alias[name='OPNMGR_IPSEC_RA_{$sid}_NETS']")->length === 1, 'aliases of the pool and the networks');
$encRule = $x->query("//OPNsense/Firewall/Filter/rules/rule[interface='enc0' and contains(description, 'IPsec remote access Road-Warriors')]");
T::ok($encRule->length === 1 && $x->evaluate("string(source_net)", $encRule->item(0)) === "OPNMGR_IPSEC_RA_{$sid}_POOL"
      && $x->evaluate("string(destination_net)", $encRule->item(0)) === "OPNMGR_IPSEC_RA_{$sid}_NETS", 'a rule on the IPsec interface from the pool to the networks');
$wanRules = $x->query("//OPNsense/Firewall/Filter/rules/rule[interface='wan' and protocol='UDP' and destination_net='(self)' and contains(description, 'IPsec remote access Road-Warriors')]");
$ports = [];
foreach ($wanRules as $wr) { $ports[] = $x->evaluate('string(destination_port)', $wr); }
sort($ports);
T::eq(['500', '4500'], $ports, 'WAN rules for IKE (UDP 500) and NAT-T (UDP 4500)');
$again = ipra_plan($fA, $a2['deployment_id'], (string)$p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0, 'planning against the applied configuration changes nothing');
$pub = json_encode(policy_plan_public($p));
T::ok(!str_contains($pub, $a1['password']) && !str_contains($pub, $a2['password']) && !str_contains($pub, 'PRIVATE KEY'), 'no password or key reaches a stored plan');
T::ok(!array_filter($p['warnings'], fn($w) => str_contains($w, 'outbound NAT')), 'a split tunnel needs no NAT warning');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Stale revisions and collisions');
$before = ipra_plan($fA, $a1['deployment_id']);
T::ok(!$before['ok'] && str_contains(implode(' ', $before['errors']), 'users changed'), 'an older revision (before bob was added) can no longer be planned');
$otherRa = str_replace('<Connections/>', '<Connections><Connection uuid="aaaaaaaa-1111-4222-8333-444444444444"><enabled>1</enabled><remote_addrs/>'
    . '<pools>bbbbbbbb-1111-4222-8333-444444444444</pools><description>Old mobile</description></Connection></Connections>', $home);
T::ok(str_contains(implode(' ', ipra_plan($fA, $a2['deployment_id'], $otherRa)['blockers']), "'Old mobile' already accepts remote-access clients"),
    'another remote-access connection blocks');
$poolClash = str_replace('<Pools/>', '<Pools><Pool uuid="cccccccc-1111-4222-8333-444444444444"><enabled>1</enabled><name>other</name><addrs>10.78.0.128/25</addrs></Pool></Pools>', $home);
T::ok(str_contains(implode(' ', ipra_plan($fA, $a2['deployment_id'], $poolClash)['blockers']), "overlaps IPsec pool 'other'"), 'an overlapping pool blocks');
$lanClash = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>.*?<subnet>)[^<]+(</subnet>)#s', '${1}10.78.0.1${2}24${3}', $home, 1);
T::ok(str_contains(implode(' ', ipra_plan($fA, $a2['deployment_id'], $lanClash)['blockers']), "overlaps this firewall's lan network"), 'a pool overlapping an interface blocks');
$userClash = preg_replace('#<preSharedKeys\s*/>#', '<preSharedKeys><preSharedKey uuid="dddddddd-1111-4222-8333-444444444444"><ident>alice</ident><remote_ident/>'
    . '<keyType>EAP</keyType><Key>x</Key><description>hand made</description></preSharedKey></preSharedKeys>', $home, 1, $nUc);
T::ok($nUc === 1 && str_contains(implode(' ', ipra_plan($fA, $a2['deployment_id'], $userClash)['blockers']), "EAP secret for 'alice' already exists"),
    'a user name already on the firewall blocks');
$noSw = preg_replace('#<Swanctl version="[^"]*"[^>]*>.*?</Swanctl>#s', '', $home, 1);
T::ok(str_contains(implode(' ', ipra_plan($fA, $a2['deployment_id'], $noSw)['blockers']), 'no IPsec connections section'), 'a configuration without Swanctl is blocked');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removing a user, then the server');
$applied = (string)$p['xml'];
$bobId = (int)db()->query("SELECT id FROM vpn_ipsec_ra_users WHERE username = 'bob@corp.example'")->fetchColumn();
$ru = vpn_ipsec_ra_remove_user($srv, $bobId);
T::ok($ru['ok'], 'bob is removed: ' . implode('; ', $ru['errors']));
$pu = ipra_plan($fA, $ru['deployment_id'], $applied);
$xu = ipra_x((string)$pu['xml']);
T::ok($pu['ok'] && $xu->query("//*[@uuid='{$u['users']['bob@corp.example']}']")->length === 0 && $xu->query("//*[@uuid='{$u['users']['alice']}']")->length === 1
      && $xu->query("//*[@uuid='{$u['conn']}']")->length === 1, "his EAP secret is deleted; alice's and the connection stay");
T::ok(!vpn_ipsec_ra_remove_user($srv, $bobId)['ok'], 'a removed user cannot be removed twice');
$appliedU = (string)$pu['xml'];
$rm = vpn_ipsec_ra_remove($srv);
T::ok($rm['ok'], 'the server is removed: ' . implode('; ', $rm['errors']));
$pd = ipra_plan($fA, $rm['deployment_id'], $appliedU);
$xd = ipra_x((string)$pd['xml']);
$all = array_merge(array_values(array_diff_key($u, ['users' => 1])), array_values($u['users']));
T::ok($pd['ok'] && $xd->query("//*[@uuid='" . implode("' or @uuid='", $all) . "']")->length === 0,
    'removal deletes the CA, the certificate, the pool, the connection, both authentications, the child and every EAP secret');
T::ok($xd->query("//alias[starts-with(name, 'OPNMGR_IPSEC_RA_{$sid}_')]")->length === 0
      && $xd->query("//rule[contains(description, 'IPsec remote access Road-Warriors')]")->length === 0, 'and its aliases and rules');
T::ok(vpn_ipsec_ra_server($fA) === null && (int)db()->query("SELECT COUNT(*) FROM vpn_ipsec_ra_users WHERE server_id = {$sid} AND status = 'active'")->fetchColumn() === 0,
    'no active server or user is left');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Full tunnel and platforms');
$fF = ipra_fw($home, '203.0.113.20');
$rf = vpn_ipsec_ra_create(platform_firewall($fF), ['access_mode' => 'full', 'endpoint_host' => '203.0.113.20', 'pool_cidr' => '10.79.0.0/24'] + $ok);
$sf = vpn_ipsec_ra_server($fF);
$pf = ipra_plan($fF, $rf['deployment_id']);
$xf = ipra_x((string)$pf['xml']);
$uf = policy_ipsec_ra_uuids((int)$sf['template_id'], VPN_IPSEC_RA_COMPONENT_KEY, []);
$cf = openssl_x509_parse((string)$sf['server_cert']);
T::ok($rf['ok'] && $pf['ok'] && $xf->evaluate("string(//OPNsense/Swanctl/children/child[@uuid='{$uf['child']}']/local_ts)") === '0.0.0.0/0'
      && $xf->query("//alias[name='OPNMGR_IPSEC_RA_{$sf['id']}_NETS']")->length === 0
      && $xf->evaluate("string(//OPNsense/Firewall/Filter/rules/rule[interface='enc0' and contains(description, 'clients reach everything')]/destination_net)") === 'any',
    'a full tunnel offers 0.0.0.0/0 and lets the pool reach everything');
T::ok((bool)array_filter($pf['warnings'], fn($w) => str_contains($w, 'outbound NAT')), 'and warns that the pool needs an outbound NAT rule');
T::ok(str_contains((string)($cf['extensions']['subjectAltName'] ?? ''), 'IP Address:203.0.113.20'), 'an address as server name becomes an IP subject alternative name');
$fP = ipra_fw($home, '203.0.113.30', 'pfsense');
$rp = vpn_ipsec_ra_create(platform_firewall($fP), $ok);
T::ok(!$rp['ok'] && str_contains(implode(' ', $rp['errors']), 'OPNsense'), 'pfSense is refused with a reason');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ra_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('r', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$fU = ipra_fw($home, '203.0.113.40');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Remote access (IPsec IKEv2)') && str_contains($pg['body'], 'id="ipsecra-new"'), 'the VPN tab offers to set it up');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Remote access (IPsec IKEv2)') && !str_contains($pg['body'], 'id="ipsecra-new"'), 'read-only users see the section without the form');
$post = ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'create'] + ['endpoint_host' => 'vpn2.example.com', 'pool_cidr' => '10.80.0.0/24'] + $ok;
$ro = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && vpn_ipsec_ra_server($fU) === null, 'read-only users cannot set it up (server-side)');
$ad = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['admin'], 'post' => $post]);
$su = vpn_ipsec_ra_server($fU);
T::ok($su !== null && str_contains($ad['body'], 'Review the plan'), 'an administrator sets it up and is sent to the plan');
$bad = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['admin'], 'post' => ['csrf' => 'wrong', 'firewall_id' => $fU, 'action' => 'add_user', 'username' => 'carol']]);
T::ok(str_contains($bad['body'], 'Invalid CSRF token') && (int)db()->query('SELECT COUNT(*) FROM vpn_ipsec_ra_users WHERE server_id = ' . (int)$su['id'])->fetchColumn() === 0,
    'a request without the CSRF token changes nothing');
$roAdd = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['readonly'], 'post' => ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'add_user', 'username' => 'mallory']]);
T::ok(in_array($roAdd['status'], [302, 403], true) && (int)db()->query('SELECT COUNT(*) FROM vpn_ipsec_ra_users WHERE server_id = ' . (int)$su['id'])->fetchColumn() === 0,
    'read-only users cannot add a user');
$add = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'add_user', 'username' => 'carol']]);
$carolPw = opnmgr_decrypt((string)db()->query("SELECT password_enc FROM vpn_ipsec_ra_users WHERE username = 'carol' AND server_id = " . (int)$su['id'])->fetchColumn());
T::ok($carolPw !== null && $carolPw !== '' && str_contains($add['body'], $carolPw) && str_contains($add['body'], 'vpn2.example.com')
      && str_contains($add['body'], 'BEGIN CERTIFICATE') && str_contains($add['body'], 'shown only once'),
    'adding a user shows the password, the server address and the CA certificate once');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'carol') && !str_contains($pg['body'], (string)$carolPw) && !str_contains($pg['body'], 'PRIVATE KEY'),
    'the VPN tab lists the user, never the password or a key');
$carolId = (int)db()->query("SELECT id FROM vpn_ipsec_ra_users WHERE username = 'carol' AND server_id = " . (int)$su['id'])->fetchColumn();
$roRm = call_endpoint('vpn_ipsec_ra.php', ['session' => $U['readonly'], 'post' => ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'remove', 'user_id' => $carolId]]);
T::ok(in_array($roRm['status'], [302, 403], true) && vpn_ipsec_ra_server($fU) !== null, 'read-only users cannot remove it');
call_endpoint('vpn_ipsec_ra.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'remove_user', 'user_id' => $carolId]]);
T::eq('removed', db()->query('SELECT status FROM vpn_ipsec_ra_users WHERE id = ' . $carolId)->fetchColumn(), 'an administrator removes a user');
call_endpoint('vpn_ipsec_ra.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('r', 64), 'firewall_id' => $fU, 'action' => 'remove']]);
T::ok(vpn_ipsec_ra_server($fU) === null, 'and removes IPsec remote access');

exit(T::summary());
