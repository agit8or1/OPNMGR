<?php
/**
 * VPN Manager (3.127.0): users for OpenVPN and IPsec remote-access servers made by hand on the firewall, from the VPN
 * client setup wizard, against the disposable database and the sanitized OPNsense 26.7 fixture with hand-made servers
 * added. No firewall is contacted.
 *
 * Proves: discovery (which servers take users and why the others do not; site-to-site and OPNManager's own are left
 * out); IPsec: one EAP secret with the shown password, nothing else changed (C14N), read-back, refusals and blockers;
 * OpenVPN: a client certificate signed by the server's CA (CN = user name, no key on the firewall) and/or a local user
 * with no privileges whose hash matches the shown password, a working profile (CA, certificate, key, TLS key,
 * auth-user-pass), nothing else changed, read-back; no password, private key or CA key is stored in clear; the wizard
 * offers the servers and the page adds users for administrators only.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_hand_made_users_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/hand_made_users.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'vpn-hmu-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-hmu-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_hand_made' AND name = ?");
        $tids->execute(['VPN hand-made edits: firewall #' . $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['vpn_hand_made_secrets', 'firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare("DELETE FROM audit_log WHERE action LIKE 'vpn.hand_made.%' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function hmu_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function hmu_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn(), $n]);
}
function hmu_fw(string $xml, string $family = 'opnsense'): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 200);
    $cols = ['hostname' => 'hmu-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    hmu_backup($id, $xml);
    return $id;
}
function hmu_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function hmu_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function hmu_x(string $xml, string $q): ?string { $n = (new DOMXPath(hmu_doc($xml)))->query($q)->item(0); return $n ? $n->textContent : null; }
function hmu_count(string $xml, string $q): int { return (new DOMXPath(hmu_doc($xml)))->query($q)->length; }
function hmu_put(DOMDocument $d, string $parentPath, string $tag, string $fragment): void {
    $x = new DOMXPath($d);
    $parent = $x->query($parentPath)->item(0);
    foreach (iterator_to_array($x->query($tag, $parent)) as $old) { $parent->removeChild($old); }
    $f = $d->createDocumentFragment();
    $f->appendXML($fragment);
    $parent->appendChild($f);
}
function hmu_with(string $xml, string $q, array $fields): string {
    $d = hmu_doc($xml);
    $n = (new DOMXPath($d))->query($q)->item(0);
    foreach ($fields as $f => $v) {
        $c = (new DOMXPath($d))->query($f, $n)->item(0);
        while ($c->firstChild) { $c->removeChild($c->firstChild); }
        $c->appendChild($d->createTextNode($v));
    }
    return $d->saveXML();
}
/** The document with the given nodes removed, canonicalised: to prove nothing else changed. */
function hmu_without(string $xml, array $queries): string {
    $d = hmu_doc($xml);
    foreach ($queries as $q) {
        foreach (iterator_to_array((new DOMXPath($d))->query($q)) as $n) {
            $p = $n->previousSibling;
            if ($p instanceof DOMText && trim($p->data) === '') { $p->parentNode->removeChild($p); }
            $n->parentNode->removeChild($n);
        }
    }
    $d2 = new DOMDocument(); $d2->preserveWhiteSpace = false; $d2->loadXML($d->saveXML());
    return $d2->documentElement->C14N();
}

hmu_setting('policy_manager_source_ips', '10.50.0.5');
hmu_setting('policy_max_backup_age_minutes', '60');
hmu_setting('policy_apply_lab_firewall_ids', '');

// ---- fixture: a CA with its key, one without, a server certificate, OpenVPN instances, Swanctl connections ---------
$ca = vpn_ovpn_new_ca('Hand CA');
$ca2 = vpn_ovpn_new_ca('External CA');
$srvCert = vpn_ovpn_issue($ca['cert'], $ca['key'], 'fw.example.net', 'server', 365);
$tls = vpn_ovpn_static_key();
$d = hmu_doc(file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml"));
$root = $d->documentElement;
$frag = $d->createDocumentFragment();
$frag->appendXML('<ca uuid="11111111-aaaa-4bbb-8ccc-000000000001"><refid>aaaaaaaaaaaa1</refid><descr>Hand CA</descr><crt>' . base64_encode($ca['cert']) . '</crt><prv>' . base64_encode($ca['key']) . '</prv><serial>2</serial></ca>'
    . '<ca uuid="11111111-aaaa-4bbb-8ccc-000000000002"><refid>aaaaaaaaaaaa2</refid><descr>External CA</descr><crt>' . base64_encode($ca2['cert']) . '</crt><prv/><serial>0</serial></ca>'
    . '<cert uuid="11111111-aaaa-4bbb-8ccc-000000000003"><refid>ccccccccccc01</refid><descr>Server</descr><caref>aaaaaaaaaaaa1</caref><crt>' . base64_encode($srvCert['cert']) . '</crt><csr/><prv>' . base64_encode($srvCert['key']) . '</prv></cert>');
$root->appendChild($frag);
$I = ['cert' => '22222222-aaaa-4bbb-8ccc-000000000001', 'both' => '22222222-aaaa-4bbb-8ccc-000000000002', 'radius' => '22222222-aaaa-4bbb-8ccc-000000000003',
      'nokey' => '22222222-aaaa-4bbb-8ccc-000000000004', 's2s' => '22222222-aaaa-4bbb-8ccc-000000000005', 'group' => '22222222-aaaa-4bbb-8ccc-000000000006'];
$TK = '33333333-aaaa-4bbb-8ccc-000000000001';
$inst = fn($u, $vpnid, $port, $desc, $ca, $verify, $authmode, $route = '', $group = '') => "<Instance uuid=\"{$u}\"><vpnid>{$vpnid}</vpnid><enabled>1</enabled>"
    . "<dev_type>tun</dev_type><proto>udp</proto><port>{$port}</port><topology>subnet</topology><role>server</role><server>10.8.{$vpnid}.0/24</server>"
    . "<route>{$route}</route><cert>ccccccccccc01</cert><ca>{$ca}</ca><remote_cert_tls>1</remote_cert_tls><verify_client_cert>{$verify}</verify_client_cert>"
    . "<auth>SHA256</auth><data-ciphers>AES-256-GCM,CHACHA20-POLY1305</data-ciphers><tls_key>{$TK}</tls_key><authmode>{$authmode}</authmode>"
    . "<local_group>{$group}</local_group><description>{$desc}</description></Instance>";
hmu_put($d, '/opnsense/OPNsense/OpenVPN', 'Instances', '<Instances>'
    . $inst($I['cert'], 1, 1194, 'Road-Cert', 'aaaaaaaaaaaa1', 'require', '')
    . $inst($I['both'], 2, 1195, 'Road-Both', 'aaaaaaaaaaaa1', 'require', 'Local Database')
    . $inst($I['radius'], 3, 1196, 'Road-Radius', 'aaaaaaaaaaaa1', 'none', 'RADIUS-Corp')
    . $inst($I['nokey'], 4, 1197, 'Road-ExtCA', 'aaaaaaaaaaaa2', 'require', '')
    . $inst($I['s2s'], 5, 1198, 'Branch-Link', 'aaaaaaaaaaaa1', 'require', '', '172.30.0.0/24')
    . $inst($I['group'], 6, 1199, 'Road-Group', 'aaaaaaaaaaaa1', 'none', 'Local Database', '', 'vpnusers') . '</Instances>');
hmu_put($d, '/opnsense/OPNsense/OpenVPN', 'StaticKeys', "<StaticKeys><StaticKey uuid=\"{$TK}\"><mode>crypt</mode><key>{$tls}</key><description>tls</description></StaticKey></StaticKeys>");
$C = ['eap' => '44444444-aaaa-4bbb-8ccc-000000000001', 'rad' => '44444444-aaaa-4bbb-8ccc-000000000002', 's2s' => '44444444-aaaa-4bbb-8ccc-000000000003'];
$conn = fn($u, $desc, $remote) => "<Connection uuid=\"{$u}\"><enabled>1</enabled><version>2</version><local_addrs/><remote_addrs>{$remote}</remote_addrs><pools/><description>{$desc}</description></Connection>";
$auth = fn($tag, $u, $c, $a, $id, $certs = '') => "<{$tag} uuid=\"{$u}\"><enabled>1</enabled><connection>{$c}</connection><round>0</round><auth>{$a}</auth><id>{$id}</id><eap_id/><certs>{$certs}</certs><pubkeys/><description/></{$tag}>";
hmu_put($d, '/opnsense/OPNsense/Swanctl', 'Connections', '<Connections>' . $conn($C['eap'], 'Road-IKEv2', '') . $conn($C['rad'], 'Road-Radius', '%any') . $conn($C['s2s'], 'Partner', '198.51.100.9') . '</Connections>');
hmu_put($d, '/opnsense/OPNsense/Swanctl', 'locals', '<locals>' . $auth('local', '44444444-aaaa-4bbb-8ccc-0000000000a1', $C['eap'], 'pubkey', 'vpn.example.net', 'ccccccccccc01')
    . $auth('local', '44444444-aaaa-4bbb-8ccc-0000000000a2', $C['rad'], 'pubkey', 'vpn.example.net', 'ccccccccccc01') . '</locals>');
hmu_put($d, '/opnsense/OPNsense/Swanctl', 'remotes', '<remotes>' . $auth('remote', '44444444-aaaa-4bbb-8ccc-0000000000b1', $C['eap'], 'eap-mschapv2', '')
    . $auth('remote', '44444444-aaaa-4bbb-8ccc-0000000000b2', $C['rad'], 'eap-radius', '') . $auth('remote', '44444444-aaaa-4bbb-8ccc-0000000000b3', $C['s2s'], 'psk', '198.51.100.9') . '</remotes>');
hmu_put($d, '/opnsense/OPNsense/IPsec', 'preSharedKeys', '<preSharedKeys><preSharedKey uuid="55555555-aaaa-4bbb-8ccc-000000000001"><ident>bob</ident><remote_ident/><keyType>EAP</keyType><Key>old-secret</Key><description/></preSharedKey></preSharedKeys>');
$XML = $d->saveXML();

// ---------------------------------------------------------------------------------------------------------------------
T::group('Discovery');
$fw = hmu_fw($XML);
$F = platform_firewall($fw);
$l = vpn_hmu_servers($F);
$ov = array_column($l['openvpn'], null, 'ref');
$ip = array_column($l['ipsec'], null, 'ref');
T::ok($l['ok'] && !isset($ov[$I['s2s']]) && !isset($ip[$C['s2s']]), 'site-to-site instances and connections are not offered as remote-access servers');
T::ok($ov[$I['cert']]['ok'] && $ov[$I['cert']]['needs_cert'] && !$ov[$I['cert']]['local_user'], 'certificate-only OpenVPN server: takes users (certificate)');
T::ok($ov[$I['both']]['ok'] && $ov[$I['both']]['needs_cert'] && $ov[$I['both']]['local_user'], 'certificate and Local Database: takes users (certificate and local user)');
T::ok(!$ov[$I['radius']]['ok'] && str_contains($ov[$I['radius']]['reason'], 'RADIUS-Corp'), 'users in RADIUS: not here, says where');
T::ok(!$ov[$I['nokey']]['ok'] && str_contains($ov[$I['nokey']]['reason'], 'no private key'), 'a CA without its key: no certificate can be signed, says so');
T::ok(!$ov[$I['group']]['ok'] && str_contains($ov[$I['group']]['reason'], 'vpnusers'), 'a server limited to a group: says so');
T::ok($ip[$C['eap']]['ok'] && $ip[$C['eap']]['local_id'] === 'vpn.example.net' && str_contains($ip[$C['eap']]['ca_pem'], 'BEGIN CERTIFICATE'),
      'EAP-MSCHAPv2 IPsec server: takes users, with its identity and CA');
T::ok(!$ip[$C['rad']]['ok'] && str_contains($ip[$C['rad']]['reason'], 'RADIUS'), 'EAP-RADIUS: not here, says why');
T::ok(!str_contains(json_encode($l), $ca['key']) && !str_contains(json_encode($l), trim(explode("\n", $tls)[1])), 'the listing carries neither the CA key nor the TLS key');
$fwP = hmu_fw(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"), 'pfsense');
T::ok(!vpn_hmu_servers(platform_firewall($fwP))['ok'] && !vpn_hmu_add_user(platform_firewall($fwP), 'ipsec', $C['eap'], ['username' => 'x', 'endpoint' => 'vpn.example.net'])['ok'],
      'pfSense firewalls are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('IPsec: one EAP user');
$deps = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$n0 = $deps();
$e = fn(array $in, string $kind = 'ipsec', string $ref = '') => implode(' | ', vpn_hmu_add_user($F, $kind, $ref ?: $C['eap'], $in + ['username' => 'alice', 'endpoint' => 'vpn.example.net'])['errors']);
T::ok(str_contains($e(['username' => 'al ice']), 'User name') && str_contains($e(['username' => 'bob']), "'bob' already exists") && str_contains($e(['endpoint' => 'bad host!']), 'Server address'),
      'invalid names, names already in the pre-shared keys and bad addresses are refused');
T::ok(str_contains($e([], 'ipsec', $C['rad']), 'RADIUS') && str_contains($e([], 'ipsec', $C['s2s']), 'not a hand-made remote-access server'), 'servers that take no users here are refused');
T::eq($n0, $deps(), 'nothing was planned by a refused request');
$r = vpn_hmu_add_user($F, 'ipsec', $C['eap'], ['username' => 'alice', 'endpoint' => 'vpn.example.net']);
T::ok($r['ok'] && $r['deployment_id'] > 0 && strlen($r['password']) >= 16 && $r['settings']['Remote ID (server identity)'] === 'vpn.example.net'
      && str_contains($r['ca_pem'], 'BEGIN CERTIFICATE'), 'a user is planned, with a generated password, the client settings and the CA');
$p = hmu_plan($fw, $r['deployment_id']);
$PSK = "/opnsense/OPNsense/IPsec/preSharedKeys/preSharedKey[ident='alice']";
T::ok($p['ok'] && !$p['blockers'] && count(array_filter($p['changes'], fn($c) => $c['op'] !== 'unchanged')) === 1, 'the plan is clean: one change: ' . json_encode([$p['errors'], $p['blockers'], array_column($p['changes'], 'kind')]));
T::ok(hmu_x($p['xml'], "{$PSK}/keyType") === 'EAP' && hmu_x($p['xml'], "{$PSK}/Key") === $r['password'], 'an EAP secret for the user, with the shown password');
T::eq(hmu_without($XML, []), hmu_without($p['xml'], [$PSK]), 'nothing else in the configuration changed');
$again = hmu_plan($fw, $r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0, 'planning the applied configuration changes nothing (read-back)');
T::ok(!str_contains(json_encode(policy_plan_public($p)), $r['password']), 'the stored plan does not carry the password');
T::ok(policy_component_compat('ipsec_eap_user_add', 'opnsense')['supported'] && !policy_component_compat('ipsec_eap_user_add', 'pfsense')['supported'], 'OPNsense only');
// Refused or blocked at plan time.
$pg = hmu_plan($fw, $r['deployment_id'], hmu_with($XML, "/opnsense/OPNsense/Swanctl/remotes/remote[@uuid='44444444-aaaa-4bbb-8ccc-0000000000b1']", ['auth' => 'psk']));
T::ok(!$pg['ok'] && str_contains(implode(' ', $pg['errors']), 'signs users in changed'), 'a server whose sign-in changed is refused');
$taken = hmu_doc($XML);
(new DOMXPath($taken))->query("/opnsense/OPNsense/IPsec/preSharedKeys/preSharedKey/ident")->item(0)->nodeValue = 'alice';
$pb = hmu_plan($fw, $r['deployment_id'], $taken->saveXML());
T::ok(str_contains(implode(' ', $pb['blockers']), "'alice' already exists"), 'a name taken in the meantime blocks the plan');
$fwO = hmu_fw($XML);
$rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $r['deployment_id'])->fetchColumn();
$po = policy_plan(policy_base_config($fwO)['xml'], policy_context(platform_firewall($fwO), $rev)['ctx']);
T::ok(!$po['ok'] && str_contains(implode(' ', $po['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');
db()->prepare("UPDATE vpn_hand_made_secrets SET secret_enc = ? WHERE firewall_id = ? AND tunnel_ref LIKE 'eap:%'")->execute([opnmgr_encrypt('tampered'), $fw]);
$pt = hmu_plan($fw, $r['deployment_id']);
T::ok(!$pt['ok'] && str_contains(implode(' ', $pt['errors']), 'password is missing or was changed'), 'a replaced password is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('OpenVPN: certificate only');
$rc = vpn_hmu_add_user($F, 'openvpn', $I['cert'], ['username' => 'carol', 'endpoint' => 'vpn.example.net']);
$prof = $rc['profile'];
preg_match('#<cert>\n(.*?)\n</cert>#s', $prof, $mc);
preg_match('#<key>\n(.*?)\n</key>#s', $prof, $mk);
$crt = $mc[1] ?? '';
T::ok($rc['ok'] && $rc['password'] === '' && str_contains($prof, 'remote vpn.example.net 1194') && str_contains($prof, 'proto udp')
      && str_contains($prof, '<tls-crypt>') && str_contains($prof, 'data-ciphers AES-256-GCM:CHACHA20-POLY1305') && !str_contains($prof, 'auth-user-pass'),
      'a profile with the server address and port, TLS key and ciphers, no user name sign-in');
T::ok(openssl_x509_verify($crt, $ca['cert']) === 1 && vpn_ovpn_cert_cn($crt) === 'carol' && openssl_x509_check_private_key($crt, $mk[1] ?? ''),
      "its certificate is signed by the server's CA, named after the user, and matches the profile's key");
$pc = hmu_plan($fw, $rc['deployment_id']);
$CERT = "/opnsense/cert[descr='OPNManager VPN user carol (Road-Cert)']";
T::ok($pc['ok'] && !$pc['blockers'] && hmu_count($pc['xml'], $CERT) === 1 && hmu_x($pc['xml'], "{$CERT}/caref") === 'aaaaaaaaaaaa1' && hmu_x($pc['xml'], "{$CERT}/prv") === ''
      && trim(base64_decode((string)hmu_x($pc['xml'], "{$CERT}/crt"))) === trim($crt), 'the plan adds the certificate under the server\'s CA, without its key');
T::eq(hmu_without($XML, []), hmu_without($pc['xml'], [$CERT]), 'nothing else in the configuration changed (no user, the instance untouched)');
T::ok(hmu_plan($fw, $rc['deployment_id'], $pc['xml'])['change_count'] === 0, 'read-back changes nothing');

// ---------------------------------------------------------------------------------------------------------------------
T::group('OpenVPN: certificate and local user');
$rb = vpn_hmu_add_user($F, 'openvpn', $I['both'], ['username' => 'dave', 'endpoint' => 'vpn.example.net']);
T::ok($rb['ok'] && strlen($rb['password']) >= 16 && str_contains($rb['profile'], 'auth-user-pass') && str_contains($rb['profile'], 'remote vpn.example.net 1195'),
      'a password and a profile that asks for it');
$pu = hmu_plan($fw, $rb['deployment_id']);
$U = "/opnsense/system/user[name='dave']";
T::ok($pu['ok'] && !$pu['blockers'] && hmu_x($pu['xml'], "{$U}/scope") === 'user' && hmu_x($pu['xml'], "{$U}/priv") === '' && hmu_x($pu['xml'], "{$U}/shell") === ''
      && hmu_x($pu['xml'], "{$U}/uid") === '2001' && password_verify($rb['password'], (string)hmu_x($pu['xml'], "{$U}/password")),
      'a local user with no privileges and no shell, the next uid, and a hash of the shown password: ' . json_encode([$pu['errors'], $pu['blockers']]));
T::ok(hmu_count($pu['xml'], "/opnsense/cert[descr='OPNManager VPN user dave (Road-Both)']") === 1, 'and the client certificate');
T::eq(hmu_without($XML, []), hmu_without($pu['xml'], [$U, "/opnsense/cert[descr='OPNManager VPN user dave (Road-Both)']"]), 'nothing else changed');
T::ok(hmu_plan($fw, $rb['deployment_id'], $pu['xml'])['change_count'] === 0, 'read-back changes nothing');
$taken = hmu_with($XML, "/opnsense/system/user[name='ssh']", ['name' => 'dave']);
T::ok(str_contains(implode(' ', hmu_plan($fw, $rb['deployment_id'], $taken)['blockers']), "'dave' already exists"), 'a user name taken in the meantime blocks the plan');
$uidTaken = hmu_with($XML, "/opnsense/system/user[name='ssh']", ['uid' => '2001']);
T::ok(str_contains(implode(' ', hmu_plan($fw, $rb['deployment_id'], $uidTaken)['blockers']), 'user id 2001'), 'a user id taken in the meantime blocks the plan');
$caChanged = hmu_with($XML, "/opnsense/OPNsense/OpenVPN/Instances/Instance[@uuid='{$I['both']}']", ['ca' => 'aaaaaaaaaaaa2']);
T::ok(!hmu_plan($fw, $rb['deployment_id'], $caChanged)['ok'], 'a server whose CA changed is refused');
T::ok(str_contains($e(['username' => 'x1'], 'openvpn', $I['nokey']), 'no private key') && str_contains($e(['username' => 'x2'], 'openvpn', $I['radius']), 'RADIUS'),
      'servers that take no users here are refused when adding');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Secrets');
$db = json_encode([
    db()->query("SELECT content FROM policy_template_revisions r JOIN policy_templates t ON t.id = r.template_id WHERE t.name = 'VPN hand-made edits: firewall #{$fw}'")->fetchAll(PDO::FETCH_COLUMN),
    db()->query("SELECT plan_json FROM policy_deployment_targets WHERE firewall_id = {$fw}")->fetchAll(PDO::FETCH_COLUMN),
    db()->query("SELECT message, metadata FROM audit_log WHERE object_id = '{$fw}'")->fetchAll(PDO::FETCH_ASSOC),
]);
T::ok(!str_contains($db, $r['password']) && !str_contains($db, $rb['password']) && !str_contains($db, trim($mk[1] ?? 'none')), 'no password and no client key is stored');
T::ok(!str_contains($db, base64_encode($ca['key'])) && !str_contains($db, explode("\n", trim($ca['key']))[1]), "the CA's private key is not copied anywhere");
T::ok(!str_contains($db, (string)hmu_x($pu['xml'], "{$U}/password")), "the user's password hash is not in the revision, plan or audit log");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Wizard and page');
$US = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__hmu_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $US[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                  'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('m', 64)];
}
register_shutdown_function(function () use ($US) { foreach ($US as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$w2 = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $US['admin'], 'get' => ['firewall_id' => $fw]]);
T::ok(str_contains($w2['body'], 'data-vpn-type="ovpn:' . $I['cert'] . '"') && str_contains($w2['body'], 'data-vpn-type="ovpn:' . $I['both'] . '"')
      && str_contains($w2['body'], 'data-vpn-type="ipsec:' . $C['eap'] . '"'), 'step 2 offers the OpenVPN and IPsec servers that take users');
T::ok(!str_contains($w2['body'], 'data-vpn-type="ovpn:' . $I['radius'] . '"') && str_contains($w2['body'], 'RADIUS-Corp') && str_contains($w2['body'], 'Branch-Link')
      && str_contains($w2['body'], 'Not supported here'), 'and lists the others with the reason (RADIUS, site-to-site link)');
T::eq(1, substr_count($w2['body'], '>Road-Cert<'), 'each server is listed once');
$w3 = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $US['admin'], 'get' => ['firewall_id' => $fw, 'type' => 'ipsec:' . $C['eap']]]);
T::ok(str_contains($w3['body'], 'action="/vpn_hand_made_user.php"') && str_contains($w3['body'], 'name="kind" value="ipsec"') && str_contains($w3['body'], 'name="server" value="' . $C['eap'] . '"'),
      'step 3 posts to the user page with the server');
$post = ['csrf' => str_repeat('m', 64), 'firewall_id' => $fw, 'action' => 'add_user', 'kind' => 'openvpn', 'server' => $I['both'], 'username' => 'erin', 'endpoint' => 'vpn.example.net'];
$n1 = $deps();
$ro = call_endpoint('vpn_hand_made_user.php', ['session' => $US['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && $deps() === $n1, 'read-only users cannot add a user');
$bad = call_endpoint('vpn_hand_made_user.php', ['session' => $US['admin'], 'post' => ['csrf' => 'wrong'] + $post]);
T::ok($deps() === $n1 && str_contains($bad['body'], 'CSRF'), 'a request without the CSRF token changes nothing');
$ok = call_endpoint('vpn_hand_made_user.php', ['session' => $US['admin'], 'post' => $post]);
T::ok($deps() === $n1 + 1 && str_contains($ok['body'], 'id="hmu-password"') && str_contains($ok['body'], 'BEGIN PRIVATE KEY') && str_contains($ok['body'], 'Review the plan')
      && str_contains($ok['body'], 'data-client-apps="openvpn"'), 'an administrator gets the password and the profile once, and the plan');
$ok2 = call_endpoint('vpn_hand_made_user.php', ['session' => $US['admin'], 'post' => ['kind' => 'ipsec', 'server' => $C['eap'], 'username' => 'frank'] + $post]);
T::ok(str_contains($ok2['body'], 'Remote ID (server identity)') && str_contains($ok2['body'], 'id="hmu-ca"') && !str_contains($ok2['body'], 'PRIVATE KEY'),
      'an IPsec user gets the password, client settings and the CA certificate (no private key)');

exit(T::summary());
