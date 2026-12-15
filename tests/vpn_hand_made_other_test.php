<?php
/**
 * VPN Manager: editing IPsec tunnels and OpenVPN instances that were made by hand on the firewall
 * (roadmap vpn.hand_made_other), against the disposable database and a synthetic OPNsense configuration built from the
 * sanitized 26.7 fixture. No firewall is contacted.
 *
 * Proves: discovery of Swanctl connections, legacy phase 1/phase 2, MVC OpenVPN instances and legacy openvpn-client
 * (OPNManager's own objects excluded, no secret in the listing); validation (networks, hosts, ports, descriptions,
 * default routes, overlaps with the firewall's networks, with other tunnels, with the manager and the tunnel's own
 * endpoint, legacy limits, pre-shared key rules); the plan changes exactly the edited objects (XPath and C14N);
 * a new pre-shared key reaches the rendered configuration but never a plan, revision, page or the audit log, and is
 * stored encrypted; planning is idempotent; a tunnel that is gone, changed, owned by OPNManager, on another firewall,
 * or whose key row was tampered with is refused at plan time; pfSense is refused; read-only users and requests
 * without the CSRF token change nothing; a preview saves nothing.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_hand_made_other_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/hand_made_other.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'vpn-hmo-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-hmo-' . getmypid();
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
        db()->prepare("DELETE FROM audit_log WHERE action = 'vpn.hand_made.edit' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function hmo_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function hmo_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn(), $n]);
}
function hmo_fw(string $xml, string $family = 'opnsense'): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 40);
    $cols = ['hostname' => 'hmo-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    hmo_backup($id, $xml);
    return $id;
}
function hmo_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function hmo_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function hmo_x(string $xml, string $q): ?string {
    $n = (new DOMXPath(hmo_doc($xml)))->query($q)->item(0);
    return $n ? $n->textContent : null;
}
function hmo_count(string $xml, string $q): int { return (new DOMXPath(hmo_doc($xml)))->query($q)->length; }
/** Replace the element at $path (or append under its parent) with an XML fragment. */
function hmo_put(DOMDocument $d, string $parentPath, string $tag, string $fragment): void {
    $x = new DOMXPath($d);
    $parent = $x->query($parentPath)->item(0);
    foreach ($x->query($tag, $parent) as $old) { $parent->removeChild($old); }
    $f = $d->createDocumentFragment();
    $f->appendXML($fragment);
    $parent->appendChild($f);
}
/** Set fields of the element at an XPath, for fixture variants. */
function hmo_with(string $xml, string $q, array $fields): string {
    $d = hmo_doc($xml);
    $n = (new DOMXPath($d))->query($q)->item(0);
    foreach ($fields as $f => $v) {
        $c = (new DOMXPath($d))->query($f, $n)->item(0);
        while ($c->firstChild) { $c->removeChild($c->firstChild); }
        $c->appendChild($d->createTextNode($v));
    }
    return $d->saveXML();
}

hmo_setting('policy_manager_source_ips', '10.50.0.5');
hmo_setting('policy_max_backup_age_minutes', '60');
hmo_setting('policy_apply_lab_firewall_ids', '');

$C1 = '4f1c2d3e-1111-4aaa-8bbb-000000000001';   // hand-made Swanctl connection, PSK
$C2 = '4f1c2d3e-2222-4aaa-8bbb-000000000002';   // hand-made Swanctl connection, certificates
$K1 = '4f1c2d3e-1111-4aaa-8bbb-0000000000c1';
$K2 = '4f1c2d3e-1111-4aaa-8bbb-0000000000c2';
$P1 = '4f1c2d3e-1111-4aaa-8bbb-0000000000f1';
$I1 = '5e2d3c4b-1111-4ccc-9ddd-000000000001';   // hand-made OpenVPN server instance
$I2 = '5e2d3c4b-2222-4ccc-9ddd-000000000002';   // hand-made OpenVPN client instance
$OWN_C = policy_uuid(9999, 'ipsec_s2s_1');     // as OPNManager would create them (version 5)
$OWN_I = policy_uuid(9999, 'ovpns2s_1');
$OLD_PSK = 'FIXTURE-IPSEC-PSK-OLD-MUST-NEVER-APPEAR';
$LEG_PSK = 'FIXTURE-LEGACY-PSK-MUST-NEVER-APPEAR';
$OVPN_KEY = 'FIXTURE-OVPN-STATIC-KEY-MUST-NEVER-APPEAR';
$LEG_OVPN_KEY = 'FIXTURE-LEGACY-OVPN-KEY-MUST-NEVER-APPEAR';
$NEW_PSK = 'Rotated-psk-' . bin2hex(random_bytes(12));

$d = hmo_doc(file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml"));
$conn = fn($u, $desc, $remote) => "<Connection uuid=\"{$u}\"><enabled>1</enabled><proposals>aes256-sha256-modp2048</proposals><unique>no</unique><aggressive>0</aggressive>"
    . "<version>2</version><mobike>1</mobike><local_addrs/><remote_addrs>{$remote}</remote_addrs><encap>0</encap><dpd_delay>30</dpd_delay>"
    . "<description>{$desc}</description></Connection>";
$auth = fn($tag, $u, $c, $a, $id) => "<{$tag} uuid=\"{$u}\"><enabled>1</enabled><connection>{$c}</connection><round>0</round><auth>{$a}</auth><id>{$id}</id>"
    . "<description/></{$tag}>";
$child = fn($u, $c, $l, $r, $desc) => "<child uuid=\"{$u}\"><enabled>1</enabled><connection>{$c}</connection><esp_proposals>default</esp_proposals>"
    . "<start_action>start</start_action><mode>tunnel</mode><policies>1</policies><local_ts>{$l}</local_ts><remote_ts>{$r}</remote_ts><description>{$desc}</description></child>";
hmo_put($d, '/opnsense/OPNsense/Swanctl', 'Connections', '<Connections>' . $conn($C1, 'Partner-A', '198.51.100.10') . $conn($C2, 'Partner-Cert', '198.51.100.30')
    . $conn($OWN_C, 'OPNManager link', '198.51.100.40') . '</Connections>');
hmo_put($d, '/opnsense/OPNsense/Swanctl', 'locals', '<locals>' . $auth('local', '4f1c2d3e-1111-4aaa-8bbb-0000000000a1', $C1, 'psk', 'fw.example.net')
    . $auth('local', '4f1c2d3e-2222-4aaa-8bbb-0000000000a2', $C2, 'pubkey', 'fw.example.net') . '</locals>');
hmo_put($d, '/opnsense/OPNsense/Swanctl', 'remotes', '<remotes>' . $auth('remote', '4f1c2d3e-1111-4aaa-8bbb-0000000000b1', $C1, 'psk', '198.51.100.10')
    . $auth('remote', '4f1c2d3e-2222-4aaa-8bbb-0000000000b2', $C2, 'pubkey', 'partner.example.org') . '</remotes>');
hmo_put($d, '/opnsense/OPNsense/Swanctl', 'children', '<children>' . $child($K1, $C1, '10.0.0.0/24', '172.16.10.0/24', 'Partner-A-net')
    . $child($K2, $C1, '10.0.0.0/24', '172.16.11.0/24', 'Partner-A-net2') . $child('4f1c2d3e-2222-4aaa-8bbb-0000000000c3', $C2, '10.0.0.0/24', '172.16.20.0/24', 'Cert-net')
    . '</children>');
hmo_put($d, '/opnsense/OPNsense/IPsec', 'preSharedKeys', "<preSharedKeys><preSharedKey uuid=\"{$P1}\"><ident>fw.example.net</ident><remote_ident>198.51.100.10</remote_ident>"
    . "<keyType>PSK</keyType><Key>{$OLD_PSK}</Key><description/></preSharedKey></preSharedKeys>");
$inst = fn($u, $role, $vpnid, $port, $server, $remote, $route, $desc) => "<Instance uuid=\"{$u}\"><vpnid>{$vpnid}</vpnid><enabled>1</enabled><dev_type>tun</dev_type>"
    . "<verb>3</verb><proto>udp</proto><port>{$port}</port><topology>subnet</topology><remote>{$remote}</remote><role>{$role}</role><server>{$server}</server>"
    . "<route>{$route}</route><cert>60a1b2c3d4e5f</cert><ca>60a1b2c3d4e60</ca><tls_key>5e2d3c4b-9999-4ccc-9ddd-000000000009</tls_key><description>{$desc}</description></Instance>";
hmo_put($d, '/opnsense/OPNsense/OpenVPN', 'Instances', '<Instances>' . $inst($I1, 'server', 1, '1194', '10.8.0.0/24', '', '172.18.0.0/24', 'Road-Server')
    . $inst($I2, 'client', 2, '', '', 'vpn.example.org:1195', '172.19.0.0/24', 'Branch-Client')
    . $inst($OWN_I, 'server', 4, '1197', '10.8.4.0/30', '', '172.21.0.0/24', 'OPNManager link') . '</Instances>');
hmo_put($d, '/opnsense/OPNsense/OpenVPN', 'StaticKeys', "<StaticKeys><StaticKey uuid=\"5e2d3c4b-9999-4ccc-9ddd-000000000009\"><mode>crypt</mode><key>{$OVPN_KEY}</key>"
    . '<description>tls</description></StaticKey></StaticKeys>');
hmo_put($d, '/opnsense', 'ipsec', "<ipsec><phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><remote-gateway>203.0.113.60</remote-gateway>"
    . "<protocol>inet</protocol><myid_type>myaddress</myid_type><myid_data/><peerid_type>peeraddress</peerid_type><peerid_data/>"
    . "<authentication_method>pre_shared_key</authentication_method><pre-shared-key>{$LEG_PSK}</pre-shared-key><descr>Legacy-B</descr></phase1>"
    . '<phase2><ikeid>1</ikeid><uniqid>5f0c0002b</uniqid><mode>tunnel</mode><localid><type>lan</type></localid>'
    . '<remoteid><type>network</type><address>172.17.0.0</address><netbits>24</netbits></remoteid><descr>Legacy-B-lan</descr></phase2>'
    . '<phase2><ikeid>1</ikeid><uniqid>5f0c0003c</uniqid><mode>tunnel</mode><localid><type>network</type><address>10.0.0.0</address><netbits>24</netbits></localid>'
    . '<remoteid><type>network</type><address>172.17.1.0</address><netbits>24</netbits></remoteid><descr>Legacy-B-net</descr></phase2></ipsec>');
hmo_put($d, '/opnsense', 'openvpn', "<openvpn><openvpn-client><vpnid>3</vpnid><mode>p2p_shared_key</mode><protocol>UDP4</protocol><dev_mode>tun</dev_mode>"
    . "<interface>wan</interface><server_addr>192.0.2.80</server_addr><server_port>1194</server_port><shared_key>{$LEG_OVPN_KEY}</shared_key>"
    . '<tunnel_network>10.9.0.0/30</tunnel_network><remote_network>172.20.0.0/24</remote_network><description>Legacy-Client</description></openvpn-client></openvpn>');
$XML = $d->saveXML();
$SECRETS = [$OLD_PSK, $LEG_PSK, $OVPN_KEY, $LEG_OVPN_KEY];
$noSecret = function (string $s) use (&$SECRETS, &$NEW_PSK): bool {
    foreach (array_merge($SECRETS, [$NEW_PSK]) as $k) { if (str_contains($s, $k)) { return false; } }
    return true;
};

// ---------------------------------------------------------------------------------------------------------------------
T::group('Discovery');
$fw = hmo_fw($XML);
$F = platform_firewall($fw);
$l = vpn_hmo_tunnels($F);
T::ok($l['ok'] && array_column($l['ipsec'], 'ref') === [$C1, $C2, 'ikeid:1'], 'hand-made IPsec tunnels: two Swanctl connections and a legacy phase 1: ' . json_encode(array_column($l['ipsec'], 'ref')));
T::ok(array_column($l['openvpn'], 'ref') === [$I1, $I2, 'openvpn-client:3'], 'hand-made OpenVPN: two instances and a legacy client: ' . json_encode(array_column($l['openvpn'], 'ref')));
T::ok(!in_array($OWN_C, array_column($l['ipsec'], 'ref'), true) && !in_array($OWN_I, array_column($l['openvpn'], 'ref'), true), "OPNManager's own connection and instance are not listed");
$t1 = $l['ipsec'][0];
T::ok($t1['name'] === 'Partner-A' && $t1['remote_host'] === '198.51.100.10' && $t1['remote_editable'] && $t1['layout'] === 'mvc'
      && array_column($t1['children'], 'ref') === [$K1, $K2] && $t1['children'][0]['remote'] === ['172.16.10.0/24'] && $t1['psk']['rotatable'] && $t1['psk']['ref'] === $P1,
      'a Swanctl connection with its gateway, children, networks and its pre-shared key entry');
T::ok(!$l['ipsec'][1]['psk']['rotatable'] && str_contains($l['ipsec'][1]['psk']['reason'], 'pre-shared key'), 'a certificate tunnel has no key to rotate');
$tl = $l['ipsec'][2];
T::ok($tl['layout'] === 'legacy' && $tl['remote_host'] === '203.0.113.60' && $tl['psk']['rotatable'] && $tl['children'][0]['local'] === null
      && $tl['children'][0]['local_label'] === 'lan subnet' && $tl['children'][1]['remote'] === ['172.17.1.0/24'],
      'a legacy phase 1 with its phase 2 networks (an interface subnet is shown, not editable)');
[$o1, $o2, $o3] = $l['openvpn'];
T::ok($o1['role'] === 'server' && $o1['tunnel_network'] === '10.8.0.0/24' && $o1['tunnel_editable'] && !$o1['remote_editable']
      && $o2['role'] === 'client' && $o2['remote_host'] === 'vpn.example.org' && $o2['remote_port'] === '1195' && $o2['remote_editable'] && !$o2['tunnel_editable']
      && $o3['layout'] === 'legacy' && $o3['remote_host'] === '192.0.2.80' && $o3['tunnel_network'] === '10.9.0.0/30' && $o3['remote_networks'] === ['172.20.0.0/24'],
      'OpenVPN server, client (host and port split) and legacy client');
T::ok($noSecret(json_encode($l)), 'no key or pre-shared key is part of the listing');
$fwP = hmo_fw(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"), 'pfsense');
$lp = vpn_hmo_tunnels(platform_firewall($fwP));
T::ok(!$lp['ok'] && !$lp['ipsec'] && !$lp['openvpn'] && !vpn_hmo_validate(platform_firewall($fwP), 'ikeid:1', ['description' => 'x'])['ok'], 'pfSense firewalls are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$ip = ['enabled' => '1', 'description' => 'Partner-A', 'remote_host' => '198.51.100.10',
       'child_local' => [$K1 => '10.0.0.0/24', $K2 => '10.0.0.0/24'], 'child_remote' => [$K1 => '172.16.10.0/24', $K2 => '172.16.11.0/24']];
$vi = fn(array $in, string $ref = '') => vpn_hmo_validate($F, $ref ?: $C1, array_replace_recursive($ip, $in));
$ei = fn(array $in, string $ref = '') => implode(' | ', $vi($in, $ref)['errors']);
T::ok(str_contains($ei([]), 'Nothing was changed'), 'an edit that changes nothing is refused');
T::ok($vi(['child_remote' => [$K1 => '172.16.10.0/24, 172.16.12.0/24']])['ok'], 'adding a free remote network passes: ' . $ei(['child_remote' => [$K1 => '172.16.10.0/24, 172.16.12.0/24']]));
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.1/24']]), 'network-aligned') && str_contains($ei(['child_remote' => [$K1 => 'nope']]), 'not an address'),
      'misaligned or malformed networks are refused');
T::ok(str_contains($ei(['child_remote' => [$K1 => '']]), 'at least one') && str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24,172.16.10.0/24']]), 'listed twice'),
      'an empty or duplicated network list is refused');
T::ok(str_contains($ei(['remote_host' => 'bad host!']), 'not an IP address or host name') && str_contains($ei(['remote_host' => '']), 'Remote gateway'),
      'a malformed or empty remote gateway is refused');
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 0.0.0.0/0']]), 'default route'), 'a default route cannot be added');
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 10.0.0.128/25']]), "this firewall's lan network"), "a network overlapping the firewall's LAN is refused");
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 192.168.22.0/24']]), "WireGuard peer 'example.net_DC'"), 'a network a WireGuard peer routes is refused');
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 172.17.0.0/16']]), "IPsec tunnel 'Legacy-B"), 'a network a legacy IPsec tunnel routes is refused');
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 172.19.0.0/24']]), "OpenVPN instance 'Branch-Client'"), 'a network an OpenVPN instance routes is refused');
T::ok(!str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 172.16.20.0/24']]), "'Partner-A-net2'")
      && str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 172.16.20.0/24']]), "'Cert-net'"), "another connection's child is a conflict");
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 10.50.0.0/24']]), '10.50.0.5'), "a network containing the manager's address is refused");
T::ok(str_contains($ei(['child_remote' => [$K1 => '172.16.10.0/24, 198.51.100.0/24']]), 'own remote endpoint'), "a network containing the tunnel's own gateway is refused");
T::ok(str_contains($ei(['remote_host' => '198.51.100.30']), "'Partner-Cert' on this firewall already connects"), 'a gateway another connection already uses is refused');
T::ok(str_contains($ei(['description' => 'x [opnmgr:tpl=1:obj=a]']), 'reserved') && str_contains($ei(['description' => "bad\x01"]), 'printable'),
      'a description may not carry an ownership marker or control characters');
T::ok(str_contains($ei(['new_psk' => 'short', 'new_psk_confirm' => 'short']), '20 to 128') && !str_contains($ei(['new_psk' => 'short', 'new_psk_confirm' => 'short']), 'short |'),
      'a short pre-shared key is refused (and not echoed)');
T::ok(str_contains($ei(['new_psk' => $NEW_PSK, 'new_psk_confirm' => $NEW_PSK . 'x']), 'differ') && !str_contains($ei(['new_psk' => $NEW_PSK, 'new_psk_confirm' => 'y']), $NEW_PSK),
      'two different key entries are refused, without echoing the key');
$certIn = ['enabled' => '1', 'description' => 'Partner-Cert', 'remote_host' => '198.51.100.30', 'child_local' => ['4f1c2d3e-2222-4aaa-8bbb-0000000000c3' => '10.0.0.0/24'],
           'child_remote' => ['4f1c2d3e-2222-4aaa-8bbb-0000000000c3' => '172.16.20.0/24'], 'new_psk' => $NEW_PSK, 'new_psk_confirm' => $NEW_PSK];
T::ok(str_contains(implode(' ', vpn_hmo_validate($F, $C2, $certIn)['errors']), 'cannot be changed here'), 'a certificate tunnel cannot get a pre-shared key');
$fwM = hmo_fw(hmo_with($XML, "//Connection[@uuid='{$C1}']", ['remote_addrs' => 'Partner.Example.org']));
$vm = vpn_hmo_validate(platform_firewall($fwM), $C1, array_replace_recursive($ip, ['remote_host' => 'Partner.Example.org', 'description' => 'Partner-A-M']));
T::ok($vm['ok'] && count($vm['changes']) === 1 && array_keys($vm['changes'][0]['fields']) === ['description'],
      'a gateway written in mixed case and left alone is not a change: ' . json_encode([$vm['errors'], $vm['changes']]));
$pv = $vi(['new_psk' => $NEW_PSK, 'new_psk_confirm' => $NEW_PSK]);
T::ok($pv['ok'] && $noSecret(json_encode($pv['changes'])) && ($pv['changes'][0]['fields']['Key'] ?? null) === ['(hidden)', '(new key)'],
      'a key rotation alone is a valid edit; the preview shows it masked: ' . json_encode($pv['changes']));
// Legacy limits.
$tLeg = vpn_hmo_tunnel($F, 'ikeid:1');
T::ok(str_contains(implode(' ', policy_hmo_ipsec_check_values(['description' => 'Legacy-B', 'remote_host' => '203.0.113.60', 'psk' => null,
      'children' => ['5f0c0002b' => ['local' => ['10.0.0.0/24']]]], $tLeg)), 'not editable here'), "a legacy interface-subnet identity is not editable");
$legIn = ['enabled' => '1', 'description' => 'Legacy-B', 'remote_host' => '203.0.113.60', 'child_remote' => ['5f0c0002b' => '172.17.0.0/24', '5f0c0003c' => '172.17.1.0/24, 172.17.2.0/24'],
          'child_local' => ['5f0c0003c' => '10.0.0.0/24']];
T::ok(str_contains(implode(' ', vpn_hmo_validate($F, 'ikeid:1', $legIn)['errors']), 'exactly one'), 'a legacy phase 2 keeps exactly one network per side');
// OpenVPN.
$ov = ['enabled' => '1', 'description' => 'Branch-Client', 'remote_host' => 'vpn.example.org', 'remote_port' => '1195', 'tunnel_network' => '', 'remote_networks' => '172.19.0.0/24'];
$eo = fn(array $in, string $ref = '') => implode(' | ', vpn_hmo_validate($F, $ref ?: $I2, $in + $ov)['errors']);
T::ok(str_contains($eo(['remote_port' => '70000']), '1 to 65535') && str_contains($eo(['remote_host' => 'bad host!']), 'not an IP address'), 'ports and hosts are checked');
T::ok(str_contains($eo(['remote_networks' => '172.19.0.0/24, 10.0.0.0/16']), "lan network") && str_contains($eo(['remote_networks' => '172.19.0.0/24, 172.16.11.0/24']), "'Partner-A-net2'"),
      'remote networks overlapping the LAN or an IPsec child are refused');
$srv = ['enabled' => '1', 'description' => 'Road-Server', 'remote_host' => '', 'remote_port' => '', 'tunnel_network' => '10.8.0.0/24', 'remote_networks' => '172.18.0.0/24'];
$es = fn(array $in) => implode(' | ', vpn_hmo_validate($F, $I1, $in + $srv)['errors']);
T::ok(str_contains($es(['tunnel_network' => '10.8.0.0/31']), '/16 to /30') && str_contains($es(['tunnel_network' => '10.0.0.0/24']), 'lan network')
      && str_contains($es(['tunnel_network' => '10.9.0.0/29']), "'Legacy-Client'"), 'a tunnel network must be /16-/30 and free');
T::ok(str_contains($es(['remote_host' => 'srv.example.org']), 'no remote host'), 'a server has no remote host to change');

// ---------------------------------------------------------------------------------------------------------------------
T::group('IPsec (Swanctl): the plan changes exactly the edited objects');
$edit = ['enabled' => '1', 'description' => 'Partner-A2', 'remote_host' => '198.51.100.11', 'child_remote' => [$K1 => '172.16.10.0/24, 172.16.12.0/24'],
         'new_psk' => $NEW_PSK, 'new_psk_confirm' => $NEW_PSK];
$r = vpn_hmo_edit($F, $C1, array_replace_recursive($ip, $edit));
T::ok($r['ok'] && $r['deployment_id'] > 0, 'the edit is planned as a deployment: ' . implode('; ', $r['errors']));
$dep = db()->query('SELECT d.*, t.managed_by FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::ok($dep['managed_by'] === 'vpn_hand_made' && array_map('intval', $targets) === [$fw], "it belongs to the firewall's hand-made template and targets that firewall only");
$revContent = (string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn();
$sec = db()->query("SELECT secret_enc FROM vpn_hand_made_secrets WHERE firewall_id = {$fw}")->fetchAll(PDO::FETCH_COLUMN);
T::ok($noSecret($revContent) && count($sec) === 1 && !str_contains($sec[0], $NEW_PSK) && opnmgr_decrypt($sec[0]) === $NEW_PSK
      && str_contains($revContent, hash('sha256', $sec[0])), 'the revision carries the key row and its fingerprint, not the key; the row is encrypted');
$p = hmo_plan($fw, (int)$r['deployment_id']);
$kinds = array_column($p['changes'], 'kind');
sort($kinds);
T::ok($p['ok'] && !$p['blockers'] && $kinds === ['ipsec_child', 'ipsec_connection', 'ipsec_psk'], 'the plan is clean: connection, one child, the key: '
      . json_encode([$p['errors'], $p['blockers'], $kinds]));
$C = "/opnsense/OPNsense/Swanctl/Connections/Connection[@uuid='{$C1}']";
T::ok(hmo_x($p['xml'], "{$C}/description") === 'Partner-A2' && hmo_x($p['xml'], "{$C}/remote_addrs") === '198.51.100.11' && hmo_x($p['xml'], "{$C}/enabled") === '1'
      && hmo_x($p['xml'], "/opnsense/OPNsense/Swanctl/children/child[@uuid='{$K1}']/remote_ts") === '172.16.10.0/24,172.16.12.0/24'
      && hmo_x($p['xml'], "/opnsense/OPNsense/Swanctl/children/child[@uuid='{$K2}']/remote_ts") === '172.16.11.0/24',
      'the connection and the edited child have the new values; the other child is untouched (XPath)');
T::ok(hmo_x($p['xml'], "/opnsense/OPNsense/IPsec/preSharedKeys/preSharedKey[@uuid='{$P1}']/Key") === $NEW_PSK
      && hmo_x($p['xml'], "/opnsense/OPNsense/IPsec/preSharedKeys/preSharedKey[@uuid='{$P1}']/ident") === 'fw.example.net'
      && hmo_x($p['xml'], "/opnsense/OPNsense/Swanctl/remotes/remote[@uuid='4f1c2d3e-1111-4aaa-8bbb-0000000000b1']/id") === '198.51.100.10',
      'the rendered configuration has the new key for the same identities; identities are not changed');
$before = hmo_doc(policy_base_config($fw)['xml']);
$after = hmo_doc($p['xml']);
foreach (["//Connection[@uuid='{$C1}']", "//child[@uuid='{$K1}']", "//preSharedKey[@uuid='{$P1}']"] as $q) {
    $orig = $after->importNode((new DOMXPath($before))->query($q)->item(0), true);
    $tgt = (new DOMXPath($after))->query($q)->item(0);
    $tgt->parentNode->replaceChild($orig, $tgt);
}
T::ok($after->documentElement->C14N() === $before->documentElement->C14N(), 'nothing else in the configuration changed (C14N with the three edited nodes put back)');
$pub = json_encode(policy_plan_public($p));
$psk = array_values(array_filter($p['changes'], fn($c) => $c['kind'] === 'ipsec_psk'))[0];
T::ok($noSecret($pub) && $psk['fields']['Key'] === ['(hidden)', '(new key)'], 'no key reaches the stored plan; the key change is shown masked');
T::ok(in_array('ipsec', $p['sync_items'], true), 'the plan names the IPsec section for HA sync');
T::ok((bool)array_filter($p['warnings'], fn($w) => str_contains($w, "identity is still 198.51.100.10")), 'a warning says the remote identity still names the old gateway');
$again = hmo_plan($fw, (int)$r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && !$again['blockers'], 'planning against the applied configuration changes nothing (read-back verification)');
$audit = db()->query("SELECT message, metadata FROM audit_log WHERE action = 'vpn.hand_made.edit' AND object_id = '{$fw}' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($audit && str_contains($audit['message'], 'new pre-shared key') && str_contains((string)$audit['metadata'], '172.16.12.0/24')
      && str_contains((string)$audit['metadata'], '"new_key":true') && $noSecret($audit['message'] . $audit['metadata']), 'the edit is audited with the changes, without any key');
T::ok(policy_deployment_impact(json_decode($revContent, true), 1) === 'a change to a hand-made VPN tunnel', 'an edit of a hand-made tunnel is high impact for two-person approval');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Legacy IPsec and OpenVPN edits');
$lr = vpn_hmo_edit($F, 'ikeid:1', ['enabled' => '', 'description' => 'Legacy-B', 'remote_host' => 'partner-b.example.net',
                                   'child_remote' => ['5f0c0002b' => '172.17.0.0/24', '5f0c0003c' => '172.17.3.0/24'], 'child_local' => ['5f0c0003c' => '10.0.0.0/24']]);
$lp = hmo_plan($fw, (int)$lr['deployment_id']);
$P2 = "/opnsense/ipsec/phase2[uniqid='5f0c0003c']";
T::ok($lr['ok'] && $lp['ok'] && !$lp['blockers'] && hmo_count($lp['xml'], "/opnsense/ipsec/phase1[ikeid='1']/disabled") === 1
      && hmo_x($lp['xml'], "/opnsense/ipsec/phase1[ikeid='1']/remote-gateway") === 'partner-b.example.net'
      && hmo_x($lp['xml'], "{$P2}/remoteid/address") === '172.17.3.0' && hmo_x($lp['xml'], "{$P2}/remoteid/netbits") === '24'
      && hmo_x($lp['xml'], "/opnsense/ipsec/phase1[ikeid='1']/pre-shared-key") === $LEG_PSK
      && hmo_x($lp['xml'], "/opnsense/ipsec/phase2[uniqid='5f0c0002b']/localid/type") === 'lan',
      'legacy: phase 1 disabled with a new gateway, one phase 2 network changed; its key and the other phase 2 untouched: ' . json_encode([$lr['errors'], $lp['errors'], $lp['blockers']]));
T::ok(hmo_x($lp['xml'], "{$C}/description") === 'Partner-A', 'each edit is its own revision: the earlier Swanctl edit is not re-applied');
$or = vpn_hmo_edit($F, $I2, ['enabled' => '1', 'description' => 'Branch-Client', 'remote_host' => 'vpn2.example.org', 'remote_port' => '1196', 'tunnel_network' => '',
                             'remote_networks' => '172.19.0.0/24, 172.19.1.0/24']);
$op = hmo_plan($fw, (int)$or['deployment_id']);
$I = "/opnsense/OPNsense/OpenVPN/Instances/Instance[@uuid='{$I2}']";
T::ok($or['ok'] && $op['ok'] && !$op['blockers'] && hmo_x($op['xml'], "{$I}/remote") === 'vpn2.example.org:1196' && hmo_x($op['xml'], "{$I}/route") === '172.19.0.0/24,172.19.1.0/24'
      && hmo_x($op['xml'], "{$I}/cert") === '60a1b2c3d4e5f' && hmo_x($op['xml'], "{$I}/port") === '' && $op['change_count'] === 1 && in_array('openvpn', $op['sync_items'], true),
      'OpenVPN client: remote host and port and routes changed; certificate untouched: ' . json_encode([$or['errors'], $op['errors'], $op['blockers']]));
$sr = vpn_hmo_edit($F, $I1, ['tunnel_network' => '10.8.8.0/24'] + $srv);
$sp = hmo_plan($fw, (int)$sr['deployment_id']);
T::ok($sr['ok'] && $sp['ok'] && hmo_x($sp['xml'], "/opnsense/OPNsense/OpenVPN/Instances/Instance[@uuid='{$I1}']/server") === '10.8.8.0/24'
      && hmo_x($sp['xml'], "/opnsense/OPNsense/OpenVPN/Instances/Instance[@uuid='{$I1}']/port") === '1194', 'OpenVPN server: the tunnel network changes, the listen port does not');
$gr = vpn_hmo_edit($F, 'openvpn-client:3', ['enabled' => '', 'description' => 'Legacy-Client', 'remote_host' => '192.0.2.81', 'remote_port' => '1194',
                                           'tunnel_network' => '10.9.0.4/30', 'remote_networks' => '172.20.0.0/24']);
$gp = hmo_plan($fw, (int)$gr['deployment_id']);
$G = "/opnsense/openvpn/openvpn-client[vpnid='3']";
T::ok($gr['ok'] && $gp['ok'] && hmo_count($gp['xml'], "{$G}/disable") === 1 && hmo_x($gp['xml'], "{$G}/server_addr") === '192.0.2.81'
      && hmo_x($gp['xml'], "{$G}/tunnel_network") === '10.9.0.4/30' && hmo_x($gp['xml'], "{$G}/shared_key") === $LEG_OVPN_KEY && $noSecret(json_encode(policy_plan_public($gp))),
      'legacy OpenVPN client: disabled, new server address and tunnel network; its key untouched and not in the plan');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Refused at plan time');
$baseXml = policy_base_config($fw)['xml'];
$gone = hmo_doc($baseXml);
$n = (new DOMXPath($gone))->query("//Connection[@uuid='{$C1}']")->item(0);
$n->parentNode->removeChild($n);
$pg = hmo_plan($fw, (int)$r['deployment_id'], $gone->saveXML());
T::ok(!$pg['ok'] && str_contains(implode(' ', $pg['errors']), 'is not in this firewall') && $pg['xml'] === null, 'a tunnel that is no longer in the backup is refused, nothing is rendered');
$pc = hmo_plan($fw, (int)$r['deployment_id'], hmo_with($baseXml, "//remote[@uuid='4f1c2d3e-1111-4aaa-8bbb-0000000000b1']", ['id' => 'other.example.org']));
T::ok(!$pc['ok'] && str_contains(implode(' ', $pc['errors']), 'changed on the firewall'), 'a tunnel whose identities changed after the edit is refused');
$po = hmo_plan($fw, (int)$or['deployment_id'], hmo_with($baseXml, "//Instance[@uuid='{$I2}']", ['cert' => '70ffffffffff1']));
T::ok(!$po['ok'] && str_contains(implode(' ', $po['errors']), 'changed on the firewall'), 'an instance with another certificate is refused');
$pb = hmo_plan($fw, (int)$or['deployment_id'], hmo_with($baseXml, "//Instance[@uuid='{$I1}']", ['route' => '172.19.1.0/25']));
T::ok($pb['ok'] && str_contains(implode(' ', $pb['blockers']), "'Road-Server'"), 'a network that became taken after the edit blocks the plan when it is re-planned');
$fwOther = hmo_fw($XML);
$po2 = policy_plan(policy_base_config($fwOther)['xml'], policy_context(platform_firewall($fwOther), (int)$dep['revision_id'])['ctx']);
T::ok(!$po2['ok'] && str_contains(implode(' ', $po2['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');
$ctx = policy_context($F, (int)$dep['revision_id'])['ctx'];
$ctxOwn = $ctx;
$ctxOwn['content']['components'][0]['tunnel_ref'] = $OWN_C;
$ctxOwn['content']['components'][0]['psk_secret_id'] = 0;
$pw = policy_plan($baseXml, $ctxOwn);
T::ok(!$pw['ok'] && str_contains(implode(' ', $pw['errors']), 'created by OPNManager'), "a connection OPNManager created is refused by the planner");
db()->prepare('UPDATE vpn_hand_made_secrets SET secret_enc = ? WHERE firewall_id = ?')->execute([opnmgr_encrypt('Another-key-' . bin2hex(random_bytes(10))), $fw]);
$pt = hmo_plan($fw, (int)$r['deployment_id']);
T::ok(!$pt['ok'] && str_contains(implode(' ', $pt['errors']), 'missing or was changed') && $noSecret(json_encode($pt['errors'])), 'a key row changed after the edit is refused');
$ctxBad = $ctx;
$ctxBad['content']['components'][0]['psk_secret_id'] = 0;
$ctxBad['content']['components'][0]['children'] = [['ref' => $K1, 'remote' => ['172.16.10.0/24', '0.0.0.0/0']]];
$pd = policy_plan($baseXml, $ctxBad);
T::ok(str_contains(implode(' ', $pd['blockers']), 'default route'), 'the planner itself blocks a default route that was not there');
T::ok(!policy_component_compat('ipsec_tunnel_edit', 'pfsense')['supported'] && policy_component_compat('ipsec_tunnel_edit', 'opnsense')['supported']
      && !policy_component_compat('openvpn_instance_edit', 'pfsense')['supported'] && policy_component_compat('openvpn_instance_edit', 'opnsense')['supported'],
      'both components are OPNsense only');
T::ok(!empty(policy_component_catalog()['ipsec_tunnel_edit']['internal']) && !empty(policy_component_catalog()['openvpn_instance_edit']['internal']),
      'both components are internal (not offered in the template editor)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$fw2 = hmo_fw($XML);
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__hmo_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fw2]]);
T::ok(str_contains($pg['body'], 'IPsec and OpenVPN tunnels set up on the firewall') && str_contains($pg['body'], 'Partner-A') && str_contains($pg['body'], 'Legacy-Client')
      && str_contains($pg['body'], '/vpn_hand_made_tunnel.php?firewall_id=' . $fw2 . '&amp;ref=' . $C1) && str_contains($pg['body'], 'ref=ikeid%3A1'),
      'the VPN tab lists hand-made IPsec and OpenVPN tunnels with an Edit action');
T::ok($noSecret($pg['body']), 'the VPN tab shows no key');
$pr = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fw2]]);
T::ok(str_contains($pr['body'], 'Partner-A') && !str_contains($pr['body'], '/vpn_hand_made_tunnel.php'), 'read-only users see the tunnels without the Edit action');
$form = call_endpoint('vpn_hand_made_tunnel.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw2, 'ref' => $C1]]);
T::ok(str_contains($form['body'], 'name="child_remote[' . $K1 . ']"') && str_contains($form['body'], '172.16.10.0/24') && str_contains($form['body'], 'name="new_psk"')
      && $noSecret($form['body']), 'the IPsec form is filled from the newest backup, with an empty key field and no key');
$formO = call_endpoint('vpn_hand_made_tunnel.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw2, 'ref' => 'openvpn-client:3']]);
T::ok(str_contains($formO['body'], 'name="remote_networks"') && str_contains($formO['body'], '192.0.2.80') && $noSecret($formO['body']), 'the OpenVPN form, without keys');
$post = ['csrf' => str_repeat('k', 64), 'firewall_id' => $fw2, 'ref' => $C1] + array_replace_recursive($ip, ['description' => 'Partner-A3', 'new_psk' => $NEW_PSK, 'new_psk_confirm' => $NEW_PSK]);
$count = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$secrets = fn() => (int)db()->query('SELECT COUNT(*) FROM vpn_hand_made_secrets')->fetchColumn();
$n0 = $count();
$s0 = $secrets();
$ro = call_endpoint('vpn_hand_made_tunnel.php', ['session' => $U['readonly'], 'post' => ['action' => 'edit'] + $post]);
T::ok(in_array($ro['status'], [302, 403], true) && $count() === $n0 && $secrets() === $s0, 'read-only users cannot plan an edit (server-side)');
$rg = call_endpoint('vpn_hand_made_tunnel.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['firewall_id' => $fw2, 'ref' => $C1]]);
T::ok(in_array($rg['status'], [302, 403], true), 'nor open the edit form');
$bad = call_endpoint('vpn_hand_made_tunnel.php', ['session' => $U['admin'], 'post' => ['action' => 'edit', 'csrf' => 'wrong'] + $post]);
T::ok($count() === $n0 && $secrets() === $s0 && str_contains($bad['body'], 'CSRF') && $noSecret($bad['body']), 'a request without the CSRF token changes nothing and echoes no key');
$pre = call_endpoint('vpn_hand_made_tunnel.php', ['session' => $U['admin'], 'post' => ['action' => 'preview'] + $post]);
T::ok($count() === $n0 && $secrets() === $s0 && str_contains($pre['body'], 'Preview: what would change') && str_contains($pre['body'], 'Partner-A3')
      && str_contains($pre['body'], '(new key)') && $noSecret($pre['body']), 'a preview shows before and after, saves nothing and does not echo the key');
$ad = call_endpoint('vpn_hand_made_tunnel.php', ['session' => $U['admin'], 'post' => ['action' => 'edit'] + $post]);
T::ok($count() === $n0 + 1 && $secrets() === $s0 + 1 && str_contains($ad['body'], 'Review the plan') && str_contains($ad['body'], '/policy_deploy.php?id=') && $noSecret($ad['body']),
      'an administrator plans the edit and is sent to the plan; the key is not shown');
$dp = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $count() ? (int)db()->query('SELECT MAX(id) FROM policy_deployments')->fetchColumn() : 0]]);
T::ok($dp['status'] === 200 && $noSecret($dp['body']), 'the deployment page does not show the key');
$ub = call_endpoint('vpn_hand_made_tunnel.php', ['session' => $U['admin'], 'post' => ['action' => 'edit', 'ref' => $OWN_C] + $post]);
T::ok($count() === $n0 + 1 && str_contains($ub['body'], 'not a hand-made IPsec tunnel'), "OPNManager's own connection cannot be edited here");

exit(T::summary());
