<?php
/**
 * VPN Manager, increment 1 (3.95.0): WireGuard remote access, against the disposable database and the sanitized
 * OPNsense 26.7 fixtures. No firewall is contacted; agent results are simulated as in policy_deploy_test.
 *
 * Proves: X25519 keys match RFC 7748; client configurations are well formed; set-up publishes a revision of the
 * firewall's own template and plans a deployment; the plan creates the server, clients, alias and rules in the
 * right OPNsense sections without touching the instance already there; port, network and name clashes block;
 * revoke deletes exactly that client; rotate changes its key; removal deletes everything this server issued;
 * client private keys are never stored; server and preshared keys are stored encrypted and never appear in plans
 * or audit records; the component cannot be copied to another firewall; only OPNsense; preview-only outside lab
 * firewalls; a full lab apply converges (read-back plan is empty).
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_remote_access_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/vpn/remote_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$_SESSION = ['user_id' => 1, 'username' => 'vpn-ra-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-vpn-ra-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tpl = db()->prepare('SELECT template_id FROM vpn_wg_servers WHERE firewall_id = ?');
        $tpl->execute([$id]);
        foreach ($tpl->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        db()->prepare('DELETE p FROM vpn_wg_peers p JOIN vpn_wg_servers s ON s.id = p.server_id WHERE s.firewall_id = ?')->execute([$id]);
        db()->prepare('DELETE FROM vpn_wg_servers WHERE firewall_id = ?')->execute([$id]);
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($savedSettings as $k => $v) {
        db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]);
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function ra_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function ra_fw(string $family = 'opnsense'): int {
    global $FWS;
    $cols = ['hostname' => 'ra-' . $family . '-' . bin2hex(random_bytes(3)), 'ip_address' => '198.51.100.60', 'wan_ip' => '203.0.113.13',
             'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online', 'update_ring' => 'production',
             'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'),
             'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'agent_version' => $family === 'pfsense' ? '1.0.1' : '1.9.1'];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $FWS[] = (int)db()->lastInsertId();
}
function ra_backup(int $fwId, string $xml): int {
    global $TMP;
    $path = sprintf('%s/fw%d-%s.xml', $TMP, $fwId, bin2hex(random_bytes(4)));
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')
        ->execute([$fwId, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return (int)db()->lastInsertId();
}
function ra_target(int $depId): array {
    $s = db()->prepare('SELECT * FROM policy_deployment_targets WHERE deployment_id = ?');
    $s->execute([$depId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}
function ra_plan(int $fwId, int $revisionId, ?string $xml = null): array {
    $fw = platform_firewall($fwId);
    $c = policy_context($fw, $revisionId);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function ra_xpath(string $xml): DOMXPath {
    $d = new DOMDocument();
    $d->loadXML($xml);
    return new DOMXPath($d);
}

ra_setting('policy_manager_source_ips', '10.50.0.5');
ra_setting('policy_max_backup_age_minutes', '60');
ra_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$edge = file_get_contents("{$FIX}/opnsense-26.7-edge-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Keys and client configuration');
foreach ([['77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'],
          ['5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb', 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f']] as $i => [$a, $b]) {
    T::eq($b, bin2hex(base64_decode(vpn_wg_public_key(base64_encode(hex2bin($a))))), 'RFC 7748 X25519 vector ' . ($i + 1));
}
$k = vpn_wg_keypair();
$raw = base64_decode($k['private']);
T::ok(vpn_wg_public_key($k['private']) === $k['public'] && (ord($raw[0]) & 7) === 0 && (ord($raw[31]) & 0xC0) === 0x40, 'generated private keys are clamped and match their public key');
T::ok(vpn_wg_valid_key(vpn_wg_psk()) && !vpn_wg_valid_key('short') && !vpn_wg_valid_key(base64_encode(random_bytes(31))), 'key format check');
T::ok(vpn_wg_pool('10.66.0.0/24') && !vpn_wg_pool('10.66.0.1/24') && !vpn_wg_pool('8.8.8.0/24') && !vpn_wg_pool('10.0.0.0/8') && !vpn_wg_pool('10.66.0.0/30'),
    'tunnel pools: private, network-aligned, /16 to /29');
T::eq('10.66.0.3', vpn_wg_next_ip('10.66.0.0/24', ['10.66.0.2']), 'next free client address skips the server (.1) and used ones');
T::eq(null, vpn_wg_next_ip('10.66.0.0/29', ['10.66.0.2', '10.66.0.3', '10.66.0.4', '10.66.0.5', '10.66.0.6']), 'a full pool returns no address');
$cfg = vpn_wg_client_config(['access_mode' => 'split', 'allowed_networks' => '["10.0.0.0/24"]', 'peer_dns' => '10.0.0.1', 'endpoint_host' => 'vpn.example.net',
                             'listen_port' => 51830, 'public_key' => $k['public'], 'keepalive' => 25],
                            ['name' => 'Laptop', 'tunnel_ip' => '10.66.0.2'], 'PRIVATEKEYPLACEHOLDER', 'PSKPLACEHOLDER');
T::ok(str_contains($cfg, "[Interface]\n") && str_contains($cfg, "Address = 10.66.0.2/32\n") && str_contains($cfg, "DNS = 10.0.0.1\n")
      && str_contains($cfg, "[Peer]\nPublicKey = {$k['public']}\n") && str_contains($cfg, "Endpoint = vpn.example.net:51830\n")
      && str_contains($cfg, "AllowedIPs = 10.0.0.0/24\n") && str_contains($cfg, "PresharedKey = PSKPLACEHOLDER\n"), 'client configuration (wg-quick format)');
$full = vpn_wg_client_config(['access_mode' => 'full', 'allowed_networks' => '[]', 'peer_dns' => '', 'endpoint_host' => '2001:db8::1',
                              'listen_port' => 51820, 'public_key' => $k['public'], 'keepalive' => 25], ['name' => 'P', 'tunnel_ip' => '10.66.0.2'], 'x', 'y');
T::ok(str_contains($full, 'AllowedIPs = 0.0.0.0/0, ::/0') && str_contains($full, 'Endpoint = [2001:db8::1]:51820') && !str_contains($full, 'DNS ='),
    'full tunnel, IPv6 endpoint in brackets, no DNS line when none');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Suggestions from the firewall configuration');
$fwE = ra_fw();
ra_backup($fwE, $edge);
$sug = vpn_ra_suggest(platform_firewall($fwE));
T::ok($sug['listen_port'] !== 51820, "a port already used by an instance is not suggested ({$sug['listen_port']})");
T::ok(!vpn_wg_overlaps($sug['tunnel_cidr'], '10.10.50.1/32') && !vpn_wg_overlaps($sug['tunnel_cidr'], '192.168.22.0/24'), "the suggested network overlaps nothing ({$sug['tunnel_cidr']})");
T::ok(in_array('192.168.22.0/24', $sug['allowed_networks'], true) && $sug['endpoint_host'] !== '', 'LAN networks and the WAN address are offered');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Set up: revision, deployment and plan');
$fwH = ra_fw();
ra_backup($fwH, $home);
$fw = platform_firewall($fwH);
$bad = vpn_ra_create_server($fw, ['name' => 'bad<name>', 'listen_port' => 80, 'tunnel_cidr' => '8.8.8.0/24', 'endpoint_host' => '', 'access_mode' => 'split']);
T::ok(!$bad['ok'] && count($bad['errors']) >= 4, 'invalid settings are refused with every reason');
$r = vpn_ra_create_server($fw, ['name' => 'RemoteAccess', 'listen_port' => 51830, 'tunnel_cidr' => '10.66.0.0/24', 'endpoint_host' => 'vpn.example.net',
                               'peer_dns' => '10.0.0.1', 'access_mode' => 'split', 'allowed_networks' => '10.0.0.0/24', 'wan_interface' => 'wan']);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'set-up publishes a revision and plans a deployment: ' . implode('; ', $r['errors']));
$srv = vpn_ra_server($fwH);
T::ok($srv && vpn_wg_valid_key($srv['public_key']) && str_starts_with((string)$srv['private_key_enc'], 'enc:'), 'the server private key is stored encrypted');
$tplRow = db()->query('SELECT * FROM policy_templates WHERE id = ' . (int)$srv['template_id'])->fetch(PDO::FETCH_ASSOC);
T::eq('vpn_remote_access', $tplRow['managed_by'], "the firewall's own template is marked as managed by the VPN Manager");
T::ok(!vpn_ra_create_server($fw, ['name' => 'Second'])['ok'], 'one remote-access server per firewall');
$t = ra_target($r['deployment_id']);
T::ok(in_array($t['status'], ['planned', 'blocked'], true) && str_contains((string)$t['blockers'], 'Preview only'), 'outside lab firewalls the deployment is preview only');
T::ok(!str_contains((string)$t['plan_json'], opnmgr_decrypt($srv['private_key_enc'])), 'the stored plan does not contain the server private key');

$c1 = vpn_ra_add_client($srv, 'Alice Laptop', 'alice@example.com');
$c2 = vpn_ra_add_client($srv, 'Bob Phone');
T::ok($c1['ok'] && $c2['ok'] && str_contains($c1['config'], 'Address = 10.66.0.2/32') && str_contains($c2['config'], 'Address = 10.66.0.3/32'), 'clients get consecutive addresses');
T::ok(!vpn_ra_add_client($srv, 'alice laptop')['ok'], 'client names are unique (case-insensitive)');
preg_match('/PrivateKey = (\S+)/', $c1['config'], $pm);
$c1Priv = $pm[1];
T::ok(vpn_wg_valid_key($c1Priv), 'the client configuration carries a private key');
$leaks = 0;
foreach (['vpn_wg_peers', 'vpn_wg_servers', 'policy_template_revisions', 'policy_deployment_targets', 'audit_log', 'firewall_commands'] as $tb) {
    $leaks += (int)db()->query("SELECT COUNT(*) FROM {$tb} WHERE CAST(CONCAT_WS('|', " . implode(',', array_map(fn($c) => "`{$c}`",
        db()->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{$tb}'")->fetchAll(PDO::FETCH_COLUMN)))
        . ") AS CHAR) LIKE " . db()->quote('%' . $c1Priv . '%'))->fetchColumn();
}
T::eq(0, $leaks, 'the client private key is stored nowhere (peers, servers, revisions, plans, audit, commands)');
$peerRow = db()->query('SELECT * FROM vpn_wg_peers WHERE id = ' . $c1['client_id'])->fetch(PDO::FETCH_ASSOC);
$psk1 = opnmgr_decrypt($peerRow['psk_enc']);
T::ok(str_starts_with($peerRow['psk_enc'], 'enc:') && str_contains($c1['config'], "PresharedKey = {$psk1}"), 'the preshared key is stored encrypted and matches the configuration');
$audit = (string)db()->query("SELECT GROUP_CONCAT(CONCAT_WS('|', message, metadata) SEPARATOR '\n') FROM audit_log WHERE action LIKE 'vpn.remote_access.%' AND object_id = '{$fwH}'")->fetchColumn();
T::ok(str_contains($audit, 'Alice Laptop') && !str_contains($audit, $psk1) && !str_contains($audit, opnmgr_decrypt($srv['private_key_enc'])) && !str_contains($audit, $c1Priv),
    'every change is audited, without private or preshared keys');

$rev = (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = {$srv['template_id']} AND status = 'published'")->fetchColumn();
$p = ra_plan($fwH, $rev);
T::ok($p['ok'] && !$p['errors'], 'the plan builds: ' . implode('; ', $p['errors']));
$ops = array_map(fn($c) => $c['op'] . ' ' . $c['kind'], $p['changes']);
T::ok(in_array('create wg_server', $ops, true) && count(array_keys($ops, 'create wg_peer', true)) === 2 && in_array('create alias', $ops, true)
      && count(array_keys($ops, 'create rule', true)) === 2, 'creates the server, two clients, the networks alias and two rules: ' . implode(', ', $ops));
$x = ra_xpath($p['xml']);
$servers = $x->query('//OPNsense/wireguard/server/servers/server');
T::eq(2, $servers->length, 'the existing instance is kept next to the new one');
$mine = $x->query('//OPNsense/wireguard/server/servers/server[name="RemoteAccess"]')->item(0);
T::ok($mine && $x->query('port', $mine)->item(0)->textContent === '51830' && $x->query('instance', $mine)->item(0)->textContent === '1'
      && $x->query('tunneladdress', $mine)->item(0)->textContent === '10.66.0.1/24' && $x->query('endpoint', $mine)->item(0)->textContent === 'vpn.example.net:51830',
      'server: port, next free instance number, server address in the pool, endpoint');
$peerUuids = explode(',', $x->query('peers', $mine)->item(0)->textContent);
T::eq(2, count($peerUuids), 'the server lists its two clients');
$alice = $x->query('//OPNsense/wireguard/client/clients/client[name="Alice Laptop"]')->item(0);
T::ok($alice instanceof DOMElement && in_array($alice->getAttribute('uuid'), $peerUuids, true) && $x->query('tunneladdress', $alice)->item(0)->textContent === '10.66.0.2/32'
      && $x->query('psk', $alice)->item(0)->textContent === $psk1 && $x->query('pubkey', $alice)->item(0)->textContent === $peerRow['public_key'],
      'client: key, preshared key, /32 address, attached to the server');
$rulesXml = $p['xml'];
T::ok(str_contains($rulesXml, '<interface>wireguard</interface>') && str_contains($rulesXml, 'OPNMGR_WG_RA_' . $srv['id']), 'tunnel rule on the WireGuard group to the allowed-networks alias');
$pub = policy_plan_public($p);
$pubJson = json_encode($pub);
T::ok(!str_contains($pubJson, $psk1) && !str_contains($pubJson, opnmgr_decrypt($srv['private_key_enc'])), 'the public plan (shown and stored) has no private or preshared key');
$again = ra_plan($fwH, $rev, $p['xml']);
T::eq(0, $again['change_count'], 'planning again on the result changes nothing (converges)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Revoke, rotate, remove');
$rv = vpn_ra_revoke_client($srv, $c2['client_id']);
T::ok($rv['ok'], 'revoke publishes a revision');
$rev2 = (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = {$srv['template_id']} AND status = 'published'")->fetchColumn();
$p2 = ra_plan($fwH, $rev2, $p['xml']);
$ops2 = array_map(fn($c) => $c['op'] . ' ' . $c['kind'] . ' ' . $c['identity'], $p2['changes']);
T::ok(in_array('delete wg_peer Bob Phone', $ops2, true) && in_array('modify wg_server RemoteAccess', $ops2, true) && count($ops2) === 2,
    'revoking deletes exactly that client and detaches it from the server: ' . implode(', ', $ops2));
$x2 = ra_xpath($p2['xml']);
T::eq(0, $x2->query('//OPNsense/wireguard/client/clients/client[name="Bob Phone"]')->length, 'the revoked client is gone from the configuration');
T::eq(1, $x2->query('//OPNsense/wireguard/client/clients/client[name!="Alice Laptop" and name!="Bob Phone"]')->length, "the fixture's own client is untouched");

$oldPub = $peerRow['public_key'];
$ro = vpn_ra_rotate_client($srv, $c1['client_id']);
T::ok($ro['ok'] && str_contains($ro['config'], 'Address = 10.66.0.2/32') && !str_contains($ro['config'], $c1Priv), 'rotation issues a new configuration, same address');
$rev3 = (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = {$srv['template_id']} AND status = 'published'")->fetchColumn();
$p3 = ra_plan($fwH, $rev3, $p2['xml']);
$newPub = db()->query('SELECT public_key FROM vpn_wg_peers WHERE id = ' . $c1['client_id'])->fetchColumn();
$a3 = ra_xpath($p3['xml'])->query('//OPNsense/wireguard/client/clients/client[name="Alice Laptop"]/pubkey')->item(0)->textContent;
T::ok($newPub !== $oldPub && $a3 === $newPub && $p3['change_count'] === 1, 'rotation changes only that client\'s key');
T::ok(ra_plan($fwH, $rev2, $p2['xml'])['errors'] !== [], 'an older revision no longer plans once the key it names has been rotated');

$rm = vpn_ra_remove_server($srv);
T::ok($rm['ok'], 'removal publishes a revision');
$rev4 = (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = {$srv['template_id']} AND status = 'published'")->fetchColumn();
$p4 = ra_plan($fwH, $rev4, $p3['xml']);
$x4 = ra_xpath($p4['xml']);
T::ok($p4['ok'] && $x4->query('//OPNsense/wireguard/server/servers/server')->length === 1 && $x4->query('//OPNsense/wireguard/server/servers/server[name="RemoteAccess"]')->length === 0
      && $x4->query('//OPNsense/wireguard/client/clients/client')->length === 1, 'removal deletes the server and its clients, and keeps the existing instance and its client');
T::ok(!str_contains($p4['xml'], 'OPNMGR_WG_RA_' . $srv['id']) && !str_contains($p4['xml'], 'WireGuard remote access RemoteAccess'), 'and the alias and both rules');
T::eq(null, vpn_ra_server($fwH), 'the firewall has no active remote-access server afterwards');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Clashes and boundaries');
$fwE2 = ra_fw();
ra_backup($fwE2, $edge);
$clash = vpn_ra_create_server(platform_firewall($fwE2), ['name' => 'example.net', 'listen_port' => 51820, 'tunnel_cidr' => '10.10.50.0/24',
    'endpoint_host' => '203.0.113.13', 'access_mode' => 'full']);
$tc = ra_target($clash['deployment_id']);
$bl = (string)$tc['blockers'];
T::ok(str_contains($bl, 'already listens on port 51820') && str_contains($bl, 'overlaps instance') && str_contains($bl, "named 'example.net' already exists"),
    'port, network and name clashes with the existing instance block the plan');
T::ok(str_contains($bl, 'which the existing WireGuard peer') && str_contains($bl, 'already routes'), 'a pool overlapping addresses an existing peer routes blocks the plan (3.96.1)');

$fwP = ra_fw('pfsense');
ra_backup($fwP, file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"));
$pf = vpn_ra_create_server(platform_firewall($fwP), ['name' => 'RA', 'listen_port' => 51830, 'tunnel_cidr' => '10.66.0.0/24', 'endpoint_host' => '203.0.113.1', 'access_mode' => 'full']);
T::ok(!$pf['ok'] && str_contains(implode(' ', $pf['errors']), 'OPNsense'), 'pfSense is refused with the reason');

$noWg = preg_replace('#<wireguard>\s*<client version.*?</wireguard>#s', '', $home, 1);
$fwN = ra_fw();
ra_backup($fwN, $noWg);
$nw = vpn_ra_create_server(platform_firewall($fwN), ['name' => 'RA', 'listen_port' => 51830, 'tunnel_cidr' => '10.66.0.0/24', 'endpoint_host' => '203.0.113.1', 'access_mode' => 'full']);
T::ok(str_contains((string)ra_target($nw['deployment_id'])['blockers'], 'WireGuard has never been configured'), 'a firewall where WireGuard was never configured is blocked with what to do');

// Copying the component into another template, or planning it for another firewall, never renders the keys.
$srvN = vpn_ra_server($fwN);
$revN = (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = {$srvN['template_id']} AND status = 'published'")->fetchColumn();
$other = ra_plan($fwE2, $revN);
T::ok(!$other['ok'] && str_contains(implode(' ', $other['errors']), 'belongs to another firewall'), "a server's component does not plan on another firewall");
$copy = policy_template_create('__ra_copy_' . bin2hex(random_bytes(3)), '', policy_revision_get($revN)['content_decoded']);
$copyRev = (int)$copy['revision_id'];
policy_revision_publish($copyRev);
$cp = ra_plan($fwN, $copyRev);
T::ok(!$cp['ok'] && str_contains(implode(' ', $cp['errors']), 'belongs to another firewall or template'), 'a copy of the component in another template does not render');
foreach (['policy_template_revisions', 'policy_deployments'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$copy['id']); }
db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$copy['id']);
T::ok(!empty(policy_component_catalog()['wireguard_remote_access']['internal']), 'the component is internal (not offered in the template editor)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Lab apply converges');
ra_setting('policy_apply_lab_firewall_ids', (string)$fwH);
$srvL = null;
$fwL = $fwH;
db()->exec("DELETE FROM backups WHERE firewall_id = {$fwL}");
ra_backup($fwL, $home);
$cl = vpn_ra_create_server(platform_firewall($fwL), ['name' => 'LabRA', 'listen_port' => 51840, 'tunnel_cidr' => '10.67.0.0/24', 'endpoint_host' => 'lab.example.net',
                                                     'access_mode' => 'split', 'allowed_networks' => '10.0.0.0/24']);
$srvL = vpn_ra_server($fwL);
$ac = vpn_ra_add_client($srvL, 'Lab Client');
$tl = ra_target($ac['deployment_id']);
T::ok($cl['ok'] && $ac['ok'] && $tl['status'] === 'planned' && (int)$tl['approvable'] === 1, 'on a lab firewall the deployment is approvable: ' . (string)$tl['blockers']);
$app = policy_deployment_approve((int)$ac['deployment_id']);
T::ok($app['ok'] ?? false, 'it can be approved through the normal pipeline');
$revL = (int)db()->query("SELECT revision_id FROM policy_deployments WHERE id = " . (int)$ac['deployment_id'])->fetchColumn();
$art = ra_plan($fwL, $revL)['xml'];
T::eq(0, ra_plan($fwL, $revL, $art)['change_count'], 'the applied configuration re-plans to zero changes (read-back verification would pass)');


// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages: VPN tab, actions, permissions');
ra_setting('policy_apply_lab_firewall_ids', '');
$csrf = str_repeat('v', 64);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__ra_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
db()->exec("INSERT INTO customers (name) VALUES ('__ra_cust_a'), ('__ra_cust_b')");
$ca = (int)db()->query("SELECT id FROM customers WHERE name = '__ra_cust_a'")->fetchColumn();
$cb = (int)db()->query("SELECT id FROM customers WHERE name = '__ra_cust_b'")->fetchColumn();
register_shutdown_function(function () use ($U, $ca, $cb) {
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    db()->exec("DELETE FROM user_customer_scopes WHERE customer_id IN ({$ca}, {$cb})");
    db()->exec("UPDATE firewalls SET customer_id = NULL WHERE customer_id IN ({$ca}, {$cb})");
    db()->exec("DELETE FROM customers WHERE id IN ({$ca}, {$cb})");
});
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $ca]);
$fwPage = ra_fw();
ra_backup($fwPage, $home);
db()->exec("UPDATE firewalls SET customer_id = {$cb} WHERE id = {$fwPage}");

$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwPage]])['body'];
T::ok(str_contains($d, 'Remote access (WireGuard)') && str_contains($d, 'name="action" value="create"') && str_contains($d, 'Plan remote access'),
    'the VPN tab offers to set up remote access');
$post = fn(string $role, array $p) => call_endpoint('vpn_remote_access.php', ['method' => 'POST', 'session' => $U[$role], 'post' => $p + ['csrf' => $csrf, 'firewall_id' => $fwPage]]);
$setup = ['action' => 'create', 'name' => 'PageRA', 'listen_port' => 51850, 'tunnel_cidr' => '10.68.0.0/24', 'endpoint_host' => 'vpn.example.org',
          'access_mode' => 'full', 'wan_interface' => 'wan'];
$post('readonly', $setup);
T::eq(null, vpn_ra_server($fwPage), 'a read-only user cannot set up remote access');
$post('technician', $setup);
T::eq(null, vpn_ra_server($fwPage), "a technician cannot set it up on another customer's firewall");
$post('admin', $setup + ['csrf' => str_repeat('x', 64)]);
T::eq(null, vpn_ra_server($fwPage), 'a wrong CSRF token is refused');
$r = $post('admin', $setup);
T::ok(vpn_ra_server($fwPage) !== null && str_contains($r['body'], 'Review the plan') && str_contains($r['body'], 'policy_deploy.php?id='),
    'an administrator sets it up and is sent to the plan');
$r = $post('admin', ['action' => 'add_client', 'name' => 'Page Client', 'owner' => 'Ops']);
T::ok(str_contains($r['body'], 'PrivateKey = ') && str_contains($r['body'], '<svg') && str_contains($r['body'], 'Save it now'),
    'adding a client shows its configuration and QR code once');
preg_match('/PrivateKey = ([A-Za-z0-9+\/=]{44})/', $r['body'], $m);
$pagePriv = $m[1] ?? 'none';
$hdrs = $r['headers'] ?? [];
$src = (string)file_get_contents(TEST_ROOT . '/vpn_remote_access.php');
T::ok(str_contains($src, "header('Cache-Control: no-store") && !str_contains($src, '$_SESSION'), 'the configuration page is no-store and never uses the session');
$d2 = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwPage]])['body'];
T::ok(str_contains($d2, 'Page Client') && str_contains($d2, 'not applied yet') && !str_contains($d2, $pagePriv), 'the VPN tab lists the client, says the change is not applied yet, and never shows its key');
$tplId = (int)vpn_ra_server($fwPage)['template_id'];
$e = call_endpoint('policy_template.php', ['method' => 'POST', 'session' => $U['admin'], 'get' => ['id' => $tplId],
                                          'post' => ['csrf' => $csrf, 'action' => 'create_draft']]);
T::ok(str_contains($e['body'], 'managed by the VPN Manager'), 'the generic template editor refuses to change a VPN-managed template');
T::ok(!str_contains(call_endpoint('policy_template.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $tplId]])['body'], '<code>wireguard_remote_access</code>'),
    'and does not offer the internal component');

exit(T::summary());
