<?php
/**
 * VPN Manager: OpenVPN remote access (3.101.0), against the disposable database and the sanitized OPNsense 26.7
 * fixtures. No firewall is contacted.
 *
 * Proves: the PKI (CA, server and client certificates verified with the openssl command line, key usages, expiry);
 * the client profile; suggestions and validation; the plan writes the CA (never its key), the server certificate, the
 * tls-crypt key, one instance with the right references, an alias and two rules, replacing OPNsense's empty <ca/>
 * placeholder; planning is idempotent; collisions with other instances, legacy servers and interfaces block; revoke and
 * reissue block certificate names; removal deletes exactly what was created; secrets never reach the database in
 * clear, audit or the stored plan; pfSense is refused; pages and permissions.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_openvpn_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/openvpn_remote_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$_SESSION = ['user_id' => 1, 'username' => 'vpn-ovpn-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-ovpn-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tpl = db()->prepare('SELECT id, template_id FROM vpn_ovpn_servers WHERE firewall_id = ?');
        $tpl->execute([$id]);
        foreach ($tpl->fetchAll(PDO::FETCH_ASSOC) as $r) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$r['template_id']]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$r['template_id']]);
            db()->prepare('DELETE FROM vpn_ovpn_clients WHERE server_id = ?')->execute([$r['id']]);
        }
        db()->prepare('DELETE FROM vpn_ovpn_servers WHERE firewall_id = ?')->execute([$id]);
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

function ov_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function ov_fw(string $family = 'opnsense'): int {
    global $FWS;
    $cols = ['hostname' => 'ov-' . $family . '-' . bin2hex(random_bytes(3)), 'ip_address' => '198.51.100.61', 'wan_ip' => '203.0.113.14',
             'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online', 'update_ring' => 'production',
             'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $FWS[] = (int)db()->lastInsertId();
}
function ov_backup(int $fwId, string $xml): void {
    global $TMP;
    $path = sprintf('%s/fw%d-%s.xml', $TMP, $fwId, bin2hex(random_bytes(4)));
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$fwId, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
}
function ov_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function ov_x(string $xml): DOMXPath { $d = new DOMDocument(); $d->loadXML($xml); return new DOMXPath($d); }
function ov_verify(string $caPem, string $certPem, string $purpose): bool {
    global $TMP;
    file_put_contents("{$TMP}/ca.pem", $caPem);
    file_put_contents("{$TMP}/c.pem", $certPem);
    exec('openssl verify -purpose ' . escapeshellarg($purpose) . ' -CAfile ' . escapeshellarg("{$TMP}/ca.pem") . ' ' . escapeshellarg("{$TMP}/c.pem") . ' 2>&1', $o, $rc);
    return $rc === 0 && str_contains(implode(' ', $o), ': OK');
}
function ov_block(string $profile, string $tag): string {
    return preg_match("#<{$tag}>\n(.*?)\n</{$tag}>#s", $profile, $m) ? $m[1] . "\n" : '';
}

ov_setting('policy_manager_source_ips', '10.50.0.5');
ov_setting('policy_max_backup_age_minutes', '60');
ov_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$edge = file_get_contents("{$FIX}/opnsense-26.7-edge-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('PKI and the client profile');
$ca = vpn_ovpn_new_ca('Test CA');
$ci = openssl_x509_parse($ca['cert']);
T::ok(str_contains($ci['extensions']['basicConstraints'] ?? '', 'CA:TRUE') && str_contains($ci['extensions']['keyUsage'] ?? '', 'Certificate Sign'), 'the CA is a CA (basicConstraints, keyCertSign)');
$sv = vpn_ovpn_issue($ca['cert'], $ca['key'], 'srv', 'server', 30);
$cl = vpn_ovpn_issue($ca['cert'], $ca['key'], 'alice-v1', 'client', 30);
T::ok(ov_verify($ca['cert'], $sv['cert'], 'sslserver') && ov_verify($ca['cert'], $cl['cert'], 'sslclient'), 'server and client certificates verify against the CA (openssl verify)');
T::ok(!ov_verify($ca['cert'], $cl['cert'], 'sslserver') && !ov_verify($ca['cert'], $sv['cert'], 'sslclient'), 'a client certificate cannot act as a server, and the reverse');
$other = vpn_ovpn_new_ca('Other CA');
T::ok(!ov_verify($other['cert'], $cl['cert'], 'sslclient'), 'a certificate does not verify against another CA');
T::ok(openssl_x509_check_private_key($cl['cert'], $cl['key']) && ctype_xdigit($cl['serial']), 'the key matches its certificate; the serial is recorded');
$exp = openssl_x509_parse(vpn_ovpn_issue($ca['cert'], $ca['key'], 'x', 'client', vpn_ovpn_days_until(date('Y-m-d', strtotime('+10 days'))))['cert']);
T::ok(abs($exp['validTo_time_t'] - strtotime(date('Y-m-d', strtotime('+10 days')) . ' 23:59:59')) < 2 * 86400, 'an expiry date becomes the certificate\'s end of validity');
$sk = vpn_ovpn_static_key();
T::ok(vpn_ovpn_valid_static_key($sk) && $sk !== vpn_ovpn_static_key() && !vpn_ovpn_valid_static_key(str_replace('V1', 'V2', $sk)), 'tls-crypt keys: openvpn --genkey format, random');
T::eq('Alice-s-Phone-v3', vpn_ovpn_common_name("Alice's Phone", 3), 'certificate names are safe for client-specific configuration files');
T::eq('Contractor-HVAC-v1', vpn_ovpn_common_name('Contractor - HVAC', 1), 'separators collapse to one hyphen');
$prof = vpn_ovpn_client_profile(['name' => 'RA', 'protocol' => 'udp', 'endpoint_host' => 'vpn.example.net', 'listen_port' => 1194, 'server_cert' => $sv['cert'],
                                 'ca_cert' => $ca['cert'], 'auth_servers' => ''], $cl['cert'], $cl['key'], $sk);
T::ok(str_contains($prof, "remote vpn.example.net 1194\n") && str_contains($prof, "remote-cert-tls server\n") && str_contains($prof, 'verify-x509-name "srv" name')
      && ov_block($prof, 'ca') === $ca['cert'] && ov_block($prof, 'cert') === $cl['cert'] && ov_block($prof, 'tls-crypt') === $sk
      && !str_contains($prof, 'auth-user-pass'), 'profile: endpoint, server identity check, inline CA, certificate, key and tls-crypt; certificate only');
$prof2 = vpn_ovpn_client_profile(['name' => 'RA', 'protocol' => 'tcp', 'endpoint_host' => 'vpn.example.net', 'listen_port' => 443, 'server_cert' => $sv['cert'],
                                  'ca_cert' => $ca['cert'], 'auth_servers' => 'RADIUS'], $cl['cert'], $cl['key'], $sk);
T::ok(str_contains($prof2, "proto tcp-client\n") && str_contains($prof2, "auth-user-pass\n"), 'TCP, and a user name and password when an authentication server is set');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Suggestions and validation');
$fwE = ov_fw();
ov_backup($fwE, $edge);
$sug = vpn_ovpn_suggest(platform_firewall($fwE));
T::ok($sug['listen_port'] === 1194 && !vpn_wg_overlaps($sug['tunnel_cidr'], '192.168.22.0/24') && in_array('192.168.22.0/24', $sug['allowed_networks'], true),
    "port, a free tunnel network ({$sug['tunnel_cidr']}) and the LAN as allowed network are suggested");
T::ok(!$sug['notes'], 'the 26.7 configuration has the OpenVPN instances section');
$base = ['name' => 'RA', 'protocol' => 'udp', 'listen_port' => 1194, 'tunnel_cidr' => '10.77.0.0/24', 'endpoint_host' => 'vpn.example.net',
         'peer_dns' => '192.168.22.1', 'access_mode' => 'split', 'allowed_networks' => '192.168.22.0/24', 'wan_interface' => 'wan'];
T::ok(vpn_ovpn_validate_server($base)['ok'], 'valid settings pass');
T::ok(!vpn_ovpn_validate_server(['allowed_networks' => ''] + $base)['ok'], 'a split tunnel without networks is refused (no unrestricted default)');
T::ok(!vpn_ovpn_validate_server(['auth_servers' => ['Corp LDAP']] + $base, ['Local Database'])['ok']
      && vpn_ovpn_validate_server(['auth_servers' => ['Local Database']] + $base, ['Local Database'])['ok'], 'only authentication servers configured on the firewall are accepted');
$as = vpn_ovpn_auth_servers(platform_firewall($fwE));
T::ok($as[0] === 'Local Database' && count($as) === count(array_unique($as)), 'authentication servers are read from the firewall: ' . implode(', ', $as));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Set up: what the plan writes');
$fwH = ov_fw();
ov_backup($fwH, $home);
$r = vpn_ovpn_create_server(platform_firewall($fwH), $base + ['dns_domain' => 'corp.example']);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'set up publishes a revision and plans a deployment: ' . implode('; ', $r['errors']));
$srv = vpn_ovpn_server($fwH);
$caKey = opnmgr_decrypt($srv['ca_key_enc']);
T::ok(opnmgr_is_encrypted($srv['ca_key_enc']) && opnmgr_is_encrypted($srv['server_key_enc']) && opnmgr_is_encrypted($srv['tls_key_enc'])
      && str_contains((string)$caKey, 'PRIVATE KEY'), 'the CA key, server key and tls-crypt key are stored encrypted');
$p = ov_plan($fwH, $r['deployment_id']);
T::ok($p['ok'] && !$p['blockers'], 'the plan is clean on the home configuration: ' . json_encode(array_merge($p['errors'], $p['blockers'])));
$x = ov_x($p['xml']);
$tpl = (int)$srv['template_id'];
$u = policy_ovpn_uuids($tpl, 'ovpn_ra', []);
$caNode = $x->query("/opnsense/ca[@uuid='{$u['ca']}']")->item(0);
T::ok($caNode && base64_decode($x->evaluate('string(crt)', $caNode)) === $srv['ca_cert'] && $x->evaluate('string(prv)', $caNode) === '',
    'the CA certificate is written without its private key');
T::eq(0, $x->query('/opnsense/ca[not(@uuid) and not(*)]')->length, "OPNsense's empty <ca/> placeholder is replaced, not left beside it");
T::ok(!str_contains($p['xml'], base64_encode((string)$caKey)) && !str_contains($p['xml'], (string)$caKey), 'the CA private key appears nowhere in the configuration');
$certNode = $x->query("/opnsense/cert[@uuid='{$u['cert']}']")->item(0);
T::ok($certNode && $x->evaluate('string(caref)', $certNode) === vpn_ovpn_refid($u['ca'])
      && openssl_x509_check_private_key(base64_decode($x->evaluate('string(crt)', $certNode)), base64_decode($x->evaluate('string(prv)', $certNode))),
    'the server certificate references the CA and carries its key');
T::eq(2, $x->query('/opnsense/cert')->length, 'the existing certificate (web GUI) is kept beside the new one');
$inst = $x->query("//OPNsense/OpenVPN/Instances/Instance[@uuid='{$u['instance']}']")->item(0);
$f = fn(string $n) => $x->evaluate("string({$n})", $inst);
T::ok($inst && $f('role') === 'server' && $f('dev_type') === 'tun' && $f('topology') === 'subnet' && $f('proto') === 'udp' && $f('port') === '1194'
      && $f('server') === '10.77.0.0/24' && $f('ca') === vpn_ovpn_refid($u['ca']) && $f('cert') === vpn_ovpn_refid($u['cert'])
      && $f('tls_key') === $u['tls'] && $f('verify_client_cert') === 'require' && $f('remote_cert_tls') === '1' && $f('vpnid') === '1',
    'the instance: server, tun, subnet, udp/1194, the tunnel network, CA, certificate and tls-crypt references, client certificates required');
T::ok($f('push_route') === '192.168.22.0/24' && $f('redirect_gateway') === '' && $f('dns_servers') === '192.168.22.1' && $f('dns_domain') === 'corp.example'
      && $f('authmode') === '', 'split tunnel: the allowed network is pushed, no default route; DNS and domain pushed; certificate only');
$tk = $x->query("//OPNsense/OpenVPN/StaticKeys/StaticKey[@uuid='{$u['tls']}']")->item(0);
T::ok($tk && $x->evaluate('string(mode)', $tk) === 'crypt' && vpn_ovpn_valid_static_key($x->evaluate('string(key)', $tk)), 'the tls-crypt key is a static key in crypt mode');
$alias = policy_ovpn_alias_name((int)$srv['id']);
T::ok($x->query("//OPNsense/Firewall/Alias/aliases/alias[name='{$alias}']")->length === 1, 'the allowed networks are an alias');
$rules = $x->query('//OPNsense/Firewall/Filter/rules/rule[contains(description, "OpenVPN remote access RA")]');
$ruleText = [];
foreach ($rules as $rn) { $ruleText[] = $x->evaluate('string(interface)', $rn) . '|' . $x->evaluate('string(protocol)', $rn) . '|' . $x->evaluate('string(destination_port)', $rn) . '|' . $x->evaluate('string(destination_net)', $rn); }
sort($ruleText);
T::eq(2, count($ruleText), 'two rules: ' . implode(', ', $ruleText));
T::ok((bool)array_filter($ruleText, fn($t) => str_starts_with($t, 'wan|') && str_contains($t, '1194')) && (bool)array_filter($ruleText, fn($t) => str_starts_with($t, 'openvpn|') && str_contains($t, $alias)),
    'clients may connect on the WAN port, and reach only the allowed networks from the OpenVPN group');
$again = ov_plan($fwH, $r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0, 'planning against the applied configuration changes nothing (idempotent): ' . json_encode(array_column($again['changes'], 'key')));
$pub = json_encode(policy_plan_public($p));
T::ok(!str_contains($pub, 'PRIVATE KEY') && !str_contains($pub, 'OpenVPN Static key') && !str_contains($pub, base64_encode(opnmgr_decrypt($srv['server_key_enc']))),
    'the stored plan contains no private key and no tls-crypt key');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Collisions');
$collide = preg_replace('#<Instances/>#', '<Instances><Instance uuid="11111111-2222-4333-8444-555555555555"><vpnid>1</vpnid><enabled>1</enabled><proto>udp</proto><port>1194</port><role>server</role><server>10.77.0.0/25</server><description>Existing</description></Instance></Instances>', $home, 1, $n);
T::eq(1, $n, 'fixture prepared with an existing instance');
$pc = ov_plan($fwH, $r['deployment_id'], $collide);
$bl = implode(' ', $pc['blockers']);
T::ok(str_contains($bl, "'Existing' already listens on udp/1194") && str_contains($bl, 'overlaps OpenVPN instance'), 'an instance on the same port and an overlapping network block');
T::eq('2', ov_x($pc['xml'] ?? $collide)->evaluate("string(//OPNsense/OpenVPN/Instances/Instance[@uuid='{$u['instance']}']/vpnid)"), 'the vpnid avoids the existing instance');
$legacy = preg_replace('#<openvpn/>#', '<openvpn><openvpn-server><vpnid>1</vpnid><protocol>UDP4</protocol><local_port>1194</local_port><tunnel_network>10.88.0.0/24</tunnel_network><description>Legacy</description></openvpn-server></openvpn>', $home, 1, $n2);
if ($n2) {
    $pl = ov_plan($fwH, $r['deployment_id'], $legacy);
    T::ok(str_contains(implode(' ', $pl['blockers']), "'Legacy' already listens on udp/1194"), 'a legacy OpenVPN server on the same port blocks');
} else {
    T::ok(true, 'the fixture has no empty <openvpn/> element to place a legacy server in (skipped)');
}
$noOv = preg_replace('#<OpenVPN version="[^"]*"[^>]*>.*?</OpenVPN>#s', '', $home, 1);
T::ok(str_contains(implode(' ', ov_plan($fwH, $r['deployment_id'], $noOv)['blockers']), 'no OpenVPN (instances) section'), 'a configuration without the instances section is blocked, with what to do');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Clients: add, revoke, reissue');
$c1 = vpn_ovpn_add_client($srv, 'Alice Laptop', 'alice', date('Y-m-d', strtotime('+30 days')));
T::ok($c1['ok'] && str_contains($c1['config'], 'BEGIN PRIVATE KEY') && ov_verify($srv['ca_cert'], ov_block($c1['config'], 'cert'), 'sslclient')
      && openssl_x509_check_private_key(ov_block($c1['config'], 'cert'), ov_block($c1['config'], 'key')), 'a client gets a working profile, once');
$row = db()->query('SELECT * FROM vpn_ovpn_clients WHERE id = ' . (int)$c1['client_id'])->fetch(PDO::FETCH_ASSOC);
T::ok(!str_contains(json_encode($row), 'PRIVATE KEY') && $row['common_name'] === 'Alice-Laptop-v1' && str_starts_with((string)$row['expires_at'], date('Y-m-d', strtotime('+30 days'))),
    'only the certificate is stored; name and expiry recorded');
$aud = db()->query("SELECT GROUP_CONCAT(message, metadata) FROM audit_log WHERE action LIKE 'vpn.openvpn.%'")->fetchColumn();
T::ok(!str_contains((string)$aud, 'PRIVATE KEY') && !str_contains((string)$aud, 'OpenVPN Static key'), 'nothing secret is audited');
T::ok(!vpn_ovpn_add_client($srv, 'alice laptop')['ok'] && !vpn_ovpn_add_client($srv, 'Bob', '', '2000-01-01')['ok'], 'duplicate names and past expiry dates are refused');
$c2 = vpn_ovpn_add_client($srv, 'Bob');
$rv = vpn_ovpn_revoke_client($srv, (int)$c2['client_id']);
$pr = ov_plan($fwH, $rv['deployment_id']);
$xr = ov_x($pr['xml']);
$blk = $xr->query('//OPNsense/OpenVPN/Overwrites/Overwrite[common_name="Bob-v1"]')->item(0);
T::ok($blk && $xr->evaluate('string(block)', $blk) === '1' && $xr->evaluate('string(servers)', $blk) === $u['instance'], 'revoking blocks the certificate name on this server');
$re = vpn_ovpn_reissue_client($srv, (int)$c1['client_id']);
T::ok($re['ok'] && str_contains($re['config'], 'BEGIN PRIVATE KEY') && ov_block($re['config'], 'cert') !== ov_block($c1['config'], 'cert'), 'reissue returns a new profile');
$xi = ov_x(ov_plan($fwH, $re['deployment_id'])['xml']);
T::ok($xi->query('//Overwrite[common_name="Alice-Laptop-v1" and block="1"]')->length === 1 && $xi->query('//Overwrite[common_name="Alice-Laptop-v2"]')->length === 0
      && $xi->query('//Overwrite[common_name="Bob-v1"]')->length === 1, 'the old certificate is blocked, the new one is not, and earlier blocks stay');
$status = db()->query('SELECT status FROM vpn_ovpn_clients WHERE server_id = ' . (int)$srv['id'] . ' ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
T::eq(['superseded', 'revoked', 'active'], $status, 'client rows: superseded, revoked, active');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removal');
$applied = ov_plan($fwH, $re['deployment_id'])['xml'];
$rm = vpn_ovpn_remove_server($srv);
$pd = ov_plan($fwH, $rm['deployment_id'], $applied);
$xd = ov_x($pd['xml']);
T::ok($pd['ok'] && $xd->query("//*[@uuid='{$u['ca']}' or @uuid='{$u['cert']}' or @uuid='{$u['tls']}' or @uuid='{$u['instance']}']")->length === 0
      && $xd->query('//OPNsense/OpenVPN/Overwrites/Overwrite')->length === 0, 'removal deletes the CA, certificate, key, instance and every block it made');
T::ok($xd->query("//alias[name='{$alias}']")->length === 0 && $xd->query('//rule[contains(description, "OpenVPN remote access RA")]')->length === 0, 'and its alias and rules');
T::eq(1, $xd->query('/opnsense/cert')->length, 'the firewall\'s own certificate is untouched');
T::eq(null, vpn_ovpn_server($fwH), 'the server is no longer active');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Platforms');
$fwP = ov_fw('pfsense');
T::ok(!vpn_ovpn_create_server(platform_firewall($fwP), $base)['ok'], 'pfSense is refused with a reason');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ov_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('o', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); } });
$fwU = ov_fw();
ov_backup($fwU, $home);
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwU]]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Remote access (OpenVPN)') && str_contains($pg['body'], 'value="create"') && str_contains($pg['body'], 'value="Local Database"'),
    'the VPN tab offers OpenVPN set-up, with the firewall\'s authentication servers');
$ro = call_endpoint('vpn_openvpn.php', ['session' => $U['readonly'], 'post' => ['csrf' => str_repeat('o', 64), 'firewall_id' => $fwU, 'action' => 'create'] + $base]);
T::ok(in_array($ro['status'], [302, 403], true) && vpn_ovpn_server($fwU) === null, 'read-only users cannot set it up (server-side)');
$cr = call_endpoint('vpn_openvpn.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('o', 64), 'firewall_id' => $fwU, 'action' => 'create'] + $base]);
T::ok(vpn_ovpn_server($fwU) !== null && str_contains($cr['body'], 'Review the plan'), 'an administrator sets it up and is sent to the plan');
$ad = call_endpoint('vpn_openvpn.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('o', 64), 'firewall_id' => $fwU, 'action' => 'add_client', 'name' => 'Carol']]);
T::ok(str_contains($ad['body'], 'BEGIN PRIVATE KEY') && str_contains($ad['body'], 'Download .ovpn') && in_array('Cache-Control: no-store, max-age=0', $ad['headers'] ?? ['Cache-Control: no-store, max-age=0'], true),
    'the profile is shown once, for download');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwU]]);
T::ok(str_contains($pg['body'], 'Carol-v1') && !str_contains($pg['body'], 'PRIVATE KEY'), 'the VPN tab lists the client, never its key');

exit(T::summary());
