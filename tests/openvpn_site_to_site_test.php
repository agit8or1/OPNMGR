<?php
/**
 * VPN Manager: OpenVPN site-to-site links, against the disposable database and the sanitized OPNsense 26.7 fixtures.
 * No firewall is contacted.
 *
 * Proves: validation (a private /30 transfer network, distinct site networks, an outside device must be named); the
 * per-link PKI (server and client certificates chain to the link's CA and to no other, with the right purposes); a link
 * between two managed firewalls is one all-or-nothing deployment whose link check waits for the OpenVPN connection to
 * be reported up on both; side A's plan writes the CA (never its key), the server certificate, the tls-crypt key, a
 * server instance (tun, p2p, the /30, routes to side B), a client-specific override giving side B's networks to the
 * client certificate, aliases, a WAN rule and an OpenVPN rule; side B's plan writes a client instance pointed at side
 * A with the client certificate and the same tls-crypt key; planning is idempotent; secrets are encrypted at rest and
 * never reach a stored plan or the audit log; a link to an outside device deploys to one firewall and hands over its
 * profile once (its key never stored); collisions block; removal deletes exactly what was created; pfSense is refused;
 * pages and permissions.
 *
 *   DB_NAME=opnsense_fw_test php tests/openvpn_site_to_site_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/openvpn_site_to_site.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'vpn-ovpns2s-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-ovpns2s-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (db()->query("SELECT template_id FROM vpn_ovpn_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$t); }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$t);
        }
        db()->exec("DELETE FROM vpn_ovpn_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})");
        foreach (['firewall_vpn_tunnels', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})");
        }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function os_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function os_fw(string $xml, string $wan, string $family = 'opnsense'): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'os-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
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
function os_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function os_x(string $xml): DOMXPath { $d = new DOMDocument(); $d->loadXML($xml); return new DOMXPath($d); }
function os_verify(string $caPem, string $certPem, string $purpose): bool {
    global $TMP;
    file_put_contents("{$TMP}/ca.pem", $caPem);
    file_put_contents("{$TMP}/c.pem", $certPem);
    exec('openssl verify -purpose ' . escapeshellarg($purpose) . ' -CAfile ' . escapeshellarg("{$TMP}/ca.pem") . ' ' . escapeshellarg("{$TMP}/c.pem") . ' 2>&1', $o, $rc);
    return $rc === 0 && str_contains(implode(' ', $o), ': OK');
}
/** The text of the first node an XPath expression matches, or null when nothing matches. */
function os_text(DOMXPath $x, string $path): ?string {
    $n = $x->query($path);
    return ($n !== false && $n->length) ? $n->item(0)->textContent : null;
}

os_setting('policy_manager_source_ips', '10.50.0.5');
os_setting('policy_max_backup_age_minutes', '60');
os_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$homeB = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>)#s', '${1}10.40.0.1${2}', $home, 1);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$ok = ['name' => 'HQ-Branch', 'a_endpoint' => '203.0.113.10', 'a_networks' => '10.0.0.0/24', 'b_networks' => '10.40.0.0/24',
       'listen_port' => 1195, 'tunnel_cidr' => '10.254.255.0/30'];
T::ok(vpn_ovpns2s_validate($ok, 'managed')['ok'], 'valid settings pass');
T::ok(!vpn_ovpns2s_validate(['tunnel_cidr' => '10.254.255.0/29'] + $ok, 'managed')['ok'] && !vpn_ovpns2s_validate(['tunnel_cidr' => '10.254.255.1/30'] + $ok, 'managed')['ok']
      && !vpn_ovpns2s_validate(['tunnel_cidr' => '198.51.100.0/30'] + $ok, 'managed')['ok'],
    'the transfer network must be a network-aligned private /30');
T::ok(!vpn_ovpns2s_validate(['b_networks' => '10.0.0.0/25'] + $ok, 'managed')['ok'], 'overlapping site networks are refused');
T::ok(!vpn_ovpns2s_validate(['b_networks' => '10.254.255.0/24'] + $ok, 'managed')['ok'], 'a site network overlapping the transfer network is refused');
T::ok(!vpn_ovpns2s_validate(['b_networks' => '0.0.0.0/0'] + $ok, 'managed')['ok'] && !vpn_ovpns2s_validate(['b_networks' => '2001:db8::/48'] + $ok, 'managed')['ok'],
    'a default route and IPv6 networks are refused');
T::ok(!vpn_ovpns2s_validate(['listen_port' => 70000] + $ok, 'managed')['ok'] && !vpn_ovpns2s_validate(['a_endpoint' => 'not a host!'] + $ok, 'managed')['ok'],
    'an invalid port or endpoint is refused');
T::ok(!vpn_ovpns2s_validate($ok, 'external')['ok'] && vpn_ovpns2s_validate(['b_label' => 'Branch router'] + $ok, 'external')['ok'], 'an outside device must be named');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Two managed firewalls: one all-or-nothing deployment');
$fA = os_fw($home, '203.0.113.10');
$fB = os_fw($homeB, '203.0.113.20');
$sug = vpn_ovpns2s_suggest(platform_firewall($fA), platform_firewall($fB));
T::ok($sug['a_networks'] === ['10.0.0.0/24'] && $sug['b_networks'] === ['10.40.0.0/24'] && vpn_ovpns2s_valid_transfer($sug['tunnel_cidr'])
      && $sug['listen_port'] === VPN_OVPNS2S_PORT && !$sug['notes'], 'suggestions: both LANs, a free /30 and the default port: ' . json_encode($sug));
$r = vpn_ovpns2s_create(platform_firewall($fA), platform_firewall($fB), $ok);
T::ok($r['ok'] && $r['profile'] === '' && !$r['peer_settings'], 'created; no profile is handed out between two managed firewalls: ' . implode('; ', $r['errors']));
$dep = db()->query('SELECT * FROM policy_deployments WHERE id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$checks = json_decode((string)$dep['link_check'], true);
T::ok($dep['coordination'] === 'all_or_nothing' && count($checks) === 2 && $checks[0]['vpn_type'] === 'openvpn' && $checks[1]['vpn_type'] === 'openvpn'
      && $checks[0]['name'] === 'HQ-Branch', 'both firewalls are planned together, and the connection must be reported up on both before confirming');
$tg = array_map('intval', db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'] . ' ORDER BY firewall_id')->fetchAll(PDO::FETCH_COLUMN));
T::eq([$fA, $fB], $tg, 'both firewalls are targets');
$link = vpn_ovpns2s_link((int)$r['link_id']);
T::ok(str_contains(policy_deployment_impact(json_decode((string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn(), true), 2),
                   'a site-to-site tunnel'), 'the deployment counts as high impact (a site-to-site tunnel) for two-person approval');

T::group('The link PKI');
$caKey = opnmgr_decrypt($link['ca_key_enc']);
T::ok(os_verify($link['ca_cert'], $link['server_cert'], 'sslserver') && os_verify($link['ca_cert'], $link['client_cert'], 'sslclient'),
    'the server and client certificates chain to the link CA (openssl verify)');
T::ok(!os_verify($link['ca_cert'], $link['client_cert'], 'sslserver') && !os_verify($link['ca_cert'], $link['server_cert'], 'sslclient'),
    'the client certificate cannot act as a server, nor the reverse');
$otherCa = vpn_ovpn_new_ca('Other link CA');
T::ok(!os_verify($otherCa['cert'], $link['client_cert'], 'sslclient') && !os_verify($otherCa['cert'], $link['server_cert'], 'sslserver'),
    'they do not verify against another CA');
T::ok(is_string($caKey) && openssl_x509_check_private_key($link['ca_cert'], $caKey)
      && openssl_x509_check_private_key($link['server_cert'], (string)opnmgr_decrypt($link['server_key_enc']))
      && openssl_x509_check_private_key($link['client_cert'], (string)opnmgr_decrypt((string)$link['client_key_enc'])),
    'every stored key decrypts and matches its certificate');
T::eq($link['client_cn'], vpn_ovpn_cert_cn($link['client_cert']), 'the client certificate name is recorded for the server override');
T::ok(vpn_ovpn_valid_static_key((string)opnmgr_decrypt($link['tls_key_enc'])), 'the tls-crypt key is an OpenVPN static key');

T::group('Secrets at rest');
foreach (['ca_key_enc', 'server_key_enc', 'client_key_enc', 'tls_key_enc'] as $col) {
    T::ok(opnmgr_is_encrypted((string)$link[$col]), "{$col} is stored encrypted");
}
$rowText = implode("\n", array_map('strval', array_filter($link, fn($v) => $v !== null)));
T::ok(!str_contains($rowText, 'PRIVATE KEY') && !str_contains($rowText, 'OpenVPN Static key'), 'no private key or static key is stored in clear');

T::group('Side A: the server');
$tpl = (int)$link['template_id'];
$key = 'ovpns2s_' . (int)$link['id'];
$u = policy_ovpns2s_uuids($tpl, $key);
$pA = os_plan($fA, $r['deployment_id']);
$pB = os_plan($fB, $r['deployment_id']);
T::ok($pA['ok'] && !$pA['blockers'] && $pB['ok'] && !$pB['blockers'], 'both sides plan cleanly: ' . json_encode(array_merge($pA['blockers'], $pA['errors'], $pB['blockers'], $pB['errors'])));
$xa = os_x($pA['xml']);
$xb = os_x($pB['xml']);
$inst = "//OPNsense/OpenVPN/Instances/Instance[@uuid='{$u['server']}']";
T::eq('server', os_text($xa, "{$inst}/role"), 'side A runs the server instance');
T::ok(os_text($xa, "{$inst}/dev_type") === 'tun' && os_text($xa, "{$inst}/topology") === 'p2p' && os_text($xa, "{$inst}/proto") === 'udp'
      && os_text($xa, "{$inst}/port") === '1195' && os_text($xa, "{$inst}/server") === '10.254.255.0/30' && os_text($xa, "{$inst}/enabled") === '1',
    'tun, p2p topology, UDP 1195, the /30 transfer network');
T::eq('10.40.0.0/24', os_text($xa, "{$inst}/route"), "the server routes side B's networks into the tunnel");
T::ok(os_text($xa, "{$inst}/remote_cert_tls") === '1' && os_text($xa, "{$inst}/verify_client_cert") === 'require' && os_text($xa, "{$inst}/tls_key") === $u['tls']
      && os_text($xa, "{$inst}/authmode") === '' && os_text($xa, "{$inst}/push_route") === '', 'certificates required both ways, the tls-crypt key, no user authentication');
$caRef = os_text($xa, "{$inst}/ca");
$certRef = os_text($xa, "{$inst}/cert");
T::ok($caRef !== null && $caRef === os_text($xa, "/*/ca[@uuid='{$u['ca']}']/refid") && $certRef === os_text($xa, "/*/cert[@uuid='{$u['server_cert']}']/refid")
      && os_text($xa, "/*/cert[@uuid='{$u['server_cert']}']/caref") === $caRef, 'the instance references the link CA and the server certificate, which names the CA');
T::ok(base64_decode((string)os_text($xa, "/*/ca[@uuid='{$u['ca']}']/crt")) === $link['ca_cert'] && os_text($xa, "/*/ca[@uuid='{$u['ca']}']/prv") === '',
    "the CA certificate is written without the CA's key");
$srvKeyOnFw = base64_decode((string)os_text($xa, "/*/cert[@uuid='{$u['server_cert']}']/prv"));
T::ok(base64_decode((string)os_text($xa, "/*/cert[@uuid='{$u['server_cert']}']/crt")) === $link['server_cert'] && openssl_x509_check_private_key($link['server_cert'], $srvKeyOnFw),
    'the server certificate and its key');
T::ok($xa->query("/*/cert[@uuid='{$u['client_cert']}']")->length === 0, "the client's key is not written to the server");
$tlsA = os_text($xa, "//OPNsense/OpenVPN/StaticKeys/StaticKey[@uuid='{$u['tls']}']/key");
T::ok($tlsA === opnmgr_decrypt($link['tls_key_enc']) && os_text($xa, "//OPNsense/OpenVPN/StaticKeys/StaticKey[@uuid='{$u['tls']}']/mode") === 'crypt', 'the tls-crypt key');
$cso = "//OPNsense/OpenVPN/Overwrites/Overwrite[@uuid='{$u['cso']}']";
T::ok(os_text($xa, "{$cso}/common_name") === $link['client_cn'] && os_text($xa, "{$cso}/remote_networks") === '10.40.0.0/24'
      && os_text($xa, "{$cso}/servers") === $u['server'] && os_text($xa, "{$cso}/block") === '0' && os_text($xa, "{$cso}/enabled") === '1',
    "an override gives side B's networks to the client certificate (iroute), on this server only");
T::ok($xa->query('//alias[name="OPNMGR_OVPN_S2S_' . (int)$link['id'] . '_REMOTE"]')->length === 1 && $xa->query('//alias[name="OPNMGR_OVPN_S2S_' . (int)$link['id'] . '_LOCAL"]')->length === 1,
    'aliases of both sites');
$wanRule = '//OPNsense/Firewall/Filter/rules/rule[contains(description, "OpenVPN link HQ-Branch: the other site connects")]';
T::ok($xa->query($wanRule)->length === 1 && strtolower((string)os_text($xa, "{$wanRule}/protocol")) === 'udp' && os_text($xa, "{$wanRule}/interface") === 'wan'
      && os_text($xa, "{$wanRule}/destination_port") === '1195', 'a WAN rule for UDP port 1195');
T::ok($xa->query('//OPNsense/Firewall/Filter/rules/rule[interface="openvpn" and contains(description, "OpenVPN link HQ-Branch: other site to this site")]')->length === 1,
    'a pass rule on the OpenVPN interface group');

T::group('Side B: the client');
$instB = "//OPNsense/OpenVPN/Instances/Instance[@uuid='{$u['client']}']";
T::ok(os_text($xb, "{$instB}/role") === 'client' && os_text($xb, "{$instB}/remote") === '203.0.113.10:1195' && os_text($xb, "{$instB}/server") === ''
      && os_text($xb, "{$instB}/dev_type") === 'tun' && os_text($xb, "{$instB}/proto") === 'udp', 'side B runs a client instance connecting to side A on UDP 1195');
T::eq('10.0.0.0/24', os_text($xb, "{$instB}/route"), "the client routes side A's networks into the tunnel");
T::ok($xb->query("//OPNsense/OpenVPN/Instances/Instance[@uuid='{$u['server']}']")->length === 0 && $xb->query($cso)->length === 0,
    'no server instance and no override on the client');
$cliKeyOnFw = base64_decode((string)os_text($xb, "/*/cert[@uuid='{$u['client_cert']}']/prv"));
T::ok(base64_decode((string)os_text($xb, "/*/cert[@uuid='{$u['client_cert']}']/crt")) === $link['client_cert'] && openssl_x509_check_private_key($link['client_cert'], $cliKeyOnFw)
      && os_text($xb, "{$instB}/cert") === os_text($xb, "/*/cert[@uuid='{$u['client_cert']}']/refid") && os_text($xb, "{$instB}/ca") === $caRef
      && $xb->query("/*/cert[@uuid='{$u['server_cert']}']")->length === 0, 'the client certificate and key, the same CA; the server key is not written here');
T::eq($tlsA, os_text($xb, "//OPNsense/OpenVPN/StaticKeys/StaticKey[@uuid='{$u['tls']}']/key"), 'the same tls-crypt key');
T::ok($xb->query('//OPNsense/Firewall/Filter/rules/rule[contains(description, "OpenVPN link HQ-Branch: the other site connects")]')->length === 0
      && $xb->query('//OPNsense/Firewall/Filter/rules/rule[interface="openvpn" and contains(description, "OpenVPN link HQ-Branch")]')->length === 1,
    'the client opens no WAN port; it has the OpenVPN rule');

T::group('Idempotence and stored plans');
$again = os_plan($fA, $r['deployment_id'], $pA['xml']);
$againB = os_plan($fB, $r['deployment_id'], $pB['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && $againB['ok'] && $againB['change_count'] === 0, 'planning against the applied configurations changes nothing');
$pub = json_encode(policy_plan_public($pA)) . json_encode(policy_plan_public($pB));
T::ok(!str_contains($pub, 'PRIVATE KEY') && !str_contains($pub, base64_encode($srvKeyOnFw)) && !str_contains($pub, base64_encode($cliKeyOnFw))
      && !str_contains($pub, (string)$tlsA), 'no private key and no tls-crypt key appears in a stored plan');
T::ok(!vpn_ovpns2s_create(platform_firewall($fB), platform_firewall($fA), ['listen_port' => 1196, 'tunnel_cidr' => '10.254.255.8/30', 'a_networks' => '10.40.0.0/24',
                                                                     'b_networks' => '10.0.0.0/24'] + $ok)['ok'], 'the same two firewalls cannot be linked twice');

T::group('The link check');
$since = date('Y-m-d H:i:s', time() - 30);
T::ok(!policy_link_check_status($checks, $since)['ok'], 'not confirmed before the agents report the connection');
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status, enabled, updated_at) VALUES (?, 'openvpn', 'HQ-Branch', 'up', 1, NOW())")->execute([$fA]);
T::ok(!policy_link_check_status($checks, $since)['ok'], 'one side up is not enough');
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status, enabled, updated_at) VALUES (?, 'ipsec', 'HQ-Branch', 'up', 1, NOW())")->execute([$fB]);
T::ok(!policy_link_check_status($checks, $since)['ok'], 'an IPsec tunnel of the same name does not count');
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status, enabled, updated_at) VALUES (?, 'openvpn', 'HQ-Branch', 'up', 1, NOW())")->execute([$fB]);
T::ok(policy_link_check_status($checks, $since)['ok'], 'confirmed once both report it up after the apply');
T::ok(!policy_link_check_status($checks, date('Y-m-d H:i:s', time() + 60))['ok'], 'a report from before the apply does not count');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A device outside OPNManager');
$fC = os_fw($home, '203.0.113.30');
$e = vpn_ovpns2s_create(platform_firewall($fC), null, ['name' => 'To-Branch', 'a_endpoint' => 'vpn.hq.example', 'b_networks' => '172.20.0.0/16',
                                                       'b_label' => 'Branch router', 'tunnel_cidr' => '10.254.255.4/30'] + $ok);
$le = vpn_ovpns2s_link((int)$e['link_id']);
T::ok($e['ok'] && $e['peer_settings']['Server (this firewall)'] === 'vpn.hq.example UDP 1195' && $e['peer_settings']['Networks behind the device'] === '172.20.0.0/16',
    'the settings for the other device are handed over: ' . implode('; ', $e['errors']));
$prof = $e['profile'];
$blk = fn(string $tag) => preg_match("#<{$tag}>\n(.*?)\n</{$tag}>#s", $prof, $m) ? $m[1] . "\n" : '';
T::ok(str_contains($prof, "\nclient\n") && str_contains($prof, "remote vpn.hq.example 1195\n") && str_contains($prof, "proto udp\n") && str_contains($prof, "route 10.0.0.0 255.255.255.0\n")
      && str_contains($prof, 'verify-x509-name "' . vpn_ovpn_cert_cn($le['server_cert']) . '" name') && str_contains($prof, "remote-cert-tls server\n"),
    "the profile connects to this firewall, checks the server's certificate name and routes this site's networks");
T::ok($blk('ca') === $le['ca_cert'] && $blk('cert') === $le['client_cert'] && openssl_x509_check_private_key($le['client_cert'], $blk('key'))
      && $blk('tls-crypt') === opnmgr_decrypt($le['tls_key_enc']), 'it carries the CA, the client certificate with its key, and the tls-crypt key');
T::ok(!array_key_exists('client_key_enc', $le) || $le['client_key_enc'] === null, "the device's private key is not stored");
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$e['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::eq([$fC], array_map('intval', $targets), 'only the managed firewall is deployed to');
$pe = os_plan($fC, $e['deployment_id']);
$xe = os_x($pe['xml']);
$ue = policy_ovpns2s_uuids((int)$le['template_id'], 'ovpns2s_' . (int)$le['id']);
T::ok($pe['ok'] && !$pe['blockers'] && os_text($xe, "//OPNsense/OpenVPN/Instances/Instance[@uuid='{$ue['server']}']/role") === 'server'
      && os_text($xe, "//OPNsense/OpenVPN/Overwrites/Overwrite[@uuid='{$ue['cso']}']/remote_networks") === '172.20.0.0/16', 'its server side is planned');
$audit = (string)db()->query("SELECT GROUP_CONCAT(CONCAT(message, COALESCE(metadata, ''))) FROM audit_log WHERE action LIKE 'vpn.openvpn_s2s.%'")->fetchColumn();
T::ok(str_contains($audit, 'To-Branch') && !str_contains($audit, 'PRIVATE KEY') && !str_contains($audit, trim($blk('key'))), 'the creation is audited, without the key');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Collisions');
$busy = str_replace('<Instances/>', '<Instances><Instance uuid="aaaaaaaa-1111-4222-8333-444444444444"><vpnid>1</vpnid><enabled>1</enabled><role>server</role>'
    . '<proto>udp</proto><port>1195</port><server>10.254.255.4/30</server><route>172.20.5.0/24</route><description>Old server</description></Instance></Instances>', $home);
$bl = implode(' ', os_plan($fC, $e['deployment_id'], $busy)['blockers']);
T::ok(str_contains($bl, "'Old server' already listens on udp/1195"), 'another instance on the same UDP port blocks');
T::ok(str_contains($bl, 'The transfer network 10.254.255.4/30 overlaps OpenVPN instance'), 'an instance using the transfer network blocks');
T::ok(str_contains($bl, '172.20.0.0/16 is already routed through OpenVPN instance'), "the other site's networks already routed through another instance block");
$overlap = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>.*?<subnet>)[^<]+(</subnet>)#s', '${1}172.20.5.1${2}24${3}', $home, 1);
T::ok(str_contains(implode(' ', os_plan($fC, $e['deployment_id'], $overlap)['blockers']), "overlaps this firewall's lan network"), "the other site's network overlapping a local interface blocks");
$noOv = preg_replace('#<OpenVPN version="[^"]*"[^>]*>.*?</OpenVPN>#s', '', $home, 1);
T::ok(str_contains(implode(' ', os_plan($fC, $e['deployment_id'], $noOv)['blockers']), 'no OpenVPN (instances) section'), 'a configuration without the OpenVPN instances section is blocked');
T::ok(!vpn_ovpns2s_create(platform_firewall($fC), null, ['name' => 'Second', 'b_label' => 'x', 'b_networks' => '172.30.0.0/16', 'tunnel_cidr' => '10.254.255.12/30'] + $ok)['ok'],
    'a second link on the same port of the same firewall is refused before planning');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removal and platforms');
$rm = vpn_ovpns2s_remove($le);
$pd = os_plan($fC, $rm['deployment_id'], $pe['xml']);
$xd = os_x($pd['xml']);
T::ok($pd['ok'] && $xd->query("//*[@uuid='" . implode("' or @uuid='", array_values($ue)) . "']")->length === 0,
    'removal deletes the CA, the certificate, the tls-crypt key, the instance and the override');
T::ok($xd->query('//alias[starts-with(name, "OPNMGR_OVPN_S2S_' . (int)$le['id'] . '_")]')->length === 0 && $xd->query('//rule[contains(description, "OpenVPN link To-Branch")]')->length === 0,
    'and its aliases and rules');
$foreign = array_filter($pd['changes'], fn($ch) => $ch['op'] === 'delete' && str_starts_with((string)$ch['key'], 'removed:')
                                                 && !in_array(substr((string)$ch['key'], 8), array_values($ue), true));
T::ok(!$foreign && $xd->query('/*/cert[@uuid]')->length === os_x($home)->query('/*/cert[@uuid]')->length
      && $xd->query('//OPNsense/OpenVPN/Instances/Instance')->length === 0, 'nothing else is deleted: ' . json_encode(array_values($foreign)));
$rmA = vpn_ovpns2s_remove($link);
$dB = os_plan($fB, $rmA['deployment_id'], $pB['xml']);
T::ok($dB['ok'] && os_x($dB['xml'])->query("//*[@uuid='{$u['client']}' or @uuid='{$u['client_cert']}' or @uuid='{$u['tls']}' or @uuid='{$u['ca']}']")->length === 0
      && db()->query('SELECT coordination FROM policy_deployments WHERE id = ' . (int)$rmA['deployment_id'])->fetchColumn() === 'all_or_nothing',
    'removing a managed link removes the client side too, both firewalls together');
$fP = os_fw($home, '203.0.113.40', 'pfsense');
T::ok(!vpn_ovpns2s_create(platform_firewall($fP), null, ['b_label' => 'x'] + $ok)['ok'], 'pfSense is refused with a reason');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__os_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('o', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$fU = os_fw($home, '203.0.113.50');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Site-to-site links (OpenVPN)') && str_contains($pg['body'], 'name="ovpns2s_peer"'), 'the VPN tab offers a new OpenVPN link');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU, 'ovpns2s_peer' => 'external']]);
T::ok(str_contains($pg['body'], 'id="ovpns2s-new"') && str_contains($pg['body'], 'name="b_label"') && str_contains($pg['body'], 'name="tunnel_cidr"'),
    'step 2 for an outside device asks for its name, networks, port and transfer network');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Site-to-site links (OpenVPN)') && !str_contains($pg['body'], 'name="ovpns2s_peer"'), 'read-only users see the section without the form');
$post = ['csrf' => str_repeat('o', 64), 'firewall_id' => $fU, 'action' => 'create', 'peer_id' => 0, 'name' => 'To-Partner', 'a_endpoint' => '203.0.113.50',
         'a_networks' => '10.0.0.0/24', 'b_label' => 'Partner router', 'b_networks' => '172.21.0.0/16', 'listen_port' => 1197, 'tunnel_cidr' => '10.254.255.16/30'];
$n = (int)db()->query('SELECT COUNT(*) FROM vpn_ovpn_links')->fetchColumn();
$ro = call_endpoint('vpn_openvpn_s2s.php', ['session' => $U['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && (int)db()->query('SELECT COUNT(*) FROM vpn_ovpn_links')->fetchColumn() === $n, 'read-only users cannot create a link (server-side)');
$bad = call_endpoint('vpn_openvpn_s2s.php', ['session' => $U['admin'], 'post' => ['csrf' => str_repeat('x', 64)] + $post]);
T::ok((int)db()->query('SELECT COUNT(*) FROM vpn_ovpn_links')->fetchColumn() === $n && str_contains($bad['body'], 'Invalid CSRF token'), 'a wrong CSRF token changes nothing');
$ad = call_endpoint('vpn_openvpn_s2s.php', ['session' => $U['admin'], 'post' => $post]);
$new = db()->query("SELECT * FROM vpn_ovpn_links WHERE name = 'To-Partner'")->fetch(PDO::FETCH_ASSOC);
T::ok(is_array($new) && str_contains($ad['body'], 'BEGIN PRIVATE KEY') && str_contains($ad['body'], 'remote 203.0.113.50 1197') && str_contains($ad['body'], 'Review the plan')
      && $new['client_key_enc'] === null, 'an administrator creates it and sees the profile once; the key is not kept');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fU]]);
T::ok(str_contains($pg['body'], 'Partner router') && !str_contains($pg['body'], 'PRIVATE KEY'), 'the VPN tab lists it, never a key');
$rmPost = ['csrf' => str_repeat('o', 64), 'firewall_id' => $fU, 'action' => 'remove', 'link_id' => is_array($new) ? $new['id'] : 0];
call_endpoint('vpn_openvpn_s2s.php', ['session' => $U['readonly'], 'post' => $rmPost]);
T::eq('active', db()->query('SELECT status FROM vpn_ovpn_links WHERE id = ' . (int)($new['id'] ?? 0))->fetchColumn(), 'read-only users cannot remove it');
call_endpoint('vpn_openvpn_s2s.php', ['session' => $U['admin'], 'post' => $rmPost]);
T::eq('removed', db()->query('SELECT status FROM vpn_ovpn_links WHERE id = ' . (int)($new['id'] ?? 0))->fetchColumn(), 'an administrator removes it from the page');

exit(T::summary());
