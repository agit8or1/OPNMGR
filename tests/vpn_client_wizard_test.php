<?php
/**
 * VPN client setup wizard (vpn.client_wizard), against the disposable database and the sanitized OPNsense 26.7
 * fixtures. No firewall is contacted.
 *
 * Proves: the page needs vpn.configure (read-only users are refused) and sits in the Network navigation with that gate;
 * step 1 lists only firewalls in the user's customer scope, and an out-of-scope id is refused like a missing one;
 * step 2 lists only the remote-access servers that exist on the firewall, with their status, and with none links to
 * the firewall's VPN tab; step 3 posts to the existing action page with that form's field names, the session's CSRF
 * token and return=wizard, and a type the firewall lacks falls back to step 2; posting those fields through the
 * existing actions creates the client and the result page links back to the wizard (only when asked); the client-app
 * links (official sources, new tab, noopener noreferrer) render on the wizard and on the three result pages; every
 * rendered step passes the strict CSP shape (nonced scripts, no inline handlers).
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_client_wizard_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/navigation_model.php';
require_once TEST_ROOT . '/inc/vpn/client_apps.php';
require_once TEST_ROOT . '/inc/vpn/remote_access.php';
require_once TEST_ROOT . '/inc/vpn/openvpn_remote_access.php';
require_once TEST_ROOT . '/inc/vpn/ipsec_remote_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$_SESSION = ['user_id' => 1, 'username' => 'vpn-wizard-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-vpnwiz-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$USERS = [];
$CUST = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$USERS, &$CUST, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        foreach (['vpn_wg_servers', 'vpn_ovpn_servers', 'vpn_ipsec_ra_servers'] as $st) {
            $q = db()->prepare("SELECT id, template_id FROM {$st} WHERE firewall_id = ?");
            $q->execute([$id]);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $s) {
                foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                    db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$s['template_id']]);
                }
                db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$s['template_id']]);
                $child = ['vpn_wg_servers' => 'vpn_wg_peers', 'vpn_ovpn_servers' => 'vpn_ovpn_clients', 'vpn_ipsec_ra_servers' => 'vpn_ipsec_ra_users'][$st];
                db()->prepare("DELETE FROM {$child} WHERE server_id = ?")->execute([$s['id']]);
            }
            db()->prepare("DELETE FROM {$st} WHERE firewall_id = ?")->execute([$id]);
        }
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($USERS as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    foreach ($CUST as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function wiz_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function wiz_fw(string $xml, ?int $customerId): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'wiz-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => '198.51.100.71', 'wan_ip' => '203.0.113.71',
             'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online', 'update_ring' => 'production', 'customer_id' => $customerId,
             'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = sprintf('%s/fw%d.xml', $TMP, $id);
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
function wiz_host(int $id): string {
    return (string)db()->query('SELECT hostname FROM firewalls WHERE id = ' . $id)->fetchColumn();
}
/** '' when the page has the strict-CSP shape (as tests/deferred_security_ops_test.php checks it), else the problem. */
function wiz_csp(string $body): string {
    preg_match_all('/<script\b([^>]*)>/i', $body, $tags);
    foreach ($tags[1] as $attrs) {
        if (!preg_match('/\bsrc=/', $attrs) && !str_contains($attrs, 'application/json') && !preg_match('/\bnonce="[^"]+"/', $attrs)) {
            return 'inline script without nonce';
        }
    }
    if (preg_match('/<[a-z][^>]*\son[a-z]+\s*=/i', $body, $m)) { return 'handler attribute: ' . substr($m[0], 0, 80); }
    if (preg_match('/href\s*=\s*["\']\s*javascript:/i', $body)) { return 'javascript: URL'; }
    return '';
}
/** The <form id="wiz-client-form"> of step 3: its action and its named inputs => values. */
function wiz_form(string $body): array {
    if (!preg_match('~<form\b[^>]*id="wiz-client-form"[^>]*>(.*?)</form>~s', $body, $m)
        || !preg_match('~<form\b[^>]*\baction="([^"]+)"[^>]*id="wiz-client-form"~', $body, $a)) {
        return ['action' => null, 'fields' => []];
    }
    preg_match_all('~<(?:input|select|textarea)\b[^>]*\bname="([^"]+)"[^>]*>~', $m[1], $f, PREG_SET_ORDER);
    $fields = [];
    foreach ($f as $x) {
        $fields[$x[1]] = preg_match('~\bvalue="([^"]*)"~', $x[0], $v) ? html_entity_decode($v[1], ENT_QUOTES) : '';
    }
    return ['action' => html_entity_decode($a[1], ENT_QUOTES), 'fields' => $fields];
}
function wiz_links_ok(string $body, string $type): bool {
    foreach (vpn_client_apps($type)['links'] as $l) {
        $u = preg_quote(htmlspecialchars($l['url'], ENT_QUOTES, 'UTF-8'), '~');
        if (!preg_match('~<a href="' . $u . '" target="_blank" rel="noopener noreferrer">~', $body)) { return false; }
    }
    return true;
}

wiz_setting('policy_manager_source_ips', '10.50.0.5');
wiz_setting('policy_max_backup_age_minutes', '60');
wiz_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Client apps (one list for the wizard and the result pages)');
T::eq(['wireguard', 'openvpn', 'ipsec'], array_keys(VPN_CLIENT_TYPES), 'three remote-access types');
T::eq('https://www.wireguard.com/install/', vpn_client_apps('wireguard')['links'][0]['url'], 'WireGuard: the official install page');
T::eq('https://openvpn.net/client/', vpn_client_apps('openvpn')['links'][0]['url'], 'OpenVPN: OpenVPN Connect');
T::ok(str_contains(vpn_client_apps('openvpn')['note'], 'other OpenVPN clients'), 'OpenVPN: the profile works in other clients too');
T::eq('https://play.google.com/store/apps/details?id=org.strongswan.android', vpn_client_apps('ipsec')['links'][0]['url'], 'IPsec on Android: strongSwan VPN Client');
T::ok(str_contains(vpn_client_apps('ipsec')['intro'], 'built in') && str_contains(vpn_client_apps('ipsec')['note'], 'NetworkManager-strongswan'),
    'IPsec: built into Windows, macOS and iOS; Linux uses strongSwan');
T::ok(vpn_client_apps('nope') === [] && vpn_client_apps_html('nope') === '', 'an unknown type has no apps');
$all = array_merge(...array_map(fn($t) => vpn_client_apps($t)['links'], array_keys(VPN_CLIENT_TYPES)));
T::ok(!array_filter($all, fn($l) => !preg_match('~^https://(www\.wireguard\.com|openvpn\.net|play\.google\.com)/~', $l['url'])), 'every link is https to an official source');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Navigation');
$navItem = null;
foreach (opnmgr_nav_model() as $g) {
    foreach ($g['items'] as $i) {
        if ($i['href'] === '/vpn_clients.php') { $navItem = $i + ['group' => $g['id']]; }
    }
}
T::ok($navItem !== null && $navItem['group'] === 'network' && $navItem['cap'] === 'vpn.configure' && $navItem['label'] === 'VPN client setup',
    'VPN client setup is in the Network section, gated by vpn.configure');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/vpn_clients.php'), "require_permission('vpn.configure');"), 'the page itself requires vpn.configure');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Fixtures');
$tag = bin2hex(random_bytes(3));
foreach (['a', 'b'] as $c) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(["__wiz_{$c}_{$tag}"]);
    $CUST[$c] = (int)db()->lastInsertId();
}
$csrf = str_repeat('w', 64);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(["__wiz_{$role}_{$tag}", $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = $USERS[] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $CUST['a']]);

$fwWg = wiz_fw($home, $CUST['a']);      // WireGuard only
$fwTwo = wiz_fw($home, $CUST['a']);     // OpenVPN and IPsec
$fwNone = wiz_fw($home, $CUST['a']);    // no remote-access server
// No VPN at all: the fixture's WireGuard instance and peer removed.
$bare = new DOMDocument(); $bare->loadXML($home);
foreach (['/opnsense/OPNsense/wireguard/server/servers/server', '/opnsense/OPNsense/wireguard/client/clients/client'] as $xp) {
    foreach (iterator_to_array((new DOMXPath($bare))->query($xp)) as $n) { $n->parentNode->removeChild($n); }
}
$fwEmpty = wiz_fw($bare->saveXML(), $CUST['a']);
$fwOut = wiz_fw($home, $CUST['b']);     // outside the technician's scope
$r = vpn_ra_create_server(platform_firewall($fwWg), ['name' => 'WizRA', 'listen_port' => 51840, 'tunnel_cidr' => '10.67.0.0/24', 'endpoint_host' => 'wg.example.net',
    'peer_dns' => '', 'access_mode' => 'split', 'allowed_networks' => '10.0.0.0/24', 'wan_interface' => 'wan']);
T::ok($r['ok'], 'WireGuard server on the first firewall: ' . implode('; ', $r['errors']));
$r = vpn_ovpn_create_server(platform_firewall($fwTwo), ['name' => 'WizOV', 'protocol' => 'udp', 'listen_port' => 1194, 'tunnel_cidr' => '10.77.0.0/24',
    'endpoint_host' => 'ov.example.net', 'peer_dns' => '', 'access_mode' => 'split', 'allowed_networks' => '10.0.0.0/24', 'wan_interface' => 'wan']);
T::ok($r['ok'], 'OpenVPN server on the second firewall: ' . implode('; ', $r['errors']));
$r = vpn_ipsec_ra_create(platform_firewall($fwTwo), ['name' => 'WizIPsec', 'endpoint_host' => 'ipsec.example.net', 'pool_cidr' => '10.78.0.0/24', 'peer_dns' => '',
    'access_mode' => 'split', 'local_networks' => '10.0.0.0/24', 'proposal' => 'compatible', 'wan_interface' => 'wan']);
T::ok(!empty($r['ok']), 'IPsec server on the second firewall: ' . implode('; ', (array)($r['errors'] ?? [])));

$get = fn(string $role, array $q = []) => call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U[$role], 'get' => $q]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Gate');
$ro = $get('readonly');
T::ok(in_array($ro['status'], [302, 403], true) && !str_contains($ro['body'], 'wiz-fw-form'), 'a read-only user is refused');
$ro2 = $get('readonly', ['firewall_id' => $fwWg, 'type' => 'wireguard']);
T::ok(in_array($ro2['status'], [302, 403], true) && !str_contains($ro2['body'], 'wiz-client-form'), 'a read-only user is refused at step 3 too');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Step 1: firewall');
$a1 = $get('admin');
T::ok($a1['status'] === 200 && str_contains($a1['body'], '<h1>VPN client setup</h1>') && str_contains($a1['body'], 'id="wiz-fw-form"'), 'the wizard renders for an administrator');
T::ok(str_contains($a1['body'], 'aria-current="step">Firewall'), 'step 1 is the current step');
foreach ([$fwWg, $fwTwo, $fwNone, $fwOut] as $f) {
    T::ok(str_contains($a1['body'], '<option value="' . $f . '"'), "an administrator sees firewall {$f}");
}
T::eq('', wiz_csp($a1['body']), 'step 1 has the strict CSP shape');
$t1 = $get('technician');
T::ok($t1['status'] === 200 && str_contains($t1['body'], '<option value="' . $fwWg . '"') && str_contains($t1['body'], '<option value="' . $fwNone . '"'),
    'a scoped technician sees the firewalls of their customer');
T::ok(!str_contains($t1['body'], '<option value="' . $fwOut . '"') && !str_contains($t1['body'], wiz_host($fwOut)), 'and not the other customer\'s firewall');
$tOut = $get('technician', ['firewall_id' => $fwOut]);
T::ok($tOut['status'] === 404 && !str_contains($tOut['body'], wiz_host($fwOut)), 'an out-of-scope firewall id is refused like a missing one');
$tOut3 = $get('technician', ['firewall_id' => $fwOut, 'type' => 'wireguard']);
T::ok($tOut3['status'] === 404 && !str_contains($tOut3['body'], 'wiz-client-form'), 'also when a type is given');
$miss = $get('admin', ['firewall_id' => 999999999]);
T::ok($miss['status'] === 404 && str_contains($miss['body'], 'Firewall not found') && !str_contains($miss['body'], 'wiz-type-title'), 'a missing firewall goes back to step 1');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Step 2: VPN type');
$s2 = $get('admin', ['firewall_id' => $fwWg]);
T::ok(str_contains($s2['body'], 'data-vpn-type="wireguard"') && !str_contains($s2['body'], 'data-vpn-type="openvpn"') && !str_contains($s2['body'], 'data-vpn-type="ipsec"'),
    'only the WireGuard server that exists is offered');
T::ok(str_contains($s2['body'], 'data-not-configured="openvpn"') && str_contains($s2['body'], 'data-not-configured="ipsec"') && !str_contains($s2['body'], 'data-not-configured="wireguard"'),
    'the types with nothing configured say "Not configured on this firewall yet"');
T::ok(str_contains($s2['body'], 'wg.example.net:51840') && str_contains($s2['body'], 'Not applied yet') && str_contains($s2['body'], '0 clients'),
    'with its address, status and client count');
T::ok(str_contains($s2['body'], 'aria-current="step">VPN<') && str_contains($s2['body'], 'href="/vpn_clients.php?firewall_id=' . $fwWg . '&amp;type=wireguard"'),
    'step 2 is current and links to step 3');
T::ok(str_contains($s2['body'], '<option value="' . $fwWg . '" selected'), 'the chosen firewall stays selected in step 1');
T::eq('', wiz_csp($s2['body']), 'step 2 has the strict CSP shape');
$s2b = $get('admin', ['firewall_id' => $fwTwo]);
T::ok(!str_contains($s2b['body'], 'data-vpn-type="wireguard"') && str_contains($s2b['body'], 'data-vpn-type="openvpn"') && str_contains($s2b['body'], 'data-vpn-type="ipsec"'),
    'a firewall with OpenVPN and IPsec offers exactly those two');
T::ok(str_contains($s2b['body'], 'UDP ov.example.net:1194') && str_contains($s2b['body'], 'ipsec.example.net') && str_contains($s2b['body'], '0 users'),
    'each with its own details');
$s2n = $get('admin', ['firewall_id' => $fwNone]);
T::ok(!str_contains($s2n['body'], 'id="wiz-no-server"') && str_contains($s2n['body'], 'data-vpn-listed="wireguard"') && str_contains($s2n['body'], 'data-no-client-server="wireguard"')
      && str_contains($s2n['body'], 'href="/firewall_details.php?id=' . $fwNone . '#vpn"') && !str_contains($s2n['body'], 'data-vpn-type='),
      'a VPN that takes no clients (a site-to-site WireGuard instance) is listed with the reason, and links to the VPN tab');
$s2e = $get('admin', ['firewall_id' => $fwEmpty]);
T::ok(str_contains($s2e['body'], 'id="wiz-no-server"') && str_contains($s2e['body'], 'No VPN is configured on this firewall yet')
      && str_contains($s2e['body'], 'href="/firewall_details.php?id=' . $fwEmpty . '#vpn"') && !str_contains($s2e['body'], 'data-vpn-type='),
      'no VPN at all: says so and links to the firewall\'s VPN tab');
$wrong = $get('admin', ['firewall_id' => $fwWg, 'type' => 'openvpn']);
T::ok(!str_contains($wrong['body'], 'wiz-client-form') && str_contains($wrong['body'], 'aria-current="step">VPN<'), 'a type the firewall lacks falls back to step 2');
$t2 = $get('technician', ['firewall_id' => $fwTwo]);
T::ok($t2['status'] === 200 && str_contains($t2['body'], 'data-vpn-type="openvpn"'), 'an in-scope technician reaches step 2');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Step 3: client form posts to the existing action');
$expect = [
    'wireguard' => [$fwWg, '/vpn_remote_access.php', 'add_client', ['csrf', 'firewall_id', 'action', 'return', 'name', 'owner']],
    'openvpn'   => [$fwTwo, '/vpn_openvpn.php', 'add_client', ['csrf', 'firewall_id', 'action', 'return', 'name', 'owner', 'expires']],
    'ipsec'     => [$fwTwo, '/vpn_ipsec_ra.php', 'add_user', ['csrf', 'firewall_id', 'action', 'return', 'username', 'owner']],
];
foreach ($expect as $type => [$fid, $url, $action, $names]) {
    $p = $get('admin', ['firewall_id' => $fid, 'type' => $type]);
    $form = wiz_form($p['body']);
    T::eq($url, $form['action'], "{$type}: the form posts to {$url}");
    T::eq($names, array_keys($form['fields']), "{$type}: with the existing form's field names");
    T::ok(($form['fields']['csrf'] ?? '') === $csrf && ($form['fields']['action'] ?? '') === $action && ($form['fields']['firewall_id'] ?? '') === (string)$fid
          && ($form['fields']['return'] ?? '') === 'wizard', "{$type}: the session's CSRF token, action {$action}, the firewall and return=wizard");
    T::ok(str_contains($p['body'], 'aria-current="step">Client') && wiz_links_ok($p['body'], $type) && str_contains($p['body'], 'data-client-apps="' . $type . '"'),
        "{$type}: step 3 shows that type's client apps");
    T::eq('', wiz_csp($p['body']), "{$type}: step 3 has the strict CSP shape");
}
foreach (array_keys(VPN_CLIENT_TYPES) as $type) {
    T::ok(wiz_links_ok($a1['body'], $type), "the wizard lists the {$type} client apps before a type is chosen");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Submitting through the existing actions');
$fieldsOf = fn(string $type) => wiz_form($get('admin', ['firewall_id' => $expect[$type][0], 'type' => $type])['body'])['fields'];
$post = fn(string $type, array $set, string $role = 'admin') => call_endpoint(ltrim($expect[$type][1], '/'), ['session' => $U[$role], 'post' => $set + $fieldsOf($type)]);

$wg = $post('wireguard', ['name' => 'Wiz laptop', 'owner' => 'Alice']);
$srvWg = vpn_ra_server($fwWg);
T::ok(count(vpn_ra_clients((int)$srvWg['id'])) === 1 && str_contains($wg['body'], 'Configuration for Wiz laptop') && str_contains($wg['body'], 'Review the plan'),
    'WireGuard: the client is added and a deployment planned, as from the VPN tab');
T::ok(str_contains($wg['body'], 'href="/vpn_clients.php?firewall_id=' . $fwWg . '&amp;type=wireguard"') && str_contains($wg['body'], 'Back to VPN client setup')
      && str_contains($wg['body'], 'href="/firewall_details.php?id=' . $fwWg . '#vpn"'), 'WireGuard: the result links back to the wizard and still to the firewall');
T::ok(wiz_links_ok($wg['body'], 'wireguard') && str_contains($wg['body'], 'Download .conf'), 'WireGuard: client apps beside the download');
T::eq('', wiz_csp($wg['body']), 'WireGuard: the result page has the strict CSP shape');

$ov = $post('openvpn', ['name' => 'Wiz phone', 'owner' => 'Bob', 'expires' => date('Y-m-d', time() + 30 * 86400)]);
$srvOv = vpn_ovpn_server($fwTwo);
T::ok(count(vpn_ovpn_clients((int)$srvOv['id'])) === 1 && str_contains($ov['body'], 'Download .ovpn') && str_contains($ov['body'], 'Back to VPN client setup')
      && str_contains($ov['body'], 'type=openvpn'), 'OpenVPN: the client is added; the result links back to the wizard');
T::ok(wiz_links_ok($ov['body'], 'openvpn') && str_contains($ov['body'], 'other OpenVPN clients'), 'OpenVPN: client apps beside the download');

$ip = $post('ipsec', ['username' => 'wizuser', 'owner' => 'Carol']);
$srvIp = vpn_ipsec_ra_server($fwTwo);
T::ok(count(vpn_ipsec_ra_users((int)$srvIp['id'])) === 1 && str_contains($ip['body'], 'Client setup for wizuser') && str_contains($ip['body'], 'type=ipsec'),
    'IPsec: the user is added; the result links back to the wizard');
T::ok(wiz_links_ok($ip['body'], 'ipsec'), 'IPsec: client apps beside the settings');

$plain = call_endpoint('vpn_remote_access.php', ['session' => $U['admin'], 'post' => ['csrf' => $csrf, 'firewall_id' => $fwWg, 'action' => 'add_client', 'name' => 'Tab client']]);
T::ok(str_contains($plain['body'], 'Configuration for Tab client') && !str_contains($plain['body'], 'Back to VPN client setup') && wiz_links_ok($plain['body'], 'wireguard'),
    'from the VPN tab (no return hint) the result page is unchanged apart from the client apps');

$ro3 = $post('wireguard', ['name' => 'Mallory'], 'readonly');
T::ok(in_array($ro3['status'], [302, 403], true) && count(vpn_ra_clients((int)$srvWg['id'])) === 2, 'the action still refuses a read-only user');
$badCsrf = $post('wireguard', ['name' => 'Forged', 'csrf' => 'wrong']);
T::ok(str_contains($badCsrf['body'], 'Reload the VPN client setup page') && count(vpn_ra_clients((int)$srvWg['id'])) === 2, 'and a wrong CSRF token changes nothing');
$outPost = call_endpoint('vpn_openvpn.php', ['session' => $U['technician'], 'post' => ['csrf' => $csrf, 'firewall_id' => $fwOut, 'action' => 'add_client', 'name' => 'X', 'return' => 'wizard']]);
T::eq(404, $outPost['status'], 'and an out-of-scope firewall');

$after = $get('admin', ['firewall_id' => $fwWg]);
T::ok(str_contains($after['body'], '2 clients'), 'step 2 counts the new clients');

exit(T::summary());
