<?php
/**
 * Per-tunnel "tunnel down" alerts (3.101.1), against the disposable database and the sanitized OPNsense 26.7 home
 * fixture (one site-to-site WireGuard peer; a roaming client is added to it).
 *
 * Proves: with a global "vpn.down off" row (as installations that muted everything have), a site-to-site tunnel still
 * alerts by default and a client tunnel does not; a tunnel's own switch wins over the firewall's and the default; a
 * firewall-wide setting wins over the default; "default" removes the tunnel's choice; the evaluator raises and mutes
 * accordingly (dry run); the per-firewall alert form keeps a tunnel switched on; the VPN tab shows the switch only to
 * those who may manage alerts; the endpoint checks permission, scope and CSRF.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_alerts_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/alert_policy.php';
require_once TEST_ROOT . '/inc/vpn/alerts.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$TMP = sys_get_temp_dir() . '/opnmgr-va-' . getmypid();
@mkdir($TMP, 0700, true);
$FW = 0;
$U = [];
$savedGlobal = db()->query("SELECT * FROM alert_policies WHERE alert_type = 'vpn.down' AND firewall_id = 0 AND object_key = ''")->fetch(PDO::FETCH_ASSOC) ?: null;
register_shutdown_function(function () use (&$FW, &$U, $TMP, $savedGlobal) {
    if ($FW) {
        foreach (['firewall_vpn_tunnels', 'backups', 'audit_log', 'alert_policies'] as $t) { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$FW]); }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$FW]);
    }
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    $savedGlobal ? alert_policy_set('vpn.down', 0, '', (bool)$savedGlobal['enabled'], $savedGlobal['threshold'], $savedGlobal['note'])
                 : alert_policy_clear('vpn.down', 0, '');
    exec('rm -rf ' . escapeshellarg($TMP));
});

// A firewall from the home fixture, with a roaming client added beside its site-to-site peer.
$xml = file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml');
$d = new DOMDocument();
$d->loadXML($xml);
$x = new DOMXPath($d);
$s2sKey = trim($x->evaluate('string(//OPNsense/wireguard/client/clients/client[1]/pubkey)'));
$clientKey = base64_encode(random_bytes(32));
$xml = preg_replace('#(<OPNsense>\s*<wireguard>.*?<clients>)#s', '$1<client uuid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"><enabled>1</enabled><name>Phone</name>'
    . '<pubkey>' . $clientKey . '</pubkey><psk/><tunneladdress>10.10.50.9/32</tunneladdress><serveraddress/><serverport/><keepalive/></client>', $xml, 1, $n);
T::ok($s2sKey !== '' && $n === 1, 'fixture prepared: a site-to-site peer and a roaming client');
db()->prepare("INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, platform_family, platform_os_version, platform_detection_confidence,
               platform_verified_at, platform_probe, last_checkin, alerts_enabled) VALUES (?, '198.51.100.70', '203.0.113.70', ?, 'online', 'opnsense', '26.7.8', 'high', NOW(), '{}', NOW(), 1)")
    ->execute(['va-' . bin2hex(random_bytes(3)) . '.example', bin2hex(random_bytes(16))]);
$FW = (int)db()->lastInsertId();
$path = "{$TMP}/fw.xml";
file_put_contents($path, $xml);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
               VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$FW, 'fw.xml', 'test', strlen($xml), $path, hash('sha256', $xml)]);
$s2sName = 'wg0:' . substr($s2sKey, 0, 12);
$cliName = 'wg0:' . substr($clientKey, 0, 12);
foreach ([[$s2sName, $s2sKey], [$cliName, $clientKey]] as [$nm, $pk]) {
    db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, status, enabled, updated_at) VALUES (?, 'wireguard', ?, ?, 'down', 1, NOW())")
        ->execute([$FW, $nm, $pk]);
}
$S2S = "wireguard/{$s2sName}";
$CLI = "wireguard/{$cliName}";

// ---------------------------------------------------------------------------------------------------------------------
T::group('Defaults by what the tunnel is');
alert_policy_set('vpn.down', 0, '', false, null, 'disabled by default (test)');
$roles = vpn_alert_roles($FW, true);
T::ok(($roles[$S2S] ?? '') === 'site_to_site' && ($roles[$CLI] ?? '') === 'remote_access', 'roles come from the VPN model: ' . json_encode($roles));
$s = vpn_alert_state($FW, $S2S);
T::ok($s['enabled'] && $s['source'] === 'role', 'a site-to-site tunnel alerts by default, even with the global vpn.down setting off');
$c = vpn_alert_state($FW, $CLI);
T::ok(!$c['enabled'] && $c['source'] === 'role', 'a client tunnel does not alert by default');
T::ok(alert_policy_allows('vpn.down', $FW, $S2S) && !alert_policy_allows('vpn.down', $FW, $CLI), 'the alert policy (used by the evaluator) agrees');
T::ok(!alert_policy_allows('vpn.down', $FW, 'wireguard/unknown-tunnel'), 'a tunnel of unknown kind is off by default');
alert_policy_set('vpn.down', 0, '', true, null, 'test: global on');
T::ok(!alert_policy_allows('vpn.down', $FW, 'wireguard/unknown-tunnel') && !alert_policy_allows('vpn.down', $FW, $CLI) && alert_policy_allows('vpn.down', $FW, $S2S),
    'even with the global setting on, only site-to-site tunnels alert by default (3.101.4)');
T::eq([$FW => 1], vpn_monitored_down([$FW]), 'dashboards count only monitored tunnels as down: the site-to-site one, not the client');
$GLOBALS['__vpn_alert_roles'] = [];
vpn_alert_roles_prefetch([$FW]);
T::eq($roles, $GLOBALS['__vpn_alert_roles'][$FW] ?? null, 'the batched role lookup (dashboard) gives the same roles as the per-firewall one');
T::eq([$FW => 1], vpn_monitored_down([$FW]), 'and the same monitored count');
alert_policy_set('vpn.down', 0, '', false, null, 'disabled by default (test)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Switches');
T::ok(vpn_alert_set($FW, $CLI, 'on')['state']['enabled'] && vpn_alert_state($FW, $CLI)['source'] === 'tunnel', 'a client tunnel can be switched on');
T::ok(!vpn_alert_set($FW, $S2S, 'off')['state']['enabled'], 'a site-to-site tunnel can be switched off');
alert_policy_set('vpn.down', $FW, '', false, null, 'firewall muted');
T::ok(vpn_alert_state($FW, $CLI)['enabled'], "a tunnel's own switch wins over the firewall-wide setting");
vpn_alert_set($FW, $S2S, 'default');
T::ok(!vpn_alert_state($FW, $S2S)['enabled'] && vpn_alert_state($FW, $S2S)['source'] === 'firewall', 'without its own choice, the firewall-wide setting wins over the default');
alert_policy_clear('vpn.down', $FW, '');
T::ok(vpn_alert_state($FW, $S2S)['enabled'] && vpn_alert_state($FW, $S2S)['source'] === 'role', '"default" returns the tunnel to the default for its kind');
T::ok(!vpn_alert_set($FW, 'wireguard/not-reported', 'on')['ok'] && !vpn_alert_set($FW, $S2S, 'maybe')['ok'], 'unknown tunnels and choices are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The evaluator (dry run)');
exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $out);
$mine = array_values(array_filter($out, fn($l) => str_contains($l, 'vpn.down') && str_contains($l, "fw={$FW} ")));
$raisedS2s = (bool)array_filter($mine, fn($l) => str_contains($l, 'RAISE  vpn.down') && str_contains($l, $s2sName));
$mutedCli = (bool)array_filter($mine, fn($l) => str_contains($l, 'MUTED  vpn.down'));
$raisedCli = (bool)array_filter($mine, fn($l) => str_contains($l, 'RAISE  vpn.down') && str_contains($l, $cliName));
T::ok($raisedS2s && $raisedCli === true, 'the down site-to-site tunnel and the client switched on raise: ' . json_encode($mine));
vpn_alert_set($FW, $CLI, 'default');
$out = [];
exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $out);
$mine = array_values(array_filter($out, fn($l) => str_contains($l, 'vpn.down') && str_contains($l, "fw={$FW} ")));
T::ok((bool)array_filter($mine, fn($l) => str_contains($l, 'MUTED  vpn.down') && str_contains($l, $CLI)) && !array_filter($mine, fn($l) => str_contains($l, 'RAISE  vpn.down') && str_contains($l, $cliName)),
    'back on its default, the client tunnel is muted');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__va_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('v', 64)];
}
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $FW]]);
T::ok(str_contains($pg['body'], 'Alert if down') && str_contains($pg['body'], 'data-key="' . htmlspecialchars($S2S) . '"') && str_contains($pg['body'], 'default for site to site'),
    'the VPN tab has a switch per tunnel, saying where its state comes from');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $FW]]);
T::ok(str_contains($pg['body'], 'Alert if down') && !str_contains($pg['body'], 'class="form-check form-switch mb-0 vpn-alert"'), 'read-only users see the state but no switch');
alert_policy_flush_cache();
$r = call_endpoint('vpn_alert.php', ['session' => $U['readonly'], 'post' => ['csrf' => str_repeat('v', 64), 'firewall_id' => $FW, 'key' => $CLI, 'choice' => 'on']]);
T::ok(in_array($r['status'], [302, 403], true) && !vpn_alert_state($FW, $CLI)['enabled'], 'read-only users cannot change a switch (server-side)');
$r = call_endpoint('vpn_alert.php', ['session' => $U['technician'], 'post' => ['csrf' => 'wrong', 'firewall_id' => $FW, 'key' => $CLI, 'choice' => 'on']]);
T::ok($r['status'] === 400 && !vpn_alert_state($FW, $CLI)['enabled'], 'a bad CSRF token is refused');
$r = call_endpoint('vpn_alert.php', ['session' => $U['technician'], 'post' => ['csrf' => str_repeat('v', 64), 'firewall_id' => $FW, 'key' => $CLI, 'choice' => 'on']]);
$j = json_decode($r['body'], true);
alert_policy_flush_cache();
T::ok(($j['ok'] ?? false) && $j['enabled'] && $j['source'] === 'tunnel' && vpn_alert_state($FW, $CLI)['enabled'], 'technicians switch a tunnel on');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'alert.policy.vpn_tunnel' AND firewall_id = {$FW}")->fetchColumn(), 'changes are audited');
$catalogue = alert_policy_catalogue();
$post = ['csrf_token' => str_repeat('v', 64), 'save_alert_policy' => '1', 'policy' => ['vpn.down' => ['state' => 'inherit', 'threshold' => '']]];
call_endpoint('firewall_details.php', ['session' => $U['admin'], 'get' => ['id' => $FW], 'post' => $post]);
alert_policy_flush_cache();
T::ok(vpn_alert_state($FW, $CLI)['enabled'] && vpn_alert_state($FW, $CLI)['source'] === 'tunnel', 'saving the per-firewall alert form keeps a tunnel switched on');

exit(T::summary());
