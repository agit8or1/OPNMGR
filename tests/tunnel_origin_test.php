<?php
/**
 * Separate origin for firewall web UIs (security.tunnel_origin, 3.115.0).
 *
 * With tunnel_origin_url set, a firewall's web UI is served only on that origin: the manager hands a signed-in
 * operator over with a one-time token, the tunnel origin trusts only its own host-only grant cookie, and no manager
 * page answers there. Off (the default) nothing changes. Simulated requests; no DNS name is configured in production.
 *
 *   DB_NAME=opnsense_fw_test php tests/tunnel_origin_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/tunnel_origin.php';

$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__to_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
}
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, web_port) VALUES (?, '192.0.2.40', ?, 'online', 443)")
    ->execute(['to-' . bin2hex(random_bytes(3)) . '.example', bin2hex(random_bytes(16))]);
$FW = (int)db()->lastInsertId();
$mkSession = function (int $owner, string $status = 'active') use ($FW): int {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, status, expires_at, created_by_user_id, access_token)
                   VALUES (?, '198.51.100.20', 1, ?, DATE_ADD(NOW(), INTERVAL 1 HOUR), ?, ?)")->execute([$FW, $status, $owner, bin2hex(random_bytes(24))]);
    return (int)db()->lastInsertId();
};
register_shutdown_function(function () use ($U, $FW) {
    db()->exec("DELETE FROM settings WHERE name = 'tunnel_origin_url'");
    db()->exec("DELETE FROM tunnel_origin_tokens WHERE session_id IN (SELECT id FROM ssh_access_sessions WHERE firewall_id = {$FW})");
    db()->exec("DELETE FROM ssh_access_sessions WHERE firewall_id = {$FW}");
    db()->exec("DELETE FROM audit_log WHERE firewall_id = {$FW}");
    db()->exec("DELETE FROM firewalls WHERE id = {$FW}");
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
});
$set = fn(?string $v) => $v === null ? db()->exec("DELETE FROM settings WHERE name = 'tunnel_origin_url'")
    : db()->prepare("INSERT INTO settings (name, value) VALUES ('tunnel_origin_url', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$v]);
$onTunnel = ['Host' => 'fwui.example'];

T::group('The origin value');
T::eq('https://fwui.example', tunnel_origin_parse('https://FWUI.example/')['origin'] ?? null, 'an https DNS name is accepted and normalised');
T::eq('https://fwui.example:8443', tunnel_origin_parse('https://fwui.example:8443')['origin'] ?? null, 'a non-default port is kept');
foreach (['http://fwui.example', 'https://192.0.2.7', 'https://fwui.example/path', 'https://user@fwui.example', 'https://fwui', 'https://fwui.example?x=1', 'javascript:alert(1)', ''] as $bad) {
    T::ok(tunnel_origin_parse($bad) === null, "refused: '{$bad}'");
}
$set(null);
T::ok(tunnel_origin() === null, 'unset by default (feature off)');
$set('not a url');
T::ok(tunnel_origin() === null, 'an invalid stored value is treated as off, not half on');

T::group('Off: nothing changes');
$set(null);
$sid = $mkSession($U['technician']['user_id']);
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'get' => ['session' => $sid]]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'tunnel_origin_handoff'), 'a signed-out request is still refused by the login check');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM tunnel_origin_tokens WHERE session_id = {$sid}")->fetchColumn(), 'no hand-over tokens are issued while off');
$r = call_endpoint('tunnel_origin_handoff.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid, 't' => 'x']]);
T::eq(404, $r['status'], 'the hand-over endpoint does not exist while off');
$r = call_endpoint('dashboard.php', ['method' => 'GET', 'headers' => $onTunnel, 'session' => $U['admin']]);
T::ok($r['status'] !== 404, 'manager pages answer on any host while off');

T::group('On: manager origin hands over');
$set('https://fwui.example');
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['session' => $sid, 'path' => '/ui/core/dashboard']]);
T::eq(302, $r['status'], 'the owner is redirected instead of being served the firewall UI on the manager origin');
$tok = db()->query("SELECT * FROM tunnel_origin_tokens WHERE kind = 'handoff' AND session_id = {$sid}")->fetch(PDO::FETCH_ASSOC);
T::ok($tok && (int)$tok['user_id'] === $U['technician']['user_id'] && strlen($tok['token_hash']) === 64 && str_contains($tok['next_path'], 'path=%2Fui%2Fcore%2Fdashboard'),
      'a one-time token is stored as a hash, bound to the session, the user and the requested path');
T::ok(strtotime($tok['expires_at']) - time() <= TUNNEL_ORIGIN_HANDOFF_TTL + 2, 'the hand-over expires within a minute');
$other = $mkSession($U['admin']['user_id']);
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['session' => $other]]);
T::eq(403, $r['status'], 'another user\'s session is still refused before any hand-over');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM tunnel_origin_tokens WHERE session_id = {$other}")->fetchColumn(), 'and no token is issued for it');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'tunnel.origin.handoff' AND firewall_id = {$FW}")->fetchColumn(), 'the hand-over is audited');

T::group('On: the tunnel origin');
$url = tunnel_origin_handoff_issue($sid, $U['technician']['user_id'], '/tunnel_proxy.php?session=' . $sid . '&path=%2Fui%2F');
T::ok(str_starts_with((string)$url, 'https://fwui.example/tunnel_origin_handoff.php?session=' . $sid . '&t='), 'the hand-over URL is on the tunnel origin');
parse_str((string)parse_url((string)$url, PHP_URL_QUERY), $q);
$r = call_endpoint('tunnel_origin_handoff.php', ['method' => 'GET', 'get' => ['session' => $sid, 't' => $q['t']]]);
T::eq(404, $r['status'], 'the hand-over is not served on the manager origin');
$red = tunnel_origin_handoff_redeem($sid + 999999, $q['t']);
T::ok(!$red['ok'], 'a token is bound to its session');
$red = tunnel_origin_handoff_redeem($sid, $q['t']);
T::ok($red['ok'] && strlen($red['cookie']) >= 40 && $red['next'] === '/tunnel_proxy.php?session=' . $sid . '&path=%2Fui%2F', 'redeemed once: a grant and the path to continue to');
T::ok(!tunnel_origin_handoff_redeem($sid, $q['t'])['ok'], 'a token cannot be used twice');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM tunnel_origin_tokens WHERE kind = 'grant' AND session_id = {$sid} AND token_hash = '" . hash('sha256', $red['cookie']) . "'")->fetchColumn(),
      'only the grant\'s hash is stored');
db()->prepare("UPDATE tunnel_origin_tokens SET expires_at = DATE_SUB(NOW(), INTERVAL 1 SECOND) WHERE kind = 'handoff' AND session_id = ? AND used_at IS NULL")->execute([$sid]);
$late = tunnel_origin_handoff_issue($sid, $U['technician']['user_id']);
parse_str((string)parse_url((string)$late, PHP_URL_QUERY), $lq);
db()->prepare("UPDATE tunnel_origin_tokens SET expires_at = DATE_SUB(NOW(), INTERVAL 1 SECOND) WHERE token_hash = ?")->execute([hash('sha256', $lq['t'])]);
T::ok(!tunnel_origin_handoff_redeem($sid, $lq['t'])['ok'], 'an expired token is refused');
$closed = $mkSession($U['technician']['user_id'], 'closed');
$cu = tunnel_origin_handoff_issue($closed, $U['technician']['user_id']);
parse_str((string)parse_url((string)$cu, PHP_URL_QUERY), $cq);
T::ok(!tunnel_origin_handoff_redeem($closed, $cq['t'])['ok'], 'no grant for a tunnel session that is no longer active');

$h2 = tunnel_origin_handoff_issue($sid, $U['technician']['user_id']);
parse_str((string)parse_url((string)$h2, PHP_URL_QUERY), $q2);
$r = call_endpoint('tunnel_origin_handoff.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid, 't' => $q2['t']]]);
T::eq(302, $r['status'], 'the hand-over endpoint on the tunnel origin redeems and continues');
$r = call_endpoint('tunnel_origin_handoff.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid, 't' => $q2['t']]]);
T::eq(403, $r['status'], 'replaying the same hand-over link is refused');

$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'headers' => $onTunnel, 'session' => $U['admin'], 'get' => ['session' => $sid]]);
T::eq(403, $r['status'], 'on the tunnel origin a manager session is not accepted, only the grant');
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid], 'cookies' => [tunnel_origin_cookie_name($sid) => 'forged']]);
T::eq(403, $r['status'], 'a forged grant cookie is refused');
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $other], 'cookies' => [tunnel_origin_cookie_name($other) => $red['cookie']]]);
T::eq(403, $r['status'], 'a grant for one session does not open another');
T::eq($U['technician']['user_id'], tunnel_origin_grant_user($sid, $red['cookie']), 'the grant stands for the user it was handed to');
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid], 'cookies' => [tunnel_origin_cookie_name($sid) => $red['cookie']]]);
T::ok($r['status'] !== 403 && $r['status'] !== 302, "with its grant the proxy serves the session on the tunnel origin (no tunnel listens in CI, so the upstream fails: status {$r['status']})");
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$U['technician']['user_id']]);
$r = call_endpoint('tunnel_proxy.php', ['method' => 'GET', 'headers' => $onTunnel, 'get' => ['session' => $sid], 'cookies' => [tunnel_origin_cookie_name($sid) => $red['cookie']]]);
T::eq(403, $r['status'], 'a grant stops working when its user is disabled');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$U['technician']['user_id']]);

T::group('On: no manager page answers on the tunnel origin');
foreach (['dashboard.php', 'login.php', 'settings.php', 'api/speedtest_servers.php', 'agent_checkin.php'] as $page) {
    $r = call_endpoint($page, ['method' => 'GET', 'headers' => $onTunnel, 'session' => $U['admin']]);
    T::eq(404, $r['status'], "{$page} is 404 on the tunnel origin");
}
$r = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok($r['status'] === 200, 'the manager origin is unaffected');

T::group('Configuration script');
$out = shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/set_tunnel_origin.php') . ' https://192.0.2.9 2>&1; echo "rc=$?"');
T::ok(str_contains((string)$out, 'refusing') && str_contains((string)$out, 'rc=1'), 'the script refuses an IP address');
$out = shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/set_tunnel_origin.php') . ' --off 2>&1');
T::ok(str_contains((string)$out, 'off') && tunnel_origin() === null, 'the script turns it off');

exit(T::summary());
