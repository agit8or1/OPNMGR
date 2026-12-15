<?php
/**
 * Remote firewall access (3.108.1): the session popup stays usable.
 *
 * On 2026-12-14 a tunnel session stopped responding about a minute in: tunnel_proxy.php held the PHP session lock for
 * every request, including the firewall dashboard's never-ending event streams (30-minute curl limit), so the
 * browser's other requests queued for the lock, were abandoned (nginx 499) and filled PHP-FPM's pool
 * (pm.max_children 50 reached). This pins the fix, plus the popup's size and styling. A live tunnel is needed to
 * exercise it end to end, which CI does not have.
 *
 *   php tests/tunnel_session_test.php
 */
require_once __DIR__ . '/bootstrap.php';

$src = fn(string $f) => file_get_contents(TEST_ROOT . '/' . $f);
$proxy = $src('tunnel_proxy.php');

T::group('Proxy: no session lock, bounded streams');
$auth = strpos($proxy, 'require_firewall_scope(');
$close = strpos($proxy, 'session_write_close();');
$curl = strpos($proxy, 'curl_init(');
T::ok($auth !== false && $close !== false && $curl !== false && $auth < $close && $close < $curl,
      'the session lock is released after the access checks and before any upstream request');
T::ok(!preg_match('/\$_SESSION\s*\[[^\]]+\]\s*=/', substr($proxy, (int)$close)), 'nothing writes to the session after it is closed');
T::ok(str_contains($proxy, 'CURLOPT_TIMEOUT => 120,') && !str_contains($proxy, 'CURLOPT_TIMEOUT => 1800'), 'ordinary requests are limited to 2 minutes, not 30');
$stream = substr($proxy, (int)strpos($proxy, 'if ($is_streaming) {'), 2500);
T::ok(str_contains($stream, 'curl_setopt($ch, CURLOPT_TIMEOUT, 300);'), 'an event stream ends after 5 minutes (EventSource reconnects by itself)');
T::ok(str_contains($stream, 'CURLOPT_XFERINFOFUNCTION') && str_contains($stream, 'CURLOPT_NOPROGRESS, false') && str_contains($stream, 'connection_aborted() ? 1 : 0'),
      'a stream whose browser has gone is stopped');
T::ok(str_contains($stream, '": keepalive\n\n"'), 'quiet streams send an SSE comment so a departed browser is noticed');
T::ok(str_contains($stream, 'connection_aborted() ? 0 : strlen($data)'), 'writing to a closed connection stops the transfer');

T::group('Popup: full size, current design');
foreach (['firewall_details.php', 'firewalls.php', 'firewall_connect.php', 'js/tunnel_health_check.js'] as $f) {
    $code = $src($f);
    T::ok(str_contains($code, "'width=' + screen.availWidth + ',height=' + screen.availHeight") && !preg_match('/width=(800|1400),height=(600|900)/', $code),
          "{$f} opens the session window at the screen's full size");
}
$page = $src('firewall_proxy_ondemand.php');
T::ok(str_contains($page, "require __DIR__ . '/inc/head_assets.php'") && !preg_match('/#667eea|#764ba2/i', $page),
      'the connecting page uses the design system, not the old purple gradient');
T::ok(str_contains($page, 'escapeHtml(data.error') && str_contains($page, 'escapeHtml(msg)'), 'error messages are inserted as text');

T::group('SSH address: WAN, else LAN (3.108.2)');
require_once TEST_ROOT . '/inc/ssh_host.php';
$fw = ['id' => 0, 'wan_ip' => '203.0.113.51', 'lan_ip' => '10.20.0.1', 'ip_address' => '0.0.0.0', 'hostname' => 'fw.example.net'];
T::eq(['203.0.113.51', '10.20.0.1', 'fw.example.net'], firewall_ssh_candidates($fw), 'candidates: WAN, LAN, hostname; 0.0.0.0 is skipped');
$tried = [];
$probe = function (string $h) use (&$tried) { $tried[] = $h; return $h === '10.20.0.1'; };
T::eq('10.20.0.1', firewall_ssh_host($fw, $probe), 'a WAN that refuses SSH falls back to the LAN address (the data-centre firewall)');
T::eq(['203.0.113.51', '10.20.0.1'], $tried, 'the WAN is tried first and the search stops at the first answer');
T::eq('203.0.113.51', firewall_ssh_host($fw, fn() => true), 'a reachable WAN is still preferred');
T::eq('203.0.113.51', firewall_ssh_host($fw, fn() => false), 'when nothing answers, the WAN is returned so the usual error names it');
T::eq(['10.0.0.1'], firewall_ssh_candidates(['wan_ip' => '', 'lan_ip' => '10.0.0.1', 'ip_address' => '10.0.0.1', 'hostname' => 'bad host;rm']), 'duplicates and invalid hostnames are dropped');
foreach (['scripts/manage_ssh_tunnel.php', 'scripts/manage_ssh_keys.php', 'cron/tunnel_health_monitor.php', 'api/run_diagnostic.php', 'api/start_ssh_tunnel.php'] as $f) {
    $code = $src($f);
    T::ok(str_contains($code, 'firewall_ssh_host(') && !preg_match("/\\['wan_ip'\\]\\s*\\?:\\s*\\(?\\\$[a-z_]+\\['ip_address'\\]/", $code), "{$f} picks the SSH address with firewall_ssh_host()");
}

T::group('A dead session is not reused (3.108.3)');
$starter = $src('start_tunnel_async.php');
$reuse = strpos($starter, "'reused' => true");
$check = strpos($starter, 'fsockopen(\'127.0.0.1\', (int)$existing[\'tunnel_port\']');
T::ok($check !== false && $reuse !== false && $check < $reuse, 'an existing session is probed on its loopback port before it is reused');
T::ok(str_contains($starter, "SET status = 'closed', closed_reason = 'Tunnel not running'") && str_contains($starter, '$existing = false;'),
      'a session with nothing listening is closed and a new tunnel is started');

T::group('Closing a session changes nothing on the firewall (3.110.1)');
$access = $src('scripts/manage_ssh_access.php');
T::ok(!preg_match('/function\s+(create_temporary_ssh_rule|remove_ssh_rule|ssh_access_queue_rule_command)\s*\(/', $access),
      'the temporary SSH rule code and its private queue writer are gone');
$close = substr($access, (int)strpos($access, 'function close_ssh_access('), 2000);
T::ok(!str_contains($close, 'firewall_commands') && !str_contains($close, 'remove_ssh_rule(') && !str_contains($close, 'config.xml'),
      'closing a session queues no command that edits /conf/config.xml or reloads the filter');
$code = (string)preg_replace('~^\s*//.*$~m', '', $access);
T::ok(!str_contains($code, 'INSERT INTO firewall_commands'), 'manage_ssh_access.php writes nothing to the command queue');

exit(T::summary());
