<?php
/**
 * Hand-over to the separate tunnel origin (security.tunnel_origin). Served only on the tunnel origin: redeems the
 * one-time token the manager issued, sets the host-only grant cookie for that tunnel session and continues to the proxy.
 */
require_once __DIR__ . '/inc/bootstrap.php';

$to = tunnel_origin();
if (!$to || !tunnel_origin_is_request($to)) {
    http_response_code(404);
    header('Content-Type: text/plain');
    exit('Not found');
}
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
$sessionId = (int)($_GET['session'] ?? 0);
$r = tunnel_origin_handoff_redeem($sessionId, (string)($_GET['t'] ?? ''));
if (!$r['ok']) {
    http_response_code(403);
    header('Content-Type: text/plain');
    exit($r['error']);
}
setcookie(tunnel_origin_cookie_name($sessionId), $r['cookie'], ['expires' => $r['expires'], 'path' => '/', 'secure' => true,
          'httponly' => true, 'samesite' => 'Lax']);
$next = $r['next'];
if (!preg_match('#^/tunnel_proxy\.php\?(.*)$#', $next, $m)) { $next = '/tunnel_proxy.php?session=' . $sessionId; }
else {
    parse_str($m[1], $q);
    if ((int)($q['session'] ?? 0) !== $sessionId) { $next = '/tunnel_proxy.php?session=' . $sessionId; }
}
header('Location: ' . $next, true, 302);
