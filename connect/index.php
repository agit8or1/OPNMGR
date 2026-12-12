<?php
/**
 * Front controller for the Agit8or Connect endpoints (/.well-known/agit8or-connect and /connect/v1/...).
 * Routed here by deploy/nginx-agit8or-connect.conf. No session, no cookies: every request authenticates with the
 * protocol (signed messages, private_key_jwt + DPoP, signed events). Answers 404 while Connect is disabled.
 */
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/connect/server.php';

$headers = [];
foreach ($_SERVER as $k => $v) {
    if (str_starts_with($k, 'HTTP_')) {
        $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = (string)$v;
    }
}
if (isset($_SERVER['CONTENT_TYPE'])) {
    $headers['content-type'] = (string)$_SERVER['CONTENT_TYPE'];
}
$body = (string)file_get_contents('php://input', false, null, 0, 1048577);
[$status, $respHeaders, $respBody] = connect_dispatch([
    'method' => (string)($_SERVER['REQUEST_METHOD'] ?? 'GET'),
    'path' => (string)($_SERVER['REQUEST_URI'] ?? '/'),
    'headers' => $headers,
    'body' => $body,
    'ip' => (string)($_SERVER['REMOTE_ADDR'] ?? ''),
]);
http_response_code($status);
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
foreach ($respHeaders as $k => $v) {
    header("{$k}: " . preg_replace('/[\r\n]/', '', (string)$v));
}
echo is_string($respBody) ? $respBody : json_encode($respBody, JSON_UNESCAPED_SLASHES);
