<?php
/**
 * Public REST API v1 front controller (roadmap api.public; docs/API.md, docs/api/openapi.yaml).
 *
 * Bearer-token only. This file deliberately loads the agent bootstrap, which starts no session: a
 * session cookie sent with the request is never read, so signed-in browsers carry no authority here
 * and there is nothing for a cross-site request to use. Every request is authenticated by
 * papi_handle() (inc/public_api.php) with an `Authorization: Bearer opnm_...` token before any route
 * runs; the token acts as its user's current role and customer scope. GET needs the token's read
 * scope, POST its write scope; papi_handle() checks the method, media type and body size of writes.
 *
 * Reachable without server changes as /api/v1/?route=/firewalls (and /api/v1/index.php?route=...).
 * The clean form /api/v1/firewalls needs deploy/nginx-opnmgr-api.conf.
 */

require_once __DIR__ . '/../../inc/bootstrap_agent.php';
require_once __DIR__ . '/../../inc/public_api.php';

// No session: drop anything a session (or a test harness) put in place before this file ran.
if (session_status() === PHP_SESSION_ACTIVE) {
    session_abort();
}
$_SESSION = [];

// A write's body, read at most one byte past the limit so an oversized body is recognised without reading it all.
$rawBody = '';
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $rawBody = (string)file_get_contents('php://input', false, null, 0, PAPI_BODY_MAX + 1);
}

[$status, $headers, $body] = papi_handle($_SERVER, $_GET, $rawBody);

http_response_code($status);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
foreach ($headers as $name => $value) {
    header($name . ': ' . str_replace(["\r", "\n"], '', $value));
}
if (isset($body['__file']) && is_string($body['__file'])) {
    // A backup download (GET /backups/{id}/download): the file as stored, after papi_handle()'s checks and audit entry.
    header('Content-Length: ' . (string)filesize($body['__file']));
    readfile($body['__file']);
    return;
}
echo json_encode(papi_scrub($body), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
