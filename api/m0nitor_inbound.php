<?php
/**
 * Findings from m0nitor (its "Generic webhook (JSON, HMAC-signed)" notification channel).
 *
 *   POST /api/m0nitor_inbound.php?destination=<id>
 *   X-Netmon-Signature: sha256=<hex HMAC-SHA256(HMAC secret, raw body)>
 *   Authorization: <value>      only when the destination has one configured
 *
 * No session: the destination's HMAC secret is the authorisation. Every authentication failure answers the same 401.
 * Body limit 64 KiB. See docs/M0NITOR.md and inc/integrations/m0nitor.php.
 *
 * @since roadmap integ.m0nitor
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/integrations/m0nitor.php';

header('Content-Type: application/json');
header('Cache-Control: no-store');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    echo json_encode(['ok' => false, 'error' => 'method not allowed']);
    exit;
}

// Read at most 64 KiB + 1 so an oversized body is detected without buffering it all.
$raw = (string)file_get_contents('php://input', false, null, 0, M0NITOR_MAX_BODY + 1);
$res = m0nitor_inbound_handle(
    (int)($_GET['destination'] ?? 0),
    $raw,
    [
        'signature'     => $_SERVER['HTTP_X_NETMON_SIGNATURE'] ?? '',
        'authorization' => $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''),
    ],
    $_SERVER['REMOTE_ADDR'] ?? null
);
http_response_code($res['code']);
// The answer is one of a fixed set of literal bodies: nothing from the request is echoed back.
$result = match ($res['body']['result'] ?? '') {
    'raised' => 'raised', 'refreshed' => 'refreshed', 'resolved' => 'resolved', 'unmatched' => 'unmatched', 'muted' => 'muted',
    'ignored' => 'ignored', 'duplicate' => 'duplicate', 'test' => 'test', 'summary' => 'summary', default => '',
};
$error = match ($res['code']) {
    200 => '', 400 => 'invalid payload', 401 => 'unauthorized', 405 => 'method not allowed', 413 => 'payload too large', default => 'internal error',
};
echo json_encode($error === '' ? ['ok' => true, 'result' => $result] : ['ok' => false, 'error' => $error]);
