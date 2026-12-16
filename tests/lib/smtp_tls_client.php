<?php
/**
 * Test helper for tests/smtp_conversation_test.php: runs one mailer call in its own PHP process so the caller can
 * set `-d openssl.cafile=...` (fsockopen() verifies TLS peers against the php.ini CA settings, not a stream
 * context, and openssl.cafile cannot be changed at runtime). Prints the call's result as JSON.
 *
 *   php -d openssl.cafile=CA.pem tests/lib/smtp_tls_client.php '{"fn":"send"|"verify","settings":{...}}'
 */

require_once __DIR__ . '/../bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/smtp_mailer.php';

$req = json_decode((string)($argv[1] ?? ''), true) ?: [];
$settings = (array)($req['settings'] ?? []);
if (($req['fn'] ?? '') === 'verify') {
    $result = smtp_verify_credentials($settings);
} else {
    $result = send_smtp_email($settings, 'ops@example.test', 'TLS check', '<p>over TLS</p>', 'alerts@example.test', 'OPNManager');
}
echo json_encode(['result' => $result]);
