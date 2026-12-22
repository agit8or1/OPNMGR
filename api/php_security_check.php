<?php
/**
 * PHP security: Check now (System Updates page; roadmap security.php_runtime). Administrators only, POST with CSRF.
 * Runs the read-only checker as the web server, refreshes php.net release data for the installed branch, stores and
 * returns the result. It never installs or restarts anything (deploy/opnmgr-php-remediate, as root, does).
 */
require_once __DIR__ . '/../inc/bootstrap.php';
requireLogin();
requireAdmin();
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/php_security/store.php';

header('Content-Type: application/json');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}
$input = json_decode((string)file_get_contents('php://input'), true);
if (!csrf_verify((string)($input['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '')))) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

try {
    $baseline = phpsec_baseline();
    $branch = phpsec_pick_branch(phpsec_dpkg_php_packages('phpsec_default_runner'), PHP_VERSION);
    $refresh = phpsec_refresh_advisories($baseline, null, null, [$branch]);
    $r = phpsec_run([], true, 'check now');
    audit_log('system.php_security_check', ['object_type' => 'system', 'object_id' => 'php', 'success' => true,
        'message' => 'PHP security checked: ' . $r['status'], 'metadata' => ['status' => $r['status'], 'fingerprint' => $r['fingerprint']]]);
    echo json_encode(['success' => true, 'status' => $r['status'], 'summary' => $r['summary'],
                      'advisory_refresh' => $refresh['ok'] ? 'ok' : 'failed']);
} catch (Throwable $e) {
    error_log('php_security_check: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'The PHP security check failed; see the server log']);
}
