<?php
/**
 * Push a firewall's security profile (3.144.0): the dashboard's Push button. POST JSON {firewall_id, csrf}.
 * The same as Push on the Security Center and the firewall page: plans the published revision of the profile that
 * applies to the firewall and pushes it as soon as its fresh backup has arrived and the plan has no blocker
 * (security_profile_push_firewall -> policy_push_when_ready_request), with backup first and automatic rollback.
 */
require_once __DIR__ . '/../inc/bootstrap.php';
requireLogin();
header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}
$input = json_decode((string)file_get_contents('php://input'), true);   // the dashboard sends JSON only
$input = is_array($input) ? $input : [];
if (!csrf_verify((string)($input['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '')))) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}
require_permission('security.profiles');
require_permission('template.approve');
require_permission('template.apply');

$fid = (int)($input['firewall_id'] ?? 0);
if ($fid <= 0 || !scope_can_firewall($fid)) {
    http_response_code(404);
    echo json_encode(['success' => false, 'message' => 'Firewall not found']);
    exit;
}
require_once __DIR__ . '/../inc/security/profiles.php';
try {
    $r = security_profile_push_firewall($fid);
} catch (Throwable $e) {
    error_log('profile_push: ' . $e->getMessage());
    $r = ['ok' => false, 'error' => 'Internal error', 'deployment_id' => 0];
}
echo json_encode(['success' => $r['ok'], 'deployment_id' => (int)$r['deployment_id'],
                  'message' => $r['ok'] ? ($r['msg'] ?? 'Pushing') : $r['error']]);
