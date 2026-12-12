<?php
/**
 * Set Firewall Location Manually
 * Override GeoIP location with manual coordinates
 */
require_once __DIR__ . '/../inc/bootstrap.php';

require_permission('firewall.manage'); // role check, not just login (3.80.1)

header('Content-Type: application/json');

// Only allow POST
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

if (!csrf_verify($_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
    exit;
}

$firewall_id = (int)($_POST['firewall_id'] ?? 0);
if ($firewall_id <= 0) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid firewall_id']);
    exit;
}
require_firewall_scope($firewall_id);
require_once __DIR__ . '/../inc/firewall_location.php';

// automatic=1 clears a manual location: the site or customer address (or IP geolocation) applies again.
if (!empty($_POST['automatic'])) {
    $r = location_set_manual($firewall_id, null, null);
    echo json_encode(['success' => true, 'source' => $r['result']['source'] ?? null, 'reason' => $r['result']['reason'] ?? '']);
    exit;
}
if (!is_numeric($_POST['latitude'] ?? null) || !is_numeric($_POST['longitude'] ?? null)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid coordinates']);
    exit;
}
$r = location_set_manual($firewall_id, (float)$_POST['latitude'], (float)$_POST['longitude']);
if (!$r['ok']) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => $r['error']]);
    exit;
}
echo json_encode(['success' => true, 'source' => 'manual', 'latitude' => (float)$_POST['latitude'], 'longitude' => (float)$_POST['longitude']]);
