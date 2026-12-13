<?php
/**
 * Per-tunnel "tunnel down" alert switch (3.101.1), posted from a firewall's VPN tab.
 *   POST firewall_id, key ("<vpn_type>/<name>"), choice (on | off | default), csrf  ->  JSON {ok, error, enabled, source, role}
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/alert_policy.php';
require_once __DIR__ . '/inc/vpn/alerts.php';
header('Content-Type: application/json');
header('Cache-Control: no-store');
require_permission('alert.manage');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !csrf_verify($_POST['csrf'] ?? '')) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid request']);
    exit;
}
$fid = (int)($_POST['firewall_id'] ?? 0);
require_firewall_scope($fid);
$r = vpn_alert_set($fid, (string)($_POST['key'] ?? ''), (string)($_POST['choice'] ?? ''));
echo json_encode(['ok' => $r['ok'], 'error' => $r['error']] + ($r['state'] ?: []));
