<?php
/**
 * Actions taken from dashboard widgets (3.103.0). Only actions the application already supports are offered here,
 * each with its own capability and a scope check; nothing is acknowledged or resolved automatically.
 *
 * POST application/json {csrf, action: "acknowledge", incident_id, note?} -> {ok, error}
 *                        {csrf, action: "map_status", state: ok|error|blocked|csp} -> {ok}   (3.103.2)
 *                        {csrf, action: "drift_acknowledge", firewall_id} -> {ok, error}   (3.148.0: Dismiss on a drift row)
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/alerting.php';
header('Content-Type: application/json');
header('Cache-Control: no-store');
require_permission('dashboard.view');

$raw = (string)file_get_contents('php://input', false, null, 0, 8193);
$in = strlen($raw) <= 8192 ? json_decode($raw, true) : null;
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_array($in) || !csrf_verify($in['csrf'] ?? '')) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid request']);
    exit;
}

switch ((string)($in['action'] ?? '')) {
    case 'acknowledge':
        require_permission('alert.acknowledge');
        $iid = (int)($in['incident_id'] ?? 0);
        if ($iid <= 0 || !alert_incident_in_scope($iid)) {
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'Incident not found']);
            exit;
        }
        $r = alert_acknowledge($iid, mb_substr(trim((string)($in['note'] ?? 'Acknowledged from the dashboard')), 0, 255));
        echo json_encode(['ok' => (bool)($r['ok'] ?? $r['success'] ?? false), 'error' => (string)($r['error'] ?? $r['message'] ?? '')]);
        break;
    case 'drift_acknowledge':
        // The same as Acknowledge on config_drift.php: the drift stays recorded and the baseline is unchanged; it is
        // just no longer flagged as unreviewed (inc/config_drift.php drift_acknowledge, audited as drift.acknowledge).
        require_permission('drift.acknowledge');
        require_once __DIR__ . '/../inc/config_drift.php';
        $fid = (int)($in['firewall_id'] ?? 0);
        if ($fid <= 0 || !scope_can_firewall($fid)) {
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'Firewall not found']);
            exit;
        }
        $r = drift_acknowledge($fid, 'Dismissed from the dashboard');
        echo json_encode(['ok' => (bool)$r['ok'], 'error' => (string)($r['error'] ?? '')]);
        break;
    case 'map_status':
        // What the viewer's browser saw when loading map tiles (Settings > Dashboard map tiles shows it). No URL or
        // other free text is accepted, and writes are throttled in dashboard_map_tiles_report().
        require_once __DIR__ . '/../inc/dashboard/map_tiles.php';
        echo json_encode(['ok' => dashboard_map_tiles_report((string)($in['state'] ?? '')), 'error' => '']);
        break;
    default:
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Unknown action']);
}
