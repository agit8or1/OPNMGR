<?php
require_once __DIR__ . '/../inc/bootstrap.php';

requireLogin();

/**
 * GeoIP Blocking API
 *
 * Endpoints:
 * - GET /api/geoip_api.php?action=list - Get all GeoIP blocks
 * - GET /api/geoip_api.php?action=enabled - Get only enabled blocks
 * - POST /api/geoip_api.php?action=add - Add a new block
 * - POST /api/geoip_api.php?action=toggle - Toggle block status
 * - POST /api/geoip_api.php?action=delete - Delete a block
 */

header('Content-Type: application/json');
$response = ['success' => false, 'error' => null, 'data' => null];

try {
    $action = $_GET['action'] ?? $_POST['action'] ?? '';

    // add/toggle/delete change blocking policy: operators only (3.80.1). Gated
    // on the action, not the request method, so it holds whatever the method.
    require_permission(in_array($action, ['add', 'toggle', 'delete'], true) ? 'firewall.manage' : 'firewall.view');

    // CSRF validation for state-changing actions
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $csrf_token = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!csrf_verify($csrf_token)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'Invalid CSRF token']);
            exit;
        }
    }

    switch ($action) {
        case 'list':
            // Get all blocks
            $stmt = db()->query('SELECT * FROM geoip_blocks ORDER BY country_name ASC');
            $blocks = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $response['success'] = true;
            $response['data'] = $blocks;
            break;

        case 'enabled':
            // Get only enabled blocks
            $stmt = db()->query('SELECT * FROM geoip_blocks WHERE enabled = 1 ORDER BY country_name ASC');
            $blocks = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $response['success'] = true;
            $response['data'] = $blocks;
            break;

        case 'get_by_firewall':
            // Rules as a firewall would receive them. No agent or page reads
            // this yet: GeoIP rules are stored, not enforced (roadmap policy.geoip).
            $firewall_id = (int)($_GET['firewall_id'] ?? $_POST['firewall_id'] ?? 0);

            if ($firewall_id > 0) {
                $stmt = db()->query('SELECT country_code, country_name, action FROM geoip_blocks WHERE enabled = 1');
                $blocks = $stmt->fetchAll(PDO::FETCH_ASSOC);
                $response['success'] = true;
                $response['data'] = $blocks;
            } else {
                $response['error'] = 'Invalid firewall_id';
            }
            break;

        case 'add':
            // Add a new block
            if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                $response['error'] = 'POST method required';
                break;
            }

            $country_code = strtoupper(trim((string)($_POST['country_code'] ?? '')));
            $country_name = trim((string)($_POST['country_name'] ?? ''));
            $action_type = $_POST['action_type'] ?? 'block';
            $description = trim($_POST['description'] ?? '');

            // Two letters (ISO 3166-1 alpha-2): the length check alone let "1!" or "<s" through.
            if (!preg_match('/^[A-Z]{2}$/D', $country_code)) {
                $response['error'] = 'Invalid country code';
                break;
            }

            // The column is ENUM('block','allow'); anything else failed in the database as an unexplained error.
            if (!is_string($action_type) || !in_array($action_type, ['block', 'allow'], true)) {
                $response['error'] = 'Invalid action (block or allow)';
                break;
            }

            if (empty($country_name)) {
                $response['error'] = 'Country name required';
                break;
            }

            try {
                $stmt = db()->prepare('INSERT INTO geoip_blocks (country_code, country_name, action, description, enabled) VALUES (?, ?, ?, ?, 1)');
                $stmt->execute([$country_code, $country_name, $action_type, $description]);
                $response['success'] = true;
                $response['data'] = ['id' => db()->lastInsertId()];
            } catch (PDOException $e) {
                if ($e->getCode() == 23000) {
                    $response['error'] = 'Country already exists';
                } else {
                    error_log("geoip_api.php add error: " . $e->getMessage());
                    $response['error'] = 'Failed to add GeoIP block';
                }
            }
            break;

        case 'toggle':
            // Toggle enabled status
            if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                $response['error'] = 'POST method required';
                break;
            }

            $id = (int)($_POST['id'] ?? 0);
            if ($id > 0) {
                $stmt = db()->prepare('UPDATE geoip_blocks SET enabled = NOT enabled WHERE id = ?');
                $stmt->execute([$id]);
                $response['success'] = true;
                $response['data'] = ['affected_rows' => $stmt->rowCount()];
            } else {
                $response['error'] = 'Invalid block ID';
            }
            break;

        case 'delete':
            // Delete a block
            if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                $response['error'] = 'POST method required';
                break;
            }

            $id = (int)($_POST['id'] ?? 0);
            if ($id > 0) {
                $stmt = db()->prepare('DELETE FROM geoip_blocks WHERE id = ?');
                $stmt->execute([$id]);
                $response['success'] = true;
                $response['data'] = ['affected_rows' => $stmt->rowCount()];
            } else {
                $response['error'] = 'Invalid block ID';
            }
            break;

        case 'stats':
            // Get statistics
            $stmt = db()->query('SELECT
                COUNT(*) as total_blocks,
                SUM(enabled) as enabled_blocks,
                SUM(action = "block") as block_rules,
                SUM(action = "allow") as allow_rules
                FROM geoip_blocks');
            $stats = $stmt->fetch(PDO::FETCH_ASSOC);
            $response['success'] = true;
            $response['data'] = $stats;
            break;

        default:
            $response['error'] = 'Invalid action';
            break;
    }
} catch (Exception $e) {
    error_log("geoip_api.php error: " . $e->getMessage());
    $response['error'] = 'Internal server error';
}

echo json_encode($response, JSON_PRETTY_PRINT);
