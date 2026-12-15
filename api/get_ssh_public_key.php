<?php
/**
 * Get SSH Public Key API
 *
 * Returns the public half of the per-firewall SSH key the manager already
 * holds for a firewall, looked up by firewall_id or hardware_id.
 *
 * Read only. This used to generate and store a new keypair (writing a private
 * key file and the firewall's ssh_private_key column) whenever none was found,
 * on a GET any signed-in role could send for any firewall. Keys are created
 * and deployed by scripts/manage_ssh_keys.php, which also installs the public
 * half on the firewall and tests it; a key minted here was never deployed.
 *
 * The OPNsense agent plugin's enrolment (SettingsController::enrollAction)
 * requests this URL without a session; it receives 401 here, logs it and
 * carries on without installing a key, so enrolment does not
 * depend on it.
 */
require_once __DIR__ . '/../inc/bootstrap.php';

header('Content-Type: application/json');
header('Cache-Control: no-store');
requireLogin();
require_permission('firewall.view');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

$firewall_id = (int)($_GET['firewall_id'] ?? 0);
$hardware_id = trim((string)($_GET['hardware_id'] ?? ''));

if ($firewall_id <= 0 && $hardware_id === '') {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Missing firewall_id or hardware_id parameter']);
    exit;
}

try {
    if ($firewall_id > 0) {
        $stmt = db()->prepare('SELECT id, ssh_public_key FROM firewalls WHERE id = ?');
        $stmt->execute([$firewall_id]);
    } else {
        $stmt = db()->prepare('SELECT id, ssh_public_key FROM firewalls WHERE hardware_id = ?');
        $stmt->execute([$hardware_id]);
    }
    $firewall = $stmt->fetch(PDO::FETCH_ASSOC);

    // Unknown and out-of-scope firewalls get the same answer.
    if (!$firewall) {
        http_response_code(404);
        echo json_encode(['success' => false, 'error' => 'Firewall not found']);
        exit;
    }
    $firewall_id = (int)$firewall['id'];
    require_firewall_scope($firewall_id);

    $public_key = trim((string)($firewall['ssh_public_key'] ?? ''));
    if ($public_key === '') {
        foreach (['/etc/opnmgr/keys', dirname(__DIR__) . '/keys'] as $dir) {
            $file = "{$dir}/id_firewall_{$firewall_id}.pub";
            if (is_readable($file)) {
                $public_key = trim((string)file_get_contents($file));
                if ($public_key !== '') {
                    break;
                }
            }
        }
    }

    if ($public_key === '' || !preg_match('#^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,3}( \S{1,128})?$#D', $public_key)) {
        http_response_code(404);
        echo json_encode([
            'success'     => false,
            'firewall_id' => $firewall_id,
            'message'     => 'No SSH key has been set up for this firewall yet',
        ]);
        exit;
    }

    echo json_encode([
        'success'     => true,
        'public_key'  => $public_key,
        'firewall_id' => $firewall_id,
        'message'     => 'Existing key retrieved',
    ]);
} catch (Throwable $e) {
    error_log('get_ssh_public_key.php error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Internal server error']);
}
