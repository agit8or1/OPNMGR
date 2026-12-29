<?php
require_once __DIR__ . '/../inc/bootstrap.php';

header('Content-Type: application/json');

// Require login and admin privileges
requireLogin();
requireAdmin();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Verify CSRF token
if (!csrf_verify($_POST['csrf'] ?? '')) {
    http_response_code(403);
    echo json_encode(['success' => false, 'message' => 'CSRF verification failed']);
    exit;
}

$delete_id = (int)($_POST['delete_id'] ?? 0);

if ($delete_id <= 0) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid firewall ID']);
    exit;
}

try {
    $pdo = db();
    $fw = $pdo->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
    $fw->execute([$delete_id]);
    $fwRow = $fw->fetch(PDO::FETCH_ASSOC);
    if (!$fwRow) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'Firewall not found']);
        exit;
    }

    // Legal hold on the firewall's customer (inc/offboarding.php): retention overrides deletion.
    require_once __DIR__ . '/../inc/offboarding.php';
    if (offb_firewall_on_hold($delete_id)) {
        http_response_code(409);
        echo json_encode(['success' => false, 'message' => 'This firewall\'s customer is on legal hold; the firewall cannot be deleted.']);
        exit;
    }

    // Configuration backups are kept on purpose (the foreign key is ON DELETE RESTRICT): deleting a firewall must not
    // silently destroy its only copies of the configuration. Say so instead of failing with a database error.
    $bk = $pdo->prepare('SELECT COUNT(*) FROM backups WHERE firewall_id = ?');
    $bk->execute([$delete_id]);
    $backups = (int)$bk->fetchColumn();
    if ($backups > 0) {
        http_response_code(409);
        echo json_encode(['success' => false, 'backups' => $backups,
            'message' => "This firewall has {$backups} configuration backup(s). Download or delete them on its Backups tab first, then delete the firewall."]);
        exit;
    }

    $pdo->beginTransaction();
    // Rows that only describe this firewall and whose foreign keys do not cascade (agents, tags, speed test and
    // latency history); everything else cascades or is set to NULL by the schema.
    foreach (['firewall_agents', 'firewall_tags', 'firewall_speedtest', 'firewall_latency'] as $table) {
        $pdo->prepare("DELETE FROM `{$table}` WHERE firewall_id = ?")->execute([$delete_id]);
    }
    $stmt = $pdo->prepare('DELETE FROM firewalls WHERE id = ?');
    $stmt->execute([$delete_id]);
    $pdo->commit();

    if (function_exists('audit_log')) {
        audit_log('firewall.delete', ['success' => true, 'firewall_id' => $delete_id,
            'message' => 'Deleted firewall ' . (string)$fwRow['hostname']]);
    }
    echo json_encode(['success' => true, 'message' => 'Firewall deleted successfully']);
} catch (Throwable $e) {
    if (db()->inTransaction()) {
        db()->rollBack();
    }
    error_log('delete_firewall.php error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'The firewall could not be deleted (server error).']);
}
