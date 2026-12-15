<?php
/**
 * Retired. It queued firmware updates into agent_commands, a table no agent reads, and then reported success, so
 * "Update All" changed nothing while saying it had. Fleet-wide updates go through Fleet updates (fleet_updates.php:
 * rings, HA-safe ordering and per-firewall results). This endpoint now says so instead of pretending.
 */
require_once __DIR__ . '/../inc/bootstrap.php';

requireLogin();
requireAdmin();

header('Content-Type: application/json');
http_response_code(410);
echo json_encode([
    'success' => false,
    'message' => 'Updating every firewall at once is done from Fleet updates (/fleet_updates.php).',
]);
