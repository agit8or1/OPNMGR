<?php
require_once __DIR__ . '/../inc/bootstrap.php';

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    exit;
}

// Retired. This was the enrolment callback of the legacy shell installer
// (simple_enroll.sh): it created the firewall and pinned the installer's
// hardware_id, "mac-" plus the firewall's first MAC address. That value is
// not a secret, and the installer then fetched an agent that does not exist,
// so the real device never checked in; within the first-claim window anyone
// who knew or guessed the MAC could check in as the firewall and be handed its
// API key and signing secret. The supported path is the agent plugin's
// enrolment key, redeemed by agent_enroll.php. The token is not touched.
require_once __DIR__ . '/../inc/enrollment_script.php';
enrollment_legacy_refuse('api/enroll.php');
