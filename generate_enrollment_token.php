<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();

header('Content-Type: application/json');

// Retired. This issued tokens for the legacy shell installer and returned its
// wget command; that installer and its enrolment endpoints now refuse
// (inc/enrollment_script.php). Enrolment keys for the agent plugin come from
// api/enrollment_key.php, bound to the firewall they were issued for.
require_once __DIR__ . '/inc/enrollment_script.php';
http_response_code(410);
echo json_encode(['success' => false, 'error' => enrollment_legacy_retired_message()]);
