<?php
require_once __DIR__ . '/inc/bootstrap_agent.php';

// Script download requests: the legacy installer is retired, so this answers
// with a script that only exits with the reason (inc/enrollment_script.php).
if (isset($_GET['action']) && $_GET['action'] === 'download') {
    require_once __DIR__ . '/inc/enrollment_script.php';
    enrollment_serve_installer();
}

// The JSON enrolment callback of the same retired installer: it created a
// firewall pinned to an installer-supplied hardware_id. Refused, as
// api/enroll.php is (inc/enrollment_script.php); the token is not touched.
require_once __DIR__ . '/inc/enrollment_script.php';
enrollment_legacy_refuse('enroll_firewall.php');
