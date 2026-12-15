<?php
require_once __DIR__ . '/inc/bootstrap_agent.php';
require_once __DIR__ . '/inc/enrollment_script.php';

// Script download requests: retired, as in enroll_firewall.php.
if (isset($_GET['action']) && $_GET['action'] === 'download') {
    enrollment_serve_installer();
}

// Enrolment callback (POST from the retired installer): refused, as
// api/enroll.php is (inc/enrollment_script.php); the token is not touched.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    enrollment_legacy_refuse('enroll_firewall_new.php');
}

// Show usage page if accessed directly
?>
<!DOCTYPE html>
<html>
<head>
    <title>OPNsense Enrollment</title>
</head>
<body>
    <h1>OPNsense Firewall Enrollment</h1>
    <p>The enrollment script has been retired. Add the firewall in OPNManager, then enrol it with the OPNManager agent plugin and its enrollment key.</p>
</body>
</html>
