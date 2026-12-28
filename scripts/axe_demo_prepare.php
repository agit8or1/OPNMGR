<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);
/**
 * Prepare a seeded demo database for the axe-core run (scripts/axe_demo.sh, ui.accessibility).
 *
 * Gives the demo administrator the one-run password in AXE_PASS, turns the MFA requirement off, points report storage
 * at a temporary directory and generates one customer report, so that the report page can be scanned too. It writes
 * only to a database whose name starts with opnsense_fw_test and ends with _demo, and checks the connection really
 * targets it before writing anything.
 *
 *     DB_NAME=opnsense_fw_test_axe_demo AXE_PASS=... php scripts/axe_demo_prepare.php
 *
 * Prints the new report's id.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("This script may only be run from the command line.\n");
}

$name = (string) getenv('DB_NAME');
$pass = (string) getenv('AXE_PASS');
if (!preg_match('/^opnsense_fw_test\w*_demo$/', $name) || strlen($pass) < 16) {
    fwrite(STDERR, "refusing: DB_NAME must be opnsense_fw_test..._demo and AXE_PASS at least 16 characters\n");
    exit(1);
}

require __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/permissions.php';
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/reports/actions.php';

$db = db();
if ($db->query('SELECT DATABASE()')->fetchColumn() !== $name) {
    fwrite(STDERR, "refusing: the connection does not target $name\n");
    exit(1);
}
if ((int) $db->query('SELECT COUNT(*) FROM firewalls WHERE agent_api_key IS NOT NULL OR ssh_private_key IS NOT NULL')->fetchColumn() > 0) {
    fwrite(STDERR, "refusing: this database holds firewall credentials; it is not a demo database\n");
    exit(1);
}

$user = $db->query("SELECT id, role FROM users WHERE username = 'r.okonkwo'")->fetch(PDO::FETCH_ASSOC);
if (!$user) {
    fwrite(STDERR, "refusing: the demo administrator is missing; run scripts/demo_fixture.php first\n");
    exit(1);
}
$db->prepare('UPDATE users SET password = ?, totp_secret = NULL WHERE id = ?')->execute([password_hash($pass, PASSWORD_DEFAULT), (int) $user['id']]);

$reports = sys_get_temp_dir() . '/opnmgr-axe-reports';
$set = $db->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)');
$set->execute(['require_mfa_for_admins', '0']);
$set->execute(['report_storage_path', $reports]);

$_SESSION = ['user_id' => (int) $user['id'], 'role' => $user['role'], 'username' => 'r.okonkwo'];
$first = (int) $db->query('SELECT MIN(id) FROM customers')->fetchColumn();
$r = report_action('generate', ['report_type' => 'customer', 'scope_id' => $first, 'pdf' => 0]);
if (!$r['ok'] || empty($r['data']['report_id'])) {
    fwrite(STDERR, 'could not generate the demo report: ' . $r['message'] . "\n");
    exit(1);
}
echo (int) $r['data']['report_id'], "\n";
