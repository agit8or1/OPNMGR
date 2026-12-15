<?php
/**
 * Customer scope holds on fleet lists, configuration search, drift, bulk
 * operations and policy template objects, and configuration secrets are never
 * shown or searchable.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/scope_lists_test.php
 *
 * Two customers (Acme, Birch). A technician and a read-only user are limited to
 * Acme; an unrestricted technician and an admin see both. Before this suite:
 * configuration search walked every customer's backups and printed matching
 * values, secrets included; the drift view opened any firewall's diff;
 * bulk operations accepted any target and could move Birch's firewall into
 * Acme; the firewall list, search, monitor, health page and audit log listed
 * everything; policy template variables, assignments and exceptions could be
 * changed by id for any customer. Pages are rendered through tests/runner.php.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/config_drift.php';
require_once TEST_ROOT . '/inc/policy/policy.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$TMP = sys_get_temp_dir() . '/opnmgr-sl-' . getmypid();
@mkdir($TMP, 0700, true);
$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'templates' => [], 'bulk' => []];
register_shutdown_function(function () use (&$made, $TMP) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach ($made['templates'] as $t) {
        foreach (['policy_assignments', 'policy_exceptions', 'policy_template_revisions'] as $tb) { $del("DELETE FROM {$tb} WHERE template_id = ?", [$t]); }
        $del('DELETE FROM policy_variable_values WHERE template_id = ?', [$t]);
    }
    $del('DELETE FROM policy_templates WHERE id = ?', $made['templates']);
    db()->exec("DELETE FROM policy_variable_values WHERE name LIKE 'sl\\_%'");
    $del('DELETE b FROM bulk_operations b JOIN bulk_operation_targets t ON t.bulk_id = b.id WHERE t.firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM bulk_operation_targets WHERE firewall_id = ?', $made['firewalls']);
    foreach (['config_baselines', 'config_drift', 'backups', 'audit_log', 'firewall_tags', 'firewall_certificates', 'firewall_commands'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    db()->exec("DELETE FROM audit_log WHERE message LIKE '__sl\\_%'");
    db()->exec("DELETE FROM tags WHERE name LIKE '__sl\\_%'");
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM sites WHERE customer_id = ?', $made['customers']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    exec('rm -rf ' . escapeshellarg($TMP));
});

$csrf = str_repeat('e', 64);
function sl_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__sl_' . $role . bin2hex(random_bytes(3)), $role]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function sl_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function sl_site(int $customer, string $name): int {
    db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$customer, $name]);
    return (int)db()->lastInsertId();
}
function sl_firewall(string $host, int $customer, int $site): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id, site_id, customer_name, platform_family, platform_verified_at, last_checkin)
                   VALUES (?, "198.51.100.71", "198.51.100.71", ?, "online", ?, ?, ?, "opnsense", NOW(), NOW())')
        ->execute([$host, md5($host . random_bytes(4)), $customer, $site, $host]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
/** A configuration carrying secrets of every kind the masking must catch. */
function sl_config(string $tag, string $hash, string $psk, string $descr): string {
    return <<<XML
<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>{$tag}</hostname>
    <user><name>root</name><descr>__sl_common__ {$descr}</descr><password>{$hash}</password><otp_seed>SLOTPSEEDSECRET{$tag}</otp_seed>
      <apikeys><item><key>SLAPIKEYVALUE{$tag}</key><secret>SLAPISECRET{$tag}</secret></item></apikeys></user>
    <ssh><enabled>enabled</enabled><passwordauth>1</passwordauth></ssh>
  </system>
  <ipsec><phase1><descr>__sl_common__ tunnel {$tag}</descr><pre-shared-key>{$psk}</pre-shared-key></phase1></ipsec>
  <snmpd><rocommunity>SLCOMMUNITY{$tag}</rocommunity></snmpd>
  <OPNsense><wireguard><server><servers><server><name>wg0</name><privkey>SLWGPRIVKEY{$tag}aaaaaaaaaaaaaaaaaaaaaaaaaaaaa=</privkey><pubkey>SLWGPUBKEY{$tag}=</pubkey></server></servers></server></wireguard></OPNsense>
  <filter><rule><type>pass</type><interface>lan</interface><descr>__sl_rule_{$tag}</descr><source><any/></source><destination><any/></destination></rule></filter>
</opnsense>
XML;
}
function sl_backup(int $fw, string $xml, string $at): int {
    global $TMP;
    $path = "{$TMP}/fw{$fw}-" . bin2hex(random_bytes(3)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,?,?)')->execute([$fw, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $at, $at]);
    return (int)db()->lastInsertId();
}
$get  = fn(string $page, array $s, array $q = []) => call_endpoint($page, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$post = fn(string $page, array $s, array $p, array $q = []) => call_endpoint($page, ['method' => 'POST', 'session' => $s, 'get' => $q, 'post' => $p + ['csrf' => $csrf]]);
$has  = fn(array $r, string $needle) => str_contains($r['body'], $needle);

// --- fixtures -------------------------------------------------------------------------------------------------------
$acme  = sl_customer('__sl_cust_Acme__');
$birch = sl_customer('__sl_cust_Birch__');
$siteA = sl_site($acme, '__sl_site_Acme__');
$siteB = sl_site($birch, '__sl_site_Birch__');
$fwA = sl_firewall('__sl_fw_acme__.example', $acme, $siteA);
$fwB = sl_firewall('__sl_fw_birch__.example', $birch, $siteB);

$hashOld = '$2y$10$SLOLDHASHabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH';
$hashNew = '$2y$10$SLNEWHASHabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH';
sl_backup($fwA, sl_config('A', $hashOld, 'SLPSKOLDacme', '__sl_drift_before__'), date('Y-m-d H:i:s', time() - 7200));
sl_backup($fwA, sl_config('A', $hashNew, 'SLPSKNEWacme', '__sl_drift_after__'), date('Y-m-d H:i:s', time() - 60));
sl_backup($fwB, sl_config('B', $hashOld, 'SLPSKOLDbirch', '__sl_drift_before__'), date('Y-m-d H:i:s', time() - 7200));
sl_backup($fwB, sl_config('B', $hashNew, 'SLPSKNEWbirch', '__sl_birch_after__'), date('Y-m-d H:i:s', time() - 60));
foreach ([$fwA, $fwB] as $fw) {
    $oldest = (int)db()->query("SELECT id FROM backups WHERE firewall_id = {$fw} ORDER BY uploaded_at ASC LIMIT 1")->fetchColumn();
    $r = drift_set_baseline($fw, $oldest, 'test');
    T::ok($r['ok'], 'baseline set for fixture firewall ' . $fw . ' ' . ($r['error'] ?? ''));
    drift_evaluate($fw);
}

$admin = sl_user('admin');
$techA = sl_user('technician');
$roA   = sl_user('readonly');
$techU = sl_user('technician');   // unrestricted: no scope rows
scope_set_customers($techA['user_id'], [$acme]);
scope_set_customers($roA['user_id'], [$acme]);

$secrets = [$hashOld, $hashNew, 'SLOLDHASH', 'SLNEWHASH', 'SLPSKOLD', 'SLPSKNEW', 'SLWGPRIVKEY', 'SLAPIKEYVALUE', 'SLAPISECRET', 'SLCOMMUNITY', 'SLOTPSEEDSECRET'];
$leaks = fn(array $r) => array_values(array_filter($secrets, fn($s) => str_contains($r['body'], $s) || str_contains($r['body'], htmlspecialchars($s))));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Configuration search is scoped');
foreach (['technician' => $techA, 'readonly' => $roA] as $label => $u) {
    $r = $get('config_search.php', $u, ['q' => '__sl_common__']);
    T::ok($has($r, '__sl_fw_acme__') && !$has($r, '__sl_fw_birch__'), "a {$label} limited to Acme finds only Acme's firewall");
}
$r = $get('config_search.php', $techU, ['q' => '__sl_common__']);
T::ok($has($r, '__sl_fw_acme__') && $has($r, '__sl_fw_birch__'), 'an unrestricted technician finds both');
$r = $get('config_search.php', $techA, ['q' => '__sl_rule_B']);
T::ok(!$has($r, '__sl_fw_birch__') && $has($r, 'No configuration matched'), "searching for a value only Birch has returns nothing to Acme's technician");

T::group('Configuration search never matches or shows secrets, for any role');
foreach (['bcrypt hash prefix' => '$2y$10$', 'bcrypt hash body' => 'SLNEWHASHabcdef', 'IPsec PSK' => 'SLPSKNEW',
          'WireGuard private key' => 'SLWGPRIVKEY', 'API key' => 'SLAPIKEYVALUE', 'API secret' => 'SLAPISECRET',
          'SNMP community' => 'SLCOMMUNITY', 'TOTP seed' => 'SLOTPSEEDSECRET'] as $what => $q) {
    $r = $get('config_search.php', $admin, ['q' => $q]);
    // The page echoes the query back; everything else must be free of secrets.
    $body = ['body' => str_replace([$q, htmlspecialchars($q)], '', $r['body'])];
    T::ok($has($r, 'No configuration matched') && !$has($r, '__sl_fw_acme__') && !$has($r, '__sl_fw_birch__') && !$leaks($body),
        "admin searching a {$what} fragment finds nothing");
}
$r = $get('config_search.php', $admin, ['q' => '__sl_common__']);
T::ok($has($r, '__sl_fw_acme__') && !$leaks($r), 'a normal admin search still works and shows no secret: ' . implode(',', $leaks($r)));
$r = $get('config_search.php', $admin, ['q' => 'SLWGPUBKEYA']);
T::ok($has($r, '__sl_fw_acme__'), 'a WireGuard public key is not a secret and is still found');
$r = $get('config_search.php', $admin, ['q' => str_repeat('a', 201)]);
T::ok($has($r, 'limited to 200 characters'), 'an over-long query is refused before any backup is parsed');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Drift view is scoped and masks secrets');
$r = $get('config_drift.php', $techA);
T::ok($has($r, '__sl_fw_acme__') && !$has($r, '__sl_fw_birch__'), "the drift list shows only Acme's firewall");
$r = $get('config_drift.php', $roA, ['firewall' => $fwB]);
T::ok($r['status'] === 404 && !$has($r, '__sl_birch_after__') && !$has($r, 'SLPSK'), "Acme's read-only user cannot open Birch's drift detail");
$r = $get('config_drift.php', $admin, ['firewall' => $fwA]);
T::ok($has($r, '__sl_drift_after__'), 'the admin drift detail shows the changed description');
T::ok($has($r, '••• (secret)') && !$leaks($r), 'and shows changed secrets as masked, never their values: ' . implode(',', $leaks($r)));
$post('config_drift.php', $techA, ['firewall_id' => $fwB, 'acknowledge' => 1, 'note' => 'x']);
T::eq(null, db()->query("SELECT acknowledged_at FROM config_drift WHERE firewall_id = {$fwB}")->fetchColumn() ?: null,
    "Acme's technician cannot acknowledge Birch's drift");

$cfgDiff = drift_section_diff(sl_config('A', $hashOld, 'SLPSKOLDacme', 'x'), sl_config('A', $hashNew, 'SLPSKNEWacme', 'x'), 'system', 50);
$shown = json_encode($cfgDiff);
T::ok(!str_contains($shown, 'SLNEWHASH') && !str_contains($shown, 'SLOLDHASH') && str_contains($shown, 'secret'), 'drift_section_diff masks a changed password hash');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Bulk operations are scoped');
$r = $get('bulk_operations.php', $techA);
T::ok($has($r, '__sl_fw_acme__') && !$has($r, '__sl_fw_birch__') && !$has($r, '__sl_cust_Birch__') && !$has($r, '__sl_site_Birch__'),
    'the target, customer and site lists show only Acme');
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'add_tag', 'targets' => [$fwA, $fwB], 'tag' => '__sl_tag1__']);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id WHERE t.name = '__sl_tag1__'")->fetchColumn(),
    'a bulk operation including a Birch target is refused as a whole (Acme untouched too)');
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'assign_customer', 'targets' => [$fwB], 'customer_id' => $acme]);
T::eq($birch, (int)db()->query("SELECT customer_id FROM firewalls WHERE id = {$fwB}")->fetchColumn(), "Birch's firewall cannot be pulled into Acme");
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'assign_customer', 'targets' => [$fwA], 'customer_id' => $birch]);
T::eq($acme, (int)db()->query("SELECT customer_id FROM firewalls WHERE id = {$fwA}")->fetchColumn(), "Acme's firewall cannot be pushed to Birch");
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'assign_site', 'targets' => [$fwA], 'site_id' => $siteB]);
T::eq($siteA, (int)db()->query("SELECT site_id FROM firewalls WHERE id = {$fwA}")->fetchColumn(), "nor assigned to Birch's site");
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'add_tag', 'targets' => [$fwA], 'tag' => '__sl_tag2__']);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id WHERE t.name = '__sl_tag2__' AND ft.firewall_id = {$fwA}")->fetchColumn(),
    'an operation on Acme only still runs');
$post('bulk_operations.php', $admin, ['run' => 1, 'operation' => 'add_tag', 'targets' => [$fwB], 'tag' => '__sl_tag3__']);
$r = $get('bulk_operations.php', $techA);
T::ok(!$has($r, '__sl_fw_birch__'), "the history does not show the admin's bulk operation on Birch to Acme's technician");

T::group('Single-firewall assignment stays in scope');
$post('firewall_details.php', $techA, ['update_config' => 1, 'customer_id' => 0, 'site_id' => $siteB, 'checkin_interval' => 180], ['id' => $fwA]);
T::eq($acme, (int)db()->query("SELECT customer_id FROM firewalls WHERE id = {$fwA}")->fetchColumn(), "firewall_details.php cannot move Acme's firewall to Birch's site");
call_endpoint('firewall_edit.php', ['method' => 'POST', 'session' => $techA, 'get' => ['id' => $fwA],
    'post' => ['csrf_token' => $csrf, 'hostname' => '__sl_fw_acme__.example', 'customer_id' => $birch, 'site_id' => 0]]);
T::eq($acme, (int)db()->query("SELECT customer_id FROM firewalls WHERE id = {$fwA}")->fetchColumn(), 'firewall_edit.php cannot move it to Birch');
$r = $get('get_customer.php', $techA, ['id' => $birch]);
T::ok($r['status'] === 404 && !$has($r, '__sl_cust_Birch__'), "get_customer.php does not return Birch to Acme's technician");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Fleet lists are scoped');
foreach (['firewalls.php' => [], 'search.php' => ['q' => '__sl_'], 'monitor.php' => [], 'firewall_health.php' => []] as $page => $q) {
    $r = $get($page, $roA, $q);
    T::ok($has($r, '__sl_fw_acme__') && !$has($r, '__sl_fw_birch__'), "{$page} lists only Acme to Acme's read-only user");
    $r = $get($page, $admin, $q);
    T::ok($has($r, '__sl_fw_acme__') && $has($r, '__sl_fw_birch__'), "{$page} lists both to an admin");
}
$r = $get('search.php', $techA, ['q' => '__sl_cust']);
T::ok($has($r, '__sl_cust_Acme__') && !$has($r, '__sl_cust_Birch__'), 'search.php finds only Acme among customers');
$r = $get('search.php', $techA, ['q' => '__sl_site']);
T::ok($has($r, '__sl_site_Acme__') && !$has($r, '__sl_site_Birch__'), 'and only Acme among sites');
db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, days_remaining, in_use, updated_at) VALUES (?, 'sl', '__sl_cert_birch__', 3, 'webgui', NOW())")->execute([$fwB]);
$r = $get('firewall_health.php', $techA);
T::ok(!$has($r, '__sl_cert_birch__'), "the health page's expiring certificates leave out Birch");
$r = $get('firewall_health.php', $techA, ['firewall' => $fwB]);
T::ok($r['status'] === 404, "the health detail of Birch's firewall is not found for Acme's technician");

T::group('Audit log is scoped');
$ins = db()->prepare('INSERT INTO audit_log (actor_type, user_id, username, action, firewall_id, customer_id, success, message) VALUES ("user", ?, "x", "test.sl", ?, ?, 1, ?)');
$ins->execute([$admin['user_id'], $fwA, $acme, '__sl_audit_acme__']);
$ins->execute([$admin['user_id'], $fwB, $birch, '__sl_audit_birch__ queued: SLCOMMANDTEXT']);
$ins->execute([$admin['user_id'], null, $birch, '__sl_audit_birch_customer__']);
$ins->execute([$admin['user_id'], null, null, '__sl_audit_global__']);
$ins->execute([$roA['user_id'], null, null, '__sl_audit_own__']);
$r = $get('audit_log.php', $roA, ['q' => '__sl_audit']);
T::ok($has($r, '__sl_audit_acme__') && $has($r, '__sl_audit_own__'), "Acme's read-only user sees Acme's rows and their own");
T::ok(!$has($r, '__sl_audit_birch__') && !$has($r, 'SLCOMMANDTEXT') && !$has($r, '__sl_audit_birch_customer__') && !$has($r, '__sl_audit_global__'),
    "but not Birch's rows or other people's installation-wide rows");
$r = $get('audit_log.php', $techU, ['q' => '__sl_audit']);
T::ok($has($r, '__sl_audit_birch__') && $has($r, '__sl_audit_global__'), 'an unrestricted technician sees everything');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Policy template objects are checked');
$_SESSION = [];
$tpl = policy_template_create('__sl_tpl__ ' . bin2hex(random_bytes(3)));
$made['templates'][] = $tplId = (int)$tpl['id'];
$other = policy_template_create('__sl_tpl_other__ ' . bin2hex(random_bytes(3)));
$made['templates'][] = $otherId = (int)$other['id'];
db()->prepare("UPDATE policy_template_revisions SET status = 'published' WHERE id = ?")->execute([(int)$tpl['revision_id']]);
$insA = db()->prepare('INSERT INTO policy_assignments (template_id, revision_id, scope_type, scope_id) VALUES (?,?,?,?)');
$insA->execute([$tplId, (int)$tpl['revision_id'], 'customer', $birch]);
$asgB = (int)db()->lastInsertId();
$insE = db()->prepare("INSERT INTO policy_exceptions (firewall_id, template_id, object_key, reason, owner) VALUES (?, ?, '*', 'r', 'o')");
$insE->execute([$fwB, $tplId]);
$excB = (int)db()->lastInsertId();
db()->prepare("INSERT INTO policy_variable_values (scope_type, scope_id, template_id, name, value) VALUES ('customer', ?, ?, 'sl_var_b', '\"birch\"')")->execute([$birch, $tplId]);

$post('policy_template.php', $techA, ['action' => 'unassign', 'assignment_id' => $asgB], ['id' => $tplId]);
T::eq(1, (int)db()->query("SELECT is_active FROM policy_assignments WHERE id = {$asgB}")->fetchColumn(), "Acme's technician cannot remove Birch's assignment");
$post('policy_template.php', $admin, ['action' => 'unassign', 'assignment_id' => $asgB], ['id' => $otherId]);
T::eq(1, (int)db()->query("SELECT is_active FROM policy_assignments WHERE id = {$asgB}")->fetchColumn(), "nor can anyone through another template's page");
$post('policy_template.php', $techA, ['action' => 'revoke_exception', 'exception_id' => $excB], ['id' => $tplId]);
T::eq(null, db()->query("SELECT revoked_at FROM policy_exceptions WHERE id = {$excB}")->fetchColumn() ?: null, "Acme's technician cannot revoke Birch's exception");
$post('policy_template.php', $techA, ['action' => 'set_var', 'scope_type' => 'global', 'name' => 'sl_var_g', 'var_type' => 'string', 'value' => 'x'], ['id' => $tplId]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE name = 'sl_var_g'")->fetchColumn(), 'a technician cannot set a global variable');
$post('policy_template.php', $techU, ['action' => 'set_var', 'scope_type' => 'global', 'name' => 'sl_var_g', 'var_type' => 'string', 'value' => 'x'], ['id' => $tplId]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE name = 'sl_var_g'")->fetchColumn(), 'not even an unrestricted one: global variables are admin-only');
foreach (['customer' => $birch, 'site' => $siteB, 'firewall' => $fwB] as $st => $sid) {
    $post('policy_template.php', $techA, ['action' => 'set_var', 'scope_type' => $st, 'scope_id_' . $st => $sid, 'name' => 'sl_var_x', 'var_type' => 'string', 'value' => 'x'], ['id' => $tplId]);
}
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE name = 'sl_var_x'")->fetchColumn(), "nor a Birch customer, site or firewall variable");
$post('policy_template.php', $techA, ['action' => 'set_var', 'scope_type' => 'customer', 'scope_id_customer' => $acme, 'name' => 'sl_var_a', 'var_type' => 'string', 'value' => 'x', 'this_template' => 1], ['id' => $tplId]);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE name = 'sl_var_a'")->fetchColumn(), 'an Acme variable still saves');
$post('policy_template.php', $techA, ['action' => 'del_var', 'scope_type' => 'customer', 'scope_id' => $birch, 'template_scope' => $tplId, 'name' => 'sl_var_b'], ['id' => $tplId]);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE name = 'sl_var_b'")->fetchColumn(), "Acme's technician cannot clear Birch's variable");
$r = $get('policy_template.php', $techA, ['id' => $tplId]);
T::ok(!$has($r, '__sl_cust_Birch__') && !$has($r, 'sl_var_b'), "the template page does not show Birch's assignment or variable to Acme");
$otherRev = (int)$other['revision_id'];
$post('policy_template.php', $admin, ['action' => 'save_draft', 'revision_id' => $otherRev, 'content' => '{"variables":[],"components":[]}', 'notes' => '__sl_hijack__'], ['id' => $tplId]);
T::ok((string)db()->query("SELECT notes FROM policy_template_revisions WHERE id = {$otherRev}")->fetchColumn() !== '__sl_hijack__',
    "a revision of another template cannot be edited through this template's page");

exit(T::summary());
