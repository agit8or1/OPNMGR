<?php
/**
 * Emergency blocking (3.98.0), against the disposable database and the sanitized OPNsense 26.7 home fixture. Agent
 * results are simulated; the device scripts themselves are executed in a sandbox (paths rewritten, fake pfctl and
 * daemon) to prove their logic. No firewall is contacted.
 *
 * Proves: the emergency table component plans on OPNsense and passes the management-path guard; readiness follows the
 * firewall's configuration; values are validated (special-use, private, broad, manager and firewall addresses
 * refused; allow-list conflicts reported); scope limits; durations (permanent only for administrators); a block is
 * only "enforced" after the firewall confirms; not-ready firewalls are not sent anything; undo; expiry; and on the
 * device: add, persist, test, undo with two blocks on one address, timed expiry, and restore after a reboot.
 * Regressions: a technician scoped to one customer sees another customer's targets nowhere (list, get, dashboard,
 * Security Center count, duplicate check, audit view) and cannot undo, retry or create there; the library refuses
 * roles without security.emergency_block; undo keeps the block 'removing' until every firewall confirms, failed
 * removals are retried with bounded backoff, an incident is raised when they run out and resolved on success.
 *
 *   DB_NAME=opnsense_fw_test php tests/emergency_block_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/emergency.php';
require_once TEST_ROOT . '/inc/dashboard/data.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/alert_policy.php';   // loads inc/bootstrap.php: before any output

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-eb-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$TPL = 0;
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_manager_source_ips','policy_max_backup_age_minutes','policy_apply_lab_firewall_ids')")
             ->fetchAll(PDO::FETCH_KEY_PAIR);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__eb_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('e', 64)];
}
register_shutdown_function(function () use (&$FWS, &$CUST, &$TPL, $TMP, $saved, $U) {
    db()->exec('DELETE FROM emergency_block_targets');
    db()->exec('DELETE FROM emergency_blocks');
    if ($TPL) {
        foreach (['policy_template_revisions', 'policy_deployments'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = {$TPL}"); }
        db()->exec("DELETE FROM policy_templates WHERE id = {$TPL}");
    }
    if ($FWS) {
        $ids = implode(',', $FWS);
        db()->exec("DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id IN ({$ids})");
        foreach (['alert_incidents', 'backups', 'audit_log', 'firewall_commands'] as $t) { db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})"); }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($CUST as $c) { db()->exec("DELETE FROM user_customer_scopes WHERE customer_id = {$c}"); db()->exec("DELETE FROM security_manual_entries WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    db()->exec("DELETE FROM security_manual_entries WHERE reason LIKE '__eb%'");
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    foreach ($saved as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function eb_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function eb_fw(int $customerId, string $xml, string $wan): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'eb-' . bin2hex(random_bytes(3)), 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online',
             'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'),
             'platform_probe' => json_encode(['opnsense_config_api' => true]), 'customer_id' => $customerId, 'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
function eb_target(int $blockId, int $fwId): array {
    $q = db()->prepare('SELECT t.*, c.command, c.action, c.is_raw FROM emergency_block_targets t LEFT JOIN firewall_commands c ON c.id = t.command_id WHERE t.block_id = ? AND t.firewall_id = ?');
    $q->execute([$blockId, $fwId]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: [];
}
function eb_complete(?int $cmdId, string $out): void {
    db()->prepare("UPDATE firewall_commands SET status = 'completed', result = ?, completed_at = NOW() WHERE id = ?")->execute([$out, $cmdId]);
}

$_SESSION = $U['admin'];
eb_setting('policy_manager_source_ips', '10.50.0.5');
eb_setting('policy_max_backup_age_minutes', '60');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('The emergency table on the firewall');
$tpl = policy_template_create('__eb_table_' . bin2hex(random_bytes(3)), '', ['variables' => [], 'components' => [
    ['key' => 'eb', 'type' => 'emergency_table', 'wan_interfaces' => ['wan'], 'lan_interfaces' => ['lan']]]]);
$TPL = (int)$tpl['id'];
policy_revision_publish((int)$tpl['revision_id']);
$cA = (int)(function () use (&$CUST) { db()->exec("INSERT INTO customers (name) VALUES ('__eb_a_" . bin2hex(random_bytes(3)) . "')"); return $CUST[] = (int)db()->lastInsertId(); })();
$cB = (int)(function () use (&$CUST) { db()->exec("INSERT INTO customers (name) VALUES ('__eb_b_" . bin2hex(random_bytes(3)) . "')"); return $CUST[] = (int)db()->lastInsertId(); })();
$plain = eb_fw($cA, $home, '81.2.69.81');
$c = policy_context(platform_firewall($plain), (int)$tpl['revision_id']);
$p = policy_plan($home, $c['ctx']);
T::ok($p['ok'] && !array_filter($p['blockers'], fn($b) => !str_starts_with($b, 'Preview only')), 'the table and its rules plan, passing the management-path guard: '
      . implode('; ', array_merge($p['errors'], $p['blockers'])));
$x = new DOMXPath(policy_dom_load($p['xml']));
T::eq(1, $x->query("//OPNsense/Firewall/Alias/aliases/alias[name='OPNMGR_EMERGENCY' and type='external']")->length, 'an "external" alias OPNMGR_EMERGENCY');
T::eq(2, $x->query("//OPNsense/Firewall/Filter/rules/rule[action='block' and (source_net='OPNMGR_EMERGENCY' or destination_net='OPNMGR_EMERGENCY')]")->length,
    'blocked inbound on wan and outbound on lan');
$ready = $p['xml'];
$fw1 = eb_fw($cA, $ready, '81.2.69.82');
$fw2 = eb_fw($cA, $ready, '81.2.69.83');
$fwB = eb_fw($cB, $ready, '81.2.69.84');
T::ok(!emergency_firewall_ready($plain)['ready'] && str_contains(emergency_firewall_ready($plain)['reason'], 'not deployed'), 'a firewall without the table is not ready, with what to do');
eb_setting('policy_apply_lab_firewall_ids', '');
$r = emergency_firewall_ready($fw1);
T::ok(!$r['ready'] && str_contains($r['reason'], 'untested'), 'with the table but outside the lab list, the untested capability is refused');
eb_setting('policy_apply_lab_firewall_ids', "{$fw1},{$fw2},{$fwB},{$plain}");
T::ok(emergency_firewall_ready($fw1)['ready'], 'a lab firewall with the table is ready');

// ---------------------------------------------------------------------------------------------------------------------
T::group('What can be blocked, where and for how long');
$base = ['scope_type' => 'customer', 'scope_ids' => [$cA], 'duration' => '1h', 'reason' => '__eb brute force from this address'];
foreach (['10.1.2.3' => 'private', '0.0.0.0/0' => 'default route', '127.0.0.1' => 'special-use', '203.0.113.5' => 'documentation range', '8.0.0.0/7' => 'broader', 'abc' => 'not an IP'] as $v => $why) {
    T::ok(!emergency_preview(['value' => $v] + $base)['ok'], "{$v} is refused ({$why})");
}
$pm = emergency_preview(['value' => '81.2.69.82'] + $base);
T::ok(!$pm['ok'] && str_contains(implode(' ', $pm['errors']), 'cut management off'), "a firewall's own address is refused");
$pv = emergency_preview(['value' => '185.220.101.66'] + $base);
T::ok($pv['ok'] && $pv['value'] === '185.220.101.66/32' && count($pv['firewalls']) === 3 && $pv['expires_at'] !== null, 'a customer scope covers its firewalls; the value is canonical');
T::ok(count(array_filter($pv['firewalls'], fn($f) => $f['ready'])) === 2, 'and says which are ready');
T::ok(!emergency_preview(['value' => '185.220.101.66', 'reason' => 'x'] + $base)['ok'], 'a reason is required');
T::ok(!emergency_preview(['value' => '185.220.101.66', 'duration' => 'custom', 'custom_minutes' => 2] + $base)['ok']
      && emergency_preview(['value' => '185.220.101.66', 'duration' => 'custom', 'custom_minutes' => 90] + $base)['ok'], 'custom durations are 5 minutes to 30 days');
security_manual_add('allow', '185.220.101.0/24', '__eb partner range', null, null, null, 'test');
$cf = emergency_preview(['value' => '185.220.101.66'] + $base);
T::ok($cf['ok'] && str_contains(implode(' ', $cf['conflicts']), 'manual allow list'), 'an address on the allow list is reported as a conflict');
$_SESSION = $U['technician'];
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $cA]);
T::ok(!emergency_preview(['value' => '185.220.101.66', 'duration' => 'permanent'] + $base)['ok'], 'a technician cannot block permanently');
$fl = emergency_preview(['value' => '185.220.101.66', 'scope_type' => 'fleet', 'scope_ids' => []] + $base);
T::ok($fl['ok'] && !in_array($fwB, array_column($fl['firewalls'], 'id'), true), "a technician's fleet is their customers' firewalls only");
T::ok(!emergency_preview(['value' => '185.220.101.66', 'scope_type' => 'customer', 'scope_ids' => [$cB]] + $base)['ok'], "a technician cannot block on another customer's firewalls");
$_SESSION = $U['admin'];
T::ok(emergency_preview(['value' => '185.220.101.66', 'duration' => 'permanent'] + $base)['permanent'], 'an administrator can block permanently');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Block, confirm, undo, expire');
$b = emergency_block_create(['value' => '185.220.101.66'] + $base);
T::ok($b['ok'] && $b['queued'] === 2, 'the block is queued on the two ready firewalls');
$t1 = eb_target($b['id'], $fw1);
$tp = eb_target($b['id'], $plain);
T::ok($t1['status'] === 'queued' && $t1['action'] === 'emergency_block' && (int)$t1['is_raw'] === 0 && str_contains((string)$t1['command'], "V='185.220.101.66/32'"),
    'as the structured action emergency_block, not a raw command');
T::ok($tp['status'] === 'not_ready' && $tp['command_id'] === null, 'a firewall without the table is sent nothing and shows why');
emergency_reconcile();
T::eq('queued', eb_target($b['id'], $fw1)['status'], 'not enforced until the firewall confirms');
eb_complete((int)$t1['command_id'], "OPNMGR_EMERGENCY=ok\n");
eb_complete((int)eb_target($b['id'], $fw2)['command_id'], "OPNMGR_EMERGENCY=failed the table does not contain the entry after adding it\n");
emergency_reconcile();
T::ok(eb_target($b['id'], $fw1)['status'] === 'enforced' && eb_target($b['id'], $fw1)['confirmed_at'] !== null, 'a confirmation marks it enforced');
T::ok(eb_target($b['id'], $fw2)['status'] === 'failed' && str_contains((string)eb_target($b['id'], $fw2)['detail'], 'does not contain'), 'a failure is shown with the reason');
$u = emergency_block_remove($b['id']);
$t1 = eb_target($b['id'], $fw1);
T::ok($u['ok'] && $t1['status'] === 'removing' && (int)$t1['remove_command_id'] > 0, 'undo queues the removal where the block was sent');
eb_complete((int)$t1['remove_command_id'], "OPNMGR_EMERGENCY_REMOVE=ok\n");
emergency_reconcile();
T::eq('removed', eb_target($b['id'], $fw1)['status'], 'and the firewall confirms it');
T::ok(!emergency_block_remove($b['id'])['ok'], 'a removed block cannot be undone twice');
$e = emergency_block_create(['value' => '185.220.102.200'] + $base);
db()->exec("UPDATE emergency_blocks SET expires_at = DATE_SUB(NOW(), INTERVAL 1 MINUTE) WHERE id = {$e['id']}");
emergency_reconcile();
T::eq('expired', db()->query("SELECT status FROM emergency_blocks WHERE id = {$e['id']}")->fetchColumn(), 'a block past its time is recorded as expired');
$audit = (string)db()->query("SELECT GROUP_CONCAT(action) FROM audit_log WHERE action LIKE 'security.emergency.%'")->fetchColumn();
T::ok(str_contains($audit, 'security.emergency.block') && str_contains($audit, 'security.emergency.unblock') && str_contains($audit, 'security.emergency.expire'), 'every step is audited');
$_SESSION = $U['technician'];
$bb = emergency_block_create(['value' => '185.220.103.200'] + $base);
$_SESSION = $U['admin'];
$wide = emergency_block_create(['value' => '185.220.104.5', 'scope_type' => 'fleet', 'scope_ids' => []] + $base);
$_SESSION = $U['technician'];
T::ok(!emergency_block_remove($wide['id'])['ok'], 'a technician cannot undo a block that reaches firewalls outside their scope');
$_SESSION = $U['admin'];

// ---------------------------------------------------------------------------------------------------------------------
T::group('On the firewall (sandboxed)');
$SB = "{$TMP}/sandbox";
@mkdir("{$SB}/bin", 0700, true);
file_put_contents("{$SB}/bin/pfctl", "#!/bin/sh\n# fake pfctl: -t T -T show|add|delete|test VALUE, table kept in \$SB/table\nTBL=\"{$SB}/table\"; touch \"\$TBL\"\n"
    . "case \"\$4\" in show) exit 0 ;; add) grep -qxF \"\$5\" \"\$TBL\" || echo \"\$5\" >> \"\$TBL\" ;; delete) grep -vxF \"\$5\" \"\$TBL\" > \"\$TBL.n\"; mv \"\$TBL.n\" \"\$TBL\" ;;\n"
    . "test) A=\"\$5\"; while read -r E; do [ \"\${E%/*}\" = \"\$A\" ] && exit 0; done < \"\$TBL\"; exit 1 ;; esac\nexit 0\n");
file_put_contents("{$SB}/bin/daemon", "#!/bin/sh\n# fake daemon -f: run detached, like daemon(8) (no inherited output)\nshift\n\"\$@\" </dev/null >/dev/null 2>&1 &\n");
chmod("{$SB}/bin/pfctl", 0755);
chmod("{$SB}/bin/daemon", 0755);
$sandbox = fn(string $script) => strtr($script, ['/sbin/pfctl' => "{$SB}/bin/pfctl", '/usr/sbin/daemon' => "{$SB}/bin/daemon", '/var/db/opnmgr' => "{$SB}/db",
                                                 '/usr/local/opnmgr' => "{$SB}/opt", '/usr/local/etc/rc.syshook.d/start' => "{$SB}/hook"]);
@mkdir("{$SB}/hook", 0700, true);
$run = function (string $script) use ($SB) { file_put_contents("{$SB}/run.sh", $script); exec('sh ' . escapeshellarg("{$SB}/run.sh") . ' 2>&1', $o, $rc); return implode("\n", $o); };
$table = fn() => array_values(array_filter(explode("\n", (string)@file_get_contents("{$SB}/table"))));
$out = $run($sandbox(emergency_block_script(901, '203.0.113.7/32', time() + 3600)));
T::ok(str_contains($out, 'OPNMGR_EMERGENCY=ok') && $table() === ['203.0.113.7/32'], 'the block adds the entry and the test confirms it: ' . $out);
T::ok(str_contains((string)file_get_contents("{$SB}/db/emergency.list"), '203.0.113.7/32 ') && is_file("{$SB}/hook/61-opnmgr-emergency") && is_file("{$SB}/opt/emergency_expire.sh"),
    'the entry is recorded, and the expiry helper and boot hook are installed');
$run($sandbox(emergency_block_script(902, '203.0.113.7/32', time() + 7200)));
$out = $run($sandbox(emergency_unblock_script(901, '203.0.113.7/32')));
T::ok(str_contains($out, 'another emergency block still holds') && $table() === ['203.0.113.7/32'], 'undoing one of two blocks on the same address keeps the entry');
$out = $run($sandbox(emergency_unblock_script(902, '203.0.113.7/32')));
T::ok(str_contains($out, 'OPNMGR_EMERGENCY_REMOVE=ok') && $table() === [], 'undoing the last one removes it');
$run($sandbox(emergency_block_script(903, '198.51.100.9/32', time() + 1)));
sleep(3);
T::eq([], $table(), 'an entry removes itself on the firewall when its time is up');
$run($sandbox(emergency_block_script(904, '198.51.100.10/32', 0)));
$run($sandbox(emergency_block_script(905, '198.51.100.11/32', time() + 3600)));
file_put_contents("{$SB}/db/emergency.list", "198.51.100.12/32 " . (time() - 10) . " id=906\n", FILE_APPEND);
file_put_contents("{$SB}/table", '');   // a reboot empties the table
$run($sandbox(file_get_contents("{$SB}/hook/61-opnmgr-emergency")));
$t = $table();
sort($t);
T::eq(['198.51.100.10/32', '198.51.100.11/32'], $t, 'after a reboot the hook restores permanent and unexpired entries only');
T::ok(!str_contains((string)file_get_contents("{$SB}/db/emergency.list"), 'id=906'), 'and prunes the expired one from the list');
T::ok(str_contains($run($sandbox(emergency_block_script(907, '198.51.100.13/32', time() - 5))), 'OPNMGR_EMERGENCY=expired'), 'a block that arrives after its expiry is not added');
try { emergency_block_script(1, "1.2.3.4/32'; rm -rf /; '", 0); $inj = false; } catch (InvalidArgumentException $ex) { $inj = true; }
T::ok($inj, 'a value that is not a canonical address never reaches a script');

// Stop the sandbox's remaining timers (hour-long sleeps) so nothing outlives the test.
exec('ps -eo pid,args', $ps);
foreach ($ps as $line) {
    if (str_contains($line, "{$SB}/opt/emergency_expire.sh") && preg_match('/^\s*(\d+)/', $line, $pm)) { exec("pkill -P " . (int)$pm[1] . " 2>/dev/null; kill " . (int)$pm[1] . " 2>/dev/null"); }
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Page and permissions');
$r = call_endpoint('security_emergency.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['ip' => '185.220.105.9']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Emergency blocking') && !str_contains($r['body'], 'name="action" value="preview"'), 'read-only users see blocks but no form');
$n = (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn();
call_endpoint('security_emergency.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('e', 64), 'action' => 'block', 'value' => '185.220.105.9',
    'scope_type' => 'fleet', 'duration' => '1h', 'reason' => 'readonly try']]);
T::eq($n, (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn(), 'a read-only user cannot block');
$r = call_endpoint('security_emergency.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['ip' => '185.220.105.9', 'firewall_id' => $fw1]]);
T::ok(str_contains($r['body'], 'value="185.220.105.9"') && str_contains($r['body'], 'id="eb-s-firewall" value="firewall" checked'), 'links pre-fill the address and scope');
$r = call_endpoint('security_emergency.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('e', 64), 'action' => 'preview',
    'value' => '185.220.105.9', 'scope_type' => 'firewall', 'firewall_ids' => [$fw1], 'duration' => '4h', 'reason' => 'admin page check']]);
T::ok(str_contains($r['body'], 'Block now') && str_contains($r['body'], '185.220.105.9/32'), 'checking shows the affected firewalls before anything is sent');
call_endpoint('security_emergency.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('e', 64), 'action' => 'block',
    'value' => '185.220.105.9', 'scope_type' => 'firewall', 'firewall_ids' => [$fw1], 'duration' => '4h', 'reason' => 'admin page check']]);
T::eq($n + 1, (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn(), 'an administrator blocks from the page');
foreach (['dashboard.php', 'security_center.php', 'security_lookup.php', 'incidents.php', 'firewall_details.php', 'customers.php'] as $pg) {
    T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/' . $pg), '/security_emergency.php'), "{$pg} links to emergency blocking");
}


// ---------------------------------------------------------------------------------------------------------------------
// Regressions (3.118.x): customer scope on every read and change, and removal that waits for the firewalls.
// Functions added by the fix are called through $fn so this section still runs (and fails) against older code.
$fn = fn(string $name, ...$args) => function_exists($name) ? $name(...$args) : null;
db()->exec("DELETE FROM alert_policies WHERE alert_type = 'security.unblock_failed'");
alert_policy_flush_cache();

T::group('Customer scope: a technician of customer A never sees or changes what reaches only customer B');
$_SESSION = $U['admin'];
$fwN = eb_fw($cA, $ready, '81.2.69.85');
db()->exec("UPDATE firewalls SET customer_id = NULL WHERE id = {$fwN}");
eb_setting('policy_apply_lab_firewall_ids', "{$fw1},{$fw2},{$fwB},{$plain},{$fwN}");
$hostB = (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$fwB}")->fetchColumn();
$hostN = (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$fwN}")->fetchColumn();
$host1 = (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$fw1}")->fetchColumn();
$mc = emergency_block_create(['value' => '185.220.110.5', 'scope_type' => 'customers', 'scope_ids' => [$cA, $cB]] + $base);
$bo = emergency_block_create(['value' => '185.220.111.5', 'scope_type' => 'customer', 'scope_ids' => [$cB]] + $base);
$bf = emergency_block_create(['value' => '185.220.112.5', 'scope_type' => 'firewall', 'scope_ids' => [$fwB]] + $base);
$nn = emergency_block_create(['value' => '185.220.113.5', 'scope_type' => 'firewall', 'scope_ids' => [$fwN]] + $base);
T::ok($mc['ok'] && $bo['ok'] && $bf['ok'] && $nn['ok'], 'an administrator blocks across customers, on customer B only, and on a firewall without a customer');
$_SESSION = $U['technician'];   // scoped to customer A
$list = emergency_block_list(false, 200);
$ids = array_map(fn($b) => (int)$b['id'], $list);
$mcRow = current(array_filter($list, fn($b) => (int)$b['id'] === $mc['id'])) ?: [];
T::ok(in_array($mc['id'], $ids, true), "the list shows a multi-customer block that reaches the technician's firewalls");
T::ok(!in_array($bo['id'], $ids, true) && !in_array($bf['id'], $ids, true) && !in_array($nn['id'], $ids, true),
    "the list hides blocks that reach only customer B's firewalls or a firewall without a customer");
T::ok($mcRow && !array_diff(array_map(fn($t) => (int)$t['firewall_id'], $mcRow['targets']), [$fw1, $fw2, $plain]),
    "the list returns only the technician's own targets of a multi-customer block");
T::ok(!str_contains(json_encode($list), $hostB) && !str_contains(json_encode($list), $hostN), "customer B's hostnames appear nowhere in the list");
T::ok(($mcRow['can_manage'] ?? null) === false && array_key_exists('scope_ids', $mcRow) && $mcRow['scope_ids'] === null,
    'the block says only that it cannot be managed here, and withholds the chosen customer ids');
T::ok(emergency_block_get($bo['id']) === null && emergency_block_get($bf['id']) === null, "getting a block on customer B's firewalls by id returns nothing");
$g = emergency_block_get($mc['id']);
T::ok($g && !in_array($fwB, array_map(fn($t) => (int)$t['firewall_id'], $g['targets']), true) && !str_contains(json_encode($g), $hostB),
    "getting the multi-customer block by id leaves out customer B's firewall");
$dash = dashboard_provider_sec_blocks(new DashCtx([], (int)$U['technician']['user_id']), ['rows' => 50], [], []);
$dj = json_encode($dash);
T::ok(str_contains($dj, '185.220.110.5'), 'the dashboard widget shows the multi-customer block reaching customer A');
T::ok(!str_contains($dj, '185.220.111.5') && !str_contains($dj, '185.220.112.5') && !str_contains($dj, '185.220.113.5'), "the dashboard widget hides customer B's blocks");
$active = (int)db()->query("SELECT COUNT(DISTINCT b.id) FROM emergency_blocks b JOIN emergency_block_targets t ON t.block_id = b.id JOIN firewalls f ON f.id = t.firewall_id
                            WHERE b.status = 'active' AND (b.expires_at IS NULL OR b.expires_at > NOW()) AND f.customer_id = {$cA}")->fetchColumn();
$all = (int)db()->query("SELECT COUNT(*) FROM emergency_blocks WHERE status = 'active' AND (expires_at IS NULL OR expires_at > NOW())")->fetchColumn();
$r = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['technician']]);
T::ok($all > $active && preg_match('#Emergency blocks in force</div>\s*<div class="kpi-value">(\d+)<#', $r['body'], $km) && (int)$km[1] === $active,
    "the Security Center counts only blocks reaching the technician's firewalls ({$active} of {$all}; page shows " . ($km[1] ?? '?') . ')');
$pv = emergency_preview(['value' => '185.220.111.5'] + $base);
T::ok($pv['ok'] && !str_contains(implode(' ', $pv['conflicts']), 'already has an active emergency block'), "checking an address blocked only on customer B does not reveal that block");
$pv = emergency_preview(['value' => '185.220.110.5'] + $base);
T::ok(str_contains(implode(' ', $pv['conflicts']), 'already has an active emergency block'), 'an active block the technician can see is still reported');
$cmdsBefore = (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE action = 'emergency_unblock'")->fetchColumn();
$u = emergency_block_remove($mc['id']);
T::ok(!$u['ok'] && db()->query("SELECT status FROM emergency_blocks WHERE id = {$mc['id']}")->fetchColumn() === 'active'
      && (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE action = 'emergency_unblock'")->fetchColumn() === $cmdsBefore,
    "a technician cannot undo a block that reaches customer B; nothing is sent");
$u = emergency_block_remove($bo['id']);
T::ok(!$u['ok'] && !str_contains($u['error'], 'outside') && db()->query("SELECT status FROM emergency_blocks WHERE id = {$bo['id']}")->fetchColumn() === 'active',
    "undoing a block on customer B only is refused as if it did not exist");
$n0 = (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn();
T::ok(!emergency_block_create(['value' => '185.220.114.5', 'scope_type' => 'firewall', 'scope_ids' => [$fwB]] + $base)['ok'], "a technician cannot block on customer B's firewall");
T::ok(!emergency_block_create(['value' => '185.220.114.5', 'scope_type' => 'customer', 'scope_ids' => [$cB]] + $base)['ok'], 'nor on customer B');
T::ok(!emergency_block_create(['value' => '185.220.114.5', 'scope_type' => 'firewall', 'scope_ids' => [$fwN]] + $base)['ok'], 'nor on a firewall without a customer');
T::eq($n0, (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn(), 'and none of those created a block');
$cs = emergency_block_create(['value' => '185.220.114.6', 'scope_type' => 'customers', 'scope_ids' => [$cA, $cB]] + $base);
$fl = emergency_block_create(['value' => '185.220.114.7', 'scope_type' => 'fleet', 'scope_ids' => []] + $base);
$tf = fn($id) => array_map('intval', db()->query("SELECT firewall_id FROM emergency_block_targets WHERE block_id = " . (int)$id)->fetchAll(PDO::FETCH_COLUMN));
T::ok($cs['ok'] && !array_intersect($tf($cs['id']), [$fwB, $fwN]) && $fl['ok'] && !array_intersect($tf($fl['id']), [$fwB, $fwN]),
    "naming customer B, or the whole fleet, reaches only customer A's firewalls");
$_SESSION = $U['readonly'];
$n0 = (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn();
$rc = emergency_block_create(['value' => '185.220.114.8', 'scope_type' => 'fleet', 'scope_ids' => []] + $base);
$rr = emergency_block_remove($cs['id']);
T::ok(!$rc['ok'] && $n0 === (int)db()->query('SELECT COUNT(*) FROM emergency_blocks')->fetchColumn(), 'the library refuses a block from a role without security.emergency_block');
T::ok(!$rr['ok'] && db()->query("SELECT status FROM emergency_blocks WHERE id = {$cs['id']}")->fetchColumn() === 'active', 'and refuses an undo from it');
$r = call_endpoint('audit_log.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['q' => 'Emergency block']]);
T::ok($r['status'] === 200 && !str_contains($r['body'], $hostB) && !str_contains($r['body'], '185.220.111.5') && !str_contains($r['body'], '185.220.112.5')
      && !str_contains($r['body'], '185.220.113.5'), "the audit log shows the technician nothing about customer B's blocks or firewalls");
T::ok(str_contains($r['body'], '185.220.110.5') && str_contains($r['body'], $host1), "but does show the technician's own firewalls' entries");
$r = call_endpoint('audit_log.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['q' => 'Emergency block']]);
T::ok(str_contains($r['body'], '185.220.111.5') && str_contains($r['body'], $hostB), 'an administrator still sees every entry');

T::group('Undo waits for each firewall; failed removals are retried, then raise an incident');
$_SESSION = $U['admin'];
$rb = emergency_block_create(['value' => '185.220.115.5', 'scope_type' => 'firewall', 'scope_ids' => [$fw1, $fw2]] + $base);
eb_complete((int)eb_target($rb['id'], $fw1)['command_id'], "OPNMGR_EMERGENCY=ok\n");
eb_complete((int)eb_target($rb['id'], $fw2)['command_id'], "OPNMGR_EMERGENCY=ok\n");
emergency_reconcile();
$bst = fn() => (string)db()->query("SELECT status FROM emergency_blocks WHERE id = {$rb['id']}")->fetchColumn();
T::ok(emergency_block_remove($rb['id'])['ok'] && $bst() === 'removing', "after undo the block is 'removing', not 'removed', until the firewalls confirm");
eb_complete((int)eb_target($rb['id'], $fw1)['remove_command_id'], "OPNMGR_EMERGENCY_REMOVE=ok\n");
eb_complete((int)eb_target($rb['id'], $fw2)['remove_command_id'], "OPNMGR_EMERGENCY_REMOVE=failed the table still contains the entry\n");
emergency_reconcile();
$t2 = eb_target($rb['id'], $fw2);
T::ok(eb_target($rb['id'], $fw1)['status'] === 'removed' && $t2['status'] === 'remove_failed' && $bst() === 'removing',
    "one confirmation and one failure: the failed firewall is 'remove_failed' and the block stays 'removing'");
T::ok((int)($t2['remove_attempts'] ?? 0) === 1 && !empty($t2['next_retry_at']) && str_contains((string)($t2['last_error'] ?? ''), 'still contains'),
    'the failure is counted, its reason kept, and a retry scheduled');
$r = call_endpoint('security_emergency.php', ['method' => 'GET', 'session' => $U['admin']]);
$host2 = (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$fw2}")->fetchColumn();
T::ok(str_contains($r['body'], 'Removal failed — still blocked on ' . $host2) && str_contains($r['body'], 'value="retry"'), 'the page says where it is still blocked and offers Retry');
$r = call_endpoint('security_emergency.php', ['method' => 'GET', 'session' => $U['technician']]);
T::ok(!str_contains($r['body'], $hostB), "the page shows a technician no firewall of customer B");
$_SESSION = $U['technician'];
$_SESSION = $U['admin'];
emergency_block_remove($mc['id']);
db()->exec("UPDATE emergency_block_targets SET status = 'remove_failed', next_retry_at = NULL, remove_attempts = 5 WHERE block_id = {$mc['id']} AND firewall_id = {$fwB}");
$_SESSION = $U['technician'];
$rt = $fn('emergency_block_retry', $mc['id']);
T::ok(is_array($rt) && !$rt['ok'] && (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE action = 'emergency_unblock' AND firewall_id = {$fwB}
       AND JSON_EXTRACT(parameters, '$.block_id') = {$mc['id']}")->fetchColumn() === 1, "a technician cannot retry a removal that reaches customer B");
$_SESSION = $U['admin'];
$delays = array_map(fn($n) => $fn('emergency_retry_delay', $n), [1, 2, 3, 4, 10]);
T::eq([60, 120, 240, 480, 3600], $delays, 'retries back off exponentially (1, 2, 4, 8 minutes), capped at an hour');
// Drive the automatic retries: each one ends without a result line (cancelled, failed, vanished).
$unblocks = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE action = 'emergency_unblock' AND firewall_id = {$fw2}
                                      AND JSON_EXTRACT(parameters, '$.block_id') = {$rb['id']}")->fetchColumn();
$ends = ['cancelled', 'failed', 'cancelled', 'failed'];
foreach ($ends as $i => $end) {
    db()->exec("UPDATE emergency_block_targets SET next_retry_at = DATE_SUB(NOW(), INTERVAL 1 SECOND) WHERE block_id = {$rb['id']} AND firewall_id = {$fw2}");
    emergency_reconcile();
    $t2 = eb_target($rb['id'], $fw2);
    T::ok($t2['status'] === 'removing' && (int)$t2['remove_attempts'] === $i + 2, 'automatic retry ' . ($i + 1) . ' sends the removal again (attempt ' . ($i + 2) . ')');
    db()->prepare("UPDATE firewall_commands SET status = ?, result = NULL WHERE id = ?")->execute([$end, (int)$t2['remove_command_id']]);
    emergency_reconcile();
    T::ok(eb_target($rb['id'], $fw2)['status'] === 'remove_failed' && $bst() === 'removing', "a removal command that ended {$end} without a result counts as a failure");
}
$t2 = eb_target($rb['id'], $fw2);
T::ok((int)$t2['remove_attempts'] === 5 && $t2['next_retry_at'] === null && $unblocks() === 5, 'after 5 attempts the automatic retries stop');
db()->exec("UPDATE emergency_blocks SET expires_at = DATE_SUB(NOW(), INTERVAL 1 MINUTE) WHERE id = {$rb['id']}");
emergency_reconcile();
emergency_reconcile();
T::ok($unblocks() === 5 && $bst() === 'removing' && eb_target($rb['id'], $fw2)['status'] === 'remove_failed',
    'nothing more is sent, and expiry does not overwrite the pending removal');
$inc = db()->query("SELECT * FROM alert_incidents WHERE alert_type = 'security.unblock_failed' AND firewall_id = {$fw2} AND object_key = 'emergency_block:{$rb['id']}'")->fetch(PDO::FETCH_ASSOC);
T::ok($inc && $inc['status'] === 'open' && str_contains((string)$inc['title'], '185.220.115.5'), 'an incident is raised when the retries are exhausted');
T::ok(isset(ALERT_TYPES['security.unblock_failed']) && isset(alert_policy_catalogue()['security.unblock_failed']), 'the incident type is registered and configurable');
$src = (string)file_get_contents(TEST_ROOT . '/inc/security/emergency.php');
preg_match_all("/alert_raise\('([a-z_]+\.[a-z_]+)'/", $src, $rm);
T::ok($rm[1] && !array_diff($rm[1], array_keys(ALERT_TYPES)) && !array_diff($rm[1], array_keys(alert_policy_catalogue())), 'every type emergency blocking raises is in ALERT_TYPES and the policy catalogue');
// A manual retry from the page, then the firewall confirms.
$r = call_endpoint('security_emergency.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('e', 64), 'action' => 'retry', 'block_id' => $rb['id']]]);
$t2 = eb_target($rb['id'], $fw2);
T::ok($t2['status'] === 'removing' && (int)$t2['remove_attempts'] === 1 && $unblocks() === 6, 'Retry on the page sends the removal again and starts a fresh round');
emergency_reconcile();
T::eq('removing', $bst(), 'still not removed before the firewall answers');
eb_complete((int)$t2['remove_command_id'], "OPNMGR_EMERGENCY_REMOVE=ok\n");
emergency_reconcile();
$inc = db()->query("SELECT status FROM alert_incidents WHERE id = " . (int)($inc['id'] ?? 0))->fetchColumn();
T::ok(eb_target($rb['id'], $fw2)['status'] === 'removed' && $bst() === 'removed', "the block is 'removed' once every firewall confirmed");
T::eq('resolved', $inc, 'and the incident resolves');
// A removal that cannot even be queued (the firewall left the lab list) is a failure too, and is retried.
$qb = emergency_block_create(['value' => '185.220.116.5', 'scope_type' => 'firewall', 'scope_ids' => [$fw2]] + $base);
eb_complete((int)eb_target($qb['id'], $fw2)['command_id'], "OPNMGR_EMERGENCY=ok\n");
emergency_reconcile();
eb_setting('policy_apply_lab_firewall_ids', "{$fw1},{$fwB},{$plain},{$fwN}");
emergency_block_remove($qb['id']);
$tq = eb_target($qb['id'], $fw2);
T::ok($tq['status'] === 'remove_failed' && $tq['remove_command_id'] === null && str_contains((string)$tq['last_error'], 'could not be queued')
      && db()->query("SELECT status FROM emergency_blocks WHERE id = {$qb['id']}")->fetchColumn() === 'removing', 'a removal that cannot be queued leaves the block removing, with a retry');
eb_setting('policy_apply_lab_firewall_ids', "{$fw1},{$fw2},{$fwB},{$plain},{$fwN}");
db()->exec("UPDATE emergency_block_targets SET next_retry_at = DATE_SUB(NOW(), INTERVAL 1 SECOND) WHERE block_id = {$qb['id']}");
emergency_reconcile();
eb_complete((int)eb_target($qb['id'], $fw2)['remove_command_id'], "OPNMGR_EMERGENCY_REMOVE=ok\n");
emergency_reconcile();
T::eq('removed', db()->query("SELECT status FROM emergency_blocks WHERE id = {$qb['id']}")->fetchColumn(), 'and the retry completes it once the firewall can be reached');
$acts = db()->query("SELECT action, firewall_id, actor_type, metadata FROM audit_log WHERE object_type = 'emergency_block' AND object_id = '{$rb['id']}'")->fetchAll(PDO::FETCH_ASSOC);
$names = array_unique(array_column($acts, 'action'));
foreach (['security.emergency.block', 'security.emergency.unblock', 'security.emergency.unblock.sent', 'security.emergency.unblock.failed',
          'security.emergency.unblock.gave_up', 'security.emergency.retry', 'security.emergency.unblock.confirmed', 'security.emergency.removed'] as $a) {
    T::ok(in_array($a, $names, true), "audited: {$a}");
}
T::ok((bool)array_filter($acts, fn($a) => $a['action'] === 'security.emergency.unblock.sent' && $a['actor_type'] === 'system'), 'automatic retries are audited as the system');
T::ok(!array_filter($acts, fn($a) => str_starts_with($a['action'], 'security.emergency.unblock.') && (int)$a['firewall_id'] === 0),
    'each firewall step is audited against that firewall (so the audit view scopes it)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('pfSense: an empty host alias is the table, the agent re-applies it (3.146.0)');
$pfX = file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml");
$pfFw = eb_fw($cA, $pfX, '81.2.69.90');
db()->prepare("UPDATE firewalls SET platform_family = 'pfsense', platform_edition = 'community', platform_os_version = '2.9.2-RELEASE',
                                 platform_probe = ?, agent_flavor = 'pfsense-agent', agent_version = '1.0.6' WHERE id = ?")
    ->execute([json_encode(['pfsense_config_restore' => true]), $pfFw]);
$pc = policy_context(platform_firewall($pfFw), (int)$tpl['revision_id']);
$pp = policy_plan($pfX, $pc['ctx']);
T::ok($pp['ok'] && !$pp['unsupported'] && !array_filter($pp['blockers'], fn($b) => !str_starts_with($b, 'Preview only')),
      'the emergency table plans on pfSense, passing the management-path guard: ' . implode('; ', array_merge($pp['errors'], $pp['blockers'], array_column($pp['unsupported'], 'reason'))));
$px = new DOMXPath(policy_dom_load($pp['xml']));
T::eq(1, $px->query("/pfsense/aliases/alias[name='OPNMGR_EMERGENCY' and type='host']")->length, 'pfSense: a host alias OPNMGR_EMERGENCY (pfSense has no external alias)');
T::eq(2, $px->query("/pfsense/filter/rule[type='block' and (source/address='OPNMGR_EMERGENCY' or destination/address='OPNMGR_EMERGENCY')]")->length, 'pfSense: blocked inbound on wan and outbound on lan');
$pfReady = eb_fw($cA, $pp['xml'], '81.2.69.91');
db()->prepare("UPDATE firewalls SET platform_family = 'pfsense', platform_edition = 'community', platform_os_version = '2.9.2-RELEASE',
                                 platform_probe = ?, agent_flavor = 'pfsense-agent', agent_version = '1.0.6' WHERE id = ?")
    ->execute([json_encode(['pfsense_config_restore' => true]), $pfReady]);
eb_setting('policy_apply_lab_firewall_ids', "{$fw1},{$fw2},{$fwB},{$plain},{$pfFw},{$pfReady}");
$r = emergency_firewall_ready($pfReady);
T::ok(!$r['ready'] && str_contains($r['reason'], 'pfSense agent 1.0.7'), 'pfSense agent 1.0.6 is not ready: nothing would put entries back after a filter reload');
db()->prepare("UPDATE firewalls SET agent_version = '1.0.7' WHERE id = ?")->execute([$pfReady]);
T::ok(emergency_firewall_ready($pfReady)['ready'], 'pfSense agent 1.0.7 with the table deployed: ready (' . emergency_firewall_ready($pfReady)['reason'] . ')');
db()->prepare("UPDATE firewalls SET agent_version = '1.0.7' WHERE id = ?")->execute([$pfFw]);
T::ok(str_contains(emergency_firewall_ready($pfFw)['reason'], 'not deployed'), 'pfSense without the table: not deployed');
$pfScript = emergency_block_script(9, '203.0.113.9/32', 0, 'pfsense');
T::ok(!str_contains($pfScript, 'rc.syshook.d') && str_contains($pfScript, 'pfSense: the agent re-applies'), 'the pfSense block script has no OPNsense boot hook');
$foreign = array_filter((new OpnmgrPfsenseAdapter())->foreignTools(), fn($t) => str_contains($pfScript, $t));
T::eq([], array_values($foreign), 'and names no tool pfSense does not have');
T::ok(str_contains(emergency_block_script(9, '203.0.113.9/32', 0), 'rc.syshook.d'), 'the OPNsense script keeps its boot hook');

exit(T::summary());
