<?php
/**
 * Optional two-person approval for policy deployments (3.104.0), against the disposable database and the sanitized
 * OPNsense 26.7 home fixture.
 *
 * Proves: off by default (a planner approves their own change, as before); "high impact" is decided from what the
 * deployment does (management restrictions, IP reputation or geographic blocking, site-to-site tunnels, the emergency
 * table, block rules, three or more firewalls) and nothing else; with high_impact on, the planner cannot approve a
 * high-impact deployment but can approve an ordinary one, and another approver can approve either; with "all" on,
 * nobody approves their own; re-planning a target makes that person a planner too; the system is never a planner;
 * refusals and approvals are audited with both names; the deployment page explains the rule and disables Approve for
 * the planner; only administrators can change the setting.
 *
 *   DB_NAME=opnsense_fw_test php tests/two_person_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/policy/policy.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-2p-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$TPLS = [];
$U = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')")
    ->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$TPLS, &$U, $TMP, $saved) {
    foreach ($FWS as $id) {
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($TPLS as $t) {
        foreach (['policy_deployments', 'policy_assignments', 'policy_template_revisions', 'policy_variable_values'] as $tb) {
            db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
        }
        db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
    }
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    db()->exec("DELETE FROM settings WHERE name = 'policy_two_person'");
    foreach ($saved as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});
$set = fn(string $k, string $v) => db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);

foreach (['alice' => 'admin', 'bob' => 'admin', 'carol' => 'admin', 'tom' => 'technician'] as $name => $role) {
    $uname = '__2p_' . $name . bin2hex(random_bytes(2));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute([$uname, $role]);
    $uid = (int)db()->lastInsertId();
    $U[$name] = ['user_id' => $uid, 'username' => $uname, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('t', 64)];
}
$as = function (string $who) use (&$U) { $_SESSION = $U[$who]; };

// Firewalls on the lab list, so their plans are approvable.
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$mkfw = function () use (&$FWS, $home, $TMP) {
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, update_ring, platform_family, platform_os_version, platform_detection_confidence,
                   platform_verified_at, platform_probe, last_checkin, agent_version) VALUES (?, '198.51.100.60', ?, 'online', 'production', 'opnsense', '26.7.8', 'high', NOW(), ?, NOW(), '1.9.1')")
        ->execute(['2p-' . bin2hex(random_bytes(3)), bin2hex(random_bytes(16)), json_encode(['opnsense_config_api' => true])]);
    $id = (int)db()->lastInsertId();
    $FWS[] = $id;
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $home);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,"test","automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), strlen($home), $path, hash('sha256', $home)]);
    return $id;
};
$fw1 = $mkfw();
$fw2 = $mkfw();
$fw3 = $mkfw();
$set('policy_apply_lab_firewall_ids', implode(',', $FWS));
$set('policy_manager_source_ips', '10.50.0.5');
$set('policy_max_backup_age_minutes', '60');

$as('alice');
$mktpl = function (array $components) use (&$TPLS) {
    $t = policy_template_create('__2p_' . bin2hex(random_bytes(3)), '', ['variables' => [], 'components' => $components]);
    $TPLS[] = $t['id'];
    policy_revision_publish($t['revision_id']);
    return $t['revision_id'];
};
$ordinary = $mktpl([['key' => 'svc', 'type' => 'alias', 'name' => 'OPNMGR_2P_SVC', 'alias_type' => 'host', 'content' => ['10.20.0.80']]]);
// A narrow block rule (telnet to one documentation address), so the pipeline's anti-lockout guard does not stop it.
$blocking = $mktpl([['key' => 'blk', 'type' => 'filter_rule', 'action' => 'block', 'interfaces' => ['lan'], 'protocol' => 'tcp',
                     'source' => '10.66.0.0/24', 'destination' => '203.0.113.66', 'destination_port' => '23']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('What counts as high impact');
T::eq('', policy_deployment_impact(['components' => [['type' => 'alias'], ['type' => 'filter_rule', 'action' => 'pass'], ['type' => 'dns_servers']]], 1), 'aliases, pass rules and DNS servers on one firewall are not high impact');
T::ok(policy_deployment_impact(['components' => [['type' => 'alias']]], 3) === '3 firewalls', 'three or more firewalls are');
foreach (['management_access', 'ip_reputation', 'geo_restriction', 'wireguard_site_to_site', 'ipsec_site_to_site', 'emergency_table'] as $type) {
    T::ok(policy_deployment_impact(['components' => [['type' => $type]]], 1) !== '', "{$type} is high impact");
}
T::ok(policy_deployment_impact(['components' => [['type' => 'filter_rule', 'action' => 'block']]], 1) === 'block rules'
      && policy_deployment_impact(['components' => [['type' => 'filter_rule', 'action' => 'reject']]], 1) === 'block rules', 'block and reject rules are');
T::ok(policy_deployment_impact(['components' => [['type' => 'wireguard_remote_access'], ['type' => 'openvpn_remote_access'], ['type' => 'remote_syslog']]], 2) === '',
      'adding remote access or a syslog destination is not');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Off (default)');
T::eq('off', policy_two_person_mode(), 'two-person approval is off by default');
$d = policy_deployment_create($blocking, [$fw1], 'blocking, off');
T::ok($d['ok'], 'alice plans a blocking change: ' . ($d['error'] ?? ''));
$a = policy_deployment_approve($d['id']);
T::ok($a['ok'], 'with it off, the planner approves her own change, as before: ' . ($a['error'] ?? ''));
T::eq(0, (int)db()->query("SELECT two_person FROM policy_deployments WHERE id = {$d['id']}")->fetchColumn(), 'and the deployment is not marked two-person');
T::ok(str_contains((string)db()->query("SELECT impact_reason FROM policy_deployments WHERE id = {$d['id']}")->fetchColumn(), 'block rules'), 'the impact is recorded when planning');
policy_deployment_cancel($d['id']);

// ---------------------------------------------------------------------------------------------------------------------
T::group('High-impact changes need a second person');
T::ok(policy_two_person_set('high_impact')['ok'] && policy_two_person_mode() === 'high_impact', 'an administrator turns it on for high-impact changes');
T::ok(!policy_two_person_set('sometimes')['ok'], 'an unknown mode is refused');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.two_person_approval'")->fetchColumn(), 'the change of setting is audited');
$as('alice');
$d = policy_deployment_create($blocking, [$fw1], 'blocking, high_impact');
$a = policy_deployment_approve($d['id']);
T::ok(!$a['ok'] && !empty($a['two_person']) && str_contains($a['error'], 'someone else'), 'the planner cannot approve her own high-impact change');
T::eq('planned', db()->query("SELECT status FROM policy_deployments WHERE id = {$d['id']}")->fetchColumn(), 'the deployment stays planned');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.deployment.approve_refused' AND object_id = '{$d['id']}' AND success = 0")->fetchColumn(), 'the refusal is audited');
$as('bob');
$a = policy_deployment_approve($d['id']);
T::ok($a['ok'], 'another administrator approves it');
$row = db()->query("SELECT status, approved_by, created_by, two_person FROM policy_deployments WHERE id = {$d['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok($row['status'] === 'approved' && $row['approved_by'] === $U['bob']['username'] && $row['created_by'] === $U['alice']['username'] && (int)$row['two_person'] === 1,
      'the record names the planner and the approver and marks the approval two-person');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.deployment.approve' AND object_id = '{$d['id']}' AND message LIKE '%two-person: planned by {$U['alice']['username']}%'")->fetchColumn(),
      'the approval in the audit log names the planner');
policy_deployment_cancel($d['id']);
$as('alice');
$d = policy_deployment_create($ordinary, [$fw1], 'ordinary');
T::ok(policy_deployment_approve($d['id'])['ok'], 'an ordinary change on one firewall can still be approved by its planner');
policy_deployment_cancel($d['id']);
$d = policy_deployment_create($ordinary, [$fw1, $fw2, $fw3], 'ordinary, three firewalls');
T::ok(!policy_deployment_approve($d['id'])['ok'], 'the same change on three firewalls is high impact');
policy_deployment_cancel($d['id']);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Re-planning makes you a planner; the system never is');
$as('alice');
$d = policy_deployment_create($blocking, [$fw1], 'replan');
$tgt = db()->query("SELECT id FROM policy_deployment_targets WHERE deployment_id = {$d['id']}")->fetchColumn();
$as('bob');
T::ok(policy_replan_target((int)$tgt)['ok'], 'bob re-plans the target');
$dep = policy_deployment_get($d['id']);
T::eq([$U['alice']['username'], $U['bob']['username']], array_values(array_intersect(policy_deployment_planners($dep), [$U['alice']['username'], $U['bob']['username']])), 'both are planners now');
T::ok(!policy_deployment_approve($d['id'])['ok'], 'so bob cannot approve it either');
$as('carol');
T::ok(policy_deployment_approve($d['id'])['ok'], 'carol, who touched neither, approves it');
policy_deployment_cancel($d['id']);
policy_deployment_add_planner($d['id'], 'system');
T::ok(!in_array('system', policy_deployment_planners(policy_deployment_get($d['id'])), true), 'automated re-plans do not count as a person');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Every change');
$as('alice');
policy_two_person_set('all');
$d = policy_deployment_create($ordinary, [$fw1], 'ordinary, all');
T::ok(!policy_deployment_approve($d['id'])['ok'], 'with "every change", the planner cannot approve even an ordinary change');
$as('bob');
T::ok(policy_deployment_approve($d['id'])['ok'], 'another administrator can');
policy_deployment_cancel($d['id']);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages');
policy_two_person_set('high_impact');
$as('alice');
$d = policy_deployment_create($blocking, [$fw1], 'page');
$page = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['alice'], 'get' => ['id' => $d['id']]]);
T::ok(str_contains($page['body'], 'Two-person approval') && str_contains($page['body'], 'Needs another person to push') && !str_contains($page['body'], 'value="push"'),
      'the planner sees why, and a disabled button instead of Push plan (3.136.0)');
$page = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['bob'], 'get' => ['id' => $d['id']]]);
T::ok(str_contains($page['body'], 'Two-person approval') && str_contains($page['body'], 'value="push"'), 'another approver sees the rule and the Push plan button');
$r = call_endpoint('policy_deploy.php', ['session' => $U['alice'], 'get' => ['id' => $d['id']], 'post' => ['csrf' => str_repeat('t', 64), 'action' => 'approve']]);
T::eq('planned', db()->query("SELECT status FROM policy_deployments WHERE id = {$d['id']}")->fetchColumn(), 'posting Approve directly as the planner is refused by the server');
policy_deployment_cancel($d['id']);
$st = call_endpoint('settings.php', ['method' => 'GET', 'session' => $U['alice']]);
T::ok(str_contains($st['body'], 'id="change_approval"') && str_contains($st['body'], 'value="high_impact" checked'), 'Settings shows the setting to administrators');
$r = call_endpoint('settings.php', ['session' => $U['tom'], 'post' => ['csrf' => str_repeat('t', 64), 'save_two_person' => '1', 'two_person_mode' => 'off']]);
T::eq('high_impact', policy_two_person_mode(), 'a technician cannot change it');
$r = call_endpoint('settings.php', ['session' => $U['alice'], 'post' => ['csrf' => str_repeat('t', 64), 'save_two_person' => '1', 'two_person_mode' => 'off']]);
T::ok(policy_two_person_mode() === 'off' && str_contains($r['body'], 'Change approval saved'), 'an administrator turns it off again, and the page says so');
T::ok(policy_two_person_approvers() >= 3, 'the settings page can count who may approve (warns when fewer than two)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A firewall not yet allowed to receive changes (3.104.1)');
$fw4 = $mkfw();
$set('policy_apply_lab_firewall_ids', implode(',', [$fw1, $fw2, $fw3]));   // $fw4 is not on the list
$as('alice');
$d = policy_deployment_create($ordinary, [$fw4], 'not allowed yet');
$tid = (int)db()->query("SELECT id FROM policy_deployment_targets WHERE deployment_id = {$d['id']}")->fetchColumn();
T::eq('blocked', db()->query("SELECT status FROM policy_deployment_targets WHERE id = {$tid}")->fetchColumn(), 'the plan is preview-only');
$page = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['alice'], 'get' => ['id' => $d['id']]]);
T::ok(str_contains($page['body'], 'not yet allowed to change') && str_contains($page['body'], 'value="allow_live"'), 'the plan page explains why and offers administrators the way forward');
$page = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['tom'], 'get' => ['id' => $d['id']]]);
T::ok(str_contains($page['body'], 'not yet allowed to change') && !str_contains($page['body'], 'value="allow_live"'), 'technicians see who can do it, without the button');
call_endpoint('policy_deploy.php', ['session' => $U['tom'], 'get' => ['id' => $d['id']], 'post' => ['csrf' => str_repeat('t', 64), 'action' => 'allow_live', 'target_id' => $tid]]);
T::ok(!in_array($fw4, platform_lab_firewall_ids(), true), 'a technician cannot allow changes');
$r = call_endpoint('policy_deploy.php', ['session' => $U['alice'], 'get' => ['id' => $d['id']], 'post' => ['csrf' => str_repeat('t', 64), 'action' => 'allow_live', 'target_id' => $tid]]);
$tr = db()->query("SELECT status, approvable FROM policy_deployment_targets WHERE id = {$tid}")->fetch(PDO::FETCH_ASSOC);
T::ok(in_array($fw4, platform_lab_firewall_ids(), true) && $tr['status'] === 'planned' && (int)$tr['approvable'] === 1 && str_contains($r['body'], 'Changes are now allowed'),
      'an administrator allows changes; the plan is re-checked and becomes approvable');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'platform.lab_designation' AND firewall_id = {$fw4}")->fetchColumn(), 'and it is audited');
policy_deployment_cancel($d['id']);
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/security_exposure.php'), '"/security_profiles.php?firewall={$fw}#deploy"'),
      'the exposure finding\'s Fix link opens the profile deployment for that firewall');

exit(T::summary());
