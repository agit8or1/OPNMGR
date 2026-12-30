<?php
/**
 * Configuration ownership and the change calendar (config_ownership.php, change_calendar.php, inc/change_ownership.php,
 * inc/change_calendar.php, the hooks in inc/policy/deploy.php and inc/backup_storage.php).
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/change_ownership_test.php
 *
 * Proves: three-way classification (planned from a deployment's own read-back, accepted exception, local emergency,
 * unexpected, unresolved when a deployment set the same path to another value); time-limited exceptions; reviewed
 * adoption refused when the configuration changed after review; a draft revert that keeps every unrelated local edit
 * and queues nothing; possible concurrent ownership with evidence; overlapping freezes; a freeze blocking scheduling and
 * starting; an administrator emergency override with reason and expiry (refused for a technician, useless once
 * expired, audited); a maintenance (muted) window that does NOT permit a deployment; an unplanned local edit arriving
 * during approval invalidating the plan or the approval; the pages' gates, scope and CSRF. No firewall is contacted.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/change_ownership.php';
require_once TEST_ROOT . '/inc/change_calendar.php';
require_once TEST_ROOT . '/inc/maintenance.php';

$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
$TMP = api_fx_tmpdir('own');
$fwSub = 'SELECT id FROM firewalls WHERE hostname LIKE ?';
$TPLS = [];
register_shutdown_function(function () use (&$TPLS) {
    foreach ($TPLS as $t) {
        db()->prepare('DELETE FROM change_overrides WHERE deployment_id IN (SELECT id FROM policy_deployments WHERE template_id = ?)')->execute([$t]);
        db()->prepare("DELETE FROM audit_log WHERE object_type = 'policy_deployment' AND object_id IN (SELECT CAST(id AS CHAR) FROM policy_deployments WHERE template_id = ?)")->execute([$t]);
        db()->prepare("DELETE FROM audit_log WHERE object_id = ? AND action LIKE 'policy.%'")->execute([(string)$t]);
        foreach (['policy_deployments', 'policy_assignments', 'policy_template_revisions', 'policy_variable_values'] as $tb) {
            db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
        }
        db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
    }
});
foreach (['policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state', 'config_ownership_decisions', 'config_baselines', 'config_drift', 'audit_log'] as $tb) {
    api_fx_on_cleanup("DELETE FROM {$tb} WHERE firewall_id IN ({$fwSub})", [$like]);
}
api_fx_on_cleanup("DELETE FROM change_freezes WHERE reason LIKE ?", ['%' . $T . '%']);
api_fx_on_cleanup("DELETE FROM maintenance_windows WHERE reason LIKE ?", ['%' . $T . '%']);
api_fx_on_cleanup("DELETE FROM audit_log WHERE action LIKE 'change.%' AND (message LIKE ? OR metadata LIKE ?)", ['%' . $T . '%', '%' . $T . '%']);
api_fx_on_cleanup('DELETE FROM sites WHERE name LIKE ?', [$like]);

$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$ro = api_fx_user('readonly');
$as = function (array $u) { $_SESSION = ['user_id' => $u['user_id'], 'username' => $u['username'], 'role' => $u['role']]; scope_cache_forget(); };
$as($admin);
$cust = api_fx_customer('own');
$other = api_fx_customer('other');
api_fx_setting('backup_storage_path', $TMP . '/store');
api_fx_setting('policy_manager_source_ips', '10.50.0.5');
api_fx_setting('policy_max_backup_age_minutes', '60');
api_fx_setting('policy_two_person', 'off');

$labFw = function (string $label, int $customer, array $extra = []): array {
    return api_fx_firewall($label, $customer, $extra + [
        'platform_os_version' => '26.7.8', 'platform_detection_confidence' => 'high', 'update_ring' => 'production',
        'platform_probe' => json_encode(['opnsense_config_api' => true]), 'agent_version' => '1.9.1', 'checkin_interval' => 120]);
};
$backup = function (int $fid, string $xml, int $ageMinutes = 1) use ($TMP): int {
    $p = $TMP . '/b' . bin2hex(random_bytes(5)) . '.xml';
    file_put_contents($p, $xml);
    $at = date('Y-m-d H:i:s', time() - $ageMinutes * 60);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?, ?, "automated", ?, ?, ?, 1, ?, ?)')->execute([$fid, basename($p), strlen($xml), $p, hash('sha256', $xml), $at, $at]);
    return (int)db()->lastInsertId();
};
$val = function (string $sql, array $p = []) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchColumn(); };
$target = fn(int $dep) => db()->query('SELECT * FROM policy_deployment_targets WHERE deployment_id = ' . (int)$dep)->fetch(PDO::FETCH_ASSOC);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Three-way classification');
$cfg = fn(string $host, string $domain, string $tz, string $dns, string $rules = '') =>
    "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>{$host}</hostname><domain>{$domain}</domain><timezone>{$tz}</timezone>"
    . "<dnsserver>{$dns}</dnsserver></system><filter><rule><descr>allow lan</descr><interface>lan</interface></rule>{$rules}</filter></opnsense>";
$managedRule = '<rule><descr>OPNMGR managed allow</descr><interface>lan</interface></rule>';
$fw1 = $labFw('own1', $cust);
$x0 = $cfg('fw1', 'example.com', 'Etc/UTC', '192.0.2.53');
$b0 = $backup($fw1['id'], $x0, 300);
T::ok(drift_set_baseline($fw1['id'], $b0, 'initial')['ok'], 'baseline set');
db()->prepare('UPDATE config_baselines SET set_at = DATE_SUB(NOW(), INTERVAL 5 HOUR) WHERE firewall_id = ?')->execute([$fw1['id']]);
// Deployment 1 added the managed rule; deployment 2 set the hostname to fw1-new. Their own pre/post backups prove it.
$x1 = $cfg('fw1', 'example.com', 'Etc/UTC', '192.0.2.53', $managedRule);
$pre1 = $backup($fw1['id'], $x0, 240);
$post1 = $backup($fw1['id'], $x1, 235);
$x1b = $cfg('fw1-new', 'example.com', 'Etc/UTC', '192.0.2.53', $managedRule);
$pre2 = $backup($fw1['id'], $x1, 200);
$post2 = $backup($fw1['id'], $x1b, 195);
db()->prepare('INSERT INTO policy_deployment_targets (deployment_id, firewall_id, status, pre_backup_id, verify_backup_id, applied_at, approved_by, finished_at)
               VALUES (980001, ?, "succeeded", ?, ?, DATE_SUB(NOW(), INTERVAL 238 MINUTE), "alice", NOW()),
                      (980002, ?, "succeeded", ?, ?, DATE_SUB(NOW(), INTERVAL 198 MINUTE), "bob", NOW())')
    ->execute([$fw1['id'], $pre1, $post1, $fw1['id'], $pre2, $post2]);
// Then, on the firewall: hostname changed again, timezone, domain and DNS server edited.
$x2 = $cfg('fw1-other', 'corp.example.com', 'Europe/Berlin', '192.0.2.54', $managedRule);
$b2 = $backup($fw1['id'], $x2, 10);
$a = own_analyse($fw1['id']);
$cls = [];
foreach ($a['items'] as $i) { $cls[$i['path']] = $i; }
T::ok($a['ok'] && count($a['items']) === 5, 'five differences between baseline and latest (' . count($a['items']) . ')');
T::ok(($cls['filter/rule']['class'] ?? '') === 'planned' && ($cls['filter/rule']['deployment_id'] ?? 0) === 980001 && ($cls['filter/rule']['actor'] ?? '') === 'alice',
    'the managed rule is planned: deployment 980001 made exactly it (actor = its approver)');
T::ok(($cls['system/hostname']['class'] ?? '') === 'unresolved' && str_contains($cls['system/hostname']['why'], 'fw1-new'),
    'the hostname is unresolved: a deployment set it to another value');
T::ok(($cls['system/timezone']['class'] ?? '') === 'unexpected' && $cls['system/timezone']['actor'] === null, 'the timezone change is unexpected and attributed to nobody');
T::eq(['planned' => 1, 'local_emergency' => 0, 'accepted_exception' => 0, 'unexpected' => 3, 'unresolved' => 1], $a['counts'], 'counts before any decision');

$exp = date('Y-m-d H:i', time() + 7 * 86400);
T::ok(!own_exception_add($fw1['id'], 'system/dnsserver', 'NOC', 'temporary resolver', '')['ok'], 'an exception without an expiry is refused');
T::ok(!own_exception_add($fw1['id'], 'system/dnsserver', 'NOC', 'temporary resolver', date('Y-m-d', time() + 200 * 86400))['ok'], 'an exception longer than 180 days is refused');
T::ok(!own_exception_add($fw1['id'], 'system/dnsserver', '', 'temporary resolver', $exp)['ok'], 'an exception without an owner is refused');
$ex = own_exception_add($fw1['id'], 'system/dnsserver', "NOC {$T}", 'temporary resolver during migration', $exp);
T::ok($ex['ok'], 'a time-limited exception with owner and reason is recorded');
db()->prepare("INSERT INTO config_ownership_decisions (firewall_id, action, classification, path, owner, reason, expires_at, created_by_username)
               VALUES (?, 'exception', 'accepted_exception', 'system/timezone', 'NOC', 'expired one', DATE_SUB(NOW(), INTERVAL 1 DAY), 'x')")->execute([$fw1['id']]);
$hashDomain = $cls['system/domain']['hash'];
T::ok(!own_classify($fw1['id'], $hashDomain, 'planned', 'nope nope')['ok'], 'staff cannot classify a change as planned');
T::ok(!own_classify($fw1['id'], str_repeat('0', 64), 'local_emergency', 'gone already')['ok'], 'a difference that is not present cannot be classified');
T::ok(own_classify($fw1['id'], $hashDomain, 'local_emergency', "ISP outage workaround {$T}")['ok'], 'the domain change is recorded as a local emergency change');
$a = own_analyse($fw1['id']);
$cls = [];
foreach ($a['items'] as $i) { $cls[$i['path']] = $i; }
T::eq(['planned' => 1, 'local_emergency' => 1, 'accepted_exception' => 1, 'unexpected' => 1, 'unresolved' => 1], $a['counts'], 'all five classes after the decisions');
T::ok(($cls['system/timezone']['class'] ?? '') === 'unexpected' && str_contains($cls['system/timezone']['why'], 'expired'), 'an expired exception does not apply and is mentioned');
T::ok($val("SELECT COUNT(*) FROM audit_log WHERE firewall_id = ? AND action IN ('drift.ownership.exception','drift.ownership.classify')", [$fw1['id']]) == 2, 'both decisions are audited');

T::group('Draft revert keeps unrelated local edits and queues nothing');
$cmdBefore = (int)$val('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ?', [$fw1['id']]);
T::ok(!own_propose_revert($fw1['id'], [], 'revert things')['ok'], 'nothing selected: refused');
$rv = own_propose_revert($fw1['id'], [$cls['system/timezone']['hash'], $cls['filter/rule']['hash']], "put the timezone back {$T}");
$ops = [];
foreach ($rv['operations'] ?? [] as $o) { $ops[$o['path']] = $o; }
T::ok($rv['ok'] && $rv['verified'], 'a draft revert is recorded and verified');
T::ok(($ops['system/timezone']['automatic'] ?? null) === true && ($ops['filter/rule']['automatic'] ?? null) === false,
    'the scalar is set back automatically; the list entry is left for a person');
T::eq(3, $rv['preserved'] ?? -1, 'the three other differences (hostname, domain, DNS) are kept');
$det = json_decode((string)$val("SELECT detail_json FROM config_ownership_decisions WHERE id = ?", [$rv['id']]), true);
T::ok($det['verified'] && $det['proposed_sha256'] !== hash('sha256', $x2) && !str_contains(json_encode($det), 'Europe/Berlin</timezone>'), 'stored as a hash and operations, not a config file');
T::eq('draft', $val('SELECT status FROM config_ownership_decisions WHERE id = ?', [$rv['id']]), 'it is a draft');
T::eq($cmdBefore, (int)$val('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ?', [$fw1['id']]), 'no command was queued to the firewall');

T::group('Reviewed adoption: refused when the firewall changed after review');
$seen = $a['set_hash'];
$x3 = $cfg('fw1-other', 'corp.example.com', 'Europe/Berlin', '192.0.2.54', $managedRule . '<rule><descr>late edit</descr><interface>wan</interface></rule>');
$backup($fw1['id'], $x3, 1);
$r = own_adopt($fw1['id'], $seen, 'reviewed with the NOC');
T::ok(!$r['ok'] && !empty($r['stale']), 'adopting what was reviewed before a new change arrived is refused');
T::eq((int)$b0, (int)drift_get_baseline($fw1['id'])['backup_id'], 'the baseline is unchanged');
$a2 = own_analyse($fw1['id']);
$r = own_adopt($fw1['id'], $a2['set_hash'], 'reviewed with the NOC again');
T::ok($r['ok'] && $r['adopted'] === 6, 'adopting exactly what is shown works (six differences)');
T::ok((int)drift_get_baseline($fw1['id'])['backup_id'] !== $b0 && own_analyse($fw1['id'])['items'] === [], 'the latest configuration is now the baseline');
$rec = json_decode((string)$val("SELECT detail_json FROM config_ownership_decisions WHERE firewall_id = ? AND action = 'adopt'", [$fw1['id']]), true);
T::ok(count($rec['reviewed'] ?? []) === 6 && $rec['previous_baseline_id'] > 0, 'the adoption records every reviewed difference and the previous baseline');
T::eq(0, (int)$val("SELECT COUNT(*) FROM config_ownership_decisions WHERE firewall_id = ? AND action = 'classify' AND status = 'active'", [$fw1['id']]), 'classifications of adopted differences are superseded');

T::group('Possible concurrent ownership');
$haXml = "<?xml version=\"1.0\"?>\n<opnsense><system><firmware><plugins>os-acme-client,os-opncentral-agent</plugins></firmware></system>"
       . "<hasync><synchronizetoip>192.0.2.2</synchronizetoip></hasync><revision><description>/xmlrpc.php made changes</description></revision></opnsense>";
$cm = own_concurrent_managers($haXml, ['carp_state' => 'MASTER', 'ha_peer_firewall_id' => null]);
$names = array_map(fn($c) => $c['manager'], $cm);
T::ok(count($cm) === 3 && !array_filter($cm, fn($c) => $c['confidence'] !== 'possible'), 'sync source, central management plugin and an XMLRPC save: three, all "possible"');
T::ok(str_contains(json_encode($cm), '192.0.2.2') && str_contains(json_encode($cm), 'os-opncentral-agent'), 'with their evidence');
$cm = own_concurrent_managers($x0, ['carp_state' => 'BACKUP', 'ha_peer_firewall_id' => 77]);
T::ok(count($cm) === 1 && str_contains($cm[0]['manager'], 'from the peer') && str_contains(json_encode($cm), 'BACKUP'), 'a CARP backup with a partner: possibly written by its peer');
T::eq([], own_concurrent_managers($x0, []), 'a standalone plain configuration: none');

// ---------------------------------------------------------------------------------------------------------------------
$content = ['variables' => [['name' => 'lan_if', 'type' => 'interface']],
            'components' => [['key' => 'svc', 'type' => 'alias', 'name' => 'OPNMGR_SVC', 'alias_type' => 'host', 'content' => ['10.20.0.80']],
                             ['key' => 'allow_svc', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => ['{{lan_if}}'],
                              'protocol' => 'tcp', 'destination' => 'OPNMGR_SVC', 'destination_port' => '443']]];
$tpl = policy_template_create("{$T}_tpl", '', $content);
$TPLS[] = $tpl['id'];
policy_revision_publish($tpl['revision_id']);
$rev = $tpl['revision_id'];
policy_variable_set('global', 0, $tpl['id'], 'lan_if', 'interface', 'lan');
$home = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml');
$sA = (function () use ($cust) { db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$cust, api_fx_tag() . '_site']); return (int)db()->lastInsertId(); })();
$fwF = $labFw('frz', $cust, ['site_id' => $sA]);
$fwM = $labFw('mute', $other);
$fwE = $labFw('edit', $cust);
$fwE2 = $labFw('edit2', $cust);
foreach ([$fwF, $fwM, $fwE, $fwE2] as $f) { $backup($f['id'], $home); }
api_fx_setting('policy_apply_lab_firewall_ids', implode(',', [$fwF['id'], $fwM['id'], $fwE['id'], $fwE2['id']]));
$newDep = function (array $fw) use ($rev, $T) {
    $d = policy_deployment_create($rev, [$fw['id']], "{$T} dep");
    return $d['id'];
};

T::group('Desired plan as the third side');
$dDes = $newDep($fwF);
$desired = own_desired_plans(platform_firewall($fwF['id']), $home, (int)drift_latest_backup($fwF['id'])['id']);
T::ok(count($desired) === 1 && $desired[0]['deployment_id'] === $dDes && count($desired[0]['entries']) > 0 && !$desired[0]['stale'] && $desired[0]['error'] === '',
    'a planned deployment renders as the desired configuration with its differences from the latest backup');
policy_deployment_cancel($dDes);

T::group('Change calendar: overlapping freezes, a freeze blocks scheduling and starting');
$dF = $newDep($fwF);
T::ok((int)$target($dF)['approvable'] === 1, 'the lab plan is approvable');
T::ok(policy_deployment_approve($dF)['ok'], 'approved');
T::ok(!cal_freeze_create(['kind' => 'freeze', 'scope' => 'customer', 'scope_id' => $cust, 'starts_at' => '+2 hours', 'ends_at' => '+1 hour', 'reason' => "bad {$T}"])['ok'], 'an end before the start is refused');
T::ok(!cal_freeze_create(['kind' => 'freeze', 'scope' => 'customer', 'scope_id' => $cust, 'starts_at' => 'now', 'ends_at' => '+100 days', 'reason' => "long {$T}"])['ok'], 'a freeze over 90 days is refused');
T::ok(!cal_freeze_create(['kind' => 'freeze', 'scope' => 'customer', 'scope_id' => 99999999, 'starts_at' => 'now', 'ends_at' => '+1 day', 'reason' => "nobody {$T}"])['ok'], 'an unknown customer is refused');
$z1 = cal_freeze_create(['kind' => 'freeze', 'scope' => 'customer', 'scope_id' => $cust, 'starts_at' => date('Y-m-d H:i', time() - 3600), 'ends_at' => date('Y-m-d H:i', time() + 2 * 86400), 'reason' => "year-end freeze {$T}"]);
$z2 = cal_freeze_create(['kind' => 'blackout', 'scope' => 'site', 'scope_id' => $sA, 'starts_at' => date('Y-m-d H:i', time() + 3600), 'ends_at' => date('Y-m-d H:i', time() + 3 * 3600), 'reason' => "store hours {$T}"]);
T::ok($z1['ok'] && $z2['ok'], 'a customer freeze and an overlapping site blackout are recorded');
$cal = cal_entries(time() - 7200, time() + 3 * 86400);
$fz = array_values(array_filter($cal['entries'], fn($e) => in_array($e['type'], ['freeze', 'blackout'], true) && in_array($e['id'], [$z1['id'], $z2['id']], true)));
T::ok(count($fz) === 2 && max(array_map(fn($e) => $e['overlaps'], $fz)) >= 1, 'the calendar shows both and flags the overlap');
T::eq(2, count(cal_freezes_for_firewall($fwF['id'], time() + 3600, time() + 7200)), 'both cover the firewall while they overlap');
$s = policy_deployment_schedule($dF, date('Y-m-d H:i', time() + 2 * 3600));
T::ok(!$s['ok'] && !empty($s['frozen']) && str_contains($s['error'], "year-end freeze {$T}"), 'scheduling into the freeze is refused and says which freeze');
T::ok($val('SELECT scheduled_for FROM policy_deployments WHERE id = ?', [$dF]) === null, 'nothing was scheduled');
$e = policy_deployment_execute($dF);
T::ok(!$e['ok'] && !empty($e['frozen']), 'starting during the freeze is refused');
T::ok($val('SELECT status FROM policy_deployments WHERE id = ?', [$dF]) === 'approved' && (int)$val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'policy_apply'", [$fwF['id']]) === 0,
    'the deployment stays approved and nothing is queued');
T::ok((int)$val("SELECT COUNT(*) FROM audit_log WHERE action = 'change.freeze.blocked' AND object_id = ?", [(string)$dF]) === 2, 'both refusals are audited');
$cal = cal_entries(time() - 7200, time() + 3 * 86400);
T::ok((bool)array_filter($cal['entries'], fn($x) => $x['type'] === 'pending_review' || $x['type'] === 'freeze'), 'freezes and pending work are on the calendar');

T::group('Emergency override: administrators only, reason and expiry, audited, expires');
$as($tech);
T::ok(!cal_override_create($dF, 'customer outage needs this rule now', date('Y-m-d H:i', time() + 3600))['ok'], 'a technician cannot record an override');
$as($admin);
T::ok(!cal_override_create($dF, 'urgent', date('Y-m-d H:i', time() + 3600))['ok'], 'a reason under ten characters is refused');
T::ok(!cal_override_create($dF, 'customer outage needs this rule now', date('Y-m-d H:i', time() + 80 * 3600))['ok'], 'an override over 72 hours is refused');
T::ok(!cal_override_create($dF, 'customer outage needs this rule now', date('Y-m-d H:i', time() - 60))['ok'], 'an expiry in the past is refused');
$ov = cal_override_create($dF, "customer outage needs this rule now {$T}", date('Y-m-d H:i:s', time() + 3600));
T::ok($ov['ok'], 'an administrator records an override for one hour');
T::ok((int)$val("SELECT COUNT(*) FROM audit_log WHERE action = 'change.override.create' AND object_id = ?", [(string)$dF]) === 1, 'the override is audited');
$s = policy_deployment_schedule($dF, date('Y-m-d H:i', time() + 2 * 3600));
T::ok(!$s['ok'] && !empty($s['frozen']), 'it does not cover a start after its expiry');
$s = policy_deployment_schedule($dF, date('Y-m-d H:i', time() + 30 * 60));
T::ok($s['ok'], 'a start before the expiry can be scheduled through the freeze');
T::ok((int)$val("SELECT COUNT(*) FROM audit_log WHERE action = 'change.override.used' AND object_id = ?", [(string)$dF]) === 1, 'using the override is audited');
policy_deployment_schedule($dF, null);
db()->prepare('UPDATE change_overrides SET expires_at = DATE_SUB(NOW(), INTERVAL 1 MINUTE) WHERE id = ?')->execute([$ov['id']]);
T::ok(!cal_deployment_permission($dF, time())['allowed'], 'an expired override lets nothing through');
$ov2 = cal_override_create($dF, "second emergency window {$T}", date('Y-m-d H:i:s', time() + 3600));
T::ok(cal_override_revoke($ov2['id'])['ok'] && !cal_deployment_permission($dF, time())['allowed'], 'a withdrawn override lets nothing through');
$ov3 = cal_override_create($dF, "final emergency window {$T}", date('Y-m-d H:i:s', time() + 3600));
$e = policy_deployment_execute($dF);
T::ok(empty($e['frozen']), 'with a valid override the start is not refused by the freeze');

T::group('A muted maintenance window does not permit a deployment');
$as($admin);
$dM = $newDep($fwM);
policy_deployment_approve($dM);
db()->prepare('INSERT INTO maintenance_windows (scope, scope_id, starts_at, ends_at, reason, status, suppress_alerts) VALUES ("firewall", ?, DATE_SUB(NOW(), INTERVAL 1 HOUR), DATE_ADD(NOW(), INTERVAL 1 DAY), ?, "active", 1)')
    ->execute([$fwM['id'], "patch night {$T}"]);
maintenance_reset_cache();
$zM = cal_freeze_create(['kind' => 'freeze', 'scope' => 'firewall', 'scope_id' => $fwM['id'], 'starts_at' => date('Y-m-d H:i', time() - 600), 'ends_at' => date('Y-m-d H:i', time() + 86400), 'reason' => "audit week {$T}"]);
T::ok(maintenance_suppresses_alerts($fwM['id']), 'the maintenance window mutes notifications');
$e = policy_deployment_execute($dM);
T::ok(!$e['ok'] && !empty($e['frozen']), 'but a freeze still blocks the deployment inside it');
T::ok(!policy_deployment_schedule($dM, date('Y-m-d H:i', time() + 3600))['ok'], 'and scheduling inside it');
cal_freeze_cancel($zM['id']);
$p = cal_deployment_permission($dM, time());
T::ok($p['allowed'] && $p['freezes'] === [], 'without the freeze the maintenance window alone neither permits nor blocks: no freeze, no override involved');
$cal = cal_entries(time() - 7200, time() + 86400);
$mw = array_values(array_filter($cal['entries'], fn($x) => $x['type'] === 'maintenance' && str_contains($x['title'], $T)));
T::ok($mw && str_contains($mw[0]['effect'], 'does not permit or block'), 'the calendar labels the maintenance window as muting only');
policy_deployment_cancel($dM);

T::group('An unplanned local edit during approval invalidates the plan or the approval');
$dE = $newDep($fwE);
T::ok((int)$target($dE)['approvable'] === 1, 'planned and approvable');
$backup($fwE['id'], str_replace('<hostname>home</hostname>', '<hostname>home-edited-locally</hostname>', $home), 0);
$ap = policy_deployment_approve($dE);
T::ok(!$ap['ok'] && !empty($ap['stale']), 'approving after a local edit arrived is refused');
$t = $target($dE);
T::ok($t['status'] === 'stale' && (int)$t['approvable'] === 0 && $t['approval_hash'] === null && str_contains((string)$t['detail'], 'configuration change appeared'),
    'the target is stale, not approvable, and says why');
T::ok((int)$val("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.target.stale' AND object_id = ?", [(string)$t['id']]) >= 1, 'the invalidation is audited');
T::ok(policy_replan_target((int)$t['id'])['ok'] && $target($dE)['status'] === 'planned' && policy_deployment_approve($dE)['ok'], 're-planned from the new configuration it can be approved');

$dE2 = $newDep($fwE2);
T::ok(policy_deployment_approve($dE2)['ok'], 'second deployment approved');
$hashBefore = $target($dE2)['approval_hash'];
// The same configuration uploaded again (a fresh backup before a scheduled start) changes nothing.
$tmp = $TMP . '/same.xml';
file_put_contents($tmp, $home);
store_firewall_backup($fwE2['id'], $tmp, 'same.xml');
T::ok($target($dE2)['status'] === 'approved' && $target($dE2)['approval_hash'] === $hashBefore, 'an identical configuration arriving keeps the approval');
$tmp = $TMP . '/edit.xml';
file_put_contents($tmp, str_replace('<domain>example.net</domain>', '<domain>edited.example.net</domain>', $home));
store_firewall_backup($fwE2['id'], $tmp, 'edit.xml');
$t = $target($dE2);
T::ok($t['status'] === 'stale' && $t['approval_hash'] === null && $t['approved_by'] === null, 'a local edit arriving as an upload voids the approval at once');
T::eq('planned', $val('SELECT status FROM policy_deployments WHERE id = ?', [$dE2]), 'the deployment returns to planned');
$x = policy_deployment_execute($dE2);
T::ok(!$x['ok'], 'and cannot be started');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages: gates, scope, CSRF');
$techScoped = api_fx_user('technician');
scope_set_customers($techScoped['user_id'], [$other]);
$r = api_req('config_ownership.php', $techScoped, ['method' => 'GET', 'get' => ['firewall' => $fw1['id']]]);
T::ok($r['status'] === 404 && !str_contains($r['body'], 'fw1-other'), "a technician scoped to another customer gets 404 for this firewall");
$r = api_req('config_ownership.php', $ro, ['method' => 'GET', 'get' => ['firewall' => $fw1['id']]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Configuration ownership') && !str_contains($r['body'], 'Create draft revert'), 'a read-only user sees the page without actions');
T::ok(!preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']), 'no PHP warnings (ownership page)');
$r = api_req('config_ownership.php', $ro, ['post' => ['firewall_id' => $fw1['id'], 'action' => 'exception', 'path' => 'system', 'owner' => 'x', 'reason' => 'readonly try', 'expires_at' => $exp]]);
T::ok($r['status'] === 403, 'a read-only user cannot record a decision');
$n = (int)$val('SELECT COUNT(*) FROM config_ownership_decisions WHERE firewall_id = ?', [$fw1['id']]);
$r = api_req('config_ownership.php', $tech, ['post' => ['firewall_id' => $fw1['id'], 'action' => 'exception', 'path' => 'system', 'owner' => 'x', 'reason' => 'no csrf here', 'expires_at' => $exp], 'csrf' => 'bad']);
T::ok($r['status'] === 403 && (int)$val('SELECT COUNT(*) FROM config_ownership_decisions WHERE firewall_id = ?', [$fw1['id']]) === $n, 'a bad CSRF token records nothing');
$r = api_req('config_ownership.php', $tech, ['post' => ['firewall_id' => $fw1['id'], 'action' => 'exception', 'path' => 'system/timezone', 'owner' => 'NOC', 'reason' => 'technician exception', 'expires_at' => $exp]]);
T::ok($r['status'] === 200 && (int)$val('SELECT COUNT(*) FROM config_ownership_decisions WHERE firewall_id = ?', [$fw1['id']]) === $n + 1, 'a technician records an exception');
$r = api_req('change_calendar.php', $ro, ['method' => 'GET']);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Change calendar') && !str_contains($r['body'], 'Record a freeze'), 'a read-only user sees the calendar without the freeze form');
T::ok(!preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']), 'no PHP warnings (calendar page)');
$fr = ['action' => 'freeze', 'kind' => 'freeze', 'scope' => 'customer', 'scope_id' => $cust, 'starts_at' => date('Y-m-d\TH:i', time() + 86400),
       'ends_at' => date('Y-m-d\TH:i', time() + 2 * 86400), 'reason' => "page freeze {$T}"];
$r = api_req('change_calendar.php', $tech, ['post' => $fr]);
T::ok($r['status'] === 403 && !$val('SELECT id FROM change_freezes WHERE reason = ?', ["page freeze {$T}"]), 'a technician cannot record a freeze');
$r = api_req('change_calendar.php', $tech, ['post' => ['action' => 'override', 'deployment_id' => $dF, 'reason' => 'technician wants in', 'expires_at' => date('Y-m-d\TH:i', time() + 3600)]]);
T::ok($r['status'] === 403, 'nor an override');
$r = api_req('change_calendar.php', $admin, ['post' => $fr, 'csrf' => 'bad']);
T::ok($r['status'] === 403 && !$val('SELECT id FROM change_freezes WHERE reason = ?', ["page freeze {$T}"]), 'an administrator with a bad CSRF token records nothing');
$r = api_req('change_calendar.php', $admin, ['post' => $fr]);
T::ok($r['status'] === 200 && $val('SELECT id FROM change_freezes WHERE reason = ?', ["page freeze {$T}"]) && str_contains($r['body'], "page freeze {$T}"), 'an administrator records a freeze and sees it');
$r = api_req('change_calendar.php', $techScoped, ['method' => 'GET']);
T::ok($r['status'] === 200 && !str_contains($r['body'], "page freeze {$T}") && !str_contains($r['body'], "year-end freeze {$T}"), "another customer's freezes are not shown to a scoped technician");
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/config_drift.php'), '/config_ownership.php?firewall='), 'the drift page links to ownership');

exit(T::summary());
