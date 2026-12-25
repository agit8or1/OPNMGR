<?php
/**
 * Policy templates: deployment workflow against the disposable database.
 *
 * Agent behaviour is simulated by writing command results and backups the way
 * the agent endpoints would. No firewall is contacted.
 *
 * Proves: preview-only outside lab firewalls; stale base backup is not
 * approvable; ring ordering, one target at a time; read-back + check-in before
 * confirm; failure stops later targets; stale-plan rejection when the
 * fingerprint changes; the per-firewall deployment lock; HA secondary never
 * written; an apply without an outcome marker is never confirmed; failure
 * event emitted; no secrets in plans, commands or audit metadata.
 *
 *   DB_NAME=opnsense_fw_test_policy php tests/policy_deploy_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/policy/policy.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$EVENTS = [];
if (!function_exists('integration_emit')) {
    function integration_emit(string $event, array $ctx): ?string { $GLOBALS['EVENTS'][] = [$event, $ctx]; return null; }
}

$_SESSION = ['user_id' => 1, 'username' => 'policy-deploy-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-policy-deploy-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$TPLS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);

register_shutdown_function(function () use (&$FWS, &$TPLS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks',
                  'policy_firewall_state', 'policy_exceptions'] as $t) {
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
    foreach ($savedSettings as $k => $v) {
        db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]);
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function set_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}

function deploy_mkfw(string $family, string $ring = 'production', array $extra = []): int {
    global $FWS;
    $cols = array_merge([
        'hostname' => 'pd-' . $family . '-' . bin2hex(random_bytes(3)), 'ip_address' => '198.51.100.50',
        'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online', 'update_ring' => $ring,
        'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
        'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8',
        'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'),
        'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
        'last_checkin' => date('Y-m-d H:i:s', time() - 60),
        'agent_version' => $family === 'pfsense' ? '1.0.1' : '1.9.1',
    ], $extra);
    $ph = implode(',', array_fill(0, count($cols), '?'));
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ") VALUES ({$ph})")->execute(array_values($cols));
    $id = (int)db()->lastInsertId();
    $FWS[] = $id;
    return $id;
}

function add_backup(int $fwId, string $xml, int $ageMinutes = 1): int {
    global $TMP;
    $path = sprintf('%s/fw%d-%s.xml', $TMP, $fwId, bin2hex(random_bytes(4)));
    file_put_contents($path, $xml);
    $at = date('Y-m-d H:i:s', time() - $ageMinutes * 60);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path,
                                        checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,?,?)')
        ->execute([$fwId, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $at, $at]);
    return (int)db()->lastInsertId();
}

/** What an agent upload does to a requested backup row. */
function fulfil_backup(int $backupId, string $xml): void {
    global $TMP;
    $path = "{$TMP}/upload-{$backupId}.xml";
    file_put_contents($path, $xml);
    db()->prepare('UPDATE backups SET storage_path = ?, checksum_sha256 = ?, file_size = ?, validated = 1, uploaded_at = NOW() WHERE id = ?')
        ->execute([$path, hash('sha256', $xml), strlen($xml), $backupId]);
}

function complete_cmd(?int $cmdId, string $result, string $status = 'completed'): void {
    db()->prepare('UPDATE firewall_commands SET status = ?, result = ?, completed_at = NOW() WHERE id = ?')->execute([$status, $result, $cmdId]);
}

function deploy_checkin(int $fwId): void {
    db()->prepare('UPDATE firewalls SET last_checkin = DATE_ADD(NOW(), INTERVAL 5 SECOND), status = "online" WHERE id = ?')->execute([$fwId]);
}

function target(int $depId, int $fwId): array {
    $s = db()->prepare('SELECT * FROM policy_deployment_targets WHERE deployment_id = ? AND firewall_id = ?');
    $s->execute([$depId, $fwId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}

function commands(int $fwId, string $action): array {
    $s = db()->prepare('SELECT * FROM firewall_commands WHERE firewall_id = ? AND action = ? ORDER BY id');
    $s->execute([$fwId, $action]);
    return $s->fetchAll(PDO::FETCH_ASSOC);
}

/** Render what the device would end up with after applying a target. */
function artifact_for(int $fwId, int $revisionId): string {
    $fw = platform_firewall($fwId);
    $c = policy_context($fw, $revisionId);
    return policy_plan(policy_base_config($fwId)['xml'], $c['ctx'])['xml'];
}

/** Drive one target through apply -> verify -> confirm successfully. */
function succeed_target(int $depId, int $fwId, int $revisionId): void {
    $t = target($depId, $fwId);
    $art = artifact_for($fwId, $revisionId);
    complete_cmd((int)$t['apply_command_id'], "fetched\nOPNMGR_POLICY_APPLY=ok deadline=123");
    policy_reconcile();
    $t = target($depId, $fwId);
    fulfil_backup((int)$t['verify_backup_id'], $art);
    deploy_checkin($fwId);
    policy_reconcile();
    $t = target($depId, $fwId);
    complete_cmd((int)$t['confirm_command_id'], 'OPNMGR_POLICY_CONFIRM=ok');
    policy_reconcile();
}

set_setting('policy_manager_source_ips', '10.50.0.5');
set_setting('policy_max_backup_age_minutes', '60');
set_setting('policy_apply_lab_firewall_ids', '');

// --- the template ------------------------------------------------------------
$content = ['variables' => [['name' => 'lan_if', 'type' => 'interface'], ['name' => 'dns', 'type' => 'list:ip']],
            'components' => [
                ['key' => 'svc', 'type' => 'alias', 'name' => 'OPNMGR_SVC', 'alias_type' => 'host', 'content' => ['10.20.0.80']],
                ['key' => 'allow_svc', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => ['{{lan_if}}'],
                 'protocol' => 'tcp', 'destination' => 'OPNMGR_SVC', 'destination_port' => '443'],
                ['key' => 'dns', 'type' => 'dns_servers', 'servers' => '{{dns}}'],
            ]];
$tpl = policy_template_create('__policydeploy_' . getmypid(), '', $content);
$TPLS[] = $tpl['id'];
policy_revision_publish($tpl['revision_id']);
$rev = $tpl['revision_id'];
policy_variable_set('global', 0, $tpl['id'], 'lan_if', 'interface', 'lan');
policy_variable_set('global', 0, $tpl['id'], 'dns', 'list:ip', '9.9.9.9');

$homeXml = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$pfXml = file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml");

// ===========================================================================
T::group('Preview only outside lab firewalls; freshness');

$fwP = deploy_mkfw('opnsense');
add_backup($fwP, $homeXml);
$pv = policy_preview_firewall(platform_firewall($fwP), $rev);
T::ok($pv['plan']['change_count'] > 0, 'the preview still shows the semantic changes');
T::ok($pv['preview_only'] && !$pv['approvable'], 'policy.apply is untested: preview only');
T::ok((bool)array_filter($pv['blockers'], fn($b) => str_starts_with($b, 'Preview only:') && str_contains($b, 'lab')),
      'and the UI is told why (not a designated lab device)');
$d = policy_deployment_create($rev, [$fwP]);
T::eq('blocked', target($d['id'], $fwP)['status'], 'the deployment target is blocked');
T::ok(!policy_deployment_approve($d['id'])['ok'], 'nothing can be approved');

$fwOld = deploy_mkfw('opnsense');
add_backup($fwOld, $homeXml, 180);
set_setting('policy_apply_lab_firewall_ids', (string)$fwOld);
$pv = policy_preview_firewall(platform_firewall($fwOld), $rev);
T::ok(!$pv['approvable'] && (bool)array_filter($pv['blockers'], fn($b) => str_contains($b, 'minutes old')),
      'a base backup older than the limit is not approvable');
$req = policy_request_backup($fwOld, 'test fresh backup');
T::ok($req['ok'] && count(commands($fwOld, 'retrieve_config')) === 1, 'a fresh backup can be requested');

// ===========================================================================
T::group('Rings, one target at a time, verify before confirm, failure stops later targets');

$fwC = deploy_mkfw('opnsense', 'canary');
$fwPi = deploy_mkfw('opnsense', 'pilot');
$fwPr = deploy_mkfw('opnsense', 'production');
foreach ([$fwC, $fwPi, $fwPr] as $f) { add_backup($f, $homeXml); }
set_setting('policy_apply_lab_firewall_ids', implode(',', [$fwC, $fwPi, $fwPr]));

$d = policy_deployment_create($rev, [$fwPr, $fwPi, $fwC]);
T::ok($d['ok'], 'deployment created');
T::eq([0, 1, 2], [(int)target($d['id'], $fwC)['order_index'], (int)target($d['id'], $fwPi)['order_index'],
                  (int)target($d['id'], $fwPr)['order_index']], 'ordered canary, pilot, production');
T::ok((int)target($d['id'], $fwC)['approvable'] === 1, 'lab firewall with a fresh backup: approvable');
$_SESSION['username'] = 'approver';
$ap = policy_deployment_approve($d['id']);
T::eq(3, $ap['approved'], 'three plans approved');
$t = target($d['id'], $fwC);
T::ok(strlen((string)$t['approval_hash']) === 64 && $t['approved_fingerprint'] === $t['base_fingerprint'],
      'approval binds the plan hash and base fingerprint');

$ex = policy_deployment_execute($d['id']);
T::ok($ex['ok'], 'execution starts');
T::eq('applying', target($d['id'], $fwC)['status'], 'canary first');
T::eq('approved', target($d['id'], $fwPi)['status'], 'pilot waits');
T::eq(1, count(commands($fwC, 'retrieve_config')), 'a pre-change backup was queued');
$apply = commands($fwC, 'policy_apply');
T::eq(1, count($apply), 'one apply command queued');
T::ok(str_contains($apply[0]['command'], target($d['id'], $fwC)['base_fingerprint'])
      && str_contains($apply[0]['command'], target($d['id'], $fwC)['artifact_sha256']), 'it carries the base and artifact sha256');
T::ok(!str_contains($apply[0]['command'], '<opnsense>'), 'the configuration itself is never in the command');

complete_cmd((int)$apply[0]['id'], 'OPNMGR_POLICY_APPLY=ok deadline=1');
policy_reconcile();
$t = target($d['id'], $fwC);
T::eq('verifying', $t['status'], 'apply ok: verifying, not succeeded');
T::ok($t['verify_backup_id'] > 0, 'a read-back backup was requested');
policy_reconcile();
T::eq('verifying', target($d['id'], $fwC)['status'], 'without the read-back nothing is confirmed');
fulfil_backup((int)$t['verify_backup_id'], artifact_for($fwC, $rev));
policy_reconcile();
T::eq('verifying', target($d['id'], $fwC)['status'], 'read-back alone is not enough: the agent must check in after the apply');
deploy_checkin($fwC);
policy_reconcile();
$t = target($d['id'], $fwC);
T::eq('confirming', $t['status'], 'read-back exact and agent back: confirm queued');
T::eq(1, count(commands($fwC, 'policy_confirm')), 'one confirm command');
complete_cmd((int)$t['confirm_command_id'], 'OPNMGR_POLICY_CONFIRM=ok');
policy_reconcile();
T::eq('succeeded', target($d['id'], $fwC)['status'], 'canary succeeded');
$st = db()->prepare('SELECT * FROM policy_firewall_state WHERE firewall_id = ? AND template_id = ?');
$st->execute([$fwC, $tpl['id']]);
T::eq($rev, (int)($st->fetch(PDO::FETCH_ASSOC)['last_applied_revision_id'] ?? 0), 'last applied revision recorded');
T::eq('applying', target($d['id'], $fwPi)['status'], 'pilot started after canary succeeded');

// 3.134.0: a removal plans the template as empty, and its success leaves no compliance state behind.
$dr = policy_deployment_create($rev, [$fwC], 'remove test', ['mode' => 'remove']);
$drow = db()->query('SELECT mode, impact_reason FROM policy_deployments WHERE id = ' . (int)$dr['id'])->fetch(PDO::FETCH_ASSOC);
T::ok($dr['ok'] && $drow['mode'] === 'remove' && str_contains((string)$drow['impact_reason'], 'Removes everything'), 'a removal deployment is recorded as such');
$rt = target($dr['id'], $fwC);
$rplan = json_decode((string)$rt['plan_json'], true) ?: [];
T::ok(!array_filter($rplan['changes'] ?? [], fn($c) => ($c['op'] ?? '') !== 'delete'), 'its plan only deletes (' . count($rplan['changes'] ?? []) . ' changes)');
$rtFull = policy_target_get((int)$rt['id']);
T::eq('remove', $rtFull['mode'] ?? null, 'the target carries the mode into apply, read-back and the artifact');
policy_target_succeed($rtFull, 'removed (test)');
$st->execute([$fwC, $tpl['id']]);
T::eq(false, $st->fetch(PDO::FETCH_ASSOC), 'a successful removal leaves no compliance state for that template');
db()->prepare('INSERT INTO policy_firewall_state (firewall_id, template_id, desired_revision_id, last_applied_revision_id, last_applied_at, compliance, last_evaluated_at) VALUES (?,?,?,?,NOW(),"compliant",NOW())')
    ->execute([$fwC, $tpl['id'], $rev, $rev]);   // restore for the rest of the suite

// Pilot: the read-back does not contain the change.
$t = target($d['id'], $fwPi);
complete_cmd((int)$t['apply_command_id'], 'OPNMGR_POLICY_APPLY=ok deadline=1');
policy_reconcile();
$t = target($d['id'], $fwPi);
fulfil_backup((int)$t['verify_backup_id'], $homeXml);
deploy_checkin($fwPi);
/** @var list<array{0: string, 1: array<string, mixed>}> $EVENTS the integration_emit stub above appends through $GLOBALS */
$EVENTS = [];
policy_reconcile();
T::eq('rolled_back', target($d['id'], $fwPi)['status'], 'a read-back mismatch is rolled back, not confirmed');
T::eq(0, count(commands($fwPi, 'policy_confirm')), 'no confirm was ever sent');
T::eq(1, count(commands($fwPi, 'policy_rollback')), 'an explicit rollback was queued');
T::eq('held', target($d['id'], $fwPr)['status'], 'the production target is held');
T::eq(0, count(commands($fwPr, 'policy_apply')), 'and never received an apply');
T::eq('stopped', policy_deployment_get($d['id'])['status'], 'the deployment stopped');
T::eq('policy.deployment_failed', $EVENTS[0][0] ?? null, 'the failure event was emitted');
T::ok(($EVENTS[0][1]['firewall_id'] ?? 0) === $fwPi && ($EVENTS[0][1]['template_id'] ?? 0) === $tpl['id']
      && ($EVENTS[0][1]['deployment_id'] ?? 0) === $d['id'], 'with firewall, template and deployment context');
$lk = db()->prepare('SELECT COUNT(*) FROM policy_firewall_locks WHERE firewall_id IN (?,?)');
$lk->execute([$fwC, $fwPi]);
T::eq(0, (int)$lk->fetchColumn(), 'locks released on success and on failure');

// No outcome marker: never confirmed.
$fwM = deploy_mkfw('opnsense');
add_backup($fwM, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwM);
$d = policy_deployment_create($rev, [$fwM]);
policy_deployment_approve($d['id']);
policy_deployment_execute($d['id']);
complete_cmd((int)target($d['id'], $fwM)['apply_command_id'], 'some output but no marker');
policy_reconcile();
T::eq('rolled_back', target($d['id'], $fwM)['status'], 'a "completed" apply without an outcome marker is treated as unverified');
add_backup($fwM, $homeXml, 0);   // 3.148.5: the backup from before a rolled-back apply is no longer a valid base
$d2 = policy_deployment_create($rev, [$fwM]);
policy_deployment_approve($d2['id']);
policy_deployment_execute($d2['id']);
complete_cmd((int)target($d2['id'], $fwM)['apply_command_id'], 'OPNMGR_POLICY_APPLY=refused_fingerprint');
policy_reconcile();
T::ok(target($d2['id'], $fwM)['status'] === 'failed' && str_contains(target($d2['id'], $fwM)['detail'], 'refused_fingerprint'),
      'a device-side fingerprint refusal fails the target with the reason');

// ===========================================================================
T::group('Stale plan: approval invalidated when the configuration changes');

$fwS = deploy_mkfw('opnsense');
add_backup($fwS, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwS);
$d = policy_deployment_create($rev, [$fwS]);
policy_deployment_approve($d['id']);
$doc = policy_dom_load($homeXml);
policy_dom_set(policy_dom_child($doc->documentElement, 'system'), 'hostname', 'changed-on-the-box');
add_backup($fwS, $doc->saveXML());
$r = policy_deployment_execute($d['id']);
$t = target($d['id'], $fwS);
T::eq('stale', $t['status'], 'a new configuration fingerprint invalidates the approval');
T::ok($t['approval_hash'] === null && $t['approved_fingerprint'] === null, 'the stored approval is cleared');
T::eq('planned', policy_deployment_get($d['id'])['status'], 'the deployment returns to planned');
T::eq(0, count(commands($fwS, 'policy_apply')), 'nothing was queued');
T::ok(policy_replan_target((int)$t['id'])['ok'] && target($d['id'], $fwS)['status'] === 'planned', 're-planning makes it approvable again');
T::ok(policy_deployment_approve($d['id'])['ok'], 'and it can be approved against the new fingerprint');
policy_variable_set('global', 0, $tpl['id'], 'dns', 'list:ip', '9.9.9.9,1.0.0.1');
policy_deployment_execute($d['id']);
T::eq('stale', target($d['id'], $fwS)['status'], 'a variable change after approval also invalidates it');
policy_variable_set('global', 0, $tpl['id'], 'dns', 'list:ip', '9.9.9.9');

// ===========================================================================
T::group('Per-firewall deployment lock');

$fwL = deploy_mkfw('opnsense');
add_backup($fwL, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwL);
$dA = policy_deployment_create($rev, [$fwL]);
$dB = policy_deployment_create($rev, [$fwL]);
policy_deployment_approve($dA['id']);
policy_deployment_approve($dB['id']);
policy_deployment_execute($dA['id']);
T::eq('applying', target($dA['id'], $fwL)['status'], 'first deployment applying');
$rb = policy_deployment_execute($dB['id']);
T::ok(!empty($rb['locked']), 'the second deployment cannot take the firewall');
T::eq('approved', target($dB['id'], $fwL)['status'], 'it waits, still approved');
T::eq(1, count(commands($fwL, 'policy_apply')), 'only one apply was queued');
T::ok(!policy_lock_acquire($fwL, 999999), 'the lock refuses another target');
T::ok(policy_lock_acquire($fwL, (int)target($dA['id'], $fwL)['id']), 'and is re-entrant for its holder');
db()->prepare('UPDATE policy_firewall_locks SET expires_at = DATE_SUB(NOW(), INTERVAL 1 MINUTE) WHERE firewall_id = ?')->execute([$fwL]);
T::ok(policy_lock_acquire($fwL, 999999), 'an expired lock is reclaimed');
policy_lock_release($fwL, 999999);

// ===========================================================================
T::group('Artifact endpoint');

$tA = target($dA['id'], $fwL);
$lb = drift_load_backup_xml((int)$tA['base_backup_id']);
$re = policy_plan($lb['xml'], policy_context(platform_firewall($fwL), $rev)['ctx']);
T::eq($tA['artifact_sha256'], $re['artifact_sha256'], 're-rendering the approved base gives the approved artifact bytes');
T::eq($tA['approved_plan_hash'], $re['plan_hash'], 'and the approved plan hash');
$resp = call_endpoint('api/policy_artifact.php', ['post' => ['firewall_id' => $fwL, 'target_id' => $tA['id'],
    'token' => (string)$tA['fetch_token'], 'hardware_id' => 'wrong', 'api_key' => 'wrong']]);
T::ok(in_array($resp['status'], [401, 403], true), 'without agent credentials the artifact is refused (HTTP ' . $resp['status'] . ')');
T::ok(!str_contains($resp['body'], '<opnsense'), 'and no configuration is returned');
$resp = call_endpoint('api/policy_artifact.php', ['method' => 'GET']);
T::eq(405, $resp['status'], 'GET is refused');

// A signed agent fetch, signed exactly as the agent signs (inc/agent_auth.php): HMAC over method, path, timestamp,
// nonce and the body hash, with the API key in its header.
require_once TEST_ROOT . '/inc/crypto.php';
$agKey = opnmgr_random_secret(32);
$agSecret = opnmgr_random_secret(32);
db()->prepare('UPDATE firewalls SET agent_api_key = ?, agent_api_secret = ?, api_key_confirmed = 1, api_key_issued_at = NOW(),
               agent_signing_supported = 1 WHERE id = ?')->execute([opnmgr_encrypt($agKey), opnmgr_encrypt($agSecret), $fwL]);
$hwL = (string)db()->query("SELECT hardware_id FROM firewalls WHERE id = {$fwL}")->fetchColumn();
$artifact = function (array $fields, ?string $secret = null) use ($fwL, $hwL, $agKey, $agSecret) {
    $body = json_encode($fields + ['firewall_id' => $fwL, 'hardware_id' => $hwL]);
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/api/policy_artifact.php', $ts, $nonce, hash('sha256', $body)]), $secret ?? $agSecret);
    return call_endpoint('api/policy_artifact.php', ['body' => $body, 'remote_addr' => '198.51.100.50', 'headers' => [
        'Content-Type' => 'application/json', 'X-OPNMGR-API-Key' => $agKey, 'X-OPNMGR-Timestamp' => $ts,
        'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
};
$tokL = (string)$tA['fetch_token'];
$resp = $artifact(['target_id' => $tA['id'], 'token' => $tokL], str_repeat('0', 64));
T::ok(in_array($resp['status'], [401, 403], true) && !str_contains($resp['body'], '<opnsense'), 'signed with the wrong secret: refused, nothing served');
$resp = $artifact(['target_id' => $tA['id'], 'token' => 'zz']);
T::eq(400, $resp['status'], 'a malformed token: 400');
$resp = $artifact(['target_id' => $tA['id'], 'token' => str_repeat('a', 64)]);
T::eq(403, $resp['status'], 'the wrong token: 403');
T::eq($tokL, (string)target($dA['id'], $fwL)['fetch_token'], 'and the real token is not burnt by it');
$resp = $artifact(['target_id' => $tA['id'], 'token' => $tokL]);
T::ok($resp['status'] === 200 && hash('sha256', $resp['body']) === $tA['artifact_sha256'], 'the agent gets exactly the approved artifact bytes');
$tUsed = target($dA['id'], $fwL);
T::ok($tUsed['token_used_at'] !== null && $tUsed['fetch_token'] === null, 'the token is burnt on use');
$resp = $artifact(['target_id' => $tA['id'], 'token' => $tokL]);
T::ok($resp['status'] === 403 && !str_contains($resp['body'], '<opnsense'), 'replaying the token: refused');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE firewall_id = {$fwL} AND action = 'policy.artifact.fetched'")->fetchColumn(), 'one fetch audited');

// ===========================================================================
T::group('HA: the sync source is written, the partner verified by read-back');

$pfContent = $content;
$tplH = policy_template_create('__policyha_' . getmypid(), '', $pfContent);
$TPLS[] = $tplH['id'];
policy_revision_publish($tplH['revision_id']);
policy_variable_set('global', 0, $tplH['id'], 'lan_if', 'interface', 'lan');
policy_variable_set('global', 0, $tplH['id'], 'dns', 'list:ip', '9.9.9.9');
$revH = $tplH['revision_id'];

$fwA = deploy_mkfw('pfsense', 'production', ['carp_enabled' => 1, 'carp_state' => 'MASTER', 'updates_available' => 0]);
$fwB = deploy_mkfw('pfsense', 'production', ['carp_enabled' => 1, 'carp_state' => 'BACKUP', 'updates_available' => 0,
                                      'ha_peer_firewall_id' => $fwA]);
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$fwB, $fwA]);
add_backup($fwA, $pfXml);   // synchronizetoip set; syncs rules and aliases
$docB = policy_dom_load(file_get_contents("{$FIX}/pfsense-plus-25.07-synthetic.xml"));
$hs = policy_dom_child($docB->documentElement, 'hasync');
policy_dom_remove(policy_dom_child($hs, 'synchronizetoip'));
$bXml = $docB->saveXML();
add_backup($fwB, $bXml);
set_setting('policy_apply_lab_firewall_ids', "{$fwA},{$fwB}");

$solo = policy_deployment_create($revH, [$fwB]);
$tb = target($solo['id'], $fwB);
T::eq('blocked', $tb['status'], 'the secondary alone is not deployable');
T::ok(str_contains((string)$tb['blockers'], 'HA primary'), 'because it receives the sections from its HA primary');

$d = policy_deployment_create($revH, [$fwA, $fwB]);
T::eq('primary', target($d['id'], $fwA)['ha_role'], 'the sync source is the primary');
T::eq('secondary_verify', target($d['id'], $fwB)['ha_role'], 'the partner is verify-only');
policy_deployment_approve($d['id']);
policy_deployment_execute($d['id']);
T::eq(0, count(commands($fwB, 'policy_apply')), 'the secondary is not written while the primary applies');
succeed_target($d['id'], $fwA, $revH);
T::eq('succeeded', target($d['id'], $fwA)['status'], 'primary succeeded');
$tb = target($d['id'], $fwB);
T::eq('verifying', $tb['status'], 'secondary now verifying by read-back');
// What config sync would have delivered: the primary's managed objects in the secondary's config.
$synced = policy_plan($bXml, policy_context(platform_firewall($fwB), $revH)['ctx'])['xml'] ?? null;
fulfil_backup((int)$tb['verify_backup_id'], $synced);
deploy_checkin($fwB);
policy_reconcile();
T::eq('succeeded', target($d['id'], $fwB)['status'], 'secondary verified without ever being written');
T::eq(0, count(commands($fwB, 'policy_apply')) + count(commands($fwB, 'policy_confirm')), 'no apply or confirm ever went to the secondary');
T::eq('completed', policy_deployment_get($d['id'])['status'], 'deployment completed');

// ===========================================================================
T::group('Scheduled deployments (3.112.0)');

$fwS = deploy_mkfw('opnsense');
add_backup($fwS, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwS);
$dS = policy_deployment_create($rev, [$fwS]);
T::ok(!policy_deployment_schedule($dS['id'], date('Y-m-d H:i', time() + 3600))['ok'], 'a deployment that is not approved cannot be scheduled');
policy_deployment_approve($dS['id']);
T::ok(!policy_deployment_schedule($dS['id'], date('Y-m-d H:i', time() - 60))['ok'], 'a time in the past is refused');
T::ok(!policy_deployment_schedule($dS['id'], date('Y-m-d H:i', time() + 31 * 86400))['ok'], 'more than 30 days ahead is refused');
T::ok(!policy_deployment_schedule($dS['id'], 'not a date at all')['ok'], 'text that is not a date is refused');
$at = time() + 3600;
$sc = policy_deployment_schedule($dS['id'], date('Y-m-d H:i', $at));
T::ok($sc['ok'] && $sc['scheduled_for'] === date('Y-m-d H:i:00', $at), 'an approved deployment is scheduled');
$backupsBefore = count(commands($fwS, 'retrieve_config'));
$st = policy_scheduled_step($at - 3000);
T::eq(['backups' => 0, 'started' => 0, 'failed' => 0], $st, 'nothing happens 50 minutes before');
$st = policy_scheduled_step($at - 600);
T::ok($st['backups'] === 1 && count(commands($fwS, 'retrieve_config')) === $backupsBefore + 1, 'ten minutes before: a fresh backup is requested');
T::eq(0, policy_scheduled_step($at - 300)['backups'], 'only once');
T::eq('approved', policy_deployment_get($dS['id'])['status'], 'still waiting before its time');
$st = policy_scheduled_step($at + 30);
T::ok($st['started'] === 1 && policy_deployment_get($dS['id'])['status'] === 'running' && policy_deployment_get($dS['id'])['scheduled_for'] === null,
      'at its time it starts through the normal apply path, and the schedule is cleared');
T::eq('applying', target($dS['id'], $fwS)['status'], 'the target is being applied');
// A scheduled start whose firewall is no longer allowed is refused, recorded and not retried.
$fwR = deploy_mkfw('opnsense');
add_backup($fwR, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwR);
$dR = policy_deployment_create($rev, [$fwR]);
policy_deployment_approve($dR['id']);
policy_deployment_schedule($dR['id'], date('Y-m-d H:i', time() + 120));
db()->prepare("UPDATE firewalls SET agent_version = '1.9.0' WHERE id = ?")->execute([$fwR]);
db()->prepare('UPDATE policy_deployments SET scheduled_for = NOW() - INTERVAL 1 MINUTE WHERE id = ?')->execute([$dR['id']]);
$st = policy_scheduled_step();
$depR = policy_deployment_get($dR['id']);
T::ok($depR['scheduled_for'] === null && (str_contains((string)$depR['detail'], 'Scheduled start refused') || $st['failed'] === 1 || target($dR['id'], $fwR)['status'] === 'failed'),
      'a scheduled start the gates refuse is recorded, and the schedule is cleared rather than retried');
T::eq(0, policy_scheduled_step()['started'], 'and it is not started later');
set_setting('policy_apply_lab_firewall_ids', '');
$aud = db()->query("SELECT COUNT(*) FROM audit_log WHERE action IN ('policy.deployment.schedule', 'policy.deployment.scheduled_start')")->fetchColumn();
T::ok((int)$aud >= 3, 'scheduling and scheduled starts are audited');

T::group('Agent must keep the recovery timer alive (3.108.0)');

// The first live apply (2026-12-14) ran on agent 1.9.0, whose timeout(1) reaped and killed the 15-minute recovery
// timer at 300 s. Such agents may preview but never apply.
T::eq(false, policy_agent_apply_ready(['platform_family' => 'opnsense', 'agent_version' => '1.9.0'])['ok'], 'OPNsense agent 1.9.0 may not apply');
T::eq(true, policy_agent_apply_ready(['platform_family' => 'opnsense', 'agent_version' => '1.9.1'])['ok'], 'OPNsense agent 1.9.1 may apply');
T::eq(false, policy_agent_apply_ready(['platform_family' => 'pfsense', 'agent_version' => '1.0.0'])['ok'], 'pfSense agent 1.0.0 may not apply');
T::eq(true, policy_agent_apply_ready(['platform_family' => 'pfsense', 'agent_version' => '1.0.1'])['ok'], 'pfSense agent 1.0.1 may apply');
T::eq(false, policy_agent_apply_ready(['platform_family' => 'opnsense', 'agent_version' => ''])['ok'], 'an unknown agent version may not apply');
$fwAg = deploy_mkfw('opnsense');
db()->prepare("UPDATE firewalls SET agent_version = '1.9.0' WHERE id = ?")->execute([$fwAg]);
add_backup($fwAg, $homeXml);
set_setting('policy_apply_lab_firewall_ids', (string)$fwAg);
$pv = policy_preview_firewall(platform_firewall($fwAg), $rev);
T::ok($pv['preview_only'] && (bool)array_filter($pv['blockers'], fn($b) => str_contains($b, 'recovery timer') && str_contains($b, '1.9.1')),
      'an allowed lab firewall on agent 1.9.0 is preview only, and the plan says why');
$d = policy_deployment_create($rev, [$fwAg]);
T::eq('blocked', target($d['id'], $fwAg)['status'], 'its deployment target is blocked');
// A target approved before the agent was downgraded (or before this check existed) is refused at dispatch too.
$tid = (int)target($d['id'], $fwAg)['id'];
db()->prepare('UPDATE policy_deployment_targets SET status = "approved" WHERE id = ?')->execute([$tid]);
$st = policy_target_start($tid);
T::ok(!$st['ok'] && str_contains((string)$st['error'], 'recovery timer'), 'dispatch refuses an approved target whose agent is too old');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ' . (int)$fwAg . ' AND action <> "retrieve_config"')->fetchColumn(), 'and queues nothing for that firewall');
set_setting('policy_apply_lab_firewall_ids', '');
$agentSrc = file_get_contents(TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh');
$pfSrc = file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_agent.sh');
T::ok(str_contains($agentSrc, 'timeout --foreground 300 sh -c "$cmd_data"') && !preg_match('/timeout 300 sh -c/', $agentSrc), 'the OPNsense agent runs commands with timeout --foreground');
T::ok(str_contains($pfSrc, 'timeout --foreground 300 sh -c "$cmd"') && !preg_match('/timeout 300 sh -c/', $pfSrc), 'the pfSense agent runs commands with timeout --foreground');

T::group('Secrets never reach plans, commands or audit metadata');

$ids = implode(',', array_map('intval', $FWS));
$blob = implode("\n", array_merge(
    db()->query("SELECT plan_json FROM policy_deployment_targets WHERE firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN),
    db()->query("SELECT command FROM firewall_commands WHERE firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN),
    db()->query("SELECT CONCAT_WS(' ', message, metadata) FROM audit_log WHERE firewall_id IN ({$ids}) OR action LIKE 'policy.%'")->fetchAll(PDO::FETCH_COLUMN)
));
T::ok(strlen($blob) > 1000, 'there is plenty to inspect');
T::ok(!str_contains($blob, 'FIXTURE-'), 'no fixture secret (PSK, WireGuard key, HA/CARP password) appears');
T::ok(!preg_match('/\$2[aby]\$\d\d\$/', $blob), 'no password hash appears');
T::ok(!str_contains($blob, '<hasync>') && !str_contains($blob, '<pfsense>'), 'no configuration XML appears');

// ===========================================================================
T::group('View plan and Push plan (3.136.0)');
// "Request fresh backup" + "Re-plan" + "Approve" + "Apply" were four buttons. Now: a plan asks for the fresh backup it
// needs itself and refreshes when it arrives; "Push plan" approves and applies.
$fwV = deploy_mkfw('opnsense');
add_backup($fwV, $homeXml, 180);
set_setting('policy_apply_lab_firewall_ids', (string)$fwV);
$dv = policy_deployment_create($rev, [$fwV]);
$tv = target($dv['id'], $fwV);
T::eq('blocked', $tv['status'], 'a plan built from an old backup is blocked');
T::eq(1, policy_deployment_request_fresh_backups($dv['id']), 'View plan asks for a fresh backup itself');
T::eq(1, count(commands($fwV, 'retrieve_config')), 'one backup command is queued');
T::eq('waiting', policy_target_fresh_backup(policy_target_get((int)$tv['id'])), 'asking again while it has not arrived only waits');
// 3.136.1: the progress indicator follows the backup.
$pgr = policy_fresh_backup_progress($fwV);
T::ok($pgr !== null && $pgr['step'] === 1 && $pgr['next_checkin'] !== null, 'progress: step 1, requested, with the next expected check-in');
T::ok(str_contains(policy_fresh_backup_progress_html($pgr, 'fw-v'), 'Picked up by fw-v') && str_contains(policy_fresh_backup_progress_html($pgr, 'fw-v'), 'aria-valuenow="1"'),
      'the indicator shows the steps and where it is');
db()->prepare("UPDATE firewall_commands SET status = 'sent', sent_at = NOW() WHERE firewall_id = ? AND action = 'retrieve_config'")->execute([$fwV]);
T::eq(2, policy_fresh_backup_progress($fwV)['step'], 'progress: step 2 once the firewall has picked it up');
T::eq(1, count(commands($fwV, 'retrieve_config')), 'and does not queue a second backup');
T::ok(!policy_target_refresh_from_newer_backup(policy_target_get((int)$tv['id'])), 'nothing to refresh before the backup arrives');
$bid = (int)db()->query("SELECT id FROM backups WHERE firewall_id = {$fwV} AND storage_path IS NULL ORDER BY id DESC LIMIT 1")->fetchColumn();
fulfil_backup($bid, $homeXml);
T::eq(3, policy_fresh_backup_progress($fwV)['step'], 'progress: step 3 when the backup has arrived');
T::ok(policy_target_refresh_from_newer_backup(policy_target_get((int)$tv['id'])), 'when the backup arrives the plan refreshes itself');
$tv = target($dv['id'], $fwV);
T::ok($tv['status'] === 'planned' && (int)$tv['approvable'] === 1 && (int)$tv['base_backup_id'] === $bid, 'and is ready to push, built from the new backup');
T::eq('fresh', policy_target_fresh_backup(policy_target_get((int)$tv['id'])), 'no further backup is needed');
$_SESSION['username'] = 'pusher';
$pp = policy_deployment_push($dv['id']);
$tv = target($dv['id'], $fwV);
T::ok($pp['ok'] && $tv['approved_by'] === 'pusher' && $tv['status'] === 'applying', 'Push plan approves and applies in one step (' . ($pp['error'] ?? '') . ')');
T::ok(strlen((string)$tv['approval_hash']) === 64 && $tv['pre_backup_id'] !== null, 'the approval is still bound to the exact plan, and a backup is taken first');
// 3.136.1: push progress and verification.
$ph = policy_push_progress_html(policy_target_get((int)$tv['id']));
T::ok($ph !== null && str_contains($ph, 'Backup taken') && str_contains($ph, 'Verified: configuration matches the plan') && str_contains($ph, 'rolls back to its previous configuration'),
      'push progress: the steps, the verification and the automatic rollback deadline');
$fake = ['status' => 'succeeded', 'approved_at' => date('Y-m-d H:i:s'), 'pre_backup_id' => 1, 'applied_at' => date('Y-m-d H:i:s'), 'finished_at' => date('Y-m-d H:i:s'), 'detail' => '', 'recovery_deadline' => null, 'apply_command_id' => null];
T::ok(str_contains((string)policy_push_progress_html($fake), 'Pushed and verified') && str_contains((string)policy_push_progress_html($fake), 'aria-valuenow="5"'), 'a finished push says pushed and verified');
T::ok(str_contains((string)policy_push_progress_html(['status' => 'rolled_back', 'detail' => 'Read-back did not match'] + $fake), 'rolled back'), 'a rolled-back push says so, with the reason');
T::eq(null, policy_push_progress_html(['status' => 'planned'] + $fake), 'nothing is shown before a push');
$dn = policy_deployment_create($rev, [deploy_mkfw('opnsense')]);
T::ok(!policy_deployment_push($dn['id'])['ok'], 'a plan that is not approvable cannot be pushed');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')->execute(['__pd_admin_' . bin2hex(random_bytes(3))]);
$pdUid = (int)db()->lastInsertId();
$pg = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => ['user_id' => $pdUid, 'username' => 'pd-admin', 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true,
                                                                           'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('p', 64)],
                                          'get' => ['id' => $dn['id']]]);
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$pdUid]);
T::ok(str_contains($pg['body'], 'Refresh plan') && !str_contains($pg['body'], '>Re-plan<') && !str_contains($pg['body'], 'Request fresh backup')
      && !str_contains($pg['body'], 'Approve 1 plan'), 'the page offers Refresh plan, not Request fresh backup / Re-plan / Approve (' . $pg['status'] . ' ' . substr(strip_tags($pg['body']), 0, 200) . ')');

// ===========================================================================
T::group('Push when ready: one-click profile push (3.143.0)');
// "Push profile" on the firewall page: nobody waits on the plan page for the fresh backup. The reconciler pushes as the
// administrator who asked, through policy_deployment_push(), and never pushes a plan with a real blocker.
$twoPersonWas = db()->query("SELECT value FROM settings WHERE name = 'policy_two_person'")->fetchColumn();
set_setting('policy_two_person', 'off');
$mkUser = function (string $role): array {
    $name = '__pwr_' . $role . '_' . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute([$name, $role]);
    return ['id' => (int)db()->lastInsertId(), 'username' => $name, 'role' => $role];
};
$pwrUsers = [];
$asUser = function (array $u) use (&$pwrUsers) { $pwrUsers[] = $u['id']; $_SESSION = ['user_id' => $u['id'], 'username' => $u['username'], 'role' => $u['role']]; $GLOBALS['OPNMGR_SCOPE_CACHE'] = []; };
$depRow = fn(int $id) => db()->query('SELECT status, push_when_ready_user_id, push_when_ready_at, push_when_ready_result FROM policy_deployments WHERE id = ' . $id)->fetch(PDO::FETCH_ASSOC);
$adm = $mkUser('admin');

$fwW = deploy_mkfw('pfsense');
add_backup($fwW, $pfXml, 180);
set_setting('policy_apply_lab_firewall_ids', (string)$fwW);
$asUser($adm);
$dw = policy_deployment_create($rev, [$fwW]);
T::eq('blocked', target($dw['id'], $fwW)['status'], 'the plan starts blocked on an old backup');
$rq = policy_push_when_ready_request($dw['id']);
T::ok($rq['ok'] && ($rq['pushed'] ?? null) === false && str_contains($rq['msg'] ?? '', 'as soon as'), 'requesting it accepts and says it waits for the backup (' . ($rq['error'] ?? '') . ')');
T::ok((int)$depRow($dw['id'])['push_when_ready_user_id'] === $adm['id'] && count(commands($fwW, 'retrieve_config')) === 1, 'it records who asked and asks the firewall for a fresh backup');
$st = policy_push_when_ready_step();
T::ok($st['waiting'] >= 1 && $depRow($dw['id'])['status'] === 'planned', 'before the backup arrives it waits: nothing pushed');
T::eq(1, count(commands($fwW, 'retrieve_config')), 'and does not ask again');
$bid = (int)db()->query("SELECT id FROM backups WHERE firewall_id = {$fwW} AND storage_path IS NULL ORDER BY id DESC LIMIT 1")->fetchColumn();
fulfil_backup($bid, $pfXml);
unset($_SESSION);                       // the reconciler runs without a session
$st = policy_push_when_ready_step();
$tw = target($dw['id'], $fwW);
$rw = $depRow($dw['id']);
T::ok($st['pushed'] === 1 && $tw['status'] === 'applying' && $tw['approved_by'] === $adm['username'] && (int)$tw['base_backup_id'] === $bid,
      'when it arrives the plan is rebuilt from it and pushed, approved as the administrator who asked (' . $tw['status'] . ', ' . $tw['approved_by'] . ')');
T::ok($rw['push_when_ready_user_id'] === null && str_starts_with((string)$rw['push_when_ready_result'], 'Pushed when ready for ' . $adm['username']), 'the request is cleared and the outcome kept');
T::ok(!isset($_SESSION), 'no session is left behind by the reconciler');
T::ok(strlen((string)$tw['approval_hash']) === 64 && $tw['pre_backup_id'] !== null, 'the same approval binding and backup-first as Push plan');
succeed_target($dw['id'], $fwW, $rev);

// 3.148.5: a recent backup taken before an apply that was then rolled back no longer describes the device. Push profile
// planned the lab VM from such a read-back and the device refused it (refused_fingerprint, deployment 27).
$asUser($adm);
$fwR = deploy_mkfw('pfsense');
add_backup($fwR, $pfXml, 2);
T::ok(policy_base_config($fwR)['fresh'], 'a two-minute-old backup is fresh');
$dr = policy_deployment_create($rev, [$fwR]);
db()->prepare("UPDATE policy_deployment_targets SET status = 'rolled_back', applied_at = NOW() - INTERVAL 1 MINUTE, finished_at = NOW() WHERE deployment_id = ?")
    ->execute([$dr['id']]);
$bc = policy_base_config($fwR);
T::ok($bc['ok'] && !$bc['fresh'] && $bc['undone_since'], 'after a push to it is rolled back, the same backup is no longer fresh');
$drWhy = policy_deployment_create($rev, [$fwR]);
T::ok(str_contains((string)target($drWhy['id'], $fwR)['blockers'], 'before a push to this firewall was rolled back'), 'and the plan says why');
db()->prepare("UPDATE policy_deployments SET status = 'cancelled' WHERE id = ?")->execute([$drWhy['id']]);
$dr2 = policy_deployment_create($rev, [$fwR]);
$rr = policy_push_when_ready_request($dr2['id']);
T::ok(($rr['pushed'] ?? null) === false && count(commands($fwR, 'retrieve_config')) === 1 && commands($fwR, 'policy_apply') === [],
      'so Push profile asks for a fresh backup and waits instead of pushing a plan built on it');
add_backup($fwR, $pfXml, 0);
T::ok(policy_base_config($fwR)['fresh'], 'a backup taken after the rollback is fresh again');

// A real blocker is never pushed: a firewall that is not allowed changes (preview only), with a fresh backup.
$asUser($adm);
$fwB = deploy_mkfw('pfsense');
add_backup($fwB, $pfXml, 1);
$db_ = policy_deployment_create($rev, [$fwB]);
$rb = policy_push_when_ready_request($db_['id']);
$rbRow = $depRow($db_['id']);
T::ok(!$rb['ok'] && str_contains($rb['error'], 'Not pushed:') && $rbRow['status'] === 'planned' && $rbRow['push_when_ready_user_id'] === null && commands($fwB, 'policy_apply') === [],
      'a plan with a blocker is not pushed; the reason is returned and kept (' . $rb['error'] . ')');

// It gives up after 30 minutes without a backup.
$fwE = deploy_mkfw('pfsense');
add_backup($fwE, $pfXml, 180);
set_setting('policy_apply_lab_firewall_ids', $fwW . ',' . $fwE);
$de = policy_deployment_create($rev, [$fwE]);
policy_push_when_ready_request($de['id']);
db()->prepare('UPDATE policy_deployments SET push_when_ready_at = NOW() - INTERVAL 31 MINUTE WHERE id = ?')->execute([$de['id']]);
$st = policy_push_when_ready_step($de['id']);
T::ok($st['stopped'] === 1 && str_contains((string)$depRow($de['id'])['push_when_ready_result'], 'within 30 minutes'), 'it gives up after 30 minutes without a fresh backup, and says so');

// Withdrawn, and an administrator who lost the right to push.
policy_push_when_ready_request($de['id']);
T::ok(policy_push_when_ready_cancel($de['id'])['ok'] && $depRow($de['id'])['push_when_ready_user_id'] === null && str_contains((string)$depRow($de['id'])['push_when_ready_result'], 'withdrawn'),
      'Withdraw clears it; the plan stays');
T::ok(!policy_push_when_ready_cancel($de['id'])['ok'], 'withdrawing twice: nothing is waiting');
policy_push_when_ready_request($de['id']);
db()->prepare('UPDATE users SET role = "technician" WHERE id = ?')->execute([$adm['id']]);
$bid = (int)db()->query("SELECT id FROM backups WHERE firewall_id = {$fwE} AND storage_path IS NULL ORDER BY id DESC LIMIT 1")->fetchColumn();
if ($bid) { fulfil_backup($bid, $pfXml); } else { add_backup($fwE, $pfXml, 1); }
unset($_SESSION);
$st = policy_push_when_ready_step($de['id']);
T::ok($st['stopped'] === 1 && $depRow($de['id'])['status'] === 'planned' && str_contains((string)$depRow($de['id'])['push_when_ready_result'], 'may no longer'),
      'an administrator who may no longer approve and push: stopped, nothing pushed');
db()->prepare('UPDATE users SET role = "admin" WHERE id = ?')->execute([$adm['id']]);

// Two-person approval: the planner cannot push their own plan automatically.
$asUser($adm);
set_setting('policy_two_person', 'all');
$fwT = deploy_mkfw('pfsense');
add_backup($fwT, $pfXml, 1);
set_setting('policy_apply_lab_firewall_ids', $fwW . ',' . $fwE . ',' . $fwT);
$dt = policy_deployment_create($rev, [$fwT]);
$rt = policy_push_when_ready_request($dt['id']);
T::ok(!$rt['ok'] && str_contains($rt['error'], 'Two-person') && $depRow($dt['id'])['push_when_ready_user_id'] === null, 'two-person approval: refused for the planner, nothing recorded');
set_setting('policy_two_person', $twoPersonWas === false ? 'off' : (string)$twoPersonWas);

// Only a planned deployment, and a deployment that moved on stops the request.
T::ok(!policy_push_when_ready_request($dw['id'])['ok'], 'a deployment that is no longer planned cannot be requested');
$rn = policy_push_when_ready_request($dt['id']);
T::ok($rn['ok'] && ($rn['pushed'] ?? false) === true && target($dt['id'], $fwT)['status'] === 'applying', 'with a fresh backup and no blocker, Push profile pushes at once');
succeed_target($dt['id'], $fwT, $rev);
policy_deployment_cancel($de['id']);
db()->prepare('UPDATE policy_deployments SET push_when_ready_user_id = ?, push_when_ready_at = NOW() WHERE id = ?')->execute([$adm['id'], $de['id']]);
T::ok(policy_push_when_ready_step($de['id'])['stopped'] === 1 && str_contains((string)$depRow($de['id'])['push_when_ready_result'], 'already cancelled'), 'a cancelled deployment stops the request');

// The firewall page: progress callout, pulse, Withdraw; the plan page and the reconciler are wired.
require_once TEST_ROOT . '/inc/firewall_overview.php';
$_SESSION = ['user_id' => $adm['id'], 'username' => $adm['username'], 'role' => 'admin'];
$cw = fd_push_status_html(['id' => 7, 'deployment_status' => 'planned', 'status' => 'blocked', 'mode' => 'apply', 'push_when_ready_user_id' => 1, 'push_when_ready_at' => date('Y-m-d H:i:s'), 'push_when_ready_result' => null]);
T::ok(str_contains($cw, 'status-pulse') && str_contains($cw, 'data-fd-autorefresh') && str_contains($cw, 'push_when_ready_cancel') && str_contains($cw, 'Waiting for a fresh backup'),
      'firewall page: waiting shows a pulsing badge, refreshes itself and can be withdrawn');
$cr = fd_push_status_html(['id' => 7, 'deployment_status' => 'running', 'status' => 'applying', 'mode' => 'apply', 'push_when_ready_user_id' => null, 'push_when_ready_at' => null, 'push_when_ready_result' => null]);
T::ok(str_contains($cr, 'applying the change') && str_contains($cr, 'data-fd-autorefresh'), 'firewall page: a running push shows its step');
$cn = fd_push_status_html(['id' => 7, 'deployment_status' => 'planned', 'status' => 'blocked', 'mode' => 'apply', 'push_when_ready_user_id' => null, 'push_when_ready_at' => null, 'push_when_ready_result' => 'Not pushed: fw <b>x</b>: Preview only.']);
T::ok(str_contains($cn, 'Not pushed: fw &lt;b&gt;x&lt;/b&gt;') && !str_contains($cn, 'data-fd-autorefresh'), 'firewall page: why it was not pushed, escaped');
$cb = fd_push_status_html(['id' => 7, 'deployment_status' => 'stopped', 'status' => 'rolled_back', 'mode' => 'apply', 'push_when_ready_user_id' => null, 'push_when_ready_at' => null, 'push_when_ready_result' => null]);
T::ok(str_contains($cb, 'rolled back'), 'firewall page: a rolled-back push says so');
T::eq('', fd_push_status_html(['id' => 7, 'deployment_status' => 'completed', 'status' => 'succeeded', 'mode' => 'apply', 'push_when_ready_user_id' => null, 'push_when_ready_at' => null, 'push_when_ready_result' => 'Pushed when ready for a at 10:00.']),
      'firewall page: nothing extra once pushed (the compliance badge shows it)');
T::eq(' status-pulse', security_compliance_pulse('pending'), 'a profile not applied yet pulses');
T::eq('', security_compliance_pulse('compliant'), 'a matching profile does not');
$ov = (string)file_get_contents(TEST_ROOT . '/inc/firewall_overview.php');
T::ok(str_contains($ov, 'name="then" value="push"') && str_contains($ov, 'data-confirm="Push this profile'), 'the Security card offers Push profile, with a confirmation');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/cron/policy_reconcile.php'), 'policy_push_when_ready_step()'), 'the reconciler advances push-when-ready requests');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/security_profiles.php'), 'policy_push_when_ready_request('), 'Push profile requests it from the profile deploy action');
foreach (array_unique($pwrUsers) as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]); }
$_SESSION = ['user_id' => 1, 'username' => 'policy-deploy-test', 'role' => 'admin'];

// ===========================================================================
T::group('Push from anywhere: one revision to one firewall (3.144.0)');
$adm2 = $mkUser('admin');
$asUser($adm2);
$fwR = deploy_mkfw('pfsense');
add_backup($fwR, $pfXml, 180);
set_setting('policy_apply_lab_firewall_ids', $fwW . ',' . $fwE . ',' . $fwT . ',' . $fwR);
$r1 = policy_push_revision_to_firewall($rev, $fwR, 'from a test');
T::ok($r1['ok'] && $r1['deployment_id'] > 0 && ($r1['pushed'] ?? null) === false, 'a push is planned and waits for the fresh backup (' . ($r1['error'] ?? '') . ')');
$r2 = policy_push_revision_to_firewall($rev, $fwR, 'again');
T::ok($r2['ok'] && $r2['deployment_id'] === $r1['deployment_id'] && str_contains($r2['msg'] ?? '', 'Already being pushed'), 'pressing Push again reports the push on its way, nothing new is planned');
policy_push_when_ready_cancel($r1['deployment_id']);
$r3 = policy_push_revision_to_firewall($rev, $fwR, 'after withdraw');
T::eq($r1['deployment_id'], $r3['deployment_id'], 'a planned single-firewall deployment of the same revision is reused');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM policy_deployment_targets WHERE firewall_id = {$fwR}")->fetchColumn(), 'so plans do not pile up');
$draft = policy_template_create('__pwr_draft_' . getmypid(), '', $content);
$TPLS[] = $draft['id'];
T::ok(!policy_push_revision_to_firewall((int)$draft['revision_id'], $fwR)['ok'], 'a draft revision cannot be pushed');
// Opening a stopped deployment no longer re-plans it (3.144.0).
policy_push_when_ready_cancel($r1['deployment_id']);
db()->prepare("UPDATE policy_deployments SET status = 'stopped' WHERE id = ?")->execute([$r1['deployment_id']]);
$bidR = (int)db()->query("SELECT id FROM backups WHERE firewall_id = {$fwR} AND storage_path IS NULL ORDER BY id DESC LIMIT 1")->fetchColumn();
fulfil_backup($bidR, $pfXml);
$tR = target($r1['deployment_id'], $fwR);
T::ok(!policy_target_refresh_from_newer_backup(policy_target_get((int)$tR['id'])) && target($r1['deployment_id'], $fwR)['base_backup_id'] === $tR['base_backup_id'],
      'a stopped deployment is not re-planned when its page is opened');
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$adm2['id']]);
$_SESSION = ['user_id' => 1, 'username' => 'policy-deploy-test', 'role' => 'admin'];

exit(T::summary());

