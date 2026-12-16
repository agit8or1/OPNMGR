<?php
/**
 * Configuration restore, server side, end to end: api/restore_backup.php (dry run and start) as a signed-in
 * administrator, inc/config_restore.php's validation (every refusal: missing backup, offline firewall, file gone,
 * checksum mismatch, unreadable or wrong-product XML, platform without restore), the start (hostname confirmation,
 * the pre-restore snapshot and the restore both queued through the command queue, the job dispatched) and
 * restore_reconcile() moving jobs on evidence only: command outcome, then the agent checking in after dispatch, or
 * the verification window running out.
 *
 * config_restore_test.php runs the generated shell script; this suite is the manager half. No firewall is involved:
 * the queued commands are only read back. Times are set minutes away from the verification window, never at it.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/config_restore_flow_test.php
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/config_restore.php';

$crf_dir = api_fx_tmpdir('restore');
$crf_xml = "<?xml version=\"1.0\"?>\n<opnsense>\n  <version>26.1</version>\n  <system><hostname>fw</hostname></system>\n</opnsense>\n";

/** A backup row for $fwId whose file holds $xml; extra backup columns in $cols. */
function crf_backup(int $fwId, string $xml, array $cols = []): int
{
    global $crf_dir;
    $path = $crf_dir . '/backup-' . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    $cols += ['firewall_id' => $fwId, 'backup_file' => basename($path), 'description' => 'crf test', 'backup_type' => 'manual',
              'file_size' => strlen($xml), 'storage_path' => $path, 'checksum_sha256' => hash('sha256', $xml)];
    $names = implode(', ', array_map(fn($c) => "`{$c}`", array_keys($cols)));
    db()->prepare("INSERT INTO backups ({$names}) VALUES (" . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    return (int)db()->lastInsertId();
}

function crf_restore_row(int $id): array
{
    return db()->query("SELECT * FROM config_restores WHERE id = {$id}")->fetch(PDO::FETCH_ASSOC) ?: [];
}

$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$fw = api_fx_firewall('restore');
api_fx_on_cleanup('DELETE FROM config_restores WHERE firewall_id = ?', [$fw['id']]);
$fw2 = api_fx_firewall('restore2');
api_fx_on_cleanup('DELETE FROM config_restores WHERE firewall_id = ?', [$fw2['id']]);
api_fx_setting('server_url', 'https://opnmgr.example.com');
// Restore is untested on a live OPNsense, so the manager only allows it on a designated lab device: designate ours.
api_fx_setting('policy_apply_lab_firewall_ids', $fw['id'] . ',' . $fw2['id']);

// ---------------------------------------------------------------------------------------------------------------
T::group('Endpoint gate');
$good = crf_backup($fw['id'], $crf_xml);
$r = api_req('api/restore_backup.php', $tech, ['json' => ['backup_id' => $good, 'validate_only' => 1]]);
T::eq(403, $r['status'], 'a technician cannot restore');
$r = api_req('api/restore_backup.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET refused');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $good], 'csrf' => 'wrong']);
T::eq(403, $r['status'], 'a wrong CSRF token is refused');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => 0]]);
T::eq(400, $r['status'], 'a missing backup id is refused');

T::group('Validation (dry run)');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $good, 'validate_only' => 1]]);
T::ok(($r['json']['success'] ?? null) === true, 'a good backup of an online OPNsense firewall validates (' . substr($r['body'], 0, 160) . ')');
T::eq($fw['hostname'], $r['json']['confirm_with'] ?? null, 'the hostname to type is returned');

$cases = [];
$cases['Backup not found'] = 99999999;
$off = api_fx_firewall('offline', null, ['status' => 'offline']);
$cases['The target firewall is not online'] = crf_backup($off['id'], $crf_xml);
$gone = crf_backup($fw['id'], $crf_xml);
unlink((string)db()->query("SELECT storage_path FROM backups WHERE id = {$gone}")->fetchColumn());
db()->prepare('UPDATE backups SET backup_file = ? WHERE id = ?')->execute(['crf-missing-' . bin2hex(random_bytes(4)) . '.xml', $gone]);
$cases['The backup file is missing on disk'] = $gone;
$cases['The backup file no longer matches its recorded checksum'] = crf_backup($fw['id'], $crf_xml, ['checksum_sha256' => str_repeat('0', 64)]);
$cases['The backup file could not be read'] = crf_backup($fw['id'], '', ['checksum_sha256' => null]);
foreach ($cases as $msg => $id) {
    $r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $id, 'validate_only' => 1]]);
    T::ok(($r['json']['success'] ?? null) === false && ($r['json']['message'] ?? '') === $msg, "refused: {$msg}");
}
$pf = crf_backup($fw['id'], "<?xml version=\"1.0\"?>\n<pfsense><version>23.3</version></pfsense>\n");
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $pf, 'validate_only' => 1]]);
T::ok(str_starts_with((string)($r['json']['message'] ?? ''), 'The backup is not a usable OPNsense configuration'), 'a pfSense configuration is refused for an OPNsense firewall');
$unknown = api_fx_firewall('unknownplat', null, ['platform_family' => 'unknown']);
$r = restore_validate(crf_backup($unknown['id'], $crf_xml));
T::ok(!$r['ok'] && str_starts_with($r['error'], 'Restore is not available for this firewall'), 'an unverified platform cannot be restored');
$notLab = api_fx_firewall('notlab');
$r = restore_validate(crf_backup($notLab['id'], $crf_xml));
T::ok(!$r['ok'] && str_contains($r['error'], 'not a designated lab device'), 'restore is untested on OPNsense: refused unless the firewall is a lab device');

T::group('Start');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $good, 'confirm' => 'not-the-hostname']]);
T::eq(400, $r['status'], 'a wrong confirmation is refused');
T::eq('Type the firewall hostname exactly to confirm the restore', $r['json']['message'] ?? null, 'and says what to type');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM config_restores WHERE firewall_id = {$fw['id']}")->fetchColumn(), 'nothing was recorded');

api_fx_setting('restore_require_pre_backup', '1');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $good, 'confirm' => " {$fw['hostname']} ", 'reason' => 'rollback bad change']]);
T::eq(200, $r['status'], 'restore started (' . substr($r['body'], 0, 160) . ')');
$rid = (int)($r['json']['restore_id'] ?? 0);
$job = crf_restore_row($rid);
T::eq('dispatched', $job['status'] ?? null, 'the job is dispatched');
T::eq('rollback bad change', $job['reason'] ?? null, 'reason recorded');
T::eq($admin['username'], $job['requested_by_username'] ?? null, 'requester recorded');
T::eq(64, strlen((string)($job['fetch_token'] ?? '')), 'a single-use fetch token was issued');
$pre = (int)($job['pre_restore_backup_id'] ?? 0);
T::ok($pre > 0 && (string)db()->query("SELECT description FROM backups WHERE id = {$pre}")->fetchColumn() === 'Automatic pre-restore snapshot',
    'a pre-restore snapshot backup row was created first');
$cmds = db()->query("SELECT id, action, risk_level, command FROM firewall_commands WHERE firewall_id = {$fw['id']} ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
T::eq(['retrieve_config', 'restore_config'], array_column($cmds, 'action'), 'snapshot then restore queued, in that order');
T::eq('CRITICAL', $cmds[1]['risk_level'] ?? null, 'the restore is queued as critical');
T::eq((int)($job['command_id'] ?? 0), (int)($cmds[1]['id'] ?? -1), 'the job points at the restore command');
T::ok(str_contains((string)($cmds[1]['command'] ?? ''), 'https://opnmgr.example.com/api/download_restore_config.php')
    && str_contains((string)($cmds[1]['command'] ?? ''), (string)$job['fetch_token']), 'the restore fetches from this manager with its token');
$audit = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.restore' AND object_id = ?");
$audit->execute([(string)$fw['id']]);
T::eq(1, (int)$audit->fetchColumn(), 'the dispatch is audited');

api_fx_setting('restore_require_pre_backup', '0');
$r2 = restore_start(crf_backup($fw2['id'], $crf_xml), $fw2['hostname']);
T::ok($r2['ok'] === true, 'restore without a pre-restore snapshot when that is switched off');
T::ok(crf_restore_row((int)$r2['restore_id'])['pre_restore_backup_id'] === null, 'no snapshot recorded');
T::eq(['restore_config'], array_column(db()->query("SELECT action FROM firewall_commands WHERE firewall_id = {$fw2['id']}")->fetchAll(PDO::FETCH_ASSOC), 'action'),
    'only the restore was queued');
$bad = restore_start($good, 'x');
T::ok(!$bad['ok'], 'restore_start refuses before writing anything when the confirmation is wrong');
T::eq('Backup not found', restore_start(99999999, 'x')['error'], 'and when validation fails');

// ---------------------------------------------------------------------------------------------------------------
T::group('Reconcile on evidence');
$cmd = (int)$job['command_id'];
$fwId = (int)$fw['id'];
$set = function (string $sql) { db()->exec($sql); };
$recon = function () {
    return restore_reconcile();
};
// The restore command still pending: nothing moves.
$before = $recon();
T::eq('dispatched', crf_restore_row($rid)['status'], 'a pending restore command leaves the job dispatched');

$set("UPDATE firewall_commands SET status = 'completed', result = 'Restore applied.' WHERE id = {$cmd}");
$set("UPDATE config_restores SET dispatched_at = NOW() - INTERVAL 2 MINUTE WHERE id = {$rid}");
$set("UPDATE firewalls SET last_checkin = NOW() - INTERVAL 10 MINUTE WHERE id = {$fwId}");
$recon();
T::eq('verifying', crf_restore_row($rid)['status'], 'command completed: verifying, not succeeded');
$recon();
T::eq('verifying', crf_restore_row($rid)['status'], 'no check-in since dispatch, inside the window: still verifying');
$set("UPDATE firewalls SET last_checkin = NOW() WHERE id = {$fwId}");
$out = $recon();
$row = crf_restore_row($rid);
T::ok($row['status'] === 'succeeded' && $out['verified'] >= 1, 'the agent checked in after dispatch: succeeded');
T::eq('Agent checked in after the restore', $row['detail'], 'with the evidence');

// A restore whose command failed.
$rFail = restore_start(crf_backup($fw2['id'], $crf_xml), $fw2['hostname']);
$failJob = crf_restore_row((int)$rFail['restore_id']);
$set("UPDATE firewall_commands SET status = 'failed', result = 'ERROR: restore failed with code 3' WHERE id = {$failJob['command_id']}");
$out = $recon();
$row = crf_restore_row((int)$rFail['restore_id']);
T::ok($row['status'] === 'failed' && $row['detail'] === 'ERROR: restore failed with code 3' && $out['failed'] >= 1, 'a failed command fails the job with its output');

// A restore whose agent never came back within the window.
api_fx_setting('restore_verify_minutes', '10');
$rLost = restore_start(crf_backup($fw2['id'], $crf_xml), $fw2['hostname']);
$lostJob = crf_restore_row((int)$rLost['restore_id']);
$set("UPDATE firewall_commands SET status = 'completed' WHERE id = {$lostJob['command_id']}");
$set("UPDATE config_restores SET dispatched_at = NOW() - INTERVAL 45 MINUTE WHERE id = {$lostJob['id']}");
$set("UPDATE firewalls SET last_checkin = NOW() - INTERVAL 60 MINUTE WHERE id = {$fw2['id']}");
$recon();
$row = crf_restore_row((int)$lostJob['id']);
T::eq('failed', $row['status'], 'completed, then no check-in 45 minutes after dispatch with a 10-minute window: failed in the same pass');
T::eq('The agent did not check in within 10 minutes of the restore', $row['detail'], 'with the reason');
$audit = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.restore.unverified' AND object_id = ?");
$audit->execute([(string)$fw2['id']]);
T::eq(1, (int)$audit->fetchColumn(), 'the unverified restore is audited');

T::eq('7', (string)restore_setting('crf_no_such_setting', '7'), 'restore_setting falls back to the default');

exit(T::summary());
