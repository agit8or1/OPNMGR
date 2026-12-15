<?php
/**
 * api/ coverage: GeoIP rules, update distribution and backup deletion/restore endpoints.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api_geoip_updates_backups_test.php
 *
 * Every case drives the real endpoint as a real signed-in user (or none) against the test database and checks what
 * it answered and what it changed. Nothing reaches the network: update_geoip_locations.php is only driven down the
 * paths that refuse before it looks any address up. No file outside the suite's own temporary directories is created
 * or removed.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');

$codes = ['XA', 'XB'];   // ISO 3166 user-assigned codes: no real country uses them
$versions = ['900.8.0', '900.9.1', '900.10.0', '900.11.0'];
register_shutdown_function(function () use ($codes, $versions) {
    foreach ($codes as $c) {
        db()->prepare('DELETE FROM geoip_blocks WHERE country_code = ?')->execute([$c]);
    }
    foreach ($versions as $v) {
        db()->prepare('DELETE FROM platform_versions WHERE version = ?')->execute([$v]);
    }
});
foreach ($codes as $c) {
    db()->prepare('DELETE FROM geoip_blocks WHERE country_code = ?')->execute([$c]);
}
$geoCount = fn(string $c) => (int)db()->query('SELECT COUNT(*) FROM geoip_blocks WHERE country_code = ' . db()->quote($c))->fetchColumn();

// ---------------------------------------------------------------------------------------------------------------------
T::group('geoip_api.php: authentication and role');
$r = api_req('api/geoip_api.php', null, ['get' => ['action' => 'list']]);
T::eq(401, $r['status'], 'anonymous: 401');
T::ok(($r['json']['success'] ?? null) === false, 'anonymous: no data');

$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'list']]);
T::eq(200, $r['status'], 'readonly may list');
T::ok(($r['json']['success'] ?? false) === true && is_array($r['json']['data'] ?? null), 'list answers success with a data array');

$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => 'Test A']]);
T::eq(403, $r['status'], 'readonly may not add a rule');
T::eq(0, $geoCount('XA'), 'and nothing was added');

T::group('geoip_api.php: CSRF and method');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => 'Test A'], 'csrf' => false]);
T::eq(403, $r['status'], 'add without a CSRF token: 403');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => 'Test A'], 'csrf' => str_repeat('0', 64)]);
T::eq(403, $r['status'], 'add with a wrong CSRF token: 403');
T::eq(0, $geoCount('XA'), 'neither added a rule');
$r = api_req('api/geoip_api.php', $tech, ['method' => 'GET', 'get' => ['action' => 'add', 'country_code' => 'XA', 'country_name' => 'Test A']]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['error'] ?? ''), 'POST'), 'add by GET is refused (POST required)');
T::eq(0, $geoCount('XA'), 'and adds nothing');

T::group('geoip_api.php: input validation (regression: any two characters and any action were accepted)');
foreach (['1!', 'X<', 'XAA', ''] as $bad) {
    $r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => $bad, 'country_name' => 'Bad']]);
    T::ok(($r['json']['success'] ?? null) === false && ($r['json']['error'] ?? '') === 'Invalid country code', "country code '{$bad}' refused");
}
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => 'Test A', 'action_type' => 'deny']]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['error'] ?? ''), 'block or allow'), 'an action other than block/allow is refused with a reason');
T::eq(0, $geoCount('XA'), 'no rule was stored by any invalid request');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => '']]);
T::eq('Country name required', $r['json']['error'] ?? null, 'a country name is required');

T::group('geoip_api.php: add, duplicate, toggle, enabled, stats, delete');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'xa', 'country_name' => 'Test A', 'description' => 'apicov']]);
$idA = (int)($r['json']['data']['id'] ?? 0);
T::ok(($r['json']['success'] ?? false) === true && $idA > 0, 'a technician adds a rule (lower-case code accepted and normalised)');
T::eq('block', (string)db()->query("SELECT action FROM geoip_blocks WHERE id = {$idA}")->fetchColumn(), 'action defaults to block');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XA', 'country_name' => 'Again']]);
T::eq('Country already exists', $r['json']['error'] ?? null, 'a duplicate country is reported as such');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'add'], 'post' => ['country_code' => 'XB', 'country_name' => 'Test B', 'action_type' => 'allow']]);
$idB = (int)($r['json']['data']['id'] ?? 0);
T::ok($idB > 0, 'an allow rule can be added');

$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'toggle'], 'post' => ['id' => $idA]]);
T::ok(($r['json']['data']['affected_rows'] ?? 0) === 1, 'toggle changes one row');
T::eq(0, (int)db()->query("SELECT enabled FROM geoip_blocks WHERE id = {$idA}")->fetchColumn(), 'the rule is now disabled');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'toggle'], 'post' => ['id' => 0]]);
T::eq('Invalid block ID', $r['json']['error'] ?? null, 'toggle without an id is refused');
$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'toggle'], 'post' => ['id' => $idA]]);
T::eq(403, $r['status'], 'readonly may not toggle');
T::eq(0, (int)db()->query("SELECT enabled FROM geoip_blocks WHERE id = {$idA}")->fetchColumn(), 'and the rule is unchanged');

$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'enabled']]);
$enabledCodes = array_column($r['json']['data'] ?? [], 'country_code');
T::ok(in_array('XB', $enabledCodes, true) && !in_array('XA', $enabledCodes, true), 'enabled lists only enabled rules');
$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'get_by_firewall', 'firewall_id' => 1]]);
$fwCodes = array_column($r['json']['data'] ?? [], 'country_code');
T::ok(in_array('XB', $fwCodes, true) && !in_array('XA', $fwCodes, true) && array_keys($r['json']['data'][0] ?? []) === ['country_code', 'country_name', 'action'],
      'get_by_firewall returns enabled rules with only code, name and action');
$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'get_by_firewall']]);
T::eq('Invalid firewall_id', $r['json']['error'] ?? null, 'get_by_firewall needs a firewall id');
$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'stats']]);
T::ok((int)($r['json']['data']['total_blocks'] ?? 0) >= 2 && (int)($r['json']['data']['allow_rules'] ?? 0) >= 1, 'stats counts rules by kind');
$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'nonsense']]);
T::eq('Invalid action', $r['json']['error'] ?? null, 'an unknown action is refused');

$r = api_req('api/geoip_api.php', $readonly, ['get' => ['action' => 'delete'], 'post' => ['id' => $idB]]);
T::eq(403, $r['status'], 'readonly may not delete');
T::eq(1, $geoCount('XB'), 'and the rule remains');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'delete'], 'post' => ['id' => $idB], 'csrf' => false]);
T::eq(403, $r['status'], 'delete without a CSRF token: 403');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'delete'], 'post' => ['id' => $idB]]);
T::ok(($r['json']['data']['affected_rows'] ?? 0) === 1 && $geoCount('XB') === 0, 'a technician deletes a rule');
$r = api_req('api/geoip_api.php', $tech, ['get' => ['action' => 'delete'], 'post' => ['id' => 0]]);
T::eq('Invalid block ID', $r['json']['error'] ?? null, 'delete without an id is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('update_geoip_locations.php: refusals before any lookup');
$r = api_req('api/update_geoip_locations.php', null, ['post' => []]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/update_geoip_locations.php', $readonly, ['post' => []]);
T::eq(403, $r['status'], 'readonly: 403 (firewall.manage)');
$r = api_req('api/update_geoip_locations.php', $tech, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/update_geoip_locations.php', $tech, ['post' => [], 'csrf' => false]);
T::eq(403, $r['status'], 'POST without a CSRF token: 403');
T::ok(!str_contains($r['body'], '"stats"'), 'and no lookup ran');

// ---------------------------------------------------------------------------------------------------------------------
T::group('updates/check.php: administrator only, versions compared as versions');
foreach ($versions as $v) {
    db()->prepare('DELETE FROM platform_versions WHERE version = ?')->execute([$v]);
}
$ins = db()->prepare("INSERT INTO platform_versions (version, release_date, status, description) VALUES (?, CURDATE(), ?, ?)");
$ins->execute(['900.8.0', 'released', 'old']);
$ins->execute(['900.9.1', 'released', 'nine one']);
$ins->execute(['900.10.0', 'released', "it's ten'); DROP TABLE users; --"]);
$ins->execute(['900.11.0', 'testing', 'not released']);

$r = api_req('api/updates/check.php', null, ['json' => ['instance_id' => 'i1', 'current_version' => '900.9.0']]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/updates/check.php', $tech, ['json' => ['instance_id' => 'i1', 'current_version' => '900.9.0']]);
T::eq(403, $r['status'], 'technician: 403 (system.maintenance)');
$r = api_req('api/updates/check.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/updates/check.php', $admin, ['json' => ['instance_id' => 'i1']]);
T::eq(400, $r['status'], 'missing current_version: 400');
foreach ([['900', '9'], '9.0; DROP', '', 'abc'] as $bad) {
    $r = api_req('api/updates/check.php', $admin, ['json' => ['instance_id' => 'i1', 'current_version' => $bad]]);
    T::eq(400, $r['status'], 'current_version ' . json_encode($bad) . ' refused (400)');
}
$r = api_req('api/updates/check.php', $admin, ['json' => ['instance_id' => 'i1', 'current_version' => '900.9.0']]);
$offered = array_column($r['json']['updates'] ?? [], 'version');
T::eq(200, $r['status'], 'an administrator gets an answer');
T::eq(['900.9.1', '900.10.0'], $offered, 'regression: 900.10.0 is offered after 900.9.1 (a string comparison ranked it below 900.9.0); unreleased and older versions are not');
T::eq('900.10.0', $r['json']['latest_version'] ?? null, 'latest_version is the highest version');
T::eq('update_900_10_0', $r['json']['updates'][1]['id'] ?? null, 'each update carries its download id');
$r = api_req('api/updates/check.php', $admin, ['json' => ['instance_id' => 'i1', 'current_version' => '900.10.0']]);
T::ok(!array_intersect(['900.8.0', '900.9.1', '900.10.0'], array_column($r['json']['updates'] ?? [], 'version')), 'nothing older or equal is offered');

T::group('updates/download.php: administrator only, validated id, quoted SQL');
$r = api_req('api/updates/download.php', $tech, ['json' => ['instance_id' => 'i1', 'update_id' => 'update_900_10_0']]);
T::eq(403, $r['status'], 'technician: 403');
$r = api_req('api/updates/download.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/updates/download.php', $admin, ['json' => ['instance_id' => 'i1']]);
T::eq(400, $r['status'], 'missing update_id: 400');
foreach (['update_900/../../x', ['update_900_10_0'], '../update_900', 'update_'] as $bad) {
    $r = api_req('api/updates/download.php', $admin, ['json' => ['instance_id' => 'i1', 'update_id' => $bad]]);
    T::eq(400, $r['status'], 'update_id ' . json_encode($bad) . ' refused (400)');
}
$r = api_req('api/updates/download.php', $admin, ['json' => ['instance_id' => 'i1', 'update_id' => 'update_900_11_0']]);
T::eq(404, $r['status'], 'an unreleased version is not served');
$r = api_req('api/updates/download.php', $admin, ['json' => ['instance_id' => 'i1', 'update_id' => 'update_900_10_0']]);
$pkg = $r['json']['update'] ?? [];
T::eq(200, $r['status'], 'a released version is served');
T::eq('900.10.0', $pkg['version'] ?? null, 'the package names the stored version');
T::eq('updates/applied/update_900_10_0.txt', $pkg['files'][0]['path'] ?? null, 'the file path is built from the stored version');
$sql = (string)($pkg['sql'][0] ?? '');
T::ok(str_contains($sql, db()->quote("it's ten'); DROP TABLE users; --")) && str_contains($sql, db()->quote('900.10.0')),
      'regression: the description and version are quoted SQL literals (a quote in the description broke out of the statement)');
T::ok(substr_count($sql, 'INSERT INTO') === 1 && !preg_match("/'\\); DROP TABLE users/", str_replace("\\'", '', $sql)), 'the generated SQL is a single statement');

// ---------------------------------------------------------------------------------------------------------------------
T::group('delete_backup.php: administrator only, CSRF, no session material, the stored file is removed');
$fw = api_fx_firewall('bk', null);
$store = api_fx_tmpdir('bkstore');
$outside = api_fx_tmpdir('bkoutside');
api_fx_setting('backup_storage_path', $store);
$mkBackup = function (string $path) use ($fw): int {
    file_put_contents($path, '<?xml version="1.0"?><opnsense/>');
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, storage_path, backup_type, created_at) VALUES (?, ?, ?, 'manual', NOW())")
        ->execute([$fw['id'], 'apicov-' . bin2hex(random_bytes(6)) . '.xml', $path]);
    return (int)db()->lastInsertId();
};
$backupExists = fn(int $id) => (int)db()->query("SELECT COUNT(*) FROM backups WHERE id = {$id}")->fetchColumn() === 1;

$b1 = $mkBackup("$store/fw{$fw['id']}-one.xml");
$r = api_req('api/delete_backup.php', null, ['json' => ['backup_id' => $b1]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/delete_backup.php', $tech, ['json' => ['backup_id' => $b1]]);
T::ok($r['status'] === 403 && !str_contains($r['body'], '"success":true') && $backupExists($b1) && is_file("$store/fw{$fw['id']}-one.xml"), 'technician: refused, row and file kept');
$r = api_req('api/delete_backup.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/delete_backup.php', $admin, ['body' => 'not json', 'csrf' => false]);
T::eq(400, $r['status'], 'a body that is not JSON: 400');
$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => $b1, 'csrf' => str_repeat('1', 64)]]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
T::ok(!array_key_exists('debug', $r['json'] ?? []) && !str_contains($r['body'], substr(API_FX_CSRF, 0, 10)) && !str_contains($r['body'], 'session'),
      'regression: the refusal carries no session id or CSRF token prefix');
T::ok($backupExists($b1), 'and nothing was deleted');
$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => 0]]);
T::eq(400, $r['status'], 'missing backup id: 400');
$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => 2000000000]]);
T::eq(404, $r['status'], 'unknown backup: 404');

$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => $b1]]);
T::ok(($r['json']['success'] ?? false) === true && !$backupExists($b1), 'an administrator deletes the backup row');
clearstatcache();
T::ok(!is_file("$store/fw{$fw['id']}-one.xml") && ($r['json']['file_deleted'] ?? null) === true,
      'regression: the file in the backup storage directory is removed too (only the legacy directory was tried)');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM system_logs WHERE firewall_id = {$fw['id']} AND category = 'backup'")->fetchColumn(), 'the deletion is logged');

$b2 = $mkBackup("$outside/elsewhere.xml");
$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => $b2]]);
T::ok(($r['json']['success'] ?? false) === true && !$backupExists($b2), 'a row pointing outside the storage directory is deleted');
clearstatcache();
T::ok(is_file("$outside/elsewhere.xml") && ($r['json']['file_deleted'] ?? null) === false, 'but a file outside the storage directory is never removed');

// ---------------------------------------------------------------------------------------------------------------------
T::group('restore_backup.php: administrator only, CSRF, validation; nothing queued');
$cmdCount = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fw['id']}")->fetchColumn();
$b3 = $mkBackup("$store/fw{$fw['id']}-three.xml");
$r = api_req('api/restore_backup.php', null, ['json' => ['backup_id' => $b3]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/restore_backup.php', $tech, ['json' => ['backup_id' => $b3, 'confirm' => $fw['hostname']]]);
T::eq(403, $r['status'], 'technician: 403 (backup.restore is administrator only)');
$r = api_req('api/restore_backup.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $b3, 'confirm' => $fw['hostname']], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => 0]]);
T::eq(400, $r['status'], 'missing backup id: 400');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => 2000000000, 'validate_only' => 1]]);
T::ok(($r['json']['success'] ?? null) === false && ($r['json']['message'] ?? '') === 'Backup not found' && array_key_exists('firewall', $r['json'] ?? []) && $r['json']['firewall'] === null,
      'validate_only on an unknown backup: not found, no firewall named');
db()->prepare("UPDATE firewalls SET status = 'offline' WHERE id = ?")->execute([$fw['id']]);
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $b3, 'validate_only' => 1]]);
T::eq('The target firewall is not online', $r['json']['message'] ?? null, 'validate_only refuses an offline firewall');
$r = api_req('api/restore_backup.php', $admin, ['json' => ['backup_id' => $b3, 'confirm' => 'wrong', 'reason' => 'test']]);
T::eq(400, $r['status'], 'a restore that fails validation answers 400');
T::eq(0, $cmdCount(), 'and nothing is queued for the firewall');

exit(T::summary());
