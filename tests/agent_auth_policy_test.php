<?php
/**
 * Agent authentication policy (3.85.0): secure default, fail-closed
 * resolution, explicit legacy, exemptions, enrolment under require_signed,
 * signature/freshness/replay/identity, key rotation, upgrade, restore guard,
 * signed helper fetches, and credential-free failure logging.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_auth_policy_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_auth.php';
require_once TEST_ROOT . '/inc/agent_auth_policy.php';
require_once TEST_ROOT . '/inc/agent_signing_status.php';
require_once TEST_ROOT . '/inc/secrets.php';
require_once TEST_ROOT . '/inc/backup_storage.php';

$made = [];
$restoreMode = test_set_agent_auth_mode('require_signed');
register_shutdown_function(function () use (&$made, $restoreMode) {
    foreach ($made as $id) {
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'firewall_agents', 'system_logs', 'enrollment_tokens', 'backups'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    $restoreMode();
});

/** A firewall with known credentials. $signs: has signed before. */
function auth_fw(string $tag, bool $confirmed = true, bool $signs = true, bool $withKey = true): array {
    global $made;
    $hw = md5('aap-' . $tag . random_bytes(6));
    $key = opnmgr_random_secret(32);
    $sec = opnmgr_random_secret(32);
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret,
                       api_key_confirmed, api_key_issued_at, agent_signing_supported, status, platform_family, platform_verified_at)
                   VALUES (?,?,?,?,?,?,NOW(),?,"online","opnsense",NOW())')
        ->execute(['__aap_' . $tag . '__', $hw, '198.51.100.9', $withKey ? opnmgr_encrypt($key) : null,
                   $withKey ? opnmgr_encrypt($sec) : null, $confirmed ? 1 : 0, $signs ? 1 : 0]);
    $id = (int)db()->lastInsertId();
    $made[] = $id;
    return ['id' => $id, 'hw' => $hw, 'key' => $key, 'secret' => $sec];
}

function sig(string $secret, string $method, string $path, string $body, array $o = []): array {
    $ts = $o['ts'] ?? (string)time();
    $n  = $o['nonce'] ?? bin2hex(random_bytes(12));
    $bh = $o['bodyhash'] ?? hash('sha256', $body);
    return ['X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
            'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", [$method, $path, $ts, $n, $bh]), $secret)];
}

function checkin(array $f, array $o = []): array {
    $body = json_encode(['firewall_id' => $f['id'], 'hardware_id' => $o['hw'] ?? $f['hw'], 'agent_version' => '1.8.2']);
    $h = [];
    if (($o['key'] ?? $f['key']) !== '') { $h['X-OPNMGR-API-Key'] = $o['key'] ?? $f['key']; }
    if (($o['sign'] ?? true) !== false) {
        $h += sig($o['secret'] ?? $f['secret'], 'POST', '/agent_checkin.php', $o['signbody'] ?? $body, $o);
    }
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => $h]);
}

function setting_raw(string $n): ?string {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$n]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
}

// ===========================================================================
T::group('New installation');
T::eq('require_signed', setting_raw('agent_auth_mode'), 'schema.sql + migrate.php store require_signed');
T::eq(null, setting_raw('agent_auth_mode_ack'), 'and no legacy acknowledgement');
$p = agent_auth_policy(true);
T::ok($p['mode'] === 'require_signed' && $p['status'] === 'ok' && $p['secure'], 'policy resolves to require_signed, status ok');
$schema = file_get_contents(TEST_ROOT . '/database/schema.sql');
T::ok(str_contains($schema, "('agent_auth_mode', 'require_signed')") && !str_contains($schema, "('agent_auth_mode', 'prefer_signed')"),
    'published schema seeds require_signed');
T::ok(str_contains(file_get_contents(TEST_ROOT . '/database/migrations/0001_agent_auth_and_audit.sql'), "'require_signed'"),
    'the migration path seeds require_signed too');

// ===========================================================================
T::group('Missing authentication configuration');
db()->exec("DELETE FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack')");
$p = agent_auth_policy(true);
T::ok($p['mode'] === 'require_signed' && $p['status'] === 'missing', 'no row: require_signed enforced, reported missing');
T::ok(str_contains($p['message'], 'agent_auth_status.php --set-mode'), 'the message says how to fix it');
$legacy = auth_fw('missing', true, false);
$r = checkin($legacy, ['sign' => false]);
T::eq(401, $r['status'], 'an unsigned legacy check-in is refused with no row');
$v = agent_auth_validate_config();
T::ok($v['warnings'] !== [], 'validation warns about the missing row');
$p = agent_auth_policy_evaluate(null, null, false);
T::ok($p['mode'] === 'require_signed' && $p['status'] === 'error', 'unreadable settings: require_signed');

// ===========================================================================
T::group('Invalid authentication configuration');
foreach (['Compatibility', 'compat', 'off', 'none', ' compatibility', 'require_signed;', "comp\0atibility", '0', 'prefer-signed'] as $bad) {
    $p = agent_auth_policy_evaluate($bad, json_encode(['mode' => 'compatibility', 'by' => 'x', 'at' => 'y']));
    T::ok($p['mode'] === 'require_signed' && $p['status'] === 'invalid', 'stored ' . var_export($bad, true) . ' -> require_signed');
}
T::eq('require_signed', agent_auth_policy_evaluate('', null)['mode'], 'empty value -> require_signed');
$p = agent_auth_policy_evaluate('compatibility', null);
T::ok($p['mode'] === 'require_signed' && $p['status'] === 'unacknowledged', 'compatibility without acknowledgement -> require_signed');
$p = agent_auth_policy_evaluate('compatibility', json_encode(['mode' => 'prefer_signed', 'by' => 'a', 'at' => 'b']));
T::eq('require_signed', $p['mode'], 'acknowledgement for a different mode -> require_signed');
foreach (['{not json', '[]', json_encode(['mode' => 'compatibility']), json_encode(['mode' => 'compatibility', 'by' => '', 'at' => 'x'])] as $badAck) {
    T::eq('require_signed', agent_auth_policy_evaluate('compatibility', $badAck)['mode'], 'malformed acknowledgement ' . substr($badAck, 0, 20) . ' -> require_signed');
}
db()->prepare("INSERT INTO settings (name, value) VALUES ('agent_auth_mode', 'compatibility')")->execute();
agent_auth_policy(true);
T::eq('require_signed', agent_auth_mode(), 'endpoint helper: hand-edited compatibility is not honoured');
$r = checkin($legacy, ['sign' => false]);
T::eq(401, $r['status'], 'and a legacy check-in is still refused');
$v = agent_auth_validate_config();
T::ok(!$v['ok'], 'validation reports it as an error');
T::ok(agent_auth_status_banner() !== '', 'and the interface shows a banner');
$cli = shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/agent_auth_status.php') . ' --check; echo "rc=$?"');
T::ok(str_contains((string)$cli, 'ERROR') && str_contains((string)$cli, 'rc=1'), 'agent_auth_status.php --check exits 1');
$w = agent_auth_policy_evaluate('require_signed', null);
T::ok($w['status'] === 'ok', 'require_signed needs no acknowledgement');
db()->exec("UPDATE settings SET value = 'require_signed' WHERE name = 'agent_auth_mode'");
agent_auth_policy(true);
db()->exec("INSERT INTO settings (name, value) VALUES ('agent_signature_window', '99999') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$v = agent_auth_validate_config();
T::ok((bool)array_filter($v['warnings'], fn($x) => str_contains($x, 'agent_signature_window')), 'out-of-range signature window is reported');
db()->exec("UPDATE settings SET value = '300' WHERE name = 'agent_signature_window'");

// ===========================================================================
T::group('Explicit legacy compatibility');
$threw = false;
try { save_setting('agent_auth_mode', 'compatibility'); } catch (InvalidArgumentException $e) { $threw = true; }
T::ok($threw, 'generic save_setting() refuses agent_auth_mode');
$threw = false;
try { save_setting('agent_auth_mode_ack', '{}'); } catch (InvalidArgumentException $e) { $threw = true; }
T::ok($threw, 'and agent_auth_mode_ack');
$r = agent_auth_set_mode('compatibility', 'tester', 'short');
T::ok(!$r['ok'], 'weakening needs a reason of 10+ characters');
$r = agent_auth_set_mode('bogus', 'tester', 'long enough reason here');
T::ok(!$r['ok'], 'unknown mode refused');
$r = agent_auth_set_mode('compatibility', 'tester', 'old agents on site X until upgrade');
T::ok($r['ok'] && agent_auth_mode() === 'compatibility', 'administrator can enable compatibility with a reason');
$ack = json_decode((string)setting_raw('agent_auth_mode_ack'), true);
T::ok(($ack['by'] ?? '') === 'tester' && ($ack['mode'] ?? '') === 'compatibility', 'acknowledgement records actor and mode');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.auth.mode_changed'")->fetchColumn() > 0, 'the change is audited');
$r = checkin($legacy, ['sign' => false]);
T::eq(200, $r['status'], 'compatibility accepts an unsigned legacy check-in');
$banner = agent_signing_banner();
T::ok(str_contains($banner, 'Security warning') && str_contains($banner, 'compatibility'), 'prominent security warning while compatibility is on');
$r = checkin($legacy, ['secret' => 'wrong-secret']);
T::eq(401, $r['status'], 'a bad signature is fatal even in compatibility');
$cliOut = shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/agent_auth_status.php') . ' --set-mode prefer_signed --reason "testing the cli path" 2>&1; echo "rc=$?"');
T::ok(str_contains((string)$cliOut, 'rc=2'), 'CLI refuses to weaken without --yes');
$r = agent_auth_set_mode('require_signed', 'tester');
T::ok($r['ok'] && setting_raw('agent_auth_mode_ack') === null, 'back to require_signed clears the acknowledgement');
T::eq('', agent_auth_status_banner(), 'no banner once require_signed is configured');

// ===========================================================================
T::group('Valid signed authentication');
$good = auth_fw('good');
$r = checkin($good);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false), 'a signed check-in is accepted under require_signed');
T::eq('require_signed', $r['json']['auth_policy']['mode'] ?? null, 'response states the policy');
T::ok(!str_contains($r['body'], 'api_secret'), 'no secret in an ordinary response');

T::group('Invalid signatures');
T::eq(401, checkin($good, ['sign' => false])['status'], 'unsigned request refused');
T::eq(401, checkin($good, ['secret' => opnmgr_random_secret(32)])['status'], 'wrong secret refused');
T::eq(401, checkin($good, ['signbody' => '{"firewall_id":1}'])['status'], 'signature over a different body refused');
$h = sig($good['secret'], 'POST', '/agent_checkin.php', '{}');
unset($h['X-OPNMGR-Nonce']);
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $good['id'], 'hardware_id' => $good['hw']]), 'headers' => $h + ['X-OPNMGR-API-Key' => $good['key']]]);
T::eq(401, $r['status'], 'incomplete signature headers refused');

T::group('Expired requests and replay');
T::eq(401, checkin($good, ['ts' => (string)(time() - 3600)])['status'], 'timestamp an hour old refused');
T::eq(401, checkin($good, ['ts' => (string)(time() + 3600)])['status'], 'timestamp an hour ahead refused');
T::eq(401, checkin($good, ['ts' => 'abc'])['status'], 'malformed timestamp refused');
$n = bin2hex(random_bytes(12));
T::eq(200, checkin($good, ['nonce' => $n])['status'], 'first use of a nonce accepted');
T::eq(401, checkin($good, ['nonce' => $n])['status'], 'replayed nonce refused');

T::group('Device identity mismatch');
$other = auth_fw('other');
T::eq(401, checkin($good, ['secret' => $other['secret']])['status'], "signed with another firewall's secret: refused");
T::eq(401, checkin($good, ['key' => $other['key'], 'secret' => $other['secret']])['status'], "another firewall's key and secret: refused");
T::eq(403, checkin($good, ['hw' => md5('spoof')])['status'], 'wrong hardware_id: refused');

// ===========================================================================
T::group('Legacy inventory and exemptions');
$hwonly = auth_fw('hwonly', false, false);
$inv = array_column(agent_auth_inventory(), null, 'id');
T::eq('hardware_id_only', $inv[$hwonly['id']]['method'] ?? null, 'a never-confirmed agent is hardware_id_only');
T::eq('api_key_only', $inv[$legacy['id']]['method'] ?? null, 'a key-only agent is api_key_only (legacy)');
T::eq('signed', $inv[$good['id']]['method'] ?? null, 'a signing agent is signed');
T::ok($inv[$legacy['id']]['refused_under_require_signed'], 'legacy without exemption is flagged as refused');
T::ok(!isset($inv[$legacy['id']]['hardware_id']) && !isset($inv[$legacy['id']]['agent_api_key']), 'inventory carries no identifiers or credentials');
T::ok(!agent_auth_set_exemption($legacy['id'], 31, 'too long an exemption', 'tester')['ok'], 'exemption over 30 days refused');
T::ok(!agent_auth_set_exemption($legacy['id'], 3, 'short', 'tester')['ok'], 'exemption needs a reason');
T::ok(agent_auth_set_exemption($legacy['id'], 3, 'site visit booked for upgrade', 'tester')['ok'], 'exemption granted');
$r = checkin($legacy, ['sign' => false]);
T::ok($r['status'] === 200 && ($r['json']['auth_policy']['legacy_exempt'] ?? false), 'exempt legacy agent checks in unsigned under require_signed');
T::eq(401, checkin($legacy, ['secret' => 'nope'])['status'], 'an exemption never excuses a bad signature');
T::eq(401, checkin($legacy, ['sign' => false, 'key' => 'wrong'])['status'], 'an exemption never excuses a wrong api_key');
db()->prepare('UPDATE firewalls SET agent_auth_legacy_until = DATE_SUB(NOW(), INTERVAL 1 MINUTE) WHERE id = ?')->execute([$legacy['id']]);
T::eq(401, checkin($legacy, ['sign' => false])['status'], 'an expired exemption no longer applies');
T::ok(str_contains(implode(' ', agent_auth_validate_config()['errors']), 'refusing'), 'validation names the refused firewalls');

// ===========================================================================
T::group('Enrolment under require_signed');
db()->prepare('INSERT INTO firewalls (hostname, ip_address, status, platform_family, platform_verified_at) VALUES ("__aap_new__", "198.51.100.30", "offline", "opnsense", NOW())')->execute();
$newId = (int)db()->lastInsertId();
$made[] = $newId;
db()->prepare('INSERT INTO enrollment_tokens (token, firewall_id, expires_at, used, used_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 1 DAY), 1, NOW())')
    ->execute([bin2hex(random_bytes(16)), $newId]);
db()->prepare('INSERT INTO firewall_commands (firewall_id, command, command_type, description, status) VALUES (?, "echo hi", "shell", "t", "pending")')->execute([$newId]);
$newHw = md5('new-' . random_bytes(4));
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $newId, 'hardware_id' => $newHw, 'agent_version' => '1.8.2'])]);
T::ok($r['status'] === 200 && ($r['json']['enrolment_only'] ?? false), 'unsigned first check-in inside the window: enrolment only');
$creds = $r['json']['agent_credentials'] ?? [];
T::ok(!empty($creds['api_key']) && !empty($creds['api_secret']), 'it receives its credentials');
T::ok(!isset($r['json']['commands']) && !str_contains($r['body'], 'echo hi'), 'and nothing else: no commands delivered');
T::eq(null, db()->query("SELECT last_checkin FROM firewalls WHERE id = $newId")->fetchColumn() ?: null, 'no check-in is recorded');
$newFw = ['id' => $newId, 'hw' => $newHw, 'key' => $creds['api_key'] ?? '', 'secret' => $creds['api_secret'] ?? ''];
$r = checkin($newFw);
T::ok($r['status'] === 200 && empty($r['json']['enrolment_only']), 'its next, signed check-in is a full check-in');

$stale = auth_fw('stale', false, false, false);   // enrolled long ago, no key, never signed
$r = checkin($stale, ['sign' => false, 'key' => '']);
T::eq(401, $r['status'], 'unprovisioned legacy firewall outside any window: refused');
T::eq(null, db()->query("SELECT agent_api_key FROM firewalls WHERE id = {$stale['id']}")->fetchColumn() ?: null, 'and no credentials were provisioned');
T::ok(!str_contains($r['body'], 'api_secret'), 'nor handed out');
$r = call_endpoint('api/get_commands.php', ['body' => json_encode(['firewall_id' => $newId, 'hardware_id' => $newHw])]);
T::eq(401, $r['status'], 'enrolment exception applies to the check-in only, not other endpoints');

// ===========================================================================
T::group('Key rotation');
$rot = auth_fw('rot');
T::ok(agent_auth_request_rotation($rot['id'], 'tester')['ok'], 'rotation requested');
$r = checkin($rot);
$nk = $r['json']['agent_credentials']['api_key'] ?? '';
$ns = $r['json']['agent_credentials']['api_secret'] ?? '';
T::ok($r['status'] === 200 && $nk !== '' && $nk !== $rot['key'] && ($r['json']['agent_credentials']['rotation'] ?? false), 'old pair still works and receives the new pair');
T::eq(401, checkin($rot, ['sign' => false])['status'], 'unsigned request cannot fetch the new pair');
$r = checkin($rot);
T::eq($nk, $r['json']['agent_credentials']['api_key'] ?? '', 're-delivered until the agent uses it');
$new = ['id' => $rot['id'], 'hw' => $rot['hw'], 'key' => $nk, 'secret' => $ns];
$r = checkin($new);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'api_secret'), 'agent using the new pair is accepted, nothing re-issued');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$rot['id']} AND agent_api_key_pending IS NOT NULL")->fetchColumn(), 'new pair promoted');
T::eq(401, checkin($rot)['status'], 'the old pair no longer authenticates');
T::eq(200, checkin($new)['status'], 'the new pair keeps working');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.credentials.rotated' AND firewall_id = {$rot['id']}")->fetchColumn() === 1, 'rotation audited');
$rot2 = auth_fw('rot2');
agent_auth_request_rotation($rot2['id'], 'tester');
agent_auth_cancel_rotation($rot2['id'], 'tester');
T::eq(200, checkin($rot2)['status'], 'cancelled rotation leaves the current pair working');
T::ok(!agent_auth_request_rotation($stale['id'], 'tester')['ok'], 'no rotation for a firewall without credentials');

// ===========================================================================
T::group('Existing installation upgrades');
$mig = fn() => shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/migrate.php') . ' 2>&1');
$forget = fn() => db()->exec("DELETE FROM schema_migrations WHERE migration = '0037_agent_auth_secure_default.sql'");
db()->exec("DELETE FROM settings WHERE name = 'agent_auth_mode_ack'");
db()->exec("UPDATE settings SET value = 'compatibility' WHERE name = 'agent_auth_mode'");
$forget(); $mig();
agent_auth_policy(true);
$p = agent_auth_policy();
T::ok($p['mode'] === 'compatibility' && ($p['ack']['source'] ?? '') === 'upgrade', 'stored compatibility is preserved on upgrade, acknowledged as source=upgrade');
T::ok(agent_auth_status_banner() !== '', 'with the security warning shown');
T::eq(200, checkin($legacy, ['sign' => false])['status'], 'so an existing legacy firewall keeps checking in after upgrade');
db()->exec("UPDATE settings SET value = 'prefer_signed' WHERE name = 'agent_auth_mode'");
db()->exec("DELETE FROM settings WHERE name = 'agent_auth_mode_ack'");
$forget(); $mig();
T::eq('prefer_signed', agent_auth_policy(true)['mode'], 'stored prefer_signed is preserved');
db()->exec("DELETE FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack')");
$forget(); $mig();
T::eq('require_signed', setting_raw('agent_auth_mode'), 'an install with no stored mode gets require_signed');
$forget(); $mig();
T::ok(setting_raw('agent_auth_mode') === 'require_signed' && setting_raw('agent_auth_mode_ack') === null, 're-running never weakens it');
db()->exec("UPDATE settings SET value = 'garbage' WHERE name = 'agent_auth_mode'");
$forget(); $mig();
T::ok(setting_raw('agent_auth_mode_ack') === null && agent_auth_policy(true)['mode'] === 'require_signed', 'an invalid stored value is never acknowledged by the upgrade');
agent_auth_set_mode('require_signed', 'tester');

// ===========================================================================
T::group('Configuration imports and restores');
$before = agent_auth_snapshot();
db()->exec("UPDATE settings SET value = 'compatibility' WHERE name = 'agent_auth_mode'");
db()->prepare("INSERT INTO settings (name, value) VALUES ('agent_auth_mode_ack', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")
    ->execute([json_encode(['mode' => 'compatibility', 'by' => 'someone else', 'at' => '2026-01-01 00:00:00', 'source' => 'admin'])]);
db()->prepare('UPDATE firewalls SET agent_auth_legacy_until = DATE_ADD(NOW(), INTERVAL 20 DAY) WHERE id = ?')->execute([$legacy['id']]);
$notes = agent_auth_guard_after_restore($before, 'tester');
T::eq('require_signed', agent_auth_policy(true)['mode'], 'restored acknowledged compatibility is reverted to the pre-restore mode');
T::ok(count($notes) === 2, 'the operator is told (mode and exemption)');
T::eq(null, db()->query("SELECT agent_auth_legacy_until FROM firewalls WHERE id = {$legacy['id']}")->fetchColumn() ?: null, 'restored exemptions not active before are removed');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.auth.restore_guard'")->fetchColumn() > 0, 'audited');

$before = agent_auth_snapshot();
db()->exec("UPDATE settings SET value = 'compatibility' WHERE name = 'agent_auth_mode'");
db()->exec("DELETE FROM settings WHERE name = 'agent_auth_mode_ack'");
agent_auth_guard_after_restore($before, 'tester');
T::eq('require_signed', setting_raw('agent_auth_mode'), 'pre-3.85.0 backup (compatibility, no ack): stored value rewritten');
$forget(); $mig();
T::eq('require_signed', agent_auth_policy(true)['mode'], 'so a later migrate.php cannot acknowledge it');

agent_auth_set_mode('compatibility', 'tester', 'deliberate legacy before restore');
$before = agent_auth_snapshot();
agent_auth_set_mode('require_signed', 'tester');
T::eq([], agent_auth_guard_after_restore($before, 'tester'), 'a restore that strengthens is left alone');
T::eq('require_signed', agent_auth_policy(true)['mode'], 'and stays stronger');
$sysb = file_get_contents(TEST_ROOT . '/inc/system_backup.php');
T::ok(str_contains($sysb, 'agent_auth_snapshot()') && str_contains($sysb, 'agent_auth_guard_after_restore('), 'the database restore runs the guard');

// ===========================================================================
T::group('Signed helper fetches (reinstall, backup, restore, policy)');
$dir = sys_get_temp_dir() . '/opnmgr-aap-' . getmypid();
@mkdir($dir, 0700, true);
file_put_contents("{$dir}/secret", $good['secret']);
$hdrFn = str_replace('/usr/local/etc/opnmanager_api_secret', "{$dir}/secret", agent_shell_header_function());
$emit = function (string $method, string $path, string $bh) use ($hdrFn, $good) {
    $out = shell_exec('KEY=' . escapeshellarg($good['key']) . '; ' . $hdrFn . ' opnmgr_hdrs ' . escapeshellarg($method) . ' ' . escapeshellarg($path) . ' ' . escapeshellarg($bh));
    $h = [];
    foreach (explode("\n", trim((string)$out)) as $line) {
        [$k, $v] = array_map('trim', explode(':', $line, 2)) + [1 => ''];
        if ($k !== '') { $h[$k] = $v; }
    }
    return $h;
};
$h = $emit('GET', '/reinstall_agent.php', AGENT_EMPTY_BODY_SHA256);
T::ok(isset($h['X-OPNMGR-Signature'], $h['X-OPNMGR-API-Key']), 'the shell helper emits key and signature');
$r = call_endpoint('reinstall_agent.php', ['method' => 'GET', 'get' => ['firewall_id' => $good['id'], 'hardware_id' => $good['hw']], 'headers' => $h]);
T::ok($r['status'] !== 401 && $r['status'] !== 403, "reinstall fetch signed by the queued command passes require_signed ({$r['status']})");
$r = call_endpoint('reinstall_agent.php', ['method' => 'GET', 'get' => ['firewall_id' => $good['id'], 'hardware_id' => $good['hw']], 'headers' => ['X-OPNMGR-API-Key' => $good['key']]]);
T::eq(401, $r['status'], 'the pre-3.85.0 unsigned form is refused under require_signed');

$xml = '<?xml version="1.0"?><opnsense><system><hostname>t</hostname></system></opnsense>';
file_put_contents("{$dir}/cfg.xml", $xml);
$fileSha = trim((string)shell_exec('openssl dgst -sha256 -r ' . escapeshellarg("{$dir}/cfg.xml") . ' | cut -d" " -f1'));
$h = $emit('POST', '/api/upload_backup.php', $fileSha);
$up = fn(array $hh) => call_endpoint('api/upload_backup.php', [
    'post' => ['firewall_id' => $good['id'], 'hardware_id' => $good['hw']], 'headers' => $hh,
    'files' => ['backup_file' => ['name' => 'c.xml', 'tmp_name' => "{$dir}/cfg.xml", 'error' => UPLOAD_ERR_OK, 'size' => strlen($xml)]]]);
$r = $up($h);
if ($r['status'] !== 200 && getenv('TEST_VERBOSE')) { echo $r['body'], $r['stderr'], "\n"; }
T::ok($r['status'] !== 401 && $r['status'] !== 403, "signed multipart backup upload passes authentication ({$r['status']})");
file_put_contents("{$dir}/cfg.xml", $xml . "<!-- tampered -->");
$r = $up($emit('POST', '/api/upload_backup.php', $fileSha));
T::eq(401, $r['status'], 'a file that does not match the signed hash is refused');
$bk = build_backup_upload_command($good['id'], 1, 'x');
T::ok(str_contains($bk, 'opnmgr_hdrs POST /api/upload_backup.php') && !str_contains($bk, 'api_key=$API_KEY'), 'queued backup command signs and keeps the key out of argv');
require_once TEST_ROOT . '/inc/config_restore.php';
$form = agent_shell_signed_form_post('https://m.example/api/download_restore_config.php', ['firewall_id' => 5, 'restore_id' => 2, 'token' => str_repeat('a', 64)], '-o "$TMP"');
T::ok(str_contains($form, 'opnmgr_hdrs POST /api/download_restore_config.php') && !str_contains($form, 'api_key='), 'restore fetch is signed over the exact body');
T::ok(str_contains(file_get_contents(TEST_ROOT . '/inc/policy/device.php'), 'agent_shell_signed_form_post('), 'policy artifact fetch is signed');
$formBody = 'firewall_id=5&hardware_id=' . $good['hw'] . '&restore_id=2&token=' . str_repeat('a', 64);
$sh = 'HW=' . escapeshellarg($good['hw']) . "\n" . preg_replace('/\nopnmgr_hdrs POST.*$/s', '', $form) . "\nprintf '%s' \"\$OPNMGR_BODY\"";
T::eq($formBody, (string)shell_exec('sh -c ' . escapeshellarg($sh)), 'the shell builds exactly the body it signs');
exec('rm -rf ' . escapeshellarg($dir));

// ===========================================================================
T::group('Failures are logged without credentials');
$lf = auth_fw('logs');
$wrongKey = opnmgr_random_secret(32);
$r1 = checkin($lf, ['key' => $wrongKey]);
$r2 = checkin($lf, ['secret' => 'bad']);
$r3 = call_endpoint('reinstall_agent.php', ['method' => 'GET', 'get' => ['firewall_id' => $lf['id'], 'hardware_id' => $lf['hw'], 'api_key' => $lf['key']]]);
$logs = $r1['stderr'] . $r2['stderr'] . $r3['stderr'];
$audit = implode("\n", db()->query("SELECT CONCAT_WS(' ', message, metadata) FROM audit_log WHERE firewall_id = {$lf['id']}")->fetchAll(PDO::FETCH_COLUMN));
T::ok(str_contains($logs, 'agent auth REJECTED'), 'failures are logged');
T::ok(str_contains($audit, 'api_key_mismatch') && str_contains($audit, 'signature_'), 'with the reason code in the audit log');
foreach (['api key' => $lf['key'], 'wrong key' => $wrongKey, 'secret' => $lf['secret']] as $what => $val) {
    T::ok(!str_contains($logs, $val) && !str_contains($audit, $val), "no {$what} in error or audit logs");
}
T::ok(!preg_match('/[0-9a-f]{64}/', $logs . $audit), 'no signature values in error or audit logs');
T::ok(!str_contains($r1['body'] . $r2['body'], 'mismatch'), 'responses stay generic');

// ===========================================================================
T::group('Administration surface');
$page = file_get_contents(TEST_ROOT . '/agent_authentication.php');
T::ok(preg_match("/^<\\?php.*?require_permission\\('security.manage'\\);/s", $page) === 1, 'agent_authentication.php is gated by security.manage before anything else');
T::ok(str_contains($page, "csrf_verify(\$_POST['csrf']"), 'and verifies CSRF on every POST');
T::ok(str_contains($page, 'agent_auth_set_mode(') && !str_contains($page, 'save_setting('), 'mode changes go through agent_auth_set_mode()');
$hdr = file_get_contents(TEST_ROOT . '/inc/header.php');
T::ok(str_contains($hdr, 'agent_signing_banner()'), 'the warning banner is rendered on every page');

T::group('Platform parity (OPNsense and pfSense agents)');
$opn = file_get_contents(TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh');
$pf  = file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_agent.sh');
foreach (['OPNsense' => $opn, 'pfSense' => $pf] as $name => $src) {
    T::ok(str_contains($src, '/usr/local/etc/opnmanager_api_secret'), "{$name} agent keeps the secret where the queued helpers read it");
    // 1.9.2 / 1.0.2: HMAC-SHA256 computed with the key read from its file (Python on OPNsense, PHP on pfSense), so
    // the secret is never on a command line; the request-signing suite recomputes the value as the server does.
    T::ok(str_contains($src, 'hashlib.sha256') || str_contains($src, 'hash_hmac("sha256", stream_get_contents(STDIN)'), "{$name} agent signs with the same HMAC");
    T::ok(!preg_match('/^[^#]*-hmac\s/m', $src), "{$name} agent never passes the HMAC key on a command line");
    T::ok(preg_match('/agent_credentials.*store_credential|store_credential.*agent_credentials|adopt_credentials/s', $src) === 1, "{$name} agent adopts credentials from any check-in (enrolment and rotation)");
}

// ===========================================================================
T::group('One-click remediation (3.85.1)');
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/csrf.php';
if (session_status() !== PHP_SESSION_ACTIVE) { @session_start(); }
$mkUser = function (string $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active) VALUES (?,?,?,1)')
        ->execute(['__aap_' . $role . '_' . bin2hex(random_bytes(3)), 'x', $role]);
    return (int)db()->lastInsertId();
};
$adminId = $mkUser('admin');
$readId  = $mkUser('readonly');
register_shutdown_function(fn() => db()->prepare('DELETE FROM users WHERE id IN (?, ?)')->execute([$adminId, $readId]));
$asUser = function (int $id, string $role) { $_SESSION['user_id'] = $id; $_SESSION['role'] = $role; };

agent_auth_set_mode('compatibility', 'tester', 'legacy before remediation test');
// A legacy firewall without exemption blocks the one-click fix.
db()->prepare('UPDATE firewalls SET agent_auth_legacy_until = NULL WHERE id = ?')->execute([$legacy['id']]);
$fix = agent_auth_remediation();
T::ok($fix['needed'] && !$fix['possible'] && $fix['refused'] > 0, 'refused firewalls make the one-click fix unavailable');
$r = agent_auth_remediate('tester');
T::ok(!$r['ok'] && agent_auth_policy(true)['mode'] === 'compatibility', 'remediate() refuses on the server and changes nothing');
$asUser($adminId, 'admin');
$b = agent_auth_status_banner();
T::ok(!str_contains($b, 'value="remediate"') && str_contains($b, 'One-click fix unavailable'), 'banner explains why instead of offering the button');

// Exempt every refused firewall: now nothing would be cut off.
db()->exec("UPDATE firewalls SET agent_auth_legacy_until = DATE_ADD(NOW(), INTERVAL 1 DAY)
             WHERE hardware_id IS NOT NULL AND hardware_id <> '' AND agent_signing_supported = 0");
$fix = agent_auth_remediation();
T::ok($fix['needed'] && $fix['possible'], 'with every enrolled firewall signing or exempt, the fix is offered');
$b = agent_auth_status_banner();
T::ok(str_contains($b, 'value="remediate"') && str_contains($b, 'name="csrf" value="' . csrf_token() . '"'), 'admin sees the button, with a CSRF token');
T::ok(str_contains($b, 'action="/agent_authentication.php"') && str_contains($b, 'method="post"'), 'it posts to the gated page');
$asUser($readId, 'readonly');
T::ok(!str_contains(agent_auth_status_banner(), 'value="remediate"'), 'a user without security.manage does not get the button');
unset($_SESSION['user_id'], $_SESSION['role']);
T::ok(!str_contains(agent_auth_status_banner(), 'value="remediate"'), 'nor does an anonymous render');

$r = agent_auth_remediate('tester (web)');
T::ok($r['ok'] && $r['changed'], 'remediate() switches when safe');
$p = agent_auth_policy(true);
T::ok($p['mode'] === 'require_signed' && $p['status'] === 'ok' && setting_raw('agent_auth_mode_ack') === null, 'require_signed stored cleanly, acknowledgement cleared');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.auth.mode_changed' AND message LIKE '%compatibility to require_signed%'")->fetchColumn() > 0, 'the switch is audited');
T::eq('', agent_auth_status_banner(), 'and the banner disappears');
T::ok(agent_auth_remediate('tester')['ok'] && !agent_auth_remediate('tester')['changed'], 'repeating it is a no-op');

// Misconfiguration (not a legacy mode) is fixable the same way.
db()->exec("UPDATE settings SET value = 'Compat' WHERE name = 'agent_auth_mode'");
agent_auth_policy(true);
T::ok(agent_auth_remediation()['possible'], 'an invalid stored value can be fixed with one click');
agent_auth_remediate('tester');
T::eq('ok', agent_auth_policy(true)['status'], 'and is replaced by a clean require_signed');

$page = file_get_contents(TEST_ROOT . '/agent_authentication.php');
T::ok(str_contains($page, "case 'remediate':") && str_contains($page, 'agent_auth_remediate($actor)'), 'the page handles remediate through the server-side check');
db()->exec("UPDATE firewalls SET agent_auth_legacy_until = NULL");

exit(T::summary());
