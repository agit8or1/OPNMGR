<?php
/**
 * Enrolment and agent-endpoint hardening.
 *
 *   1. The legacy shell installer is retired. Its callback (api/enroll.php)
 *      pinned hardware_id = "mac-<first MAC>" on the firewall it created and
 *      recorded the same value on the redeemed token, so within the first-claim
 *      window anyone who knew the MAC could check in as that firewall and be
 *      handed its API key and signing secret. The callbacks and the token page
 *      now refuse, and a MAC-derived identity can neither claim a firewall nor
 *      collect credentials - including rows the old flow already left behind.
 *   2. The supported enrolment (enrolment key -> agent_enroll.php -> first
 *      check-in) still works end to end.
 *   3. agent_enroll.php does not let a different device take over a firewall
 *      whose agent is still checking in, and refuses keys not bound to one.
 *   4. One-time restore tokens are burned atomically: two concurrent fetches
 *      that both pass the lookup cannot both be served.
 *   5. Upload size caps and field checks (upload_backup, upload_diagnostics).
 *   6. The Gemini API key travels in a header, not the URL.
 *   7. api/get_ssh_public_key.php has no side effects.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/enrollment_hardening_test.php
 *
 * No real firewall, network or production path is touched. The key-generation
 * behaviour of old get_ssh_public_key.php wrote to /etc/opnmgr/keys, so that
 * endpoint is only exercised once its source is confirmed side-effect free.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_auth.php';
require_once TEST_ROOT . '/inc/secrets.php';
require_once TEST_ROOT . '/inc/backup_storage.php';
// Before any output: it pulls in the web bootstrap (session setup).
require_once TEST_ROOT . '/api/ai_scan.php';

$made = ['fw' => [], 'tok' => [], 'users' => []];
$tmp = sys_get_temp_dir() . '/opnmgr-enroll-hardening-' . getmypid();
@mkdir($tmp, 0700, true);
$restoreMode = test_set_agent_auth_mode('require_signed');
$prevMax = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_max_bytes'")->fetchColumn();

register_shutdown_function(function () use (&$made, $tmp, $restoreMode, $prevMax) {
    if (db()->inTransaction()) { db()->rollBack(); }
    foreach ($made['tok'] as $t) {
        db()->prepare('DELETE FROM enrollment_tokens WHERE token = ?')->execute([$t]);
    }
    foreach ($made['fw'] as $id) {
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'firewall_agents', 'system_logs',
                  'enrollment_tokens', 'config_restores', 'backups'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    db()->exec("DELETE FROM firewalls WHERE hostname LIKE '__ehard_%'");
    foreach ($made['users'] as $uid) {
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]);
    }
    if ($prevMax === false) {
        db()->exec("DELETE FROM settings WHERE `name` = 'backup_max_bytes'");
    } else {
        db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'backup_max_bytes'")->execute([$prevMax]);
    }
    $restoreMode();
    exec('rm -rf ' . escapeshellarg($tmp));
});

/** A firewall row. $o: hw, key (bool), last_checkin SQL. Returns credentials. */
function eh_fw(string $tag, array $o = []): array {
    global $made;
    $hw  = array_key_exists('hw', $o) ? $o['hw'] : md5('ehard-' . $tag . random_bytes(6));
    $key = opnmgr_random_secret(32);
    $sec = opnmgr_random_secret(32);
    $withKey = $o['key'] ?? true;
    $checkin = $o['last_checkin'] ?? 'NULL';
    db()->prepare("INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret,
                       api_key_confirmed, api_key_issued_at, agent_signing_supported, status, platform_family,
                       platform_verified_at, last_checkin)
                   VALUES (?,?,?,?,?,?,NOW(),?,'online','opnsense',NOW(),{$checkin})")
        ->execute(['__ehard_' . $tag . '__', $hw, '198.51.100.40', $withKey ? opnmgr_encrypt($key) : null,
                   $withKey ? opnmgr_encrypt($sec) : null, $withKey ? 1 : 0, $withKey ? 1 : 0]);
    $id = (int)db()->lastInsertId();
    $made['fw'][] = $id;
    return ['id' => $id, 'hw' => $hw, 'key' => $withKey ? $key : '', 'secret' => $withKey ? $sec : ''];
}

/** An enrolment token. $usedHw: mark it redeemed now with that hardware_id. */
function eh_token(?int $fwId, ?string $usedHw = null, bool $used = false): string {
    global $made;
    $t = bin2hex(random_bytes(32));
    if ($used) {
        db()->prepare('INSERT INTO enrollment_tokens (token, firewall_id, expires_at, used, used_at, hardware_id)
                       VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 1 DAY), 1, NOW(), ?)')->execute([$t, $fwId, $usedHw]);
    } else {
        db()->prepare('INSERT INTO enrollment_tokens (token, firewall_id, expires_at, used) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 1 DAY), 0)')
            ->execute([$t, $fwId]);
    }
    return $made['tok'][] = $t;
}

function eh_sig(string $secret, string $method, string $path, string $bodyHash): array {
    $ts = (string)time();
    $n  = bin2hex(random_bytes(12));
    return ['X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
            'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", [$method, $path, $ts, $n, $bodyHash]), $secret)];
}

function eh_token_used(string $t): bool {
    $s = db()->prepare('SELECT used FROM enrollment_tokens WHERE token = ?');
    $s->execute([$t]);
    return (int)$s->fetchColumn() === 1;
}

function eh_col(int $fwId, string $col) {
    return db()->query("SELECT {$col} FROM firewalls WHERE id = {$fwId}")->fetchColumn();
}

function eh_user(string $role): array {
    global $made;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__ehard_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    return ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('a', 64)];
}

/** Start one request per job at once; $whileRunning runs before collecting. */
function eh_parallel(array $jobs, ?callable $whileRunning = null): array {
    $procs = [];
    foreach ($jobs as $i => $job) {
        $script = $job['script'];
        $server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/' . $script, 'SCRIPT_NAME' => '/' . $script,
                   'REMOTE_ADDR' => '203.0.113.' . (60 + $i), 'HTTP_HOST' => 'opn.test', 'HTTPS' => 'on'];
        foreach ($job['headers'] ?? [] as $k => $v) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v;
        }
        $payload = json_encode(['script' => TEST_ROOT . '/' . $script, 'server' => $server, 'get' => [], 'post' => [],
                                'files' => [], 'session' => null, 'body' => $job['body']]);
        $p = proc_open([PHP_BINARY, '-d', 'error_reporting=E_ALL & ~E_DEPRECATED', TEST_ROOT . '/tests/runner.php'],
                       [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT);
        fwrite($pipes[0], $payload);
        fclose($pipes[0]);
        $procs[] = [$p, $pipes];
    }
    if ($whileRunning) { $whileRunning(); }
    $out = [];
    foreach ($procs as [$p, $pipes]) {
        $body = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]); fclose($pipes[2]);
        proc_close($p);
        $status = preg_match('/^__STATUS__:(\d+)\n/', $body, $m) ? (int)$m[1] : 200;
        $out[] = ['status' => $status, 'body' => preg_replace('/^__STATUS__:\d+\n/', '', $body)];
    }
    return $out;
}

$legacyHw = 'mac-02:00:5e:00:53:01';   // documentation-range MAC

// ===========================================================================
T::group('1. Legacy installer retired: callbacks refuse, the token survives');

$t = eh_token(null);
$r = call_endpoint('api/enroll.php', ['body' => ['token' => $t, 'hostname' => '__ehard_legacy_a', 'hardware_id' => $legacyHw]]);
T::eq(410, $r['status'], 'api/enroll.php refuses a live token');
T::ok(!eh_token_used($t), 'the token is not consumed');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE hostname = '__ehard_legacy_a'")->fetchColumn(), 'no firewall is created');
$s = db()->prepare('SELECT COUNT(*) FROM firewalls WHERE hardware_id = ?');
$s->execute([$legacyHw]);
T::eq(0, (int)$s->fetchColumn(), 'and no MAC-derived identity is pinned');
foreach (['enroll_firewall.php', 'enroll_firewall_new.php'] as $script) {
    $r = call_endpoint($script, ['body' => ['token' => $t, 'hostname' => '__ehard_legacy_b', 'hardware_id' => $legacyHw, 'ip_address' => '10.0.0.9']]);
    T::eq(410, $r['status'], "{$script} refuses too");
}
$r = call_endpoint('api/get_enroll_script.php', ['method' => 'GET', 'get' => ['token' => $t]]);
T::ok($r['status'] === 410 && !str_contains($r['body'], $t), 'the installer is no longer served for a live token');
T::ok(!eh_token_used($t), 'none of them consumed the token');

$admin = eh_user('admin');
$before = (int)db()->query('SELECT COUNT(*) FROM enrollment_tokens')->fetchColumn();
$r = call_endpoint('generate_enrollment_token.php', ['method' => 'POST', 'session' => $admin]);
T::eq(410, $r['status'], 'generate_enrollment_token.php no longer issues legacy tokens');
$page = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $admin]);
T::ok($page['status'] === 200 && str_contains($page['body'], 'Add New Firewall'), 'Add Firewall still renders');
T::ok(!str_contains($page['body'], 'enroll_firewall.php?action=download') && !str_contains($page['body'], 'opnsense_enroll.sh'),
      'and offers no legacy installer command');
T::eq($before, (int)db()->query('SELECT COUNT(*) FROM enrollment_tokens')->fetchColumn(), 'neither page minted an enrolment token');

// ===========================================================================
T::group('1b. A MAC-derived identity left by the old flow cannot claim or collect credentials');

// (Against code that still enrols through api/enroll.php, group 1 created a
// firewall with this id; remove it so the fixture below can be made.)
db()->prepare('DELETE FROM firewalls WHERE hardware_id = ? AND hostname LIKE "\\_\\_ehard\\_%"')->execute([$legacyHw]);
// Exactly what api/enroll.php used to leave: firewall pinned to the MAC id, no
// credentials yet, and a fresh token redeemed for it recording the same id.
$victim = eh_fw('legacy_pinned', ['hw' => $legacyHw, 'key' => false]);
eh_token($victim['id'], $legacyHw, true);
T::ok(!agent_first_claim_allowed($victim['id'], $legacyHw), 'agent_first_claim_allowed() refuses the MAC-derived token id');
$body = json_encode(['firewall_id' => $victim['id'], 'hardware_id' => $legacyHw, 'agent_version' => '1.9.3']);
$r = call_endpoint('agent_checkin.php', ['body' => $body]);
T::ok(in_array($r['status'], [401, 403], true), "require_signed: the impostor's first check-in is refused ({$r['status']})");
T::ok(!str_contains($r['body'], 'api_secret') && empty(eh_col($victim['id'], 'agent_api_key')),
      'and no API key or signing secret is provisioned or returned');

$compat = test_set_agent_auth_mode('compatibility');
$r = call_endpoint('agent_checkin.php', ['body' => $body]);
T::ok(in_array($r['status'], [401, 403], true) && !str_contains($r['body'], 'api_secret'),
      "compatibility mode: refused as well ({$r['status']})");
T::ok(empty(eh_col($victim['id'], 'agent_api_key')), 'still no credentials stored');
$compat();
$restoreMode = test_set_agent_auth_mode('require_signed');

// Unbound firewall + token redeemed with a MAC id: the MAC id cannot bind.
$unbound = eh_fw('legacy_unbound', ['hw' => null, 'key' => false]);
eh_token($unbound['id'], $legacyHw, true);
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $unbound['id'], 'hardware_id' => $legacyHw, 'agent_version' => '1.9.3'])]);
T::ok(in_array($r['status'], [401, 403], true), "an unbound firewall cannot be claimed with a MAC id ({$r['status']})");
T::ok(empty(eh_col($unbound['id'], 'hardware_id')), 'and the MAC id is not bound');

// ===========================================================================
T::group('2. Supported enrolment still works (enrolment key -> agent_enroll -> first check-in)');

$new = eh_fw('plugin', ['hw' => null, 'key' => false]);
$tok = eh_token($new['id']);
$hw = md5('ehard-plugin-' . random_bytes(4));
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $hw, 'hostname' => '__ehard_plugin__', 'agent_version' => '1.1.7']]);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false) === true && (int)($r['json']['firewall_id'] ?? 0) === $new['id'],
      "the plugin's enrolment succeeds ({$r['status']})");
T::eq($hw, (string)eh_col($new['id'], 'hardware_id'), 'and pins the agent hardware_id');
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $new['id'], 'hardware_id' => $hw, 'agent_version' => '1.9.3'])]);
$creds = $r['json']['agent_credentials'] ?? [];
T::ok($r['status'] === 200 && !empty($creds['api_key']) && !empty($creds['api_secret']), "its unsigned first check-in receives credentials ({$r['status']})");
$body = json_encode(['firewall_id' => $new['id'], 'hardware_id' => $hw, 'agent_version' => '1.9.3']);
$h = ['X-OPNMGR-API-Key' => $creds['api_key'] ?? ''] + eh_sig($creds['api_secret'] ?? '', 'POST', '/agent_checkin.php', hash('sha256', $body));
$r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => $h]);
T::ok($r['status'] === 200 && empty($r['json']['enrolment_only']), "and its next, signed check-in is a full check-in ({$r['status']})");

// ===========================================================================
T::group('3. agent_enroll.php: no re-pin while the enrolled agent is checking in');

$live = eh_fw('live', ['last_checkin' => 'NOW()']);
$tok = eh_token($live['id']);
$other = md5('ehard-other-' . random_bytes(4));
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $other, 'hostname' => 'x', 'agent_version' => '1.1.7']]);
T::eq(409, $r['status'], 'a different device is refused while the pinned agent checks in');
T::eq($live['hw'], (string)eh_col($live['id'], 'hardware_id'), 'the real agent stays pinned');
T::ok(!eh_token_used($tok), 'and the key is not consumed by the refusal');
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $live['hw'], 'hostname' => '__ehard_live__', 'agent_version' => '1.1.7']]);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false), "the same device (a reinstall) may re-enrol ({$r['status']})");

$quiet = eh_fw('quiet', ['last_checkin' => 'DATE_SUB(NOW(), INTERVAL 2 HOUR)']);
$tok = eh_token($quiet['id']);
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $other, 'hostname' => '__ehard_quiet__', 'agent_version' => '1.1.7']]);
T::ok($r['status'] === 200 && (string)eh_col($quiet['id'], 'hardware_id') === $other,
      "replacement hardware may take over once the old agent has gone quiet ({$r['status']})");

$tok = eh_token(null);
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => md5('ehard-nofw'), 'agent_version' => '1.1.7']]);
T::ok($r['status'] === 400 && ($r['json']['success'] ?? null) === false, "a key bound to no firewall is refused, not reported as success ({$r['status']})");
T::ok(!eh_token_used($tok), 'and is not consumed');

// ===========================================================================
T::group('4. Restore token: concurrent fetches, exactly one served');

$rf = eh_fw('restore', ['last_checkin' => 'NOW()']);
$xml = '<?xml version="1.0"?><opnsense><system><hostname>ehard</hostname></system></opnsense>';
file_put_contents("{$tmp}/restore.xml", $xml);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, storage_path, validated) VALUES (?, "restore.xml", ?, 1)')
    ->execute([$rf['id'], "{$tmp}/restore.xml"]);
$backupId = (int)db()->lastInsertId();
$fetchToken = bin2hex(random_bytes(32));
db()->prepare('INSERT INTO config_restores (firewall_id, backup_id, status, fetch_token) VALUES (?, ?, "dispatched", ?)')
    ->execute([$rf['id'], $backupId, $fetchToken]);
$restoreId = (int)db()->lastInsertId();

$jobs = [];
for ($i = 0; $i < 3; $i++) {
    $b = json_encode(['firewall_id' => $rf['id'], 'hardware_id' => $rf['hw'], 'restore_id' => $restoreId, 'token' => $fetchToken]);
    $jobs[] = ['script' => 'api/download_restore_config.php', 'body' => $b,
               'headers' => ['X-OPNMGR-API-Key' => $rf['key']] + eh_sig($rf['secret'], 'POST', '/api/download_restore_config.php', hash('sha256', $b))];
}
// Hold the restore row: every request passes its (non-locking) lookup and then
// queues on the burn. Code that burns unconditionally serves all of them.
db()->beginTransaction();
db()->query("SELECT id FROM config_restores WHERE id = {$restoreId} FOR UPDATE")->fetchAll();
$res = eh_parallel($jobs, function () { usleep(2500000); db()->commit(); });
$served = array_filter($res, fn($x) => $x['status'] === 200 && str_contains($x['body'], '<hostname>ehard</hostname>'));
T::eq(1, count($served), 'exactly one of three concurrent fetches receives the configuration (statuses '
      . implode(',', array_column($res, 'status')) . ')');
T::ok(count(array_filter($res, fn($x) => $x['status'] === 409)) === 2, 'the others are refused as already used');

$b = json_encode(['firewall_id' => $rf['id'], 'hardware_id' => $rf['hw'], 'restore_id' => $restoreId, 'token' => $fetchToken]);
$r = call_endpoint('api/download_restore_config.php', ['body' => $b,
    'headers' => ['X-OPNMGR-API-Key' => $rf['key']] + eh_sig($rf['secret'], 'POST', '/api/download_restore_config.php', hash('sha256', $b))]);
T::ok(in_array($r['status'], [403, 409], true) && !str_contains($r['body'], '<opnsense'), "a later replay is refused ({$r['status']})");

$pa = (string)file_get_contents(TEST_ROOT . '/api/policy_artifact.php');
T::ok(preg_match('/UPDATE policy_deployment_targets SET token_used_at = NOW\(\), fetch_token = NULL\s+WHERE[^\']*token_used_at IS NULL/', $pa) === 1
      && str_contains($pa, '$burn->rowCount() !== 1'),
      'policy_artifact.php burns its token with a conditional UPDATE and checks the row count');

// ===========================================================================
T::group('5. Upload bounds');

db()->prepare("INSERT INTO settings (`name`,`value`) VALUES ('backup_max_bytes', '65536') ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")->execute();
$up = eh_fw('upload');
$big = "{$tmp}/big.xml";
file_put_contents($big, '<?xml version="1.0"?><opnsense><!--' . str_repeat('x', 70000) . '--></opnsense>');
$h = ['X-OPNMGR-API-Key' => $up['key']] + eh_sig($up['secret'], 'POST', '/api/upload_backup.php', hash_file('sha256', $big));
$r = call_endpoint('api/upload_backup.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => $up['hw'], 'backup_id' => '0'],
    'headers' => $h, 'files' => ['backup_file' => ['name' => 'c.xml', 'tmp_name' => $big, 'error' => UPLOAD_ERR_OK, 'size' => filesize($big)]]]);
T::eq(413, $r['status'], 'a backup over backup_max_bytes is refused before it is hashed or stored');
$r = call_endpoint('api/upload_backup.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => $up['hw'], 'backup_id' => '1 OR 1=1'],
    'headers' => ['X-OPNMGR-API-Key' => 'wrong'],
    'files' => ['backup_file' => ['name' => 'c.xml', 'tmp_name' => $big, 'error' => UPLOAD_ERR_OK, 'size' => 10]]]);
T::eq(400, $r['status'], 'a malformed backup_id is refused');
$r = call_endpoint('api/upload_backup.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => str_repeat('h', 300)],
    'headers' => ['X-OPNMGR-API-Key' => 'wrong']]);
T::eq(400, $r['status'], 'an oversized hardware_id is refused');
$r = call_endpoint('api/upload_backup.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => $up['hw']],
    'headers' => ['X-OPNMGR-API-Key' => 'wrong'], 'server' => ['CONTENT_LENGTH' => (string)(200 * 1024 * 1024)]]);
T::eq(413, $r['status'], 'a request body over the cap is refused before anything else');

$diag = "{$tmp}/diag.log";
file_put_contents($diag, str_repeat("diagnostic line\n", 70000));   // ~1.1 MB
$h = ['X-OPNMGR-API-Key' => $up['key']] + eh_sig($up['secret'], 'POST', '/api/upload_diagnostics.php', hash_file('sha256', $diag));
$r = call_endpoint('api/upload_diagnostics.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => $up['hw']],
    'headers' => $h, 'files' => ['log_file' => ['name' => 'd.log', 'tmp_name' => $diag, 'error' => UPLOAD_ERR_OK, 'size' => filesize($diag)]]]);
T::eq(413, $r['status'], 'diagnostics over 1 MiB are refused');
$small = "{$tmp}/small.log";
file_put_contents($small, "diagnostic line\n");
// Signed the old way, over an empty body: no longer covers anything accepted.
$h = ['X-OPNMGR-API-Key' => $up['key']] + eh_sig($up['secret'], 'POST', '/api/upload_diagnostics.php', hash('sha256', ''));
$r = call_endpoint('api/upload_diagnostics.php', ['post' => ['firewall_id' => (string)$up['id'], 'hardware_id' => $up['hw']],
    'headers' => $h, 'files' => ['log_file' => ['name' => 'd.log', 'tmp_name' => $small, 'error' => UPLOAD_ERR_OK, 'size' => filesize($small)]]]);
T::eq(401, $r['status'], 'a diagnostics signature that does not cover the uploaded file is refused');
$r = call_endpoint('api/upload_diagnostics.php', ['post' => ['firewall_id' => 'x1', 'hardware_id' => $up['hw']], 'headers' => ['X-OPNMGR-API-Key' => 'wrong']]);
T::eq(400, $r['status'], 'a malformed firewall_id is refused');

// ===========================================================================
T::group('6. Gemini: API key in a header, never the URL');

$hasBuilder = function_exists('gemini_build_request');
T::ok($hasBuilder, 'the Gemini request is built by gemini_build_request()');
if ($hasBuilder) {
    $req = gemini_build_request('TESTKEY-not-real', 'gemini-1.5-pro', 'hello');
    T::ok(!str_contains($req['url'], 'TESTKEY') && !str_contains($req['url'], 'key='), 'the URL carries no key');
    T::ok(in_array('x-goog-api-key: TESTKEY-not-real', $req['headers'], true), 'the key is sent as x-goog-api-key');
    T::eq('https://generativelanguage.googleapis.com/v1/models/gemini-1.5-pro:generateContent', $req['url'], 'the endpoint is unchanged');
    T::ok(!str_contains(gemini_build_request('k', '../x?y=1', 'p')['url'], '?'), 'the model name is path-encoded');
}
$src = (string)file_get_contents(TEST_ROOT . '/api/ai_scan.php');
T::ok(!str_contains($src, '?key={$api_key}') && !str_contains($src, ':generateContent?key'), 'no request URL in ai_scan.php embeds the key');

// ===========================================================================
T::group('7. get_ssh_public_key.php: read only');

$gk = (string)file_get_contents(TEST_ROOT . '/api/get_ssh_public_key.php');
$readOnly = !str_contains($gk, 'generate_ssh_keypair') && !str_contains($gk, 'update_firewall_ssh_key')
         && !preg_match('/\b(INSERT|UPDATE|DELETE)\b/', $gk);
T::ok($readOnly, 'the endpoint neither generates nor stores a key');
if ($readOnly) {
    // Only exercised once confirmed read-only: the old endpoint wrote keys to
    // /etc/opnmgr/keys on this host.
    $kf = eh_fw('sshkey');
    $ro = eh_user('readonly');
    $r = call_endpoint('api/get_ssh_public_key.php', ['method' => 'GET', 'get' => ['firewall_id' => $kf['id']], 'session' => $ro]);
    T::ok($r['status'] !== 500 && !str_contains($r['body'], 'New key generated'), "a firewall without a key in the database gets no new one ({$r['status']})");
    T::ok(empty(eh_col($kf['id'], 'ssh_private_key')) && empty(eh_col($kf['id'], 'ssh_public_key')), 'nothing was written to its row');
    $pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyFixtureKeyFixtureKeyFixtureKeyAB firewall-test';
    db()->prepare('UPDATE firewalls SET ssh_public_key = ? WHERE id = ?')->execute([$pub, $kf['id']]);
    $r = call_endpoint('api/get_ssh_public_key.php', ['method' => 'GET', 'get' => ['hardware_id' => $kf['hw']], 'session' => $ro]);
    T::ok($r['status'] === 200 && ($r['json']['public_key'] ?? '') === $pub, "an existing public key is returned ({$r['status']})");
    $r = call_endpoint('api/get_ssh_public_key.php', ['method' => 'GET', 'get' => ['hardware_id' => $kf['hw']]]);
    T::eq(401, $r['status'], 'without a session (as the plugin calls it) it answers 401, as before');
    $r = call_endpoint('api/get_ssh_public_key.php', ['method' => 'POST', 'post' => ['hardware_id' => $kf['hw']], 'session' => $ro]);
    T::eq(405, $r['status'], 'POST is refused');
}

// ===========================================================================
T::group('8. First claim bound to the enrolment token (agent 1.9.5 enrolment proof)');

// The hardware id is derived from the device and is not a secret. An impostor
// who knows it races the real agent to the first check-in after enrolment.
$pf = eh_fw('proof', ['hw' => null, 'key' => false]);
$tok = eh_token($pf['id']);
$hw = md5('ehard-proof-' . random_bytes(4));
$proof = bin2hex(random_bytes(32));
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $hw, 'hostname' => '__ehard_proof__',
    'agent_version' => '1.1.7', 'enrolment_proof_sha256' => hash('sha256', $proof)]]);
T::ok($r['status'] === 200 && ($r['json']['enrolment_proof_bound'] ?? null) === true,
      "a 1.9.5 enrolment registers its proof and the manager confirms it ({$r['status']})");
$s = db()->prepare('SELECT claim_proof_sha256 FROM enrollment_tokens WHERE token = ?');
$s->execute([$tok]);
T::eq(hash('sha256', $proof), (string)$s->fetchColumn(), 'only the SHA-256 of the proof is stored, on the redeemed token');

$impostor = json_encode(['firewall_id' => $pf['id'], 'hardware_id' => $hw, 'agent_version' => '1.9.5']);
$r = call_endpoint('agent_checkin.php', ['body' => $impostor]);
T::ok($r['status'] === 401 && !str_contains($r['body'], 'api_secret'), "a check-in with the hardware id but no proof is refused ({$r['status']})");
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $pf['id'], 'hardware_id' => $hw,
    'agent_version' => '1.9.5', 'enrolment_proof' => bin2hex(random_bytes(32))])]);
T::ok($r['status'] === 401 && !str_contains($r['body'], 'api_secret'), "so is one with a wrong proof ({$r['status']})");
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['hardware_id' => $hw, 'agent_version' => '1.9.5',
    'enrolment_proof' => hash('sha256', $proof)])]);
T::eq(401, $r['status'], 'and one presenting the stored hash instead of the proof');
T::ok(empty(eh_col($pf['id'], 'agent_api_key')), 'no credentials were provisioned by any of them');

$compat = test_set_agent_auth_mode('compatibility');
$r = call_endpoint('agent_checkin.php', ['body' => $impostor]);
T::ok($r['status'] === 401 && !str_contains($r['body'], 'api_secret') && empty(eh_col($pf['id'], 'agent_api_key')),
      "compatibility mode does not relax it ({$r['status']})");
$compat();
$restoreMode = test_set_agent_auth_mode('require_signed');

$real = json_encode(['firewall_id' => $pf['id'], 'hardware_id' => $hw, 'agent_version' => '1.9.5', 'enrolment_proof' => $proof]);
$r = call_endpoint('agent_checkin.php', ['body' => $real]);
$creds = $r['json']['agent_credentials'] ?? [];
T::ok($r['status'] === 200 && !empty($creds['api_key']) && !empty($creds['api_secret']),
      "the agent holding the proof receives its credentials ({$r['status']})");
$r = call_endpoint('agent_checkin.php', ['body' => $impostor]);
T::ok($r['status'] === 401 && !str_contains($r['body'], 'api_secret'),
      "an impostor cannot collect the re-issued, not yet adopted credentials either ({$r['status']})");

$body = json_encode(['firewall_id' => $pf['id'], 'hardware_id' => $hw, 'agent_version' => '1.9.5']);
$h = ['X-OPNMGR-API-Key' => $creds['api_key'] ?? ''] + eh_sig($creds['api_secret'] ?? '', 'POST', '/agent_checkin.php', hash('sha256', $body));
$r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => $h]);
T::ok($r['status'] === 200 && empty($r['json']['enrolment_only']) && (int)eh_col($pf['id'], 'api_key_confirmed') === 1,
      "with its key the agent needs no proof, and the key is confirmed ({$r['status']})");
$r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $creds['api_key'] ?? '']
    + eh_sig($creds['api_secret'] ?? '', 'POST', '/agent_checkin.php', hash('sha256', $body))]);
T::eq(200, $r['status'], 'and every later signed check-in works without it');

// Compatibility: an agent that registers no proof (1.9.4 and older, pfSense 1.0.x).
$old = eh_fw('noproof', ['hw' => null, 'key' => false]);
$tok = eh_token($old['id']);
$ohw = md5('ehard-noproof-' . random_bytes(4));
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => $tok, 'hardware_id' => $ohw, 'hostname' => '__ehard_noproof__', 'agent_version' => '1.1.7']]);
T::ok($r['status'] === 200 && ($r['json']['enrolment_proof_bound'] ?? null) === false,
      "an enrolment without a proof still succeeds and says nothing was bound ({$r['status']})");
$r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $old['id'], 'hardware_id' => $ohw, 'agent_version' => '1.9.4'])]);
T::ok($r['status'] === 200 && !empty($r['json']['agent_credentials']['api_key']),
      "and its first check-in receives credentials as before ({$r['status']})");
$r = call_endpoint('agent_enroll.php', ['body' => ['token' => eh_token($old['id']), 'hardware_id' => $ohw, 'agent_version' => '1.1.7',
    'enrolment_proof_sha256' => 'not-a-digest']]);
T::eq(400, $r['status'], 'a malformed proof digest is refused');

// Already-enrolled firewalls (1.9.3/1.9.4 with confirmed keys) never see the check.
$fleet = eh_fw('enrolled', ['last_checkin' => 'NOW()']);
db()->prepare('INSERT INTO enrollment_tokens (token, firewall_id, expires_at, used, used_at, hardware_id, claim_proof_sha256)
               VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 1 DAY), 1, NOW(), ?, ?)')
    ->execute([$made['tok'][] = bin2hex(random_bytes(32)), $fleet['id'], $fleet['hw'], hash('sha256', 'x')]);
$body = json_encode(['firewall_id' => $fleet['id'], 'hardware_id' => $fleet['hw'], 'agent_version' => '1.9.4']);
$r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $fleet['key']]
    + eh_sig($fleet['secret'], 'POST', '/agent_checkin.php', hash('sha256', $body))]);
T::eq(200, $r['status'], 'a firewall whose key is confirmed checks in without any proof');

// Files deployed before migrate.php: without the column nothing breaks and nothing is claimed to be bound.
db()->exec('ALTER TABLE enrollment_tokens DROP COLUMN claim_proof_sha256');
try {
    $pre = eh_fw('premigration', ['hw' => null, 'key' => false]);
    $phw = md5('ehard-pre-' . random_bytes(4));
    $r = call_endpoint('agent_enroll.php', ['body' => ['token' => eh_token($pre['id']), 'hardware_id' => $phw, 'agent_version' => '1.1.7',
        'enrolment_proof_sha256' => hash('sha256', 'p')]]);
    T::ok($r['status'] === 200 && ($r['json']['enrolment_proof_bound'] ?? null) === false,
          "before migration 0069 a 1.9.5 enrolment succeeds, unbound ({$r['status']})");
    $r = call_endpoint('agent_checkin.php', ['body' => json_encode(['firewall_id' => $pre['id'], 'hardware_id' => $phw, 'agent_version' => '1.9.5'])]);
    T::ok($r['status'] === 200 && !empty($r['json']['agent_credentials']['api_key']), "and its first check-in works as before ({$r['status']})");
} finally {
    db()->exec('ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS claim_proof_sha256 CHAR(64) NULL DEFAULT NULL AFTER hardware_id');
}

exit(T::summary());
