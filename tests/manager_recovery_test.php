<?php
/**
 * Manager recovery (roadmap backup.self, docs/MANAGER_RECOVERY.md): recovery readiness, encrypted off-host copies,
 * the instance pause flag and dispatch lease, and the isolated restore rehearsal.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/manager_recovery_test.php
 *
 * The rehearsal restores into a second disposable database, OPNMGR_REHEARSAL_TEST_DB (default <DB_NAME>_rr). It is
 * created when the account may create databases (CI); otherwise create it empty and grant the application user on it.
 * Temporary directories only; every setting, lease row and fixture is put back at the end.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/instance_control.php';
require_once TEST_ROOT . '/inc/manager_offhost.php';
require_once TEST_ROOT . '/inc/manager_recovery.php';
require_once TEST_ROOT . '/inc/smtp_mailer.php';
require_once TEST_ROOT . '/inc/pushover.php';
require_once TEST_ROOT . '/inc/alerts.php';
require_once TEST_ROOT . '/inc/integrations/http.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/integrations/delivery.php';
require_once TEST_ROOT . '/inc/connect/core.php';

$tmp = api_fx_tmpdir('mrec');
$keysDir = "{$tmp}/keys";
$bkDir = "{$tmp}/backups";
$dest = "{$tmp}/offhost";
mkdir($keysDir, 0700);
mkdir($dest, 0700);
file_put_contents("{$keysDir}/id_firewall_9", "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-TEST-KEY-MATERIAL\n");
putenv("OPNMGR_KEYS_DIR={$keysDir}");
putenv("OPNMGR_SYSBACKUP_DIR={$bkDir}");
foreach (['instance_paused', 'instance_paused_detail', 'offhost_enabled', 'offhost_dir', 'offhost_public_key', 'offhost_retention', 'offhost_last',
          'recovery_canary', 'recovery_canary_sha256', 'smtp_host', 'smtp_port', 'smtp_username', 'smtp_password'] as $k) {
    api_fx_setting($k, null);
}
register_shutdown_function(function () {
    try { db()->exec('DELETE FROM manager_instance_lease'); } catch (Throwable $e) {}
});
db()->exec('DELETE FROM manager_instance_lease');

/** Run a PHP script as a separate process with extra environment; returns [exit code, output]. */
function mr_run(array $args, array $env = []): array
{
    $full = array_merge(getenv(), $env);
    $p = proc_open(array_merge([PHP_BINARY], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT, $full);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [proc_close($p), (string)$out];
}

/** A local TCP listener that counts connections (nothing should ever connect while paused). */
function mr_listener(): array
{
    $srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    stream_set_blocking($srv, false);
    $name = stream_socket_get_name($srv, false);
    return [$srv, (int)substr($name, strrpos($name, ':') + 1)];
}
function mr_connections($srv): int
{
    $n = 0;
    while (($c = @stream_socket_accept($srv, 0)) !== false) {
        $n++;
        fclose($c);
    }
    return $n;
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Dispatch lease: only the holder dispatches');
T::ok(preg_match('/^inst-[0-9a-f]{16}$/', instance_id()) === 1, 'the instance id is derived (inst- + 16 hex)');
T::eq(true, instance_lease_acquire('mgr-a', 600), 'manager A takes the free lease');
T::eq(true, instance_lease_acquire('mgr-a', 600), 'and renews it');
T::eq(false, instance_lease_acquire('mgr-b', 600), 'manager B is refused while A holds it');
$b = instance_dispatch_allowed('test', 'mgr-b');
T::ok(!$b['ok'] && str_contains($b['reason'], 'mgr-a'), 'dispatch is refused for B and names the holder');
T::ok(instance_dispatch_allowed('test', 'mgr-a')['ok'], 'dispatch is allowed for A');
db()->exec("UPDATE manager_instance_lease SET expires_at = DATE_SUB(NOW(), INTERVAL 5 SECOND)");
T::eq(true, instance_lease_acquire('mgr-b', 600), 'B takes over once A has been silent past the TTL');
T::eq(false, instance_lease_acquire('mgr-a', 600), 'and A, coming back, is refused');
T::eq(true, instance_lease_acquire('mgr-a', 600, true), 'an explicit take-over (force) moves it back to A');
instance_lease_release('mgr-a');
T::ok(instance_lease_state()['expired'], 'release expires the lease at once');

// Two managers as real cron processes sharing one database.
[$rcA, $outA] = mr_run([TEST_ROOT . '/cron/manager_offhost_copy.php'], ['OPNMGR_INSTANCE_ID' => 'mgr-a']);
[$rcB, $outB] = mr_run([TEST_ROOT . '/cron/manager_offhost_copy.php'], ['OPNMGR_INSTANCE_ID' => 'mgr-b']);
T::ok($rcA === 0 && str_contains($outA, 'not enabled'), 'the job runs on manager A (' . trim($outA) . ')');
T::ok($rcB === 0 && str_contains($outB, 'not run') && str_contains($outB, 'mgr-a'), 'the same job on manager B does not run: A holds the lease (' . trim($outB) . ')');
$row = db()->query("SELECT last_status, last_message FROM scheduled_tasks WHERE task_name = 'manager_offhost_copy'")->fetch(PDO::FETCH_ASSOC);
T::ok(($row['last_status'] ?? '') === 'ok' && ($row['last_message'] ?? '') === 'not enabled', 'only A\'s run is recorded');
db()->exec('DELETE FROM manager_instance_lease');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A stale restored queue is held while paused');
$fw = api_fx_firewall('mrq');
db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, status) VALUES (?, 'uptime', 'restored queue', 'pending')")
    ->execute([$fw['id']]);
$cmdId = (int)db()->lastInsertId();
db()->prepare("INSERT INTO request_queue (firewall_id, tunnel_port, client_id, method, path, headers, body, status) VALUES (?, 8100, 'mr', 'GET', '/', '{}', '', 'pending')")
    ->execute([$fw['id']]);
$checkin = fn() => api_agent_req('agent_checkin.php', $fw, ['json' => ['agent_version' => '1.9.9', 'opnsense_version' => '26.7.8', 'uptime' => '1 day']]);
instance_set_paused(true, 'test: restored copy', 'test');
$r = $checkin();
$st = fn() => (string)db()->query('SELECT status FROM firewall_commands WHERE id = ' . $cmdId)->fetchColumn();
T::ok($r['status'] === 200 && empty($r['json']['queued_commands']) && empty($r['json']['pending_requests']), 'paused: the check-in succeeds but hands out no command or proxy request');
T::eq('pending', $st(), 'the restored command stays pending (held, not dispatched)');
instance_set_paused(false, 'test', 'test');
instance_lease_acquire('mgr-other', 600);
$r = $checkin();
T::ok($r['status'] === 200 && empty($r['json']['queued_commands']), 'unpaused but another instance holds the lease: still nothing handed out');
T::eq('pending', $st(), 'still pending');
db()->exec('DELETE FROM manager_instance_lease');
$r = $checkin();
T::ok(in_array($cmdId, array_map('intval', array_column($r['json']['queued_commands'] ?? [], 'id')), true), 'resumed and holding the lease: the command is delivered');
T::eq('sent', $st(), 'and marked sent (' . db()->query('SELECT result FROM firewall_commands WHERE id = ' . $cmdId)->fetchColumn() . ')');
instance_set_paused(true, 'test', 'test');
db()->prepare("INSERT INTO updater_commands (firewall_id, command_type, command, description, status) VALUES (?, 'COMMAND', 'noop', 'restored', 'pending')")->execute([$fw['id']]);
$updId = (int)db()->lastInsertId();
$r = api_agent_req('api/check_updater_commands.php', $fw, ['method' => 'GET']);
T::ok($r['status'] === 200 && trim($r['body']) === '', 'paused: the updater endpoint hands out nothing');
T::eq('pending', (string)db()->query('SELECT status FROM updater_commands WHERE id = ' . $updId)->fetchColumn(), 'the updater command stays pending');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The paused flag is honoured by alert and integration delivery');
[$srv, $port] = mr_listener();
api_fx_setting('smtp_host', '127.0.0.1');
api_fx_setting('smtp_port', (string)$port);
$m = send_smtp_email(['smtp_host' => '127.0.0.1', 'smtp_port' => $port, 'smtp_username' => 'u', 'smtp_password' => 'p'], 'ops@example.com', 's', 'b', 'opnmgr@example.com');
T::ok(!$m['success'] && str_contains((string)$m['error'], 'paused'), 'e-mail: refused with the paused reason');
$a = send_email_alert('critical', 'test', 'subject', '<p>x</p>');
T::ok(!$a['success'] && str_contains(implode(' ', $a['errors']), 'paused'), 'alert e-mail: refused before any setting is read');
$calls = 0;
$po = pushover_send(['enabled' => true, 'token' => str_repeat('a', 30), 'user_key' => str_repeat('b', 30)], ['severity' => 'critical', 'title' => 't', 'detail' => 'd'],
    function () use (&$calls) { $calls++; return ['status' => 200, 'body' => '{}']; });
T::ok(!$po['ok'] && $calls === 0 && str_contains($po['error'], 'paused'), 'Pushover: the transport is never called');
$h = integration_http_request("https://127.0.0.1:{$port}/hook", ['method' => 'POST', 'body' => '{}', 'allow_internal' => true]);
T::ok(!$h['ok'] && !$h['sent'] && str_contains($h['error'], 'paused'), 'integration HTTP: not sent (sent=false, so it is retried after resuming)');
$cy = integration_run_cycle(1);
T::ok(!empty($cy['paused']) && $cy['sent'] === 0, 'the integration worker leaves the outbox untouched');
$GLOBALS['CONNECT_TEST_TRANSPORT'] = function () use (&$calls) { $calls++; return ['status' => 200, 'body' => '{}', 'headers' => []]; };
$c = connect_http('POST', 'https://peer.example.com/connect/v1/x', [], '{}');
unset($GLOBALS['CONNECT_TEST_TRANSPORT']);
T::ok(!$c['ok'] && !$c['sent'] && $calls === 0, 'Connect: nothing sent, not even to the test transport');
T::eq(0, mr_connections($srv), 'nothing connected to the local listener');
[$rc, $out] = mr_run([TEST_ROOT . '/cron/integration_dispatch.php']);
T::ok($rc === 0 && str_contains($out, 'not run - paused'), 'a scheduled job (integration_dispatch) does not run while paused (' . trim($out) . ')');
fclose($srv);
instance_set_paused(false, 'test', 'test');
T::ok(instance_dispatch_allowed('test')['ok'], 'resumed: dispatch allowed again');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Off-host copies: encrypt and decrypt round trip');
$kp = offhost_keypair_generate();
$pub = offhost_parse_public_key($kp['public']);
$sec = offhost_parse_secret_key($kp['secret']);
T::ok(strlen((string)$pub) === 32 && strlen((string)$sec) === 64, 'a key pair is generated (armoured)');
T::eq(null, offhost_parse_public_key($kp['secret']), 'a secret key is never accepted where a public key belongs');
foreach (['multi' => random_bytes(200000), 'exact' => random_bytes(OFFHOST_CHUNK * 2), 'empty' => ''] as $label => $data) {
    file_put_contents("{$tmp}/{$label}.bin", $data);
    $e = offhost_encrypt_file("{$tmp}/{$label}.bin", "{$tmp}/{$label}.sealed", (string)$pub, ['app_version' => APP_VERSION]);
    $d = offhost_decrypt_file("{$tmp}/{$label}.sealed", "{$tmp}/{$label}.out", $sec);
    T::ok($e['ok'] && $d['ok'] && file_get_contents("{$tmp}/{$label}.out") === $data, "round trip ({$label}, " . strlen($data) . ' bytes)');
}
T::eq('0600', substr(sprintf('%o', fileperms("{$tmp}/multi.sealed")), -4), 'the sealed copy is 0600');
T::ok(!str_contains((string)file_get_contents("{$tmp}/multi.sealed"), substr($data = (string)file_get_contents("{$tmp}/multi.bin"), 5000, 64)), 'the copy does not contain the plaintext');

T::group('Off-host copies: refusals');
$r = offhost_decrypt_file("{$tmp}/multi.sealed", "{$tmp}/nokey.out", null);
T::ok(!$r['ok'] && str_contains($r['error'], 'private key is required') && !file_exists("{$tmp}/nokey.out"), 'missing key: refused, nothing written');
$other = offhost_parse_secret_key(offhost_keypair_generate()['secret']);
$r = offhost_decrypt_file("{$tmp}/multi.sealed", "{$tmp}/wrong.out", $other);
T::ok(!$r['ok'] && str_contains($r['error'], 'different key'), 'wrong key: refused (recipient fingerprint)');
$r = offhost_decrypt_file("{$tmp}/multi.sealed", "{$tmp}/multi.out", $sec);
T::ok(!$r['ok'] && str_contains($r['error'], 'overwrite'), 'an existing output file is never overwritten');
$blob = (string)file_get_contents("{$tmp}/multi.sealed");
$corrupt = function (string $name, string $bytes) use ($tmp, $sec) {
    file_put_contents("{$tmp}/{$name}.sealed", $bytes);
    $r = offhost_decrypt_file("{$tmp}/{$name}.sealed", "{$tmp}/{$name}.out", $sec);
    return [!$r['ok'] && !file_exists("{$tmp}/{$name}.out"), (string)($r['error'] ?? '')];
};
$flip = $blob; $flip[strlen($blob) - 100] = chr(ord($flip[strlen($blob) - 100]) ^ 1);
[$ok, $err] = $corrupt('flip', $flip);
T::ok($ok && str_contains($err, 'authentication'), 'a flipped byte: refused (' . $err . ')');
[$ok, $err] = $corrupt('trunc', substr($blob, 0, -70000));
T::ok($ok && str_contains($err, 'truncated'), 'truncated: refused (' . $err . ')');
[$ok, $err] = $corrupt('trail', $blob . 'X');
T::ok($ok && str_contains($err, 'after the final'), 'trailing data: refused');
$hdr = offhost_read_header("{$tmp}/multi.sealed");
$tampered = str_replace('"app_version":"' . APP_VERSION . '"', '"app_version":"' . str_repeat('9', strlen(APP_VERSION)) . '"', $blob);   // not strrev(): 3.151.3 is a palindrome
[$ok, $err] = $corrupt('hdr', $tampered);
T::ok($tampered !== $blob && $ok, 'a changed header (same length) fails authentication');
[$ok, $err] = $corrupt('magic', 'NOTACOPY' . substr($blob, 8));
T::ok($ok && str_contains($err, 'not an OPNManager'), 'not a copy: refused');

T::group('Off-host copies: version compatibility');
$code = offhost_code_migrations();
T::eq(null, offhost_compatibility(['schema_latest' => end($code)]), 'an archive at this code\'s schema is compatible');
T::eq(null, offhost_compatibility(['schema_latest' => $code[0]]), 'an older archive is compatible (migrations bring it forward)');
T::ok(str_contains((string)offhost_compatibility(['schema_latest' => '9999_from_the_future.sql', 'app_version' => '99.0.0']), 'version mismatch'), 'a newer archive is refused');
file_put_contents("{$tmp}/future.bin", 'x');
offhost_encrypt_file("{$tmp}/future.bin", "{$tmp}/future.sealed", (string)$pub, ['schema_latest' => '9999_from_the_future.sql', 'app_version' => '99.0.0']);
file_put_contents("{$tmp}/k.key", $kp['secret']);
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_offhost.php', 'decrypt', "{$tmp}/future.sealed", '--key', "{$tmp}/k.key", '--out', "{$tmp}/future.out"]);
T::ok($rc === 1 && str_contains($out, 'version mismatch') && !file_exists("{$tmp}/future.out"), 'the CLI refuses a copy from a newer version');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_offhost.php', 'keygen', '--out', "{$tmp}/k.key"]);
T::ok($rc === 1 && str_contains($out, 'refusing to overwrite') && (string)file_get_contents("{$tmp}/k.key") === $kp['secret'], 'keygen never overwrites a key file');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_offhost.php', 'keygen', '--out', "{$tmp}/new.key"]);
T::ok($rc === 0 && str_contains($out, OFFHOST_PUBLIC_PREFIX) && !str_contains($out, OFFHOST_SECRET_PREFIX) && substr(sprintf('%o', fileperms("{$tmp}/new.key")), -4) === '0600',
    'keygen writes the secret key 0600 and prints only the public key');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Off-host copies: configuration and the scheduled copy');
T::ok(!offhost_save_settings(true, $dest, $kp['secret'], 3, TEST_ROOT)['ok'], 'saving a secret key as the recipient is refused');
T::ok(!offhost_save_settings(true, TEST_ROOT . '/docs', $kp['public'], 3, TEST_ROOT)['ok'], 'a destination inside the application is refused');
T::ok(!offhost_save_settings(true, "{$tmp}/missing", $kp['public'], 3, TEST_ROOT)['ok'], 'a missing destination is refused');
T::ok(offhost_save_settings(true, $dest, $kp['public'], 2, TEST_ROOT)['ok'], 'a valid configuration is saved (keep 2)');
$literal = $tmp . '/retention[1]';
mkdir($literal, 0700);
$copyName = OFFHOST_PREFIX . '2026-01-01_00-00-00' . OFFHOST_SUFFIX;
$copyPath = $literal . '/' . $copyName;
file_put_contents($copyPath, 'synthetic');
T::eq([$copyName], array_column(offhost_list($literal), 'name'), 'the destination is a literal path, not a glob');
T::ok(!offhost_valid_name($copyName . "\n"), 'a newline is not part of a backup name');
$initial = lstat($copyPath);
rename($copyPath, $literal . '/original');
file_put_contents($copyPath, 'replacement');
T::ok(!offhost_remove_copy($copyPath, $initial) && file_get_contents($copyPath) === 'replacement', 'cleanup refuses a replacement file');
symlink($copyPath, $literal . '/' . OFFHOST_PREFIX . '2026-01-02_00-00-00' . OFFHOST_SUFFIX);
T::eq([], offhost_prune($literal, 1), 'a symlink cannot displace the newest real backup');
T::ok(is_file($copyPath), 'retention leaves the real backup in place');
$admin = api_fx_user('admin');   // the restored copy needs an administrator
$names = [];
for ($i = 0; $i < 3; $i++) {
    $r = offhost_run(TEST_ROOT, ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME], APP_VERSION);
    T::ok($r['ok'], "copy " . ($i + 1) . ' written' . ($r['ok'] ? '' : ': ' . ($r['error'] ?? '')));
    $names[] = $r['name'] ?? '';
    sleep(1);
}
$left = array_column(offhost_list($dest), 'name');
T::ok(count($left) === 2 && !in_array($names[0], $left, true), 'retention keeps the newest 2 copies');
T::ok(offhost_settings()['last']['ok'] ?? false, 'the last copy is recorded');
$sealed = "{$dest}/" . $left[0];
$hd = offhost_read_header($sealed)['header'] ?? [];
T::ok(($hd['schema_latest'] ?? '') === end($code) && ($hd['app_version'] ?? '') === APP_VERSION && ($hd['recipient'] ?? '') === offhost_fingerprint((string)$pub),
    'the header records schema, version and recipient fingerprint');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_offhost.php', 'decrypt', $sealed, '--key', "{$tmp}/k.key", '--out', "{$tmp}/restored.tar.gz"]);
exec('tar -tzf ' . escapeshellarg("{$tmp}/restored.tar.gz"), $members);
T::ok($rc === 0 && (bool)preg_grep('#/database\.sql$#', $members) && (bool)preg_grep('#/env/\.env$#', $members) && (bool)preg_grep('#/keys/id_firewall_9$#', $members),
    'the CLI opens a copy into the System backup archive (database, .env, keys)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Readiness inventory: names and counts, no values');
db()->prepare("INSERT INTO integration_destinations (name, type, enabled, secrets_enc) VALUES (?, 'webhook', 1, ?)")
    ->execute(['__mr_dest_ok', opnmgr_encrypt(json_encode(['url' => 'https://hooks.example.com/SECRET-WEBHOOK-PATH-123']))]);
$okDest = (int)db()->lastInsertId();
$foreignKey = random_bytes(32);
$nonce = random_bytes(24);
db()->prepare("INSERT INTO integration_destinations (name, type, enabled, secrets_enc) VALUES (?, 'm0nitor', 1, ?)")
    ->execute(['__mr_dest_bad', 'enc:v1:' . base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt('{"token":"x"}', '', $nonce, $foreignKey))]);
$badDest = (int)db()->lastInsertId();
api_fx_on_cleanup('DELETE FROM integration_destinations WHERE id IN (?, ?)', [$okDest, $badDest]);
db()->prepare('UPDATE firewalls SET ssh_private_key = ? WHERE id = ?')->execute([opnmgr_encrypt('SSH-PRIVATE-KEY-IN-DB'), $fw['id']]);
$ready = recovery_readiness(TEST_ROOT);
$flat = json_encode($ready);
$canaryPlain = opnmgr_decrypt((string)db()->query("SELECT value FROM settings WHERE name = 'recovery_canary'")->fetchColumn());
$secrets = array_filter([(string)getenv('OPNMGR_MASTER_KEY'), DB_PASS, (string)getenv('OPNMGR_RELEASE_SIGNING_KEY'), 'SECRET-WEBHOOK-PATH-123', 'SSH-PRIVATE-KEY-IN-DB',
    'SYNTHETIC-TEST-KEY-MATERIAL', (string)$canaryPlain, $kp['secret'], substr($kp['secret'], strlen(OFFHOST_SECRET_PREFIX), 20)], fn($s) => strlen($s) >= 6);
T::ok(count($secrets) >= 7 && api_leaks_none($flat, $secrets), 'no secret, key or decrypted value appears in the inventory (' . count($secrets) . ' checked)');
$find = function (string $label) use ($ready) {
    foreach ($ready as $items) { foreach ($items as $i) { if ($i['label'] === $label) { return $i; } } }
    return null;
};
T::eq('ok', $find('Decrypt self-test (canary)')['state'] ?? null, 'the canary decrypts with the current master key');
T::ok(str_contains((string)($find('Destination secrets that decrypt')['value'] ?? ''), 'of') && ($find('Destination secrets that decrypt')['state'] ?? '') === 'fail',
    'a destination encrypted with another key is counted as not decrypting');
T::eq('5 of 5', $find('Required settings present')['value'] ?? null, 'required .env names are counted, values never shown');
T::ok(($find('Firewall SSH key files')['value'] ?? '') === '1', 'firewall key files are counted');
T::ok(($find('Code is compatible with this database')['value'] ?? '') === 'yes', 'schema and code agree');
T::ok(($find('Off-host copies')['state'] ?? '') === 'ok' && ($find('Copies at the destination')['value'] ?? '') === '2', 'off-host status is shown');
T::ok(($find('Destination')['state'] ?? '') === 'warn', 'a destination on the application\'s filesystem is flagged as not off-host');
$pg = api_req('manager_recovery.php', $admin, ['method' => 'GET', 'headers' => ['Accept' => 'text/html']]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Recovery readiness') && api_leaks_none($pg['body'], $secrets), 'the page renders for an administrator and leaks nothing');
$tech = api_fx_user('technician');
$pt = api_req('manager_recovery.php', $tech, ['method' => 'GET', 'headers' => ['Accept' => 'text/html']]);
T::ok(!str_contains($pt['body'], 'Recovery readiness'), 'a technician does not see it');
$pp = api_req('manager_recovery.php', $tech, ['post' => ['action' => 'pause', 'reason' => 'not allowed here']]);
T::ok(!instance_paused(), 'a technician cannot pause the instance');
$pp = api_req('manager_recovery.php', $admin, ['post' => ['action' => 'pause', 'reason' => 'maintenance test'], 'headers' => ['Accept' => 'text/html']]);
T::ok(instance_paused() && str_contains($pp['body'], 'This instance is paused'), 'an administrator pauses it (CSRF-checked form)');
$pp = api_req('manager_recovery.php', $admin, ['post' => ['action' => 'resume'], 'headers' => ['Accept' => 'text/html']]);
T::ok(instance_paused(), 'resume without confirming reconciliation is refused');
$pp = api_req('manager_recovery.php', $admin, ['post' => ['action' => 'resume', 'reconciled' => '1'], 'headers' => ['Accept' => 'text/html']]);
T::ok(!instance_paused(), 'resume with confirmation');
db()->exec('DELETE FROM manager_instance_lease');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Isolated restore rehearsal');
$rrDb = getenv('OPNMGR_REHEARSAL_TEST_DB') ?: DB_NAME . '_rr';
$envHash = hash_file('sha256', TEST_ROOT . '/.env');
$keysHash = hash_file('sha256', "{$keysDir}/id_firewall_9");
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', $sealed, '--db', 'opnsense_fw', '--json']);
T::ok($rc === 1 && str_contains($out, 'must start with opnsense_fw_test'), 'a non-test database is refused');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', $sealed, '--db', DB_NAME, '--json']);
T::ok($rc === 1 && str_contains($out, 'must not be the database this installation uses'), 'the database this installation uses is refused');
$beforeTables = rr_test_tables($rrDb);
file_put_contents("{$tmp}/not a backup.tar.gz", 'invalid archive');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', "{$tmp}/not a backup.tar.gz", '--db', $rrDb, '--json']);
$invalid = json_decode($out, true) ?: [];
T::ok($rc === 1 && str_contains($invalid['error'] ?? '', 'expected one database dump')
    && !isset($invalid['steps']['prepare_database']), 'an invalid archive is rejected before database preparation');
T::eq($beforeTables, rr_test_tables($rrDb), 'a rejected archive leaves the target untouched');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', $sealed, '--db', $rrDb . "\n", '--json']);
T::ok($rc === 1 && str_contains($out, 'must start with opnsense_fw_test'), 'a trailing newline in the target is refused');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', $sealed, '--db', $rrDb, '--json']);
T::ok($rc === 1 && str_contains($out, 'needs --key'), 'a sealed copy without the key is refused');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', "{$tmp}/flip.sealed", '--key', "{$tmp}/k.key", '--db', $rrDb, '--json']);
T::ok($rc === 1, 'a corrupt copy is refused');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', "{$tmp}/future.sealed", '--key', "{$tmp}/k.key", '--db', $rrDb, '--json']);
T::ok($rc === 1 && str_contains($out, 'version mismatch'), 'a copy from a newer version is refused');
[$rc, $out] = mr_run([TEST_ROOT . '/scripts/manager_restore_rehearsal.php', '--archive', $sealed, '--key', "{$tmp}/k.key", '--db', $rrDb, '--json']);
$rep = json_decode($out, true) ?: [];
$v = $rep['steps']['verify'] ?? [];
T::ok($rc === 0 && !empty($rep['ok']), 'the rehearsal passes on a sealed copy (' . ($rep['error'] ?? 'ok') . ')');
T::ok(!empty($v['paused']) && !empty($v['dispatch_refused']) && !empty($v['queue']['held']), 'the restored copy starts paused and cannot dispatch');
T::ok(($v['queue']['pending'] ?? 0) >= 0 && ($v['queue']['sent'] ?? 0) >= 1, 'the restored queue is inspected (the command sent before the backup is in it, held)');
T::eq('ok', $v['canary'] ?? null, 'the archive master key decrypts the canary');
T::ok(($v['roles']['admin'] ?? 0) >= 1 && isset($v['scopes_loaded']), 'roles and customer scopes load');
T::ok(!empty($rep['steps']['render']['ok']) && !empty($rep['steps']['render']['paused_banner']), 'System backup > Recovery renders in the restored copy, showing it paused');
T::ok(!empty($rep['newest_data_at']) && is_int($rep['max_potential_data_loss_seconds'] ?? null), 'the newest data timestamp and the maximum potential data loss are reported');
T::ok(is_float($rep['elapsed_seconds'] ?? null) || is_int($rep['elapsed_seconds'] ?? null), 'elapsed time is reported: ' . ($rep['elapsed_seconds'] ?? '?') . ' s');
T::ok(count($rep['manual_steps'] ?? []) >= 6, 'manual steps are listed');
T::ok(api_leaks_none($out, $secrets), 'the report carries no secret');
$left = (int)rr_test_tables($rrDb);
T::eq(0, $left, 'the rehearsal database is emptied or dropped afterwards');
T::ok(!instance_paused(), 'the live (test) database was not paused by the rehearsal');
T::eq($envHash, hash_file('sha256', TEST_ROOT . '/.env'), 'the application .env is untouched');
T::eq($keysHash, hash_file('sha256', "{$keysDir}/id_firewall_9"), 'the key directory is untouched');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Restore over the live database: paused, files never silently overwritten');
$b = sysbackup_create(TEST_ROOT, ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME], APP_VERSION);
$res = sysbackup_restore_database(sysbackup_dir() . '/' . $b['name'], ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME]);
T::ok($res['ok'] && instance_paused(), 'a restore leaves the instance paused');
T::ok(str_contains(implode(' ', $res['auth_notes'] ?? []), 'paused'), 'and says so');
$steps = sysbackup_manual_restore_steps($b['name'], TEST_ROOT);
T::ok(str_contains($steps, '.pre-restore-') && str_contains($steps, '--backup=numbered') && str_contains($steps, 'different OPNMGR_MASTER_KEY'),
    'the manual steps keep the current .env and keys and warn about a different master key');
T::eq($envHash, hash_file('sha256', TEST_ROOT . '/.env'), 'the restore did not touch .env');
instance_set_paused(false, 'test', 'test');

/** Tables left in the rehearsal database (0 when it was dropped). */
function rr_test_tables(string $name): int
{
    $s = db()->prepare('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?');
    $s->execute([$name]);
    return (int)$s->fetchColumn();
}

exit(T::summary());
