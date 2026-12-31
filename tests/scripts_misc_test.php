<?php
/**
 * Maintenance scripts and three scheduled jobs that no suite ran: scripts/create_admin.php, auto_reset_stale_agents.php,
 * pin_host_keys.php, check_agent_install.php, agent_rollout.php, add_ai_provider.php, cleanup_legacy_endpoints.php,
 * fetch_logs.php, create_opnmgr_alias.php, enable_ping.php, and cron/security_feed_refresh.php,
 * cron/connect_process_inbound.php, cron/connect_sync.php.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/scripts_misc_test.php
 *
 * Each script runs as its own PHP process (tests/lib/cli_jobs.php). ssh, ssh-keyscan, ssh-keygen and curl are stubs
 * first on PATH that record their arguments; where a script waits for an agent, this suite answers the queued command
 * the way an agent would. Nothing reaches a firewall or the network: the feed job is only given a feed whose URL is
 * refused before any connection, Connect sync runs with the kill switch on, and the paths that would contact a firewall
 * API or a public service are not run.
 *
 * Regressions pinned here (fixed with this suite):
 *  - create_admin.php refused a short password, a bad address, a duplicate name or an unreachable database with
 *    exit("message"), which exits 0: a caller checking the status saw every refusal as success.
 *  - create_opnmgr_alias.php did the same with die().
 *  - check_agent_install.php called opnmgr_agent_download_url() without loading inc/agent_version.php, so the report
 *    died with a fatal error (exit 255) exactly when it found a broken install and went to print the repair command.
 *  - fetch_logs.php put the firewall's recorded address into the ssh command line unquoted, so an address such as
 *    "198.51.100.1;cmd" ran cmd on the manager.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once __DIR__ . '/lib/cli_jobs.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$scratch = api_fx_tmpdir('scriptsmisc');
$stub = job_stub_dir($scratch . '/bin', [
    'ssh'         => 'if [ -f ' . escapeshellarg("$scratch/bin/ssh_fail") . ' ]; then exit 255; fi; echo "fetched line"; exit 0',
    'ssh-keyscan' => 'cat ' . escapeshellarg("$scratch/bin/keyscan") . ' 2>/dev/null; exit 0',
    'ssh-keygen'  => 'cat ' . escapeshellarg("$scratch/bin/keygen") . ' 2>/dev/null; exit 0',
    'curl'        => 'cat ' . escapeshellarg("$scratch/bin/curl_out") . ' 2>/dev/null; exit 0',
]);
$env = ['PATH' => $stub . ':' . getenv('PATH')];
$tag = api_fx_tag();
$madeUsers = [];
$savedAi = db()->query('SELECT id, is_active FROM ai_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$madeUsers, $savedAi, $tag) {
    foreach ($madeUsers as $u) {
        db()->prepare('DELETE FROM users WHERE username = ?')->execute([$u]);
    }
    db()->exec("DELETE FROM ai_settings WHERE provider LIKE 'zzcov%'");
    foreach ($savedAi as $id => $a) {
        db()->prepare('UPDATE ai_settings SET is_active = ? WHERE id = ?')->execute([$a, $id]);
    }
    db()->prepare('DELETE FROM security_feed_providers WHERE slug LIKE ?')->execute([str_replace('_', '\\_', $tag) . '%']);
    db()->prepare('DELETE FROM connect_keys WHERE kid LIKE ?')->execute([str_replace('_', '\\_', $tag) . '%']);
    db()->prepare('DELETE FROM connect_replay WHERE namespace = ?')->execute(['zzcov']);
    db()->prepare('DELETE FROM connect_connections WHERE peer_display_name = ?')->execute([$tag]);
});

/** Run a script with input on stdin. */
function misc_run_stdin(string $script, array $args, string $stdin, array $env): array {
    $p = proc_open(array_merge([PHP_BINARY, TEST_ROOT . '/' . $script], $args), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes, TEST_ROOT, array_merge(getenv(), ['DB_NAME' => (string)getenv('DB_NAME')], $env));
    fwrite($pipes[0], $stdin);
    fclose($pipes[0]);
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return ['code' => proc_close($p), 'out' => $out, 'err' => $err];
}

/** Start a script in the background; misc_finish() collects it. */
function misc_start(string $script, array $args, array $env): array {
    $p = proc_open(array_merge([PHP_BINARY, TEST_ROOT . '/' . $script], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes, TEST_ROOT, array_merge(getenv(), ['DB_NAME' => (string)getenv('DB_NAME')], $env));
    return [$p, $pipes];
}
function misc_finish(array $h): array {
    [$p, $pipes] = $h;
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return ['code' => proc_close($p), 'out' => $out, 'err' => $err];
}
/** Wait for a command of $action queued for $fw after $after, then answer it as the agent would. */
function misc_answer(int $fw, string $action, int $after, string $result, string $status = 'completed'): ?int {
    for ($i = 0; $i < 150; $i++) {
        $id = db()->query("SELECT id FROM firewall_commands WHERE firewall_id = {$fw} AND action = " . db()->quote($action) . " AND id > {$after} ORDER BY id DESC LIMIT 1")->fetchColumn();
        if ($id) {
            db()->prepare('UPDATE firewall_commands SET status = ?, result = ?, completed_at = NOW() WHERE id = ?')->execute([$status, $result, $id]);
            return (int)$id;
        }
        usleep(100000);
    }
    return null;
}
$maxCmd = fn(): int => (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM firewall_commands')->fetchColumn();

// ---------------------------------------------------------------------------------------------------------------
T::group('create_admin.php: refusals exit non-zero, a valid request creates an administrator');
$name = $tag . '_adm';
$madeUsers[] = $name;
$r = job_run('scripts/create_admin.php', [$name, 'admin@example.com', 'short'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'at least 12 characters'), 'a short password is refused with a non-zero status (it exited 0)');
$r = job_run('scripts/create_admin.php', [$name, 'not-an-address', 'correct horse battery staple'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'is not a valid email address'), 'an invalid email address is refused');
$r = misc_run_stdin('scripts/create_admin.php', [], "{$name}\nadmin@example.com\none password here\nanother password\n", $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Passwords do not match'), 'interactively, a confirmation that differs is refused');
$r = misc_run_stdin('scripts/create_admin.php', [], "\n\n\n\n", $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Usage: php scripts/create_admin.php'), 'an empty name and password print the usage');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM users WHERE username = ' . db()->quote($name))->fetchColumn(), 'none of those created an account');
$r = misc_run_stdin('scripts/create_admin.php', [], "{$name}\nadmin@example.com\ncorrect horse battery staple\ncorrect horse battery staple\n", $env);
$u = db()->query('SELECT role, email, password FROM users WHERE username = ' . db()->quote($name))->fetch(PDO::FETCH_ASSOC);
T::ok($r['code'] === 0 && str_contains($r['out'], "Created administrator '{$name}'"), 'the interactive form creates the administrator');
T::ok($u && $u['role'] === 'admin' && $u['email'] === 'admin@example.com' && password_verify('correct horse battery staple', $u['password']),
      'as an admin with the email given and a password hash that verifies');
T::ok(str_contains($r['out'], 'User Guide'), 'and reports building the in-app User Guide');
$r = job_run('scripts/create_admin.php', [$name, '', 'correct horse battery staple'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], "A user named '{$name}' already exists"), 'a second account of the same name is refused');

// ---------------------------------------------------------------------------------------------------------------
T::group('auto_reset_stale_agents.php');
api_fx_setting('server_url', 'https://manager.example.com');
api_fx_setting('auto_reset_stale_agents_enabled', '0');
$stale = api_fx_firewall('stale', null, ['wan_ip' => '198.51.100.31', 'agent_version' => '1.9.3']);
db()->prepare('UPDATE firewalls SET last_checkin = NOW() - INTERVAL 5000 DAY, hostname = ? WHERE id = ?')->execute(['stale-' . substr(md5($tag), 0, 8) . '.example.com', $stale['id']]);
$restore = job_save_task_rows(['auto_reset_stale_agents']);
$r = job_run('scripts/auto_reset_stale_agents.php', ['--threshold=110000', '--verbose'], $env);
$st = db()->query("SELECT status FROM firewalls WHERE id = {$stale['id']}")->fetchColumn();
T::ok($r['code'] === 0 && str_contains($r['out'], "Stale agent detected: stale-"), 'a firewall silent past the threshold is reported as stale');
T::eq('offline', $st, 'and, silent for more than a day, marked offline');
T::ok(str_contains($r['out'], 'Automatic reset is disabled'), 'with automatic reset off (the default) nothing is reset');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$stale['id']}")->fetchColumn(), 'and nothing is queued');

db()->prepare("UPDATE firewalls SET status = 'online' WHERE id = ?")->execute([$stale['id']]);
$r = job_run('scripts/auto_reset_stale_agents.php', ['--force-firewall-id=' . $stale['id'], '--dry-run'], $env);
T::ok(str_contains($r['out'], 'DRY RUN: Would mark firewall') && str_contains($r['out'], 'DRY RUN: Would queue emergency reset'), 'a dry run says what it would do');
T::eq('online', db()->query("SELECT status FROM firewalls WHERE id = {$stale['id']}")->fetchColumn(), 'and changes nothing');

$home = "$scratch/home";
mkdir("$home/.ssh", 0700, true);
file_put_contents("$home/.ssh/opnsense_key", 'k');
$r = job_run('scripts/auto_reset_stale_agents.php', ['--force-firewall-id=' . $stale['id'], '--verbose'], $env + ['HOME' => $home]);
$cmd = db()->query("SELECT action, is_raw FROM firewall_commands WHERE firewall_id = {$stale['id']} ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($cmd && $cmd['action'] === 'agent_restart' && (int)$cmd['is_raw'] === 0, 'an operator-forced reset queues the catalogue agent_restart action, not raw shell');
$sshCalls = preg_grep('/^ssh /', job_stub_calls($stub));
$first = (string)reset($sshCalls);
T::ok(str_contains($first, 'BatchMode=yes') && str_contains($first, "-i {$home}/.ssh/opnsense_key") && str_contains($first, 'root@stale-'),
      'then it tries the reinstall over SSH with the key, non-interactively, to the hostname first');
T::ok(str_contains(implode("\n", job_stub_calls($stub)), 'https://manager.example.com/reinstall_agent.php'), 'the reinstall command calls back to this manager\'s configured host');
T::ok(str_contains($r['out'], 'Successfully executed SSH reset'), 'and reports the SSH reset');
$r = job_run('scripts/auto_reset_stale_agents.php', ['--force-firewall-id=' . $stale['id'], '--verbose'], $env + ['HOME' => $home]);
T::ok(str_contains($r['out'], 'Agent restart already queued'), 'a second run does not queue the restart twice');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$stale['id']} AND action = 'agent_restart'")->fetchColumn(), 'one restart in the queue');
touch("$stub/ssh_fail");
// A short relative marker (the job runs in the project root): under the coverage runner the scratch path is too long
// for the hostname column.
$pwned = 'pwned-' . bin2hex(random_bytes(3));
db()->prepare('UPDATE firewalls SET hostname = ? WHERE id = ?')->execute(['bad host;touch ' . $pwned, $stale['id']]);
@unlink("$stub/calls.log");
$r = job_run('scripts/auto_reset_stale_agents.php', ['--force-firewall-id=' . $stale['id'], '--verbose'], $env + ['HOME' => $home]);
$sshCalls = array_values(preg_grep('/^ssh /', job_stub_calls($stub)));
T::ok(count($sshCalls) === 1 && str_contains($sshCalls[0], 'root@198.51.100.31'), 'a hostname that is not a host name is skipped; only the WAN address is tried');
T::ok(!file_exists(TEST_ROOT . '/' . $pwned) && str_contains($r['out'], 'Failed to reset agent via SSH'), 'nothing in it runs, and the failed SSH reset is reported');
@unlink(TEST_ROOT . '/' . $pwned);
@unlink("$stub/ssh_fail");
$restore();

// ---------------------------------------------------------------------------------------------------------------
T::group('pin_host_keys.php: keys are pinned only when the agent vouches for them');
$r = job_run('scripts/pin_host_keys.php', [], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], '--firewall <id>'), 'without a target it prints the usage');
$r = job_run('scripts/pin_host_keys.php', ['--firewall=999999999'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'No matching firewall'), 'an unknown firewall is refused');
$noaddr = api_fx_firewall('noaddr', null, ['ip_address' => '0.0.0.0']);
$r = job_run('scripts/pin_host_keys.php', ['--firewall=' . $noaddr['id']], $env);
T::ok(str_contains($r['out'], 'no usable address recorded; skipped'), 'a firewall with only 0.0.0.0 recorded is skipped, not scanned');
$pin = api_fx_firewall('pin', null, ['ip_address' => '198.51.100.41']);
$after = $maxCmd();
$r = job_run('scripts/pin_host_keys.php', ['--firewall=' . $pin['id'], '--timeout=0'], $env);
T::ok(str_contains($r['out'], 'NO ANSWER from the agent - nothing pinned'), 'without an answer from the agent nothing is pinned (no trust on first use)');
T::eq('ssh_host_keys', db()->query("SELECT action FROM firewall_commands WHERE firewall_id = {$pin['id']} AND id > {$after}")->fetchColumn(), 'the question goes to the agent as the read-only ssh_host_keys action');

file_put_contents("$stub/keyscan", "198.51.100.41 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPINTEST\n");
file_put_contents("$stub/keygen", "256 SHA256:GoodFingerprint0123456789abcdefABCDEF/+xyz 198.51.100.41 (ED25519)\n");
$after = $maxCmd();
$h = misc_start('scripts/pin_host_keys.php', ['--firewall=' . $pin['id'], '--timeout=60'], $env);
misc_answer($pin['id'], 'ssh_host_keys', $after, "256 SHA256:GoodFingerprint0123456789abcdefABCDEF/+xyz root@fw (ED25519)\n");
$r = misc_finish($h);
T::ok($r['code'] === 0 && preg_match('/198\.51\.100\.41\s+PIN\s+SHA256:GoodFingerprint/', $r['out']), 'a scanned key the firewall reports itself is marked PIN');
T::ok(str_contains($r['out'], '1 key(s) would be pinned') && str_contains($r['out'], 'Nothing written'), 'without --apply nothing is written');
$after = $maxCmd();
$h = misc_start('scripts/pin_host_keys.php', ['--firewall=' . $pin['id'], '--timeout=60'], $env);
misc_answer($pin['id'], 'ssh_host_keys', $after, "256 SHA256:SomethingElseEntirely000000000000000000000 root@fw (ED25519)\n");
$r = misc_finish($h);
T::ok($r['code'] === 2 && str_contains($r['out'], 'REJECT') && str_contains($r['out'], 'Investigate before pinning'),
      'a scanned key the firewall does not report is rejected and the run exits 2');
file_put_contents("$stub/keyscan", '');
$after = $maxCmd();
$h = misc_start('scripts/pin_host_keys.php', ['--firewall=' . $pin['id'], '--timeout=60'], $env);
misc_answer($pin['id'], 'ssh_host_keys', $after, "256 SHA256:GoodFingerprint0123456789abcdefABCDEF/+xyz root@fw (ED25519)\n");
$r = misc_finish($h);
T::ok((bool)preg_match('/198\.51\.100\.41\s+unreachable/', $r['out']), 'an address that answers no scan is reported unreachable');

// ---------------------------------------------------------------------------------------------------------------
T::group('check_agent_install.php: report and probe');
$ok = api_fx_firewall('instok');
$broken = api_fx_firewall('instbroken');
$pend = api_fx_firewall('instpend');
$unk = api_fx_firewall('instunk');
$ins = db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, status, action, result, created_at, completed_at)
                      VALUES (?, 'probe', 'probe', ?, 'agent_install_verify', ?, NOW(), NOW())");
$ins->execute([$ok['id'], 'completed', "OPNMGR_INSTALL_PROBE_V1\nplugin_hook=OK\nrc_script=OK\nrc_enable=YES\n"]);
$ins->execute([$broken['id'], 'completed', "OPNMGR_INSTALL_PROBE_V1\n/usr/local/etc/rc.d/opnmanager_agent=MISSING\nrc_enable=YES\n"]);
$ins->execute([$pend['id'], 'pending', null]);
$ins->execute([$unk['id'], 'failed', 'timeout']);
$r = job_run('scripts/check_agent_install.php', [], $env);
$line = function (string $host) use ($r): string { $m = preg_grep('/\s' . preg_quote($host, '/') . '\s/', explode("\n", $r['out'])); return $m ? (string)reset($m) : ''; };
T::eq(1, $r['code'], 'a broken install makes the report exit 1 (it died with a fatal error, 255, before printing the repair)');
T::ok(preg_match('/^\s+OK\s/', $line($ok['hostname'])) && str_contains($line($ok['hostname']), 'verified by probe'), 'a passing probe is OK, verified by probe');
T::ok(preg_match('/^\s+BROKEN\s/', $line($broken['hostname'])) && str_contains($line($broken['hostname']), 'missing: /usr/local/etc/rc.d/opnmanager_agent (service enabled anyway)'),
      'a probe with a missing file is BROKEN and names it');
T::ok(preg_match('/^\s+PENDING\s/', $line($pend['hostname'])) === 1, 'a queued probe is PENDING');
T::ok(preg_match('/^\s+UNKNOWN\s/', $line($unk['hostname'])) && str_contains($line($unk['hostname']), 're-run with --probe'), 'a failed probe is UNKNOWN');
T::ok(str_contains($r['out'], 'To repair a broken install') && str_contains($r['out'], 'https://manager.example.com'), 'the repair instructions use this manager\'s URL');
$r = job_run('scripts/check_agent_install.php', ['--json'], $env);
$j = json_decode($r['out'], true);
$byHost = array_column($j['firewalls'] ?? [], 'state', 'hostname');
T::ok($r['code'] === 1 && ($byHost[$broken['hostname']] ?? '') === 'BROKEN' && ($byHost[$ok['hostname']] ?? '') === 'OK' && isset($j['affected_releases']['1.5.5']),
      '--json reports the same states and the affected releases');
$after = $maxCmd();
$r = job_run('scripts/check_agent_install.php', ['--probe'], $env);
$probed = db()->query("SELECT firewall_id FROM firewall_commands WHERE action = 'agent_install_verify' AND id > {$after}")->fetchAll(PDO::FETCH_COLUMN);
T::ok($r['code'] === 0 && in_array((string)$unk['id'], array_map('strval', $probed), true), '--probe queues a probe on the firewall whose state is UNKNOWN');
T::ok(!in_array((string)$ok['id'], array_map('strval', $probed), true) && !in_array((string)$broken['id'], array_map('strval', $probed), true),
      'and not on firewalls whose state is already known');
db()->exec("DELETE FROM firewall_commands WHERE action = 'agent_install_verify' AND id > {$after}");

// ---------------------------------------------------------------------------------------------------------------
T::group('agent_rollout.php: pilots and stages');
foreach (['agent_rollout_stage', 'agent_rollout_version'] as $s) {
    $v = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $v->execute([$s]);
    $cur = $v->fetchColumn();
    api_fx_setting($s, $cur === false ? null : (string)$cur);
}
$behind = api_fx_firewall('rollout', null, ['agent_version' => '0.0.1']);
$r = job_run('scripts/agent_rollout.php', ['--help'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], '--stage fleet --apply'), '--help prints the usage from the file header');
$r = job_run('scripts/agent_rollout.php', ['--pilot', (string)$behind['id']], $env);
T::ok(str_contains($r['out'], 'Set pilot on 1 firewall(s): ' . $behind['id']), '--pilot marks the firewall');
T::eq(1, (int)db()->query("SELECT agent_rollout_pilot FROM firewalls WHERE id = {$behind['id']}")->fetchColumn(), 'in the database');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.rollout.pilot' AND message LIKE " . db()->quote('%' . $behind['id'] . '%'))->fetchColumn() >= 1, 'and the change is audited');
$r = job_run('scripts/agent_rollout.php', ['--stage', 'pilot'], $env);
T::ok((bool)preg_match('/OFFER\s+fw' . $behind['id'] . '\s.*\(pilot\)/', $r['out']) && str_contains($r['out'], 'Nothing changed'), 'a dry run of stage pilot shows the pilot would be offered, and changes nothing');
$pfs = api_fx_firewall('rolloutpf', null, ['agent_version' => '0.0.1', 'platform_family' => 'pfsense', 'agent_flavor' => 'pfsense-agent']);
$r = job_run('scripts/agent_rollout.php', ['--stage', 'fleet'], $env);
T::ok(str_contains($r['out'], 'fw' . $behind['id'] . ' ') && !str_contains($r['out'], 'fw' . $pfs['id'] . ' '), 'a pfSense firewall is not listed: it has its own agent and update offer');
$r = job_run('scripts/agent_rollout.php', ['--stage', 'everyone'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], "unknown stage 'everyone'"), 'an unknown stage is refused');
$r = job_run('scripts/agent_rollout.php', ['--stage', 'held', '--apply'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], "is now at stage 'held'"), 'stage held is applied');
T::eq('held', db()->query("SELECT value FROM settings WHERE name = 'agent_rollout_stage'")->fetchColumn(), 'and stored');
$r = job_run('scripts/agent_rollout.php', [], $env);
T::ok(str_contains($r['out'], 'Rollout stage           : held') && str_contains($r['out'], 'Nothing is being offered'), 'the status shows the stage and that nothing is offered');
$r = job_run('scripts/agent_rollout.php', ['--unpilot', (string)$behind['id']], $env);
T::eq(0, (int)db()->query("SELECT agent_rollout_pilot FROM firewalls WHERE id = {$behind['id']}")->fetchColumn(), '--unpilot clears the mark');
$r = job_run('scripts/agent_rollout.php', ['--pilot', 'x,y'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'no firewall ids given'), 'a pilot list with no ids is refused');

// ---------------------------------------------------------------------------------------------------------------
T::group('add_ai_provider.php: keys from stdin, stored encrypted');
$prov = 'zzcov' . substr(preg_replace('/[^a-z]/', '', md5($tag) . 'abcdefgh'), 0, 6);
$r = job_run('scripts/add_ai_provider.php', [], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Usage:'), 'without a provider and model it prints the usage and exits 1');
$r = job_run('scripts/add_ai_provider.php', ['--help'], $env);
T::eq(0, $r['code'], '--help exits 0');
$r = job_run('scripts/add_ai_provider.php', ['--provider', 'Bad-Name1', '--model', 'm'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'lowercase name'), 'a provider name that is not lowercase letters is refused');
$r = misc_run_stdin('scripts/add_ai_provider.php', ['--provider', $prov, '--model', 'model-a'], "\n", $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'no key supplied'), 'an empty key is refused');
$secret = 'sk-test-' . bin2hex(random_bytes(10));
$r = misc_run_stdin('scripts/add_ai_provider.php', ['--provider', $prov, '--model', 'model-a', '--activate'], $secret . "\n", $env);
$row = db()->query('SELECT api_key, model, is_active FROM ai_settings WHERE provider = ' . db()->quote($prov))->fetch(PDO::FETCH_ASSOC);
T::ok($r['code'] === 0 && str_contains($r['out'], "Added {$prov} (model-a)"), 'the provider is added');
T::ok(!str_contains($r['out'], $secret) && str_contains($r['out'], 'ending ' . substr($secret, -4)), 'the key is never echoed, only its length and last four characters');
T::ok($row && !str_contains((string)$row['api_key'], $secret) && opnmgr_decrypt((string)$row['api_key']) === $secret, 'and stored encrypted');
T::ok($row && (int)$row['is_active'] === 1 && (int)db()->query('SELECT COUNT(*) FROM ai_settings WHERE is_active = 1')->fetchColumn() === 1, '--activate makes it the only active provider');
$r = misc_run_stdin('scripts/add_ai_provider.php', ['--provider', $prov, '--model', 'model-b'], "sk-second-key-0000\n", $env);
$row = db()->query('SELECT api_key, model FROM ai_settings WHERE provider = ' . db()->quote($prov))->fetch(PDO::FETCH_ASSOC);
T::ok(str_contains($r['out'], "Updated {$prov} (model-b)") && $row['model'] === 'model-b' && opnmgr_decrypt((string)$row['api_key']) === 'sk-second-key-0000',
      'running it again replaces the key and model of the same provider');

// ---------------------------------------------------------------------------------------------------------------
T::group('cleanup_legacy_endpoints.php: removes only the listed files');
$root = "$scratch/docroot";
mkdir($root);
foreach (['emergency_fix.php', 'selfheal_trigger.php', 'login.php'] as $f) {
    file_put_contents("$root/$f", '<?php');
}
$r = job_run('scripts/cleanup_legacy_endpoints.php', ['--dry-run', "--root={$root}"], $env);
T::ok(str_contains($r['out'], "would remove {$root}/emergency_fix.php") && str_contains($r['out'], '[dry run] 2 removed'), 'a dry run lists the two legacy endpoints present');
T::ok(is_file("$root/emergency_fix.php") && is_file("$root/selfheal_trigger.php"), 'and removes nothing');
$r = job_run('scripts/cleanup_legacy_endpoints.php', ["--root={$root}"], $env);
clearstatcache();
T::ok($r['code'] === 0 && !is_file("$root/emergency_fix.php") && !is_file("$root/selfheal_trigger.php"), 'a real run removes them');
T::ok(is_file("$root/login.php"), 'and leaves every other file alone');
$r = job_run('scripts/cleanup_legacy_endpoints.php', ["--root={$root}/missing"], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Document root not found'), 'a document root that does not exist is refused');

// ---------------------------------------------------------------------------------------------------------------
T::group('fetch_logs.php: the recorded address cannot reach the shell');
$r = job_run('scripts/fetch_logs.php', ['999999999'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Error: Firewall not found'), 'an unknown firewall is refused');
$lf = api_fx_firewall('logs');
if (!file_exists("/etc/opnmgr/keys/id_firewall_{$lf['id']}")) {
    $r = job_run('scripts/fetch_logs.php', [(string)$lf['id']], $env);
    T::ok($r['code'] === 1 && str_contains($r['out'], 'SSH key not found'), 'a firewall without an SSH key is refused before anything runs');
}
$drv = "$scratch/fetch_driver.php";
file_put_contents($drv, "<?php\n\$_SERVER['SCRIPT_FILENAME'] = __FILE__;\nrequire " . var_export(TEST_ROOT . '/scripts/fetch_logs.php', true) . ";\n"
    . "\$ok = fetchLogType(['id' => 1, 'ip_address' => '198.51.100.50'], '/tmp/key file', 'filter', 25);\n"
    . "\$bad = fetchLogType(['id' => 1, 'ip_address' => '198.51.100.50;touch " . $scratch . "/injected'], '/tmp/k', 'filter', 25);\n"
    . "\$unknown = fetchLogType(['id' => 1, 'ip_address' => '198.51.100.50'], '/tmp/k', 'nonsense', 25);\n"
    . "echo json_encode(['ok' => \$ok, 'bad' => \$bad, 'unknown' => \$unknown, 'gz' => array_keys(compressLogs(['a' => 'x', 'b' => 'Log not available', 'c' => '']))]);\n");
@unlink("$stub/calls.log");
$d = job_run($drv, [], $env);
$j = json_decode($d['out'], true);
$calls = array_values(preg_grep('/^ssh /', job_stub_calls($stub)));
T::eq('fetched line', $j['ok'] ?? null, 'a valid address is fetched over ssh');
T::ok(count($calls) === 1 && str_contains($calls[0], '-i /tmp/key file') && str_contains($calls[0], 'root@198.51.100.50 tail -n 25 /var/log/filter.log'),
      'with the key path and the remote command passed as single arguments');
T::ok(is_array($j) && array_key_exists('bad', $j) && $j['bad'] === null && !file_exists("$scratch/injected"), 'an address carrying shell syntax is refused and nothing in it runs (it used to run)');
T::ok(is_array($j) && array_key_exists('unknown', $j) && $j['unknown'] === null, 'an unknown log type fetches nothing');
T::eq(['a'], $j['gz'] ?? null, 'only real log content is compressed ("Log not available" and empty are dropped)');

// ---------------------------------------------------------------------------------------------------------------
T::group('create_opnmgr_alias.php and enable_ping.php: refusals');
$r = job_run('scripts/create_opnmgr_alias.php', [], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Usage: php create_opnmgr_alias.php'), 'without a firewall id it prints the usage and exits 1 (it exited 0)');
file_put_contents("$stub/curl_out", "<html>rate limited</html>");
$r = job_run('scripts/create_opnmgr_alias.php', ['1'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Could not determine OPNManager server IP'), 'an answer that is not an address is refused');
file_put_contents("$stub/curl_out", "203.0.113.9\n");
$r = job_run('scripts/create_opnmgr_alias.php', ['999999999'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'Firewall ID 999999999 not found'), 'an unknown firewall is refused');
if (!is_dir('/usr/local/opnsense/mvc/app/models')) {
    $r = job_run('scripts/enable_ping.php', [], $env);
    T::ok($r['code'] === 1 && str_contains($r['out'], 'must run on an OPNsense firewall'), 'enable_ping.php refuses to run anywhere but a firewall');
}

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/security_feed_refresh.php');
$restore = job_save_task_rows(['security_feed_refresh', 'connect_process_inbound', 'connect_sync']);
$others = db()->query("SELECT id, next_refresh_at FROM security_feed_providers WHERE enabled = 1")->fetchAll(PDO::FETCH_KEY_PAIR);
foreach (array_keys($others) as $id) {   // only this suite's feed may be due: the others would download
    db()->prepare('UPDATE security_feed_providers SET next_refresh_at = NOW() + INTERVAL 1 DAY WHERE id = ?')->execute([$id]);
}
$geo = db()->query("SELECT id, enabled FROM security_feed_providers WHERE data_types LIKE '%geo%'")->fetchAll(PDO::FETCH_KEY_PAIR);
db()->exec("UPDATE security_feed_providers SET enabled = 0 WHERE data_types LIKE '%geo%'");
api_fx_setting('security_feeds_enabled', '1');
db()->prepare("INSERT INTO security_feed_providers (slug, builtin, name, category, data_types, format, source_url, enabled, next_refresh_at)
               VALUES (?, 0, ?, 'reputation', 'ipv4', 'plain', 'http://192.0.2.10/drop.txt', 1, NULL)")
    ->execute([$tag . '_feed', $tag . ' feed']);
$feedId = (int)db()->lastInsertId();
job_reset_task('security_feed_refresh');
$r = job_run('cron/security_feed_refresh.php', [], $env);
$t = job_task('security_feed_refresh');
T::ok($r['code'] === 0 && str_contains($r['out'], "feed {$feedId}: failed") && str_contains($r['out'], 'only https'),
      'a due feed is refreshed, and one with a plain http URL fails before any connection');
T::ok(($t['last_status'] ?? '') === 'ok' && str_contains((string)$t['last_message'], 'failed 1'), 'the run is recorded ok (the feed keeps its last-known-good data) with the count of failures');
T::ok((int)db()->query("SELECT COUNT(*) FROM security_feed_providers WHERE builtin = 1 AND slug = 'spamhaus-drop-v4'")->fetchColumn() === 1, 'the built-in feed catalogue is present after the run');
api_fx_setting('security_feeds_enabled', '0');
$r = job_run('cron/security_feed_refresh.php', [], $env);
T::ok(!str_contains($r['out'], "feed {$feedId}:") && str_contains($r['out'], 'updated 0'), 'with feeds switched off, no feed is refreshed');
foreach ($others as $id => $next) {
    db()->prepare('UPDATE security_feed_providers SET next_refresh_at = ? WHERE id = ?')->execute([$next, $id]);
}
foreach ($geo as $id => $en) {
    db()->prepare('UPDATE security_feed_providers SET enabled = ? WHERE id = ?')->execute([$en, $id]);
}

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/connect_process_inbound.php and cron/connect_sync.php');
api_fx_setting('connect_enabled', '0');
job_reset_task('connect_process_inbound');
$r = job_run('cron/connect_process_inbound.php', [], $env);
$t = job_task('connect_process_inbound');
T::ok($r['code'] === 0 && ($t['last_status'] ?? '') === 'ok' && ($t['last_message'] ?? '') === 'Connect disabled', 'with Connect off, the inbound job records "Connect disabled" and does nothing');
$r = job_run('cron/connect_sync.php', [], $env);
T::ok(str_contains($r['out'], 'sent 0, unchanged 0, failed 0, skipped 0') && (job_task('connect_sync')['last_status'] ?? '') === 'ok', 'with Connect off, sync sends nothing');

api_fx_setting('connect_enabled', '1');
api_fx_setting('connect_kill_switch', '1');
db()->prepare("INSERT INTO connect_connections (uuid, role, state, peer_display_name) VALUES (?, 'initiator', 'suspended', ?)")
    ->execute([sprintf('%08x-0000-4000-8000-%012x', random_int(0, 0xffffffff), random_int(0, 0xffffffffffff)), $tag]);
$conn = (int)db()->lastInsertId();
$key = db()->prepare("INSERT INTO connect_keys (connection_id, owner, kid, state, public_jwk, private_key_enc, retire_after) VALUES (?, 'local', ?, ?, '{}', 'a8ck1.secret', ?)");
$key->execute([$conn, $tag . '_old', 'retiring', time() - 60]);
$key->execute([$conn, $tag . '_later', 'retiring', time() + 3600]);
db()->prepare('INSERT INTO connect_replay (namespace, value_hash, expires_at) VALUES (?, ?, ?), (?, ?, ?)')
    ->execute(['zzcov', hash('sha256', 'old'), time() - 600, 'zzcov', hash('sha256', 'fresh'), time() + 600]);
$r = job_run('cron/connect_process_inbound.php', [], $env);
$keys = db()->query('SELECT kid, state, private_key_enc FROM connect_keys WHERE connection_id = ' . $conn)->fetchAll(PDO::FETCH_UNIQUE);
T::ok($r['code'] === 0 && str_contains($r['out'], 'keys retired') && ($job = job_task('connect_process_inbound')) && $job['last_status'] === 'ok', 'with Connect on, the inbound job runs and is recorded ok');
T::ok(($keys[$tag . '_old']['state'] ?? '') === 'retired' && array_key_exists('private_key_enc', $keys[$tag . '_old'] ?? []) && $keys[$tag . '_old']['private_key_enc'] === null, 'a local key past its retire time is retired and its private key wiped');
T::ok(($keys[$tag . '_later']['state'] ?? '') === 'retiring' && ($keys[$tag . '_later']['private_key_enc'] ?? null) === 'a8ck1.secret', 'a key still inside its overlap is kept');
$replay = db()->query("SELECT value_hash FROM connect_replay WHERE namespace = 'zzcov'")->fetchAll(PDO::FETCH_COLUMN);
T::eq([hash('sha256', 'fresh')], $replay, 'expired replay rows are pruned and live ones kept');
$r = job_run('cron/connect_sync.php', [], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], 'sent 0') && (job_task('connect_sync')['last_status'] ?? '') === 'ok', 'with the kill switch on, sync sends nothing to any peer');
$restore();

exit(T::summary());
