<?php
/**
 * The SSH tunnel and key tools in scripts/: manage_ssh_access.php, manage_ssh_tunnel.php, manage_ssh_keys.php,
 * manage_tunnel_proxy.php and manage_nginx_tunnel_proxy.php.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/scripts_ssh_tools_test.php
 *
 * Every script runs as its own PHP process (tests/lib/cli_jobs.php), so coverage measures it. The programs they shell
 * out to - ps, ss, sudo, ssh, timeout - are stubs first on PATH that record their arguments; `ps` reports processes the
 * suite chooses. Where a script kills a process, the process is a `sleep` this suite started, and the assertion is that
 * it really died (or really survived). Functions without a CLI entry are called from a small driver that requires the
 * real script. Nothing reaches a firewall or the network: the paths that would (request_ssh_access asks public
 * services for the manager's address; key generation writes /etc/opnmgr/keys) are not run.
 *
 * Regressions pinned here (fixed with this suite):
 *  - Closing a session and the scheduled cleanup looked for `ssh.*-L <port>:` in `ps aux`, but tunnels are started with
 *    `-L 127.0.0.1:<port>:`. The pattern never matched, so a closed or expired session left its ssh tunnel running while
 *    reporting it killed, and the orphan sweep counted every closed port as a kill.
 *  - manage_tunnel_proxy.php get-port collected `ss` output for every port into one array, so after the first busy port
 *    every later port looked busy and it returned no port at all.
 *  - manage_ssh_tunnel.php stop had the same stale pattern (`-L <port>:localhost:`) and always answered "No tunnel was
 *    running" while the tunnel kept forwarding.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once __DIR__ . '/lib/cli_jobs.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$scratch = sys_get_temp_dir() . '/apicov-sshtools-' . getmypid();
$GLOBALS['API_FX']['dirs'][] = $scratch;
$stub = job_stub_dir($scratch . '/bin', [
    // ps: `ps aux` and `ps -eo pid=,comm=,args=` answer from files the suite writes.
    'ps'      => 'case "$1" in aux) cat ' . escapeshellarg("$scratch/bin/ps_aux") . ' 2>/dev/null ;; *) cat ' . escapeshellarg("$scratch/bin/ps_eo") . ' 2>/dev/null ;; esac',
    'ss'      => 'cat ' . escapeshellarg("$scratch/bin/ss_out") . ' 2>/dev/null; exit 0',
    'sudo'    => 'exit 0',
    'ssh'     => 'if [ -f ' . escapeshellarg("$scratch/bin/ssh_ok") . ' ]; then echo SSH_KEY_VALID; exit 0; fi; echo "Permission denied (publickey)." >&2; exit 255',
    'timeout' => 'shift; exec "$@"',
]);
$env = ['PATH' => $stub . ':' . getenv('PATH')];
$sleepers = [];
register_shutdown_function(function () use (&$sleepers) {
    foreach ($sleepers as $p) {
        @proc_terminate($p, 9);
        @proc_close($p);
    }
});

/** A real process to stand in for an ssh tunnel; returns [handle, pid]. */
function sshtools_sleeper(): array {
    global $sleepers;
    $p = proc_open(['sleep', '120'], [], $pipes);
    $sleepers[] = $p;
    return [$p, (int)proc_get_status($p)['pid']];
}
function sshtools_alive($p): bool {
    for ($i = 0; $i < 20; $i++) {
        if (!proc_get_status($p)['running']) {
            return false;
        }
        usleep(50000);
    }
    return true;
}
/** What `ps -eo pid=,comm=,args=` reports: one ssh tunnel per [pid, port]. */
function sshtools_ps(array $tunnels): void {
    global $stub;
    $eo = $aux = '';
    foreach ($tunnels as [$pid, $port]) {
        $eo .= sprintf("%7d ssh ssh -i /etc/opnmgr/keys/k -L 127.0.0.1:%d:localhost:443 -N -f root@198.51.100.20\n", $pid, $port);
        $aux .= sprintf("www-data %d 0.0 0.1 1000 500 ? Ss 00:00 0:00 ssh -i /etc/opnmgr/keys/k -L 127.0.0.1:%d:localhost:443 -N -f root@198.51.100.20\n", $pid, $port);
    }
    file_put_contents("$stub/ps_eo", $eo);
    file_put_contents("$stub/ps_aux", $aux);
}
function sshtools_reset_calls(): void {
    global $stub;
    @unlink("$stub/calls.log");
}
function sshtools_session(int $fw, int $port, string $expires, string $status = 'active', string $idle = '0 MINUTE'): int {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, expires_at, status, last_activity, access_token)
                   VALUES (?, '203.0.113.5', ?, NOW() + INTERVAL {$expires}, ?, NOW() - INTERVAL {$idle}, ?)")
        ->execute([$fw, $port, $status, bin2hex(random_bytes(8))]);
    return (int)db()->lastInsertId();
}
function sshtools_row(int $id): array {
    $s = db()->prepare('SELECT status, closed_reason FROM ssh_access_sessions WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}
/** Run a driver that requires the real script and prints JSON. */
function sshtools_driver(string $name, string $body): array {
    global $scratch, $env;
    $f = "$scratch/{$name}.php";
    file_put_contents($f, "<?php\n\$_SERVER['SCRIPT_FILENAME'] = __FILE__;\n" . $body);
    $r = job_run($f, [], $env);
    $r['json'] = json_decode(trim((string)preg_replace('/^.*?(\{)/s', '$1', $r['out'])), true);
    return $r;
}

$fw = api_fx_firewall('tun');
$fwId = $fw['id'];

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_ssh_access.php: usage and refusals');
$r = job_run('scripts/manage_ssh_access.php', ['help'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], 'Usage: manage_ssh_access.php'), 'help prints the usage and exits 0');
$r = job_run('scripts/manage_ssh_access.php', ['request'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Firewall ID required'), 'request without a firewall id is refused');
$r = job_run('scripts/manage_ssh_access.php', ['close'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Session ID required'), 'close without a session id is refused');
$r = job_run('scripts/manage_ssh_access.php', ['close', '999999999'], $env);
T::ok($r['code'] === 1 && (json_decode($r['out'], true)['error'] ?? '') === 'Session not found', 'closing an unknown session fails with "Session not found"');

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_ssh_access.php close: the running tunnel is killed');
$sid = sshtools_session($fwId, 8191, '20 MINUTE');
sshtools_ps([[424241, 8191], [424243, 8193]]);
sshtools_reset_calls();
$r = job_run('scripts/manage_ssh_access.php', ['close', (string)$sid], $env);
$j = json_decode($r['out'], true);
$calls = job_stub_calls($stub);
T::eq(0, $r['code'], 'close exits 0');
T::eq(['status' => 'closed', 'closed_reason' => 'Manual close'], sshtools_row($sid), 'the session is closed with the reason "Manual close"');
T::ok(in_array('sudo -n /usr/local/sbin/opnmgr-nginx-wrapper kill-tunnel 424241', $calls, true),
      'the ssh process forwarding 127.0.0.1:8191 is handed to the wrapper to kill (the old ps pattern never matched it)');
T::ok(!preg_grep('/kill-tunnel 424243/', $calls), 'the tunnel of another port is left alone');
T::ok((bool)preg_grep('#^sudo /usr/bin/php .*scripts/manage_nginx_tunnel_proxy\.php remove ' . $sid . '$#', $calls), 'its nginx proxy is removed');
T::ok(($j['tunnel_killed'] ?? null) === true, 'and the answer says the tunnel was killed');
$log = db()->prepare("SELECT message FROM system_logs WHERE firewall_id = ? AND category = 'TUNNEL' ORDER BY id DESC LIMIT 1");
$log->execute([$fwId]);
T::ok(str_contains((string)$log->fetchColumn(), "Tunnel session #{$sid} closed"), 'the closure is logged against the firewall');

file_put_contents("$stub/sudo", "#!/bin/sh\necho \"sudo \$*\" >> " . escapeshellarg("$stub/calls.log") . "\ncase \"\$*\" in *kill-tunnel*) exit 2 ;; esac\nexit 0\n");
$sid2 = sshtools_session($fwId, 8191, '20 MINUTE');
$r = job_run('scripts/manage_ssh_access.php', ['close', (string)$sid2], $env);
T::ok((json_decode($r['out'], true)['tunnel_killed'] ?? null) === false, 'a tunnel the wrapper refuses to kill is not reported as killed');
file_put_contents("$stub/sudo", "#!/bin/sh\necho \"sudo \$*\" >> " . escapeshellarg("$stub/calls.log") . "\nexit 0\n");

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_ssh_access.php cleanup: expired and idle sessions close, live ones stay');
$restore = job_save_task_rows(['ssh_access_cleanup']);
job_reset_task('ssh_access_cleanup');
$expired = sshtools_session($fwId, 8193, '-5 MINUTE');
$idle    = sshtools_session($fwId, 8195, '20 MINUTE', 'active', '30 MINUTE');
$live    = sshtools_session($fwId, 8197, '20 MINUTE');
$closed  = sshtools_session($fwId, 8199, '20 MINUTE', 'closed');
sshtools_ps([[424251, 8193], [424253, 8199]]);
sshtools_reset_calls();
$r = job_run('scripts/manage_ssh_access.php', ['cleanup'], $env);
$j = json_decode($r['out'], true);
$calls = job_stub_calls($stub);
T::eq(0, $r['code'], 'cleanup exits 0');
T::eq(['status' => 'closed', 'closed_reason' => 'Expired'], sshtools_row($expired), 'a session past expires_at is closed as "Expired"');
T::eq(['status' => 'closed', 'closed_reason' => 'Idle timeout'], sshtools_row($idle), 'a session idle for 30 minutes is closed as "Idle timeout"');
T::eq('active', sshtools_row($live)['status'] ?? null, 'a session within its window stays active');
T::ok(in_array('sudo -n /usr/local/sbin/opnmgr-nginx-wrapper kill-tunnel 424251', $calls, true), "the expired session's tunnel is killed");
T::ok(in_array('sudo -n /usr/local/sbin/opnmgr-nginx-wrapper kill-tunnel 424253', $calls, true), 'a tunnel still running for a closed session is killed as an orphan');
T::ok(($j['cleaned'] ?? 0) >= 2 && ($j['tunnels_killed'] ?? 0) >= 1 && ($j['orphaned_killed'] ?? 0) >= 1, 'the counts report what was cleaned and killed');
T::ok(!preg_grep('/kill-tunnel (?!424251|424253)/', $calls), 'nothing else is killed (no count for ports with no process)');
T::eq('ok', job_task('ssh_access_cleanup')['last_status'] ?? null, 'the run is recorded as the ssh_access_cleanup job');
$restore();

T::group('manage_ssh_access.php cleanup: a reused port keeps its new tunnel (3.137.0)');
// 2026-12-20: session 278 closed on 8101, session 280 then got 8101, and every five-minute cleanup killed 280's tunnel
// because a closed session had once used the port. Launch showed "Proxy Error ... port 8101".
$restore = job_save_task_rows(['ssh_access_cleanup']);
$oldS = sshtools_session($fwId, 8189, '20 MINUTE', 'closed');
$newS = sshtools_session($fwId, 8189, '20 MINUTE');
sshtools_ps([[424261, 8189]]);
sshtools_reset_calls();
$r = job_run('scripts/manage_ssh_access.php', ['cleanup'], $env);
T::eq(0, $r['code'], 'cleanup exits 0');
T::ok(!preg_grep('/kill-tunnel 424261/', job_stub_calls($stub)), "the active session's tunnel on a port a closed session once had is left running");
T::eq('active', sshtools_row($newS)['status'] ?? null, 'and the new session stays active');
$restore();

// ---------------------------------------------------------------------------------------------------------------
T::group('reconcile_tunnel_sessions(): the session table and the machine agree');
[$pExpired, $pidExpired] = sshtools_sleeper();
[$pLive, $pidLive] = sshtools_sleeper();
[$pOrphan, $pidOrphan] = sshtools_sleeper();
$sExpired = sshtools_session($fwId, 8181, '-1 MINUTE');
$sGone    = sshtools_session($fwId, 8183, '20 MINUTE');
$sLive    = sshtools_session($fwId, 8185, '20 MINUTE');
sshtools_ps([[$pidExpired, 8181], [$pidLive, 8185], [$pidOrphan, 8187]]);
file_put_contents("$stub/ss_out", "LISTEN 0 128 127.0.0.1:8101 0.0.0.0:*\n");
$d = sshtools_driver('reconcile', "require " . var_export(TEST_ROOT . '/scripts/manage_ssh_access.php', true) . ";\n"
    . "echo json_encode(['r' => reconcile_tunnel_sessions(), 'port' => find_available_tunnel_port()]);\n");
T::eq(0, $d['code'], 'the driver ran');
T::eq(['status' => 'expired', 'closed_reason' => 'expired'], sshtools_row($sExpired), "a session past its expiry is marked 'expired'");
T::ok(!sshtools_alive($pExpired), 'and its tunnel process is terminated');
T::eq(['status' => 'closed', 'closed_reason' => 'tunnel process gone'], sshtools_row($sGone), 'a session whose tunnel is gone is closed');
T::eq('active', sshtools_row($sLive)['status'] ?? null, 'a session with a running tunnel stays active');
T::ok(sshtools_alive($pLive), 'and its tunnel is not touched');
T::ok(!sshtools_alive($pOrphan), 'a tunnel process with no session (port 8187) is terminated');
T::ok(($d['json']['r']['expired'] ?? 0) >= 1 && ($d['json']['r']['orphaned_sessions'] ?? 0) >= 1 && ($d['json']['r']['orphaned_processes'] ?? 0) >= 1,
      'the counts report each kind of drift');
T::eq(8103, $d['json']['port'] ?? null, 'allocation skips 8101 (busy on the system per ss) and returns the next odd port of a free pair');

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_ssh_tunnel.php: status, stop and refusals');
$r = job_run('scripts/manage_ssh_tunnel.php', ['help'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], 'Usage: manage_ssh_tunnel.php'), 'help prints the usage');
$r = job_run('scripts/manage_ssh_tunnel.php', ['status'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Firewall ID required'), 'a command without a firewall id is refused');
foreach (['start', 'stop', 'status'] as $cmd) {
    $r = job_run('scripts/manage_ssh_tunnel.php', [$cmd, '999999999'], $env);
    T::ok($r['code'] === 1 && str_contains($r['out'], 'Firewall not found'), "{$cmd} for an unknown firewall is refused");
}
db()->prepare('UPDATE firewalls SET ssh_tunnel_port = 8177 WHERE id = ?')->execute([$fwId]);
sshtools_ps([[424261, 8177]]);
$r = job_run('scripts/manage_ssh_tunnel.php', ['status', (string)$fwId], $env);
$j = json_decode($r['out'], true);
T::ok($r['code'] === 0 && ($j['active'] ?? null) === true && ($j['port'] ?? null) === 8177, 'status reports the running tunnel on the firewall\'s port');
sshtools_ps([]);
$r = job_run('scripts/manage_ssh_tunnel.php', ['status', (string)$fwId], $env);
$j = json_decode($r['out'], true);
T::ok(($j['active'] ?? null) === false && is_array($j) && array_key_exists('url', $j) && $j['url'] === null, 'with no ssh process the tunnel is reported down, without a URL');
$r = job_run('scripts/manage_ssh_tunnel.php', ['stop', (string)$fwId], $env);
T::eq('No tunnel was running', json_decode($r['out'], true)['message'] ?? null, 'stop with nothing running says so');
[$pStop, $pidStop] = sshtools_sleeper();
sshtools_ps([[$pidStop, 8177]]);
$r = job_run('scripts/manage_ssh_tunnel.php', ['stop', (string)$fwId], $env);
T::eq('Tunnel stopped', json_decode($r['out'], true)['message'] ?? null, 'stop finds the tunnel started with -L 127.0.0.1:<port>: (the old pattern never did)');
T::ok(!sshtools_alive($pStop), 'and the tunnel process is terminated');

$pf = api_fx_firewall('tunpf', null, ['platform_family' => 'pfsense']);
$r = job_run('scripts/manage_ssh_tunnel.php', ['start', (string)$pf['id']], $env);
$j = json_decode($r['out'], true);
T::ok($r['code'] === 1 && str_starts_with((string)($j['error'] ?? ''), 'Remote tunnel not available'), 'start on a platform without the tunnel mechanism is refused with the reason');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM ssh_access_sessions WHERE firewall_id = ' . (int)$pf['id'])->fetchColumn(), 'and no session is opened for it');

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_ssh_keys.php: refusals and the key test');
$r = job_run('scripts/manage_ssh_keys.php', ['help'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], 'Usage: manage_ssh_keys.php'), 'help prints the usage');
foreach (['ensure', 'regenerate', 'test'] as $cmd) {
    $r = job_run('scripts/manage_ssh_keys.php', [$cmd], $env);
    T::ok($r['code'] === 1 && str_contains($r['out'], 'Firewall ID required'), "{$cmd} without a firewall id is refused");
}
$r = job_run('scripts/manage_ssh_keys.php', ['ensure', '999999999'], $env);
T::ok($r['code'] === 1 && (json_decode($r['out'], true)['error'] ?? '') === 'Firewall not found', 'ensure for an unknown firewall fails');
$r = job_run('scripts/manage_ssh_keys.php', ['ensure', (string)$fwId], $env);
T::ok($r['code'] === 1 && str_contains((string)(json_decode($r['out'], true)['error'] ?? ''), 'No SSH key available'),
      'ensure without a stored key does not generate one in non-blocking mode; it points at Update/Repair Agent');
db()->prepare('UPDATE firewalls SET ssh_private_key = ? WHERE id = ?')->execute([opnmgr_encrypt(base64_encode('not a real key')), $fwId]);
$r = job_run('scripts/manage_ssh_keys.php', ['regenerate', (string)$fwId], $env);
T::ok($r['code'] === 1 && (json_decode($r['out'], true)['error'] ?? '') === 'Cannot force regenerate in non-blocking mode', 'regenerate is refused in non-blocking mode');

$keyFile = "$scratch/id_test";
file_put_contents($keyFile, 'k');
sshtools_reset_calls();
$probe = "require " . var_export(TEST_ROOT . '/scripts/manage_ssh_keys.php', true) . ";\n"
       . "echo json_encode(['valid' => test_ssh_key('198.51.100.20', " . var_export($keyFile, true) . ")]);\n";
$d = sshtools_driver('keytest_fail', $probe);
T::eq(false, $d['json']['valid'] ?? null, 'a key the firewall refuses tests invalid');
$sshCall = (string)(preg_grep('/^ssh /', job_stub_calls($stub))[0] ?? implode('|', preg_grep('/^ssh /', job_stub_calls($stub))));
T::ok(str_contains($sshCall, "-i {$keyFile}") && str_contains($sshCall, 'BatchMode=yes') && str_contains($sshCall, 'root@198.51.100.20'),
      'the test is a non-interactive ssh with that key to root at the address');
touch("$stub/ssh_ok");
$d = sshtools_driver('keytest_ok', $probe);
T::eq(true, $d['json']['valid'] ?? null, 'a key that logs in and echoes the marker tests valid');
@unlink("$stub/ssh_ok");

$d = sshtools_driver('storekey', "require " . var_export(TEST_ROOT . '/scripts/manage_ssh_keys.php', true) . ";\n"
    . "update_firewall_ssh_key({$fwId}, base64_encode('PRIVATE-KEY-TEXT'), 'ssh-ed25519 AAAATEST firewall');\n"
    . "echo json_encode(['ok' => true]);\n");
$row = db()->query("SELECT ssh_private_key, ssh_public_key FROM firewalls WHERE id = {$fwId}")->fetch(PDO::FETCH_ASSOC);
T::ok(!str_contains((string)$row['ssh_private_key'], base64_encode('PRIVATE-KEY-TEXT')) && opnmgr_decrypt((string)$row['ssh_private_key']) === base64_encode('PRIVATE-KEY-TEXT'),
      'a stored private key is encrypted at rest and decrypts to what was stored');
T::eq('ssh-ed25519 AAAATEST firewall', $row['ssh_public_key'], 'the public half is stored as is');

T::group('manage_ssh_keys.php: key deployment goes through the command queue and waits for the agent');
$before = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM firewall_commands')->fetchColumn();
$drv = "$scratch/deploy.php";
file_put_contents($drv, "<?php\n\$_SERVER['SCRIPT_FILENAME'] = __FILE__;\nrequire " . var_export(TEST_ROOT . '/scripts/manage_ssh_keys.php', true) . ";\n"
    . "echo json_encode(deploy_ssh_key_to_firewall({$fwId}, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNvdmVyYWdlLXRlc3Qta2V5LW5vdC1yZWFs coverage'));\n");
$proc = proc_open([PHP_BINARY, $drv], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT, array_merge(getenv(), $env));
$cmd = null;
for ($i = 0; $i < 100 && !$cmd; $i++) {
    usleep(100000);
    $cmd = db()->query("SELECT id, action, command, is_raw FROM firewall_commands WHERE firewall_id = {$fwId} AND id > {$before} ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: null;
}
T::ok($cmd !== null && $cmd['action'] === 'ssh_key_deploy' && (int)$cmd['is_raw'] === 0, 'the key is queued as the catalogue action ssh_key_deploy, not a raw command');
T::ok($cmd !== null && str_contains((string)$cmd['command'], 'AAAAC3NzaC1lZDI1NTE5AAAAIGNvdmVyYWdlLXRlc3Qta2V5LW5vdC1yZWFs'), 'the command carries the public key');
if ($cmd) {
    db()->prepare("UPDATE firewall_commands SET status = 'completed', result = 'success' WHERE id = ?")->execute([$cmd['id']]);
}
$out = stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);
T::eq(['success' => true, 'result' => 'success'], json_decode((string)$out, true), 'when the agent completes it, the deployment reports success');
$d = sshtools_driver('deploybad', "require " . var_export(TEST_ROOT . '/scripts/manage_ssh_keys.php', true) . ";\n"
    . "echo json_encode(deploy_ssh_key_to_firewall({$fwId}, \"ssh-ed25519 AAAA\\nrm -rf /\"));\n");
T::ok(($d['json']['success'] ?? null) === false, 'a public key that is not one key line is refused before anything is queued');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwId} AND id > {$before}")->fetchColumn(), 'and nothing else was queued');

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_tunnel_proxy.php: usage and port allocation');
$r = job_run('scripts/manage_tunnel_proxy.php', ['help'], $env);
T::ok($r['code'] === 0 && str_contains($r['out'], 'Tunnel Proxy Manager'), 'help prints the usage');
$r = job_run('scripts/manage_tunnel_proxy.php', ['create', '1'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Usage: manage_tunnel_proxy.php create'), 'create without a port and firewall is refused');
$r = job_run('scripts/manage_tunnel_proxy.php', ['remove'], $env);
T::ok($r['code'] === 1 && str_contains($r['out'], 'Usage: manage_tunnel_proxy.php remove'), 'remove without a session is refused');
db()->exec("UPDATE ssh_access_sessions SET status = 'closed' WHERE status = 'active' AND firewall_id <> {$fwId}");
db()->prepare("UPDATE ssh_access_sessions SET status = 'closed' WHERE firewall_id = ?")->execute([$fwId]);
sshtools_session($fwId, 8101, '20 MINUTE');
file_put_contents("$stub/ss_out", "LISTEN 0 128 127.0.0.1:8100 0.0.0.0:*\n");
$r = job_run('scripts/manage_tunnel_proxy.php', ['get-port'], $env);
T::ok($r['code'] === 0 && (json_decode($r['out'], true)['port'] ?? null) === 8102, 'get-port skips a port busy on the system (8100) and one held by an active session (8101) (it returned none once one port was busy)');

// ---------------------------------------------------------------------------------------------------------------
T::group('manage_nginx_tunnel_proxy.php: preconditions');
api_fx_setting('server_url', 'https://manager.example.com');
$r = job_run('scripts/manage_nginx_tunnel_proxy.php', ['create', '1'], $env);
T::ok($r['code'] === 1 && str_contains($r['err'], 'SSL certificates not found'), 'without a certificate for the configured host it stops before writing any nginx site');
T::ok(str_contains($r['err'], '/etc/letsencrypt/live/manager.example.com/fullchain.pem'), "and names the path it looked for, from this installation's own host");

exit(T::summary());
