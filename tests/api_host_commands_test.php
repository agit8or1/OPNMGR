<?php
/**
 * api/ endpoints that run programs on the manager host: tunnel reset and health check, SSH agent install and its
 * status, the repair status poller, the on-demand SSH tunnel, the nginx and TLS self-tests and the documentation
 * update trigger.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api_host_commands_test.php
 *
 * Nothing real is run on the host. Every program these endpoints call by name (ps, sudo, systemctl, sshpass, ssh,
 * nginx, apt-get) is a stand-in shell script placed first on PATH; the stand-ins record their arguments, so the
 * tests can prove what would have been run and with which arguments. The endpoints themselves are not modified or
 * mocked. Paths a test cannot stub (test_ssl's TLS connection, update_docs' documentation rebuild) are only driven
 * down their refusal paths.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

$origPath = (string)getenv('PATH');
$withPath = function (string $bin, callable $fn, bool $only = false) use ($origPath) {
    putenv('PATH=' . $bin . ($only ? '' : ':/usr/bin:/bin'));
    try {
        return $fn();
    } finally {
        putenv('PATH=' . $origPath);
    }
};

$custA = api_fx_customer('acme');
$custB = api_fx_customer('birch');
$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');      // no scope rows: every customer
$scoped   = api_fx_user('technician');
$readonly = api_fx_user('readonly');
scope_set_customers($scoped['user_id'], [$custA]);

// =====================================================================================================================
T::group('tunnel_reset.php: who may read status, kill a tunnel or reset everything');

$PS_LINE = 'www-data 4242 0.0 0.1 10000 5000 ? Ss 10:00 0:00 ssh -N -o ExitOnForwardFailure=yes -L 0.0.0.0:8187:localhost:80 root@192.0.2.10';
$psBody = 'D=$(dirname "$0"); [ -f "$D/killed" ] || echo ' . escapeshellarg($PS_LINE);
$sudoOk = api_fx_stub_bin([
    'ps'   => $psBody,
    'sudo' => 'D=$(dirname "$0"); [ "$2" = kill-tunnel ] && touch "$D/killed"; exit 0',
]);
$sudoFail = api_fx_stub_bin([
    'ps'   => $psBody,
    'sudo' => 'echo "kill: (4242) - Operation not permitted"; exit 1',
]);

$r = api_req('api/tunnel_reset.php', null, ['get' => ['action' => 'status']]);
T::eq(401, $r['status'], 'anonymous status request is refused');

$r = api_req('api/tunnel_reset.php', $readonly, ['post' => ['action' => 'kill_tunnel', 'pid' => '4242']]);
T::eq(403, $r['status'], 'a read-only user may not kill a tunnel');
$r = api_req('api/tunnel_reset.php', $tech, ['post' => ['action' => 'reset_all']]);
T::eq(403, $r['status'], 'a technician may not reset every tunnel');
T::ok(str_contains($r['body'], 'Administrator'), 'and is told it is for administrators');
$r = api_req('api/tunnel_reset.php', $scoped, ['get' => ['action' => 'status']]);
T::eq(403, $r['status'], 'a user limited to some customers may not see the system-wide tunnel view');

$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $admin, ['method' => 'GET', 'get' => ['action' => 'kill_tunnel', 'pid' => '4242']]));
T::eq(403, $r['status'], 'kill_tunnel by GET is refused even with a valid token (a cross-site link carries the cookie)');
$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $admin, ['post' => ['action' => 'kill_tunnel', 'pid' => '4242'], 'csrf' => false]));
T::eq(403, $r['status'], 'kill_tunnel without a CSRF token is refused');
$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $admin, ['post' => ['action' => 'kill_tunnel', 'pid' => '4242'], 'csrf' => str_repeat('0', 64)]));
T::eq(403, $r['status'], 'kill_tunnel with a wrong CSRF token is refused');
T::eq('', api_fx_calls($sudoOk), 'no program ran for any refused request');

$r = api_req('api/tunnel_reset.php', $admin, ['post' => ['action' => 'nonsense']]);
T::eq(400, $r['status'], 'an unknown action is a 400');

// --- status --------------------------------------------------------------------------------------------------------
$fwT = api_fx_firewall('tun', $custA);
db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, status, expires_at) VALUES (?, '203.0.113.5', 8187, 'active', DATE_ADD(NOW(), INTERVAL 1 HOUR))")
    ->execute([$fwT['id']]);
$sessT = (int)db()->lastInsertId();
$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $readonly, ['get' => ['action' => 'status']]));
T::eq(200, $r['status'], 'a read-only user may read tunnel status');
$tun = array_values(array_filter($r['json']['data']['ssh_tunnels'] ?? [], fn($t) => (string)$t['pid'] === '4242'));
T::ok(count($tun) === 1 && (string)$tun[0]['port'] === '8187', 'the running ssh -L process is listed with its pid and port');
T::ok(($tun[0]['session_id'] ?? null) == $sessT && ($tun[0]['is_zombie'] ?? true) === false,
      'it is matched to its active database session and is not a zombie');
T::ok(in_array($sessT, array_map('intval', array_column($r['json']['data']['db_sessions'] ?? [], 'id')), true), 'active database sessions are listed');
T::ok(isset($r['json']['data']['zombie_count'], $r['json']['data']['nginx_configs'], $r['json']['data']['nginx_listening']), 'the response has every section');
T::ok(!str_contains($r['body'], 'access_token'), 'session access tokens are not part of the status');
T::ok(str_contains(api_fx_calls($sudoOk), 'sudo [/usr/bin/ss] [-tlnp]'), 'listening ports are read through sudo ss (stand-in here)');

// --- kill_tunnel ---------------------------------------------------------------------------------------------------
foreach (['1e3', ' 4242', '4242 ', '0x10', '4242.0', '-1', '0', "4242\n"] as $bad) {
    $r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $tech, ['post' => ['action' => 'kill_tunnel', 'pid' => $bad]]));
    T::eq(400, $r['status'], 'kill_tunnel refuses pid ' . json_encode($bad) . ' (digits only)');
}
T::ok(!str_contains(api_fx_calls($sudoOk), 'kill-tunnel'), 'no refused pid reached the wrapper');

$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $tech, ['post' => ['action' => 'kill_tunnel', 'pid' => '9999']]));
T::eq(404, $r['status'], 'a pid that is not an ssh tunnel of the web user is not killed');
T::ok(!str_contains(api_fx_calls($sudoOk), 'kill-tunnel'), 'and the wrapper is not called for it');

$r = $withPath($sudoFail, fn() => api_req('api/tunnel_reset.php', $tech, ['post' => ['action' => 'kill_tunnel', 'pid' => '4242']]));
T::eq(500, $r['status'], 'a wrapper failure is reported as a failure');
T::ok(($r['json']['success'] ?? true) === false && str_contains((string)($r['json']['details'] ?? ''), 'Operation not permitted'),
      'with the wrapper\'s message as details');

$r = $withPath($sudoOk, fn() => api_req('api/tunnel_reset.php', $tech, ['post' => ['action' => 'kill_tunnel', 'pid' => '4242']]));
T::eq(200, $r['status'], 'an unscoped technician can kill an ssh tunnel process');
T::ok(($r['json']['success'] ?? false) === true, 'success is reported');
T::ok(str_contains(api_fx_calls($sudoOk), 'sudo [/usr/local/sbin/opnmgr-nginx-wrapper] [kill-tunnel] [4242]'),
      'the wrapper receives the pid as its own argument');
@unlink("$sudoOk/killed");

// --- reset_all -----------------------------------------------------------------------------------------------------
// reset_all acts on every row; keep what other suites left in the database and put it back afterwards.
$prevPorts = db()->query('SELECT id, ssh_tunnel_port FROM firewalls WHERE ssh_tunnel_port IS NOT NULL')->fetchAll(PDO::FETCH_KEY_PAIR);
$prevActive = db()->query("SELECT id FROM ssh_access_sessions WHERE status = 'active' AND id <> {$sessT}")->fetchAll(PDO::FETCH_COLUMN);
db()->prepare('UPDATE firewalls SET ssh_tunnel_port = 8188 WHERE id = ?')->execute([$fwT['id']]);
try {
    $resetBin = api_fx_stub_bin([
        'ps'   => $psBody,
        'sudo' => 'D=$(dirname "$0"); [ "$2" = kill-tunnel ] && touch "$D/killed"; exit 0',
    ]);
    $r = $withPath($resetBin, fn() => api_req('api/tunnel_reset.php', $admin, ['post' => ['action' => 'reset_all']]));
    T::eq(200, $r['status'], 'an administrator can reset every tunnel');
    $nginxLeft = count(glob('/etc/nginx/sites-enabled/tunnel-session-*') ?: []);
    T::eq($nginxLeft === 0, $r['json']['success'] ?? null, 'success means nothing is left (no process, config or active session)');
    T::eq(1, $r['json']['summary']['tunnels_killed'] ?? null, 'the one tunnel process was killed');
    T::eq(count($prevActive) + 1, (int)($r['json']['summary']['sessions_closed'] ?? -1), 'every active session was counted as closed');
    T::eq('closed', (string)db()->query("SELECT status FROM ssh_access_sessions WHERE id = {$sessT}")->fetchColumn(), 'the session row is closed');
    T::eq('Tunnel system reset', (string)db()->query("SELECT closed_reason FROM ssh_access_sessions WHERE id = {$sessT}")->fetchColumn(),
          'with the reason recorded (regression: the reset wrote a closed_at column that does not exist and failed half-way)');
    T::eq(null, db()->query("SELECT ssh_tunnel_port FROM firewalls WHERE id = {$fwT['id']}")->fetchColumn() ?: null, 'firewall tunnel ports are cleared');
    $calls = api_fx_calls($resetBin);
    T::ok(str_contains($calls, 'sudo [/usr/local/sbin/opnmgr-nginx-wrapper] [kill-tunnel] [4242]') && str_contains($calls, 'sudo [systemctl] [reload] [nginx]'),
          'the process is killed and nginx reloaded through sudo (stand-ins)');
    T::ok(is_array($r['json']['log'] ?? null) && count($r['json']['log']) > 5, 'a step-by-step log is returned');
} finally {
    foreach ($prevPorts as $id => $port) {
        db()->prepare('UPDATE firewalls SET ssh_tunnel_port = ? WHERE id = ?')->execute([$port, $id]);
    }
    foreach ($prevActive as $id) {
        db()->prepare("UPDATE ssh_access_sessions SET status = 'active', closed_reason = NULL WHERE id = ?")->execute([$id]);
    }
}

// =====================================================================================================================
T::group('tunnel_health_check.php: administrators only, checks run through sudo');

api_fx_setting('server_url', 'https://manager.example.com');
$healthy = api_fx_stub_bin([
    'sudo'      => 'case "$1" in test) exit 0;; nginx) echo "nginx: configuration file test is successful"; exit 0;; esac; exit 1',
    'systemctl' => 'echo active; exit 0',
]);
$broken = api_fx_stub_bin([
    'sudo'      => 'case "$1" in test) exit 1;; nginx) echo "nginx: [emerg] unexpected end of file"; exit 1;; esac; exit 1',
    'systemctl' => 'echo inactive; exit 3',
]);

$r = api_req('api/tunnel_health_check.php', null);
T::eq(401, $r['status'], 'anonymous is refused');
$r = $withPath($healthy, fn() => api_req('api/tunnel_health_check.php', $tech));
T::eq(403, $r['status'], 'a technician is refused with 403');
T::ok(!isset($r['json']['healthy']) && !str_contains($r['body'], 'checks'), 'a technician gets no health report');
T::eq('', api_fx_calls($healthy), 'and nothing ran');

$r = $withPath($healthy, fn() => api_req('api/tunnel_health_check.php', $admin));
T::eq(true, $r['json']['healthy'] ?? null, 'all checks passing reports healthy');
foreach (['ssl_certificates', 'nginx', 'nginx_config', 'tunnel_script', 'available_ports'] as $c) {
    T::eq('ok', $r['json']['checks'][$c]['status'] ?? null, "check {$c} is ok");
}
T::ok(str_contains(api_fx_calls($healthy), 'sudo [test] [-r] [/etc/letsencrypt/live/manager.example.com/fullchain.pem]'),
      'the certificate path is derived from the configured server URL and passed as one argument');

$r = $withPath($broken, fn() => api_req('api/tunnel_health_check.php', $admin));
T::eq(false, $r['json']['healthy'] ?? null, 'failing checks report unhealthy');
T::eq('error', $r['json']['checks']['ssl_certificates']['status'] ?? null, 'a missing certificate is an error');
T::eq('error', $r['json']['checks']['nginx']['status'] ?? null, 'inactive nginx is an error');
T::eq('error', $r['json']['checks']['nginx_config']['status'] ?? null, 'a failing nginx -t is an error');
T::ok(count($r['json']['errors'] ?? []) >= 3, 'each failure is listed in errors');

// =====================================================================================================================
T::group('ssh_install_agent.php: authorization, input guards against option injection, no password on a command line');

$PW = 'Apicov-S3cret-' . bin2hex(random_bytes(4));
$sshBody = 'D=$(dirname "$0"); case "$*" in '
    . '*SSH_OK*) [ -f "$D/deny" ] && { echo "root@192.0.2.40: Permission denied (publickey,password)."; exit 5; }; echo SSH_OK;; '
    . '*opnmanager_hardware_id*) echo 0123456789abcdef0123456789abcdef;; '
    . '*fetch*) echo "Installing..."; echo "Installation complete";; esac; exit 0';
$sshOk = api_fx_stub_bin(['sshpass' => $sshBody, 'apt-get' => 'exit 100']);
$sshDeny = api_fx_stub_bin(['sshpass' => $sshBody, 'apt-get' => 'exit 100']);
touch("$sshDeny/deny");
$noSshpass = api_fx_stub_bin(['apt-get' => 'echo "E: permission denied"; exit 100']);

$install = fn(?array $who = null, array $fields = [], array $o = []) => api_req('api/ssh_install_agent.php', $who,
    $o + ['post' => $fields + ['host' => '192.0.2.40', 'port' => '2222', 'user' => 'root', 'password' => $PW]]);

$r = $withPath($sshOk, fn() => $install(null));
T::eq(401, $r['status'], 'anonymous is refused');
$r = $withPath($sshOk, fn() => $install($readonly));
T::eq(403, $r['status'], 'a read-only user is refused');
$r = $withPath($sshOk, fn() => $install($tech, [], ['csrf' => false]));
T::eq(403, $r['status'], 'a request without a CSRF token is refused');

$cases = [
    ['missing host',                  ['host' => '']],
    ['missing password',              ['password' => '']],
    ['host that is an ssh option',    ['host' => '-oProxyCommand=touch /tmp/x']],
    ['host with a shell separator',   ['host' => 'fw1.example.com;id']],
    ['host with a space',             ['host' => 'fw1 example.com']],
    ['host with command substitution', ['host' => '$(id).example.com']],
    ['user that is an ssh option',    ['user' => '-oProxyCommand=x']],
    ['user with a shell separator',   ['user' => 'root;id']],
    ['port 0',                        ['port' => '0']],
    ['port 70000',                    ['port' => '70000']],
];
foreach ($cases as [$what, $f]) {
    $r = $withPath($sshOk, fn() => $install($tech, $f));
    T::eq(400, $r['status'], "{$what} is rejected with 400");
    T::eq(false, $r['json']['success'] ?? null, "{$what}: success is false");
}
T::eq('', api_fx_calls($sshOk), 'no rejected request reached sshpass');

$r = $withPath($sshDeny, fn() => $install($tech));
T::eq(false, $r['json']['success'] ?? null, 'a refused login is a failure');
T::eq('Authentication failed - check username and password', $r['json']['error'] ?? null, 'and is explained as an authentication failure');
T::ok(!str_contains($r['body'], $PW), 'the password is not in the failure response');
T::ok(!str_contains(api_fx_calls($sshDeny), 'fetch'), 'nothing is installed after a failed connection test');

$before = api_max_audit_id();
$r = $withPath($sshOk, fn() => $install($tech, ['host' => 'fw1.example.com']));
T::eq(200, $r['status'], 'a technician can install the agent over SSH');
T::eq(true, $r['json']['success'] ?? null, 'the stand-in reports a completed installation');
T::eq('0123456789abcdef0123456789abcdef', $r['json']['hardware_id'] ?? null, 'the hardware id read back from the firewall is returned');
T::ok(!str_contains($r['body'], $PW), 'the password is not in the response');
$calls = api_fx_calls($sshOk);
T::ok($calls !== '' && !str_contains($calls, $PW), 'the password never appears in any sshpass argument list');
T::eq(3, substr_count($calls, 'SSHPASS=set'), 'all three ssh calls get the password through the SSHPASS environment variable');
T::ok(str_contains($calls, 'sshpass [-e] [ssh]') && str_contains($calls, '[-p] [2222] [-l] [root] [--] [fw1.example.com]'),
      'port, user and host are separate arguments, the host after --');
T::ok(str_contains($calls, '[fetch -o - \'https://manager.example.com/downloads/plugins/install_opnmanager_agent.sh\' | env OPNMGR_BASE_URL=\'https://manager.example.com\' sh]'),
      'the remote install command is one quoted argument built from the configured server URL');
$a = db()->prepare("SELECT message, metadata FROM audit_log WHERE action = 'agent.install.ssh' AND id > ? ORDER BY id DESC LIMIT 1");
$a->execute([$before]);
$row = $a->fetch(PDO::FETCH_ASSOC);
T::ok($row && str_contains((string)$row['message'], 'fw1.example.com') && !str_contains((string)$row['metadata'], $PW),
      'the installation is audited with the host and without the password');

$r = $withPath($noSshpass, fn() => $install($tech), true);
T::eq(false, $r['json']['success'] ?? null, 'without sshpass on the host the install fails');
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'sshpass is not installed'), 'and says why');
T::eq('', api_fx_calls($noSshpass), 'and never tries to install it (no package management from the web server)');

// =====================================================================================================================
T::group('ssh_install_status.php and repair_status.php: session id is an opaque token, log parsing');

foreach (['api/ssh_install_status.php' => '/tmp/ssh_install_', 'api/repair_status.php' => '/tmp/agent_repair_'] as $ep => $prefix) {
    $r = api_req($ep, null, ['get' => ['session_id' => 'abc']]);
    T::eq(401, $r['status'], "{$ep}: anonymous is refused");
    $r = api_req($ep, $readonly, ['get' => ['session_id' => 'abc']]);
    T::eq(403, $r['status'], "{$ep}: a read-only user is refused");
    foreach (['../x', '../../etc/passwd', 'a/b', "abc\n", '', str_repeat('a', 65)] as $bad) {
        $r = api_req($ep, $tech, ['get' => ['session_id' => $bad]]);
        T::eq(400, $r['status'], "{$ep}: session id " . json_encode($bad) . ' is rejected');
    }
    $r = api_req($ep, $tech, ['get' => ['session_id' => ['x']]]);
    T::eq(400, $r['status'], "{$ep}: an array session id is rejected");

    $sid = 'apicov' . bin2hex(random_bytes(6));
    $r = api_req($ep, $tech, ['get' => ['session_id' => $sid]]);
    T::eq('Session not found or expired', $r['json']['error'] ?? null, "{$ep}: an unknown session is reported as not found");

    $file = $prefix . $sid . '.log';
    try {
        file_put_contents($file, "[STEP] Testing SSH connection\n[SUCCESS] connected\n");
        $r = api_req($ep, $tech, ['get' => ['session_id' => $sid]]);
        T::ok(($r['json']['status'] ?? '') === 'running' && ($r['json']['progress'] ?? 0) === 20 + ($ep === 'api/repair_status.php' ? 10 : 15),
              "{$ep}: a running session reports its step and progress");
        T::eq('Testing SSH connection', $r['json']['current_step'] ?? null, "{$ep}: the current step is the latest [STEP] line");

        file_put_contents($file, "[ERROR] Connection refused\n", FILE_APPEND);
        $r = api_req($ep, $tech, ['get' => ['session_id' => $sid]]);
        T::ok(($r['json']['status'] ?? '') === 'error' && ($r['json']['error'] ?? '') === 'Connection refused', "{$ep}: an [ERROR] line is reported");

        file_put_contents($file, "[COMPLETE] done\n", FILE_APPEND);
        $r = api_req($ep, $tech, ['get' => ['session_id' => $sid]]);
        T::ok(($r['json']['completed'] ?? false) === true && ($r['json']['progress'] ?? 0) === 100, "{$ep}: [COMPLETE] finishes at 100%");

        file_put_contents($file, "[STEP] Testing SSH connection\n");
        touch($file, time() - 600);
        $r = api_req($ep, $tech, ['get' => ['session_id' => $sid]]);
        T::eq('timeout', $r['json']['status'] ?? null, "{$ep}: a stale unfinished session times out");
    } finally {
        @unlink($file);
    }
}

// =====================================================================================================================
T::group('start_ssh_tunnel.php: authorization, customer scope, stored addresses, ssh invocation');

$fwS = api_fx_firewall('ssh', $custA, ['proxy_port' => 8150, 'wan_ip' => '192.0.2.30', 'ip_address' => '192.0.2.30']);
$fwOther = api_fx_firewall('sshb', $custB, ['proxy_port' => 8152, 'wan_ip' => '192.0.2.31', 'ip_address' => '192.0.2.31']);
$fwNoProxy = api_fx_firewall('noproxy', $custA, ['proxy_port' => null]);
$fwBadWan = api_fx_firewall('badwan', $custA, ['proxy_port' => 8154, 'wan_ip' => '192.0.2.32; id']);

$sshFail = api_fx_stub_bin(['ps' => 'exit 0', 'ssh' => 'echo "ssh: connect to host 192.0.2.30 port 22: Connection timed out" >&2; exit 255']);
$sshWorks = api_fx_stub_bin([
    'ps'  => 'D=$(dirname "$0"); [ -f "$D/ssh.args" ] && echo "www-data 77 0.0 0.0 1 1 ? S 10:00 0:00 ssh $(cat "$D/ssh.args")"; exit 0',
    'ssh' => 'D=$(dirname "$0"); echo "$*" > "$D/ssh.args"; exit 0',
]);
$sshRunning = api_fx_stub_bin(['ps' => 'echo "www-data 55 ssh -L 127.0.0.1:8103:127.0.0.1:443 root@192.0.2.30"', 'ssh' => 'exit 99']);

$tunnel = fn(?array $who, int $fwId, array $o = []) => api_req('api/start_ssh_tunnel.php', $who, $o + ['post' => ['firewall_id' => $fwId]]);

$r = $withPath($sshFail, fn() => $tunnel(null, $fwS['id']));
T::eq(401, $r['status'], 'anonymous is refused with 401');
$r = $withPath($sshFail, fn() => $tunnel($readonly, $fwS['id']));
T::eq(403, $r['status'], 'a read-only user may not open a tunnel');
$r = $withPath($sshFail, fn() => $tunnel($scoped, $fwS['id'], ['csrf' => false]));
T::eq(403, $r['status'], 'a request without a CSRF token is refused with 403');

$out = $withPath($sshFail, fn() => $tunnel($scoped, $fwOther['id']));
$missing = $withPath($sshFail, fn() => $tunnel($scoped, 2147480000));
T::eq(404, $out['status'], 'another customer\'s firewall is not found');
T::eq([$missing['status'], $missing['body']], [$out['status'], $out['body']], 'exactly as a firewall that does not exist');
T::eq('', api_fx_calls($sshFail), 'nothing ran for refused requests');

$r = $withPath($sshFail, fn() => $tunnel($scoped, $fwNoProxy['id']));
T::eq('Proxy not configured', $r['json']['error'] ?? null, 'a firewall without a proxy port is refused');
$r = $withPath($sshFail, fn() => $tunnel($scoped, $fwBadWan['id']));
T::eq('Invalid WAN IP address in database', $r['json']['error'] ?? null, 'a stored WAN address that is not an IP is refused');
T::eq('', api_fx_calls($sshFail), 'without running anything');

$r = $withPath($sshRunning, fn() => $tunnel($scoped, $fwS['id']));
T::eq(true, $r['json']['already_running'] ?? null, 'a tunnel that is already running is reported, not started again');
T::ok(!str_contains(api_fx_calls($sshRunning), "ssh ["), 'ssh is not run in that case');

$r = $withPath($sshFail, fn() => $tunnel($scoped, $fwS['id']));
T::eq(false, $r['json']['success'] ?? null, 'a tunnel that does not come up is a failure');
T::eq('Failed to establish SSH tunnel', $r['json']['error'] ?? null, 'with a generic message (the ssh output goes to the log only)');
T::ok(!str_contains($r['body'], 'Connection timed out'), 'ssh\'s own output is not returned');

$r = $withPath($sshWorks, fn() => $tunnel($scoped, $fwS['id']));
T::eq(true, $r['json']['success'] ?? null, 'a tunnel that comes up is reported');
T::eq(8151, $r['json']['tunnel_port'] ?? null, 'on the proxy port + 1');
$calls = api_fx_calls($sshWorks);
T::ok(str_contains($calls, '[-L] [127.0.0.1:8151:127.0.0.1:443] [root@192.0.2.30]'),
      'ssh gets the forward bound to loopback and the target as one argument');
T::ok(str_contains($calls, '[-o] [StrictHostKeyChecking=accept-new]') && str_contains($calls, '[-o] [UserKnownHostsFile=/etc/opnmgr/known_hosts]'),
      'host keys are pinned in the manager\'s known_hosts');

// =====================================================================================================================
T::group('test_nginx.php: administrators only, reports nginx -t');

$ngOk = api_fx_stub_bin(['nginx' => 'echo "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok" >&2; exit 0']);
$ngBad = api_fx_stub_bin(['nginx' => 'echo "nginx: [emerg] unknown directive \"bogus\"" >&2; exit 1']);
$r = $withPath($ngOk, fn() => api_req('api/test_nginx.php', null));
T::eq(401, $r['status'], 'anonymous is refused');
$r = $withPath($ngOk, fn() => api_req('api/test_nginx.php', $tech));
T::eq(403, $r['status'], 'a technician is refused');
T::eq('', api_fx_calls($ngOk), 'nginx was not run for refused requests');
$r = $withPath($ngOk, fn() => api_req('api/test_nginx.php', $admin));
T::ok(str_contains($r['body'], 'nginx -t (exit 0)') && str_contains($r['body'], 'syntax is ok') && !str_contains($r['body'], 'not valid'),
      'a valid configuration is reported with nginx\'s own output');
T::ok(str_contains(api_fx_calls($ngOk), 'nginx [-t]'), 'nginx was run with -t only');
$r = $withPath($ngBad, fn() => api_req('api/test_nginx.php', $admin));
T::ok(str_contains($r['body'], 'nginx -t (exit 1)') && str_contains($r['body'], 'Do not reload'), 'an invalid configuration is reported as one');

// =====================================================================================================================
T::group('test_ssl.php and update_docs.php: refusals only (one connects to port 443, the other rewrites documentation)');

$r = api_req('api/test_ssl.php', null);
T::eq(401, $r['status'], 'test_ssl: anonymous is refused');
$r = api_req('api/test_ssl.php', $tech);
T::eq(403, $r['status'], 'test_ssl: a technician is refused');
T::ok(!str_contains($r['body'], 'subject:') && !str_contains($r['body'], 'TLS connection'), 'test_ssl: no connection was attempted for the refusal');

$r = api_req('api/update_docs.php', null, ['post' => []]);
T::eq(401, $r['status'], 'update_docs: anonymous is refused');
$r = api_req('api/update_docs.php', $tech, ['post' => []]);
T::eq(403, $r['status'], 'update_docs: a technician is refused');
$r = api_req('api/update_docs.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'update_docs: GET is not allowed');
$r = api_req('api/update_docs.php', $admin, ['post' => [], 'csrf' => false]);
T::eq(403, $r['status'], 'update_docs: a POST without a CSRF token is refused');
T::ok(!str_contains($r['body'], 'output'), 'update_docs: the rebuild did not run');

exit(T::summary());
