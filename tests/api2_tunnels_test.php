<?php
/**
 * api/ coverage, second pass: tunnel administration (tunnel_management.php).
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_tunnels_test.php
 *
 * The endpoint reads the process table (ps), the enabled nginx sites (ls) and kills or removes through sudo. All
 * three are stand-ins first on PATH that record their arguments, so the tests prove which process would be killed
 * and which site removed without touching the host. grep and awk are the real ones.
 */

require_once __DIR__ . '/lib/api2_fixtures.php';

$origPath = (string)getenv('PATH');
$withPath = function (string $bin, callable $fn) use ($origPath) {
    putenv('PATH=' . $bin . ':/usr/bin:/bin');
    try {
        return $fn();
    } finally {
        putenv('PATH=' . $origPath);
    }
};

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('tm-a');
$custB    = api_fx_customer('tm-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('tm-a', $custA, ['ssh_tunnel_port' => 8151]);
$fwB = api_fx_firewall('tm-b', $custB, ['ssh_tunnel_port' => 8161]);

$token = bin2hex(random_bytes(16));
$sess = function (array $fw, int $port, string $status) use ($token): int {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, status, created_at, expires_at, access_token)
                   VALUES (?, '203.0.113.10', ?, ?, NOW() - INTERVAL 5 MINUTE, NOW() + INTERVAL 1 HOUR, ?)")->execute([$fw['id'], $port, $status, $token]);
    return (int)db()->lastInsertId();
};
$sA  = $sess($fwA, 8151, 'active');     // running and configured: healthy
$sA2 = $sess($fwA, 8153, 'active');     // no ssh process: incomplete
$sZ  = $sess($fwA, 8155, 'closed');     // closed but the process still runs: zombie
$sB  = $sess($fwB, 8161, 'active');

$ps = "www-data 4101 0.0 0.1 1 1 ? Ss 10:00 0:00 ssh -N -L 0.0.0.0:8151:localhost:443 root@198.51.100.20\n"
    . "www-data 4105 0.0 0.1 1 1 ? Ss 10:00 0:00 ssh -N -L 0.0.0.0:8155:localhost:443 root@198.51.100.20\n"
    . "www-data 4161 0.0 0.1 1 1 ? Ss 10:00 0:00 ssh -N -L 0.0.0.0:8161:localhost:443 root@198.51.100.21\n"
    . "root 77 0.0 0.0 1 1 ? Ss 10:00 0:00 /usr/sbin/sshd -D";
$orphan = 2000000000;
$bin = api_fx_stub_bin([
    'ps'   => 'printf "%s\n" ' . escapeshellarg($ps),
    'ls'   => 'case "$1" in /etc/nginx/sites-enabled/*) printf "/etc/nginx/sites-enabled/tunnel-session-%s\n" ' . $sA . ' ' . $sZ . ' ' . $sB . ' ' . $orphan . ';; '
            . '/etc/nginx/sites-available/*) printf "x\n";; *) exit 2;; esac',
    'sudo' => 'exit 0',
]);
$call = fn(?array $u, string $action, array $o = []) => $withPath($bin, fn() => api_req('api/tunnel_management.php', $u, ['get' => ['action' => $action]] + $o));
$status = fn(int $id) => (string)api2_val('SELECT status FROM ssh_access_sessions WHERE id = ?', [$id]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('access');
$r = $call(null, 'list');
T::ok(in_array($r['status'], [401, 302], true) && !str_contains($r['body'], '"success":true'), 'anonymous: refused');
$r = $call($readonly, 'kill_tunnel', ['post' => ['session_id' => $sA]]);
T::eq(403, $r['status'], 'read-only cannot kill (tunnel.close)');
$r = $call($tech, 'reset_all', ['post' => []]);
T::ok($r['status'] === 403 && ($r['json']['error'] ?? '') === 'Administrator access required', 'a technician cannot reset every tunnel');
$r = $call($tech, 'kill_tunnel', ['post' => ['session_id' => $sA], 'csrf' => str_repeat('5', 64)]);
T::ok($r['status'] === 403 && $status($sA) === 'active', 'wrong CSRF token: 403, tunnel kept');
$r = $call($readonly, 'frobnicate');
T::eq('Invalid action', $r['json']['error'] ?? null, 'an unknown action is refused');

T::group('list: database sessions matched against processes and nginx sites');
$r = $call($readonly, 'list');
$t = array_column($r['json']['tunnels'] ?? [], null, 'session_id');
T::ok(isset($t[$sA], $t[$sA2], $t[$sZ], $t[$sB]), 'every session is listed for an unrestricted user');
T::ok($t[$sA]['has_ssh_tunnel'] && $t[$sA]['has_nginx_config'] && $t[$sA]['ssh_pid'] === 4101 && !$t[$sA]['is_incomplete'] && $t[$sA]['https_port'] === 8150, 'a healthy tunnel: process, site, pid and the HTTPS port below it');
T::ok(!$t[$sA2]['has_ssh_tunnel'] && $t[$sA2]['is_incomplete'] && $t[$sA2]['ssh_pid'] === null, 'an active session without its process is incomplete');
T::ok($t[$sZ]['is_zombie'], 'a closed session whose process still runs is a zombie');
T::ok(api_leaks_none($r['body'], [$token, $fwA['api_key'], $fwA['api_secret']]), 'no access token or agent credential in the answer');
T::ok(($r['json']['summary']['zombies'] ?? 0) >= 1 && ($r['json']['summary']['incomplete'] ?? 0) >= 1, 'the summary counts zombies and incomplete tunnels');
$r = $call($scoped, 'list');
$ids = array_column($r['json']['tunnels'] ?? [], 'session_id');
T::ok(in_array($sA, $ids, true) && !in_array($sB, $ids, true), 'a scoped technician sees only their customer\'s sessions');

// ---------------------------------------------------------------------------------------------------------------------
T::group('kill_tunnel');
$r = $call($tech, 'kill_tunnel', ['post' => ['session_id' => 0]]);
T::eq('Invalid session ID', $r['json']['error'] ?? null, 'session 0: refused');
$before = api_fx_calls($bin);
$r = $call($scoped, 'kill_tunnel', ['post' => ['session_id' => $sB]]);
$m = $call($scoped, 'kill_tunnel', ['post' => ['session_id' => 2000000000]]);
T::ok(($r['json']['error'] ?? '') === 'Session not found' && $r['body'] === $m['body'], 'another customer\'s session: the same answer as a missing one');
T::ok($status($sB) === 'active' && !str_contains(substr(api_fx_calls($bin), strlen($before)), 'sudo'), 'and nothing is killed or removed');
$before = api_fx_calls($bin);
$r = $call($scoped, 'kill_tunnel', ['post' => ['session_id' => $sA]]);
$calls = substr(api_fx_calls($bin), strlen($before));
T::ok(($r['json']['success'] ?? false) === true && $r['json']['results'] === ['ssh_killed' => true, 'nginx_removed' => true, 'db_updated' => true], 'an in-scope tunnel is killed');
T::ok(str_contains($calls, 'sudo [/usr/local/sbin/opnmgr-nginx-wrapper] [kill-tunnel] [4101]'), 'only the tunnel\'s own process (pid 4101) is killed, through the wrapper');
T::ok(!str_contains($calls, '[4161]') && !str_contains($calls, '[77]'), 'no other process is touched');
T::ok(str_contains($calls, "[remove] [{$sA}]"), 'its nginx site is removed');
T::eq('closed', $status($sA), 'the session is closed');
T::eq(null, api2_val('SELECT ssh_tunnel_port FROM firewalls WHERE id = ?', [$fwA['id']]), 'and the firewall\'s tunnel port released');
T::eq(8161, (int)api2_val('SELECT ssh_tunnel_port FROM firewalls WHERE id = ?', [$fwB['id']]), 'another firewall keeps its port');

// ---------------------------------------------------------------------------------------------------------------------
T::group('cleanup_zombies');
$before = api_fx_calls($bin);
$r = $call($tech, 'cleanup_zombies', ['post' => []]);
$calls = substr(api_fx_calls($bin), strlen($before));
T::ok(($r['json']['success'] ?? false) === true && ($r['json']['results']['zombies_killed'] ?? 0) >= 2, 'closed sessions with running processes are killed (the zombie and the tunnel just closed)');
T::ok(str_contains($calls, '[kill-tunnel] [4105]') && !str_contains($calls, '[kill-tunnel] [4161]'), 'the zombie\'s process is killed; an active tunnel\'s is not');
T::ok(str_contains($calls, "[remove] [{$orphan}]") && !str_contains($calls, "[remove] [{$sB}]"), 'an nginx site with no session is removed; an active session\'s is kept');
T::ok(str_contains($calls, 'sudo [systemctl] [reload] [nginx]'), 'nginx is reloaded after removing sites');

// ---------------------------------------------------------------------------------------------------------------------
T::group('reset_all (administrator)');
$before = api_fx_calls($bin);
$r = $call($admin, 'reset_all', ['post' => []]);
$calls = substr(api_fx_calls($bin), strlen($before));
T::ok(($r['json']['success'] ?? false) === true && ($r['json']['results']['ssh_killed'] ?? 0) === 3 && $r['json']['results']['errors'] === [], 'every tunnel process is killed');
T::ok(str_contains($calls, '[remove-tunnel-sites]') && str_contains($calls, '[reload] [nginx]'), 'tunnel sites are removed and nginx reloaded');
T::ok($status($sB) === 'closed' && $status($sA2) === 'closed', 'every active session is closed');
T::eq(null, api2_val('SELECT ssh_tunnel_port FROM firewalls WHERE id = ?', [$fwB['id']]), 'and tunnel ports released');
$failBin = api_fx_stub_bin(['ps' => 'printf "%s\n" ' . escapeshellarg($ps), 'sudo' => 'echo "denied"; exit 1', 'ls' => 'exit 0']);
$r = $withPath($failBin, fn() => api_req('api/tunnel_management.php', $admin, ['get' => ['action' => 'reset_all'], 'post' => []]));
T::ok(count($r['json']['results']['errors'] ?? []) >= 4 && $r['json']['results']['ssh_killed'] === 0, 'failures to kill and to reload are reported, not hidden');

exit(T::summary());
