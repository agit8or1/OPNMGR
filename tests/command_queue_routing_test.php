<?php
/**
 * Every firewall command goes through the shared queue (3.110.2, roadmap security.direct_queue_writes).
 *
 * About fifteen older files inserted shell commands into firewall_commands directly, so those commands carried no
 * catalogue action, risk classification or audit entry, and were delivered as raw shell - among them an hourly
 * "emergency reset" that killed every process with "agent" in its name, a reboot, an agent reset that restarted
 * nothing, and the tunnel monitor's SSH key re-deploy (quoted with addslashes(), queued every two minutes).
 * Users of these paths now queue catalogue actions through queue_firewall_command(); unused legacy writers were
 * removed. This suite fails if a direct insert comes back.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/command_queue_routing_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/speedtest.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

T::group('No direct writes to the command queue');
$files = array_filter(explode("\n", (string)shell_exec('cd ' . escapeshellarg(TEST_ROOT) . ' && git ls-files "*.php"')));
$direct = [];
foreach ($files as $f) {
    if (str_starts_with($f, 'tests/') || $f === 'inc/agent_commands.php' || str_starts_with($f, 'vendor/')) { continue; }
    $code = (string)preg_replace(['~/\*.*?\*/~s', '~^\s*//.*$~m'], '', (string)file_get_contents(TEST_ROOT . '/' . $f));
    if (preg_match('/INSERT\s+INTO\s+firewall_commands/i', $code)) { $direct[] = $f; }
}
T::ok(count($files) > 300, 'the scan sees the tracked PHP files (' . count($files) . ')');
T::eq([], array_values($direct), 'only queue_firewall_command() inserts into firewall_commands');

T::group('New catalogue actions');
$cat = agent_command_catalog();
$key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEexampleEXAMPLEexampleEXAMPLE0000 manager@example';
$ok = validate_action_params('ssh_key_deploy', ['public_key' => $key]);
T::ok($ok['ok'], 'a well-formed public key is accepted');
$cmd = ($cat['ssh_key_deploy']['build'])($ok['params']);
T::ok(str_contains($cmd, escapeshellarg($key)) && str_contains($cmd, 'grep -qxF') && str_contains($cmd, 'chmod 600'), 'the key is quoted with escapeshellarg and appended once');
foreach (['ssh-rsa AAAA $(id)', "ssh-rsa AAAA\nssh-rsa BBBB", 'command="sh" ssh-rsa AAAA', '`id`', ''] as $bad) {
    T::ok(!validate_action_params('ssh_key_deploy', ['public_key' => $bad])['ok'], 'refused: ' . json_encode($bad));
}
T::ok(str_contains(($cat['ssh_host_keys']['build'])([]), 'ssh-keygen -lf') && $cat['ssh_host_keys']['risk'] === 'LOW', 'host key fingerprints: read-only, LOW risk');
T::eq('remote.tunnel', platform_action_capability('ssh_key_deploy'), 'key deploy needs the tunnel capability');
T::eq('remote.tunnel', platform_action_capability('ssh_host_keys'), 'host keys too');
T::eq('diagnostics.network', platform_action_capability('speedtest_run'), 'speed tests are a network diagnostic');

T::group('Callers use the catalogue');
$src = fn(string $f) => (string)file_get_contents(TEST_ROOT . '/' . $f);
T::ok(str_contains($src('api/reboot_firewall.php'), "build_structured_command('reboot'"), 'reboot: catalogue action (was a raw /sbin/reboot)');
T::ok(str_contains($src('api/reset_agent.php'), "build_structured_command('agent_restart'"), 'agent reset: catalogue action (the old script restarted nothing)');
$reset = $src('scripts/auto_reset_stale_agents.php');
T::ok(str_contains($reset, "build_structured_command('agent_restart'") && !str_contains($reset, "grep -i agent") && !str_contains($reset, 'rm -rf /tmp/*agent*'),
      'stale-agent reset: a narrow agent restart, not "kill everything named agent"');
$mon = (string)preg_replace('~^\s*//.*$~m', '', $src('cron/tunnel_health_monitor.php'));   // code, not comments
T::ok(str_contains($mon, "build_structured_command('ssh_key_deploy'") && !str_contains($mon, 'addslashes(') && str_contains($mon, 'INTERVAL 30 MINUTE'),
      'tunnel monitor: key re-deploy through the catalogue, at most one per 30 minutes');
T::ok(str_contains($src('scripts/manage_ssh_keys.php'), "build_structured_command('ssh_key_deploy'"), 'key manager: catalogue action');
T::ok(str_contains($src('scripts/pin_host_keys.php'), "build_structured_command('ssh_host_keys'"), 'host key pinning: catalogue action');
foreach (['api/check_firewall_health.php', 'api/auto_onboard_firewall.php', 'api/queue_os_update.php', 'api/tunnel_close.php', 'cleanup_agents.php',
          'scripts/setup_permanent_ssh_rule.php', 'scripts/queue_upgrade.php', 'scripts/check_agent_version.php'] as $gone) {
    T::ok(!is_file(TEST_ROOT . '/' . $gone) || !in_array($gone, $files, true), "unused legacy writer removed: {$gone}");
}

T::group('Speed tests through the shared queue');
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, agent_version, platform_family, platform_detection_confidence, platform_verified_at)
               VALUES (?, '10.0.0.9', ?, 'online', '1.9.2', 'opnsense', 'high', NOW())")->execute(['__q_' . bin2hex(random_bytes(3)), md5(random_bytes(8))]);
$fid = (int)db()->lastInsertId();
register_shutdown_function(function () use ($fid) {
    db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$fid]);
    db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fid]);
});
$q = speedtest_queue($fid, 'test');
$row = db()->query('SELECT * FROM firewall_commands WHERE id = ' . (int)$q['command_id'])->fetch(PDO::FETCH_ASSOC);
T::ok($q['ok'] && $row && $row['action'] === 'speedtest_run' && (int)$row['is_raw'] === 0 && $row['command_type'] === 'speedtest' && speedtest_is_command($row['command']),
      'a speed test is a structured speedtest_run command (the scheduler\'s duplicate check and the result handler still see command_type speedtest)');
$aud = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'command.%' AND firewall_id = ?");
$aud->execute([$fid]);
T::ok((int)$aud->fetchColumn() >= 1, 'and it is audited');

exit(T::summary());
