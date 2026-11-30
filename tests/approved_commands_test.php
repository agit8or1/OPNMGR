<?php
/**
 * The approved command catalogue gates the raw shell, and its wildcards cannot carry shell syntax.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/approved_commands_test.php
 *
 * Before 3.83.0 approved_commands.php edited a table nothing consulted, and the
 * unused validator matched with SQL LIKE, under which 'ping -c 4 %' also
 * approved 'ping -c 4 x; rm -rf /'. This suite pins the matcher and drives the
 * real api/queue_command.php, api/validate_command.php, approved_commands.php
 * and settings.php against the test database.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/approved_commands.php';

$made = ['users' => [], 'firewalls' => [], 'patterns' => []];
$savedSettings = db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN ('raw_command_mode', 'raw_command_enabled')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$made, $savedSettings) {
    foreach ($made['firewalls'] as $id) {
        try { db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$id]); } catch (Throwable $e) {}
        try { db()->prepare('DELETE FROM audit_log WHERE firewall_id = ?')->execute([$id]); } catch (Throwable $e) {}
        try { db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]); } catch (Throwable $e) {}
    }
    foreach ($made['patterns'] as $p) {
        try { db()->prepare('DELETE FROM approved_commands WHERE command_pattern = ?')->execute([$p]); } catch (Throwable $e) {}
    }
    foreach ($made['users'] as $id) {
        try { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]); } catch (Throwable $e) {}
    }
    db()->exec("DELETE FROM settings WHERE `name` IN ('raw_command_mode', 'raw_command_enabled')");
    foreach ($savedSettings as $k => $v) db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?)')->execute([$k, $v]);
});

$csrf = str_repeat('a', 64);
function admin(): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__approved_admin_' . bin2hex(random_bytes(3))]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function setting(string $k, ?string $v): void {
    db()->prepare('DELETE FROM settings WHERE `name` = ?')->execute([$k]);
    if ($v !== null) db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?)')->execute([$k, $v]);
}
function pattern(string $p, string $risk = 'LOW', int $confirm = 0, int $timeout = 30): void {
    global $made;
    db()->prepare('DELETE FROM approved_commands WHERE command_pattern = ?')->execute([$p]);
    db()->prepare('INSERT INTO approved_commands (command_pattern, description, category, risk_level, requires_confirmation, timeout_seconds) VALUES (?, ?, "network", ?, ?, ?)')
        ->execute([$p, 'test ' . $p, $risk, $confirm, $timeout]);
    $made['patterns'][] = $p;
}

T::group('Wildcards carry arguments, never shell syntax');
$m = fn(string $p, string $c) => approved_command_matches($p, $c);
T::ok($m('ping -c 4 %', 'ping -c 4 192.0.2.1'), 'an address fills the wildcard');
T::ok($m('ping -c 4 %', 'ping -c 4 host.example.net'), 'a hostname fills the wildcard');
T::ok($m('ping -c 4 %', 'ping -c 4 2001:db8::1'), 'an IPv6 address fills the wildcard');
foreach ([
    'ping -c 4 x; rm -rf /'         => 'a semicolon',
    'ping -c 4 x && reboot'         => 'an && chain',
    'ping -c 4 x | sh'              => 'a pipe',
    'ping -c 4 $(reboot)'           => 'command substitution',
    'ping -c 4 `reboot`'            => 'backticks',
    "ping -c 4 x\nreboot"           => 'a newline',
    'ping -c 4 x > /etc/rc.conf'    => 'a redirect',
    'ping -c 4 "x y"'               => 'quotes',
    'ping -c 4 a b'                 => 'a second argument',
    'ping -c 4 -f'                  => 'an extra option',
    'ping -c 4 '                    => 'an empty argument',
] as $cmd => $what) {
    T::ok(!$m('ping -c 4 %', $cmd), "a wildcard refuses {$what}");
}
T::ok(!$m('tail -% /var/log/%', 'tail -50 /var/log/../../etc/master.passwd'), 'a wildcard refuses .. (no escaping /var/log)');
T::ok($m('tail -% /var/log/%', 'tail -50 /var/log/system.log'), 'two wildcards each take one argument');
T::ok($m('ps aux | grep %', 'ps aux | grep unbound'), 'shell syntax written into the pattern by an administrator is allowed');
T::ok(!$m('ps aux | grep %', 'ps aux | grep unbound | sh'), '... but only exactly as written');
T::ok(!$m('uptime', 'uptime; reboot'), 'a literal pattern matches only itself');
T::ok(!$m('uptime', ' uptime'), 'whitespace counts');
T::ok($m('opnsense_version', 'opnsense_version') && !$m('opnsense_version', 'opnsenseXversion'), '_ is literal, not a LIKE wildcard');
T::ok(!$m('ping%', 'ping -c 4 x'), 'a wildcard never spans spaces');

T::group('Patterns that cannot be stored');
T::ok(approved_command_pattern_problem('%') !== null, 'a bare wildcard is refused');
T::ok(approved_command_pattern_problem('% status') !== null, 'a pattern starting with a wildcard is refused');
T::ok(approved_command_pattern_problem("uptime\nreboot") !== null, 'a multi-line pattern is refused');
T::ok(approved_command_pattern_problem('ping %%') !== null, 'adjacent wildcards are refused');
T::ok(approved_command_pattern_problem('service % status') === null, 'a normal pattern is accepted');

T::group('Several matches: the strictest terms apply');
$cat = [
    ['id' => 1, 'command_pattern' => 'service % status', 'description' => 'a', 'risk_level' => 'LOW', 'requires_confirmation' => 0, 'timeout_seconds' => 30],
    ['id' => 2, 'command_pattern' => 'service unbound %', 'description' => 'b', 'risk_level' => 'HIGH', 'requires_confirmation' => 1, 'timeout_seconds' => 10],
];
$c = approved_command_check('service unbound status', $cat);
T::eq('HIGH', $c['risk'], 'highest risk');
T::ok($c['requires_confirmation'], 'confirmation if any match asks');
T::eq(10, $c['timeout_seconds'], 'shortest timeout');
T::ok(!approved_command_check('service unbound status; reboot', $cat)['approved'], 'an injection matches nothing');
T::eq("/usr/bin/timeout 10 /bin/sh -c 'ps aux | grep x'", approved_command_with_timeout('ps aux | grep x', 10), 'short timeouts are enforced with timeout(1), quoted');
T::eq('uptime', approved_command_with_timeout('uptime', 300), 'the agent already stops a command at 300 seconds');

T::group('Mode');
setting('raw_command_mode', null); setting('raw_command_enabled', null);
T::eq('off', raw_command_mode(), 'no settings: off');
setting('raw_command_enabled', '1');
T::eq('any', raw_command_mode(), 'the older switch on means unrestricted, as before');
setting('raw_command_mode', 'approved');
T::eq('approved', raw_command_mode(), 'raw_command_mode wins');
T::ok(raw_commands_enabled(), 'approved mode counts as enabled');
setting('raw_command_mode', 'bogus'); setting('raw_command_enabled', '0');
T::eq('off', raw_command_mode(), 'an unknown mode falls back to the older switch');

// --- The real endpoints -------------------------------------------------------
db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, platform_family, platform_os_version, platform_detection_confidence, platform_verified_at) VALUES (?, "198.51.100.77", ?, "online", "opnsense", "26.7.8", "high", NOW())')
    ->execute(['__approved_fw__', hash('md5', 'approved' . random_bytes(6))]);
$fw = $made['firewalls'][] = (int)db()->lastInsertId();
$admin = admin();
pattern('ping -c 4 %', 'LOW', 0, 20);
pattern('pkg update', 'MEDIUM', 1, 120);
$queue = fn(string $cmd, bool $confirm = false) => call_endpoint('api/queue_command.php', ['session' => $admin,
    'body' => ['csrf_token' => $csrf, 'firewall_id' => $fw, 'command' => $cmd, 'confirm_raw' => $confirm]]);
$lastRow = function () use ($fw) {
    $s = db()->prepare('SELECT command, risk_level, is_raw, parameters FROM firewall_commands WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
    $s->execute([$fw]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};
$count = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fw}")->fetchColumn();

T::group('Approved mode enforces the catalogue');
setting('raw_command_mode', 'approved');
$r = $queue('ping -c 4 192.0.2.1');
T::eq(200, $r['status'], 'an approved command without confirmation is queued (its entry does not ask for it)');
$row = $lastRow();
T::eq("/usr/bin/timeout 20 /bin/sh -c 'ping -c 4 192.0.2.1'", $row['command'] ?? null, 'it is queued with the catalogue timeout');
T::eq('LOW', $row['risk_level'] ?? null, 'and the catalogue risk, not CRITICAL');
$before = $count();
$r = $queue('ping -c 4 192.0.2.1; reboot', true);
T::eq(403, $r['status'], 'an injection attempt is refused even with confirmation');
T::eq($before, $count(), 'and nothing is queued');
$rej = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'command.raw' AND firewall_id = {$fw} AND success = 0")->fetchColumn();
T::ok($rej >= 1, 'the refusal is audited');
T::eq(403, $queue('reboot', true)['status'], 'a command outside the catalogue is refused');
T::eq(400, $queue('pkg update')['status'], 'an entry that requires confirmation is held without it');
T::eq(200, $queue('pkg update', true)['status'], 'and queued with it');

T::group('Other modes');
setting('raw_command_mode', 'off');
T::eq(403, $queue('ping -c 4 192.0.2.1', true)['status'], 'off refuses even approved commands');
setting('raw_command_mode', 'any');
T::eq(400, $queue('uname -a')['status'], 'unrestricted still requires confirmation');
T::eq(200, $queue('uname -a', true)['status'], 'unrestricted queues any confirmed command');
T::eq('CRITICAL', $lastRow()['risk_level'] ?? null, 'as CRITICAL');

T::group('Preview endpoint uses the same matcher');
setting('raw_command_mode', 'approved');
$v = call_endpoint('api/validate_command.php', ['session' => $admin, 'body' => ['csrf' => $csrf, 'command' => 'ping -c 4 x; rm -rf /']]);
T::eq(false, $v['json']['accepted'] ?? null, 'the injection the old LIKE validator approved is refused');
$v = call_endpoint('api/validate_command.php', ['session' => $admin, 'body' => ['csrf' => $csrf, 'command' => 'ping -c 4 192.0.2.9']]);
T::eq(true, $v['json']['accepted'] ?? null, 'an approved command is accepted');
T::eq(['ping -c 4 %'], $v['json']['matched_patterns'] ?? null, 'and names its pattern');

T::group('Catalogue page');
$post = fn(array $p) => call_endpoint('approved_commands.php', ['session' => $admin, 'post' => ['csrf' => $csrf] + $p]);
$made['patterns'][] = 'traceroute -m 8 %';
$post(['add_command' => 1, 'command_pattern' => 'traceroute -m 8 %', 'description' => 'trace', 'category' => 'network', 'risk_level' => 'LOW', 'timeout_seconds' => 60]);
$id = (int)db()->query("SELECT id FROM approved_commands WHERE command_pattern = 'traceroute -m 8 %'")->fetchColumn();
T::ok($id > 0, 'an administrator adds an entry');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'command.catalogue' AND object_id = '{$id}'")->fetchColumn() >= 1, 'the addition is audited');
$made['patterns'][] = '% status';
$r = $post(['add_command' => 1, 'command_pattern' => '% status', 'description' => 'x', 'category' => 'system', 'risk_level' => 'LOW', 'timeout_seconds' => 30]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM approved_commands WHERE command_pattern = '% status'")->fetchColumn(), 'a pattern starting with a wildcard is refused');
$made['patterns'][] = 'uptime -x';
$post(['add_command' => 1, 'command_pattern' => 'uptime -x', 'description' => 'x', 'category' => 'nonsense', 'risk_level' => 'LOW', 'timeout_seconds' => 30]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM approved_commands WHERE command_pattern = 'uptime -x'")->fetchColumn(), 'an unknown category is refused');
$r = $post(['test_command' => 1, 'command' => 'traceroute -m 8 192.0.2.1']);
T::ok(str_contains($r['body'], 'id="approved-command-test"') && str_contains($r['body'], 'Approved: risk LOW'), 'the page tests a command against the catalogue');
T::ok(str_contains($r['body'], 'limited to this catalogue'), 'the page states the current mode');
$post(['delete_command' => 1, 'command_id' => $id]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM approved_commands WHERE id = {$id}")->fetchColumn(), 'an entry is removed');

T::group('Settings choose the mode');
$r = call_endpoint('settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_security_policy' => 1, 'raw_command_mode' => 'approved', 'agent_claim_window_hours' => 24, 'require_mfa_for_admins' => 1]]);
T::eq('approved', raw_command_mode(), 'settings.php stores the approved mode');
T::eq('1', db()->query("SELECT `value` FROM settings WHERE `name` = 'raw_command_enabled'")->fetchColumn(), 'and keeps the older switch in step');
call_endpoint('settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_security_policy' => 1, 'raw_command_mode' => 'root-please', 'agent_claim_window_hours' => 24]]);
T::eq('approved', raw_command_mode(), 'an unknown mode is refused');
call_endpoint('settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_security_policy' => 1, 'raw_command_mode' => 'off', 'agent_claim_window_hours' => 24, 'require_mfa_for_admins' => 1]]);
T::eq('off', raw_command_mode(), 'and off turns it off');
T::eq('0', db()->query("SELECT `value` FROM settings WHERE `name` = 'raw_command_enabled'")->fetchColumn(), 'in both settings');

exit(T::summary());
