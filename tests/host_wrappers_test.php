<?php
/**
 * The root-run wrappers acme.php and fail2ban.php call are shipped and refuse
 * anything they should not run.
 *
 * Run with: php tests/host_wrappers_test.php      (no database; must not run as root)
 *
 * Before 3.82.0 these three existed only as hand-installed copies on one host:
 * the certbot wrapper accepted ".." as a domain and then removed
 * /etc/letsencrypt/live/<domain>; the service wrapper let www-data stop
 * sshd, mysql or ufw; and 3.81.3's sudoers file left all three out, so both
 * pages failed silently. Arguments are checked with OPNMGR_WRAPPER_VALIDATE_ONLY,
 * which the wrappers ignore when running as root.
 */

$root = dirname(__DIR__);
$passed = 0; $failed = 0;
function check(string $what, bool $ok): void { global $passed, $failed; if ($ok) { $passed++; return; } $failed++; echo "FAIL: {$what}\n"; }
if (function_exists('posix_geteuid') && posix_geteuid() === 0) { echo "skip: run as a non-root user\n"; exit(0); }

function run(string $wrapper, array $args): int {
    global $root;
    $cmd = 'OPNMGR_WRAPPER_VALIDATE_ONLY=1 bash ' . escapeshellarg("{$root}/deploy/{$wrapper}") . ' '
         . implode(' ', array_map('escapeshellarg', $args)) . ' >/dev/null 2>&1';
    exec($cmd, $o, $rc);
    return $rc;
}

// --- certbot ---------------------------------------------------------------
check('certbot: a real hostname and email are accepted', run('opnmgr-certbot-wrapper', ['opn.example.net', 'ops@example.net']) === 0);
check('certbot: --dry-run is accepted', run('opnmgr-certbot-wrapper', ['opn.example.net', 'ops@example.net', '--dry-run']) === 0);
foreach (['..', '.', 'a..b.com', '../etc', '-d evil.com', 'opn.example.net/x', 'opn example.net', 'localhost', '*.example.net', str_repeat('a', 64) . '.com'] as $bad) {
    check("certbot: domain " . json_encode($bad) . " is refused", run('opnmgr-certbot-wrapper', [$bad, 'ops@example.net']) === 2);
}
foreach (['-m@x.com', 'no-at-sign', 'a@b', 'a b@example.net'] as $bad) {
    check("certbot: email " . json_encode($bad) . " is refused", run('opnmgr-certbot-wrapper', ['opn.example.net', $bad]) === 2);
}
check('certbot: a third argument other than --dry-run is refused', run('opnmgr-certbot-wrapper', ['opn.example.net', 'ops@example.net', '--staging']) === 2);
$cb = implode("\n", array_filter(file("{$root}/deploy/opnmgr-certbot-wrapper") ?: [], fn($l) => !preg_match('/^\s*#/', $l)));
check('certbot: removes nothing', !preg_match('/\brm\s+-|\bln\s+-s/', $cb));

// --- fail2ban --------------------------------------------------------------
check('fail2ban: status', run('opnmgr-fail2ban-wrapper', ['status']) === 0);
check('fail2ban: status of a jail', run('opnmgr-fail2ban-wrapper', ['status', 'sshd']) === 0);
check('fail2ban: ban an IPv4 address', run('opnmgr-fail2ban-wrapper', ['ban', 'sshd', '203.0.113.9']) === 0);
check('fail2ban: unban an IPv6 address', run('opnmgr-fail2ban-wrapper', ['unban', 'sshd', '2001:db8::1']) === 0);
check('fail2ban: reload', run('opnmgr-fail2ban-wrapper', ['reload']) === 0);
check('fail2ban: unban validates the address', run('opnmgr-fail2ban-wrapper', ['unban', 'sshd', '--all']) === 2);
check('fail2ban: an out-of-range octet is refused', run('opnmgr-fail2ban-wrapper', ['ban', 'sshd', '300.1.1.1']) === 2);
check('fail2ban: a jail with spaces or options is refused', run('opnmgr-fail2ban-wrapper', ['ban', '--x y', '203.0.113.9']) === 2);
check('fail2ban: an unknown action is refused', run('opnmgr-fail2ban-wrapper', ['stop']) === 2);

// --- service ---------------------------------------------------------------
check('service: fail2ban status', run('opnmgr-service-wrapper', ['fail2ban', 'status']) === 0);
foreach ([['sshd', 'stop'], ['mysql', 'stop'], ['ufw', 'disable'], ['nginx', 'restart'], ['fail2ban', 'stop'], ['fail2ban', 'disable']] as $bad) {
    check('service: ' . implode(' ', $bad) . ' is refused', run('opnmgr-service-wrapper', $bad) === 2);
}

// --- shipped and permitted --------------------------------------------------
$sudoers = (string)file_get_contents("{$root}/deploy/sudoers-opnsense-manager");
foreach (['opnmgr-certbot-wrapper', 'opnmgr-fail2ban-wrapper', 'opnmgr-service-wrapper'] as $w) {
    check("{$w} is in deploy/sudoers-opnsense-manager", str_contains($sudoers, "/usr/local/sbin/{$w}"));
    check("{$w} validate-only mode is ignored as root", str_contains((string)file_get_contents("{$root}/deploy/{$w}"), '$EUID -ne 0'));
}
check('settings.php carries no second copy of the ACME or fail2ban handlers',
    !str_contains((string)file_get_contents("{$root}/settings.php"), 'opnmgr-certbot-wrapper'));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
