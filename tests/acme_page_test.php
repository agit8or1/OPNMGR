<?php
/**
 * The manager's own certificate page end to end (cert.manager_acme): acme.php -> sudo -> the shipped certbot wrapper
 * -> certbot, against the test database.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/acme_page_test.php   (not as root)
 *
 * tests/host_wrappers_test.php checks the wrapper's argument validation on its own. Here the real page runs as a
 * signed-in user (tests/runner.php), stores the domain and contact in `settings`, and calls the real
 * deploy/opnmgr-certbot-wrapper through `sudo -n`, exactly as on a host. What is simulated: `sudo` (a stand-in first on
 * PATH that drops -n and runs the command unprivileged), `certbot` and `systemctl` (recording stand-ins). The page is
 * pointed at the deploy/ copy of the wrapper with OPNMGR_CERTBOT_WRAPPER and the wrapper's log at a scratch file with
 * OPNMGR_WRAPPER_TEST_LOG; the wrapper ignores that override as root. No certificate authority is contacted and no
 * certificate is issued, so this is not validation; the certificate expiry display reads /etc/letsencrypt and is not
 * exercised.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/api_fixtures.php';

if (function_exists('posix_geteuid') && posix_geteuid() === 0) { echo "skip: run as a non-root user\n"; exit(0); }
T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

// --- stand-ins -----------------------------------------------------------------------------------------------------
$bin = api_fx_stub_bin([
    // sudo -n <command...>: run it as this user (the wrapper then refuses to trust nothing it would not trust as root).
    'sudo'      => '[ "$1" = -n ] && shift; exec "$@"',
    'certbot'   => 'mode=$(cat "$(dirname "$0")/certbot_mode" 2>/dev/null)
if [ "$mode" = fail ]; then echo "Certbot failed to authenticate some domains <b>challenge</b>"; exit 1; fi
for a in "$@"; do [ "$a" = --dry-run ] && { echo "Simulating a certificate request <b>dry</b>"; echo "The dry run was successful."; exit 0; }; done
echo "Successfully received certificate."; exit 0',
    'systemctl' => 'exit 0',
]);
$log = api_fx_tmpdir('certbotlog') . '/certbot.log';
putenv('PATH=' . $bin . ':' . getenv('PATH'));
putenv('OPNMGR_WRAPPER_TEST_LOG=' . $log);
$wrapper = TEST_ROOT . '/deploy/opnmgr-certbot-wrapper';
T::ok(is_executable($wrapper), 'the shipped wrapper is executable');

$calls = function () use ($bin): array {
    return array_values(array_filter(explode("\n", api_fx_calls($bin))));
};
$resetCalls = function (string $certbotMode = 'ok') use ($bin, $log): void {
    @unlink("{$bin}/calls.log");
    @unlink($log);
    file_put_contents("{$bin}/certbot_mode", $certbotMode);
};

api_fx_setting('acme_domain', null);
api_fx_setting('acme_email', null);
$setting = function (string $name): ?string {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};
$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$page = function (?array $s, array $post = [], array $o = []) use ($wrapper): array {
    $defines = ['OPNMGR_CERTBOT_WRAPPER' => $o['wrapper'] ?? $wrapper];
    $csrf = array_key_exists('csrf', $o) ? $o['csrf'] : API_FX_CSRF;
    if ($post && $csrf !== false) { $post += ['csrf' => $csrf]; }
    return call_endpoint('acme.php', ['method' => $post ? 'POST' : 'GET', 'session' => $s, 'post' => $post, 'defines' => $defines]);
};
$notice = function (array $r): string {
    return preg_match('#<div class="alert alert-info">(.*?)</div>#s', $r['body'], $m) ? $m[1] : '';
};

// ======================================================================================================================
T::group('Who may use the page');
$resetCalls();
$r = $page($admin);
T::ok($r['status'] === 200 && str_contains($r['body'], 'No certificate found for this domain.'), 'an administrator sees the page; no certificate yet');
$r = $page($tech, ['acme_dry_run' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net']);
T::ok($r['status'] === 403 || !str_contains($r['body'], 'Certbot run'), 'a technician is refused (security.manage)');
T::eq([], $calls(), 'and nothing was run for the technician');
T::eq(null, $setting('acme_domain'), 'nor saved');

// ======================================================================================================================
T::group('Saving the domain and contact');
$r = $page($admin, ['save_acme' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net'], ['csrf' => str_repeat('0', 64)]);
T::ok($notice($r) === 'Bad CSRF' && $setting('acme_domain') === null, 'a wrong CSRF token saves nothing');
$r = $page($admin, ['save_acme' => 1, 'acme_domain' => '../../etc', 'acme_email' => 'ops@example.net']);
T::ok(str_contains($notice($r), 'must be a host name') && $setting('acme_domain') === null, 'a domain that is not a host name is refused');
$r = $page($admin, ['save_acme' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net']);
T::ok($notice($r) === 'ACME settings saved.' && $setting('acme_domain') === 'opn.example.net' && $setting('acme_email') === 'ops@example.net',
    'a host name and contact are stored in settings');
T::ok(str_contains($page($admin)['body'], 'value="opn.example.net"'), 'and shown back in the form');

// ======================================================================================================================
T::group('Test (dry run): page -> sudo -> wrapper -> certbot --dry-run');
$resetCalls();
$r = $page($admin, ['acme_dry_run' => 1, 'acme_domain' => 'dry.example.net', 'acme_email' => 'certs@example.net']);
$c = $calls();
T::eq('sudo [-n] [' . $wrapper . '] [dry.example.net] [certs@example.net] [--dry-run]', $c[0] ?? null, 'the page runs the wrapper through sudo -n with the domain, email and --dry-run');
T::eq('certbot [certonly] [--nginx] [--non-interactive] [--agree-tos] [-m] [certs@example.net] [-d] [dry.example.net] [--dry-run]', $c[1] ?? null,
    'the wrapper runs certbot certonly for that domain and contact, as a dry run');
T::eq(2, count($c), 'nothing else ran: no nginx reload after a dry run');
T::ok(str_starts_with($notice($r), 'Certbot run: ') && str_contains($notice($r), 'The dry run was successful.'), "the page shows certbot's output");
T::ok(str_contains($notice($r), '&lt;b&gt;dry&lt;/b&gt;') && !str_contains($notice($r), '<b>dry</b>'), 'escaped');
T::ok($setting('acme_domain') === 'dry.example.net' && $setting('acme_email') === 'certs@example.net', 'the values used are saved before the run');
$logText = (string)@file_get_contents($log);
T::ok(str_contains($logText, 'certonly --nginx') && str_contains($logText, 'The dry run was successful.'), 'the wrapper logged the command and its output');

// ======================================================================================================================
T::group('Request Certificate: no --dry-run, and nginx is reloaded on success');
$resetCalls();
$r = $page($admin, ['acme_request' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net']);
$c = $calls();
T::eq('sudo [-n] [' . $wrapper . '] [opn.example.net] [ops@example.net]', $c[0] ?? null, 'sudo is called without --dry-run');
T::ok(isset($c[1]) && str_starts_with($c[1], 'certbot [certonly]') && !str_contains($c[1], '--dry-run'), 'certbot issues for real (here, the stand-in)');
T::eq('systemctl [reload] [nginx]', $c[2] ?? null, 'and nginx is reloaded to pick the certificate up');
T::ok(str_contains($notice($r), 'Successfully received certificate.'), 'the page shows the result');

$resetCalls('fail');
$r = $page($admin, ['acme_request' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net']);
$c = $calls();
T::ok(count($c) === 2 && str_starts_with($c[1] ?? '', 'certbot '), 'a failed issue does not reload nginx');
T::ok(str_contains($notice($r), 'Certbot failed to authenticate some domains &lt;b&gt;challenge&lt;/b&gt;'), "certbot's failure is shown, escaped");

// ======================================================================================================================
T::group('Refusals: the page, then the wrapper as the last line');
$resetCalls();
foreach (['-d evil.example.net', '..', 'opn.example.net/../x', 'localhost'] as $bad) {
    $r = $page($admin, ['acme_dry_run' => 1, 'acme_domain' => $bad, 'acme_email' => 'ops@example.net']);
    T::ok(str_contains($notice($r), 'must be a host name'), 'the page refuses the domain ' . json_encode($bad));
}
$r = $page($admin, ['acme_request' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => '']);
T::eq('Domain and email required', $notice($r), 'an empty contact is refused');
T::eq([], $calls(), 'none of those reached sudo');

// The page only checks that an email was given; the root-run wrapper validates it again.
$resetCalls();
$r = $page($admin, ['acme_dry_run' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => '--register-unsafely-without-email@example.net']);
$c = $calls();
T::ok(count($c) === 1 && str_starts_with($c[0], 'sudo '), 'an option-shaped email gets as far as the wrapper');
T::ok(str_contains($notice($r), 'invalid email'), 'which refuses it, and the page shows why');
T::eq(false, is_file($log), 'certbot never ran, so there is no log');

$resetCalls();
$r = $page($admin, ['acme_dry_run' => 1, 'acme_domain' => 'opn.example.net', 'acme_email' => 'ops@example.net'], ['wrapper' => '/nonexistent/opnmgr-certbot-wrapper']);
T::ok($notice($r) === 'Certbot wrapper not available' && $calls() === [], 'a host without the wrapper says so and runs nothing');

exit(T::summary());
