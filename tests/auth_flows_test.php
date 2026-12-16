<?php
/**
 * Signing in, the second factor, signing out and the session checks, through real HTTP requests.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/auth_flows_test.php
 *
 * login.php, verify2fa.php and logout.php are driven through this tree served by `php -S` on 127.0.0.1 with a cookie
 * jar, because the flows depend on what the endpoint subprocess runner cannot show: the Location of each redirect and
 * the session cookie carried from one request to the next. The session checks of inc/auth.php (idle and absolute
 * timeout, the user-agent binding, the configured timeouts) and get_user.php's gate run through tests/runner.php.
 *
 * Covered elsewhere and not repeated: TOTP code arithmetic and replay inside auth_totp_consume()
 * (tests/twofactor_test.php), revocation on demotion, reset and deactivation (tests/session_revocation_test.php), the
 * administrator MFA requirement (tests/mfa_requirement_test.php), get_user.php's field list for an administrator
 * (tests/security_review_b_test.php).
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/secrets.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['users' => [], 'names' => []];
$procs = [];
$sessDir = sys_get_temp_dir() . '/covauth_sess_' . bin2hex(random_bytes(4));
@mkdir($sessDir, 0700, true);
register_shutdown_function(function () use (&$made, &$procs, $sessDir) {
    foreach ($procs as $p) { if (is_resource($p)) { proc_terminate($p); proc_close($p); } }
    foreach ($made['names'] as $n) {
        db()->prepare('DELETE FROM login_attempts WHERE username = ?')->execute([$n]);
    }
    foreach ($made['users'] as $id) {
        db()->prepare("DELETE FROM audit_log WHERE object_type = 'user' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
    }
    foreach (glob($sessDir . '/*') ?: [] as $f) { @unlink($f); }
    @rmdir($sessDir);
});

/** A user with a known password. $totpHex enrols a second factor (stored encrypted, as twofactor_setup.php does). */
function af_user(string $role, string $password, ?string $totpHex = null, array $extra = []): array {
    global $made;
    $name = '__covauth_' . $role . '_' . bin2hex(random_bytes(3));
    $hash = $extra['hash'] ?? password_hash($password, PASSWORD_DEFAULT);
    db()->prepare('INSERT INTO users (username, password, role, is_active, email, totp_secret) VALUES (?, ?, ?, ?, ?, ?)')
        ->execute([$name, $hash, $role, $extra['is_active'] ?? 1, $name . '@example.com',
                   $totpHex !== null ? opnmgr_encrypt($totpHex) : ($extra['totp'] ?? null)]);
    $id = (int)db()->lastInsertId();
    $made['users'][] = $id;
    $made['names'][] = $name;
    return ['id' => $id, 'username' => $name, 'role' => $role];
}

function af_totp_now(string $hex, int $offsetSteps = 0): string {
    $c = (int)floor(time() / 30) + $offsetSteps;
    $h = hash_hmac('sha1', pack('N2', 0, $c), hex2bin($hex), true);
    $o = ord($h[19]) & 0x0F;
    $b = (ord($h[$o]) & 0x7F) << 24 | (ord($h[$o + 1]) & 0xFF) << 16 | (ord($h[$o + 2]) & 0xFF) << 8 | (ord($h[$o + 3]) & 0xFF);
    return str_pad((string)($b % 1000000), 6, '0', STR_PAD_LEFT);
}

function af_audit_count(string $action, int $uid): int {
    $s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = ? AND object_id = ?");
    $s->execute([$action, (string)$uid]);
    return (int)$s->fetchColumn();
}

// ---------------------------------------------------------------------------------------------------------------------
// The manager under `php -S`, measured under scripts/ci/coverage.php like the other servers the suites start.
$port = (function () { $s = stream_socket_server('tcp://127.0.0.1:0'); $n = (int)substr(strrchr(stream_socket_get_name($s, false), ':'), 1); fclose($s); return $n; })();
$procs[] = proc_open([PHP_BINARY, '-d', 'session.save_path=' . $sessDir, '-S', "127.0.0.1:{$port}", '-t', TEST_ROOT],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pp, TEST_ROOT,
    ['PATH' => getenv('PATH'), 'DB_NAME' => getenv('DB_NAME')]
        + array_filter(['PHP_INI_SCAN_DIR' => getenv('PHP_INI_SCAN_DIR'), 'OPNMGR_COVERAGE_DIR' => getenv('OPNMGR_COVERAGE_DIR')], 'is_string'));
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port, $e, $es, 0.1); $i++) { usleep(100000); }

/** A browser: one cookie jar, no redirects followed. */
final class Browser {
    public array $cookies = [];
    public function __construct(private int $port, private string $ua = 'covauth-browser/1.0') {}
    /** @return array{status:int, location:?string, body:string} */
    public function req(string $method, string $path, array $form = []): array {
        $hdr = ["User-Agent: {$this->ua}"];
        if ($this->cookies) {
            $hdr[] = 'Cookie: ' . implode('; ', array_map(fn($k, $v) => "{$k}={$v}", array_keys($this->cookies), $this->cookies));
        }
        $body = '';
        if ($method === 'POST') {
            $body = http_build_query($form);
            $hdr[] = 'Content-Type: application/x-www-form-urlencoded';
        }
        $ctx = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $hdr), 'content' => $body,
            'follow_location' => 0, 'ignore_errors' => true, 'timeout' => 20]]);
        $out = @file_get_contents("http://127.0.0.1:{$this->port}{$path}", false, $ctx);
        $status = 0;
        $location = null;
        foreach ($http_response_header as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d+)#', $h, $m)) { $status = (int)$m[1]; }
            if (stripos($h, 'Location:') === 0) { $location = trim(substr($h, 9)); }
            if (stripos($h, 'Set-Cookie:') === 0 && preg_match('/^Set-Cookie:\s*([^=;]+)=([^;]*)/i', $h, $m)) {
                if ($m[2] === '' || $m[2] === 'deleted') { unset($this->cookies[$m[1]]); } else { $this->cookies[$m[1]] = $m[2]; }
            }
        }
        return ['status' => $status, 'location' => $location, 'body' => (string)$out];
    }
    public function csrf(string $path): string {
        $r = $this->req('GET', $path);
        preg_match('/name="csrf(?:_token)?" value="([0-9a-f]+)"/', $r['body'], $m);
        return $m[1] ?? '';
    }
}

$attempts = function (string $user): int {
    $s = db()->prepare('SELECT COALESCE(SUM(failed_attempts), 0) FROM login_attempts WHERE username = ?');
    $s->execute([$user]);
    return (int)$s->fetchColumn();
};

// =====================================================================================================================
T::group('Signing in with a password');

$tech = af_user('technician', 'correct horse battery');
$b = new Browser($port);
$page = $b->req('GET', '/login.php');
T::eq(200, $page['status'], 'the sign-in page renders for an anonymous visitor');
T::ok(str_contains($page['body'], 'name="csrf_token"') && str_contains($page['body'], 'name="password"'), 'with a CSRF field and the password form');
T::ok(isset($b->cookies['PHPSESSID']), 'and starts a session cookie');

$r = $b->req('POST', '/login.php', ['csrf_token' => str_repeat('0', 64), 'username' => $tech['username'], 'password' => 'correct horse battery']);
T::ok($r['status'] === 200 && $r['location'] === null && str_contains($r['body'], 'Session expired'), 'a forged CSRF token is refused, even with the right password');
T::eq(0, $attempts($tech['username']), 'and does not count against the account (CSRF is checked before the lockout)');
T::eq(302, $b->req('GET', '/profile.php')['status'], 'no session was created by it');

$csrf = $b->csrf('/login.php');
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $tech['username'], 'password' => 'wrong']);
T::ok(str_contains($r['body'], 'Login Failed') && str_contains($r['body'], '4 attempts remaining'), 'a wrong password says how many attempts remain');
T::eq(1, $attempts($tech['username']), 'and is recorded against (username, address)');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND success = 0 AND username = " . db()->quote($tech['username']))->fetchColumn() >= 1,
      'the failure is audited under the attempted username');

$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $tech['username'], 'password' => 'correct horse battery']);
T::eq(302, $r['status'], 'the right password redirects');
T::eq('/dashboard.php', $r['location'], 'to the dashboard (no second factor enrolled for this technician)');
T::eq(0, $attempts($tech['username']), 'a successful sign-in clears the failed attempts');
T::ok(db()->query("SELECT last_login FROM users WHERE id = {$tech['id']}")->fetchColumn() !== null, 'last_login is recorded');
T::ok(af_audit_count('auth.login', $tech['id']) >= 1, 'the sign-in is audited against the account');
$p = $b->req('GET', '/profile.php');
T::ok($p['status'] === 200 && str_contains($p['body'], $tech['username']), 'the session now opens a signed-in page as that user');

T::group('Signing out');
$r = $b->req('GET', '/logout.php');
T::eq(302, $r['status'], 'logout.php redirects');
T::eq('/login.php', $r['location'], 'to the sign-in page');
T::ok(af_audit_count('auth.logout', $tech['id']) >= 1, 'signing out is audited');
$p = $b->req('GET', '/profile.php');
T::ok($p['status'] === 302 && $p['location'] === '/login.php', 'the old session no longer opens a signed-in page');
$anon = (new Browser($port))->req('GET', '/logout.php');
T::ok($anon['status'] === 302 && $anon['location'] === '/login.php', 'logout without a session is harmless and still redirects to sign-in');

// =====================================================================================================================
T::group('Lockout after repeated failures');

$victim = af_user('technician', 'right password here');
$b = new Browser($port);
$csrf = $b->csrf('/login.php');
for ($i = 0; $i < 4; $i++) {
    $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $victim['username'], 'password' => 'guess' . $i]);
}
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $victim['username'], 'password' => 'guess5']);
T::ok(str_contains($r['body'], 'Maximum login attempts exceeded'), 'the fifth wrong password locks the account');
T::ok(db()->query('SELECT locked_until FROM login_attempts WHERE username = ' . db()->quote($victim['username']))->fetchColumn() > date('Y-m-d H:i:s'),
      'locked_until is in the future');
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $victim['username'], 'password' => 'right password here']);
T::ok($r['location'] === null && str_contains($r['body'], 'Account Locked') && str_contains($r['body'], 'try again in'),
      'while locked, even the right password is refused with the remaining time');
T::eq(302, $b->req('GET', '/profile.php')['status'], 'and no session is created');

// =====================================================================================================================
T::group('Deactivated accounts and legacy password hashes');

$gone = af_user('technician', 'still the password', null, ['is_active' => 0]);
$b = new Browser($port);
$csrf = $b->csrf('/login.php');
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $gone['username'], 'password' => 'still the password']);
T::ok($r['location'] === null && str_contains($r['body'], 'Invalid username or password'),
      'a deactivated account with the right password gets the same answer as a wrong password');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND object_id = '{$gone['id']}' AND message LIKE '%deactivated%'")->fetchColumn() === 1,
      'the audit log records why it was refused');

$legacy = af_user('technician', 'old hash pass', null, ['hash' => password_hash('old hash pass', PASSWORD_BCRYPT, ['cost' => 4])]);
$before = (string)db()->query("SELECT password FROM users WHERE id = {$legacy['id']}")->fetchColumn();
$b = new Browser($port);
$csrf = $b->csrf('/login.php');
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $legacy['username'], 'password' => 'old hash pass']);
$after = (string)db()->query("SELECT password FROM users WHERE id = {$legacy['id']}")->fetchColumn();
T::eq('/dashboard.php', $r['location'], 'a weak legacy hash still signs in');
T::ok($after !== $before && password_verify('old hash pass', $after) && !password_needs_rehash($after, PASSWORD_DEFAULT),
      'and is rehashed to the current algorithm and cost on that sign-in');

// =====================================================================================================================
T::group('Second factor');

$secret = bin2hex(random_bytes(20));
$two = af_user('readonly', 'two factor pass', $secret);
$b = new Browser($port);
$csrf = $b->csrf('/login.php');
$r = $b->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $two['username'], 'password' => 'two factor pass']);
T::eq('/verify2fa.php', $r['location'], 'the right password of an enrolled account goes to the second factor, not the dashboard');
T::ok(af_audit_count('auth.login.2fa_required', $two['id']) === 1, 'the accepted password is audited as awaiting the second factor');
$p = $b->req('GET', '/profile.php');
T::ok($p['status'] === 302 && $p['location'] === '/login.php', 'a password alone does not open signed-in pages');
$v = $b->req('GET', '/verify2fa.php');
T::ok($v['status'] === 200 && str_contains($v['body'], 'one-time-code'), 'the code form is shown to the pending session');

$vcsrf = $b->csrf('/verify2fa.php');
$r = $b->req('POST', '/verify2fa.php', ['csrf' => str_repeat('f', 64), 'code' => af_totp_now($secret)]);
T::ok($r['location'] === null && str_contains($r['body'], 'Session expired'), 'a forged CSRF token on the code form is refused even with a valid code');
$wrong = af_totp_now($secret) === '000000' ? '000001' : '000000';
$r = $b->req('POST', '/verify2fa.php', ['csrf' => $vcsrf, 'code' => $wrong]);
T::ok($r['location'] === null && str_contains($r['body'], 'Invalid code'), 'a wrong code is refused');
T::ok(af_audit_count('auth.login.2fa_failed', $two['id']) === 1, 'and audited');
T::eq(1, $attempts($two['username']), 'a wrong code counts against the same lockout as a wrong password');

$code = af_totp_now($secret);
$r = $b->req('POST', '/verify2fa.php', ['csrf' => $vcsrf, 'code' => $code]);
T::eq('/dashboard.php', $r['location'], 'the right code completes the sign-in');
T::eq(0, $attempts($two['username']), 'and clears the failed attempts');
T::ok(af_audit_count('auth.login.2fa_verified', $two['id']) === 1, 'the second factor is audited');
$p = $b->req('GET', '/profile.php');
T::ok($p['status'] === 200 && str_contains($p['body'], $two['username']), 'the session is now signed in');
$v = $b->req('GET', '/verify2fa.php');
T::ok($v['status'] === 302 && $v['location'] === '/login.php', 'the code page has nothing pending any more');
$b->req('GET', '/logout.php');

// The same code again, through a fresh sign-in: refused (3.109.2), and the session stays pending.
$b2 = new Browser($port);
$csrf = $b2->csrf('/login.php');
$b2->req('POST', '/login.php', ['csrf_token' => $csrf, 'username' => $two['username'], 'password' => 'two factor pass']);
$vcsrf = $b2->csrf('/verify2fa.php');
$r = $b2->req('POST', '/verify2fa.php', ['csrf' => $vcsrf, 'code' => $code]);
T::ok($r['location'] === null && str_contains($r['body'], 'Invalid code'), 'a code that was already used is refused on the next sign-in');
T::ok(af_audit_count('auth.totp_replay', $two['id']) >= 1, 'and the replay is audited');
T::eq(302, $b2->req('GET', '/profile.php')['status'], 'no session is granted by a replayed code');

// Five wrong codes end the pending session: the password has to be entered again.
for ($i = 0; $i < 4; $i++) {
    $r = $b2->req('POST', '/verify2fa.php', ['csrf' => $vcsrf, 'code' => sprintf('%06d', 100000 + $i)]);
}
T::eq('/login.php', $r['location'], 'the fifth wrong code (counting the replay) sends the visitor back to sign in');
$v = $b2->req('GET', '/verify2fa.php');
T::ok($v['status'] === 302 && $v['location'] === '/login.php', 'and the pending second factor is gone');
$r = $b2->req('POST', '/verify2fa.php', ['csrf' => $vcsrf, 'code' => af_totp_now($secret, 1)]);
T::ok($r['location'] === '/login.php' && $b2->req('GET', '/profile.php')['status'] === 302, 'a valid code after that grants nothing');

T::group('The pending second factor is bound to time and address');
$pending = fn(array $extra) => $extra + ['pending_2fa_user_id' => $two['id'], 'pending_2fa_started' => time(), 'pending_2fa_tries' => 0,
                               'pending_2fa_ip' => '203.0.113.10'];
$ok = call_endpoint('verify2fa.php', ['method' => 'GET', 'session' => $pending([])]);
T::ok($ok['status'] === 200 && str_contains($ok['body'], 'one-time-code'), 'control: a fresh pending session from the same address gets the form');
$old = call_endpoint('verify2fa.php', ['method' => 'GET', 'session' => $pending(['pending_2fa_started' => time() - 301])]);
T::ok($old['status'] === 302 && !str_contains($old['body'], 'one-time-code'), 'one older than five minutes is sent back to sign in');
$moved = call_endpoint('verify2fa.php', ['method' => 'GET', 'session' => $pending(['pending_2fa_ip' => '198.51.100.23'])]);
T::ok($moved['status'] === 302 && !str_contains($moved['body'], 'one-time-code'), 'one completed from a different address is sent back to sign in');
$spent = call_endpoint('verify2fa.php', ['method' => 'POST', 'session' => $pending(['pending_2fa_tries' => 5, 'csrf_token' => str_repeat('a', 64)]),
    'post' => ['csrf' => str_repeat('a', 64), 'code' => af_totp_now($secret, 1)]]);
T::ok($spent['status'] === 302 && (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.2fa_verified' AND object_id = '{$two['id']}'")->fetchColumn() === 1,
      'a pending session that used its five tries is refused before the code is even checked');

// =====================================================================================================================
T::group('Session checks on every request');

$s = af_user('technician', 'session checks');
$sess = fn(array $over = []) => array_merge(['user_id' => $s['id'], 'username' => $s['username'], 'role' => 'technician', 'session_version' => 0,
    'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'user_agent' => 'covauth-agent/1'], $over);
$probe = fn(array $session, string $ua = 'covauth-agent/1') => call_endpoint('profile.php', ['method' => 'GET', 'session' => $session,
    'headers' => ['Accept' => 'application/json', 'User-Agent' => $ua]]);

$r = $probe($sess());
T::ok($r['status'] === 200 && str_contains($r['body'], $s['username']), 'control: a fresh session from the same browser is signed in');
$r = $probe($sess(['last_activity' => time() - 3700]));
T::ok($r['status'] === 401 && ($r['json']['message'] ?? '') === 'Not authenticated', 'an hour of inactivity ends the session (401 for a JSON caller)');
$r = $probe($sess(['login_time' => time() - 43300]));
T::eq(401, $r['status'], 'twelve hours after sign-in the session ends, however active it was');
$r = $probe($sess(), 'some-other-browser/2');
T::eq(401, $r['status'], 'a session cookie replayed from a different user agent is refused');
$r = call_endpoint('profile.php', ['method' => 'GET', 'session' => $sess(['last_activity' => time() - 3700])]);
T::eq(302, $r['status'], 'a page request with an expired session is redirected rather than answered with JSON');

$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('session_idle_timeout','session_absolute_timeout')")->fetchAll(PDO::FETCH_KEY_PAIR);
$restore = function () use ($saved) {
    db()->exec("DELETE FROM settings WHERE name IN ('session_idle_timeout','session_absolute_timeout')");
    foreach ($saved as $k => $v) { db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]); }
};
register_shutdown_function($restore);
$set = fn(string $k, string $v) => db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
try {
    $set('session_idle_timeout', '120');
    T::eq(401, $probe($sess(['last_activity' => time() - 200]))['status'], 'a configured idle timeout of two minutes applies');
    T::eq(200, $probe($sess(['last_activity' => time() - 60]))['status'], 'and a session idle for one minute survives it');
    $set('session_idle_timeout', '5');
    T::eq(200, $probe($sess(['last_activity' => time() - 200]))['status'], 'an idle timeout below one minute is ignored (the one-hour default applies)');
    $set('session_absolute_timeout', '600');
    T::eq(401, $probe($sess(['login_time' => time() - 900]))['status'], 'a configured absolute timeout of ten minutes applies');
} finally {
    $restore();
}

// =====================================================================================================================
T::group('get_user.php');
$admin = af_user('admin', 'admin pass', null, ['totp' => 'enc:v1:test-fixture-enrolled']);
$adminSess = ['user_id' => $admin['id'], 'username' => $admin['username'], 'role' => 'admin', 'session_version' => 0,
              'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time()];
$r = call_endpoint('get_user.php', ['method' => 'GET', 'session' => $adminSess, 'get' => ['id' => $two['id']]]);
T::ok($r['status'] === 200 && ($r['json']['username'] ?? null) === $two['username'], 'an administrator reads a user');
T::eq([], array_diff(array_keys($r['json'] ?? ['x' => 1]), ['id', 'username', 'first_name', 'last_name', 'email', 'role', 'is_active', 'created_at', 'last_login']),
      'only the edit-form fields are returned');
T::ok(!str_contains($r['body'], '$2y$') && !str_contains($r['body'], 'enc:'), 'no password hash or encrypted secret appears anywhere in the body');
T::eq(400, call_endpoint('get_user.php', ['method' => 'GET', 'session' => $adminSess])['status'], 'no id: 400');
T::eq(404, call_endpoint('get_user.php', ['method' => 'GET', 'session' => $adminSess, 'get' => ['id' => 2147483000]])['status'], 'an unknown id: 404');
$r = call_endpoint('get_user.php', ['method' => 'GET', 'session' => $sess(['user_agent' => null]), 'get' => ['id' => $admin['id']]]);
T::ok($r['status'] === 302 && !str_contains($r['body'], $admin['username']), 'a technician is redirected away and sees nothing');
$r = call_endpoint('get_user.php', ['method' => 'GET', 'get' => ['id' => $admin['id']]]);
T::ok($r['status'] === 302 && $r['body'] === '', 'an anonymous caller is redirected to sign in and sees nothing');

exit(T::summary());
