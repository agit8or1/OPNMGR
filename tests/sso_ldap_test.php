<?php
/**
 * LDAP / Active Directory sign-in (security.sso_saml_ldap, inc/sso_ldap.php, inc/sso_accounts.php, docs/SSO.md).
 *
 * The directory is simulated through the transport seam $GLOBALS['OPNMGR_LDAP_TRANSPORT'] (the PHP ldap extension and
 * a server are not needed): FakeDirectory implements SsoLdapConnection, logs every operation, and evaluates the
 * filter it receives the way a server would for the equality and wildcard assertions the tests use, so a filter that
 * was not escaped would really match other entries. Everything else is the real code: the TLS policy, the empty
 * password refusal, the escaping, the entry count, the user bind, account resolution, the session and the audit log.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_sso && DB_NAME=opnsense_fw_test_sso php tests/sso_ldap_test.php
 */

ob_start();
session_save_path(sys_get_temp_dir());

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/sso_ldap.php';

const LDAP_TEST_IP = '203.0.113.88';
const BASE = 'ou=staff,dc=corp,dc=example';
$_SERVER['REMOTE_ADDR'] = LDAP_TEST_IP;
$_SERVER['HTTP_USER_AGENT'] = 'ldap-test';
$svcPassword = 'svc-' . bin2hex(random_bytes(6));   // gitleaks:allow (random per run)

$made = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name LIKE 'sso\\_ldap\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$made, $saved) {
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_ldap%' OR username IN ('jdoe', 'adm1', 'pending1')");
    foreach ($made as $id) {
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
    }
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_ldap\\_%'");
    foreach ($saved as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute([LDAP_TEST_IP]);
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
});

/** RFC 4515 value unescaping, for the fake server. */
function ldap_unescape(string $v): string
{
    return (string)preg_replace_callback('/\\\\([0-9a-fA-F]{2})/', fn($m) => chr(hexdec($m[1])), $v);
}

final class FakeDirectory implements SsoLdapConnection
{
    /** @var list<string> */
    public static array $log = [];
    public static bool $tlsWorks = true;
    public static string $servicePassword = '';
    /** @var list<array{dn: string, password: string, attrs: array<string, list<string>>}> */
    public static array $entries = [];

    public function __construct(public array $cfg) { self::$log[] = 'open ' . $cfg['uri']; }

    public function startTls(): bool { self::$log[] = 'starttls'; return self::$tlsWorks; }

    public function bind(?string $dn, ?string $password): bool
    {
        self::$log[] = 'bind ' . ($dn ?? 'anonymous');
        if ($dn === $this->cfg['bind_dn'] && $dn !== '' && $password === self::$servicePassword) {
            return true;
        }
        foreach (self::$entries as $e) {
            // A real server: an empty password with a DN is an unauthenticated bind that succeeds.
            if ($e['dn'] === $dn && ($password === '' || $password === $e['password'])) {
                return true;
            }
        }
        return false;
    }

    public function search(string $base, string $filter, array $attributes, int $sizeLimit): array
    {
        self::$log[] = 'search ' . $filter;
        // Every (attr=value) assertion; the filter is treated as an OR of them (enough for the filters used here).
        // A value with an unescaped * is a wildcard, exactly what an injected * would become on a real server.
        preg_match_all('/\(([A-Za-z]+)=((?:[^()\\\\]|\\\\[0-9a-fA-F]{2})*)\)/', $filter, $m, PREG_SET_ORDER);
        $hits = [];
        foreach (self::$entries as $e) {
            foreach ($m as [, $attr, $raw]) {
                $re = '/^' . implode('.*', array_map(fn($p) => preg_quote(ldap_unescape($p), '/'), explode('*', $raw))) . '$/i';
                foreach ($e['attrs'][strtolower($attr)] ?? [] as $val) {
                    if (preg_match($re, $val)) { $hits[$e['dn']] = ['dn' => $e['dn'], 'attrs' => $e['attrs']]; }
                }
            }
        }
        $hits = array_values($hits);
        return ['ok' => true, 'entries' => array_slice($hits, 0, $sizeLimit), 'more' => count($hits) > $sizeLimit, 'error' => ''];
    }

    public function error(): string { return 'fake error'; }
    public function close(): void { self::$log[] = 'close'; }
}

$GLOBALS['OPNMGR_LDAP_TRANSPORT'] = fn(array $cfg) => new FakeDirectory($cfg);
FakeDirectory::$servicePassword = $svcPassword;

function dir_entry(string $uid, string $pw, array $extra = []): array
{
    return ['dn' => "uid={$uid}," . BASE, 'password' => $pw, 'attrs' => $extra + [
        'uid' => [$uid], 'entryuuid' => ['uuid-' . $uid], 'mail' => ["{$uid}@corp.example.com"], 'memberof' => [],
        'givenname' => ['Given'], 'sn' => ['Family']]];
}

function ldap_set(array $s): void
{
    foreach ($s as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute(['sso_ldap_' . $k, (string)$v]);
    }
}
function ldap_reset(array $extra = []): void
{
    global $svcPassword;
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_ldap\\_%'");
    save_secret_setting('sso_ldap_bind_password', $svcPassword);
    ldap_set($extra + ['enabled' => 1, 'uri' => 'ldaps://dc1.corp.example', 'bind_dn' => 'cn=svc,dc=corp,dc=example', 'base_dn' => BASE]);
    db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute([LDAP_TEST_IP]);
    FakeDirectory::$log = [];
    FakeDirectory::$tlsWorks = true;
    $_SESSION = ['initiated' => true];
}
function ldap_mk_user(string $role, array $extra = []): array
{
    global $made;
    $name = '__ldap_' . $role . '_' . bin2hex(random_bytes(3));
    $row = $extra + ['email' => $name . '@corp.example.com', 'is_active' => 1, 'totp_secret' => null];
    db()->prepare('INSERT INTO users (username, password, role, email, is_active, totp_secret) VALUES (?,?,?,?,?,?)')
        ->execute([$name, password_hash('local pw', PASSWORD_DEFAULT), $role, $row['email'], $row['is_active'], $row['totp_secret']]);
    $id = (int)db()->lastInsertId();
    $made[] = $id;
    return ['id' => $id, 'username' => $name, 'email' => $row['email']];
}
function last_audit(string $action): ?array
{
    $s = db()->prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1');
    $s->execute([$action]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}
function log_at(int $i): ?string
{
    return FakeDirectory::$log[$i] ?? null;
}
function log_has(string $prefix): bool
{
    foreach (FakeDirectory::$log as $l) { if (str_starts_with($l, $prefix)) { return true; } }
    return false;
}

// ================================================================================================================
T::group('Defaults and configuration policy');

db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_ldap\\_%'");
$c = sso_ldap_config();
T::ok(!$c['enabled'] && $c['starttls'] && !$c['allow_plain'] && !$c['auto_provision'] && $c['local_login'] && !$c['role_sync'],
    'no settings: off, StartTLS on, plain LDAP refused, no auto-provisioning, local sign-in kept');
T::ok(in_array('sso_ldap_bind_password', opnmgr_secret_settings(), true), 'the bind password is a registered secret setting');
FakeDirectory::$entries = [dir_entry('jdoe', 'right pw')];
FakeDirectory::$log = [];
T::eq('disabled', sso_ldap_authenticate('jdoe', 'right pw', $c)['code'], 'disabled: refused');
T::ok(FakeDirectory::$log === [], 'disabled: the directory is never contacted');

$base = ['uri' => 'ldap://dc1.corp.example', 'starttls' => false, 'allow_plain' => false, 'base_dn' => BASE,
         'user_filter' => SSO_LDAP_DEFAULT_FILTER, 'ca_file' => '', 'bind_dn' => '', 'bind_password' => ''];
T::ok(str_contains(sso_ldap_config_error($base), 'StartTLS'), 'ldap:// without StartTLS and without the explicit allowance: not usable');
T::eq('', sso_ldap_config_error(['starttls' => true] + $base), 'ldap:// with StartTLS: usable');
T::eq('', sso_ldap_config_error(['allow_plain' => true] + $base), 'ldap:// with plain LDAP explicitly allowed: usable');
T::eq('', sso_ldap_config_error(['uri' => 'ldaps://dc1.corp.example:636'] + $base), 'ldaps:// : usable');
T::ok(sso_ldap_config_error(['uri' => 'http://dc1'] + $base) !== '', 'another scheme: not usable');
T::ok(sso_ldap_config_error(['user_filter' => '(uid=admin)'] + $base + ['starttls' => true]) !== '', 'a filter without {username}: not usable');
T::ok(sso_ldap_config_error(['bind_dn' => 'cn=svc', 'starttls' => true] + $base) !== '', 'a bind DN without its password: not usable');
T::ok(sso_ldap_config_error(['ca_file' => 'relative.pem', 'starttls' => true] + $base) !== '', 'a relative CA file path: not usable');

ldap_reset(['uri' => 'ldap://dc1.corp.example', 'starttls' => 0]);
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok(!$r['ok'] && $r['code'] === 'unavailable' && FakeDirectory::$log === [], 'TLS required: plain ldap:// is refused before any connection (no password leaves)');

ldap_reset(['uri' => 'ldap://dc1.corp.example', 'starttls' => 1]);
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok($r['ok'] && log_at(1) === 'starttls' && log_at(2) === 'bind cn=svc,dc=corp,dc=example', 'ldap:// + StartTLS: TLS is started before the first bind');
ldap_reset(['uri' => 'ldap://dc1.corp.example', 'starttls' => 1]);
FakeDirectory::$tlsWorks = false;
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok(!$r['ok'] && $r['code'] === 'unavailable' && !log_has('bind'), 'StartTLS failing: nothing is bound (neither the service nor the user password is sent)');
ldap_reset();
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok($r['ok'] && !log_has('starttls'), 'ldaps:// : no StartTLS (the connection is TLS from the start)');
ldap_reset(['uri' => 'ldap://dc1.corp.example', 'starttls' => 0, 'allow_plain' => 1]);
T::ok(sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config())['ok'], 'plain LDAP only with the explicit allowance');
$src = (string)file_get_contents(TEST_ROOT . '/inc/sso_ldap.php');
T::ok(str_contains($src, 'LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_HARD') && !preg_match('/X_TLS_(NEVER|ALLOW|TRY)/', $src),
    'the extension connection always demands a valid certificate (no option to turn verification off)');

// ================================================================================================================
T::group('Authentication');

ldap_reset();
FakeDirectory::$entries = [dir_entry('jdoe', 'right pw')];
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok($r['ok'] && $r['identity']['subject'] === 'uuid-jdoe' && $r['identity']['email'] === 'jdoe@corp.example.com'
    && $r['identity']['provider'] === BASE, 'right password: authenticated, identity from the entry (entryUUID, mail)');
T::ok(log_has('bind uid=jdoe,' . BASE), 'the user is checked by binding as the entry\'s DN');

ldap_reset();
$r = sso_ldap_authenticate('jdoe', 'wrong pw', sso_ldap_config());
T::ok(!$r['ok'] && $r['code'] === 'credentials' && $r['error'] === 'wrong password', 'wrong password: refused');

ldap_reset();
$r = sso_ldap_authenticate('jdoe', '', sso_ldap_config());
T::ok(!$r['ok'] && $r['code'] === 'credentials' && FakeDirectory::$log === [],
    'empty password: refused before the directory is contacted (the fake server, like a real one, would accept the unauthenticated bind)');
T::ok((new FakeDirectory(sso_ldap_config()))->bind('uid=jdoe,' . BASE, ''), 'control: the fake directory does accept an empty-password bind');

ldap_reset();
T::ok(!sso_ldap_authenticate('nobody', 'x', sso_ldap_config())['ok'], 'unknown user name: refused');
T::ok(!sso_ldap_authenticate(str_repeat('a', 300), 'x', sso_ldap_config())['ok'] && !sso_ldap_authenticate("jd\noe", 'x', sso_ldap_config())['ok'],
    'over-long or control-character user names: refused');

// Injection: without escaping, "*" would match every entry and ")(" would add assertions.
T::eq('\\2a\\29\\28uid=\\2a\\5c\\00', strtr('*)(uid=*\\' . "\0", ['\\' => '\\5c', '*' => '\\2a', '(' => '\\28', ')' => '\\29', "\0" => '\\00']), 'control: the RFC 4515 escapes');
T::eq('\\2a\\29\\28uid=\\2a\\5c\\00', sso_ldap_escape_filter('*)(uid=*\\' . "\0"), 'the user name is escaped for a filter (\\ * ( ) NUL)');
FakeDirectory::$entries = [dir_entry('jdoe', 'right pw'), dir_entry('adm1', 'admin pw')];
ldap_reset();
$r = sso_ldap_authenticate('*', 'right pw', sso_ldap_config());
T::ok(!$r['ok'] && str_contains((string)log_at(2), '(uid=\\2a)') && $r['error'] === 'no directory entry for this user name',
    'user name "*": sent escaped, matches nothing');
T::ok(count((new FakeDirectory(sso_ldap_config()))->search(BASE, '(uid=*)', [], 10)['entries']) === 2, 'control: an unescaped * would have matched every entry');
ldap_reset();
$r = sso_ldap_authenticate('jdoe)(uid=adm1', 'admin pw', sso_ldap_config());
T::ok(!$r['ok'] && !log_has('bind uid=adm1'), 'user name with ")(": cannot add an assertion and bind as someone else');
ldap_reset();
$r = sso_ldap_authenticate('jd*', 'right pw', sso_ldap_config());
T::ok(!$r['ok'], 'a partial wildcard is not a wildcard');

// More than one entry.
FakeDirectory::$entries = [dir_entry('jdoe', 'right pw'), dir_entry('jdoe', 'other pw', ['entryuuid' => ['uuid-2']]) + ['dn' => 'uid=jdoe,ou=other,' . BASE]];
FakeDirectory::$entries[1]['dn'] = 'uid=jdoe,ou=other,' . BASE;
ldap_reset();
$r = sso_ldap_authenticate('jdoe', 'right pw', sso_ldap_config());
T::ok(!$r['ok'] && str_contains($r['error'], 'more than one') && !log_has('bind uid=jdoe'), 'two matching entries: refused, no user bind');

// ================================================================================================================
T::group('Accounts, groups and the session');

FakeDirectory::$entries = [dir_entry('jdoe', 'right pw', ['memberof' => ['CN=NOC,OU=Groups,DC=corp,DC=example', 'cn=OPNManager Admins,ou=Groups,dc=corp,dc=example']])];

// Linking by the directory's e-mail address.
$u = ldap_mk_user('readonly', ['email' => 'jdoe@corp.example.com']);
ldap_reset();
$r = sso_ldap_login('jdoe', 'right pw');
T::ok($r['result'] === true && (int)($_SESSION['user_id'] ?? 0) === $u['id'] && ($_SESSION['auth_method'] ?? '') === 'ldap', 'linked by e-mail address and signed in');
$link = db()->prepare('SELECT * FROM sso_identities WHERE user_id = ?');
$link->execute([$u['id']]);
$row = $link->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['method'] === 'ldap' && $row['subject'] === 'uuid-jdoe' && $row['provider'] === BASE, 'the link is recorded (method, base DN, entryUUID)');
T::ok(last_audit('auth.ldap.link') !== null && (int)last_audit('auth.ldap.login')['success'] === 1, 'link and sign-in audited');
db()->prepare('UPDATE users SET email = ? WHERE id = ?')->execute(['changed@corp.example.com', $u['id']]);
ldap_reset();
T::ok(sso_ldap_login('jdoe', 'right pw')['result'] === true && (int)$_SESSION['user_id'] === $u['id'], 'next sign-in: found by the link, not the address');
ldap_reset();
$r = sso_ldap_login('jdoe', 'wrong pw');
T::ok($r['result'] === false && !isset($_SESSION['user_id']), 'wrong password with a linked account: not signed in');
$a = last_audit('auth.ldap.login');
T::ok($a !== null && (int)$a['success'] === 0 && str_contains((string)$a['message'], 'wrong password'), 'the refusal is audited with its reason');

// Disabled account: refused even with the right password.
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$u['id']]);
ldap_reset();
$r = sso_ldap_login('jdoe', 'right pw');
T::ok($r['result'] === false && $r['code'] === 'inactive' && !isset($_SESSION['user_id']), 'deactivated account: refused with the right directory password');
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['id']]);

// A deactivated account is never linked.
$u = ldap_mk_user('technician', ['email' => 'jdoe@corp.example.com', 'is_active' => 0]);
ldap_reset();
T::ok(sso_ldap_login('jdoe', 'right pw')['code'] === 'inactive', 'deactivated account with the address: not linked');
$cnt = db()->prepare('SELECT COUNT(*) FROM sso_identities WHERE user_id = ?');
$cnt->execute([$u['id']]);
T::eq(0, (int)$cnt->fetchColumn(), 'no link recorded for the deactivated account');
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['id']]);

// Auto-provisioning and group mapping.
ldap_reset();
T::eq('no_account', sso_ldap_login('jdoe', 'right pw')['code'], 'no account and auto-provisioning off: refused');
ldap_reset(['auto_provision' => 1, 'role_map' => "NOC = technician\nCN=OPNManager Admins,OU=Groups,DC=corp,DC=example = admin"]);
$r = sso_ldap_login('jdoe', 'right pw');
$prov = db()->query("SELECT * FROM users WHERE username = 'jdoe'")->fetch(PDO::FETCH_ASSOC);
T::ok($r['result'] === true && $prov && $prov['role'] === 'admin', 'auto-provisioned; the most privileged mapped group wins (DN compared without case)');
T::ok($prov && password_get_info($prov['password'])['algo'] !== null && !password_verify('right pw', $prov['password']), 'the provisioned account does not store the directory password');
db()->exec("DELETE FROM users WHERE username = 'jdoe'");
ldap_reset(['auto_provision' => 1, 'role_map' => 'noc = technician']);
sso_ldap_login('jdoe', 'right pw');
T::eq('technician', db()->query("SELECT role FROM users WHERE username = 'jdoe'")->fetchColumn(), 'a group can be named by its CN');
db()->exec("DELETE FROM users WHERE username = 'jdoe'");
ldap_reset(['auto_provision' => 1, 'role_map' => 'Unrelated = admin']);
T::eq('no_account', sso_ldap_login('jdoe', 'right pw')['code'], 'no group maps and no default role: no account');
ldap_reset(['auto_provision' => 1, 'role_map' => 'Unrelated = admin', 'default_role' => 'readonly']);
sso_ldap_login('jdoe', 'right pw');
T::eq('readonly', db()->query("SELECT role FROM users WHERE username = 'jdoe'")->fetchColumn(), 'no group maps: the default role');
ldap_reset(['role_sync' => 1, 'role_map' => 'NOC = technician']);
sso_ldap_login('jdoe', 'right pw');
T::eq('technician', db()->query("SELECT role FROM users WHERE username = 'jdoe'")->fetchColumn(), 'role sync: the mapping is applied at the next sign-in');
db()->exec("DELETE FROM users WHERE username = 'jdoe'");

// Local second factor.
$u = ldap_mk_user('technician', ['email' => 'jdoe@corp.example.com', 'totp_secret' => bin2hex(random_bytes(16))]);
ldap_reset();
$r = sso_ldap_login('jdoe', 'right pw');
T::ok($r['result'] === '2fa' && (int)($_SESSION['pending_2fa_user_id'] ?? 0) === $u['id'] && !isset($_SESSION['user_id'])
    && ($_SESSION['pending_2fa_via'] ?? '') === 'ldap', 'account with TOTP: the local second factor is still due (no session yet)');
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['id']]);

// Break-glass.
ldap_reset(['local_login' => 0]);
T::ok(!sso_local_login_permitted(['role' => 'technician']) && sso_local_login_permitted(['role' => 'admin']),
    'local sign-in off: refused for non-administrators, always kept for administrators');
ldap_reset(['local_login' => 0, 'enabled' => 0]);
T::ok(sso_local_login_permitted(['role' => 'technician']), 'the setting has no effect while LDAP is disabled');

// Unlink.
$u = ldap_mk_user('readonly', ['email' => 'jdoe@corp.example.com']);
ldap_reset();
sso_ldap_login('jdoe', 'right pw');
T::ok(sso_identity_unlink($u['id'], 'ldap') && !sso_identity_unlink($u['id'], 'ldap'), 'unlink removes the link once');

// The real connection class, without the seam: with the extension (CI installs it) a closed port fails cleanly; without
// it the settings test says LDAP support is not installed.
$seam = $GLOBALS['OPNMGR_LDAP_TRANSPORT'];
unset($GLOBALS['OPNMGR_LDAP_TRANSPORT']);
$closed = ['uri' => 'ldaps://127.0.0.1:1', 'timeout' => 1] + sso_ldap_config();
$t = sso_ldap_test($closed);
T::ok(!$t['ok'] && (function_exists('ldap_connect') ? str_contains($t['text'], 'service bind failed') : str_contains($t['text'], 'not installed')),
    function_exists('ldap_connect') ? 'ldap extension: a server that is not there fails cleanly' : 'no ldap extension: reported as not installed');
T::ok(!sso_ldap_authenticate('jdoe', 'right pw', $closed)['ok'], 'no reachable directory: nobody is signed in');
$GLOBALS['OPNMGR_LDAP_TRANSPORT'] = $seam;

// ================================================================================================================
T::group('Pages');

$login = (string)file_get_contents(TEST_ROOT . '/login.php');
$lockAt = strpos($login, '$lockout_status[\'locked\']');
T::ok($lockAt !== false && strpos($login, 'sso_ldap_login(') > $lockAt && strpos($login, 'record_failed_attempt') > strpos($login, 'sso_ldap_login('),
    'login.php: directory sign-in runs after the lockout check and failures are counted like local ones');
ldap_reset();
$r = call_endpoint('login.php', ['method' => 'GET', 'remote_addr' => LDAP_TEST_IP]);
T::ok($r['status'] === 200 && (sso_ldap_available() || !str_contains($r['body'], 'id="auth-source"')), 'login.php: the source choice appears only when LDAP support is installed');
ldap_reset(['enabled' => 0]);
$r = call_endpoint('login.php', ['method' => 'GET', 'remote_addr' => LDAP_TEST_IP]);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'id="auth-source"'), 'login.php: no source choice while LDAP is disabled');

ldap_reset();
$sess = ['initiated' => true, 'csrf_token' => 'tok'];
$r = call_endpoint('login.php', ['method' => 'POST', 'remote_addr' => LDAP_TEST_IP, 'session' => $sess,
    'post' => ['csrf_token' => 'tok', 'username' => '__ldap_nobody', 'password' => 'x', 'auth_source' => 'ldap']]);
$n = db()->prepare('SELECT COUNT(*) FROM login_attempts WHERE ip_address = ?');
$n->execute([LDAP_TEST_IP]);
T::ok($r['status'] === 200 && (int)$n->fetchColumn() >= 1, 'login.php POST with auth_source=ldap: refused and counted toward the lockout');

$admin = ['user_id' => 1, 'username' => 'admin', 'role' => 'admin', 'initiated' => true, 'csrf_token' => 'tok', 'login_time' => time(),
          'created_at' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'ip_address' => LDAP_TEST_IP, 'user_agent' => ''];
$adminId = (int)db()->query("SELECT id FROM users WHERE role = 'admin' AND is_active = 1 ORDER BY id LIMIT 1")->fetchColumn();
if ($adminId === 0) {
    $adminId = ldap_mk_user('admin')['id'];
}
$admin['user_id'] = $adminId;
$admin['username'] = (string)db()->query('SELECT username FROM users WHERE id = ' . $adminId)->fetchColumn();
$restoreMfa = db()->query("SELECT value FROM settings WHERE name = 'require_mfa_for_admins'")->fetchColumn();
db()->exec("INSERT INTO settings (name, value) VALUES ('require_mfa_for_admins', '0') ON DUPLICATE KEY UPDATE value = '0'");
$r = call_endpoint('sso_settings.php', ['method' => 'GET', 'remote_addr' => LDAP_TEST_IP, 'session' => $admin, 'get' => ['tab' => 'ldap']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'name="bind_password"') && str_contains($r['body'], 'value="ldap_save"')
    && !str_contains($r['body'], $svcPassword), 'settings LDAP tab renders; the stored bind password is never written into the page');
T::ok(sso_ldap_available() || str_contains($r['body'], 'LDAP support is not installed on this server'), 'without the extension the tab says LDAP support is not installed');
$r = call_endpoint('sso_settings.php', ['method' => 'POST', 'remote_addr' => LDAP_TEST_IP, 'session' => $admin, 'get' => ['tab' => 'ldap'],
    'post' => ['csrf' => 'tok', 'action' => 'ldap_save', 'enabled' => '1', 'uri' => 'ldap://dc9.corp.example', 'base_dn' => BASE]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'StartTLS') && db()->query("SELECT value FROM settings WHERE name = 'sso_ldap_uri'")->fetchColumn() !== 'ldap://dc9.corp.example',
    'saving ldap:// without StartTLS: refused, nothing saved');
$r = call_endpoint('sso_settings.php', ['method' => 'POST', 'remote_addr' => LDAP_TEST_IP, 'session' => $admin,
    'post' => ['csrf' => 'tok', 'action' => 'ldap_save', 'enabled' => '1', 'uri' => 'ldaps://dc9.corp.example', 'base_dn' => BASE,
               'starttls' => '1', 'bind_dn' => 'cn=svc2', 'bind_password' => 'new-secret-pw', 'role_map' => 'admins = admin']]);
$stored = (string)db()->query("SELECT value FROM settings WHERE name = 'sso_ldap_bind_password'")->fetchColumn();
T::ok(in_array($r['status'], [302, 303], true) && $stored !== '' && $stored !== 'new-secret-pw' && get_secret_setting('sso_ldap_bind_password') === 'new-secret-pw',
    'saving a valid configuration: the bind password is stored encrypted');
T::eq('ldaps://dc9.corp.example', sso_ldap_config()['uri'], 'the server is saved');
db()->prepare("INSERT INTO settings (name, value) VALUES ('require_mfa_for_admins', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$restoreMfa === false ? '1' : $restoreMfa]);
if ($restoreMfa === false) {
    db()->exec("DELETE FROM settings WHERE name = 'require_mfa_for_admins'");
}

exit(T::summary());
