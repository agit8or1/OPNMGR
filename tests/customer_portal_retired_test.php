<?php
/**
 * The customer portal is retired: OPNManager is staff-only (3.150.0, docs/CUSTOMER_PORTAL.md, roadmap msp.tenant_logins).
 *
 *  - a fresh install has no portal setting, no portal page and no 'customer' role option; the role holds nothing;
 *  - upgrading a database where the portal was in use (rows seeded as migration 0089 allowed: customer accounts,
 *    their API tokens and single sign-on links, published reports, both settings) through migration 0092 and
 *    scripts/migrate.php disables and signs out the accounts, revokes the tokens, removes the links, clears the
 *    publications and deletes the settings, records each in audit_log, and is a no-op the second time; the read-only
 *    preview (scripts/retire_customer_portal.php --dry-run) counts exactly what the migration then changes;
 *  - independently of the migration, a session of a customer-role account ends on its next request (on every script
 *    that loads inc/bootstrap.php, before the page runs), its password sign-in and its second factor are refused with
 *    the same answer as a wrong password, and authz.retired_identity_denied is audited;
 *  - portal/*.php and the old portal report download answer a bare 404 for everyone;
 *  - OpenID Connect, LDAP and SAML never sign in, link, provision or promote a retired identity, nor link or provision
 *    a staff account by the e-mail address of one;
 *  - a role edit can neither set 'customer' nor turn a retired account into staff; a retired account cannot be enabled;
 *  - a retired account's API token is refused; a re-inserted customer_logins_enabled = 1 changes nothing;
 *  - staff password sign-in, staff two-factor, staff customer scope and staff report generation still work.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_retired && DB_NAME=opnsense_fw_test_retired php tests/customer_portal_retired_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/public_api.php';
require_once TEST_ROOT . '/inc/reports/jobs.php';
require_once TEST_ROOT . '/inc/sso_accounts.php';

$dbName = (string)db()->query('SELECT DATABASE()')->fetchColumn();
if (!str_starts_with($dbName, 'opnsense_fw_test')) {
    fwrite(STDERR, "refusing to run against {$dbName}\n");
    exit(2);
}

$tag = bin2hex(random_bytes(3));
$storage = sys_get_temp_dir() . '/opnmgr_retired_' . $tag;
mkdir($storage, 0750, true);
$keep = ['customer_logins_enabled', 'customer_logins_require_mfa', 'report_storage_path', 'public_api_enabled', 'require_mfa_for_admins'];
$in = "'" . implode("','", $keep) . "'";
$settingsBefore = db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN ({$in})")->fetchAll(PDO::FETCH_KEY_PAIR);
$cleanup = ['users' => [], 'customers' => [], 'firewalls' => []];

function rt_setting(string $n, ?string $v): void
{
    if ($v === null) {
        db()->prepare('DELETE FROM settings WHERE `name` = ?')->execute([$n]);
        return;
    }
    db()->prepare('INSERT INTO settings (`name`,`value`) VALUES (?,?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$n, $v]);
}

register_shutdown_function(function () use (&$cleanup, $storage, $settingsBefore, $keep) {
    foreach ($keep as $n) {
        rt_setting($n, $settingsBefore[$n] ?? null);
    }
    foreach ($cleanup['users'] as $u) {
        db()->prepare('DELETE FROM api_tokens WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM sso_identities WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_rt\\_%'");
    foreach ($cleanup['firewalls'] as $f) {
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$f]);
    }
    foreach ($cleanup['customers'] as $c) {
        foreach (['report_shares' => 'report_id IN (SELECT id FROM reports WHERE customer_id = ?)', 'reports' => 'customer_id = ?',
                  'report_jobs' => 'customer_id = ?', 'sites' => 'customer_id = ?'] as $t => $w) {
            try { db()->prepare("DELETE FROM {$t} WHERE {$w}")->execute([$c]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]);
    }
    exec('rm -rf ' . escapeshellarg($storage));
});
rt_setting('report_storage_path', $storage);
rt_setting('require_mfa_for_admins', '0');

/** A users row and a signed-in session for it. */
function rt_user(string $role, ?int $customerId = null, ?string $password = null, ?string $totp = null, int $active = 1): array
{
    global $cleanup;
    $name = '__rt_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, email, role, customer_id, is_active, totp_secret) VALUES (?,?,?,?,?,?,?)')
        ->execute([$name, password_hash($password ?? bin2hex(random_bytes(8)), PASSWORD_DEFAULT), $name . '@example.test', $role, $customerId, $active, $totp]);
    $id = (int)db()->lastInsertId();
    $cleanup['users'][] = $id;
    return ['id' => $id, 'username' => $name, 'session' => ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => 'rttok']];
}

function rt_call(string $script, ?array $session = null, array $opt = []): array
{
    $opt['session'] = $session;
    $opt['method'] = $opt['method'] ?? 'GET';
    $opt['server'] = ($opt['server'] ?? []) + ['SCRIPT_FILENAME' => TEST_ROOT . '/' . $script];
    return call_endpoint($script, $opt);
}

function rt_denials(int $userId): int
{
    $s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.retired_identity_denied' AND object_id = ?");
    $s->execute([(string)$userId]);
    return (int)$s->fetchColumn();
}

function rt_totp(string $hexSecret, int $ts): string
{
    $h = hash_hmac('sha1', pack('N2', 0, (int)floor($ts / 30)), (string)hex2bin($hexSecret), true);
    $o = ord($h[19]) & 0x0F;
    $b = (ord($h[$o]) & 0x7F) << 24 | (ord($h[$o + 1]) & 0xFF) << 16 | (ord($h[$o + 2]) & 0xFF) << 8 | (ord($h[$o + 3]) & 0xFF);
    return str_pad((string)($b % 1000000), 6, '0', STR_PAD_LEFT);
}

$T = [];
foreach (['A', 'B'] as $n) {
    db()->prepare('INSERT INTO customers (name, timezone) VALUES (?, "UTC")')->execute(["__rt Customer {$n} {$tag}"]);
    $cid = (int)db()->lastInsertId();
    $cleanup['customers'][] = $cid;
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, enrolled_at, last_checkin, platform_family)
                   VALUES (?, '198.51.100.81', ?, 'online', ?, '2026-01-01', NOW(), 'opnsense')")
        ->execute(["rtfw{$n}{$tag}", bin2hex(random_bytes(8)), $cid]);
    $fw = (int)db()->lastInsertId();
    $cleanup['firewalls'][] = $fw;
    $T[$n] = ['cust' => $cid, 'fw' => $fw];
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Fresh install: no portal, no customer role');
// ---------------------------------------------------------------------------------------------------------------------
$schema = (string)file_get_contents(TEST_ROOT . '/database/schema.sql');
T::ok(!preg_match('/customer_logins_(enabled|require_mfa)/', $schema), 'schema.sql seeds no customer login setting');
T::ok(str_contains($schema, "'0092_retire_customer_portal.sql'"), 'schema.sql records migration 0092 as applied (fresh install = first migrate.php no-op)');
T::ok(!in_array('customer', OPNMGR_ROLES, true) && in_array('customer', OPNMGR_RETIRED_ROLES, true), "'customer' is a retired role, not a staff role");
T::ok(!str_contains(render_role_options(), 'value="customer"'), 'no role selector offers customer');
T::eq('readonly', sanitize_role('customer'), 'a form submitting role=customer gets read-only, never customer');
T::eq([], capabilities_for_role('customer'), 'the retired role holds no capability');
foreach (['inc/customer_portal.php', 'inc/portal', 'inc/reports/portal.php', 'assets/css/pages/portal.css', 'tests/customer_portal_test.php'] as $gone) {
    T::ok(!file_exists(TEST_ROOT . '/' . $gone), "{$gone} is gone");
}
$bootstrap = (string)file_get_contents(TEST_ROOT . '/inc/bootstrap.php');
T::ok(!str_contains($bootstrap, 'customer_portal_guard(') && str_contains($bootstrap, 'auth_staff_session_guard();'),
    'inc/bootstrap.php runs the staff-only session gate, not the portal guard');
$admin = rt_user('admin');
$r = rt_call('users.php', $admin['session']);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'customer-logins') && !str_contains($r['body'], 'add_customer_user')
    && !str_contains($r['body'], 'value="customer"'), 'users.php: no customer logins card, no customer account form, no customer role option');
$codeFiles = [];
exec('cd ' . escapeshellarg(TEST_ROOT) . ' && git ls-files --cached --others --exclude-standard "*.php" "*.js" 2>/dev/null', $codeFiles);
$mentions = [];
foreach ($codeFiles as $f) {
    if (preg_match('~^(tests|vendor|lib|\.claude)/~', $f) || $f === 'scripts/retire_customer_portal.php' || !is_file(TEST_ROOT . '/' . $f)) {
        continue;
    }
    $src = (string)file_get_contents(TEST_ROOT . '/' . $f);
    if (preg_match('/customer_portal_|customer_logins_enabled|report_portal_publish|portal_publish|inc\/portal\//', $src)) {
        $mentions[] = $f;
    }
}
T::eq([], $mentions, 'no product code calls the portal, its settings or its publish action');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Upgrade from a database where the portal was in use (migration 0092)');
// ---------------------------------------------------------------------------------------------------------------------
$pw = 'Retired-pass-' . bin2hex(random_bytes(4));
$cA = rt_user('customer', $T['A']['cust'], $pw);
$cB = rt_user('customer', $T['B']['cust'], null, null, 0);   // already disabled before the upgrade
$tokA = papi_generate_token();
$tokB = papi_generate_token();
db()->prepare("INSERT INTO api_tokens (user_id, name, token_prefix, token_sha256, scopes) VALUES (?, 'planted', ?, ?, 'read'), (?, 'planted', ?, ?, 'read')")
    ->execute([$cA['id'], substr($tokA, 0, 12), papi_token_hash($tokA), $cB['id'], substr($tokB, 0, 12), papi_token_hash($tokB)]);
db()->prepare('INSERT INTO sso_identities (user_id, method, provider, subject, link_key) VALUES (?, ?, ?, ?, ?)')
    ->execute([$cA['id'], 'ldap', 'dc=rt,dc=test', "rt-{$tag}", sso_link_key('ldap', 'dc=rt,dc=test', "rt-{$tag}")]);
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')
    ->execute(['https://idp.rt.test', "oidc-{$tag}", sso_oidc_link_key('https://idp.rt.test', "oidc-{$tag}"), $cB['id']]);
$reports = [];
foreach (['2026-03-01', '2026-04-01'] as $from) {
    $q = report_enqueue(['report_type' => 'customer', 'scope_id' => $T['A']['cust'], 'period' => ['preset' => 'custom', 'from' => $from,
        'to' => date('Y-m-d', strtotime($from . ' +1 day'))], 'pdf' => false], ['queued_at' => 1]);
    $run = report_run_job((int)$q['job_id'], time());
    $reports[] = (int)$run['report_id'];
}
T::ok($reports[0] > 0 && $reports[1] > 0, 'staff report generation still works (two customer reports generated)');
db()->prepare('UPDATE reports SET portal_published_at = NOW() WHERE id IN (?, ?)')->execute($reports);
rt_setting('customer_logins_enabled', '1');
rt_setting('customer_logins_require_mfa', '0');

$preview = function (): array {
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/retire_customer_portal.php') . ' --dry-run --json 2>&1', $o, $st);
    return ['status' => $st, 'data' => json_decode(implode("\n", $o), true) ?: []];
};
$before = $preview();
T::eq(0, $before['status'], 'the read-only preview runs');
$cust = (int)db()->query("SELECT COUNT(*) FROM users WHERE role = 'customer' AND is_active = 1")->fetchColumn();
T::ok(($before['data']['customer_users_to_disable'] ?? -1) === $cust && ($before['data']['api_tokens_to_revoke'] ?? -1) >= 2
    && ($before['data']['reports_to_unpublish'] ?? -1) >= 2 && count($before['data']['settings_to_delete'] ?? []) === 2
    && ($before['data']['sso_identities_to_remove'] ?? -1) >= 1 && ($before['data']['oidc_links_to_clear'] ?? -1) >= 1,
    'it counts the accounts, tokens, links, publications and settings the migration will change');
$again = $preview();
T::eq($before['data'], $again['data'], 'and changes nothing (a second preview is identical)');
$usage = [];
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/retire_customer_portal.php') . ' 2>&1', $usage, $st);
T::eq(2, $st, 'without --dry-run the script refuses (the migration is the only writer)');

$auditBefore = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE message LIKE '%migration 0092%'")->fetchColumn();
$migrate = function (): array {
    db()->exec("DELETE FROM schema_migrations WHERE migration = '0092_retire_customer_portal.sql'");
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/migrate.php') . ' 2>&1', $o, $st);
    return [$st, implode("\n", $o)];
};
[$st, $out] = $migrate();
T::ok($st === 0 && str_contains($out, 'Applying 0092_retire_customer_portal.sql ... ok'), 'migrate.php applies 0092');
$u = db()->prepare('SELECT is_active, session_version, role, customer_id, oidc_link_key FROM users WHERE id = ?');
$u->execute([$cA['id']]);
$rowA = $u->fetch(PDO::FETCH_ASSOC);
$u->execute([$cB['id']]);
$rowB = $u->fetch(PDO::FETCH_ASSOC);
T::ok((int)$rowA['is_active'] === 0 && (int)$rowA['session_version'] === 1, 'the active customer account is disabled and its sessions revoked');
T::ok($rowA['role'] === 'customer' && (int)$rowA['customer_id'] === $T['A']['cust'], 'its row, role and customer are kept for history');
T::ok((int)$rowB['is_active'] === 0 && $rowB['oidc_link_key'] === null, 'the already disabled one stays disabled; its OpenID Connect link is cleared');
$open = db()->prepare('SELECT COUNT(*) FROM api_tokens WHERE user_id IN (?, ?) AND revoked_at IS NULL');
$open->execute([$cA['id'], $cB['id']]);
T::eq(0, (int)$open->fetchColumn(), 'their API tokens are revoked');
$links = db()->prepare('SELECT COUNT(*) FROM sso_identities WHERE user_id IN (?, ?)');
$links->execute([$cA['id'], $cB['id']]);
T::eq(0, (int)$links->fetchColumn(), 'their LDAP/SAML links are removed');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM reports WHERE portal_published_at IS NOT NULL')->fetchColumn(), 'no report is published any more');
T::eq(2, (int)db()->query('SELECT COUNT(*) FROM reports WHERE id IN (' . (int)$reports[0] . ',' . (int)$reports[1] . ')')->fetchColumn(), 'the reports themselves are kept');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM settings WHERE `name` IN ('customer_logins_enabled', 'customer_logins_require_mfa')")->fetchColumn(),
    'both customer login settings are deleted');
$audit = db()->prepare("SELECT action, COUNT(*) FROM audit_log WHERE message LIKE '%migration 0092%' AND id > (SELECT COALESCE(MAX(id), 0) - 1000 FROM audit_log) GROUP BY action");
$audit->execute();
$byAction = $audit->fetchAll(PDO::FETCH_KEY_PAIR);
T::ok(($byAction['account.retired'] ?? 0) >= 1 && ($byAction['api_token.revoke'] ?? 0) >= 2 && ($byAction['report.portal_retired'] ?? 0) >= 2
    && ($byAction['settings.retired'] ?? 0) >= 2 && ($byAction['auth.sso.unlink'] ?? 0) >= 2, 'every change is recorded in audit_log');
$pubAudit = db()->prepare("SELECT metadata FROM audit_log WHERE action = 'report.portal_retired' AND object_id = ? ORDER BY id DESC LIMIT 1");
$pubAudit->execute([(string)$reports[0]]);
T::ok(str_contains((string)$pubAudit->fetchColumn(), 'portal_published_at'), 'the audit row keeps when the report had been published');
$after = $preview();
T::ok(($after['data']['customer_users_to_disable'] ?? -1) === 0 && ($after['data']['api_tokens_to_revoke'] ?? -1) === 0
    && ($after['data']['reports_to_unpublish'] ?? -1) === 0 && ($after['data']['settings_to_delete'] ?? null) === []
    && str_starts_with((string)($after['data']['migration_0092'] ?? ''), 'applied'), 'afterwards the preview finds nothing left');
$auditMid = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE message LIKE '%migration 0092%'")->fetchColumn();
[$st] = $migrate();
$u->execute([$cA['id']]);
T::ok($st === 0 && (int)$u->fetch(PDO::FETCH_ASSOC)['session_version'] === 1
    && (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE message LIKE '%migration 0092%'")->fetchColumn() === $auditMid,
    'running 0092 a second time changes and records nothing (idempotent)');
T::ok($auditMid > $auditBefore, 'the first run recorded entries');
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/migrate.php') . ' 2>&1', $o2, $st);
T::ok($st === 0 && str_contains(implode("\n", $o2), 'up to date'), 'and a further migrate.php is a no-op');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A customer session ends on its next request, on every script');
// ---------------------------------------------------------------------------------------------------------------------
// The deny rule does not depend on the migration: this account is active (as if re-enabled by hand in the database).
$live = rt_user('customer', $T['A']['cust'], $pw);
$_SESSION = $live['session'];
auth_sync_session(true);
T::eq(null, current_role(), 'current_role() is null for a customer session (never folded into a staff role)');
T::ok(!isset($_SESSION['user_id']), 'and the session was destroyed');
$_SESSION = $live['session'];
auth_sync_session(true);
$denied = array_filter(array_keys(opnmgr_permission_matrix()), fn($c) => can($c));
T::eq([], array_values($denied), 'can() is false for every capability');
$_SESSION = $live['session'];
auth_sync_session(true);
T::eq([], scope_customer_ids(), 'a customer session sees no customer, never "all"');
T::eq([], scope_customer_ids($live['id']), 'looked up by id, a retired account sees no customer either');
$_SESSION = $live['session'] + ['role' => 'admin'];
$_SESSION['role'] = 'admin';   // a forged or stale session role is replaced by the database's, and the session ends
auth_sync_session(true);
T::ok(!auth_sync_session() && !isset($_SESSION['user_id']), 'a session claiming admin for a customer-role row ends (the role is read from the database)');
$_SESSION = [];
scope_cache_forget();
auth_sync_session(true);

$r = rt_call('dashboard.php', $live['session']);
T::ok($r['status'] === 302 && !str_contains($r['body'], 'rtfwA'), 'dashboard.php: sent to sign in, nothing shown');
$r = rt_call('api/get_map_locations.php', $live['session'], ['headers' => ['Accept' => 'application/json']]);
T::ok(in_array($r['status'], [401, 302], true) && !str_contains($r['body'], 'rtfw'), "an API endpoint: not authenticated ({$r['status']})");

exec('cd ' . escapeshellarg(TEST_ROOT) . ' && git ls-files --cached --others --exclude-standard "*.php" 2>/dev/null', $files, $st);
$web = array_values(array_filter($files, fn($f) => !preg_match(
    '~^(inc|scripts|cron|tests|src|plugin|development|database|deploy|vendor|config|packages|lib|agent|node_modules|backups|downloads|\.claude)/~', $f)
    && is_file(TEST_ROOT . '/' . $f)));
T::ok($st === 0 && count($web) > 250, 'web-served PHP scripts were listed (' . count($web) . ')');
$guarded = array_values(array_filter($web, fn($f) => (bool)preg_match('~inc/bootstrap\.php~', (string)file_get_contents(TEST_ROOT . '/' . $f))));
$start = rt_denials($live['id']);
$requests = 0;
$leaked = [];
foreach ($guarded as $f) {
    $methods = preg_match('~^(api|ajax)/~', $f) ? ['GET', 'POST'] : ['GET'];
    $extraPost = [];
    if ($f === 'saml_acs.php') {
        $methods = ['POST'];
        $extraPost = ['opnmgr_relay' => '1', 'SAMLResponse' => 'PHNhbWw+'];
    }
    foreach ($methods as $m) {
        $r = rt_call($f, $live['session'], ['method' => $m, 'post' => $extraPost + ['csrf_token' => 'rttok', 'csrf' => 'rttok', 'firewall_id' => $T['B']['fw']],
            'get' => ['id' => $T['B']['fw'], 'firewall_id' => $T['B']['fw']]]);
        $requests++;
        if (str_contains($r['body'], "rtfwB{$tag}") || str_contains($r['body'], "rtfwA{$tag}")) {
            $leaked[] = "{$m} {$f}";
        }
    }
}
T::ok($requests > 300, "every bootstrap-loading script was requested with the customer session ({$requests} requests)");
T::ok(rt_denials($live['id']) - $start >= $requests, 'each request ended the session before the page ran (one authz.retired_identity_denied per request)');
T::eq([], $leaked, 'no response shows a firewall');
// (The scheduler may queue its own automatic speed tests for the fixture firewalls; nothing may be queued as the user.)
$q = db()->prepare('SELECT COUNT(*) FROM firewall_commands WHERE queued_by_user_id = ? OR queued_by_username = ?');
$q->execute([$live['id'], $live['username']]);
T::eq(0, (int)$q->fetchColumn(), 'nothing was queued as the customer account');
$staffTurned = rt_user('technician');
db()->prepare("UPDATE users SET role = 'customer' WHERE id = ?")->execute([$staffTurned['id']]);
$r = rt_call('dashboard.php', $staffTurned['session']);
T::ok($r['status'] === 302 && rt_denials($staffTurned['id']) === 1, 'a staff session whose row was changed to customer by hand ends too');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Sign-in is refused with the generic error');
// ---------------------------------------------------------------------------------------------------------------------
$login = fn(string $user, string $pass) => rt_call('login.php', ['csrf_token' => 'rttok'], ['method' => 'POST',
    'post' => ['username' => $user, 'password' => $pass, 'csrf_token' => 'rttok'], 'remote_addr' => '203.0.113.' . random_int(20, 250)]);
$generic = 'Invalid username or password';
$d0 = rt_denials($live['id']);
$right = $login($live['username'], $pw);
$wrong = $login($live['username'], 'not-the-password');
$nobody = $login('__rt_nobody' . $tag, $pw);
T::ok($right['status'] === 200 && str_contains($right['body'], $generic), 'a customer account with the correct password is refused');
T::ok(str_contains($wrong['body'], $generic) && str_contains($nobody['body'], $generic), 'with the same message as a wrong password or an unknown user');
T::eq(rt_denials($live['id']), $d0 + 1, 'and authz.retired_identity_denied is audited (only for the correct password)');
$totpSecret = bin2hex(random_bytes(16));
$cT = rt_user('customer', $T['A']['cust'], $pw, $totpSecret);
$r = $login($cT['username'], $pw);
T::ok($r['status'] === 200 && str_contains($r['body'], $generic), 'a customer account with two-factor is refused before the second factor');
$pending = ['pending_2fa_user_id' => $cT['id'], 'pending_2fa_started' => time(), 'pending_2fa_tries' => 0, 'pending_2fa_ip' => '203.0.113.10', 'csrf_token' => 'rttok'];
$d1 = rt_denials($cT['id']);
$r = rt_call('verify2fa.php', $pending, ['method' => 'POST', 'post' => ['csrf' => 'rttok', 'code' => rt_totp($totpSecret, time())]]);
T::ok($r['status'] === 302 && rt_denials($cT['id']) === $d1 + 1, 'a pending second factor from before the upgrade is refused even with the right code');
$_SESSION = [];

T::group('A re-inserted customer_logins_enabled = 1 changes nothing');
rt_setting('customer_logins_enabled', '1');
rt_setting('customer_logins_require_mfa', '0');
T::ok(str_contains($login($live['username'], $pw)['body'], $generic), 'the customer account still cannot sign in');
$r = rt_call('dashboard.php', $live['session']);
T::ok($r['status'] === 302, 'its session still ends');
T::eq(404, rt_call('portal/index.php', $live['session'])['status'], 'the portal is still 404');
rt_setting('customer_logins_enabled', null);
rt_setting('customer_logins_require_mfa', null);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Portal URLs and the old portal report download answer 404');
// ---------------------------------------------------------------------------------------------------------------------
foreach (['portal/index.php', 'portal/firewall.php', 'portal/alerts.php', 'portal/reports.php', 'portal/report.php', 'portal/account.php'] as $p) {
    $src = (string)file_get_contents(TEST_ROOT . '/' . $p);
    T::ok(!preg_match('/require|include|\$_SESSION|session_start|db\(/', preg_replace('~/\*.*?\*/~s', '', $src)),
        "{$p}: a stub that loads nothing and reads no session");
    foreach (['anonymous' => null, 'customer' => $live['session'], 'admin' => $admin['session']] as $who => $sess) {
        $r = rt_call($p, $sess, ['get' => ['id' => $reports[0], 'fmt' => 'csv', 'frame' => '1']]);
        T::ok($r['status'] === 404 && $r['body'] === "Not found\n", "{$p} as {$who}: a bare 404");
    }
}
$r = rt_call('customer_report.php', $admin['session'], ['method' => 'POST', 'get' => ['id' => $reports[0]], 'post' => ['csrf' => 'rttok', 'action' => 'portal_publish']]);
$pub = db()->prepare('SELECT portal_published_at FROM reports WHERE id = ?');
$pub->execute([$reports[0]]);
T::ok($pub->fetchColumn() === null && !str_contains($r['body'], 'Customer portal'), 'customer_report.php: no portal card, and portal_publish publishes nothing');
$r = rt_call('customer_report.php', $admin['session'], ['get' => ['id' => $reports[0]]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Share links'), 'customer_report.php still serves staff (report delivery kept)');
$r = rt_call('api/report_download.php', $live['session'], ['get' => ['id' => $reports[0], 'fmt' => 'csv']]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'table,firewall'), "the staff download refuses a customer session ({$r['status']})");
$r = rt_call('api/report_download.php', $admin['session'], ['get' => ['id' => $reports[0], 'fmt' => 'csv']]);
T::ok($r['status'] === 200 && str_starts_with($r['body'], 'table,firewall'), 'and still serves staff');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Single sign-on never reaches a retired identity');
// ---------------------------------------------------------------------------------------------------------------------
$roleOf = function (int $id): string {
    $s = db()->prepare('SELECT role FROM users WHERE id = ?');
    $s->execute([$id]);
    return (string)$s->fetchColumn();
};
$usersBefore = (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn();
$ocfg = ['issuer' => 'https://idp.rt.test', 'allowed_domains' => [], 'link_by_email' => true, 'auto_provision' => true,
         'role_sync' => true, 'role_claim' => 'groups', 'role_map' => ['staff' => 'admin'], 'default_role' => 'readonly', 'enabled' => true, 'local_login' => true];
$sub = 'rtsub-' . $tag;
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')
    ->execute([$ocfg['issuer'], $sub, sso_oidc_link_key($ocfg['issuer'], $sub), $live['id']]);
$res = sso_oidc_resolve_user(['sub' => $sub, 'groups' => ['staff']], $ocfg);
T::ok($res['user'] === null && $roleOf($live['id']) === 'customer', 'OIDC: an identity linked to a customer account is refused and role sync never promotes it');
$res = sso_oidc_resolve_user(['sub' => 'other-' . $tag, 'email' => $live['username'] . '@example.test', 'email_verified' => true, 'groups' => ['staff']], $ocfg);
T::ok($res['user'] === null && (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn() === $usersBefore,
    "OIDC: the e-mail address of a customer account is neither linked nor provisioned as a new staff account");
$scfg = ['link_by_email' => true, 'auto_provision' => true, 'role_sync' => true, 'role_map' => ['staff' => 'admin'], 'default_role' => 'readonly'];
foreach (['ldap', 'saml'] as $m) {
    $idn = ['method' => $m, 'provider' => 'idp-' . $m, 'subject' => "{$m}-sub-{$tag}", 'email' => $live['username'] . '@example.test',
            'groups' => ['staff'], 'username' => "{$m}user{$tag}", 'given_name' => null, 'family_name' => null];
    $res = sso_resolve_identity($idn, $scfg);
    $n = db()->prepare('SELECT COUNT(*) FROM sso_identities WHERE subject = ?');
    $n->execute([$idn['subject']]);
    T::ok($res['user'] === null && (int)$n->fetchColumn() === 0 && (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn() === $usersBefore,
        "{$m}: the e-mail address of a customer account is neither linked nor provisioned as staff");
    db()->prepare('INSERT INTO sso_identities (user_id, method, provider, subject, link_key) VALUES (?, ?, ?, ?, ?)')
        ->execute([$live['id'], $m, $idn['provider'], $idn['subject'], sso_link_key($m, $idn['provider'], $idn['subject'])]);
    $res = sso_resolve_identity(['email' => null] + $idn, $scfg);
    T::ok($res['user'] === null && $roleOf($live['id']) === 'customer', "{$m}: an identity linked to a customer account is refused and never promoted");
}
$res = sso_resolve_identity(['method' => 'ldap', 'provider' => 'idp-x', 'subject' => "new-{$tag}", 'email' => null, 'groups' => ['g'],
    'username' => "new{$tag}", 'given_name' => null, 'family_name' => null], ['link_by_email' => false, 'auto_provision' => true,
    'role_sync' => false, 'role_map' => ['g' => 'customer'], 'default_role' => 'customer']);
T::ok($res['user'] === null && (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn() === $usersBefore,
    'auto-provisioning never creates an account with the customer role, even if a role map asks for it');
$threw = false;
try {
    sso_start_session(['id' => $live['id'], 'username' => $live['username'], 'role' => 'customer'], 'ldap', false);
} catch (RuntimeException $e) {
    $threw = true;
}
T::ok($threw && !isset($_SESSION['user_id']), 'sso_start_session() refuses a customer account whatever resolved it');
$_SESSION = [];
$sref = rt_user('readonly');
$idn = ['method' => 'saml', 'provider' => 'idp-staff', 'subject' => "staff-{$tag}", 'email' => $sref['username'] . '@example.test',
        'groups' => [], 'username' => null, 'given_name' => null, 'family_name' => null];
$res = sso_resolve_identity($idn, ['link_by_email' => true, 'auto_provision' => false, 'role_sync' => false, 'role_map' => [], 'default_role' => '']);
T::ok(($res['user']['id'] ?? 0) === $sref['id'] && $res['via'] === 'email', 'a staff account is still linked by its e-mail address');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Role edits stay within staff; a retired account cannot be enabled');
// ---------------------------------------------------------------------------------------------------------------------
$tech = rt_user('technician');
$post = fn(array $p) => rt_call('users.php', $admin['session'], ['method' => 'POST', 'post' => $p + ['csrf' => 'rttok']]);
$post(['edit_user' => '1', 'user_id' => $tech['id'], 'username' => $tech['username'], 'first_name' => '', 'last_name' => '', 'email' => '', 'role' => 'customer', 'password' => '']);
T::eq('readonly', $roleOf($tech['id']), 'users.php: role=customer on a staff account stores read-only, never customer');
$post(['edit_user' => '1', 'user_id' => $live['id'], 'username' => $live['username'], 'first_name' => '', 'last_name' => '', 'email' => '', 'role' => 'admin', 'password' => '']);
T::eq('customer', $roleOf($live['id']), 'users.php: a retired account cannot be edited into staff');
rt_call('edit_user.php', $admin['session'], ['method' => 'POST', 'get' => ['id' => $live['id']], 'post' => ['csrf' => 'rttok', 'role' => 'admin', 'scope_mode' => 'all']]);
T::eq('customer', $roleOf($live['id']), 'edit_user.php: the same');
rt_call('edit_user.php', $admin['session'], ['method' => 'POST', 'get' => ['id' => $tech['id']], 'post' => ['csrf' => 'rttok', 'role' => 'customer', 'scope_mode' => 'all']]);
T::eq('readonly', $roleOf($tech['id']), 'edit_user.php: role=customer is never stored');
rt_call('edit_user.php', $admin['session'], ['method' => 'POST', 'get' => ['id' => $tech['id']], 'post' => ['csrf' => 'rttok', 'role' => 'technician', 'scope_mode' => 'all']]);
T::eq('technician', $roleOf($tech['id']), 'a staff role change still works');
$r = $post(['set_active' => 'activate', 'user_id' => $cA['id']]);
$a = db()->prepare('SELECT is_active FROM users WHERE id = ?');
$a->execute([$cA['id']]);
T::ok((int)$a->fetchColumn() === 0 && str_contains($r['body'], 'retired role'), 'a retired account cannot be enabled');
$post(['set_active' => 'deactivate', 'user_id' => $live['id']]);
$a->execute([$live['id']]);
T::eq(0, (int)$a->fetchColumn(), 'but it can be disabled');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$live['id']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('API tokens');
// ---------------------------------------------------------------------------------------------------------------------
rt_setting('public_api_enabled', '1');
$auth = papi_authenticate(['HTTP_AUTHORIZATION' => 'Bearer ' . $tokA, 'REMOTE_ADDR' => '203.0.113.9']);
T::ok(!$auth['ok'] && $auth['status'] === 401, 'the old token of a customer account (revoked by 0092) is refused');
$planted = papi_generate_token();
db()->prepare("INSERT INTO api_tokens (user_id, name, token_prefix, token_sha256, scopes) VALUES (?, 'planted', ?, ?, 'read')")
    ->execute([$live['id'], substr($planted, 0, 12), papi_token_hash($planted)]);
$d2 = rt_denials($live['id']);
$auth = papi_authenticate(['HTTP_AUTHORIZATION' => 'Bearer ' . $planted, 'REMOTE_ADDR' => '203.0.113.9']);
T::ok(!$auth['ok'] && $auth['status'] === 401 && rt_denials($live['id']) === $d2 + 1, 'a token planted afterwards for an active customer account is refused too (and audited)');
[$status] = papi_handle(['HTTP_AUTHORIZATION' => 'Bearer ' . $planted, 'REMOTE_ADDR' => '203.0.113.9', 'REQUEST_METHOD' => 'GET'], ['route' => '/firewalls']);
T::eq(401, $status, 'GET /firewalls with it: 401');
$res = papi_token_create($live['id'], 'customer token', 30, ['read']);
T::ok(!$res['ok'] && str_contains($res['error'], 'staff'), 'papi_token_create() refuses a retired account');
$ro = rt_user('readonly');
$staffTok = papi_token_create($ro['id'], 'staff token', 30, ['read']);
$sa = $staffTok['ok'] ? papi_authenticate(['HTTP_AUTHORIZATION' => 'Bearer ' . $staffTok['token'], 'REMOTE_ADDR' => '203.0.113.9']) : ['ok' => false];
T::ok($sa['ok'] && $sa['user']['role'] === 'readonly', 'a staff token still authenticates with its role');
$_SESSION = [];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Staff sign-in, two-factor and customer scope still work');
// ---------------------------------------------------------------------------------------------------------------------
$tpw = 'Staff-pass-' . bin2hex(random_bytes(4));
$t2 = rt_user('technician', null, $tpw);
$r = $login($t2['username'], $tpw);
T::ok($r['status'] === 302 && !str_contains($r['body'], $generic), 'a technician signs in with the password');
$adminSecret = bin2hex(random_bytes(16));
$a2 = rt_user('admin', null, $tpw, $adminSecret);
$r = $login($a2['username'], $tpw);
T::ok($r['status'] === 302 && !str_contains($r['body'], $generic), 'an administrator with two-factor passes the password step');
$pending = ['pending_2fa_user_id' => $a2['id'], 'pending_2fa_started' => time(), 'pending_2fa_tries' => 0, 'pending_2fa_ip' => '203.0.113.10', 'csrf_token' => 'rttok'];
$r = rt_call('verify2fa.php', $pending, ['method' => 'POST', 'post' => ['csrf' => 'rttok', 'code' => rt_totp($adminSecret, time())]]);
$ok2fa = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.2fa_verified' AND object_id = ?");
$ok2fa->execute([(string)$a2['id']]);
T::ok($r['status'] === 302 && (int)$ok2fa->fetchColumn() === 1 && rt_denials($a2['id']) === 0, 'and completes the second factor');
$r = rt_call('dashboard.php', $t2['session']);
T::ok($r['status'] === 200, 'a staff session is served as before');
$scoped = rt_user('technician');
scope_set_customers($scoped['id'], [$T['A']['cust']]);
scope_cache_forget();
T::ok(scope_can_firewall($T['A']['fw'], $scoped['id']) && !scope_can_firewall($T['B']['fw'], $scoped['id']),
    "a technician scoped to customer A reaches A's firewall and not B's");
$r = rt_call('firewall_details.php', $scoped['session'], ['get' => ['id' => $T['B']['fw']]]);
T::ok(!str_contains($r['body'], "rtfwB{$tag}"), "and firewall_details.php does not show B's firewall to it");
$r = rt_call('firewall_details.php', $scoped['session'], ['get' => ['id' => $T['A']['fw']]]);
T::ok(str_contains($r['body'], "rtfwA{$tag}"), "while it shows A's");

exit(T::summary());
