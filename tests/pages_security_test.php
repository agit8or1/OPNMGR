<?php
/**
 * Security pages rendered as real users: who may open and change them, what a customer-scoped technician can see and
 * reach, and how the agent authentication page handles each of its actions.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages_security_test.php
 *
 * Pages run through tests/runner.php with a signed-in session. agent_authentication.php, acme.php and fail2ban.php
 * were never loaded by a test (role_gate_test.php checks their source only). The Security Center pages are each checked
 * against a technician limited to one customer: a firewall of another customer that an administrator sees on the page
 * must not appear for the technician, and the forms that take a customer or firewall id refuse ids outside the scope.
 *
 * Not exercised: acme.php's certificate request and fail2ban.php as an administrator, which run the host wrappers in
 * /usr/local/sbin (certbot, fail2ban-client) - a test must not run those.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/secrets.php';
require_once TEST_ROOT . '/inc/agent_auth_policy.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['users' => [], 'customers' => [], 'firewalls' => []];
$profilesBefore = array_map('intval', db()->query('SELECT id FROM security_profiles')->fetchAll(PDO::FETCH_COLUMN));
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack','acme_domain','acme_email','fail2ban_ban_time')")
                     ->fetchAll(PDO::FETCH_KEY_PAIR);
$restoreSettings = function () use ($savedSettings) {
    db()->exec("DELETE FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack','acme_domain','acme_email','fail2ban_ban_time')");
    foreach ($savedSettings as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    agent_auth_policy(true);
};
register_shutdown_function(function () use (&$made, $profilesBefore, $restoreSettings) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    $restoreSettings();
    $del("DELETE FROM policy_assignments WHERE scope_type = 'firewall' AND scope_id = ?", $made['firewalls']);
    $del("DELETE FROM policy_assignments WHERE scope_type = 'customer' AND scope_id = ?", $made['customers']);
    $del('DELETE FROM audit_log WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    // The built-in profiles security_profiles.php creates on first view, when this suite created them.
    foreach (db()->query('SELECT id, template_id FROM security_profiles')->fetchAll(PDO::FETCH_ASSOC) as $p) {
        if (in_array((int)$p['id'], $profilesBefore, true)) { continue; }
        foreach (['policy_template_revisions', 'policy_assignments', 'policy_variable_values'] as $tb) {
            db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$p['template_id']);
        }
        db()->exec('DELETE FROM security_profile_revisions WHERE profile_id = ' . (int)$p['id']);
        db()->exec('DELETE FROM security_profiles WHERE id = ' . (int)$p['id']);
        db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$p['template_id']);
    }
});

$csrf = str_repeat('c', 64);
function ps_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "enc:v1:test-fixture-enrolled")')
        ->execute(['__covauth_' . $role . bin2hex(random_bytes(3)), $role]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function ps_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function ps_firewall(string $host, ?int $customer, array $extra = []): int {
    global $made;
    $cols = ['hostname' => $host, 'ip_address' => '198.51.100.61', 'hardware_id' => md5($host . random_bytes(4)), 'status' => 'online',
             'customer_id' => $customer, 'platform_family' => 'opnsense', 'platform_verified_at' => date('Y-m-d H:i:s'),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)] + $extra;
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
$req = fn(string $page, array $session, string $method = 'GET', array $post = [], array $get = []) =>
    call_endpoint($page, ['method' => $method, 'session' => $session, 'post' => $post, 'get' => $get]);
$setting = function (string $name) {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};
$denied = function (int $uid, string $cap): int {
    $s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = ? AND message LIKE ?");
    $s->execute([$uid, '%"' . $cap . '"%']);
    return (int)$s->fetchColumn();
};

$admin = ps_user('admin');
$tech  = ps_user('technician');
$ro    = ps_user('readonly');

// =====================================================================================================================
T::group('agent_authentication.php: who may open it');

$fwKeyed = ps_firewall('__covauth_fw_keyed__', null, ['agent_api_key' => opnmgr_encrypt('covauth-key-' . bin2hex(random_bytes(8)))]);
$fwBare  = ps_firewall('__covauth_fw_bare__', null);

$r = call_endpoint('agent_authentication.php', ['method' => 'GET']);
T::ok($r['status'] === 302 && !str_contains($r['body'], '__covauth_fw_'), 'anonymous: redirected to sign in, nothing listed');
foreach (['technician' => $tech, 'readonly' => $ro] as $role => $u) {
    $r = $req('agent_authentication.php', $u);
    T::ok($r['status'] === 302 && !str_contains($r['body'], '__covauth_fw_keyed__'), "{$role}: sent away (302 to the dashboard) and no inventory");
    T::ok($denied($u['user_id'], 'security.manage') >= 1, "{$role}: the refusal is audited");
}
$modeBefore = agent_auth_policy(true)['mode'];
$r = $req('agent_authentication.php', $tech, 'POST', ['csrf' => $csrf, 'action' => 'set_mode', 'mode' => 'compatibility',
    'confirm' => 'compatibility', 'reason' => 'technician trying to weaken it']);
T::eq(302, $r['status'], 'a technician posting a mode change is sent away');
T::eq($modeBefore, agent_auth_policy(true)['mode'], 'and the mode is unchanged');
$r = $req('agent_authentication.php', $tech, 'POST', ['csrf' => $csrf, 'action' => 'rotate', 'firewall_id' => $fwKeyed]);
T::ok($r['status'] === 302 && db()->query("SELECT agent_api_key_pending FROM firewalls WHERE id = {$fwKeyed}")->fetchColumn() === null,
      'a technician cannot request a credential rotation');

$r = $req('agent_authentication.php', $admin);
T::eq(200, $r['status'], 'an administrator opens the page');
T::ok(str_contains($r['body'], '__covauth_fw_keyed__') && str_contains($r['body'], '__covauth_fw_bare__'), 'the inventory lists every firewall');
T::ok(preg_match('/__covauth_fw_keyed__.*?name="action" value="rotate".*?value="' . $fwKeyed . '"/s', $r['body']) === 1,
      'a firewall with credentials offers Rotate');

// =====================================================================================================================
T::group('agent_authentication.php: changing the mode');

T::eq('require_signed', $modeBefore, 'precondition: the test database enforces require_signed');
$post = fn(array $p) => $req('agent_authentication.php', $admin, 'POST', ['csrf' => $csrf] + $p);
$r = call_endpoint('agent_authentication.php', ['method' => 'POST', 'session' => $admin,
    'post' => ['csrf' => str_repeat('0', 64), 'action' => 'set_mode', 'mode' => 'compatibility', 'confirm' => 'compatibility', 'reason' => 'a reason long enough']]);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && agent_auth_policy(true)['mode'] === 'require_signed', 'a bad CSRF token changes nothing');
$r = $post(['action' => 'set_mode', 'mode' => 'prefer_signed', 'reason' => 'migrating an old agent']);
T::ok(str_contains($r['body'], 'Type prefer_signed in the confirmation box') && agent_auth_policy(true)['mode'] === 'require_signed',
      'weakening without typing the mode name is refused');
$r = $post(['action' => 'set_mode', 'mode' => 'prefer_signed', 'confirm' => 'compatibility', 'reason' => 'migrating an old agent']);
T::ok(str_contains($r['body'], 'Type prefer_signed in the confirmation box') && agent_auth_policy(true)['mode'] === 'require_signed',
      'typing a different mode name is refused');
$r = $post(['action' => 'set_mode', 'mode' => 'prefer_signed', 'confirm' => 'prefer_signed', 'reason' => 'short']);
T::ok(str_contains($r['body'], 'at least ten characters') && agent_auth_policy(true)['mode'] === 'require_signed', 'weakening needs a reason of ten characters');
$r = $post(['action' => 'set_mode', 'mode' => 'none', 'confirm' => 'none', 'reason' => 'an unknown mode name']);
T::ok(str_contains($r['body'], 'Unknown mode') && agent_auth_policy(true)['mode'] === 'require_signed', 'an unknown mode is refused');

try {
    $r = $post(['action' => 'set_mode', 'mode' => 'prefer_signed', 'confirm' => 'prefer_signed', 'reason' => 'migrating an old agent, ticket 42']);
    $ack = json_decode((string)$setting('agent_auth_mode_ack'), true);
    T::ok(str_contains($r['body'], 'Agent authentication mode is now prefer_signed.') && $setting('agent_auth_mode') === 'prefer_signed',
          'a confirmed weakening with a reason is saved');
    T::ok(($ack['mode'] ?? '') === 'prefer_signed' && ($ack['source'] ?? '') === 'admin' && str_contains((string)($ack['by'] ?? ''), '(web)')
          && ($ack['reason'] ?? '') === 'migrating an old agent, ticket 42', 'with an acknowledgement naming who, from where and why');
    $r = $post(['action' => 'set_mode', 'mode' => 'require_signed']);
    T::ok(str_contains($r['body'], 'Agent authentication mode is now require_signed.') && $setting('agent_auth_mode') === 'require_signed'
          && $setting('agent_auth_mode_ack') === null, 'strengthening needs no confirmation and removes the acknowledgement');
    T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.auth.mode_changed' AND user_id = {$admin['user_id']}")->fetchColumn() === 2,
          'both changes are audited against the administrator');
} finally {
    $restoreSettings();
}
$r = $post(['action' => 'remediate']);
T::ok(str_contains($r['body'], 'Nothing to fix: require_signed is already configured.'), 'the one-click fix reports nothing to do when require_signed is in force');
$r = $post(['action' => 'bogus']);
T::ok(str_contains($r['body'], 'Unknown action.') && str_contains($r['body'], 'alert-danger'), 'an unknown action is reported as an error');

// =====================================================================================================================
T::group('agent_authentication.php: exemptions and credential rotation');

$r = $post(['action' => 'exempt', 'firewall_id' => $fwBare, 'days' => 0, 'reason' => 'waiting for agent upgrade']);
T::ok(str_contains($r['body'], 'An exemption lasts 1 to 30 days.'), 'an exemption of zero days is refused');
$r = $post(['action' => 'exempt', 'firewall_id' => $fwBare, 'days' => 31, 'reason' => 'waiting for agent upgrade']);
T::ok(str_contains($r['body'], 'An exemption lasts 1 to 30 days.'), 'an exemption longer than 30 days is refused');
$r = $post(['action' => 'exempt', 'firewall_id' => $fwBare, 'days' => 7, 'reason' => 'too short']);
T::ok(str_contains($r['body'], 'at least ten characters'), 'an exemption needs a reason of ten characters');
T::eq(null, db()->query("SELECT agent_auth_legacy_until FROM firewalls WHERE id = {$fwBare}")->fetchColumn(), 'none of those set an exemption');
$r = $post(['action' => 'exempt', 'firewall_id' => 2147483000, 'days' => 7, 'reason' => 'waiting for agent upgrade']);
T::ok(str_contains($r['body'], 'No such firewall.'), 'an exemption for an unknown firewall is refused');
$r = $post(['action' => 'exempt', 'firewall_id' => $fwBare, 'days' => 7, 'reason' => 'waiting for agent upgrade']);
$row = db()->query("SELECT DATEDIFF(agent_auth_legacy_until, NOW()) AS d, agent_auth_legacy_reason, agent_auth_legacy_set_by FROM firewalls WHERE id = {$fwBare}")->fetch(PDO::FETCH_ASSOC);
T::ok(str_contains($r['body'], 'Legacy exemption granted.') && in_array((int)$row['d'], [6, 7], true)
      && $row['agent_auth_legacy_reason'] === 'waiting for agent upgrade', 'a valid exemption is stored for seven days with its reason');
T::ok(str_contains((string)$row['agent_auth_legacy_set_by'], '(web)'), 'and who set it');
T::ok(preg_match('/__covauth_fw_bare__.*?until .*?waiting for agent upgrade.*?value="clear_exempt"/s', $r['body']) === 1, 'the inventory shows it with a remove button');
$r = $post(['action' => 'clear_exempt', 'firewall_id' => $fwBare]);
T::ok(str_contains($r['body'], 'Exemption removed.') && db()->query("SELECT agent_auth_legacy_until FROM firewalls WHERE id = {$fwBare}")->fetchColumn() === null,
      'removing it clears the row');

$r = $post(['action' => 'rotate', 'firewall_id' => $fwBare]);
T::ok(str_contains($r['body'], 'This firewall has no credentials yet'), 'rotation is refused for a firewall that has no credentials');
$r = $post(['action' => 'rotate', 'firewall_id' => 2147483000]);
T::ok(str_contains($r['body'], 'No such firewall.'), 'and for an unknown firewall');
$keyBefore = (string)db()->query("SELECT agent_api_key FROM firewalls WHERE id = {$fwKeyed}")->fetchColumn();
$r = $post(['action' => 'rotate', 'firewall_id' => $fwKeyed]);
$row = db()->query("SELECT agent_api_key, agent_api_key_pending, agent_api_secret_pending, agent_credentials_rotation_requested_at FROM firewalls WHERE id = {$fwKeyed}")->fetch(PDO::FETCH_ASSOC);
T::ok(str_contains($r['body'], 'Rotation requested.') && $row['agent_api_key_pending'] !== null && $row['agent_api_secret_pending'] !== null
      && $row['agent_credentials_rotation_requested_at'] !== null, 'rotation stores a pending pair');
T::ok($row['agent_api_key'] === $keyBefore, 'the current key keeps working until the agent adopts the new one');
T::ok(str_starts_with((string)$row['agent_api_key_pending'], 'enc:') && !str_contains($r['body'], (string)opnmgr_decrypt((string)$row['agent_api_key_pending'])),
      'the pending key is stored encrypted and never shown on the page');
T::ok(preg_match('/__covauth_fw_keyed__.*?pending since.*?value="cancel_rotate"/s', $r['body']) === 1, 'the inventory shows the rotation as pending with a cancel button');
$r = $post(['action' => 'cancel_rotate', 'firewall_id' => $fwKeyed]);
T::ok(str_contains($r['body'], 'Rotation cancelled.') && db()->query("SELECT agent_api_key_pending FROM firewalls WHERE id = {$fwKeyed}")->fetchColumn() === null,
      'cancelling removes the pending pair');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE firewall_id = {$fwKeyed} AND action IN ('agent.credentials.rotation_requested','agent.credentials.rotation_cancelled')")->fetchColumn() === 2,
      'request and cancellation are audited on the firewall');

// =====================================================================================================================
T::group('acme.php and fail2ban.php need security.manage');

foreach (['technician' => $tech, 'readonly' => $ro] as $role => $u) {
    $r = $req('acme.php', $u, 'POST', ['csrf' => $csrf, 'save_acme' => 1, 'acme_domain' => 'evil.example.com', 'acme_email' => 'x@example.com']);
    T::ok($r['status'] === 302 && $setting('acme_domain') !== 'evil.example.com', "acme.php: a {$role} cannot save the ACME settings");
    $r = $req('fail2ban.php', $u, 'POST', ['csrf' => $csrf, 'save_fail2ban_settings' => 1, 'ban_time_minutes' => '1']);
    T::ok($r['status'] === 302 && $setting('fail2ban_ban_time') !== '1', "fail2ban.php: a {$role} cannot change the ban time");
    $r = $req('fail2ban.php', $u, 'POST', ['csrf' => $csrf, 'fail2ban_action' => 'unban', 'jail' => 'sshd', 'ip' => '203.0.113.9']);
    T::ok($r['status'] === 302 && !str_contains($r['body'], 'unbanned'), "fail2ban.php: a {$role} cannot unban an address");
}
T::ok($denied($tech['user_id'], 'security.manage') >= 4, 'each refusal is audited');
T::eq(302, call_endpoint('fail2ban.php', ['method' => 'GET'])['status'], 'fail2ban.php: anonymous visitors are sent to sign in');

try {
    $r = $req('acme.php', $admin);
    T::ok($r['status'] === 200 && str_contains($r['body'], 'name="acme_domain"'), 'acme.php: an administrator opens the form');
    $r = call_endpoint('acme.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => str_repeat('0', 64), 'save_acme' => 1,
        'acme_domain' => 'covauth.example.com', 'acme_email' => 'ops@example.com']]);
    T::ok(str_contains($r['body'], 'Bad CSRF') && $setting('acme_domain') !== 'covauth.example.com', 'a bad CSRF token saves nothing');
    $evil = 'covauth.example.com"><script>alert(1)</script>';
    // 3.128.0: a domain that is not a host name is refused (it was saved, and '../' reached other directories).
    $r = $req('acme.php', $admin, 'POST', ['csrf' => $csrf, 'save_acme' => 1, 'acme_domain' => $evil, 'acme_email' => 'ops@example.com']);
    T::ok(str_contains($r['body'], 'must be a host name') && $setting('acme_domain') !== $evil, 'a domain that is not a host name is refused and not saved');
    T::ok(!str_contains($r['body'], '<script>alert(1)</script>') && str_contains($r['body'], 'value="covauth.example.com&quot;&gt;&lt;script&gt;'),
          'the refused domain is escaped when it is shown again');
    $r = $req('acme.php', $admin, 'POST', ['csrf' => $csrf, 'save_acme' => 1, 'acme_domain' => '../../../../tmp', 'acme_email' => 'ops@example.com']);
    T::ok($setting('acme_domain') !== '../../../../tmp', 'a path in the domain is refused');
    $r = $req('acme.php', $admin, 'POST', ['csrf' => $csrf, 'save_acme' => 1, 'acme_domain' => ' covauth.example.com ', 'acme_email' => ' ops@example.com ']);
    T::ok(str_contains($r['body'], 'ACME settings saved.') && $setting('acme_domain') === 'covauth.example.com' && $setting('acme_email') === 'ops@example.com',
          'an administrator saves the settings (trimmed)');
    $r = $req('acme.php', $admin, 'POST', ['csrf' => $csrf, 'acme_request' => 1, 'acme_domain' => '', 'acme_email' => '']);
    T::ok(str_contains($r['body'], 'Domain and email required'), 'a certificate request without a domain and email is refused before any command runs');
} finally {
    $restoreSettings();
}

// =====================================================================================================================
T::group('Security Center: a technician scoped to one customer');

$acme  = ps_customer('__covauth_Acme__');
$birch = ps_customer('__covauth_Birch__');
$fwA = ps_firewall('__covauth_fw_acme__', $acme);
$fwB = ps_firewall('__covauth_fw_birch__', $birch);
$scoped = ps_user('technician');
scope_set_customers($scoped['user_id'], [$acme]);
T::eq([$acme], scope_customer_ids($scoped['user_id']), 'precondition: the technician is limited to Acme');

$pages = ['security_center.php', 'security_dns.php', 'security_emergency.php', 'security_exceptions.php', 'security_exposure.php',
          'security_feeds.php', 'security_geo.php', 'security_lookup.php', 'security_profiles.php', 'security_reputation.php', 'security_tools.php'];
$listing = [];
foreach ($pages as $p) {
    $a = $req($p, $admin);
    $t = $req($p, $scoped);
    $o = $req($p, $ro);
    T::ok($a['status'] === 200 && $t['status'] === 200 && $o['status'] === 200, "{$p}: opens for administrator, technician and read-only (security.view)");
    T::ok(!str_contains($t['body'], '__covauth_fw_birch__') && !str_contains($t['body'], '__covauth_Birch__'), "{$p}: the scoped technician sees nothing of Birch");
    if (str_contains($a['body'], '__covauth_fw_birch__')) {
        $listing[] = $p;
        T::ok(str_contains($t['body'], '__covauth_fw_acme__'), "{$p}: lists firewalls, and shows the technician Acme's");
    }
}
T::ok(count($listing) >= 3, 'the check above is meaningful: at least three of the pages list firewalls by name (' . implode(', ', $listing) . ')');

$dnsTpl = fn() => (int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE (scope_type = 'customer' AND scope_id = {$birch}) OR (scope_type = 'firewall' AND scope_id = {$fwB})")->fetchColumn();
$r = $req('security_dns.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'protect', 'lists' => ['hgz012'], 'customer_id' => $birch]);
T::ok(str_contains($r['body'], 'Customer not found') && $dnsTpl() === 0, "security_dns.php: DNS filtering cannot be planned for another customer");
$r = $req('security_dns.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'protect', 'lists' => ['hgz012'], 'firewall_ids' => [$fwB]]);
T::ok(str_contains($r['body'], "Firewall #{$fwB} is outside your scope") && $dnsTpl() === 0, "security_dns.php: nor for another customer's firewall");
$r = $req('security_dns.php', $ro, 'POST', ['csrf' => $csrf, 'action' => 'protect', 'lists' => ['hgz012'], 'firewall_ids' => [$fwA]]);
T::ok($r['status'] === 302 && $denied($ro['user_id'], 'template.manage') >= 1, 'security_dns.php: read-only users cannot plan DNS filtering');

$r = $req('security_profiles.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'deploy', 'profile_id' => 1, 'customer_id' => $birch]);
T::ok(str_contains($r['body'], 'Customer not found') && $dnsTpl() === 0, 'security_profiles.php: the deploy wizard refuses another customer');
$r = $req('security_profiles.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'deploy', 'profile_id' => 1, 'firewall_ids' => [$fwB]]);
T::ok(str_contains($r['body'], "Firewall #{$fwB} is outside your scope") && $dnsTpl() === 0, "security_profiles.php: and another customer's firewall");
$r = $req('security_profiles.php', $ro, 'POST', ['csrf' => $csrf, 'action' => 'create', 'name' => '__covauth_profile__']);
T::ok(str_contains($r['body'], 'Your role does not permit changing security profiles.')
      && (int)db()->query("SELECT COUNT(*) FROM security_profiles WHERE name = '__covauth_profile__'")->fetchColumn() === 0,
      'security_profiles.php: read-only users cannot create a profile');

$profile = (int)db()->query('SELECT id FROM security_profiles WHERE is_retired = 0 ORDER BY id LIMIT 1')->fetchColumn();
T::ok($profile > 0, 'a security profile exists (the built-ins, created on first view)');
$r = $req('security_profile.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'assign', 'scope_type' => 'customer', 'scope_id_customer' => $birch], ['id' => $profile]);
T::ok(str_contains($r['body'], 'Choose a customer or firewall in your scope') && $dnsTpl() === 0, 'security_profile.php: a profile cannot be assigned to another customer');
$r = $req('security_profile.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'assign', 'scope_type' => 'firewall', 'scope_id_firewall' => $fwB], ['id' => $profile]);
T::ok(str_contains($r['body'], 'Choose a customer or firewall in your scope') && $dnsTpl() === 0, "security_profile.php: nor to another customer's firewall");
$r = $req('security_profile.php', $scoped, 'POST', ['csrf' => $csrf, 'action' => 'assign', 'scope_type' => 'customer', 'scope_id_customer' => $acme], ['id' => $profile]);
T::ok(!str_contains($r['body'], 'Choose a customer or firewall in your scope'), 'security_profile.php: control - the technician\'s own customer passes the scope check');
$r = $req('security_profile.php', $scoped, 'GET', [], ['id' => $profile]);
T::ok($r['status'] === 200 && !str_contains($r['body'], '__covauth_Birch__') && !str_contains($r['body'], '__covauth_fw_birch__'),
      'security_profile.php: the profile page shows the technician nothing of Birch');
if (str_contains($r['body'], 'name="scope_id_firewall"')) {   // the pickers are shown for a published profile only
    T::ok(str_contains($r['body'], '__covauth_fw_acme__'), 'security_profile.php: the assignment pickers offer the technician\'s own firewalls');
}
$r = $req('security_profile.php', $scoped, 'GET', [], ['id' => 2147483000]);
T::eq(302, $r['status'], 'security_profile.php: an unknown profile redirects to the list');

exit(T::summary());
