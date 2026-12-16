<?php
/**
 * Administration pages no suite loaded: single sign-on settings, dashboard templates, the release documentation
 * trigger and the development/support pages.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages2_admin_test.php
 *
 * Every page is rendered through tests/runner.php as a real signed-in user. The single sign-on provider test is run
 * only against an address the page must refuse before connecting (127.0.0.1 with internal addresses not allowed), so
 * nothing is contacted. update_docs_trigger.php is driven only through its refusals: its accepted path runs the
 * release script, which rewrites inc/version.php.
 *
 * Regressions pinned here (fixed with this suite):
 *  - update_docs_trigger.php ran /var/www/opnsense/scripts/update_release_docs.php, the production copy, from any
 *    installation; scripts/analyze_changes.php likewise read the git history and files of /var/www/opnsense.
 *  - scripts/analyze_changes.php let `grep` report a broken pipe on stderr whenever more than 30 PHP files had
 *    changed, and the page reads the script's output with 2>&1, so the JSON did not parse and no suggestions showed.
 *  - update_docs_trigger.php put the suggested description (made from commit messages) into a script block with
 *    addslashes(), which does not stop "</script>"; it is JSON-encoded with the HTML-sensitive characters escaped now.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/secrets.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$savedSso = db()->query("SELECT name, value FROM settings WHERE name LIKE 'sso\\_oidc\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use ($savedSso) {
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_oidc\\_%'");
    foreach ($savedSso as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
});
db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_oidc\\_%'");

$get = fn(string $p, ?array $s, array $q = []) => call_endpoint($p, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$post = fn(string $p, ?array $s, array $f, array $q = []) => call_endpoint($p, ['method' => 'POST', 'session' => $s, 'post' => $f, 'get' => $q]);
$setting = function (string $name): ?string {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};

$admin = api_fx_user('admin');
$tech  = api_fx_user('technician');
$ro    = api_fx_user('readonly');

// ---------------------------------------------------------------------------------------------------------------
T::group('sso_settings.php: administrators only');
T::ok(str_contains($get('sso_settings.php', $admin)['body'], '<h1>Single sign-on</h1>'), 'an administrator opens single sign-on settings');
foreach (['technician' => $tech, 'read-only user' => $ro, 'anonymous visitor' => null] as $who => $s) {
    T::ok(!str_contains($get('sso_settings.php', $s)['body'], '<h1>Single sign-on</h1>'), "a {$who} does not");
}
$r = $post('sso_settings.php', $tech, ['csrf' => API_FX_CSRF, 'action' => 'save', 'issuer' => 'https://idp.example.com', 'client_id' => 'x']);
T::eq(null, $setting('sso_oidc_issuer'), 'a technician cannot save single sign-on settings');

T::group('sso_settings.php: what a save refuses');
$base = ['csrf' => API_FX_CSRF, 'action' => 'save', 'issuer' => 'https://idp.example.com/realms/staff', 'client_id' => 'opnmgr',
         'redirect_uri' => 'https://manager.example.com/sso_callback.php', 'clock_skew' => '60'];
$b = $post('sso_settings.php', $admin, ['csrf' => 'stale'] + $base)['body'];
T::ok(str_contains($b, 'The form expired.'), 'a save without the CSRF token is refused');
T::eq(null, $setting('sso_oidc_issuer'), 'and nothing is stored');
$cases = [
    'an http issuer' => [['issuer' => 'http://idp.example.com'], 'The issuer must be an https URL'],
    'an issuer with a query' => [['issuer' => 'https://idp.example.com/?a=1'], 'The issuer must be an https URL'],
    'an http redirect URI' => [['redirect_uri' => 'http://manager.example.com/cb'], 'The redirect URI must be an https URL.'],
    'an over-long client id' => [['client_id' => str_repeat('c', 256)], 'A value is too long.'],
    'a clock skew out of range' => [['clock_skew' => '99999'], 'The clock skew must be between 0 and'],
    'an unknown default role' => [['default_role' => 'root'], 'Unknown default role.'],
    'a malformed role mapping' => [['role_map' => "# comment\nadmins = admin\nnot a mapping\nops = superuser"], 'Role mapping lines must read'],
    'enabling without a client secret' => [['enabled' => '1'], 'Single sign-on can be enabled only with'],
];
foreach ($cases as $what => [$override, $msg]) {
    $b = $post('sso_settings.php', $admin, $override + $base)['body'];
    T::ok(str_contains($b, $msg), "{$what} is refused");
}
T::ok(str_contains($post('sso_settings.php', $admin, ['role_map' => "x = admin\nbad line"] + $base)['body'], 'bad line'), 'the refused role mapping line is named');
T::eq(null, $setting('sso_oidc_issuer'), 'no refused form stored anything');

T::group('sso_settings.php: saving');
$secret = 'sso-page-secret-' . bin2hex(random_bytes(6));  // gitleaks:allow (random per run)
$post('sso_settings.php', $admin, ['client_secret' => $secret, 'label' => 'Staff IdP', 'scopes' => 'openid email profile',
    'allowed_domains' => 'Example.com,  example.org ,', 'role_claim' => 'groups', 'role_map' => "opnmgr-admins = admin\r\nnoc = technician",
    'default_role' => 'readonly', 'auto_provision' => '1', 'role_sync' => '1', 'local_login' => '1', 'mfa_mode' => 'idp_amr', 'enabled' => '1'] + $base);
T::eq('https://idp.example.com/realms/staff', $setting('sso_oidc_issuer'), 'the issuer is stored');
T::eq('1', $setting('sso_oidc_enabled'), 'single sign-on is enabled once issuer, client, secret and redirect are set');
T::eq("opnmgr-admins = admin\nnoc = technician", $setting('sso_oidc_role_map'), 'the role mapping is stored with plain newlines');
T::eq('example.com, example.org', $setting('sso_oidc_allowed_domains'), 'allowed domains are normalised');
T::eq('idp_amr', $setting('sso_oidc_mfa_mode'), 'the MFA mode is stored');
T::eq('0', $setting('sso_oidc_link_by_email'), 'an unticked box is stored as off');
T::ok($setting('sso_oidc_client_secret') !== null && !str_contains((string)$setting('sso_oidc_client_secret'), $secret), 'the client secret is stored encrypted');
T::eq($secret, get_secret_setting('sso_oidc_client_secret'), 'and decrypts to what was entered');
$b = $get('sso_settings.php', $admin, ['saved' => '1'])['body'];
T::ok(str_contains($b, 'Single sign-on settings saved.'), 'the page confirms the save');
T::ok(!str_contains($b, $secret), 'the client secret is never sent back to the browser');
T::ok(str_contains($b, 'opnmgr-admins = admin') && str_contains($b, 'value="Staff IdP"'), 'the stored settings are shown in the form');
$post('sso_settings.php', $admin, ['client_secret' => '', 'enabled' => '1'] + $base);
T::eq($secret, get_secret_setting('sso_oidc_client_secret'), 'an empty secret field keeps the stored secret');
$post('sso_settings.php', $admin, ['client_secret' => '', 'clear_secret' => '1', 'enabled' => '1'] + $base);
T::eq('1', $setting('sso_oidc_enabled'), 'clearing the secret while enabling is refused, so the old state stays');
$post('sso_settings.php', $admin, ['client_secret' => '', 'clear_secret' => '1'] + $base);
T::eq('', get_secret_setting('sso_oidc_client_secret'), 'clearing the secret with single sign-on off removes it');
T::eq('0', $setting('sso_oidc_enabled'), 'and leaves single sign-on off');

T::group('sso_settings.php: provider test and linked accounts');
db()->prepare("INSERT INTO settings (name, value) VALUES ('sso_oidc_issuer', 'https://127.0.0.1/realms/staff'), ('sso_oidc_allow_internal', '0')
               ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute();
$audit = api_max_audit_id();
$b = $post('sso_settings.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'test'])['body'];
T::ok((bool)preg_match('#alert-danger" role="status" id="sso-test-result">[^<]*discovery failed#', $b), 'a provider on an internal address fails the test without being contacted');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.sso_test' AND id > {$audit}")->fetchColumn(), 'the test is audited');
db()->exec("UPDATE settings SET value = 'not-a-url' WHERE name = 'sso_oidc_issuer'");
$b = $post('sso_settings.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'test'])['body'];
T::ok(str_contains($b, 'the issuer must be an https URL'), 'a test without a valid issuer says so');
$linked = api_fx_user('readonly');
db()->prepare("UPDATE users SET oidc_issuer = 'https://idp.example.com/realms/staff', oidc_subject = 'sub-1', oidc_link_key = ?, oidc_linked_at = NOW() WHERE id = ?")
    ->execute([hash('sha256', 'link' . $linked['user_id']), $linked['user_id']]);
T::ok(str_contains($get('sso_settings.php', $admin)['body'], htmlspecialchars($linked['username'])), 'linked accounts are listed');
$post('sso_settings.php', $tech, ['csrf' => API_FX_CSRF, 'action' => 'unlink', 'user_id' => (string)$linked['user_id']]);
T::ok(db()->query("SELECT oidc_link_key FROM users WHERE id = {$linked['user_id']}")->fetchColumn() !== null, 'a technician cannot unlink an account');
$post('sso_settings.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'unlink', 'user_id' => (string)$linked['user_id']]);
T::eq(null, db()->query("SELECT oidc_link_key FROM users WHERE id = {$linked['user_id']}")->fetchColumn(), 'an administrator unlinks the account');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.sso.unlink' AND object_id = '{$linked['user_id']}'")->fetchColumn(), 'the unlink is audited');
$b = $post('sso_settings.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'unlink', 'user_id' => (string)$linked['user_id']])['body'];
T::ok(str_contains($b, 'That account is not linked.'), 'unlinking an account that is not linked says so');
T::ok(str_contains($get('sso_settings.php', $admin, ['saved' => 'unlinked'])['body'], 'The account was unlinked'), 'the page confirms an unlink');

// ---------------------------------------------------------------------------------------------------------------
T::group('dashboard_templates.php');
$tplName = api_fx_tag() . ' NOC';
api_fx_on_cleanup('DELETE FROM dashboard_template_versions WHERE template_id IN (SELECT id FROM dashboard_templates WHERE name LIKE ?)', [api_fx_tag() . '%']);
api_fx_on_cleanup('DELETE FROM dashboard_templates WHERE name LIKE ?', [api_fx_tag() . '%']);
$tpl = function (string $name): ?array {
    $s = db()->prepare('SELECT * FROM dashboard_templates WHERE name = ?');
    $s->execute([$name]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};
T::ok(str_contains($get('dashboard_templates.php', $admin)['body'], '<h1>Dashboard templates</h1>'), 'an administrator opens dashboard templates');
T::ok(!str_contains($get('dashboard_templates.php', $tech)['body'], '<h1>Dashboard templates</h1>'), 'a technician does not');
$post('dashboard_templates.php', $tech, ['csrf' => API_FX_CSRF, 'action' => 'create', 'layout_id' => '0', 'name' => $tplName]);
T::eq(null, $tpl($tplName), 'a technician cannot create a template');
$b = $post('dashboard_templates.php', $admin, ['csrf' => 'stale', 'action' => 'create', 'layout_id' => '0', 'name' => $tplName])['body'];
T::ok(str_contains($b, 'The form expired.') && $tpl($tplName) === null, 'a create without the CSRF token is refused');
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'create', 'layout_id' => '0', 'name' => '<b>bad</b>'])['body'];
T::ok(str_contains($b, 'Name: 1 to 64 characters'), 'a name with markup is refused');
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'frobnicate'])['body'];
T::ok(str_contains($b, 'Unknown action'), 'an unknown action is refused');
$post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'create', 'layout_id' => '0', 'name' => $tplName, 'description' => 'Wall screen']);
$t = $tpl($tplName);
T::ok($t !== null && (int)$t['version'] === 1, 'an administrator creates a template from the built-in layout (version 1)');
$tid = (int)($t['id'] ?? 0);
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'create', 'layout_id' => '0', 'name' => $tplName])['body'];
T::ok(str_contains($b, 'A template with that name exists'), 'a second template with the same name is refused');
$b = $get('dashboard_templates.php', $admin)['body'];
T::ok(str_contains($b, htmlspecialchars($tplName)) && str_contains($b, 'Wall screen'), 'the template is listed with its description');
$b = $get('dashboard_templates.php', $admin, ['edit' => (string)$tid])['body'];
T::ok(str_contains($b, 'Edit “' . htmlspecialchars($tplName) . '” (v1)'), 'the edit view opens on version 1');
$layout = json_decode((string)$t['layout_json'], true);
$firstWidget = (string)($layout['lg'][0]['id'] ?? '');
T::ok($firstWidget !== '' && str_contains($b, 'name="locked[]" value="' . htmlspecialchars($firstWidget) . '"'), 'its widgets can be locked');
$post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'update_meta', 'template_id' => (string)$tid, 'name' => $tplName . ' 2',
    'description' => 'Second', 'locked' => [$firstWidget]]);
$t2 = $tpl($tplName . ' 2');
T::ok($t2 !== null && (int)$t2['version'] === 2, 'renaming saves a new version');
T::eq([$firstWidget], json_decode((string)($t2['locked_json'] ?? '[]'), true), 'the locked widget is stored');
$post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'update_layout', 'template_id' => (string)$tid, 'layout_id' => '0']);
T::eq(3, (int)($tpl($tplName . ' 2')['version'] ?? 0), 'replacing the layout saves another version');
$b = $get('dashboard_templates.php', $admin, ['edit' => (string)$tid])['body'];
T::ok(substr_count($b, 'name="action" value="restore"') === 2 && str_contains($b, 'current'), 'the two earlier versions can be restored, the current one cannot');
$post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'restore', 'template_id' => (string)$tid, 'version' => '1']);
$t4 = db()->query("SELECT name, version, description, locked_json FROM dashboard_templates WHERE id = {$tid}")->fetch(PDO::FETCH_ASSOC);
T::eq([4, 'Wall screen', []], [(int)($t4['version'] ?? 0), $t4['description'] ?? null, json_decode((string)($t4['locked_json'] ?? 'null'), true)],
      "restoring version 1 brings back its description and locks as version 4");
T::eq($tplName . ' 2', $t4['name'] ?? null, 'and keeps the current name');
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'restore', 'template_id' => (string)$tid, 'version' => '99'])['body'];
T::ok(str_contains($b, 'Version not found'), 'restoring a version that does not exist is refused');
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'update_meta', 'template_id' => '999999999', 'name' => 'x'])['body'];
T::ok(str_contains($b, 'Unknown action'), 'editing a template that does not exist is refused');
$post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'delete', 'template_id' => (string)$tid]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM dashboard_templates WHERE id = {$tid}")->fetchColumn(), 'an administrator deletes the template');
$b = $post('dashboard_templates.php', $admin, ['csrf' => API_FX_CSRF, 'action' => 'delete', 'template_id' => (string)$tid])['body'];
T::ok(str_contains($b, 'Template not found'), 'deleting it again says it is gone');

// ---------------------------------------------------------------------------------------------------------------
T::group('update_docs_trigger.php');
$version = trim((string)file_get_contents(TEST_ROOT . '/VERSION'));
[$maj, $min, $pat] = array_map('intval', explode('.', $version));
$b = $get('update_docs_trigger.php', $admin)['body'];
T::ok(str_contains($b, 'value="' . htmlspecialchars($version) . '" readonly'), 'the page shows the installed version');
T::ok(str_contains($b, "{$maj}.{$min}." . ($pat + 1) . ' (patch)') && str_contains($b, "{$maj}." . ($min + 1) . '.0 (minor)')
      && str_contains($b, ($maj + 1) . '.0.0 (major)'), 'and offers the next patch, minor and major versions');
// A suggestion is a button with data-suggestion, wired by the page's nonced script (no onclick= under the strict CSP).
T::ok(str_contains($b, 'class="btn btn-sm btn-outline-info mb-1 me-1" data-suggestion="'), "suggestions from this checkout's recent changes are shown (the analysis output parses)");
T::ok((bool)preg_match("/currentValue === \"[^\"<>]*\"\\)/", $b), 'the suggested description reaches the script JSON-encoded');
T::ok(!str_contains($get('update_docs_trigger.php', $tech)['body'], 'readonly>'), 'a technician cannot open it');
T::ok(!str_contains($get('update_docs_trigger.php', null)['body'], 'readonly>'), 'nor can an anonymous visitor');
$versionFile = (string)file_get_contents(TEST_ROOT . '/inc/version.php');
foreach ([
    'a stale form' => [['csrf' => 'stale', 'version' => '9.9.9', 'description' => 'x'], 'Your session expired.'],
    'no version' => [['csrf' => API_FX_CSRF, 'version' => '', 'description' => 'x'], 'Version number is required'],
    'a malformed version' => [['csrf' => API_FX_CSRF, 'version' => '9.9', 'description' => 'x'], 'Version must be in format X.Y.Z'],
    'no description' => [['csrf' => API_FX_CSRF, 'version' => '9.9.9', 'description' => '  '], 'Description is required'],
] as $what => [$form, $msg]) {
    T::ok(str_contains($post('update_docs_trigger.php', $admin, $form)['body'], $msg), "{$what} is refused");
}
T::eq($versionFile, (string)file_get_contents(TEST_ROOT . '/inc/version.php'), 'no refused request ran the release script');
$src = (string)file_get_contents(TEST_ROOT . '/update_docs_trigger.php');
T::ok(!str_contains($src, "'/var/www/opnsense/scripts/") && str_contains($src, "__DIR__ . '/scripts/update_release_docs.php'"), "the release script is this installation's copy");
T::ok(!str_contains((string)file_get_contents(TEST_ROOT . '/scripts/analyze_changes.php'), 'cd /var/www/opnsense'), 'and the change analysis reads this checkout');

// ---------------------------------------------------------------------------------------------------------------
T::group('settings.php: forms and their refusals');
foreach (['system_timezone', 'manager_fqdn', 'acme_domain', 'acme_email', 'proxy_port_start', 'proxy_port_end', 'backup_retention_days',
          'backup_retention_min_keep', 'raw_command_mode', 'raw_command_enabled', 'require_mfa_for_admins', 'agent_claim_window_hours',
          'agent_rollout_auto_promote', 'agent_rollout_version', 'agent_rollout_stage', 'server_location_mode', 'server_location_site_id',
          'server_location_lat', 'server_location_lon', 'server_location_label', 'dashboard_map_tile_mode', 'dashboard_map_tile_url',
          'dashboard_map_tile_attribution'] as $n) {
    api_fx_setting($n, $setting($n));   // remembered now, put back at cleanup
}
$sp = fn(array $f) => $post('settings.php', $admin, $f + ['csrf' => API_FX_CSRF])['body'];
T::ok(!str_contains($get('settings.php', $tech)['body'], 'name="save_general"'), 'a technician cannot open settings');
$b = $sp(['csrf' => 'stale', 'save_general' => 1, 'timezone' => 'Europe/Paris']);
T::ok(str_contains($b, 'Bad CSRF') && $setting('system_timezone') !== 'Europe/Paris', 'a settings change without the CSRF token is refused');
$b = $sp(['save_general' => 1, 'timezone' => 'Mars/Olympus', 'manager_fqdn' => 'bad_name!.example.com']);
T::ok(str_contains($b, 'Invalid timezone selected.') && str_contains($b, 'Invalid FQDN format.'), 'an unknown timezone and a malformed FQDN are refused');
T::ok(str_contains($b, 'alert-warning'), 'and shown as a warning, not a success');
$b = $sp(['save_general' => 1, 'timezone' => 'Europe/Paris', 'manager_fqdn' => 'manager.example.com']);
T::ok(str_contains($b, 'General settings saved.'), 'valid general settings are saved');
T::eq(['Europe/Paris', 'manager.example.com'], [$setting('system_timezone'), $setting('manager_fqdn')], 'timezone and manager FQDN are stored');
$sp(['save_acme' => 1, 'acme_domain' => 'manager.example.com', 'acme_email' => 'ops@example.com']);
T::eq(['manager.example.com', 'ops@example.com'], [$setting('acme_domain'), $setting('acme_email')], 'ACME domain and contact are stored');
foreach ([['80', '8199'], ['8100', '70000'], ['8200', '8100'], ['abc', '8199']] as [$a, $z]) {
    $b = $sp(['save_proxy' => 1, 'proxy_port_start' => $a, 'proxy_port_end' => $z]);
    T::ok(str_contains($b, 'Invalid port range.'), "proxy range {$a}-{$z} is refused");
}
$sp(['save_proxy' => 1, 'proxy_port_start' => '8300', 'proxy_port_end' => '8350']);
T::eq(['8300', '8350'], [$setting('proxy_port_start'), $setting('proxy_port_end')], 'a valid proxy range is stored');
$b = $sp(['save_backup_retention' => 1, 'backup_retention_days' => '5000', 'backup_retention_min_keep' => '3']);
T::ok(str_contains($b, 'Retention must be between 1 and 3650 days'), 'retention beyond ten years is refused');
$b = $sp(['save_backup_retention' => 1, 'backup_retention_days' => '30', 'backup_retention_min_keep' => '0']);
T::ok(str_contains($b, 'Minimum backups to keep must be between 1 and 100.'), 'keeping no backups is refused');
$sp(['save_backup_retention' => 1, 'backup_retention_days' => '45', 'backup_retention_min_keep' => '5']);
T::eq(['45', '5'], [$setting('backup_retention_days'), $setting('backup_retention_min_keep')], 'a valid retention policy is stored');
$b = $get('settings.php', $admin, ['notice' => 'Backup retention set to 45 days'])['body'];
T::ok(str_contains($b, 'role="status">Backup retention set to 45 days'), 'the notice after the redirect is shown as a success');
$b = $sp(['save_security_policy' => 1, 'agent_claim_window_hours' => '9999', 'raw_command_mode' => 'off']);
T::ok(str_contains($b, 'Enrolment claim window must be between 0 and 720 hours.'), 'an enrolment claim window over 30 days is refused');
$b = $sp(['save_security_policy' => 1, 'agent_claim_window_hours' => '24', 'raw_command_mode' => 'everything']);
T::ok(str_contains($b, 'Unknown raw command mode.'), 'an unknown raw command mode is refused');
$sp(['save_security_policy' => 1, 'agent_claim_window_hours' => '48', 'raw_command_mode' => 'approved', 'require_mfa_for_admins' => '1']);
T::eq(['approved', '1', '1', '48'], [$setting('raw_command_mode'), $setting('raw_command_enabled'), $setting('require_mfa_for_admins'), $setting('agent_claim_window_hours')],
      'the security policy is stored, with the older raw-command switch kept in step');
$sp(['save_security_policy' => 1, 'agent_claim_window_hours' => '48', 'raw_command_mode' => 'off', 'require_mfa_for_admins' => '1']);
T::eq('0', $setting('raw_command_enabled'), 'raw commands off clears the older switch too');
$b = $sp(['save_agent_updates' => 1]);
T::ok(str_contains($b, 'Agent auto-update disabled.') && $setting('agent_rollout_auto_promote') === '0', 'agent auto-update can be switched off');
$b = $sp(['save_server_location' => 1, 'server_location_mode' => 'coordinates', 'server_location_lat' => '95', 'server_location_lon' => '10']);
T::ok(str_contains($b, 'Location not saved: Latitude -90 to 90'), 'a latitude beyond 90 is refused');
$b = $sp(['save_server_location' => 1, 'server_location_mode' => 'teleport']);
T::ok(str_contains($b, 'Location not saved: Unknown location mode'), 'an unknown location mode is refused');
$b = $sp(['save_server_location' => 1, 'server_location_mode' => 'coordinates', 'server_location_lat' => '39.0997', 'server_location_lon' => '-94.5786']);
T::ok(str_contains($b, 'Management server location saved.') && $setting('server_location_lat') === '39.0997', 'coordinates are stored as the server location');
$sp(['save_server_location' => 1, 'server_location_mode' => 'auto']);
T::eq(null, $setting('server_location_lat'), 'automatic location removes the stored coordinates');
$b = $sp(['save_map_tiles' => 1, 'map_tile_mode' => 'custom', 'map_tile_url' => '', 'map_tile_attribution' => 'x']);
T::ok(str_contains($b, 'Map tiles not saved: Enter the tile URL'), 'a custom tile provider without a URL is refused');
$b = $sp(['save_map_tiles' => 1, 'map_tile_mode' => 'custom', 'map_tile_url' => 'https://tiles.example.com/{z}/{x}/{y}.png', 'map_tile_attribution' => '<b>x</b>']);
T::ok(str_contains($b, 'The attribution is plain text'), 'markup in the attribution is refused');
$b = $sp(['reset_map_tiles' => 1]);
T::ok(str_contains($b, 'Map tiles reset to OpenStreetMap.'), 'map tiles can be reset to OpenStreetMap');

// ---------------------------------------------------------------------------------------------------------------
T::group('settings.php: tunnel management script');
$b = $get('settings.php', $admin)['body'];
T::eq(1, substr_count($b, 'function killTunnel('), 'killTunnel is defined once (a second, session-id version used to replace it, so Kill sent an SSH PID as a session id)');
T::ok(preg_match('/function killTunnel\(pid\)[\s\S]*?tunnel_reset\.php[\s\S]*?action=kill_tunnel&pid=/', $b) === 1
    && str_contains($b, 'data-tunnel-action="kill" data-pid="${tunnel.ssh_pid}"'), 'the Kill button sends the SSH PID to the endpoint that lists it');
foreach (['showError', 'showSuccess', 'showTunnelLoadError'] as $fn) {
    if (str_contains($b, $fn . '(')) {
        T::ok(str_contains($b, 'function ' . $fn . '('), "{$fn}() is defined on the page that calls it");
    }
}

// ---------------------------------------------------------------------------------------------------------------
T::group('Development and support pages');
$b = $get('dev_features.php', $ro)['body'];
T::ok(str_contains($b, '<h1>Features and standards</h1>') && str_contains($b, '<strong>Version:</strong> ' . $version), 'dev_features.php shows the installed version to a signed-in user');
T::ok(str_contains($b, "const csrfToken = '" . API_FX_CSRF . "'"), "its documentation update call carries the session's CSRF token");
T::ok(!str_contains($get('dev_features.php', null)['body'], 'Features and standards'), 'dev_features.php needs a signed-in user');
T::ok(str_contains($get('support_project.php', $ro)['body'], '<h1>Support OPNsense Manager</h1>'), 'support_project.php renders for a signed-in user');
T::ok(!str_contains($get('support_project.php', null)['body'], 'Support OPNsense Manager'), 'support_project.php needs a signed-in user');
$r = $get('documentation.php', $ro);
T::eq([302, ''], [$r['status'], trim($r['body'])], 'documentation.php redirects a signed-in user (to the documentation viewer)');
$r = $get('index.php', null);
T::eq([302, ''], [$r['status'], trim($r['body'])], 'index.php redirects to the sign-in page');

exit(T::summary());
