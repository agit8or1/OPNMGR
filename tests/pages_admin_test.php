<?php
/**
 * Administration pages: who may open them, what they change, and what they never send back.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages_admin_test.php
 *
 * Every page is rendered through tests/runner.php as a real signed-in user (rows in `users`, so the per-request
 * session re-validation runs). The pages that shell out (fail2ban.php, nginx_logs.php) run with a stub `sudo` and
 * `tail` first on PATH that record their arguments: nothing on this host is executed or contacted.
 *
 * Regressions pinned here (fixed with this suite):
 *  - ai_settings.php toggled AI, replaced keys, deleted providers and changed the default on any POST without a CSRF
 *    token, while the "add provider" form carried no token at all and so always failed; re-adding a provider with a
 *    blank key replaced the stored key with encrypted nothing.
 *  - alerts.php saved email, Pushover and alert-level settings with UPDATEs on rows the schema never creates, so on
 *    a fresh install nothing was saved while the page reported success.
 *  - fail2ban.php ran the root-only wrapper without sudo (no jails, no bans), and its service buttons ran nothing
 *    yet reported "executed successfully".
 *  - generate_pdf.php put a version string into an id attribute unescaped.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/secrets.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$made = ['users' => [], 'firewalls' => [], 'logs' => [], 'alerts' => [], 'versions' => [], 'tasks' => [], 'ai' => []];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name LIKE 'smtp\\_%' OR name IN ('proxy_port_start','proxy_port_end','fail2ban_ban_time','ai_enabled')")->fetchAll(PDO::FETCH_KEY_PAIR);
$savedAlertSettings = db()->query('SELECT setting_name, setting_value FROM alert_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
$savedAiActive = db()->query('SELECT id, is_active FROM ai_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
$stubDir = sys_get_temp_dir() . '/covpg_stub_' . getmypid();
$stubLog = $stubDir . '/calls.log';

register_shutdown_function(function () use (&$made, $savedSettings, $savedAlertSettings, $savedAiActive, $stubDir) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    $del('DELETE FROM system_logs WHERE id = ?', $made['logs']);
    db()->exec("DELETE FROM system_logs WHERE category = '__covpg_cat'");
    $del('DELETE FROM alert_history WHERE id = ?', $made['alerts']);
    $del('DELETE FROM platform_versions WHERE id = ?', $made['versions']);
    $del('DELETE FROM scheduled_tasks WHERE id = ?', $made['tasks']);
    db()->exec("DELETE FROM ai_settings WHERE provider LIKE '\\_\\_covpg%'");
    $del('DELETE FROM firewall_agents WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    db()->exec("DELETE FROM settings WHERE name LIKE 'smtp\\_%' OR name IN ('proxy_port_start','proxy_port_end','fail2ban_ban_time','ai_enabled')");
    foreach ($savedSettings as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    db()->exec('DELETE FROM alert_settings');
    foreach ($savedAlertSettings as $k => $v) {
        db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)')->execute([$k, $v]);
    }
    foreach ($savedAiActive as $id => $active) {
        db()->prepare('UPDATE ai_settings SET is_active = ? WHERE id = ?')->execute([$active, $id]);
    }
    foreach (glob($stubDir . '/*') ?: [] as $f) { @unlink($f); }
    @rmdir($stubDir);
});

$csrf = str_repeat('a', 64);
function covpg_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__covpg_' . $role . bin2hex(random_bytes(3)), $role, 'JBSWY3DPEHPK3PXP']);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => '__covpg_u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function covpg_firewall(string $host): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, "198.51.100.71", ?, "online")')
        ->execute([$host, md5($host . random_bytes(4))]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
$get  = fn(string $page, ?array $s, array $q = []) => call_endpoint($page, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$post = fn(string $page, ?array $s, array $p, array $q = []) => call_endpoint($page, ['method' => 'POST', 'session' => $s, 'post' => $p, 'get' => $q]);
$alertSetting = function (string $name): ?string {
    $s = db()->prepare('SELECT setting_value FROM alert_settings WHERE setting_name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};
$setting = function (string $name): ?string {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};

$admin = covpg_user('admin');
$tech  = covpg_user('technician');
$ro    = covpg_user('readonly');

// ---------------------------------------------------------------------------------------------------------------
T::group('Who may open which page');
$adminOnly = ['alerts.php' => 'Alert System Configuration', 'admin_queue.php' => 'Queue Management',
              'ai_settings.php' => 'Configured Providers', 'alert_history.php' => 'Notification log',
              'logs.php' => 'System logs', 'diagnostics.php' => 'System Diagnostics', 'smtp_settings.php' => 'SMTP Configuration',
              'proxy_settings.php' => 'Proxy Settings', 'settings_tasks.php' => 'Scheduled Jobs', 'fail2ban.php' => 'Fail2Ban'];
foreach ($adminOnly as $page => $marker) {
    T::ok(str_contains($get($page, $admin)['body'], $marker), "{$page} renders for an administrator");
    T::ok(!str_contains($get($page, $tech)['body'], $marker), "{$page} is not shown to a technician");
    T::ok(!str_contains($get($page, null)['body'], $marker), "{$page} is not shown to an anonymous visitor");
}
foreach (['about.php' => 'About', 'support.php' => 'Support & Help', 'features.php' => 'Platform Features',
          'health_monitor.php' => 'System Health Monitor'] as $page => $marker) {
    T::ok(str_contains($get($page, $ro)['body'], '<h1>' . $marker), "{$page} renders for a read-only user");
    T::ok(!str_contains($get($page, null)['body'], '<h1>' . $marker), "{$page} needs a signed-in user");
}
$version = trim((string)file_get_contents(TEST_ROOT . '/VERSION'));
T::ok(str_contains($get('support.php', $ro)['body'], 'Version: ' . $version), 'support.php reports the installed VERSION');
$q = $get('admin_queue.php', $admin)['body'];
T::ok(str_contains($q, "const csrfToken = '{$csrf}'"), "admin_queue.php hands its queue actions the session's CSRF token");

// ---------------------------------------------------------------------------------------------------------------
T::group('alerts.php: settings are saved, tokens are not sent back');
db()->exec('DELETE FROM alert_settings');   // a fresh install has no rows
$post('alerts.php', $ro, ['csrf' => $csrf, 'save_email_settings' => 1, 'email_enabled' => 1, 'email_from_address' => 'ro@example.com']);
T::eq(null, $alertSetting('email_from_address'), 'a read-only user cannot change alert delivery');
$r = $post('alerts.php', $admin, ['save_email_settings' => 1, 'email_enabled' => 1, 'email_from_address' => 'evil@example.com']);
T::ok(str_contains($r['body'], 'Session expired'), 'a POST without the CSRF token is refused');
T::eq(null, $alertSetting('email_from_address'), 'and changes nothing');
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_email_settings' => 1, 'email_enabled' => 1,
    'email_from_address' => 'alerts@example.com', 'email_from_name' => 'Cov Alerts']);
T::eq('alerts@example.com', $alertSetting('email_from_address'), 'email settings are saved on a database with no seeded rows (regression)');
T::eq('true', $alertSetting('email_enabled'), 'the enabled box is saved');
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_alert_levels' => 1, 'alerts_critical_enabled' => 1]);
T::eq(['false', 'false', 'true'], [$alertSetting('alerts_info_enabled'), $alertSetting('alerts_warning_enabled'), $alertSetting('alerts_critical_enabled')],
    'alert levels are saved: unticked boxes turn levels off');

$token = 'covpgTOKEN' . str_repeat('x', 20);   // 30 letters and digits
$userKey = 'covpgUSER' . str_repeat('y', 21);
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_pushover_settings' => 1, 'pushover_api_token' => 'short', 'pushover_user_key' => $userKey]);
T::eq(null, $alertSetting('pushover_user_key'), 'a malformed Pushover key saves nothing');
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_pushover_settings' => 1, 'pushover_enabled' => 1, 'pushover_api_token' => $token, 'pushover_user_key' => $userKey]);
T::eq($token, $alertSetting('pushover_api_token'), 'a valid Pushover token is saved');
$page = $get('alerts.php', $admin)['body'];
T::ok(!str_contains($page, $token) && str_contains($page, 'Saved - leave blank to keep'), 'the saved token is never rendered back into the page');
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_pushover_settings' => 1, 'pushover_enabled' => 1, 'pushover_api_token' => '', 'pushover_user_key' => $userKey]);
T::eq($token, $alertSetting('pushover_api_token'), 'a blank token field keeps the saved token');
$post('alerts.php', $admin, ['csrf' => $csrf, 'save_pushover_settings' => 1, 'pushover_api_token' => '', 'pushover_clear_token' => 1, 'pushover_user_key' => $userKey]);
T::eq('', $alertSetting('pushover_api_token'), 'the clear box removes it');
T::eq('false', $alertSetting('pushover_enabled'), 'and an unticked enable box disables Pushover');

// ---------------------------------------------------------------------------------------------------------------
T::group('ai_settings.php: API keys are stored encrypted and never shown');
$plainKey = 'sk-covpg-' . bin2hex(random_bytes(12)) . 'WXYZ';
$prov = '__covpg_prov' . bin2hex(random_bytes(2));
$aiRow = function () use ($prov) {
    $s = db()->prepare('SELECT * FROM ai_settings WHERE provider = ?');
    $s->execute([$prov]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};
$post('ai_settings.php', $tech, ['csrf' => $csrf, 'save_ai_provider' => 1, 'provider' => $prov, 'api_key' => $plainKey, 'model' => 'm1']);
T::eq(null, $aiRow(), 'a technician cannot add an AI provider (ai.manage)');
$r = $post('ai_settings.php', $admin, ['save_ai_provider' => 1, 'provider' => $prov, 'api_key' => $plainKey, 'model' => 'm1']);
T::ok(str_contains($r['body'], 'CSRF validation failed') && $aiRow() === null, 'adding without the CSRF token is refused');
$post('ai_settings.php', $admin, ['csrf' => $csrf, 'save_ai_provider' => 1, 'provider' => $prov, 'api_key' => $plainKey, 'model' => 'm1']);
$row = $aiRow();
T::ok($row !== null && $row['api_key'] !== $plainKey && !str_contains((string)$row['api_key'], $plainKey), 'the key is not stored in clear');
T::eq($plainKey, opnmgr_decrypt((string)($row['api_key'] ?? '')), 'the stored value decrypts to the key');
$page = $get('ai_settings.php', $admin)['body'];
T::ok(!str_contains($page, $plainKey) && !str_contains($page, (string)$row['api_key']), 'neither the key nor its ciphertext is in the page');
T::ok(str_contains($page, '•WXYZ'), 'the page shows a masked key ending in its last four characters');
preg_match_all('#<form\b[^>]*method="post"[^>]*>(.*?)</form>#is', $page, $forms);
$noToken = array_filter($forms[1], fn($f) => !str_contains($f, 'name="csrf"'));
T::ok(count($forms[1]) >= 4 && $noToken === [], 'every POST form on the page carries the CSRF token (regression: the add form had none)');

$post('ai_settings.php', $admin, ['csrf' => $csrf, 'save_ai_provider' => 1, 'provider' => $prov, 'api_key' => '', 'model' => 'm2']);
T::eq($plainKey, opnmgr_decrypt((string)$aiRow()['api_key']), 're-adding a provider with a blank key keeps the stored key (regression)');
$r = $post('ai_settings.php', $admin, ['csrf' => $csrf, 'edit_provider' => 1, 'provider_id' => $row['id'], 'api_key' => '']);
T::ok(str_contains($r['body'], 'stored key is unchanged') && opnmgr_decrypt((string)$aiRow()['api_key']) === $plainKey, 'editing with a blank key leaves the key alone');
$newKey = 'sk-covpg-new-' . bin2hex(random_bytes(8));
$post('ai_settings.php', $admin, ['edit_provider' => 1, 'provider_id' => $row['id'], 'api_key' => $newKey]);
T::eq($plainKey, opnmgr_decrypt((string)$aiRow()['api_key']), 'replacing a key without the CSRF token is refused (regression)');
$post('ai_settings.php', $admin, ['csrf' => $csrf, 'edit_provider' => 1, 'provider_id' => $row['id'], 'api_key' => $newKey]);
T::eq($newKey, opnmgr_decrypt((string)$aiRow()['api_key']), 'with the token the key is replaced, encrypted');

db()->prepare('UPDATE ai_settings SET is_active = 0 WHERE provider = ?')->execute([$prov]);
$post('ai_settings.php', $admin, ['set_default_provider' => 1, 'llm' => $row['id'] . '::covpg-model']);
T::eq(0, (int)$aiRow()['is_active'], 'choosing the default provider without the CSRF token is refused (regression)');
$post('ai_settings.php', $admin, ['csrf' => $csrf, 'set_default_provider' => 1, 'llm' => $row['id'] . '::covpg-model:with:colons']);
$r2 = $aiRow();
T::ok((int)$r2['is_active'] === 1 && $r2['model'] === 'covpg-model:with:colons', 'with the token the provider and the model (split on the first ::) are chosen');
T::eq(1, (int)db()->query('SELECT COUNT(*) FROM ai_settings WHERE is_active = 1')->fetchColumn(), 'exactly one provider is active');

$aiEnabled = $setting('ai_enabled');
$post('ai_settings.php', $admin, ['toggle_ai' => 1, 'ai_enabled' => $aiEnabled === '1' ? '' : '1', 'ack_disclosure' => 1]);
T::eq($aiEnabled, $setting('ai_enabled'), 'switching AI on or off without the CSRF token is refused (regression)');
$r = $post('ai_settings.php', $admin, ['csrf' => $csrf, 'toggle_ai' => 1, 'ai_enabled' => 1]);
T::ok(str_contains($r['body'], 'Confirm you have read') && $setting('ai_enabled') === $aiEnabled, 'enabling AI needs the disclosure acknowledgement');
$post('ai_settings.php', $admin, ['csrf' => $csrf, 'toggle_ai' => 1, 'ai_enabled' => 1, 'ack_disclosure' => 1]);
T::eq('1', $setting('ai_enabled'), 'with it, AI analysis is enabled');

$post('ai_settings.php', $admin, ['delete_provider' => 1, 'provider_id' => $row['id']]);
T::ok($aiRow() !== null, 'deleting a provider without the CSRF token is refused (regression)');
$post('ai_settings.php', $admin, ['csrf' => $csrf, 'delete_provider' => 1, 'provider_id' => $row['id']]);
T::eq(null, $aiRow(), 'with the token the provider is deleted');

// ---------------------------------------------------------------------------------------------------------------
T::group('smtp_settings.php: the password is encrypted and never echoed');
$pw = 'covpg-Smtp-' . bin2hex(random_bytes(6));
$r = $post('smtp_settings.php', $admin, ['save_smtp' => 1, 'smtp_host' => 'mail.example.com', 'smtp_port' => '587', 'smtp_password' => $pw]);
T::ok(str_contains($r['body'], 'CSRF verification failed') && $setting('smtp_host') !== 'mail.example.com', 'saving without the CSRF token is refused');
$r = $post('smtp_settings.php', $admin, ['csrf' => $csrf, 'save_smtp' => 1, 'smtp_host' => 'mail.example.com', 'smtp_port' => '70000']);
T::ok(str_contains($r['body'], 'Invalid SMTP port.'), 'an out-of-range port is refused');
$r = $post('smtp_settings.php', $admin, ['csrf' => $csrf, 'save_smtp' => 1, 'smtp_host' => 'mail.example.com', 'smtp_port' => '587', 'smtp_from_email' => 'not-an-address']);
T::ok(str_contains($r['body'], 'Invalid from email address.'), 'an invalid sender address is refused');
$r = $post('smtp_settings.php', $admin, ['csrf' => $csrf, 'save_smtp' => 1, 'smtp_host' => 'mail.example.com', 'smtp_port' => '587',
    'smtp_username' => 'covpg', 'smtp_password' => $pw, 'smtp_encryption' => 'tls', 'smtp_from_email' => 'alerts@example.com']);
T::ok(str_contains($r['body'], 'SMTP settings saved successfully!'), 'valid settings are saved');
T::eq('mail.example.com', $setting('smtp_host'), 'the host is stored');
T::ok($setting('smtp_password') !== $pw && get_secret_setting('smtp_password') === $pw, 'the password is stored encrypted and decrypts to what was entered');
T::ok(!str_contains($r['body'], $pw) && !str_contains($get('smtp_settings.php', $admin)['body'], $pw), 'the password is not in the page after saving or on a later visit');
$post('smtp_settings.php', $admin, ['csrf' => $csrf, 'save_smtp' => 1, 'smtp_host' => 'smtp2.example.com', 'smtp_port' => '465', 'smtp_password' => '']);
T::ok($setting('smtp_host') === 'smtp2.example.com' && get_secret_setting('smtp_password') === $pw, 'a blank password field keeps the stored password');
$r = $post('smtp_settings.php', $tech, ['csrf' => $csrf, 'save_smtp' => 1, 'smtp_host' => 'tech.example.com', 'smtp_port' => '25']);
T::eq('smtp2.example.com', $setting('smtp_host'), 'a technician cannot change the mail server');

// ---------------------------------------------------------------------------------------------------------------
T::group('proxy_settings.php: port range');
$r = $post('proxy_settings.php', $admin, ['csrf' => $csrf, 'save_proxy' => 1, 'proxy_port_start' => '9000', 'proxy_port_end' => '8000']);
T::ok(str_contains($r['body'], 'Invalid port range'), 'an inverted range is refused');
$post('proxy_settings.php', $admin, ['save_proxy' => 1, 'proxy_port_start' => '9100', 'proxy_port_end' => '9199']);
T::ok($setting('proxy_port_start') !== '9100', 'saving without the CSRF token is refused');
$r = $post('proxy_settings.php', $admin, ['csrf' => $csrf, 'save_proxy' => 1, 'proxy_port_start' => '9100', 'proxy_port_end' => '9199']);
T::ok(str_contains($r['body'], 'Proxy settings saved successfully.') && $setting('proxy_port_start') === '9100' && $setting('proxy_port_end') === '9199', 'a valid range is saved');
$post('proxy_settings.php', $tech, ['csrf' => $csrf, 'save_proxy' => 1, 'proxy_port_start' => '2000', 'proxy_port_end' => '3000']);
T::eq('9100', $setting('proxy_port_start'), 'a technician cannot change it');

// ---------------------------------------------------------------------------------------------------------------
T::group('alert_history.php and logs.php: filters and escaping');
$fwA = covpg_firewall('__covpg_fw_hist_a');
$fwB = covpg_firewall('__covpg_fw_hist_b');
foreach ([[$fwA, 'critical', '<script>covpgA</script>'], [$fwB, 'info', '__covpg_subject_b']] as [$fw, $lvl, $msg]) {
    db()->prepare("INSERT INTO alert_history (alert_level, alert_type, firewall_id, subject, message, notification_method)
                   VALUES (?, 'test', ?, 'covpg', ?, 'email')")->execute([$lvl, $fw, $msg]);
    $made['alerts'][] = (int)db()->lastInsertId();
}
$h = $get('alert_history.php', $admin, ['firewall' => $fwA])['body'];
T::ok(str_contains($h, '&lt;script&gt;covpgA&lt;/script&gt;') && !str_contains($h, '<script>covpgA'), 'an alert message is shown escaped');
T::ok(!str_contains($h, '__covpg_subject_b'), 'the firewall filter excludes other firewalls');
$h = $get('alert_history.php', $admin, ['level' => 'info', 'firewall' => $fwB])['body'];
T::ok(str_contains($h, '__covpg_subject_b'), 'the level filter keeps matching alerts');
$h = $get('alert_history.php', $admin, ['level' => 'critical', 'firewall' => $fwB])['body'];
T::ok(!str_contains($h, '__covpg_subject_b'), 'and drops the rest');
// 3.128.0 regression: the level and firewall parameters were echoed raw into the pagination links.
for ($i = 0; $i < 51; $i++) {
    db()->prepare("INSERT INTO alert_history (alert_level, alert_type, firewall_id, subject, message, notification_method)
                   VALUES ('warning', 'test', ?, 'covpg', '__covpg_page', 'email')")->execute([$fwA]);
    $made['alerts'][] = (int)db()->lastInsertId();
}
$h = $get('alert_history.php', $admin, ['firewall' => (string)$fwA, 'level' => 'x"><b id="covpgL">'])['body'];
T::ok(str_contains($h, 'page=2&amp;firewall=' . $fwA . '"') && !str_contains($h, 'covpgL'), 'the pagination links keep the firewall filter and drop an unknown level instead of echoing it');
$h = $get('alert_history.php', $admin, ['firewall' => '1"><b id="covpgF">'])['body'];
T::ok(!str_contains($h, 'covpgF'), 'a firewall parameter that is not a number is not echoed into the page');

foreach ([['ERROR', '<img src=x onerror=covpg>'], ['INFO', '__covpg_info_line']] as [$lvl, $msg]) {
    db()->prepare("INSERT INTO system_logs (level, category, message, firewall_id) VALUES (?, '__covpg_cat', ?, ?)")->execute([$lvl, $msg, $fwA]);
    $made['logs'][] = (int)db()->lastInsertId();
}
$l = $get('logs.php', $admin, ['category' => '__covpg_cat'])['body'];
T::ok(str_contains($l, 'Showing 2 of 2 log entries'), 'the category filter counts only that category');
T::ok(str_contains($l, '&lt;img src=x onerror=covpg&gt;') && !str_contains($l, '<img src=x onerror=covpg>'), 'log messages are escaped');
$l = $get('logs.php', $admin, ['category' => '__covpg_cat', 'level' => 'ERROR'])['body'];
T::ok(str_contains($l, 'Showing 1 of 1 log entries') && !str_contains($l, '__covpg_info_line'), 'the level filter narrows it further');

// ---------------------------------------------------------------------------------------------------------------
T::group('diagnostics.php and settings_tasks.php show the real state');
db()->prepare("INSERT INTO firewall_agents (firewall_id, agent_type, last_checkin, agent_version) VALUES (?, 'primary', DATE_SUB(NOW(), INTERVAL 2 HOUR), '1.9.3')")->execute([$fwA]);
$d = $get('diagnostics.php', $admin)['body'];
$pos = strpos($d, '__covpg_fw_hist_a');
T::ok($pos !== false && str_contains(substr($d, $pos, 800), 'Offline'), 'a firewall last seen two hours ago is listed as offline');

db()->prepare("INSERT INTO scheduled_tasks (task_name, description, schedule, expected_interval_minutes, last_run, last_status)
               VALUES ('__covpg_job_stale', 'cov', '* * * * *', 5, DATE_SUB(NOW(), INTERVAL 3 HOUR), 'running')")->execute();
$made['tasks'][] = (int)db()->lastInsertId();
db()->prepare("INSERT INTO scheduled_tasks (task_name, description, schedule, expected_interval_minutes, last_run, last_status)
               VALUES ('__covpg_job_failed', 'cov', '* * * * *', 60, NOW(), 'failed')")->execute();
$made['tasks'][] = (int)db()->lastInsertId();
$t = $get('settings_tasks.php', $admin)['body'];
$seg = fn(string $name) => ($p = strpos($t, $name)) === false ? '' : substr($t, $p, (int)strpos($t, '</tr>', $p) - $p);
T::ok(str_contains($seg('__covpg_job_stale'), 'Overdue'), 'a job stuck "running" past two intervals is shown as overdue, not running');
T::ok(str_contains($seg('__covpg_job_failed'), 'Failed'), 'a job whose last run failed is shown as failed');

// ---------------------------------------------------------------------------------------------------------------
T::group('generate_pdf.php');
T::eq(400, $get('generate_pdf.php', $ro, ['page' => '../../etc/passwd'])['status'], 'a page outside the allow-list is refused with 400');
T::ok(!str_contains($get('generate_pdf.php', null, ['page' => 'about'])['body'], '<!DOCTYPE html>'), 'an anonymous visitor gets nothing');
foreach (['about' => 'About', 'features' => 'Features', 'documentation' => 'Documentation'] as $p => $title) {
    T::ok(str_contains($get('generate_pdf.php', $ro, ['page' => $p])['body'], 'OPNsense Management Platform - ' . $title), "the {$p} document renders for a read-only user");
}
db()->prepare("INSERT INTO platform_versions (version, release_date, status, description) VALUES (?, CURDATE(), 'released', ?)")
    ->execute(['9"><b id=covpgv>', '<i>covpg description</i>']);
$made['versions'][] = (int)db()->lastInsertId();
$c = $get('generate_pdf.php', $ro, ['page' => 'changelog'])['body'];
T::ok(str_contains($c, '&lt;i&gt;covpg description&lt;/i&gt;'), 'a version description is escaped');
T::ok(!str_contains($c, '<b id=covpgv>') && str_contains($c, 'id="version-9&quot;&gt;&lt;b id=covpgv&gt;"'), 'a version string is escaped inside the id attribute (regression)');

// ---------------------------------------------------------------------------------------------------------------
T::group('Stubbed host commands (fail2ban.php, nginx_logs.php)');
@mkdir($stubDir, 0700, true);
$sudo = <<<'SH'
#!/bin/sh
echo "sudo $*" >> "$COVPG_STUB_LOG"
case "$*" in
  "/usr/local/sbin/opnmgr-fail2ban-wrapper status") printf 'Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, covpg-jail\n' ;;
  "/usr/local/sbin/opnmgr-fail2ban-wrapper status sshd")
      printf 'Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t2\n   `- Banned IP list:\t192.0.2.7 198.51.100.8\n' ;;
  "/usr/local/sbin/opnmgr-fail2ban-wrapper ban "*) echo 1 ;;
  "/usr/local/sbin/opnmgr-fail2ban-wrapper unban "*) echo 0 ;;
  "/usr/local/sbin/opnmgr-service-wrapper fail2ban status") echo active ;;
  "/usr/local/sbin/opnmgr-service-wrapper fail2ban restart") exit 0 ;;
  "/usr/local/sbin/opnmgr-service-wrapper fail2ban reload") echo "reload failed" ; exit 1 ;;
esac
exit 0
SH;
file_put_contents($stubDir . '/sudo', $sudo);
file_put_contents($stubDir . '/tail', "#!/bin/sh\necho \"tail \$*\" >> \"\$COVPG_STUB_LOG\"\necho \"STUB-TAIL \$*\"\n");
chmod($stubDir . '/sudo', 0700);
chmod($stubDir . '/tail', 0700);
$origPath = (string)getenv('PATH');
putenv('PATH=' . $stubDir . ':' . $origPath);
putenv('COVPG_STUB_LOG=' . $stubLog);
$calls = function () use ($stubLog): string { $c = (string)@file_get_contents($stubLog); @unlink($stubLog); return $c; };

$wrapperPresent = is_executable('/usr/local/sbin/opnmgr-fail2ban-wrapper');
$calls();
$f = $get('fail2ban.php', $admin)['body'];
T::ok(!str_contains($f, 'name="service_action" value="stop"'), 'the page offers no Stop button the service wrapper would refuse');
if ($wrapperPresent) {
    T::ok(str_contains($f, 'covpg-jail') && str_contains($f, 'Banned: 2') && str_contains($f, '192.0.2.7, 198.51.100.8'),
        'jails and banned addresses come from the wrapper run through sudo (regression: it ran without sudo)');
    T::ok(str_contains($calls(), 'sudo /usr/local/sbin/opnmgr-fail2ban-wrapper status'), 'the status call goes through sudo');
    $r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'fail2ban_action' => 'ban', 'jail' => 'sshd', 'ip' => '192.0.2.99']);
    T::ok(str_contains($r['body'], 'IP 192.0.2.99 has been banned in jail sshd'), 'a ban reports what the wrapper confirmed');
    T::ok(str_contains($calls(), 'sudo /usr/local/sbin/opnmgr-fail2ban-wrapper ban sshd 192.0.2.99'), 'with the jail and address passed as arguments');
    $r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'fail2ban_action' => 'unban', 'jail' => 'sshd', 'ip' => '192.0.2.99']);
    T::ok(str_contains($r['body'], 'Failed to unban IP'), 'an unban the wrapper did not confirm is reported as a failure');
} else {
    T::ok(str_contains($f, 'Fail2Ban') && !str_contains($calls(), 'opnmgr-fail2ban-wrapper'), 'without the wrapper installed nothing is run');
    $r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'fail2ban_action' => 'ban', 'jail' => 'sshd', 'ip' => '192.0.2.99']);
    T::ok(str_contains($r['body'], 'Fail2Ban wrapper not available') && !str_contains($calls(), ' ban '), 'and a ban is refused, not attempted');
}
$r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'fail2ban_action' => 'ban', 'jail' => 'sshd', 'ip' => '192.0.2.1; id']);
T::ok(!str_contains($calls(), ' ban ') && !str_contains($r['body'], 'has been banned'), 'an address that is not an IP is never passed to the wrapper');
$r = $post('fail2ban.php', $admin, ['fail2ban_action' => 'ban', 'jail' => 'sshd', 'ip' => '192.0.2.50']);
T::ok(str_contains($r['body'], 'Bad CSRF') && !str_contains($calls(), ' ban '), 'a ban without the CSRF token is refused');
$r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'service_action' => 'stop']);
T::ok(str_contains($r['body'], 'cannot be stopped from the web interface') && !str_contains($r['body'], 'executed successfully'),
    'stopping the service is refused rather than falsely reported as done (regression)');
T::ok(!str_contains($calls(), 'fail2ban stop'), 'and nothing is run for it');
$r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'service_action' => 'restart']);
T::ok(str_contains($r['body'], 'Fail2Ban service restart command executed successfully.'), 'a restart the wrapper completed is reported as done');
T::ok(str_contains($calls(), 'sudo /usr/local/sbin/opnmgr-service-wrapper fail2ban restart'), 'and is actually run through the service wrapper');
$r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'service_action' => 'reload']);
T::ok(str_contains($r['body'], 'Failed to reload service: reload failed'), 'a failing service command is reported as a failure with its output');
$r = $post('fail2ban.php', $admin, ['csrf' => $csrf, 'save_fail2ban_settings' => 1, 'ban_time_minutes' => '-5']);
T::ok(str_contains($r['body'], 'Invalid ban time') && !str_contains($r['body'], 'executed successfully'), 'a negative ban time is refused, and saving settings claims no service action');
$post('fail2ban.php', $admin, ['csrf' => $csrf, 'save_fail2ban_settings' => 1, 'ban_time_minutes' => '45']);
T::eq('45', $setting('fail2ban_ban_time'), 'a valid ban time is saved');
$post('fail2ban.php', $tech, ['csrf' => $csrf, 'save_fail2ban_settings' => 1, 'ban_time_minutes' => '5']);
T::eq('45', $setting('fail2ban_ban_time'), 'a technician cannot change it (security.manage)');

$calls();
$n = $get('nginx_logs.php', $admin, ['type' => '../../../etc/passwd', 'lines' => '5;id'])['body'];
$c = $calls();
T::ok(!str_contains($n . $c, '/etc/passwd'), 'an unknown log type never reaches a file outside the allow-list');
T::ok(file_exists('/var/log/nginx/error.log') ? $c === "tail -n 5 /var/log/nginx/error.log\n" : str_contains($n, 'Log file not found: /var/log/nginx/error.log'),
    'it falls back to the nginx error log, with the line count cast to a number');
$n = $get('nginx_logs.php', $tech)['body'];
T::ok(!str_contains($n, 'Nginx logs') && $calls() === '', 'a technician gets no log and runs nothing');
$post('nginx_logs.php', $admin, ['clear' => 1, 'csrf_token' => 'wrong'], ['type' => 'error']);
T::ok(!str_contains($calls(), 'truncate-nginx-log'), 'clearing a log without the CSRF token runs nothing');

putenv('PATH=' . $origPath);

exit(T::summary());
