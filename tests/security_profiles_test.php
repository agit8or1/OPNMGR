<?php
/**
 * Security profiles (3.97.0), against the disposable database and the sanitized OPNsense 26.7 home fixture.
 *
 * Proves: the four shipped profiles and the comparison; publishing needs a deliverable threat feed (Tor and geo data
 * never count); each protection compiles into components that plan on a real configuration; customer-specific values
 * are variables with wan/lan defaults; the management restriction refuses to lock the manager out; assignment with
 * one profile per firewall; overrides (non-mandatory by technicians, mandatory only by administrators); clone,
 * export and import; publishing re-pins assignments; deployment plans; pages and permissions.
 *
 *   DB_NAME=opnsense_fw_test php tests/security_profiles_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/security/feeds.php';
require_once TEST_ROOT . '/inc/security/profiles.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-sp-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_manager_source_ips','policy_max_backup_age_minutes','policy_apply_lab_firewall_ids')")
             ->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$CUST, $TMP, $saved) {
    foreach (db()->query('SELECT id, template_id FROM security_profiles')->fetchAll(PDO::FETCH_ASSOC) as $p) {
        foreach (['policy_deployments', 'policy_template_revisions', 'policy_assignments', 'policy_variable_values', 'policy_exceptions', 'policy_firewall_state'] as $tb) {
            db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$p['template_id']);
        }
        db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$p['template_id']);
    }
    db()->exec('DELETE FROM security_profile_revisions');
    db()->exec('DELETE FROM security_profiles');
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (['backups', 'audit_log', 'policy_deployment_targets', 'firewall_commands'] as $t) { db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})"); }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($CUST as $c) { db()->exec("DELETE FROM user_customer_scopes WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    db()->exec("UPDATE security_feed_providers SET enabled = 0");
    foreach ($saved as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function sp_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function sp_customer(string $name): int {
    global $CUST;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name . bin2hex(random_bytes(2))]);
    return $CUST[] = (int)db()->lastInsertId();
}
function sp_fw(int $customerId, string $xml): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'sp-' . bin2hex(random_bytes(3)), 'ip_address' => '198.51.100.70', 'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online',
             'update_ring' => 'production', 'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true]), 'customer_id' => $customerId,
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
function sp_plan(int $fwId, int $profileId): array {
    $pub = security_profile_published($profileId);
    $c = policy_context(platform_firewall($fwId), (int)$pub['template_revision_id']);
    if (!$c['ok']) { return ['ok' => false, 'errors' => $c['errors'], 'changes' => [], 'blockers' => [], 'xml' => null, 'skipped' => []]; }
    return policy_plan(policy_base_config($fwId)['xml'], $c['ctx']);
}
function sp_profile(string $builtin): int {
    return (int)db()->query("SELECT id FROM security_profiles WHERE builtin = " . db()->quote($builtin))->fetchColumn();
}

$csrf = str_repeat('p', 64);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__sp_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
register_shutdown_function(function () use ($U) { foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); } });
$_SESSION = $U['admin'];
sp_setting('policy_manager_source_ips', '10.50.0.5');
sp_setting('policy_max_backup_age_minutes', '60');
sp_setting('policy_apply_lab_firewall_ids', '');
db()->exec('DELETE FROM security_profile_revisions');
db()->exec('DELETE FROM security_profiles');
security_feed_sync_builtins();
db()->exec('UPDATE security_feed_providers SET enabled = 0');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Shipped profiles and the catalog');
security_profiles_ensure_builtin();
security_profiles_ensure_builtin();
T::eq(4, (int)db()->query('SELECT COUNT(*) FROM security_profiles')->fetchColumn(), 'four shipped profiles, created once');
$stdId = (int)db()->query("SELECT id FROM security_profiles WHERE builtin = 'standard'")->fetchColumn();
db()->exec("UPDATE security_profile_revisions SET settings = '{}' WHERE profile_id = {$stdId}");
security_profiles_ensure_builtin();
T::ok(security_profile_draft($stdId)['settings_decoded']['reputation']['mode'] === 'enforce', 'an unedited shipped draft follows the shipped definition');
security_profile_save_draft($stdId, ['reputation' => ['mode' => 'monitor']]);
security_profiles_ensure_builtin();
T::eq('monitor', security_profile_draft($stdId)['settings_decoded']['reputation']['mode'], 'once someone edits it, it is never overwritten');
security_profile_save_draft($stdId, security_builtin_profiles()['standard']['settings']);
$list = security_profile_list();
T::eq(['Monitor only', 'Standard', 'Enhanced', 'Strict'], array_column($list, 'name'), 'listed in order of strength');
$b = security_builtin_profiles();
T::ok($b['monitor']['settings']['reputation']['mode'] === 'monitor' && !array_filter($b['monitor']['settings'], fn($s) => $s['mode'] === 'enforce'),
    'Monitor only enforces nothing');
T::ok($b['enhanced']['settings']['management_access']['mode'] === 'enforce' && $b['enhanced']['settings']['reputation']['mandatory']
      && $b['enhanced']['settings']['outbound_smtp']['mode'] === 'off', 'Enhanced: management restricted, reputation mandatory, mail not restricted');
T::ok($b['strict']['settings']['force_dns']['mode'] === 'enforce' && $b['strict']['settings']['outbound_smtp']['mode'] === 'enforce', 'Strict adds mail and DNS restrictions');
foreach (security_protection_catalog() as $k => $c) {
    T::ok($c['label'] && $c['explanation'] && $c['impact'] && $c['depends'] && $c['compat'] && in_array($c['risk'], ['high', 'medium', 'low'], true),
        "protection {$k} documents what it does, its impact, dependencies and compatibility");
}
$norm = security_profile_normalize(['reputation' => ['mode' => 'bogus', 'mandatory' => true], 'force_dns' => ['mode' => 'enforce', 'mandatory' => 1]]);
T::ok($norm['reputation']['mode'] === 'off' && !$norm['reputation']['mandatory'] && $norm['force_dns']['mandatory'] && count($norm) === count(security_protection_catalog()),
    'settings are normalised: unknown modes are off, an off protection is never mandatory');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Publishing needs a deliverable threat feed');
$enh = sp_profile('enhanced');
$r = security_profile_publish($enh);
T::ok(!$r['ok'] && str_contains(implode(' ', $r['errors']), 'threat-intelligence feed'), 'without an enabled feed, publishing is refused with what to do');
db()->exec("UPDATE security_feed_providers SET enabled = 1 WHERE slug = 'tor-exit-nodes'");
T::ok(!security_profile_publish($enh)['ok'], 'the Tor exit list does not count as a threat feed');
db()->exec("UPDATE security_feed_providers SET enabled = 1 WHERE slug = 'feodo-recommended'");
$r = security_profile_publish($enh);
T::ok($r['ok'], 'with Feodo Tracker enabled, Enhanced publishes: ' . implode('; ', $r['errors'] ?? []));
$pubE = security_profile_published($enh);
$rev = policy_revision_get((int)$pubE['template_revision_id']);
$types = array_count_values(array_column($rev['content_decoded']['components'], 'type'));
T::ok($rev['status'] === 'published' && ($types['ip_reputation'] ?? 0) === 1 && ($types['management_access'] ?? 0) === 1 && ($types['filter_rule'] ?? 0) === 3,
    'Enhanced compiles to reputation, management access, the RDP/SMB block and the SMB rules: ' . json_encode($types));
$rep = array_values(array_filter($rev['content_decoded']['components'], fn($c) => $c['type'] === 'ip_reputation'))[0];
T::ok($rep['feeds'] === ['feodo-recommended'] && $rep['direction'] === 'both', 'reputation uses the deliverable threat feeds only, both directions');
$vars = array_column($rev['content_decoded']['variables'], 'name');
sort($vars);
T::eq(['lan_interface', 'management_sources', 'wan_interface'], $vars, 'customer-specific values are declared as variables');
T::ok((bool)db()->query("SELECT COUNT(*) FROM policy_variable_values WHERE scope_type = 'global' AND template_id = " . (int)security_profile_get($enh)['template_id'])->fetchColumn(),
    'wan and lan interface defaults are set globally for the profile');
T::eq('security_profile', db()->query('SELECT managed_by FROM policy_templates WHERE id = ' . (int)security_profile_get($enh)['template_id'])->fetchColumn(),
    "the profile's template is marked as managed by the Security Center");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Planning on a real configuration');
$cA = sp_customer('__sp_a');
$fw1 = sp_fw($cA, $home);
$fw2 = sp_fw($cA, $home);
$as = security_profile_assign($enh, 'customer', $cA);
T::ok($as['ok'], 'Enhanced is assigned to the customer');
$p = sp_plan($fw1, $enh);
T::ok(!$p['ok'] && str_contains(implode(' ', $p['errors']), 'management_sources'), 'without management sources the plan says which value is missing');
policy_variable_set('customer', $cA, (int)security_profile_get($enh)['template_id'], 'management_sources', 'list:network', ['192.0.2.0/24']);
$p = sp_plan($fw1, $enh);
T::ok($p['ok'] && str_contains(implode(' ', $p['blockers']), '10.50.0.5'), "management sources that leave the manager out block the plan (the manager would be locked out)");
policy_variable_set('customer', $cA, (int)security_profile_get($enh)['template_id'], 'management_sources', 'list:network', ['10.50.0.0/24', '192.0.2.0/24']);
$p = sp_plan($fw1, $enh);
T::ok($p['ok'] && !array_filter($p['blockers'], fn($b) => !str_starts_with($b, 'Preview only')), 'with the manager among the sources the plan builds: ' . implode('; ', array_merge($p['errors'], $p['blockers'])));
$x = new DOMXPath(policy_dom_load($p['xml']));
foreach (['OPNMGR_SP_REPUTATION', 'OPNMGR_SP_LEGACY_PORTS', 'OPNMGR_SP_MGMT', 'OPNMGR_SP_SMB_PORTS', 'OPNMGR_SP_PRIVATE_NETS'] as $alias) {
    T::eq(1, $x->query("//OPNsense/Firewall/Alias/aliases/alias[name='{$alias}']")->length, "alias {$alias} is created");
}
$rules = [];
foreach ($x->query('//OPNsense/Firewall/Filter/rules/rule') as $n) {
    $d = $x->query('description', $n)->item(0)?->textContent ?? '';
    if (str_contains($d, 'Security profile')) { $rules[] = [$x->query('action', $n)->item(0)->textContent, $x->query('interface', $n)->item(0)->textContent, $d]; }
}
$hasRule = fn(string $action, string $iface, string $text) => (bool)array_filter($rules, fn($r) => $r[0] === $action && $r[1] === $iface && str_contains($r[2], $text));
T::ok($hasRule('block', 'wan', 'block RDP, SMB') && $hasRule('pass', 'lan', 'SMB inside private') && $hasRule('block', 'lan', 'block SMB to the internet'),
    'the RDP/SMB block sits on wan, the SMB pass-then-block pair on lan');
T::eq(0, policy_plan($p['xml'], policy_context(platform_firewall($fw1), (int)$pubE['template_revision_id'])['ctx'])['change_count'], 'the plan converges');
policy_variable_set('firewall', $fw2, (int)security_profile_get($enh)['template_id'], 'lan_interface', 'interface', 'opt1');
$p2 = sp_plan($fw2, $enh);
T::ok($p2['ok'] && str_contains((string)$p2['xml'], '<interface>opt1</interface>'), 'a firewall value overrides the customer and global ones (lan is opt1 there)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Overrides and mandatory protections');
$_SESSION = $U['technician'];
$o = security_profile_override($enh, $fw1, 'reputation', 'Customer hosts a mail relay listed by mistake', 'tech');
T::ok(!$o['ok'] && str_contains($o['error'], 'mandatory'), 'a technician cannot override a mandatory protection');
$o = security_profile_override($enh, $fw1, 'outbound_smb', 'Backup to an SMB share at the hosting provider', 'tech');
T::ok($o['ok'], 'a technician can override a protection that is not mandatory');
$_SESSION = $U['admin'];
$o = security_profile_override($enh, $fw1, 'reputation', 'Temporary, pending feed correction', 'admin', date('Y-m-d H:i:s', time() + 86400));
T::ok($o['ok'], 'an administrator can override a mandatory protection, with an expiry');
T::ok(!security_profile_override($enh, $fw1, 'force_dns', 'x is a reason', 'admin')['ok'], 'a protection that is off in the profile cannot be overridden');
$ov = security_profile_overrides($enh);
T::ok(isset($ov[$fw1]['outbound_smb'], $ov[$fw1]['reputation']) && !isset($ov[$fw2]), 'overrides are listed per firewall and protection');
$p = sp_plan($fw1, $enh);
$skipped = array_column($p['skipped'], 'key');
T::ok(in_array('sp_smb_block', $skipped, true) && in_array('sp_reputation', $skipped, true) && !str_contains((string)$p['xml'], 'block SMB to the internet'),
    'the overridden protections are left out of that firewall\'s plan');

// ---------------------------------------------------------------------------------------------------------------------
T::group('One profile per firewall');
$strict = sp_profile('strict');
T::ok(security_profile_publish($strict)['ok'], 'Strict publishes');
$a2 = security_profile_assign($strict, 'firewall', $fw2);
T::ok($a2['ok'], 'Strict is assigned to one firewall of the customer');
$eff = security_profile_for_firewall(platform_firewall($fw2));
T::ok($eff && (int)$eff['id'] === $strict, 'that firewall now uses Strict');
T::ok(isset(policy_active_exceptions($fw2, (int)security_profile_get($enh)['template_id'])['*']), "and the customer's Enhanced is excepted there, with the reason recorded");
T::eq($enh, (int)security_profile_for_firewall(platform_firewall($fw1))['id'], 'the other firewall keeps Enhanced');
$ps = sp_plan($fw2, $strict);
T::ok(!$ps['ok'] && str_contains(implode(' ', $ps['errors']), 'authorized_smtp_servers'), 'Strict needs the authorized mail servers before it can plan');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Versions, clone, export and import');
security_profile_save_draft($enh, array_replace_recursive(security_profile_published($enh)['settings_decoded'], ['force_dns' => ['mode' => 'enforce']]), 'add DNS');
$before = (int)db()->query("SELECT revision_id FROM policy_assignments WHERE scope_type = 'customer' AND scope_id = {$cA} AND is_active = 1")->fetchColumn();
T::ok(security_profile_publish($enh)['ok'], 'a second revision publishes');
$after = (int)db()->query("SELECT revision_id FROM policy_assignments WHERE scope_type = 'customer' AND scope_id = {$cA} AND is_active = 1")->fetchColumn();
T::ok($after !== $before && $after === (int)security_profile_published($enh)['template_revision_id'], 'publishing moves existing assignments to the new revision');
T::eq(2, count(security_profile_revisions($enh)), 'both revisions are kept (history)');
$cl = security_profile_clone($enh, 'Enhanced for clinics');
T::ok($cl['ok'] && security_profile_draft($cl['id'])['settings_decoded']['force_dns']['mode'] === 'enforce', 'a clone starts from the source profile');
$ex = security_profile_export($enh);
T::ok($ex['format'] === 'opnmgr-security-profile/1' && isset($ex['settings']['reputation']) && !str_contains(json_encode($ex), 'feodo'), 'export carries settings, not feeds or secrets');
$im = security_profile_import(json_encode($ex), 'Imported Enhanced');
T::ok($im['ok'] && security_profile_draft($im['id'])['settings_decoded'] == security_profile_normalize($ex['settings']), 'import recreates the settings as a draft');
T::ok(!security_profile_import('{"format":"other"}')['ok'] && !security_profile_import(json_encode(['settings' => ['bogus' => []]] + $ex))['ok'],
    'foreign formats and unknown protections are refused');
T::ok(!security_profile_create('Enhanced', '', [])['ok'], 'profile names are unique');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Deployment wizard');
$d = security_profile_deploy($enh, [$fw1]);
T::ok($d['ok'] && $d['id'] > 0, 'a deployment of the profile is planned for the chosen firewalls');
$t = db()->query('SELECT * FROM policy_deployment_targets WHERE deployment_id = ' . (int)$d['id'])->fetch(PDO::FETCH_ASSOC);
T::ok(str_contains((string)$t['blockers'], 'Preview only') && (int)$t['change_count'] > 0, 'it shows the changes and is preview-only outside lab firewalls');
$mon = sp_profile('monitor');
security_profile_publish($mon);
$mp = (new ReflectionFunction('security_profile_compile'))->invoke(security_profile_published($mon)['settings_decoded']);
T::ok(count($mp['content']['components']) === 1 && $mp['content']['components'][0]['mode'] === 'monitor', 'Monitor only compiles to the reputation list in monitor mode, nothing that blocks');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');

$l = call_endpoint('security_profiles.php', ['method' => 'GET', 'session' => $U['readonly']]);
T::ok($l['status'] === 200 && str_contains($l['body'], 'Enhanced') && str_contains($l['body'], 'Recommended') && str_contains($l['body'], 'Block SMB to the internet'),
    'the profiles page shows the comparison table to every role');
$pg = call_endpoint('security_profile.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $enh]]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'management_sources') && str_contains($pg['body'], 'Overrides'), 'the profile page shows values and overrides');
$before = count(security_profile_revisions($enh));
call_endpoint('security_profile.php', ['method' => 'POST', 'session' => $U['readonly'], 'get' => ['id' => $enh], 'post' => ['csrf' => $csrf, 'action' => 'publish']]);
call_endpoint('security_profile.php', ['method' => 'POST', 'session' => $U['readonly'], 'get' => ['id' => $enh], 'post' => ['csrf' => $csrf, 'action' => 'save_draft', 'p' => []]]);
T::eq($before, count(security_profile_revisions($enh)), 'a read-only user cannot change a profile');
call_endpoint('security_profile.php', ['method' => 'POST', 'session' => $U['admin'], 'get' => ['id' => $enh],
    'post' => ['csrf' => $csrf, 'action' => 'save_draft', 'p' => ['reputation' => ['mode' => 'enforce', 'mandatory' => '1', 'options' => ['direction' => 'inbound']]]]]);
T::ok(security_profile_draft($enh)['settings_decoded']['reputation']['options']['direction'] === 'inbound', 'an administrator saves a draft from the page');
$exp = call_endpoint('security_profile.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $enh, 'export' => '1']]);
T::ok(str_contains($exp['body'], '"format": "opnmgr-security-profile/1"'), 'the page exports the profile as JSON');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The firewall page shows its security profile (3.132.0)');
$fp = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fw1]]);
$card = substr($fp['body'], (int)strpos($fp['body'], 'id="security-profile"'), 8000);
T::ok($fp['status'] === 200 && str_contains($card, '/security_profile.php?id=' . $enh . '"') && str_contains($card, 'Enhanced'),
      'the overview names the profile that applies, with a link to it (' . substr(strip_tags($card), 0, 160) . ')');
T::ok(str_contains($card, 'Compliance') && str_contains($card, 'Applied') && str_contains($card, '/policy_compliance.php'), 'with its compliance, what was applied, and a link to Policy compliance');
T::ok(str_contains($card, '/policy_deploy.php?id=') && str_contains($card, 'Open the deployment'), 'an open deployment of the profile is linked');
T::ok(str_contains($fp['body'], 'aria-label="Summary"') && str_contains($fp['body'], 'Security profile</div>'), 'the summary strip has a security profile tile');
T::ok(strpos($fp['body'], 'id="security-profile"') > strpos($fp['body'], 'id="security" role="tabpanel"'), 'the profile card is on the Security tab (3.133.0)');
T::ok(str_contains($card, 'action="/security_profiles.php"') && str_contains($card, 'name="firewall_ids[]" value="' . $fw1 . '"') && str_contains($card, 'View plan'),
      'the card shows the plan of a profile for this firewall (View plan)');
T::ok((bool)preg_match('/planned change/', $card) || !str_contains($card, 'Deployment #'), 'an open deployment summarises its planned changes');
$fwP = sp_fw($cA, $home);
$depBefore = (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$pl = call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => $csrf, 'action' => 'deploy', 'profile_id' => $enh, 'firewall_ids' => [$fwP]]]);
T::eq($depBefore, (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn(), 'a read-only user cannot plan from the firewall page');
$pl = call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'deploy', 'profile_id' => $enh, 'firewall_ids' => [$fwP]]]);
T::ok($pl['status'] === 302 && (int)db()->query("SELECT COUNT(*) FROM policy_deployment_targets WHERE firewall_id = {$fwP}")->fetchColumn() === 1,
      'planning from the firewall page plans a deployment for that firewall and redirects to it (' . $pl['status'] . ')');
T::ok((int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE scope_type = 'firewall' AND scope_id = {$fwP} AND is_active = 1")->fetchColumn() >= 1, 'the profile is assigned to that firewall');

T::group('Dashboard inventory lists the profile beside each firewall (3.133.0)');
require_once TEST_ROOT . '/inc/dashboard/data.php';
// A firewall with no customer: no assignment can reach it.
db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, status) VALUES (?, ?, ?, "online")')
    ->execute(['__sp_noprof_' . bin2hex(random_bytes(3)) . '.example', 'hw-sp-noprof-' . bin2hex(random_bytes(4)), '198.51.100.77']);
$fwNone = (int)db()->lastInsertId();
$_SESSION = $U['admin'];
if (function_exists('scope_reset_cache')) { scope_reset_cache(); }
$inv = dashboard_provider_inventory(new DashCtx([], $U['admin']['user_id']), ['page_size' => 100], ['q' => ''], []);
$byId = [];
foreach ($inv['rows'] as $row) { $byId[(int)$row['id']] = $row; }
$pr = $byId[$fw1]['profile'] ?? null;
T::ok(is_array($pr) && $pr['id'] === $enh && $pr['name'] === 'Enhanced' && in_array($pr['tone'], ['success', 'info', 'warning', 'danger', 'neutral'], true) && $pr['label'] !== '',
      'a firewall with a profile: its name, link target and compliance (' . json_encode($pr) . ')');
T::ok(array_key_exists($fwNone, $byId) && $byId[$fwNone]['profile'] === null, 'a firewall without a profile has none');
db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fwNone]);
$_SESSION = [];
$js = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js');
T::ok(str_contains($js, "var COLS_DEFAULT = ['status', 'firewall', 'profile',") && str_contains($js, "profile: { label: 'Security profile'"),
      'the widget shows the profile column next to the firewall by default');

T::group('Remove a profile from one firewall (3.134.0)');
// Inherited from the customer: fw1 gets Enhanced through customer A.
$fp = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fw1]]);
T::ok(str_contains($fp['body'], 'value="remove_firewall"') && str_contains($fp['body'], 'Remove from this firewall') && str_contains($fp['body'], 'Excepts this firewall from the customer'),
      'the Security tab offers to remove an inherited profile, saying the rest of the customer keeps it');
$sibling = sp_fw($cA, $home);
$depsBefore = (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => $csrf, 'action' => 'remove_firewall', 'profile_id' => $enh, 'firewall_id' => $fw1]]);
T::ok(security_profiles_for_firewalls([['id' => $fw1, 'customer_id' => $cA, 'site_id' => null]])[$fw1] !== null
      && (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn() === $depsBefore, 'a read-only user cannot remove a profile');
$rm = call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'remove_firewall', 'profile_id' => $enh, 'firewall_id' => $fw1]]);
T::eq(302, $rm['status'], 'removing redirects (to the removal plan, or back to the firewall when nothing was there)');
$after = security_profiles_for_firewalls([['id' => $fw1, 'customer_id' => $cA, 'site_id' => null], ['id' => $sibling, 'customer_id' => $cA, 'site_id' => null]]);
T::ok($after[$fw1] === null, 'the profile no longer applies to that firewall');
T::ok(($after[$sibling]['id'] ?? 0) === $enh, 'the other firewalls of the customer keep it');
$encT = (int)security_profile_get($enh)['template_id'];
T::ok((int)db()->query("SELECT COUNT(*) FROM policy_exceptions WHERE firewall_id = {$fw1} AND template_id = {$encT} AND object_key = '*' AND revoked_at IS NULL")->fetchColumn() === 1,
      'an inherited profile is excepted on that firewall, with a recorded reason');
$rd = db()->query("SELECT d.mode, t.firewall_id FROM policy_deployments d JOIN policy_deployment_targets t ON t.deployment_id = d.id ORDER BY d.id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok(($rd['mode'] ?? '') === 'remove' && (int)$rd['firewall_id'] === $fw1, 'a removal deployment is planned for that firewall');
// Assigned to the firewall itself: the assignment goes.
$cR = sp_customer('__sp_r');
$fwA = sp_fw($cR, $home);
security_profile_assign($enh, 'firewall', $fwA);
T::ok((int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE template_id = {$encT} AND scope_type = 'firewall' AND scope_id = {$fwA} AND is_active = 1")->fetchColumn() === 1, 'precondition: assigned to the firewall');
$r = security_profile_remove_from_firewall($enh, $fwA, 'tester');
T::ok($r['ok'] && (int)db()->query("SELECT COUNT(*) FROM policy_assignments WHERE template_id = {$encT} AND scope_type = 'firewall' AND scope_id = {$fwA} AND is_active = 1")->fetchColumn() === 0
      && (int)db()->query("SELECT COUNT(*) FROM policy_exceptions WHERE firewall_id = {$fwA} AND template_id = {$encT}")->fetchColumn() === 0,
      'a firewall assignment is removed (no exception needed)');
T::ok((bool)db()->query("SELECT 1 FROM audit_log WHERE action = 'security.profile.remove_firewall' AND firewall_id = {$fwA}")->fetchColumn(), 'and audited');

T::group('Unpublished draft changes are visible (3.131.1)');
// A saved draft of a published profile changed nothing on the profiles page, which shows the published revision:
// "it's not showing my changes after I save".
$pc = security_profile_pending_changes($enh);
T::ok($pc !== null && isset($pc['changed']['reputation'], $pc['changed']['force_dns']) && $pc['published_revision'] === 2 && $pc['draft_revision'] === 3
      && $pc['changed']['force_dns']['to']['mode'] === 'off', 'the draft (saved above with only IP reputation set) differs from published revision 2, change by change');
$pg = call_endpoint('security_profile.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $enh]]);
T::ok(str_contains($pg['body'], 'Draft revision 3 has changes that are not published') && str_contains($pg['body'], 'IP reputation blocking (On, in and out, mandatory → On, inbound, mandatory)')
      && str_contains($pg['body'], 'use revision 2 until you') && str_contains($pg['body'], 'id="publish"'), 'the profile page names the unpublished change and links to Publish');
$l = call_endpoint('security_profiles.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(substr_count($l['body'], '>Unpublished changes</a>') === 1 && str_contains($l['body'], 'draft: On, inbound, mandatory'),
      'the profiles page marks the profile and shows the draft value beside the published one');
$sv = call_endpoint('security_profile.php', ['method' => 'POST', 'session' => $U['admin'], 'get' => ['id' => $enh],
    'post' => ['csrf' => $csrf, 'action' => 'save_draft', 'p' => security_profile_draft($enh)['settings_decoded']]]);
T::ok(str_contains($sv['body'], 'It is not in use yet'), 'saving a draft says it is not in use until published');
security_profile_save_draft($enh, security_profile_published($enh)['settings_decoded']);
T::eq(null, security_profile_pending_changes($enh), 'a draft identical to the published revision is not reported');
security_profile_save_draft($enh, array_replace_recursive(security_profile_published($enh)['settings_decoded'], ['upnp_off' => ['mode' => 'off']]));
T::ok(security_profile_publish($enh)['ok'] && security_profile_pending_changes($enh) === null, 'after publishing there is nothing pending');
$l = call_endpoint('security_profiles.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(!str_contains($l['body'], '>Unpublished changes</a>'), 'and the marker is gone');
T::eq(null, security_profile_pending_changes($cl['id']), 'a profile never published has no "pending" (the list shows its draft)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Simplified Security Center (3.101.3)');
require_once TEST_ROOT . '/inc/navigation_model.php';
$secItems = array_values(array_filter(opnmgr_nav_model(), fn($g) => $g['id'] === 'security'))[0]['items'];
T::eq(['Security overview', 'Security profiles', 'Emergency blocking', 'More security tools'], array_column($secItems, 'label'), 'the Security Center menu has four entries');
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__sp_simple_' . bin2hex(random_bytes(3))]);
$cS = (int)db()->lastInsertId();
$fwS = sp_fw($cS, $home);
$ov = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok($ov['status'] === 200 && str_contains($ov['body'], 'Protected by a profile') && str_contains($ov['body'], "/security_profiles.php?firewall={$fwS}#deploy"),
    'a firewall without a profile has a Protect action beside it');
db()->prepare("INSERT INTO exposure_assessments (firewall_id, score, band, confidence, coverage_pct, findings, computed_at) VALUES (?, 82, 'Critical', 'high', 100, ?, NOW())")
    ->execute([$fwS, json_encode(['findings' => [['key' => 'upnp', 'title' => 'UPnP is enabled', 'points' => 10]], 'unknown' => []])]);
$ov2 = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok((bool)preg_match('/At high or critical risk<\/div>\s*<div class="kpi-value">[1-9]/', $ov2['body']) && str_contains($ov2['body'], 'tone-danger">Critical') && str_contains($ov2['body'], 'UPnP is enabled'),
    'a critical firewall is counted, coloured, and its top issue shown');
db()->prepare('DELETE FROM exposure_assessments WHERE firewall_id = ?')->execute([$fwS]);
$ovr = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['readonly']]);
T::ok($ovr['status'] === 200 && !str_contains($ovr['body'], 'Protect firewalls') && !str_contains($ovr['body'], '#deploy">Protect'), 'read-only users see status without Protect actions');
$pp = call_endpoint('security_profiles.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall' => $fwS]]);
T::ok(str_contains($pp['body'], 'id="deploy"') && (bool)preg_match('/<option value="' . $fwS . '" selected>/', $pp['body']), 'Protect opens the deploy form with that firewall chosen');
security_profile_draft($enh, true);
$revBefore = (int)db()->query("SELECT COUNT(*) FROM security_profile_revisions WHERE profile_id = {$enh} AND status = 'published'")->fetchColumn();
call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => $csrf, 'action' => 'publish_recommended']]);
T::eq($revBefore, (int)db()->query("SELECT COUNT(*) FROM security_profile_revisions WHERE profile_id = {$enh} AND status = 'published'")->fetchColumn(), 'read-only users cannot publish');
$pr = call_endpoint('security_profiles.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'publish_recommended']]);
T::ok(str_contains($pr['body'], 'Enhanced is published'), 'one click publishes the recommended profile so it can be deployed');
$tl = call_endpoint('security_tools.php', ['method' => 'GET', 'session' => $U['readonly']]);
T::ok($tl['status'] === 200 && str_contains($tl['body'], '/security_reputation.php') && str_contains($tl['body'], '/security_geo.php') && str_contains($tl['body'], '/security_lookup.php'),
    'More security tools leads to every specialist page');
// ---------------------------------------------------------------------------------------------------------------------
T::group('Removing an assignment clears its compliance row (3.132.0)');
// Assignments removed on 2026-12-18 left "pending" rows on Policy compliance for good.
$fwR = sp_fw($cA, $home);
$mon = sp_profile('monitor');
$monT = (int)security_profile_get($mon)['template_id'];
T::ok(security_profile_assign($mon, 'firewall', $fwR)['ok'], 'precondition: Monitor only is assigned to a firewall');
policy_evaluate_compliance($fwR);
$stRow = fn() => db()->query("SELECT last_applied_revision_id FROM policy_firewall_state WHERE firewall_id = {$fwR} AND template_id = {$monT}")->fetch(PDO::FETCH_ASSOC);
T::ok($stRow() !== false, 'evaluating stores its compliance');
$aid = (int)db()->query("SELECT id FROM policy_assignments WHERE template_id = {$monT} AND scope_type = 'firewall' AND scope_id = {$fwR} AND is_active = 1")->fetchColumn();
T::ok(policy_assignment_remove($aid)['ok'], 'the assignment is removed');
policy_evaluate_compliance($fwR);
T::eq(false, $stRow(), 'never applied: the next evaluation drops the row');
// An applied profile keeps its row while its objects are on the firewall (Standard: it puts aliases and rules there).
$stdP = sp_profile('standard');
security_profile_publish($stdP);
$stdT = (int)security_profile_get($stdP)['template_id'];
$stdRow = fn() => db()->query("SELECT last_applied_revision_id FROM policy_firewall_state WHERE firewall_id = {$fwR} AND template_id = {$stdT}")->fetch(PDO::FETCH_ASSOC);
T::ok(security_profile_assign($stdP, 'firewall', $fwR)['ok'], 'Standard assigned');
$applied = (string)sp_plan($fwR, $stdP)['xml'];
$addBackup = function (string $xml, string $tag) use ($fwR, $TMP) {
    $path = "{$TMP}/fw{$fwR}-{$tag}.xml";
    file_put_contents($path, $xml);
    $later = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$fwR}")->fetchColumn();   // newest wins
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$fwR, basename($path), $tag, strlen($xml), $path, hash('sha256', $xml), $later, $later]);
};
$addBackup($applied, 'applied');
T::ok(str_contains($applied, "[opnmgr:tpl={$stdT}:"), 'precondition: the firewall carries Standard\'s objects');
policy_evaluate_compliance($fwR);
db()->prepare('UPDATE policy_firewall_state SET last_applied_revision_id = desired_revision_id WHERE firewall_id = ? AND template_id = ?')->execute([$fwR, $stdT]);
$aid = (int)db()->query("SELECT id FROM policy_assignments WHERE template_id = {$stdT} AND scope_type = 'firewall' AND scope_id = {$fwR} AND is_active = 1")->fetchColumn();
policy_assignment_remove($aid);
policy_evaluate_compliance($fwR);
T::ok($stdRow() !== false, 'applied before: the row stays while its objects are still on the firewall');
// 3.148.6: once another plan removed or took them over, the row goes (the lab VM kept "Standard: compliant" after
// Medium replaced it).
$addBackup($home, 'cleared');
policy_evaluate_compliance($fwR);
T::eq(false, $stdRow(), 'and goes once no object on the firewall carries its marker');
// Other templates are not touched: a one-off rule edit changes existing objects without a marker, and its applied row is
// what the firewall overview lists.
db()->prepare("INSERT INTO policy_templates (name, created_by) VALUES (?, 'test')")->execute(['__sp_rule_edits_' . bin2hex(random_bytes(3))]);
$editT = (int)db()->lastInsertId();
db()->prepare("INSERT INTO policy_firewall_state (firewall_id, template_id, last_applied_revision_id, compliance) VALUES (?, ?, 1, 'compliant')")->execute([$fwR, $editT]);
policy_evaluate_compliance($fwR);
T::ok((bool)db()->query("SELECT 1 FROM policy_firewall_state WHERE firewall_id = {$fwR} AND template_id = {$editT}")->fetchColumn(),
      'an applied template that is not a security profile keeps its row');
db()->prepare('DELETE FROM policy_firewall_state WHERE template_id = ?')->execute([$editT]);
db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$editT]);
db()->prepare('DELETE FROM policy_firewall_state WHERE firewall_id = ?')->execute([$fwR]);

db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$cS]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Push from anywhere the firewall and its profile are shown (3.144.0)');
$_SESSION = $U['admin'];
if (function_exists('scope_reset_cache')) { scope_reset_cache(); }
$cP = sp_customer('__sp_push_');
$fwP = sp_fw($cP, $home);
db()->prepare("UPDATE firewalls SET agent_version = '1.9.9' WHERE id = ?")->execute([$fwP]);
T::ok(!security_profile_push_firewall($fwP)['ok'] && str_contains(security_profile_push_firewall($fwP)['error'], 'No security profile'), 'no profile: nothing to push, and it says so');
T::ok(security_profile_assign($enh, 'firewall', $fwP)['ok'], 'Enhanced assigned to the firewall');
T::eq('', security_profile_push_cell_html($fwP, true, 'compliant', null, '/security_center.php'), 'a firewall that matches its profile has no Push button');
T::ok(str_contains(security_profile_push_cell_html($fwP, true, null, null, '/security_center.php'), 'value="push_firewall"'), 'one that was never pushed has one');
T::ok(str_contains(security_profile_push_cell_html($fwP, true, 'drifted', null, '/security_center.php'), 'data-confirm='), 'so does a drifted one, with a confirmation');
$bl = security_profile_push_firewall($fwP);
T::ok(!$bl['ok'] && str_contains($bl['error'], 'Not pushed:') && $bl['deployment_id'] > 0, 'a firewall not allowed changes (preview only): not pushed, the reason returned (' . $bl['error'] . ')');
sp_setting('policy_apply_lab_firewall_ids', (string)$fwP);
policy_variable_set('firewall', $fwP, (int)security_profile_get($enh)['template_id'], 'management_sources', 'list:network', ['10.50.0.0/24']);
$ok = security_profile_push_firewall($fwP);
T::ok($ok['ok'] && ($ok['pushed'] ?? false) === true && $ok['deployment_id'] === $bl['deployment_id'], 'allowed, with a fresh backup: pushed at once, reusing the plan (' . ($ok['error'] ?? '') . ')');
$st = security_profile_push_states([$fwP], [$fwP => [(int)security_profile_get($enh)['template_id']]]);
T::eq('pushing', $st[$fwP]['state'] ?? null, 'its state is pushing');
T::eq([], security_profile_push_states([$fwP], [$fwP => [999999]]), 'a push of another template does not show on this one');
T::ok(str_contains(security_profile_push_cell_html($fwP, true, 'pending', $st[$fwP], '/security_center.php'), 'status-pulse'), 'while pushing, the button is a pulsing Pushing badge');
$again = security_profile_push_firewall($fwP);
T::ok($again['ok'] && str_contains($again['msg'] ?? '', 'Already being pushed'), 'pressing Push again does not push twice');
$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok($sc['status'] === 200 && (bool)preg_match('~href="/policy_deploy\.php\?id=' . $ok['deployment_id'] . '"[^>]*>Pushing</a>~', $sc['body']),
      'Security Center shows the in-progress link for this deployment');
T::ok(str_contains($sc['body'], 'src="/assets/js/refresh.js?')
      && str_contains($sc['body'], 'opnmgrAutoReload(20000,')
      && !str_contains($sc['body'], 'location.reload('),
      'Security Center schedules the pausable 20-second refresh without a direct reload');
$_SESSION = $U['admin'];
$inv = dashboard_provider_inventory(new DashCtx([], $U['admin']['user_id']), ['page_size' => 100], ['q' => ''], []);
$row = array_values(array_filter($inv['rows'], fn($r) => (int)$r['id'] === $fwP))[0] ?? null;
T::ok(($row['profile']['pushing'] ?? null) === true, 'the dashboard knows it is being pushed');
$pushApi = fn(array $sess, string $tok) => call_endpoint('api/profile_push.php', ['method' => 'POST', 'session' => $sess, 'headers' => ['Content-Type' => 'application/json'],
                                                                         'body' => json_encode(['firewall_id' => $fwP, 'csrf' => $tok])]);
$api = $pushApi($U['readonly'], $csrf);
T::ok(!str_contains($api['body'], '"success":true'), 'read-only users cannot push from the dashboard (' . $api['status'] . ')');
$api = $pushApi($U['admin'], 'wrong');
T::eq(403, $api['status'], 'the dashboard push needs the CSRF token');
$api = $pushApi($U['admin'], $csrf);
$aj = json_decode($api['body'], true) ?: [];
T::ok(($aj['success'] ?? false) === true && (int)($aj['deployment_id'] ?? 0) === $ok['deployment_id'], 'an administrator pushes from the dashboard (' . substr($api['body'], 0, 160) . ')');
$js = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js');
T::ok(str_contains($js, "D.core.api('/api/profile_push.php'") && str_contains($js, 'r.profile.can_push'), 'the dashboard profile cell has the Push button');
$pc = (string)file_get_contents(TEST_ROOT . '/policy_compliance.php');
T::ok(str_contains($pc, 'value="push_firewall_revision"'), 'Policy compliance has Push for pending and drifted rows');
$wz = call_endpoint('security_profiles.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(str_contains($wz['body'], 'name="then" value="push"') && str_contains($wz['body'], 'View plan first'), 'the Security profiles wizard offers Push and View plan first');
sp_setting('policy_apply_lab_firewall_ids', '');
db()->exec("DELETE t FROM policy_deployment_targets t WHERE t.firewall_id = {$fwP}");
db()->prepare('DELETE FROM policy_assignments WHERE scope_type = "firewall" AND scope_id = ?')->execute([$fwP]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('pfSense: which shipped profiles can be pushed (3.146.0)');
// The emergency table now works on pfSense, so Standard plans there; Enhanced and stronger still need UPnP-off and DNS
// filtering, which pfSense does not have built in.
$_SESSION = $U['admin'];
$pfx = file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml");
$cPf = sp_customer('__sp_pf_');
$fwPf = sp_fw($cPf, $pfx);
db()->prepare("UPDATE firewalls SET platform_family = 'pfsense', platform_edition = 'community', platform_os_version = '2.9.2-RELEASE',
                                 platform_probe = ?, agent_flavor = 'pfsense-agent', agent_version = '1.0.7' WHERE id = ?")
    ->execute([json_encode(['pfsense_config_restore' => true]), $fwPf]);
$std = sp_profile('standard');
security_profile_publish($std);
policy_variable_set('firewall', $fwPf, (int)security_profile_get($enh)['template_id'], 'management_sources', 'list:network', ['10.50.0.0/24']);
$ps = sp_plan($fwPf, $std);
T::ok(empty($ps['unsupported']) && !array_filter($ps['blockers'] ?? [], fn($b) => !str_starts_with($b, 'Preview only')) && !$ps['errors'],
      'Standard plans on pfSense with nothing unsupported: ' . json_encode(array_merge($ps['errors'], $ps['blockers'] ?? [], array_column($ps['unsupported'] ?? [], 'key'))));
T::ok(str_contains((string)$ps['xml'], '<name>OPNMGR_EMERGENCY</name>'), 'and it includes the emergency table');
$pe = sp_plan($fwPf, $enh);
// 3.148.3: a profile is pushed as far as the platform allows. DNS filtering (OPNsense Unbound only) is skipped with the
// reason instead of blocking every other protection; UPnP-off now works on pfSense.
$skip = array_column(array_filter($pe['skipped'] ?? [], fn($x) => !empty($x['platform'])), 'reason', 'key');
T::ok(empty($pe['unsupported']) && !array_filter($pe['blockers'] ?? [], fn($b) => !str_starts_with($b, 'Preview only')) && !$pe['errors'],
      'Enhanced now plans on pfSense: ' . json_encode(array_merge($pe['errors'], $pe['blockers'] ?? [])));
T::ok(isset($skip['sp_dns_filtering']) && str_contains($skip['sp_dns_filtering'], 'Not available on this firewall') && !isset($skip['sp_upnp_off']),
      'DNS filtering is listed as skipped on pfSense with its reason; UPnP-off is not skipped (' . json_encode($skip) . ')');
T::ok(!str_contains((string)$pe['xml'], 'unboundplus'), 'and nothing of DNS filtering is written to the pfSense configuration');

T::group('Switching a firewall from one security profile to another (3.148.3)');
// The lab VM had Standard (pushed 2026-12-23) and was then given Medium: the push stopped on "Alias OPNMGR_SP_REPUTATION
// already exists and is not managed by this template". A firewall keeps one profile, so the new one takes over.
// As pfSense saves it: free text HTML-escaped inside CDATA ("manager's" is stored as "manager&apos;s").
$pfSave = fn(string $xml) => preg_replace_callback('#<descr>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</descr>#s',
    fn($m) => '<descr><![CDATA[' . htmlspecialchars(html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5, 'UTF-8'), ENT_QUOTES | ENT_XML1) . ']]></descr>', $xml);
$stdXml = $pfSave((string)$ps['xml']);
T::ok(str_contains($stdXml, 'manager&apos;s addresses'), 'the starting configuration is stored the way pfSense stores it');
$cSw = sp_customer('__sp_sw_');
$fwSw = sp_fw($cSw, $stdXml);
db()->prepare("UPDATE firewalls SET platform_family = 'pfsense', platform_edition = 'community', platform_os_version = '2.9.2-RELEASE',
                                 platform_probe = ?, agent_flavor = 'pfsense-agent', agent_version = '1.0.8' WHERE id = ?")
    ->execute([json_encode(['pfsense_config_restore' => true]), $fwSw]);
policy_variable_set('firewall', $fwSw, (int)security_profile_get($enh)['template_id'], 'management_sources', 'list:network', ['10.50.0.0/24']);
$stdTpl = (int)security_profile_get($std)['template_id'];
$enhTpl = (int)security_profile_get($enh)['template_id'];
T::ok(str_contains($stdXml, "[opnmgr:tpl={$stdTpl}:obj=sp_reputation__list]"), 'the starting configuration carries Standard\'s objects');
$sw = sp_plan($fwSw, $enh);
$adopted = array_column(array_filter($sw['changes'], fn($c) => $c['op'] === 'adopt'), 'key');
T::ok(!array_filter($sw['blockers'] ?? [], fn($b) => str_contains($b, 'already exists')) && !$sw['errors'] && in_array('sp_reputation__list', $adopted, true)
      && in_array('sp_emergency__table', $adopted, true),
      'Enhanced takes over Standard\'s objects instead of refusing them: ' . json_encode(array_merge($sw['errors'], $sw['blockers'] ?? [])));
T::ok(!str_contains((string)$sw['xml'], "tpl={$stdTpl}:") && substr_count((string)$sw['xml'], '<name>OPNMGR_SP_REPUTATION</name>') === 1,
      'afterwards no object carries Standard\'s marker and nothing is duplicated');
T::ok((bool)array_filter($sw['warnings'], fn($w) => str_contains($w, "Replaces security profile template {$stdTpl}")), 'the plan says which profile it replaces');
$again = policy_plan($pfSave((string)$sw['xml']), policy_context(platform_firewall($fwSw), (int)security_profile_published($enh)['template_revision_id'])['ctx']);
T::eq(0, $again['change_count'], 'the read-back after pfSense has saved the result finds nothing to change (3.148.3 double-escaped a taken-over description and rolled back): '
      . json_encode(array_map(fn($c) => $c['op'] . ' ' . $c['key'], $again['changes'])));
T::ok(!str_contains((string)$sw['xml'], '&amp;apos;'), 'no description is escaped twice');
// An ordinary (non-profile) template never takes anything over.
$ctxPlain = policy_context(platform_firewall($fwSw), (int)security_profile_published($enh)['template_revision_id'])['ctx'];
$ctxPlain['supersedes'] = []; $ctxPlain['profile'] = false;
$plain = policy_plan($stdXml, $ctxPlain);
T::ok((bool)array_filter($plain['blockers'] ?? [], fn($b) => str_contains($b, 'already exists and is not managed by this template'))
      && (bool)array_filter($plain['blockers'] ?? [], fn($b) => str_contains($b, 'not supported on this firewall')),
      'without the profile context the old refusals stand (other templates are not taken over; unsupported components block)');
// Once the result is on the firewall, compliance says "exception" (DNS filtering is not there), not "compliant".
security_profile_assign($enh, 'firewall', $fwSw);
$swPath = "{$TMP}/fw{$fwSw}-after.xml";
file_put_contents($swPath, (string)$sw['xml']);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
               VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL 1 SECOND,NOW() + INTERVAL 1 SECOND)')
    ->execute([$fwSw, basename($swPath), 'after the switch', strlen((string)$sw['xml']), $swPath, hash('sha256', (string)$sw['xml'])]);
$cmp = policy_evaluate_compliance($fwSw)[$enhTpl] ?? [];
T::ok(($cmp['compliance'] ?? '') === 'exception' && in_array('sp_dns_filtering', array_column($cmp['not_available'] ?? [], 'key'), true),
      'compliance: "exception", listing DNS filtering as not available (' . ($cmp['compliance'] ?? 'none') . ')');
T::ok(policy_profile_superseded_templates($enhTpl) !== [] && !in_array($enhTpl, policy_profile_superseded_templates($enhTpl), true)
      && policy_profile_superseded_templates(999999) === [], 'only security profile templates supersede, and never themselves');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A missing value is asked for on the plan (3.146.1)');
// The user's push of Enhanced stopped on "Variable management_sources ... has no value for this firewall" with nowhere
// on the plan to set it. The plan page now asks for it, saves it for the firewall (or customer) and re-plans.
$_SESSION = $U['admin'];
$cM = sp_customer('__sp_mv_');
$fwM = sp_fw($cM, $home);
db()->prepare("UPDATE firewalls SET agent_version = '1.9.9' WHERE id = ?")->execute([$fwM]);
sp_setting('policy_apply_lab_firewall_ids', (string)$fwM);
$tplE = (int)security_profile_get($enh)['template_id'];
db()->prepare("DELETE FROM policy_variable_values WHERE name = 'management_sources' AND ((scope_type = 'customer' AND scope_id = ?) OR (scope_type = 'firewall' AND scope_id = ?))")->execute([$cM, $fwM]);
security_profile_assign($enh, 'firewall', $fwM);
$dM = security_profile_deploy($enh, [$fwM]);
$tM = policy_target_get((int)db()->query("SELECT id FROM policy_deployment_targets WHERE deployment_id = " . (int)$dM['id'])->fetchColumn());
$blk = json_decode((string)$tM['blockers'], true) ?: [];
$dRev = (int)policy_deployment_get((int)$dM['id'])['revision_id'];
$mv = policy_missing_variables($blk, $dRev);
T::ok(in_array('management_sources', array_column($mv, 'name'), true) && ($mv[0]['type'] ?? '') === 'list:network', 'the blocked plan knows which value is missing, and its type (' . json_encode($mv) . ')');
$pgAsk = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => (int)$dM['id']]]);
T::ok(str_contains($pgAsk['body'], 'value="set_variable"') && str_contains($pgAsk['body'], 'Only OPNManager') && str_contains($pgAsk['body'], 'from the internet'), 'the plan page asks for it, with "Only OPNManager"');
T::ok(!policy_set_missing_variable($tM, 'not_a_missing_one', '192.0.2.1', 'firewall', false)['ok'], 'only a value the plan is missing can be set from it');
T::ok(!policy_set_missing_variable($tM, 'management_sources', 'not-an-address', 'firewall', false)['ok'], 'an invalid value is refused');
$set = policy_set_missing_variable($tM, 'management_sources', '', 'firewall', true);
$tM2 = policy_target_get((int)$tM['id']);
T::ok($set['ok'] && !str_contains((string)$tM2['blockers'], 'management_sources'), '"Only OPNManager" saves the manager\'s addresses and the plan no longer waits for it (' . ($set['error'] ?: $set['msg']) . ')');
T::eq('["10.50.0.5"]', (string)db()->query("SELECT value FROM policy_variable_values WHERE scope_type = 'firewall' AND scope_id = {$fwM} AND name = 'management_sources'")->fetchColumn(),
      'saved for this firewall: the manager\'s own addresses, which the management guard already allows');
$pg = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => (int)$dM['id']]]);
T::ok($pg['status'] === 200 && !str_contains($pg['body'], 'needs a value nobody has set'), 'the plan page no longer asks once it is set');
sp_setting('policy_apply_lab_firewall_ids', '');

exit(T::summary());
