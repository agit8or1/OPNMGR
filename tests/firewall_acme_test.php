<?php
/**
 * Firewall certificates through the OPNsense ACME client plugin (roadmap cert.firewall_acme), against the disposable
 * database and synthetic OPNsense configurations built from the sanitized 26.7 fixture (which has os-acme-client
 * installed with an empty configuration). No firewall is contacted.
 *
 * Proves: domain validation (IDNA to A-labels, wildcards only with DNS-01, IPs, single labels, private suffixes,
 * label rules, duplicates, limits) and e-mail validation; plugin presence read from the stored configuration (installed,
 * not installed, listed without a section, a section without the plugin; pfSense unsupported) and that nothing is saved
 * when it is missing; the rendered plugin configuration for HTTP-01 and DNS-01, staging and production, with and
 * without the web GUI restart action, the renewal job (or the plugin's own one), removal, and that nothing outside the
 * plugin's section and the cron job changes (C14N); idempotent re-planning (read-back); DNS provider credentials stored
 * encrypted and never in a revision, plan, preview, page or the audit log (masked as in config_secrets.php); refused
 * on another firewall and with a tampered credential row; high impact for two-person approval; preview-only (never
 * applied, nothing queued) outside the lab firewall ids; permission, customer scope and CSRF on the page.
 *
 *   DB_NAME=opnsense_fw_test php tests/firewall_acme_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/config_secrets.php';
require_once TEST_ROOT . '/inc/cert/firewall_acme.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'acme-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-acme-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$CUST, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'cert_acme' AND name = ?");
        $tids->execute(['Firewall certificates (ACME): firewall #' . $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['firewall_acme_secrets', 'firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks',
                  'policy_firewall_state', 'firewall_certificates'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare("DELETE FROM audit_log WHERE action = 'cert.acme.plan' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($CUST as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function ac_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function ac_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn();
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n, $n]);
}
function ac_fw(string $xml, string $family = 'opnsense', ?int $customer = null): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 40);
    $cols = ['hostname' => 'acme-' . bin2hex(random_bytes(3)) . '.example.net', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'agent_version' => $family === 'pfsense' ? '1.0.2' : '1.9.3', 'customer_id' => $customer];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    ac_backup($id, $xml);
    return $id;
}
function ac_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function ac_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function ac_x(string $xml, string $q): ?string {
    $n = (new DOMXPath(ac_doc($xml)))->query($q)->item(0);
    return $n ? $n->textContent : null;
}
function ac_count(string $xml, string $q): int { return (new DOMXPath(ac_doc($xml)))->query($q)->length; }
/** The configuration with the plugin's section and the cron jobs removed, for comparing everything else. */
function ac_rest(string $xml): string {
    $d = ac_doc($xml);
    foreach (['//OPNsense/AcmeClient', '//OPNsense/cron'] as $q) {
        foreach (iterator_to_array((new DOMXPath($d))->query($q)) as $n) { $n->parentNode->removeChild($n); }
    }
    return $d->documentElement->C14N();
}
/** The fixture with a different plugin list and/or without the plugin's section. */
function ac_variant(string $xml, ?string $plugins, bool $section): string {
    $d = ac_doc($xml);
    $x = new DOMXPath($d);
    if ($plugins !== null) { $x->query('/opnsense/system/firmware/plugins')->item(0)->textContent = $plugins; }
    if (!$section) { $n = $x->query('/opnsense/OPNsense/AcmeClient')->item(0); $n->parentNode->removeChild($n); }
    return $d->saveXML();
}
function ac_deps(): int { return (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn(); }

ac_setting('policy_manager_source_ips', '10.50.0.5');
ac_setting('policy_max_backup_age_minutes', '60');
ac_setting('policy_apply_lab_firewall_ids', '');
ac_setting('policy_two_person', 'off');

$XML = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$CF_TOKEN = 'cf-token-' . bin2hex(random_bytes(16));
$CF_ACCOUNT = 'cf-acct-' . bin2hex(random_bytes(8));
$AWS_ID = 'AKIAEXAMPLE' . strtoupper(bin2hex(random_bytes(5)));
$AWS_SECRET = 'aws-secret-' . bin2hex(random_bytes(16));
$SECRETS = [$CF_TOKEN, $CF_ACCOUNT, $AWS_ID, $AWS_SECRET];
$noSecret = function (string $s) use ($SECRETS): bool {
    foreach ($SECRETS as $k) { if (str_contains($s, $k)) { return false; } }
    return true;
};
$http = ['environment' => 'staging', 'email' => 'hostmaster@example.com', 'domains' => "fw.example.com\nvpn.example.com\nBücher.example.com",
         'validation' => 'http01', 'dns_provider' => '', 'key_type' => 'ec256', 'renew_days' => '60', 'restart_gui' => '1'];
$dns = ['environment' => 'production', 'email' => 'hostmaster@example.com', 'domains' => "*.example.net\nexample.net", 'validation' => 'dns01',
        'dns_provider' => 'cloudflare', 'dns_sleep' => '30', 'cred' => ['token' => $CF_TOKEN, 'account_id' => $CF_ACCOUNT], 'key_type' => 'rsa2048',
        'renew_days' => '45', 'restart_gui' => ''];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Domain and e-mail validation');
T::eq('xn--bcher-kva.example.com', policy_acme_domain('Bücher.example.com')['ascii'], 'an internationalized name becomes its A-label (IDNA, Punycode)');
T::eq('xn--mnchen-3ya.example.net', policy_acme_domain('münchen.example.net')['ascii'], 'another IDNA name');
T::eq('fw.example.com', policy_acme_domain('FW.Example.COM')['ascii'], 'names are lower-cased');
T::eq('xn--bcher-kva.example.com', policy_acme_domain('xn--bcher-kva.example.com')['ascii'], 'an A-label is accepted as it is');
$wd = policy_acme_domains(['*.example.com'], 'http01');
T::ok(!$wd['ok'] && str_contains($wd['errors'][0], 'DNS-01'), 'a wildcard is refused with HTTP-01');
T::ok(policy_acme_domains(['*.example.com', 'example.com'], 'dns01')['domains'] === ['*.example.com', 'example.com'], 'a wildcard is accepted with DNS-01');
foreach (['fw.*.example.com' => 'wildcard', '*example.com' => 'wildcard', '192.0.2.10' => 'IP address', '2001:db8::1' => 'domain name', 'localhost' => 'two labels',
          'fw' => 'two labels', 'fw.local' => '.local', 'nas.home.arpa' => '.home.arpa', 'fw.example.com.' => 'dot', '-fw.example.com' => 'hyphen',
          'f_w.example.com' => 'characters', 'ab--cd.example.com' => 'IDNA', 'fw..example.com' => 'label', 'fw.example.123' => 'numeric',
          str_repeat('a', 64) . '.example.com' => '63', 'fw example.com' => 'domain name', 'fw.exam<ple.com' => 'characters',
          'https://fw.example.com' => 'domain name'] as $bad => $why) {
    $r = policy_acme_domain($bad);
    T::ok(!$r['ok'] && str_contains($r['error'], $why), "refused: '{$bad}' ({$why}): " . $r['error']);
}
$dup = policy_acme_domains(['fw.example.com', 'FW.example.com'], 'http01');
T::ok(!$dup['ok'] && str_contains($dup['errors'][0], 'twice'), 'a name listed twice (after lower-casing) is refused');
T::ok(!policy_acme_domains([], 'http01')['ok'] && !policy_acme_domains(array_map(fn($i) => "h{$i}.example.com", range(1, 51)), 'http01')['ok'], 'no names, or more than 50, are refused');
T::ok(policy_acme_email_ok('hostmaster@example.com') && !policy_acme_email_ok('not-an-address') && !policy_acme_email_ok('a@b@example.com')
      && !policy_acme_email_ok('x"y@example.com'), 'account e-mail addresses are checked');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Plugin presence from the stored configuration');
$root = fn(string $x) => ac_doc($x)->documentElement;
$st = policy_acme_plugin_state($root($XML));
T::ok($st['ready'] && $st['installed'] && $st['configured'] && $st['version'] === '4.4.0', 'the fixture lists os-acme-client and has its section (4.4.0)');
$none = ac_variant($XML, 'os-isc-dhcp', false);
$s0 = policy_acme_plugin_state($root($none));
T::ok(!$s0['ready'] && !$s0['installed'] && str_contains($s0['reason'], 'not installed') && str_contains($s0['reason'], 'does not install packages'), 'not installed: said clearly, and no install is offered');
$s1 = policy_acme_plugin_state($root(ac_variant($XML, null, false)));
T::ok(!$s1['ready'] && $s1['installed'] && str_contains($s1['reason'], 'has not written its configuration'), 'installed but never saved: open the plugin once');
$s2 = policy_acme_plugin_state($root(ac_variant($XML, 'os-isc-dhcp', true)));
T::ok(!$s2['ready'] && str_contains($s2['reason'], 'not listed as an installed plugin'), 'a leftover section without the plugin is not treated as installed');
$s3 = policy_acme_plugin_state($root(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml")));
T::ok(!$s3['ready'] && str_contains($s3['reason'], 'pfSense is not supported'), 'pfSense: not supported, said so');
T::ok(!policy_component_compat('acme_certificate', 'pfsense')['supported'] && policy_component_compat('acme_certificate', 'opnsense')['supported']
      && !empty(policy_component_catalog()['acme_certificate']['internal']), 'the component is OPNsense only and internal (not in the template editor)');
$fwNone = ac_fw($none);
$n0 = ac_deps();
$rn = firewall_acme_save(platform_firewall($fwNone), $http);
T::ok(!$rn['ok'] && str_contains(implode(' ', $rn['errors']), 'not installed') && ac_deps() === $n0
      && !(int)db()->query("SELECT COUNT(*) FROM policy_templates WHERE managed_by = 'cert_acme' AND name LIKE '%#{$fwNone}'")->fetchColumn(),
      'saving on a firewall without the plugin is refused and saves nothing');
$fwP = ac_fw(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"), 'pfsense');
$rp = firewall_acme_save(platform_firewall($fwP), $http);
T::ok(!$rp['ok'] && str_contains(implode(' ', $rp['errors']), 'pfSense is not supported') && ac_deps() === $n0, 'saving on pfSense is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('HTTP-01, staging: the rendered plugin configuration');
$fw = ac_fw($XML);
$F = platform_firewall($fw);
$bad = firewall_acme_validate($F, ['domains' => "*.example.com\nfw.local", 'email' => 'nope'] + $http);
$badD = firewall_acme_validate($F, ['domains' => 'fw.local'] + $dns);
T::ok(!$badD['ok'] && $noSecret(json_encode($badD)), 'a failed validation does not return the credentials either');
T::ok(!$bad['ok'] && count($bad['errors']) >= 3 && str_contains(implode(' ', $bad['errors']), 'e-mail'), 'validation reports every problem at once: ' . json_encode($bad['errors']));
$r = firewall_acme_save($F, $http);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'the configuration is planned as a deployment: ' . implode('; ', $r['errors']));
$dep = db()->query('SELECT d.*, t.managed_by FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::ok($dep['managed_by'] === 'cert_acme' && array_map('intval', $targets) === [$fw], "it belongs to the firewall's ACME template and targets that firewall only");
$tpl = (int)$dep['template_id'];
$U = policy_acme_uuids($tpl, 'acme');
$p = ac_plan($fw, (int)$r['deployment_id']);
$kinds = array_count_values(array_column($p['changes'], 'kind'));
ksort($kinds);
T::ok($p['ok'] && !$p['blockers'] && $kinds === ['acme_account' => 1, 'acme_action' => 1, 'acme_certificate' => 1, 'acme_settings' => 1, 'acme_validation' => 1, 'cron' => 1],
      'the plan: account, validation, action, certificate, settings, renewal job: ' . json_encode([$p['errors'], $p['blockers'], $kinds]));
$A = '/opnsense/OPNsense/AcmeClient';
T::ok(ac_x($p['xml'], "{$A}/accounts/account[@uuid='{$U['account_staging']}']/ca") === 'letsencrypt_test'
      && ac_x($p['xml'], "{$A}/accounts/account[@uuid='{$U['account_staging']}']/email") === 'hostmaster@example.com'
      && ac_count($p['xml'], "{$A}/accounts/account[@uuid='{$U['account_staging']}']/key") === 1 && ac_x($p['xml'], "{$A}/accounts/account[@uuid='{$U['account_staging']}']/key") === '',
      "account: Let's Encrypt staging, the e-mail address, an empty key for the plugin to create");
$Vn = "{$A}/validations/validation[@uuid='{$U['validation']}']";
T::ok(ac_x($p['xml'], "{$Vn}/method") === 'http01' && ac_x($p['xml'], "{$Vn}/http_service") === 'opnsense' && ac_x($p['xml'], "{$Vn}/http_opn_autodiscovery") === '1',
      "validation: HTTP-01 answered by the plugin's own listener");
$Cn = "{$A}/certificates/certificate[@uuid='{$U['certificate']}']";
T::ok(ac_x($p['xml'], "{$Cn}/name") === 'fw.example.com' && ac_x($p['xml'], "{$Cn}/altNames") === 'vpn.example.com,xn--bcher-kva.example.com'
      && ac_x($p['xml'], "{$Cn}/account") === $U['account_staging'] && ac_x($p['xml'], "{$Cn}/validationMethod") === $U['validation']
      && ac_x($p['xml'], "{$Cn}/keyLength") === 'key_ec256' && ac_x($p['xml'], "{$Cn}/renewInterval") === '60' && ac_x($p['xml'], "{$Cn}/autoRenewal") === '1'
      && ac_x($p['xml'], "{$Cn}/restartActions") === $U['action'] && ac_x($p['xml'], "{$Cn}/certRefId") === '',
      'certificate: first name as common name, the rest (A-labels) as alternative names, account, validation, key, renewal, restart action');
T::ok(ac_x($p['xml'], "{$A}/actions/action[@uuid='{$U['action']}']/type") === 'restart_gui', 'action: restart the web GUI');
$J = "/opnsense/OPNsense/cron/jobs/job[@uuid='{$U['cron']}']";
T::ok(ac_x($p['xml'], "{$A}/settings/enabled") === '1' && ac_x($p['xml'], "{$A}/settings/autoRenewal") === '1' && ac_x($p['xml'], "{$A}/settings/UpdateCron") === $U['cron']
      && ac_x($p['xml'], "{$J}/command") === 'acmeclient cron-auto-renew' && ac_x($p['xml'], "{$J}/enabled") === '1',
      'settings: the plugin is enabled with auto-renewal, and the renewal job is a managed daily cron job');
foreach (['account', 'validation', 'certificate'] as $t) {
    $desc = (string)ac_x($p['xml'], "{$A}/{$t}s/{$t}[@uuid='" . ($t === 'account' ? $U['account_staging'] : $U[$t]) . "']/description");
    T::ok((bool)policy_parse_marker($desc), "the {$t} carries an OPNManager marker");
}
T::ok(ac_rest($p['xml']) === ac_rest(policy_base_config($fw)['xml']), "nothing outside the plugin's section and the cron jobs changed (C14N); the web GUI's certificate choice is untouched");
T::eq(ac_x(policy_base_config($fw)['xml'], '/opnsense/system/webgui/ssl-certref'), ac_x($p['xml'], '/opnsense/system/webgui/ssl-certref'), 'the web GUI keeps its certificate');
$again = ac_plan($fw, (int)$r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && !$again['blockers'], 'planning against the applied configuration changes nothing (read-back verification)');
T::ok((bool)array_filter($p['warnings'], fn($w) => str_contains($w, 'port 80')) && (bool)array_filter($p['warnings'], fn($w) => str_contains($w, 'staging'))
      && (bool)array_filter($p['warnings'], fn($w) => str_contains($w, 'System > Settings > Administration')), 'warnings: port 80 for HTTP-01, staging is untrusted, the GUI certificate is chosen on the firewall');
$rev = json_decode((string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn(), true);
T::eq('firewall certificate issuance (ACME)', policy_deployment_impact($rev, 1), 'high impact for two-person approval');
$au = db()->query("SELECT message, metadata FROM audit_log WHERE action = 'cert.acme.plan' AND object_id = '{$fw}' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($au && str_contains($au['message'], 'fw.example.com') && str_contains((string)$au['metadata'], 'xn--bcher-kva.example.com'), 'the plan is audited with the configuration');

// ---------------------------------------------------------------------------------------------------------------------
T::group('DNS-01 with provider credentials, production');
$pre = firewall_acme_validate($F, $dns);
T::ok($pre['ok'] && $noSecret(json_encode($pre)), 'a preview validates and contains no credential: ' . json_encode($pre['errors']));
$n1 = (int)db()->query("SELECT COUNT(*) FROM firewall_acme_secrets WHERE firewall_id = {$fw}")->fetchColumn();
T::ok($n1 === 0, 'a preview stores nothing');
$rd = firewall_acme_save($F, $dns);
T::ok($rd['ok'], 'saved and planned: ' . implode('; ', $rd['errors']));
$sec = db()->query("SELECT secret_enc, provider FROM firewall_acme_secrets WHERE firewall_id = {$fw}")->fetchAll(PDO::FETCH_ASSOC);
$revD = (string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$rd['revision_id'])->fetchColumn();
T::ok(count($sec) === 1 && $sec[0]['provider'] === 'cloudflare' && $noSecret($sec[0]['secret_enc'])
      && json_decode((string)opnmgr_decrypt($sec[0]['secret_enc']), true) === ['token' => $CF_TOKEN, 'account_id' => $CF_ACCOUNT],
      'the credentials are stored encrypted, as one row');
T::ok($noSecret($revD) && str_contains($revD, hash('sha256', $sec[0]['secret_enc'])), 'the revision names the row and its fingerprint, never a credential');
$pd = ac_plan($fw, (int)$rd['deployment_id']);
T::ok($pd['ok'] && !$pd['blockers'] && ac_x($pd['xml'], "{$Vn}/method") === 'dns01' && ac_x($pd['xml'], "{$Vn}/dns_service") === 'dns_cf'
      && ac_x($pd['xml'], "{$Vn}/dns_cf_token") === $CF_TOKEN && ac_x($pd['xml'], "{$Vn}/dns_cf_account_id") === $CF_ACCOUNT && ac_x($pd['xml'], "{$Vn}/dns_sleep") === '30',
      'the rendered configuration has DNS-01 through Cloudflare with the credentials: ' . json_encode([$pd['errors'], $pd['blockers']]));
T::ok(ac_x($pd['xml'], "{$Cn}/name") === '*.example.net' && ac_x($pd['xml'], "{$Cn}/altNames") === 'example.net' && ac_x($pd['xml'], "{$Cn}/keyLength") === 'key_2048'
      && ac_x($pd['xml'], "{$Cn}/account") === $U['account_production'] && ac_x($pd['xml'], "{$Cn}/restartActions") === '', 'a wildcard certificate, RSA 2048, the production account, no restart action');
T::ok(ac_count($pd['xml'], "{$A}/accounts/account[@uuid='{$U['account_staging']}']") === 0 && ac_x($pd['xml'], "{$A}/accounts/account[@uuid='{$U['account_production']}']/ca") === 'letsencrypt'
      && ac_count($pd['xml'], "{$A}/actions/action[@uuid='{$U['action']}']") === 0, "switching to production uses a new account (the staging one is removed); the action is removed");
$pubD = json_encode(policy_plan_public($pd));
T::ok($noSecret($pubD) && $noSecret(json_encode($pd['changes'])) && $noSecret(json_encode($pd['warnings'])), 'no credential in the stored plan, its changes or its warnings');
// Applied HTTP-01 configuration, then the DNS-01 revision: the credential fields appear as a masked diff.
$pm = ac_plan($fw, (int)$rd['deployment_id'], $p['xml']);
$valCh = array_values(array_filter($pm['changes'], fn($c) => $c['kind'] === 'acme_validation'))[0];
T::ok($valCh['op'] === 'modify' && $valCh['fields']['dns_cf_token'] === ['(empty)', '(new value)'] && $valCh['fields']['method'] === ['http01', 'dns01'] && $noSecret(json_encode($pm['changes'])),
      'on a configured firewall the credential change is shown masked: ' . json_encode($valCh['fields']));
$auD = db()->query("SELECT message, metadata FROM audit_log WHERE action = 'cert.acme.plan' AND object_id = '{$fw}' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok(str_contains($auD['message'], 'new DNS provider credentials') && $noSecret($auD['message'] . $auD['metadata']) && str_contains((string)$auD['metadata'], 'cloudflare'),
      'the audit entry says new credentials were stored, without any credential');
$tgt = db()->query('SELECT plan_json, blockers FROM policy_deployment_targets WHERE deployment_id = ' . (int)$rd['deployment_id'])->fetch(PDO::FETCH_ASSOC);
T::ok($noSecret((string)$tgt['plan_json'] . (string)$tgt['blockers']), 'the persisted deployment target holds no credential');
T::ok(config_is_secret('OPNsense/AcmeClient/validations/validation/dns_cf_token') && config_is_secret('validation/dns_aws_id')
      && config_is_secret('validation/dns_dgon_key') && config_is_secret('account/eab_hmac') && !config_is_secret('validation/dns_service')
      && !config_is_secret('validation/dns_sleep'), 'configuration search and drift mask the plugin credential fields (config_secrets.php)');

// Save again without typing the credentials: the stored ones are kept.
$keep = $dns;
$keep['cred'] = [];
$keep['renew_days'] = '50';
$rk = firewall_acme_save($F, $keep);
$nSec = (int)db()->query("SELECT COUNT(*) FROM firewall_acme_secrets WHERE firewall_id = {$fw}")->fetchColumn();
$pk = ac_plan($fw, (int)$rk['deployment_id'], $pd['xml']);
T::ok($rk['ok'] && $nSec === 1 && $pk['ok'] && ac_x($pk['xml'], "{$Vn}/dns_cf_token") === $CF_TOKEN && ac_x($pk['xml'], "{$Cn}/renewInterval") === '50'
      && $pk['change_count'] === 1, 'saving without the credentials keeps the stored ones (same provider); only the renewal changes');
// A provider change clears the old provider's credentials.
$aws = ['dns_provider' => 'route53', 'cred' => ['access_key_id' => $AWS_ID, 'secret' => $AWS_SECRET]] + $dns;
$missing = firewall_acme_validate($F, ['cred' => []] + $aws);
T::ok(!$missing['ok'] && str_contains(implode(' ', $missing['errors']), 'Access key ID is required'), 'a new provider needs its credentials');
$ra = firewall_acme_save($F, $aws);
$pa = ac_plan($fw, (int)$ra['deployment_id'], $pk['xml']);
$va = array_values(array_filter($pa['changes'], fn($c) => $c['kind'] === 'acme_validation'))[0];
T::ok($ra['ok'] && $pa['ok'] && ac_x($pa['xml'], "{$Vn}/dns_service") === 'dns_aws' && ac_x($pa['xml'], "{$Vn}/dns_aws_secret") === $AWS_SECRET
      && ac_x($pa['xml'], "{$Vn}/dns_cf_token") === '' && $va['fields']['dns_cf_token'] === ['(hidden)', '(cleared)'] && $va['fields']['dns_aws_secret'] === ['(empty)', '(new value)']
      && $noSecret(json_encode(policy_plan_public($pa))), 'switching to Route 53 clears the Cloudflare credentials; both shown masked');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Renewal job, removal and refusals');
// The plugin already has its own renewal job: it is used, no second job.
$dOwn = ac_doc($XML);
$xo = new DOMXPath($dOwn);
$xo->query('/opnsense/OPNsense/AcmeClient/settings/UpdateCron')->item(0)->textContent = 'aaaaaaaa-1111-4111-8111-000000000001';
$f = $dOwn->createDocumentFragment();
$f->appendXML('<job uuid="aaaaaaaa-1111-4111-8111-000000000001"><origin>AcmeClient</origin><enabled>1</enabled><minutes>0</minutes><hours>0</hours>'
    . '<days>*</days><months>*</months><weekdays>*</weekdays><who>root</who><command>acmeclient cron-auto-renew</command><parameters/><description>ACME renew</description></job>');
$xo->query('/opnsense/OPNsense/cron/jobs')->item(0)->appendChild($f);
$po = ac_plan($fw, (int)$r['deployment_id'], $dOwn->saveXML());
T::ok($po['ok'] && ac_count($po['xml'], '/opnsense/OPNsense/cron/jobs/job') === 1 && ac_x($po['xml'], "{$A}/settings/UpdateCron") === 'aaaaaaaa-1111-4111-8111-000000000001'
      && !in_array('cron', array_column($po['changes'], 'kind'), true), "the plugin's own renewal job is kept and used");
// A hand-made certificate for the same name: warned, never changed.
$dH = ac_doc($XML);
$f = $dH->createDocumentFragment();
$f->appendXML('<certificate uuid="bbbbbbbb-2222-4222-8222-000000000002"><enabled>1</enabled><name>fw.example.com</name><altNames/><description>by hand</description></certificate>');
(new DOMXPath($dH))->query('/opnsense/OPNsense/AcmeClient/certificates')->item(0)->appendChild($f);
$ph = ac_plan($fw, (int)$r['deployment_id'], $dH->saveXML());
T::ok($ph['ok'] && (bool)array_filter($ph['warnings'], fn($w) => str_contains($w, 'made by hand')) && ac_x($ph['xml'], "{$A}/certificates/certificate[@uuid='bbbbbbbb-2222-4222-8222-000000000002']/description") === 'by hand',
      'a hand-made certificate for the same name is warned about and left as it is');
// Plan-time refusals.
$pn = ac_plan($fw, (int)$r['deployment_id'], ac_variant($XML, 'os-isc-dhcp', false));
T::ok($pn['ok'] && str_contains(implode(' ', $pn['blockers']), 'not installed') && $pn['change_count'] === 0, 'a backup without the plugin blocks the plan and renders nothing');
$fwOther = ac_fw($XML);
$pother = policy_plan(policy_base_config($fwOther)['xml'], policy_context(platform_firewall($fwOther), (int)$dep['revision_id'])['ctx']);
T::ok(!$pother['ok'] && str_contains(implode(' ', $pother['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');
db()->prepare('UPDATE firewall_acme_secrets SET secret_enc = ? WHERE firewall_id = ? AND provider = ?')->execute([opnmgr_encrypt('{"token":"x"}'), $fw, 'route53']);
$pt = ac_plan($fw, (int)$ra['deployment_id']);
T::ok(!$pt['ok'] && str_contains(implode(' ', $pt['errors']), 'missing or were changed') && $noSecret(json_encode($pt)), 'a credential row changed after saving is refused');
// Removal: OPNManager's objects go, issued certificates stay. The newest backup is the applied HTTP-01 configuration.
ac_backup($fw, $p['xml']);
$rr = firewall_acme_save($F, [], true);
$pr = ac_plan($fw, (int)$rr['deployment_id'], $p['xml']);
T::ok($rr['ok'] && $pr['ok'] && ac_count($pr['xml'], "{$A}/accounts/account") === 0 && ac_count($pr['xml'], "{$A}/validations/validation") === 0
      && ac_count($pr['xml'], "{$A}/certificates/certificate") === 0 && ac_count($pr['xml'], "{$A}/actions/action") === 0
      && ac_count($pr['xml'], "/opnsense/OPNsense/cron/jobs/job[@uuid='{$U['cron']}']") === 0 && ac_x($pr['xml'], "{$A}/settings/UpdateCron") === '',
      'removal deletes the account, validation, action, certificate entry and renewal job: ' . json_encode([$rr['errors'], $pr['errors'], $pr['blockers']]));
T::ok((bool)array_filter($pr['warnings'], fn($w) => str_contains($w, 'stay in System > Trust')), 'and says issued certificates stay on the firewall');
$pr2 = ac_plan($fw, (int)$rr['deployment_id'], $pr['xml']);
T::ok($pr2['ok'] && $pr2['change_count'] === 0, 'planning the removal again changes nothing');
T::ok(!firewall_acme_save($F, [], true)['ok'], 'removing twice is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Approval and apply gating');
$fwG = ac_fw($XML);
$G = platform_firewall($fwG);
$rg = firewall_acme_save($G, $http);
$tg = db()->query('SELECT status, approvable, blockers FROM policy_deployment_targets WHERE deployment_id = ' . (int)$rg['deployment_id'])->fetch(PDO::FETCH_ASSOC);
T::ok($rg['ok'] && $tg['status'] === 'blocked' && (int)$tg['approvable'] === 0 && str_contains((string)$tg['blockers'], 'Preview only'),
      'outside the lab firewall ids the plan is preview-only: ' . (string)$tg['blockers']);
$ap = policy_deployment_approve((int)$rg['deployment_id']);
$ex = policy_deployment_execute((int)$rg['deployment_id']);
T::ok(!$ap['ok'] && !$ex['ok'] && (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwG}")->fetchColumn() === 0,
      'it cannot be approved or started, and nothing is queued for the firewall');
ac_setting('policy_apply_lab_firewall_ids', (string)$fwG);
$pv = policy_preview_firewall($G, (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . (int)$rg['deployment_id'])->fetchColumn());
T::ok($pv['approvable'] && !$pv['blockers'] && $noSecret(json_encode($pv)), 'on a designated lab firewall the same plan is approvable: ' . json_encode($pv['blockers']));
ac_setting('policy_two_person', 'high_impact');
$rg2 = firewall_acme_save($G, ['renew_days' => '30'] + $http);
$ap2 = policy_deployment_approve((int)$rg2['deployment_id']);
T::ok($rg2['ok'] && !$ap2['ok'] && !empty($ap2['two_person']) && str_contains($ap2['error'], 'firewall certificate issuance (ACME)'),
      'with two-person approval for high-impact changes, the person who planned it cannot approve it: ' . $ap2['error']);
ac_setting('policy_two_person', 'off');
ac_setting('policy_apply_lab_firewall_ids', '');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id IN ({$fw},{$fwG})")->fetchColumn(), 'no command was queued for any firewall');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Page: permission, scope, CSRF, status next to the configuration');
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['ACME scope A ' . bin2hex(random_bytes(3))]);
$CUST[] = $custA = (int)db()->lastInsertId();
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['ACME scope B ' . bin2hex(random_bytes(3))]);
$CUST[] = $custB = (int)db()->lastInsertId();
$fw2 = ac_fw($XML, 'opnsense', $custA);
db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, issuer, subject, cert_type, not_after, days_remaining, in_use)
               VALUES (?, '6a1b2c3d4e5f6', 'wildcard.example.net (ACME client)', 'CN=R11, O=Let''s Encrypt, C=US', 'CN=*.example.net', 'server', NOW() + INTERVAL 12 DAY, 12, 'webgui')")
    ->execute([$fw2]);
$U2 = [];
foreach (['admin' => null, 'technician' => $custB, 'readonly' => null, 'technician_in' => $custA] as $label => $scope) {
    $role = $label === 'technician_in' ? 'technician' : $label;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__acme_' . $label . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    if ($scope) { db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?,?)')->execute([$uid, $scope]); }
    $U2[$label] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                   'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
register_shutdown_function(function () use ($U2) {
    foreach ($U2 as $uu) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$uu['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]);
    }
});
$pg = call_endpoint('firewall_acme.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['firewall_id' => $fw2]]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Installed') && str_contains($pg['body'], 'os-acme-client') && str_contains($pg['body'], 'name="domains"')
      && str_contains($pg['body'], 'wildcard.example.net (ACME client)') && str_contains($pg['body'], '12 days left'), 'the page shows the plugin, the reported certificate with its expiry, and the form');
$post = ['csrf' => str_repeat('k', 64), 'firewall_id' => $fw2] + $dns;
$s0 = (int)db()->query('SELECT COUNT(*) FROM firewall_acme_secrets')->fetchColumn();
$d0 = ac_deps();
$unchanged = fn() => ac_deps() === $d0 && (int)db()->query('SELECT COUNT(*) FROM firewall_acme_secrets')->fetchColumn() === $s0;
$ro = call_endpoint('firewall_acme.php', ['session' => $U2['readonly'], 'post' => ['action' => 'save'] + $post]);
T::ok(in_array($ro['status'], [302, 403], true) && $unchanged(), 'read-only users cannot plan (server-side)');
$rog = call_endpoint('firewall_acme.php', ['method' => 'GET', 'session' => $U2['readonly'], 'get' => ['firewall_id' => $fw2]]);
T::ok(in_array($rog['status'], [302, 403], true), 'nor open the page');
$out = call_endpoint('firewall_acme.php', ['session' => $U2['technician'], 'post' => ['action' => 'save'] + $post]);
T::ok($out['status'] !== 200 || !str_contains($out['body'], 'Review the plan'), 'a technician outside the customer scope is refused');
T::ok($unchanged(), 'and nothing was saved');
$bad = call_endpoint('firewall_acme.php', ['session' => $U2['admin'], 'post' => ['action' => 'save', 'csrf' => 'wrong'] + $post]);
T::ok($unchanged() && str_contains($bad['body'], 'CSRF') && $noSecret($bad['body']), 'a request without the CSRF token changes nothing and echoes no credential');
$pre = call_endpoint('firewall_acme.php', ['session' => $U2['admin'], 'post' => ['action' => 'preview'] + $post]);
T::ok($unchanged() && str_contains($pre['body'], 'Preview: what would change') && str_contains($pre['body'], '*.example.net') && $noSecret($pre['body']),
      'a preview shows the changes, saves nothing and does not echo the credentials');
$in = call_endpoint('firewall_acme.php', ['session' => $U2['technician_in'], 'post' => ['action' => 'save'] + $post]);
T::ok(ac_deps() === $d0 + 1 && str_contains($in['body'], 'Review the plan') && str_contains($in['body'], 'preview-only') && $noSecret($in['body']),
      'a technician in scope plans it and is sent to the plan; it is preview-only here; no credential is shown');
$dp = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['id' => (int)db()->query('SELECT MAX(id) FROM policy_deployments')->fetchColumn()]]);
T::ok($dp['status'] === 200 && $noSecret($dp['body']), 'the deployment page does not show the credentials');
$pg2 = call_endpoint('firewall_acme.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['firewall_id' => $fw2]]);
T::ok(str_contains($pg2['body'], 'Cloudflare (credentials stored encrypted)') && str_contains($pg2['body'], 'matches the configured names') && $noSecret($pg2['body']),
      'the configuration in force is shown next to the reported certificate it covers, without credentials');
$au2 = db()->query("SELECT message, metadata FROM audit_log WHERE action = 'cert.acme.plan' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($noSecret(json_encode($au2)), 'no credential in the audit log');
$pgN = call_endpoint('firewall_acme.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['firewall_id' => $fwNone]]);
T::ok(str_contains($pgN['body'], 'not installed on this firewall') && !str_contains($pgN['body'], 'name="domains"'), 'without the plugin the page says so and offers no form');
$pgP = call_endpoint('firewall_acme.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['firewall_id' => $fwP]]);
T::ok(str_contains($pgP['body'], 'pfSense is not supported') && !str_contains($pgP['body'], 'name="domains"'), 'pfSense: the page says it is not supported');
$hl = call_endpoint('firewall_health.php', ['method' => 'GET', 'session' => $U2['admin'], 'get' => ['firewall' => $fw2]]);
$hr = call_endpoint('firewall_health.php', ['method' => 'GET', 'session' => $U2['readonly'], 'get' => ['firewall' => $fw2]]);
T::ok(str_contains($hl['body'], '/firewall_acme.php?firewall_id=' . $fw2) && !str_contains($hr['body'], '/firewall_acme.php'), 'the health page links to it for users who may use it');
T::ok(can_role('technician', 'cert.manage') && can_role('admin', 'cert.manage') && !can_role('readonly', 'cert.manage')
      && !in_array('technician', opnmgr_permission_matrix()['template.approve'], true), 'cert.manage: operators plan; approving stays with administrators');

exit(T::summary());

function can_role(string $role, string $cap): bool { return in_array($role, opnmgr_permission_matrix()[$cap] ?? [], true); }
