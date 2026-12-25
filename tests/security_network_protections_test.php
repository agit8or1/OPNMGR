<?php
/**
 * Security profile network protections added in 3.106.0: "Turn off UPnP" and "Send logs to a remote server".
 *
 * Proves: UPnP on (os-upnp's <enable>) is switched off by removing the element, with a warning and the os-upnp
 * reconfigure as the apply's follow-up action; UPnP already off or not installed changes nothing; re-planning
 * converges; pfSense is refused with a reason; the profile protections compile (remote logging needs the syslog_host
 * variable); the built-in profiles turn UPnP off in Enhanced and Strict only; exposure scoring stops reporting UPnP
 * once the planned configuration is in place.
 *
 *   DB_NAME=opnsense_fw_test php tests/security_network_protections_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/protections.php';
require_once TEST_ROOT . '/inc/security/exposure.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$FIX = TEST_ROOT . '/tests/fixtures/configs';
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$upnpOn = str_replace('</opnsense>', "  <installedpackages>\n    <miniupnpd>\n      <config>\n        <enable>yes</enable>\n        <enable_upnp>yes</enable_upnp>\n        <ext_iface>wan</ext_iface>\n      </config>\n    </miniupnpd>\n  </installedpackages>\n</opnsense>", $home);
$content = fn(array $c) => policy_validate_content(['variables' => [], 'components' => $c])['content'];
$ctx = fn(array $content, string $family = 'opnsense') => ['template_id' => 9301, 'firewall_id' => 1, 'revision_id' => 1, 'content_hash' => hash('sha256', policy_canonical_json($content)),
    'content' => $content, 'family' => $family, 'manager_ips' => ['10.50.0.5'], 'exceptions' => [], 'mappings' => [], 'tracked' => [], 'values' => []];
$upnp = $content([['key' => 'upnp', 'type' => 'upnp_disable']]);

T::group('Turn off UPnP');
$p = policy_plan($upnpOn, $ctx($upnp));
T::ok($p['ok'] && !$p['blockers'] && $p['change_count'] === 1, 'UPnP on: one change' . ($p['blockers'] ? ': ' . implode('; ', $p['blockers']) : ''));
T::ok($p['xml'] !== null && !str_contains((string)$p['xml'], '<enable>yes</enable>') && str_contains((string)$p['xml'], '<enable_upnp>yes</enable_upnp>'), 'the enable element is removed; other UPnP settings are kept');
T::ok((bool)array_filter($p['warnings'], fn($w) => str_contains($w, 'port forward instead')), 'the plan warns what stops working');
T::eq(['miniupnpd_configure'], policy_post_actions_for_plan($p), 'the apply runs os-upnp\'s own configure so the service stops');
T::eq(0, policy_plan((string)$p['xml'], $ctx($upnp))['change_count'], 're-planning converges');
$q = policy_plan($home, $ctx($upnp));
T::ok($q['ok'] && $q['change_count'] === 0, 'UPnP not installed: nothing to change');
$adapter = platform_adapter(['platform_family' => 'opnsense']);
$script = policy_build_apply_script($adapter, ['target_id' => 1, 'firewall_id' => 1, 'token' => str_repeat('a', 64), 'base_sha' => str_repeat('b', 64),
                                               'artifact_sha' => str_repeat('c', 64), 'window' => 300, 'post_actions' => ['miniupnpd_configure']]);
T::ok(substr_count($script, "daemon -f /usr/local/bin/php -r 'require_once") === 2, 'apply and recovery both reconfigure UPnP from the installed configuration, detached (3.137.0)');
$pf = file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml");
// 3.148.3: pfSense keeps its built-in UPnP service at the same path (/usr/local/pkg/miniupnpd.inc reads
// installedpackages/miniupnpd/config/0 and treats enable=on as on), so it is switched off the same way.
$r = policy_plan($pf, $ctx($upnp, 'pfsense'));
T::ok($r['ok'] && !$r['blockers'] && $r['change_count'] === 0, 'pfSense without UPnP configured: supported, nothing to change' . ($r['blockers'] ? ': ' . implode('; ', $r['blockers']) : ''));
$pfOn = preg_replace('#<installedpackages>#', "<installedpackages>\n    <miniupnpd>\n      <config>\n        <enable>on</enable>\n        <enable_upnp>on</enable_upnp>\n        <iface_array>lan</iface_array>\n      </config>\n    </miniupnpd>", $pf, 1);
$r = policy_plan($pfOn, $ctx($upnp, 'pfsense'));
$mu = preg_match('#<miniupnpd>.*?</miniupnpd>#s', (string)$r['xml'], $mm) ? $mm[0] : '';
T::ok($r['ok'] && !$r['blockers'] && $r['change_count'] === 1 && $mu !== '' && !str_contains($mu, '<enable>') && str_contains($mu, '<enable_upnp>on</enable_upnp>'),
      'pfSense with UPnP on: the enable element is removed, other UPnP settings kept');
T::eq(['miniupnpd_configure'], policy_post_actions_for_plan($r), 'and the apply runs the follow-up');
$pfScript = policy_build_apply_script(platform_adapter(['platform_family' => 'pfsense']), ['target_id' => 1, 'firewall_id' => 1, 'token' => str_repeat('a', 64),
    'base_sha' => str_repeat('b', 64), 'artifact_sha' => str_repeat('c', 64), 'window' => 300, 'post_actions' => ['miniupnpd_configure']]);
T::ok(substr_count($pfScript, 'sync_package_miniupnpd()') === substr_count($script, 'miniupnpd_configure_do()') && substr_count($pfScript, 'sync_package_miniupnpd()') >= 2
      && !str_contains($pfScript, 'miniupnpd_configure_do'),
      'on pfSense apply and recovery run pfSense\'s own sync_package_miniupnpd(), not the OPNsense plugin\'s');
T::eq(0, policy_plan((string)$r['xml'], $ctx($upnp, 'pfsense'))['change_count'], 'and re-planning converges');
$before = exposure_config_checks($upnpOn);
$after = exposure_config_checks((string)$p['xml']);
T::ok(($before['results']['upnp_enabled']['count'] ?? 0) === 1 && ($after['results']['upnp_enabled']['count'] ?? 0) === 0, 'exposure scoring reports UPnP before and not after');

T::group('Profile protections');
$c = security_profile_compile(security_profile_normalize(['upnp_off' => ['mode' => 'enforce'], 'remote_logging' => ['mode' => 'enforce']]));
$types = array_column($c['content']['components'] ?? [], 'type');
T::ok($c['ok'] && in_array('upnp_disable', $types, true) && in_array('remote_syslog', $types, true), 'both protections compile to components');
T::ok(in_array('syslog_host', array_column($c['content']['variables'], 'name'), true), 'remote logging asks for the log server (syslog_host)');
T::ok(policy_validate_content($c['content'])['ok'], 'the compiled content validates');
$b = security_builtin_profiles();
T::ok($b['enhanced']['settings']['upnp_off']['mode'] === 'enforce' && $b['strict']['settings']['upnp_off']['mode'] === 'enforce'
      && $b['standard']['settings']['upnp_off']['mode'] === 'off' && $b['monitor']['settings']['upnp_off']['mode'] === 'off', 'UPnP off in Enhanced and Strict only');
T::ok(!array_filter($b, fn($p) => $p['settings']['remote_logging']['mode'] !== 'off'), 'remote logging is off in every built-in (it needs a server per customer)');

exit(T::summary());
