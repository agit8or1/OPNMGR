<?php
/**
 * Installing the agent on a new firewall, both platforms (Add Firewall's install guide,
 * one-step OPNsense enrolment, the OPNsense uninstaller, a pending firewall's page).
 *
 *   1. OPNsense installer: OPNMGR_ENROLL_KEY is checked before anything is downloaded; with
 *      a key the verify phase still passes; the enrolment step runs the plugin's own
 *      SettingsController::enrollAction() with the key on stdin (a stub MVC bootstrap stands in
 *      for OPNsense's), and reports failure with the GUI fallback.
 *   2. OPNsense uninstaller under a fake root (OPNMGR_PREFIX) with stubbed service, sysrc,
 *      crontab, configctl: everything goes, config.xml keeps all but the plugin's section and is
 *      backed up first; refuses without --yes off a terminal, and on a host that is not OPNsense.
 *   3. Pages: Add Firewall's guide (both platforms, correct uninstall, no stale names), the
 *      key-ready command per platform, ?firewall=N for an existing firewall; a pending firewall's
 *      page for admin / technician / read-only / out-of-scope users; the key API's gates.
 *
 * No OPNsense or pfSense device is involved: the one-step enrolment's PHP has run here only
 * against a stub of OPNsense's MVC bootstrap.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_install_guide_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

$work = sys_get_temp_dir() . '/opnmgr-installguide-' . bin2hex(random_bytes(4));
mkdir($work, 0700, true);
$made = ['users' => [], 'firewalls' => [], 'customers' => []];
register_shutdown_function(function () use ($work, &$made) {
    exec('rm -rf ' . escapeshellarg($work));
    try {
        foreach ($made['users'] as $id) {
            db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        }
        foreach ($made['firewalls'] as $id) {
            db()->prepare('DELETE FROM enrollment_tokens WHERE firewall_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
        }
        foreach ($made['customers'] as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
    } catch (Throwable $e) {
    }
});

$opnDir = $work . '/opn';
$pfDir  = $work . '/pf';
mkdir($pfDir);
copy(TEST_ROOT . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh', $pfDir . '/install_opnmgr_agent_pfsense.sh');
putenv('OPNMGR_AGENT_PACKAGE_DIR=' . $opnDir);
putenv('OPNMGR_PFSENSE_PACKAGE_DIR=' . $pfDir);
putenv('APP_URL=https://manager.test');

function ig_write(string $path, string $data, int $mode = 0644): void {
    @mkdir(dirname($path), 0755, true);
    file_put_contents($path, $data);
    chmod($path, $mode);
}
function ig_sh(string $cmd, array $env, ?string $stdin = null): array {
    $p = proc_open(['sh', '-c', $cmd], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, $env);
    fwrite($pipes[0], (string)$stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    return ['rc' => proc_close($p), 'out' => (string)$out];
}

exec('php ' . escapeshellarg(TEST_ROOT . '/scripts/stage_agent_package.php') . ' --build-local 2>&1', $o, $rc1);
exec('php ' . escapeshellarg(TEST_ROOT . '/scripts/stage_agent_package.php') . ' --platform pfsense --build-local 2>&1', $o, $rc2);
require_once TEST_ROOT . '/inc/agent_install_ui.php';
$opnReady = agent_package_readiness();
$pfReady  = pfsense_package_readiness();
T::ok($rc1 === 0 && $opnReady['ok'] && $rc2 === 0 && $pfReady['ok'], 'both packages staged for the suite (local builds)');

$INSTALLER = TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh';
$UNINSTALL = TEST_ROOT . '/downloads/plugins/uninstall_opnmanager_agent.sh';
$token = bin2hex(random_bytes(32));
$key = base64_encode(json_encode(['server_url' => 'https://manager.test', 'token' => $token, 'checkin_interval' => 120]));

// ===========================================================================
T::group('OPNsense installer: one-step enrolment');

$bin = $work . '/bin';
$srv = $work . '/srv';
ig_write("{$bin}/fetch", "#!/bin/sh\nout=''; url=''\nwhile [ \$# -gt 0 ]; do case \"\$1\" in -o) out=\"\$2\"; shift 2 ;; -q) shift ;; *) url=\"\$1\"; shift ;; esac; done\n"
    . "echo \"\$url\" >> {$work}/fetch.log\nf=\"{$srv}/\${url#*://*/}\"\n[ -f \"\$f\" ] || exit 1\ncp \"\$f\" \"\$out\"\n", 0755);
@mkdir("{$srv}/downloads/plugins", 0755, true);
copy($opnDir . '/' . agent_package_name(AGENT_VERSION), "{$srv}/downloads/plugins/" . agent_package_name(AGENT_VERSION));
$env = ['PATH' => "{$bin}:/usr/bin:/bin", 'TMPDIR' => $work, 'HOME' => $work];

$r = ig_sh('sh ' . escapeshellarg($INSTALLER), $env + ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_ENROLL_KEY' => "abc';id;'"]);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'OPNMGR_ENROLL_KEY is not an enrollment key'), 'a key with shell characters is refused');
T::ok(!is_file($work . '/fetch.log'), 'before anything is downloaded');
$r = ig_sh('sh ' . escapeshellarg($INSTALLER), $env + ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_ENROLL_KEY' => '<enrollment key from Add Firewall>']);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'not an enrollment key'), 'the guide\'s placeholder is refused too');

$cmd = agent_install_command(['enroll_key' => $key]);
T::ok(str_ends_with($cmd['command'], "OPNMGR_AGENT_SHA256={$opnReady['sha256']} OPNMGR_ENROLL_KEY='{$key}' sh"), 'the manager\'s OPNsense command carries the key, single-quoted');
$r = ig_sh(preg_replace('#^fetch -o - \S+ \| env #', 'env OPNMGR_VERIFY_ONLY=1 ', $cmd['command']) . ' ' . escapeshellarg($INSTALLER), $env);
// The displayed command fetches the installer and pipes it to sh; here the local copy stands in for that download.
T::ok($r['rc'] === 0 && str_contains($r['out'], 'Package checksum verified: ' . $opnReady['sha256']) && str_contains($r['out'], 'Verified agent ' . AGENT_VERSION),
      'with a key the verify phase still passes: ' . substr(str_replace("\n", ' | ', $r['out']), -120));
$bad = agent_install_command(['enroll_key' => "AAAA'; rm -rf / #"]);
T::ok(str_contains($bad['command'], "OPNMGR_ENROLL_KEY='AAAArmrf/'"), 'a key is reduced to base64 characters in the command');

// The enrolment function, extracted, against a recording PHP stub and a stub MVC bootstrap.
$fn = $work . '/enroll_fn.sh';
exec('sed -n ' . escapeshellarg('/^opnmgr_enroll_with_plugin() {/,/^}/p') . ' ' . escapeshellarg($INSTALLER) . ' > ' . escapeshellarg($fn));
T::ok(filesize($fn) > 200, 'the installer defines opnmgr_enroll_with_plugin');
ig_write("{$bin}/php-rec", "#!/bin/sh\nprintf '%s\\n' \"\$@\" > {$work}/php.args\ncat > {$work}/php.stdin\necho 'OK Enrollment successful'\n", 0755);
$r = ig_sh('. ' . escapeshellarg($fn) . '; opnmgr_enroll_with_plugin', $env + ['OPNMGR_ENROLL_KEY' => $key, 'ENROLL_PHP' => "{$bin}/php-rec"]);
T::ok($r['rc'] === 0 && (string)@file_get_contents("{$work}/php.stdin") === $key, 'the key reaches PHP on stdin');
T::ok(!str_contains((string)@file_get_contents("{$work}/php.args"), $key), 'never on its command line');

$mvc = $work . '/mvc';
ig_write("{$mvc}/script/load_phalcon.php", <<<'PHP'
<?php
namespace Phalcon\Di { class Di { private static $d; private array $s = [];
    public static function getDefault() { return self::$d ??= new self(); }
    public function has($n) { return isset($this->s[$n]); } public function setShared($n, $v) { $this->s[$n] = $v; } } }
namespace OPNsense\OPNManagerAgent\Api { class SettingsController { public $di;
    public function setDI($d) { $this->di = $d; }
    public function enrollAction() {
        file_put_contents(getenv('IG_OUT'), json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'key' => $_POST['enrollment_key'] ?? null,
            'request_service' => $this->di && $this->di->has('request')]));
        return getenv('IG_FAIL') ? ['status' => 'error', 'message' => "Enrollment rejected: Token\nexpired"]
                                 : ['status' => 'success', 'message' => 'Enrollment successful! The agent is now connected.'];
    } } }
PHP);
$enrolEnv = $env + ['OPNMGR_ENROLL_KEY' => $key, 'ENROLL_PHP' => PHP_BINARY, 'IG_OUT' => "{$work}/enrol.json"];
$r = ig_sh('cd ' . escapeshellarg($mvc) . ' && . ' . escapeshellarg($fn) . '; opnmgr_enroll_with_plugin', $enrolEnv);
$seen = json_decode((string)@file_get_contents("{$work}/enrol.json"), true) ?: [];
T::ok($r['rc'] === 0 && str_starts_with(trim($r['out']), 'OK Enrollment successful'), 'the plugin\'s enrollAction() runs through the MVC bootstrap: ' . trim($r['out']));
T::ok(($seen['method'] ?? '') === 'POST' && ($seen['key'] ?? '') === $key, 'as a POST with the key, exactly as the Enroll button sends it');
T::ok(!empty($seen['request_service']), 'with a request service registered for the controller');
$r = ig_sh('cd ' . escapeshellarg($mvc) . ' && . ' . escapeshellarg($fn) . '; opnmgr_enroll_with_plugin', $enrolEnv + ['IG_FAIL' => '1']);
T::ok($r['rc'] === 1 && trim($r['out']) === 'ERROR Enrollment rejected: Token expired', 'a rejected key is reported on one line, exit 1');
$src = (string)file_get_contents($INSTALLER);
T::ok(str_contains($src, 'exit 3') && str_contains($src, 'Services > OPNManager Agent >'), 'the installer then exits 3 and points at the GUI step (the plugin stays installed)');
T::ok(str_contains($src, 'if [ -n "$OPNMGR_ENROLL_KEY" ]; then') && str_contains($src, 'Quick Setup (Recommended):'), 'without a key it behaves as before');

// ===========================================================================
T::group('OPNsense uninstaller under a fake root');

function ig_opn_root(string $name): string {
    global $work;
    $r = "{$work}/roots/{$name}";
    ig_write("{$r}/usr/local/sbin/opnsense-version", "#!/bin/sh\necho OPNsense 26.7\n", 0755);
    foreach (['usr/local/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/IndexController.php', 'usr/local/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/OPNManagerAgent.xml',
              'usr/local/opnsense/mvc/app/views/OPNsense/OPNManagerAgent/index.volt', 'usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh',
              'usr/local/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf', 'usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc',
              'usr/local/etc/rc.d/opnmanager_agent', 'usr/local/etc/opnmanager_hardware_id', 'usr/local/etc/opnmanager_api_key', 'usr/local/etc/opnmanager_api_secret',
              'usr/local/etc/opnmanager_release_pubkey', 'var/db/opnmanager_agent/enrolment_proof', 'var/log/opnmanager_agent.log', 'var/log/opnmanager_enrollment.log',
              'var/run/opnmanager_agent.pid', 'usr/local/opnmgr/bin/speedtest', 'usr/local/opnsense/mvc/app/models/OPNsense/Other/Keep.xml'] as $f) {
        ig_write("{$r}/{$f}", "x\n");
    }
    ig_write("{$r}/conf/config.xml", "<?xml version=\"1.0\"?>\n<opnsense>\n  <system><hostname>fw</hostname></system>\n  <OPNsense>\n    <opnmanageragent>\n      <general><serverUrl>https://manager.test</serverUrl></general>\n    </opnmanageragent>\n  </OPNsense>\n</opnsense>\n");
    ig_write("{$r}/root/.ssh/authorized_keys", "ssh-ed25519 AAAA opnmanager@manager.test\n");
    ig_write("{$r}/usr/local/etc/rc.configure_plugins", "#!/bin/sh\necho rc.configure_plugins >> {$work}/calls.log\n", 0755);
    ig_write("{$r}/usr/local/etc/rc.restart_webgui", "#!/bin/sh\necho rc.restart_webgui >> {$work}/calls.log\n", 0755);
    return $r;
}
$ubin = $work . '/ubin';
foreach (['service', 'sysrc', 'pkill', 'configctl', 'php', 'sleep'] as $c) {
    ig_write("{$ubin}/{$c}", "#!/bin/sh\necho \"{$c} \$*\" >> {$work}/calls.log\n", 0755);
}
ig_write("{$ubin}/id", "#!/bin/sh\necho 0\n", 0755);
ig_write("{$ubin}/crontab", "#!/bin/sh\nif [ \"\$1\" = -l ]; then cat {$work}/crontab; else cat > {$work}/crontab.new; mv {$work}/crontab.new {$work}/crontab; fi\n", 0755);
// FreeBSD sed -i '' (no backup suffix), on GNU sed.
ig_write("{$ubin}/sed", "#!/bin/sh\nif [ \"\$1\" = -i ] && [ \"\$2\" = '' ]; then shift 2; exec /bin/sed -i \"\$@\"; fi\nexec /bin/sed \"\$@\"\n", 0755);
file_put_contents("{$work}/crontab", "*/5 * * * * /usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/watchdog.sh >/dev/null 2>&1\n0 3 * * * /root/backup.sh\n");
$uenv = ['PATH' => "{$ubin}:/usr/bin:/bin", 'HOME' => $work];

$root = ig_opn_root('opn');
$r = ig_sh('sh ' . escapeshellarg($UNINSTALL), $uenv + ['OPNMGR_PREFIX' => $root]);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'Re-run with --yes') && is_file("{$root}/usr/local/etc/rc.d/opnmanager_agent"),
      'piped or scripted without --yes it refuses (no one to confirm) and removes nothing');
$r = ig_sh('sh ' . escapeshellarg($UNINSTALL) . ' --yes', $uenv + ['OPNMGR_PREFIX' => $root]);
T::eq(0, $r['rc'], '--yes uninstalls: ' . substr(str_replace("\n", ' | ', $r['out']), -100));
$left = [];
foreach (['usr/local/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent', 'usr/local/opnsense/mvc/app/models/OPNsense/OPNManagerAgent',
          'usr/local/opnsense/mvc/app/views/OPNsense/OPNManagerAgent', 'usr/local/opnsense/scripts/OPNsense/OPNManagerAgent',
          'usr/local/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf', 'usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc',
          'usr/local/etc/rc.d/opnmanager_agent', 'usr/local/etc/opnmanager_hardware_id', 'usr/local/etc/opnmanager_api_key',
          'usr/local/etc/opnmanager_api_secret', 'usr/local/etc/opnmanager_release_pubkey', 'var/db/opnmanager_agent', 'var/log/opnmanager_agent.log',
          'var/log/opnmanager_enrollment.log', 'var/run/opnmanager_agent.pid', 'usr/local/opnmgr'] as $p) {
    if (file_exists("{$root}/{$p}")) { $left[] = $p; }
}
T::eq([], $left, 'plugin, rc.d script, identity, credentials, release key, enrolment proof, state, speed-test binary and logs are removed');
T::ok(is_file("{$root}/usr/local/opnsense/mvc/app/models/OPNsense/Other/Keep.xml"), 'other plugins\' files are not touched');
$cfg = (string)file_get_contents("{$root}/conf/config.xml");
T::ok(!str_contains($cfg, 'opnmanageragent') && str_contains($cfg, '<hostname>fw</hostname>'), 'config.xml loses only the plugin\'s own section');
T::ok(str_contains((string)@file_get_contents("{$root}/conf/config.xml.before_opnmanager_removal"), '<opnmanageragent>'), 'after a backup');
$cron = (string)file_get_contents("{$work}/crontab");
T::ok(!str_contains($cron, 'watchdog.sh') && str_contains($cron, '/root/backup.sh'), 'the watchdog cron entry goes, others stay');
$calls = (string)@file_get_contents("{$work}/calls.log");
T::ok(str_contains($calls, 'service opnmanager_agent stop') && str_contains($calls, 'sysrc -x opnmanager_agent_enable') && str_contains($calls, 'rc.restart_webgui'),
      'the service is stopped, unregistered, and the GUI restarted');
T::ok(str_contains($r['out'], 'authorized_keys still holds the manager\'s SSH key') && is_file("{$root}/root/.ssh/authorized_keys"),
      'the manager\'s SSH key is left, and it says so');
$pf = "{$work}/roots/pf";
ig_write("{$pf}/etc/inc/globals.inc", "'xml_rootobj' => 'pfsense',\n");
ig_write("{$pf}/usr/local/etc/opnmanager_api_key", "KEY\n");
$r = ig_sh('sh ' . escapeshellarg($UNINSTALL) . ' --yes', $uenv + ['OPNMGR_PREFIX' => $pf]);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'This is not OPNsense') && is_file("{$pf}/usr/local/etc/opnmanager_api_key"),
      'on a host that is not OPNsense it refuses and removes nothing');

// ===========================================================================
T::group('Add Firewall: install guide and commands');

function ig_user(string $role, ?int $customerId = null): array {
    global $made;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__iguide_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    if ($customerId !== null) {
        db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$uid, $customerId]);
    }
    return ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('a', 64)];
}
function ig_fw(string $hostname, string $status, ?int $customerId, bool $checkedIn = false): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, status, customer_id, last_checkin) VALUES (?, "0.0.0.0", ?, ?, ' . ($checkedIn ? 'NOW()' : 'NULL') . ')')
        ->execute([$hostname, $status, $customerId]);
    $id = (int)db()->lastInsertId();
    $made['firewalls'][] = $id;
    return $id;
}
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__iguide_cust_' . bin2hex(random_bytes(3))]);
$custA = (int)db()->lastInsertId();
$made['customers'][] = $custA;
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__iguide_cust_' . bin2hex(random_bytes(3))]);
$custB = (int)db()->lastInsertId();
$made['customers'][] = $custB;

$admin = ig_user('admin');
$tech  = ig_user('technician', $custA);
$ro    = ig_user('readonly');
$evil  = '<img src=x onerror=alert(1)>&"\'';
$pend  = ig_fw($evil, 'pending', $custA);
$other = ig_fw('__iguide_other', 'pending', $custB);
$live  = ig_fw('__iguide_live', 'online', $custA, true);

$page = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $admin]);
$b = $page['body'];
T::eq(200, $page['status'], 'Add Firewall renders');
T::ok(str_contains($b, 'id="install"') && str_contains($b, 'Install the agent: guide'), 'with the install guide on the page, before any firewall is created');
foreach (['guideOpnTab', 'guidePfCeTab', 'guidePfPlusTab', 'enrollOpnTab', 'enrollPfCeTab', 'enrollPfPlusTab'] as $id) {
    T::ok(str_contains($b, 'id="' . $id . '"'), "tab {$id}");
}
foreach (['Before you start', 'Check it checked in', 'Troubleshooting', 'Upgrade', 'Uninstall', 'Certificate not trusted', 'Key rejected', 'Cannot reach the manager',
          '/var/log/opnmanager_agent.log', '/var/log/opnmanager_enrollment.log', '/var/log/opnmgr_agent.log', 'console option 8', 'Diagnostics &rarr; Command Prompt'] as $t) {
    T::ok(str_contains($b, $t), "the guide covers: {$t}");
}
T::ok(str_contains($b, 'fetch -o /tmp/uninstall_opnmanager_agent.sh https://manager.test/downloads/plugins/uninstall_opnmanager_agent.sh' . "\n" . 'sh /tmp/uninstall_opnmanager_agent.sh --yes'),
      'OPNsense uninstall: the tracked uninstaller, with --yes');
T::ok(str_contains($b, 'fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh | sh -s -- --uninstall'), 'pfSense uninstall: the installer\'s --uninstall');
T::ok(!preg_match('/opnagent\b|service opnagent|pkg remove/', $b), 'the old uninstall box with names that never existed is gone');
T::ok(!str_contains($b, 'platform_compatibility'), 'no link to the removed Compatibility page');
preg_match('#<code class="d-block p-2 my-1 border rounded">(fetch -o - [^<]+)</code>#', $b, $m);
$first = html_entity_decode($m[1] ?? '', ENT_QUOTES);
T::eq('fetch -o - https://manager.test/downloads/plugins/install_opnmanager_agent.sh | env OPNMGR_BASE_URL=https://manager.test OPNMGR_AGENT_SHA256=' . $opnReady['sha256'] . ' sh',
      $first, 'the first command is the OPNsense one, valid as shown (installs; the key is added once issued)');
T::ok(str_contains($b, 'data-install-fetch="fetch -o - https://manager.test/downloads/plugins/install_opnmanager_agent.sh" data-install-env="'
      . htmlspecialchars((string)json_encode(['OPNMGR_BASE_URL=https://manager.test', 'OPNMGR_AGENT_SHA256=' . $opnReady['sha256']]), ENT_QUOTES) . '"'),
      'and carries the pieces the browser adds the key to');
T::ok(substr_count($b, 'data-install-fetch="fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh"') === 2, 'as do the pfSense CE and Plus commands');
T::ok(str_contains($b, '<pre class="p-2 border rounded" tabindex="0" role="region" aria-label="OPNsense install command">fetch -o - https://manager.test/downloads/plugins/install_opnmanager_agent.sh | env OPNMGR_BASE_URL=https://manager.test OPNMGR_AGENT_SHA256='
      . $opnReady['sha256'] . ' OPNMGR_ENROLL_KEY=&#039;&lt;enrollment key from Add Firewall&gt;&#039; sh</pre>'), 'the keyboard-accessible OPNsense region shows where the key goes, escaped');
T::ok(str_contains($b, '<script src="/assets/js/agent_install.js'), 'and loads the script that adds it');

$page = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'get' => ['firewall' => $pend], 'session' => $admin]);
T::ok(str_contains($page['body'], 'Install the agent on &lt;img src=x onerror=alert(1)&gt;&amp;&quot;&#039;') && !str_contains($page['body'], $evil),
      '?firewall=N: a card for that firewall, hostname escaped');
T::ok(str_contains($page['body'], 'id="enrolExistingBtn"') && str_contains($page['body'], 'data-firewall-id="' . $pend . '"'), 'with a button that issues its key');
$r = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $tech]);
T::ok(!str_contains($r['body'], 'Install the agent: guide'), 'a technician is not shown Add Firewall (administrators only)');

// ===========================================================================
T::group('A firewall that has never checked in');

$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $pend], 'session' => $admin]);
T::ok(str_contains($d['body'], 'This firewall has not checked in yet.'), 'its page says so');
T::ok(str_contains($d['body'], 'data-enroll-firewall="' . $pend . '"') && str_contains($d['body'], 'data-csrf="' . str_repeat('a', 64) . '"'),
      'with a button that issues a fresh key (CSRF token on it)');
T::ok(str_contains($d['body'], 'href="/add_firewall_page.php?firewall=' . $pend . '#install"'), 'and, for an administrator, a link to Add Firewall\'s guide for it');
T::ok(substr_count($d['body'], 'data-install-fetch=') === 2, 'and the OPNsense and pfSense commands the key is added to');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $pend], 'session' => $tech]);
T::ok(str_contains($d['body'], 'data-enroll-firewall="' . $pend . '"') && !str_contains($d['body'], 'add_firewall_page.php?firewall='),
      'a technician in scope gets the button, not the administrators\' page link');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $pend], 'session' => $ro]);
T::ok(str_contains($d['body'], 'This firewall has not checked in yet.') && !str_contains($d['body'], 'data-enroll-firewall='), 'read-only: the notice, no button');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $other], 'session' => $tech]);
T::ok($d['status'] === 404 && !str_contains($d['body'], 'data-enroll-firewall'), 'another customer\'s firewall: not found');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $live], 'session' => $admin]);
T::ok(!str_contains($d['body'], 'This firewall has not checked in yet.'), 'a firewall that checks in shows no notice');

$csrf = str_repeat('a', 64);
$r = call_endpoint('api/enrollment_key.php', ['session' => $tech, 'body' => ['firewall_id' => $pend, 'csrf' => $csrf]]);
$k = json_decode(base64_decode((string)($r['json']['enrollment_key'] ?? ''), true) ?: 'null', true);
T::ok(!empty($r['json']['success']) && preg_match('/^[0-9a-f]{64}$/', (string)($k['token'] ?? '')) === 1, 'the key API issues a technician in scope a key');
$r = call_endpoint('api/enrollment_key.php', ['session' => $tech, 'body' => ['firewall_id' => $other, 'csrf' => $csrf]]);
T::eq(404, $r['status'], 'not for another customer\'s firewall');
$r = call_endpoint('api/enrollment_key.php', ['session' => $ro, 'body' => ['firewall_id' => $pend, 'csrf' => $csrf]]);
T::eq(403, $r['status'], 'not for a read-only user');
$r = call_endpoint('api/enrollment_key.php', ['session' => $admin, 'body' => ['firewall_id' => $pend, 'csrf' => str_repeat('b', 64)]]);
T::eq(403, $r['status'], 'not without the CSRF token');

exit(T::summary());
