<?php
/**
 * pfSense agent install, at parity with OPNsense (inc/pfsense_agent_package.php,
 * downloads/pfsense/install_opnmgr_agent_pfsense.sh).
 *
 *   1. Build and stage: reproducible build, inspection, signed release records,
 *      local builds, adoption of an unrecorded package that matches the source,
 *      never replacing different bytes, readiness and its failures, the CLI.
 *   2. The signed downloads/manifest.json covers the pfSense package and installer;
 *      the installer is tracked in git, the package is not; deploy.sh keeps records.
 *   3. The installer, run with sh under a fake root (OPNMGR_PREFIX) with stubbed
 *      fetch, sha256, id, PHP and rc.d script: install, upgrade (identity,
 *      credentials and settings kept), checksum mismatch refused with nothing
 *      changed, OPNsense and non-pfSense hosts refused, verify-only, uninstall
 *      (everything removed, config.xml untouched).
 *   4. Add Firewall, Settings and a pfSense firewall's page show the right command
 *      per platform, escaped, only to administrators, or the reason and the fix.
 *
 * No pfSense device is involved: this proves the scripts and the manager, not
 * behaviour on pfSense (roadmap testing.pfsense_lab).
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pfsense_install_test.php
 */

require_once __DIR__ . '/bootstrap.php';

$work = sys_get_temp_dir() . '/opnmgr-pfinstall-' . bin2hex(random_bytes(4));
mkdir($work, 0700, true);
$made = ['users' => [], 'firewalls' => []];
register_shutdown_function(function () use ($work, &$made) {
    exec('rm -rf ' . escapeshellarg($work));
    try {
        foreach ($made['firewalls'] as $id) { db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]); }
        foreach ($made['users'] as $id) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]); }
    } catch (Throwable $e) {
    }
});

$kp     = sodium_crypto_sign_keypair();
$secret = sodium_crypto_sign_secretkey($kp);
$keys   = $work . '/keys.pub';
file_put_contents($keys, "# test\n" . base64_encode(sodium_crypto_sign_publickey($kp)) . "\n");
putenv('OPNMGR_AGENT_RELEASE_KEYS_FILE=' . $keys);
putenv('OPNMGR_AGENT_RELEASE_PUBKEYS=');
putenv('OPNMGR_AGENT_PACKAGE_DIR=' . $work . '/opn-empty');   // the OPNsense package is not staged in this suite
putenv('APP_URL=https://manager.test');
$stage = $work . '/stage';
putenv('OPNMGR_PFSENSE_PACKAGE_DIR=' . $stage);

require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/pfsense_agent_package.php';
require_once TEST_ROOT . '/inc/release_manifest.php';

$V         = PFSENSE_AGENT_VERSION;
$PKG       = pfsense_package_name($V);
$REC       = pfsense_release_record_name($V);
$INSTALLER = TEST_ROOT . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh';

function pi_build(string $dir): string {
    exec('OUT_DIR=' . escapeshellarg($dir) . ' sh ' . escapeshellarg(TEST_ROOT . '/scripts/build_pfsense_agent_package.sh') . ' 2>&1', $o, $rc);
    return $rc === 0 ? $dir . '/' . pfsense_package_name(PFSENSE_AGENT_VERSION) : '';
}
function pi_stage(string $args, array $env = []): array {
    $prefix = '';
    foreach ($env as $k => $v) { $prefix .= $k . '=' . escapeshellarg($v) . ' '; }
    exec($prefix . 'php ' . escapeshellarg(TEST_ROOT . '/scripts/stage_agent_package.php') . ' ' . $args . ' 2>&1', $o, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $o)];
}
function pi_write(string $path, string $data, int $mode = 0644): void {
    @mkdir(dirname($path), 0755, true);
    file_put_contents($path, $data);
    chmod($path, $mode);
}
/** A tar.gz of the given name => contents (all regular files unless a value is ['link' => target]). */
function pi_pack(string $out, array $files): void {
    $d = $out . '.d';
    @mkdir($d, 0755, true);
    foreach ($files as $name => $data) {
        is_array($data) ? symlink($data['link'], "{$d}/{$name}") : pi_write("{$d}/{$name}", $data, str_ends_with($name, '.sh') ? 0755 : 0644);
    }
    exec('tar czf ' . escapeshellarg($out) . ' -C ' . escapeshellarg($d) . ' ' . implode(' ', array_map('escapeshellarg', array_keys($files))));
    exec('rm -rf ' . escapeshellarg($d));
}

// ===========================================================================
T::group('Build and inspect');

$rel = $work . '/release';
$pkg = pi_build($rel);
T::ok($pkg !== '' && is_file($pkg), 'the pfSense agent builds from agent/pfsense/');
$again = pi_build($work . '/rebuild');
T::eq(hash_file('sha256', $pkg), $again !== '' ? hash_file('sha256', $again) : '', 'the build is reproducible (identical bytes)');
$r = pi_build($rel);
T::eq('', $r, 'building over an existing package is refused');
T::ok(is_file($pkg) && hash_file('sha256', $pkg) === hash_file('sha256', $again), 'and the package is left as it was');

$i = pfsense_package_inspect($pkg);
T::ok($i['ok'] && $i['agent_version'] === $V, "inspection reads agent {$V}");
T::eq(['opnmanager_agent.inc', 'opnmanager_agent.widget.php', 'opnmgr_agent.rc', 'opnmgr_agent.sh', 'opnmgr_collect.php', 'opnmgr_status.php', 'status_opnmanager_agent.php'],
      $i['files'] ?? null, 'the package is exactly the agent files and, since 1.0.5, the status page files');
T::eq('incompatible_platform', agent_package_inspect($pkg)['code'], 'the OPNsense path refuses the pfSense package');

$opnDir = $work . '/opnbuild';
exec('OUT_DIR=' . escapeshellarg($opnDir) . ' sh ' . escapeshellarg(TEST_ROOT . '/scripts/build_agent_package.sh') . ' 2>&1', $o, $rc);
$opnPkg = $opnDir . '/' . agent_package_name(AGENT_VERSION);
T::eq('incompatible_platform', is_file($opnPkg) ? pfsense_package_inspect($opnPkg)['code'] : 'no build', 'the pfSense path refuses the OPNsense package');

$agentSrc = (string)file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_agent.sh');
$collect  = (string)file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_collect.php');
$rcSrc    = (string)file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_agent.rc');
// 1.0.5: the status page files, in every complete package below.
$gui = [];
foreach (['opnmgr_status.php', 'opnmanager_agent.widget.php', 'opnmanager_agent.inc', 'status_opnmanager_agent.php'] as $g) {
    $gui[$g] = (string)file_get_contents(TEST_ROOT . '/agent/pfsense/' . $g);
}
pi_pack($work . '/extra.tar.gz', ['opnmgr_agent.sh' => $agentSrc, 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => $rcSrc, 'evil.sh' => "#!/bin/sh\n"] + $gui);
T::eq('package_invalid', pfsense_package_inspect($work . '/extra.tar.gz')['code'], 'an unexpected file is refused');
pi_pack($work . '/link.tar.gz', ['opnmgr_agent.sh' => $agentSrc, 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => ['link' => '/etc/passwd']] + $gui);
T::eq('package_invalid', pfsense_package_inspect($work . '/link.tar.gz')['code'], 'a symlink is refused');
pi_pack($work . '/missing.tar.gz', ['opnmgr_agent.sh' => $agentSrc, 'opnmgr_collect.php' => $collect]);
T::eq('package_invalid', pfsense_package_inspect($work . '/missing.tar.gz')['code'], 'a missing file is refused');
file_put_contents($work . '/notgz.tar.gz', 'not a package');
T::eq('package_corrupted', pfsense_package_inspect($work . '/notgz.tar.gz')['code'], 'a file that is not gzip is refused');

// ===========================================================================
T::group('Signed release records');

$signed = pfsense_release_sign($pkg, $secret);
T::ok($signed['ok'], 'the package signs');
file_put_contents("{$rel}/{$REC}", json_encode($signed['envelope'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
$body = json_decode($signed['envelope']['body'] ?? '{}', true);
T::eq('pfsense', $body['platform'] ?? null, 'the record says platform pfsense');
T::ok(pfsense_package_verify_pair($pkg, $signed['envelope'])['ok'], 'and verifies with the pinned key');
T::eq('incompatible_platform', agent_release_verify($signed['envelope'])['code'], 'the OPNsense path refuses a pfSense record');
$opnRecord = $signed['envelope'];
$b2 = $body; $b2['platform'] = 'opnsense';
$opnRecord['body'] = json_encode($b2, JSON_UNESCAPED_SLASHES);
$opnRecord['signature'] = base64_encode(sodium_crypto_sign_detached($opnRecord['body'], $secret));
T::eq('incompatible_platform', pfsense_package_verify_pair($pkg, $opnRecord)['code'], 'a validly signed OPNsense record is refused for pfSense');
$tampered = $signed['envelope'];
$tampered['body'] = str_replace($body['sha256'], str_repeat('0', 64), $tampered['body']);
T::eq('signature_invalid', pfsense_package_verify_pair($pkg, $tampered)['code'], 'an altered record is refused');
$other = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
T::eq('untrusted_key', pfsense_package_verify_pair($pkg, pfsense_release_sign($pkg, $other)['envelope'])['code'], 'a record signed by another key is refused');
$cli = [];
exec('OPNMGR_AGENT_RELEASE_KEY=' . escapeshellarg(base64_encode($secret)) . ' php ' . escapeshellarg(TEST_ROOT . '/scripts/sign_agent_release.php')
    . ' --sign ' . escapeshellarg($pkg) . ' --platform pfsense --out ' . escapeshellarg($work . '/cli.json') . ' 2>&1', $cli, $rc);
T::ok($rc === 0 && is_file($work . '/cli.json'), 'sign_agent_release.php --platform pfsense signs: ' . implode(' ', array_slice($cli, -1)));
$cli = [];
exec('php ' . escapeshellarg(TEST_ROOT . '/scripts/sign_agent_release.php') . ' --verify ' . escapeshellarg($pkg) . ' '
    . escapeshellarg($work . '/cli.json') . ' --platform pfsense 2>&1', $cli, $rc);
T::ok($rc === 0 && str_contains(implode("\n", $cli), "OK  agent {$V}"), 'and --verify accepts it as a manager would');

// ===========================================================================
T::group('Readiness and staging');

$r = pfsense_package_readiness();
T::eq('installer_missing', $r['code'], 'no installer in the package directory: installer_missing');
mkdir($stage);
copy($INSTALLER, $stage . '/install_opnmgr_agent_pfsense.sh');
$r = pfsense_package_readiness();
T::eq('not_staged', $r['code'], 'installer only: not_staged');
T::ok(str_contains($r['error'], "pfSense agent {$V} is not staged"), 'the message names the version');
T::ok(str_contains(implode(' ', $r['remediation']), 'stage_agent_package.php --platform pfsense --build-local'), 'and gives the command that fixes it');
$cmd = pfsense_install_command();
T::ok(!$cmd['ok'] && $cmd['command'] === '' && $cmd['code'] === 'not_staged', 'no install command is produced');

$s = pi_stage('--platform pfsense --status');
T::ok($s['rc'] === 1 && str_contains($s['out'], 'NOT READY [not_staged]') && str_contains($s['out'], 'What to do'), '--platform pfsense --status reports it, exit 1');
$s = pi_stage('--status');
T::ok(str_contains($s['out'], 'pfSense: NOT READY [not_staged]'), 'plain --status reports the pfSense package too');

$s = pi_stage('--platform pfsense --import ' . escapeshellarg($rel));
T::ok($s['rc'] === 0 && str_contains($s['out'], "READY: pfSense agent {$V} staged (signed-release)"), '--import stages a signed release: ' . strtok($s['out'], "\n"));
$sha = hash_file('sha256', $pkg);
T::ok(is_file("{$stage}/{$PKG}") && is_file("{$stage}/{$REC}"), 'the package and its record are staged together');
T::eq("{$sha}  {$PKG}\n", (string)@file_get_contents("{$stage}/{$PKG}.sha256"), 'with a .sha256 file beside it');
$ready = pfsense_package_readiness();
T::ok($ready['ok'] && $ready['source'] === 'signed-release' && $ready['sha256'] === $sha, 'readiness: ready, signed-release, with the checksum');
$cmd = pfsense_install_command(['enroll_key' => "abc+/=';rm -rf / #\$(id)`x`", 'hardware_id' => str_repeat('a1', 16)]);
T::eq("fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh | env OPNMGR_BASE_URL=https://manager.test "
    . "OPNMGR_AGENT_SHA256={$sha} OPNMGR_HARDWARE_ID=" . str_repeat('a1', 16) . " OPNMGR_ENROLL_KEY='abc+/=rmrf/idx' sh", $cmd['command'],
    'the command pins the checksum and strips anything but base64 from the key');
$ml = pfsense_install_command(['multiline' => true]);
T::ok(str_contains($ml['command'], " \\\n  | env OPNMGR_BASE_URL=https://manager.test \\\n        OPNMGR_AGENT_SHA256={$sha} sh"), 'the multiline form for console use');
$ph = pfsense_install_command(['enroll_key_placeholder' => true]);
T::ok(str_ends_with($ph['command'], "OPNMGR_ENROLL_KEY='<enrollment key from Add Firewall>' sh"), 'Settings: a single-quoted placeholder the installer refuses as a key');

$s = pi_stage('--platform pfsense --import ' . escapeshellarg($rel));
T::ok($s['rc'] === 0 && str_contains($s['out'], 'already staged') === false && str_contains($s['out'], 'READY'), 'importing the same release again is idempotent');

$wrong = $work . '/wrong';
mkdir($wrong);
pi_pack("{$wrong}/{$PKG}", ['opnmgr_agent.sh' => $agentSrc . "\n# different\n", 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => $rcSrc] + $gui);
$ws = pfsense_release_sign("{$wrong}/{$PKG}", $secret);
file_put_contents("{$wrong}/{$REC}", json_encode($ws['envelope']));
$s = pi_stage('--platform pfsense --import ' . escapeshellarg($wrong));
T::ok($s['rc'] === 1 && str_contains($s['out'], 'conflict'), 'different bytes for a staged version are a conflict');
T::eq($sha, hash_file('sha256', "{$stage}/{$PKG}"), 'and the staged package is left in place');

$fh = fopen("{$stage}/{$PKG}", 'r+'); fseek($fh, 100); fwrite($fh, 'X'); fclose($fh);
T::eq('package_corrupted', pfsense_package_readiness()['code'], 'a staged package changed afterwards: package_corrupted');
T::ok(!pfsense_install_command()['ok'], 'and no command is shown for it');

$bad = $stage . '/install_opnmgr_agent_pfsense.sh';
file_put_contents($bad, preg_replace('/^AGENT_PKG_VERSION="[^"]+"/m', 'AGENT_PKG_VERSION="0.0.1"', (string)file_get_contents($INSTALLER)));
T::eq('installer_mismatch', pfsense_package_readiness()['code'], 'an installer for another version: installer_mismatch');

// Local build into a fresh directory.
$stage2 = $work . '/stage2';
mkdir($stage2);
copy($INSTALLER, $stage2 . '/install_opnmgr_agent_pfsense.sh');
$s = pi_stage('--platform pfsense --build-local', ['OPNMGR_PFSENSE_PACKAGE_DIR' => $stage2]);
T::ok($s['rc'] === 0 && str_contains($s['out'], "READY: pfSense agent {$V} staged (local-build)"), '--build-local builds and stages from the tracked source');
T::eq($sha, (string)@hash_file('sha256', "{$stage2}/{$PKG}"), 'producing the same bytes as the release build');
T::ok(is_file("{$stage2}/" . pfsense_local_record_name($V)) && is_file("{$stage2}/{$PKG}.sha256"), 'with a local record and a .sha256 file');
T::eq('local-build', pfsense_package_readiness($stage2)['source'] ?? null, 'readiness says local-build');

// Adoption: an unrecorded package matching the source is adopted as is; one that differs is not.
$stage3 = $work . '/stage3';
mkdir($stage3);
copy($INSTALLER, $stage3 . '/install_opnmgr_agent_pfsense.sh');
pi_pack("{$stage3}/{$PKG}", ['opnmgr_agent.sh' => $agentSrc, 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => $rcSrc] + $gui);
$hand = hash_file('sha256', "{$stage3}/{$PKG}");
T::eq('unverified', pfsense_package_readiness($stage3)['code'], 'a package copied in by hand: unverified');
$s = pi_stage('--platform pfsense', ['OPNMGR_PFSENSE_PACKAGE_DIR' => $stage3]);
T::ok($s['rc'] === 0 && str_contains($s['out'], '(adopted-matches-source)'), 'same contents as the source: adopted as is');
T::eq($hand, hash_file('sha256', "{$stage3}/{$PKG}"), 'byte for byte');
$stage4 = $work . '/stage4';
mkdir($stage4);
copy($INSTALLER, $stage4 . '/install_opnmgr_agent_pfsense.sh');
copy("{$wrong}/{$PKG}", "{$stage4}/{$PKG}");
$s = pi_stage('--platform pfsense', ['OPNMGR_PFSENSE_PACKAGE_DIR' => $stage4]);
T::ok($s['rc'] === 1 && str_contains($s['out'], 'differs from what the tracked source builds'), 'different contents: refused, left in place');
T::ok(!is_file("{$stage4}/" . pfsense_local_record_name($V)), 'and not recorded');

// The release download path, from a local "release" server.
$stage5 = $work . '/stage5';
mkdir($stage5);
copy($INSTALLER, $stage5 . '/install_opnmgr_agent_pfsense.sh');
$port = (function () { $s = stream_socket_server('tcp://127.0.0.1:0'); $p = (int)substr(strrchr(stream_socket_get_name($s, false), ':'), 1); fclose($s); return $p; })();
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", '-t', $rel], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
for ($n = 0; $n < 50 && !@fsockopen('127.0.0.1', $port); $n++) { usleep(100000); }
$s = pi_stage('--platform pfsense', ['OPNMGR_PFSENSE_PACKAGE_DIR' => $stage5, 'OPNMGR_AGENT_RELEASE_URL' => "http://127.0.0.1:{$port}"]);
T::ok($s['rc'] === 0 && str_contains($s['out'], 'staged (signed-release)'), 'with no option it downloads and verifies the signed release');
$stage6 = $work . '/stage6';
mkdir($stage6);
copy($INSTALLER, $stage6 . '/install_opnmgr_agent_pfsense.sh');
$s = pi_stage('--platform pfsense', ['OPNMGR_PFSENSE_PACKAGE_DIR' => $stage6, 'OPNMGR_AGENT_RELEASE_URL' => "http://127.0.0.1:{$port}/none"]);
T::ok($s['rc'] === 1 && str_contains($s['out'], 'release_missing') && str_contains($s['out'], '--build-local'), 'a release without the pfSense package points at --build-local');
proc_terminate($srv);

// ===========================================================================
T::group('Manifest, git and deploy');

$dl = $work . '/downloads';
mkdir($dl . '/pfsense', 0755, true);
copy("{$stage2}/{$PKG}", "{$dl}/pfsense/{$PKG}");
copy($INSTALLER, "{$dl}/pfsense/install_opnmgr_agent_pfsense.sh");
$m = build_release_manifest($dl);
T::eq($sha, $m['artifacts']["pfsense/{$PKG}"]['sha256'] ?? null, 'the release manifest lists the pfSense package with its checksum');
T::eq($V, $m['artifacts']["pfsense/{$PKG}"]['version'] ?? null, 'and its version');
T::eq(hash_file('sha256', $INSTALLER), $m['artifacts']['pfsense/install_opnmgr_agent_pfsense.sh']['sha256'] ?? null, 'and the pfSense installer');
T::eq($V, $m['artifacts']['pfsense/install_opnmgr_agent_pfsense.sh']['version'] ?? null, 'whose version is read from AGENT_PKG_VERSION');
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode(sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair())));
$env = sign_release_manifest($m)['envelope'] ?? [];
$ver = verify_release_manifest($env, release_public_key_b64());
T::ok($ver['ok'] && isset($ver['manifest']['artifacts']["pfsense/{$PKG}"]), 'the signed manifest verifies and covers it');
putenv('OPNMGR_RELEASE_SIGNING_KEY');

exec('git -C ' . escapeshellarg(TEST_ROOT) . ' ls-files --error-unmatch downloads/pfsense/install_opnmgr_agent_pfsense.sh 2>&1', $o, $tracked);
T::eq(0, $tracked, 'the pfSense installer is tracked in git');
$ignored = 0;
foreach ([$PKG, pfsense_local_record_name($V), $REC, "{$PKG}.sha256"] as $f) {
    exec('git -C ' . escapeshellarg(TEST_ROOT) . " check-ignore -q downloads/pfsense/{$f}", $o, $ign);
    $ignored += $ign === 0 ? 1 : 0;
}
T::eq(4, $ignored, 'staged packages, records and .sha256 files are not');
exec('git -C ' . escapeshellarg(TEST_ROOT) . ' check-ignore -q downloads/pfsense/install_opnmgr_agent_pfsense.sh', $o, $ign2);
T::eq(1, $ign2, 'the installer is not ignored');
$deploy = (string)file_get_contents(TEST_ROOT . '/scripts/deploy.sh');
T::ok(str_contains($deploy, "--exclude='/downloads/pfsense/*.local.json'") && str_contains($deploy, "--exclude='/downloads/manifest.json'"),
      'deploy.sh keeps production\'s pfSense records and manifest');
// check_versions.php covers every pfSense version reference: run it on a copy of the files it reads.
$cv = $work . '/cv';
foreach (['scripts/check_versions.php', 'VERSION', 'README.md', 'CHANGELOG.md', 'inc/version.php', 'docs/PLATFORMS.md',
          'agent/pfsense/opnmgr_agent.sh', 'downloads/pfsense/install_opnmgr_agent_pfsense.sh', 'downloads/plugins/install_opnmanager_agent.sh',
          'plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh'] as $f) {
    pi_write("{$cv}/{$f}", (string)file_get_contents(TEST_ROOT . '/' . $f));
}
exec('php ' . escapeshellarg("{$cv}/scripts/check_versions.php") . ' 2>&1', $o1, $rc1);
T::ok($rc1 === 0 && str_contains(implode("\n", $o1), "pfSense AGENT_PKG_VERSION = {$V}"), 'check_versions.php passes and checks the pfSense references');
file_put_contents("{$cv}/README.md", str_replace("| pfSense agent | v{$V} |", '| pfSense agent | v1.0.0 |', (string)file_get_contents("{$cv}/README.md")));
file_put_contents("{$cv}/downloads/pfsense/install_opnmgr_agent_pfsense.sh",
    preg_replace('/^AGENT_PKG_VERSION="[^"]+"/m', 'AGENT_PKG_VERSION="0.9.0"', (string)file_get_contents("{$cv}/downloads/pfsense/install_opnmgr_agent_pfsense.sh")));
exec('php ' . escapeshellarg("{$cv}/scripts/check_versions.php") . ' 2>&1', $o2, $rc2);
$o2 = implode("\n", $o2);
T::ok($rc2 === 1 && str_contains($o2, 'compatibility table pfSense agent is 1.0.0') && str_contains($o2, 'AGENT_PKG_VERSION is 0.9.0'),
      'and fails when the README table or the installer drifts (the README said v1.0.0 for 1.0.2)');
unlink("{$cv}/downloads/pfsense/install_opnmgr_agent_pfsense.sh");
exec('php ' . escapeshellarg("{$cv}/scripts/check_versions.php") . ' 2>&1', $o3, $rc3);
T::ok($rc3 === 1 && str_contains(implode("\n", $o3), 'could not find pfSense AGENT_PKG_VERSION'), 'and when the installer is missing');

$checkin = (string)file_get_contents(TEST_ROOT . '/agent_checkin.php');
$fn = substr($checkin, (int)strpos($checkin, 'function checkPfsenseAgentUpdate'));
T::ok(str_contains($fn, 'pfsense_package_readiness()') && str_contains($fn, "OPNMGR_AGENT_SHA256=' . \$ready['sha256']"),
      'agent updates offered at check-in pin the staged checksum too (source check)');

// ===========================================================================
T::group('Installer: fake pfSense root');

$bin = $work . '/bin';
$srvDir = $work . '/srv';
mkdir($bin);
mkdir($srvDir . '/downloads/pfsense', 0755, true);
pi_write("{$bin}/id", "#!/bin/sh\necho 0\n", 0755);
pi_write("{$bin}/sha256", "#!/bin/sh\n[ \"\$1\" = -q ] && shift\nsha256sum \"\$1\" | cut -d' ' -f1\n", 0755);
pi_write("{$bin}/fetch", "#!/bin/sh\nout=''; url=''\nwhile [ \$# -gt 0 ]; do case \"\$1\" in -o) out=\"\$2\"; shift 2 ;; -q|--no-verify-peer) shift ;; *) url=\"\$1\"; shift ;; esac; done\n"
    . "echo \"\$url\" >> {$work}/fetch.log\nf=\"{$srvDir}/\${url#*://*/}\"\n[ -f \"\$f\" ] || exit 1\ncp \"\$f\" \"\$out\"\n", 0755);
$rcLog = $work . '/rc.log';
// The real rc script needs daemon(8); the fixture package carries one that records what it was asked to do.
$fixtureRc = "#!/bin/sh\necho \"\$1\" >> {$rcLog}\nexit 0\n";
$fixturePkg = "{$srvDir}/downloads/pfsense/{$PKG}";
pi_pack($fixturePkg, ['opnmgr_agent.sh' => $agentSrc, 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => $fixtureRc] + $gui);
$fixtureSha = hash_file('sha256', $fixturePkg);
file_put_contents("{$fixturePkg}.sha256", "{$fixtureSha}  {$PKG}\n");

function pi_root(string $name, bool $pfsense = true, bool $opnsense = false): string {
    global $work;
    $root = "{$work}/roots/{$name}";
    pi_write("{$root}/usr/local/bin/php", "#!/bin/sh\nexec " . escapeshellarg(PHP_BINARY) . " \"\$@\"\n", 0755);
    if ($pfsense) {
        pi_write("{$root}/etc/inc/globals.inc", "<?php\n\$g = array(\n    'xml_rootobj' => 'pfsense',\n);\n");
        pi_write("{$root}/etc/version", "2.7.2-RELEASE\n");
    }
    if ($opnsense) {
        pi_write("{$root}/usr/local/sbin/opnsense-version", "#!/bin/sh\necho OPNsense 26.7\n", 0755);
    }
    pi_write("{$root}/cf/conf/config.xml", "<?xml version=\"1.0\"?>\n<pfsense><version>23.3</version></pfsense>\n");
    return $root;
}
function pi_install(string $root, array $env = [], string $args = ''): array {
    global $bin, $INSTALLER, $work;
    @mkdir($work . '/tmp', 0700);
    $e = ['OPNMGR_PREFIX' => $root, 'PATH' => "{$bin}:/usr/bin:/bin", 'TMPDIR' => $work . '/tmp', 'HOME' => $work] + $env;
    $prefix = 'env -i';
    foreach ($e as $k => $v) { $prefix .= ' ' . $k . '=' . escapeshellarg($v); }
    exec($prefix . ' sh ' . escapeshellarg($INSTALLER) . ($args !== '' ? ' ' . $args : '') . ' 2>&1', $o, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $o)];
}
function pi_tree(string $root): array {
    exec('cd ' . escapeshellarg($root) . ' && find . -type f | LC_ALL=C sort | xargs sha256sum', $o);
    return $o;
}

$token = bin2hex(random_bytes(32));
$key = base64_encode(json_encode(['server_url' => 'https://manager.test', 'token' => $token]));
$base = ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => $fixtureSha];

$fw = pi_root('fresh');
$r = pi_install($fw, $base + ['OPNMGR_ENROLL_KEY' => $key]);
T::eq(0, $r['rc'], 'install succeeds: ' . substr(str_replace("\n", ' | ', $r['out']), -160));
T::ok(str_contains($r['out'], 'pfSense CE 2.7.2-RELEASE detected'), 'it detects pfSense CE from the firewall\'s own files');
T::ok(str_contains($r['out'], "Package checksum verified (pinned by the manager): {$fixtureSha}"), 'it verifies the package against the pinned checksum');
T::ok(is_file("{$fw}/usr/local/opnmgr/opnmgr_agent.sh") && is_file("{$fw}/usr/local/opnmgr/opnmgr_collect.php")
      && is_file("{$fw}/usr/local/etc/rc.d/opnmgr_agent.sh"), 'agent, collector and rc.d script are installed');
T::eq(0755, fileperms("{$fw}/usr/local/opnmgr/opnmgr_agent.sh") & 0777, 'the agent is executable');
$guiOk = true;
foreach (['usr/local/opnmgr/opnmgr_status.php', 'usr/local/www/status_opnmanager_agent.php', 'usr/local/www/widgets/widgets/opnmanager_agent.widget.php',
          'usr/local/www/widgets/include/opnmanager_agent.inc'] as $g) {
    $guiOk = $guiOk && is_file("{$fw}/{$g}") && (fileperms("{$fw}/{$g}") & 0777) === 0644 && !glob("{$fw}/{$g}.new");
}
T::ok($guiOk, '1.0.5: the status page, the dashboard widget and its title file are installed (0644), config.xml untouched');
$conf = (string)@file_get_contents("{$fw}/usr/local/etc/opnmgr_agent.conf");
T::ok(str_contains($conf, 'SERVER_URL="https://manager.test"') && str_contains($conf, 'VERIFY_SSL=1') && str_contains($conf, "ENROLL_TOKEN=\"{$token}\""),
      'the configuration names the manager and carries the enrollment token');
T::eq(0600, fileperms("{$fw}/usr/local/etc/opnmgr_agent.conf") & 0777, 'and is root-only (0600)');
T::eq(['restart', 'status'], array_values(array_filter(explode("\n", (string)@file_get_contents($rcLog)))), 'the agent is started and its status checked');
T::ok(!str_contains((string)file_get_contents("{$fw}/cf/conf/config.xml"), 'opnmgr'), 'config.xml is not touched');
T::eq([], glob($work . '/tmp/opnmgr-install.*') ?: [], 'the scratch directory is removed');

// Upgrade: identity, credentials, settings and a pending token are kept.
pi_write("{$fw}/usr/local/etc/opnmanager_hardware_id", str_repeat('b', 32) . "\n", 0600);
pi_write("{$fw}/usr/local/etc/opnmanager_api_key", 'KEY-1', 0600);
pi_write("{$fw}/usr/local/etc/opnmanager_api_secret", 'SECRET-1', 0600);
file_put_contents("{$fw}/usr/local/etc/opnmgr_agent.conf", "CHECKIN_INTERVAL=300\n", FILE_APPEND);
@unlink($rcLog);
$r = pi_install($fw, $base + ['OPNMGR_HARDWARE_ID' => str_repeat('c', 32)]);
T::eq(0, $r['rc'], 'running it again upgrades');
T::ok(str_contains($r['out'], 'identity and credentials kept'), 'and says what it kept');
T::eq(str_repeat('b', 32) . "\n", file_get_contents("{$fw}/usr/local/etc/opnmanager_hardware_id"), 'the hardware id is kept');
T::ok(str_contains($r['out'], 'which was NOT applied'), 'a different id in the command is not applied, and it says so');
T::eq('KEY-1|SECRET-1', file_get_contents("{$fw}/usr/local/etc/opnmanager_api_key") . '|' . file_get_contents("{$fw}/usr/local/etc/opnmanager_api_secret"), 'credentials are kept');
$conf = (string)file_get_contents("{$fw}/usr/local/etc/opnmgr_agent.conf");
T::ok(str_contains($conf, 'CHECKIN_INTERVAL=300') && str_contains($conf, "ENROLL_TOKEN=\"{$token}\"") && substr_count($conf, 'SERVER_URL=') === 1,
      'operator settings and the not-yet-used token are kept, our keys written once');
T::eq('stop', explode("\n", (string)@file_get_contents($rcLog))[0] ?? '', 'the running agent is stopped before its files are replaced');

$fresh2 = pi_root('seed');
$r = pi_install($fresh2, $base + ['OPNMGR_HARDWARE_ID' => str_repeat('d', 32)]);
T::ok($r['rc'] === 0 && trim((string)@file_get_contents("{$fresh2}/usr/local/etc/opnmanager_hardware_id")) === str_repeat('d', 32),
      'a firewall with no identity is seeded from OPNMGR_HARDWARE_ID (reinstall command)');

// Checksum mismatch: nothing changes, on a fresh box or an installed one.
$mis = pi_root('mismatch');
$r = pi_install($mis, ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => str_repeat('e', 64), 'OPNMGR_ENROLL_KEY' => $key]);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'does not match the checksum the manager verified'), 'a package that does not match the pinned checksum is refused');
T::ok(!is_dir("{$mis}/usr/local/opnmgr") && !is_file("{$mis}/usr/local/etc/opnmgr_agent.conf"), 'and nothing was installed');
$before = pi_tree($fw);
$r = pi_install($fw, ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => str_repeat('e', 64)]);
T::ok($r['rc'] === 1 && pi_tree($fw) === $before, 'on an installed firewall, not one file changes');

// No pinned checksum: the .sha256 fallback, with a warning; and a mismatching one.
$fb = pi_root('fallback');
$r = pi_install($fb, ['OPNMGR_BASE_URL' => 'https://manager.test']);
T::ok($r['rc'] === 0 && str_contains($r['out'], 'WARNING: no OPNMGR_AGENT_SHA256 supplied'), 'without a pinned checksum it falls back to the .sha256 file and warns');
file_put_contents("{$fixturePkg}.sha256", str_repeat('f', 64) . "  {$PKG}\n");
$fb2 = pi_root('fallback-bad');
$r = pi_install($fb2, ['OPNMGR_BASE_URL' => 'https://manager.test']);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'checksum mismatch') && !is_dir("{$fb2}/usr/local/opnmgr"), 'and refuses a package that does not match it');
file_put_contents("{$fixturePkg}.sha256", "{$fixtureSha}  {$PKG}\n");

// A package of another version, correctly pinned, is still refused.
$vdir = $work . '/srv-v';
$oldPkg = $fixturePkg . '.keep';
rename($fixturePkg, $oldPkg);
pi_pack($fixturePkg, ['opnmgr_agent.sh' => preg_replace('/^AGENT_VERSION="[^"]+"/m', 'AGENT_VERSION="9.9.9"', $agentSrc), 'opnmgr_collect.php' => $collect, 'opnmgr_agent.rc' => $fixtureRc] + $gui);
$vr = pi_root('version');
$r = pi_install($vr, ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => hash_file('sha256', $fixturePkg)]);
T::ok($r['rc'] === 1 && str_contains($r['out'], "contains agent '9.9.9'") && !is_dir("{$vr}/usr/local/opnmgr"), 'a package of another agent version is refused');
unlink($fixturePkg);
rename($oldPkg, $fixturePkg);

// Hosts and arguments it must refuse.
$opn = pi_root('opnsense', true, true);
pi_write("{$opn}/usr/local/etc/opnmanager_api_key", 'PLUGIN-KEY', 0600);
$r = pi_install($opn, $base);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'this is OPNsense'), 'an OPNsense host is refused');
$r = pi_install($opn, [], '--uninstall');
T::ok($r['rc'] === 1 && str_contains($r['out'], 'this is OPNsense') && is_file("{$opn}/usr/local/etc/opnmanager_api_key"),
      'and --uninstall there removes nothing (the plugin shares the credential file names)');
$plain = pi_root('freebsd', false);
$r = pi_install($plain, $base);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'does not look like pfSense'), 'a host without pfSense\'s globals.inc is refused');
$r = pi_install(pi_root('badkey'), $base + ['OPNMGR_ENROLL_KEY' => base64_encode('{"token":"nothex"}')]);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'not a valid enrollment key'), 'an invalid enrollment key is refused');
$r = pi_install(pi_root('placeholder'), $base + ['OPNMGR_ENROLL_KEY' => '<enrollment key from Add Firewall>']);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'not a valid enrollment key'), 'the Settings placeholder is refused as a key');
$r = pi_install(pi_root('badsha'), ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => 'abc']);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'is not a SHA-256 checksum'), 'a malformed checksum is refused');
$r = pi_install(pi_root('badurl'), ['OPNMGR_BASE_URL' => 'https://manager.test/$(id)']);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'characters a manager URL cannot have'), 'a manager URL with shell characters is refused');
$r = pi_install(pi_root('nourl'), []);
T::ok($r['rc'] === 1 && str_contains($r['out'], 'OPNMGR_BASE_URL is not set'), 'no manager URL: refused with where to get the command');

$vo = pi_root('verify');
$r = pi_install($vo, $base, '--verify-only');
T::ok($r['rc'] === 0 && str_contains($r['out'], 'Verify only: nothing installed') && !is_dir("{$vo}/usr/local/opnmgr"), '--verify-only verifies and changes nothing');

// The real staged package, with the checksum readiness reports, passes the installer's checks.
copy("{$stage2}/{$PKG}", $fixturePkg);
$real = pi_root('real');
$r = pi_install($real, ['OPNMGR_BASE_URL' => 'https://manager.test', 'OPNMGR_AGENT_SHA256' => pfsense_package_readiness($stage2)['sha256']], '--verify-only');
T::ok($r['rc'] === 0 && str_contains($r['out'], "Verified pfSense agent {$V}"), 'the package the manager staged, with the checksum it pins, verifies on the firewall side');

// Uninstall: everything goes, config.xml stays.
pi_write("{$fw}/var/db/opnmgr_agent/tmp.x", 'x');
pi_write("{$fw}/var/log/opnmgr_agent.log", 'log');
pi_write("{$fw}/var/log/opnmgr_agent.log.old", 'log');
$cfg = hash_file('sha256', "{$fw}/cf/conf/config.xml");
@unlink($rcLog);
$r = pi_install($fw, [], '--uninstall');
T::eq(0, $r['rc'], '--uninstall succeeds: ' . substr(str_replace("\n", ' | ', $r['out']), -120));
T::eq('stop', trim((string)@file_get_contents($rcLog)), 'it stops the agent first');
$left = [];
foreach (['usr/local/opnmgr', 'usr/local/etc/rc.d/opnmgr_agent.sh', 'usr/local/etc/opnmgr_agent.conf', 'usr/local/etc/opnmanager_hardware_id',
          'usr/local/etc/opnmanager_api_key', 'usr/local/etc/opnmanager_api_secret', 'var/db/opnmgr_agent', 'var/log/opnmgr_agent.log',
          'var/log/opnmgr_agent.log.old', 'usr/local/www/status_opnmanager_agent.php', 'usr/local/www/widgets/widgets/opnmanager_agent.widget.php',
          'usr/local/www/widgets/include/opnmanager_agent.inc'] as $p) {
    if (file_exists("{$fw}/{$p}")) { $left[] = $p; }
}
T::eq([], $left, 'files, rc.d script, status page and widget, configuration, identity, credentials, state and logs are all removed');
T::eq($cfg, hash_file('sha256', "{$fw}/cf/conf/config.xml"), 'config.xml is untouched');
T::ok(str_contains($r['out'], 'config.xml was not changed'), 'and it says so');

// ===========================================================================
T::group('Pages: Add Firewall, Settings, a pfSense firewall');

function pi_user(string $role): array {
    global $made;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__pfinst_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    return ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('a', 64)];
}
$admin = pi_user('admin');
$tech  = pi_user('technician');
putenv('OPNMGR_PFSENSE_PACKAGE_DIR=' . $stage2);   // staged by --build-local above
$sha2 = pfsense_package_readiness($stage2)['sha256'];
$expectPf = 'fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh | env OPNMGR_BASE_URL=https://manager.test OPNMGR_AGENT_SHA256=' . $sha2;

$page = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $admin]);
T::eq(200, $page['status'], 'Add Firewall renders');
T::ok(str_contains($page['body'], '>pfSense CE</button>') && str_contains($page['body'], '>pfSense Plus</button>') && str_contains($page['body'], '>OPNsense</button>'),
      'with an OPNsense, a pfSense CE and a pfSense Plus tab');
$wrap = '<div data-install-fetch="fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh" data-install-env="'
    . htmlspecialchars((string)json_encode(['OPNMGR_BASE_URL=https://manager.test', 'OPNMGR_AGENT_SHA256=' . $sha2]), ENT_QUOTES) . '">'
    . '<code class="d-block p-2 my-1 border rounded">' . $expectPf . " OPNMGR_ENROLL_KEY=&#039;&lt;enrollment key from Add Firewall&gt;&#039; sh</code>";
T::eq(2, substr_count($page['body'], $wrap), 'both pfSense tabs carry the command: pinned checksum, this manager, HTML-escaped, and the pieces the browser adds the issued key to');
$js = (string)file_get_contents(TEST_ROOT . '/assets/js/agent_install.js');
T::ok(str_contains($page['body'], '<script src="/assets/js/agent_install.js') && str_contains($js, "replace(/[^A-Za-z0-9+/=]/g, '')")
      && str_contains($js, "\" OPNMGR_ENROLL_KEY='\" + clean + \"' sh\""), 'which keeps only base64 characters of the key, single-quoted');
T::ok(substr_count($page['body'], 'type="button" data-copy-install>') >= 2, 'each command has a copy button');
T::ok(!str_contains($page['body'], 'Not yet run on a real pfSense device'), 'no validation notice on the install guide (removed at the maintainer\'s request; the roadmap keeps the status)');
T::ok(str_contains($page['body'], 'No install command yet') && str_contains($page['body'], 'Agent ' . AGENT_VERSION . ' is not staged'),
      'the OPNsense tab, not staged in this suite, still says why');

putenv('OPNMGR_PFSENSE_PACKAGE_DIR=' . $stage6);   // installer only
$page = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $admin]);
T::ok(!str_contains($page['body'], 'downloads/pfsense/install_opnmgr_agent_pfsense.sh | env'), 'pfSense not staged: no pfSense command');
T::ok(str_contains($page['body'], "pfSense agent {$V} is not staged on this manager")
      && str_contains($page['body'], 'php scripts/stage_agent_package.php --platform pfsense --build-local'), 'but the reason and the command that fixes it');

putenv('OPNMGR_PFSENSE_PACKAGE_DIR=' . $stage2);
$set = call_endpoint('settings.php', ['method' => 'GET', 'session' => $admin]);
T::eq(200, $set['status'], 'Settings renders');
T::ok(str_contains($set['body'], 'id="setInstPfCeTab"') && str_contains($set['body'], 'id="setInstPfPlusTab"') && str_contains($set['body'], 'id="setInstOpnTab"'),
      'with the same three platform tabs');
T::ok(str_contains($set['body'], 'id="setInstPfCeCmd">' . $expectPf . " OPNMGR_ENROLL_KEY=&#039;&lt;enrollment key from Add Firewall&gt;&#039; sh</code>"),
      'and the pfSense command, escaped, with the key as a placeholder');
T::ok(str_contains($set['body'], 'data-settings-copy="setInstPfPlusCmd"') && str_contains($set['body'], 'copySettingsInstallCmd(b, b.dataset.settingsCopy)'), 'with a copy button');

$r = call_endpoint('add_firewall_page.php', ['method' => 'GET', 'session' => $tech]);
T::ok(!str_contains($r['body'], 'install_opnmgr_agent_pfsense.sh'), 'a technician is not shown the command on Add Firewall');
$r = call_endpoint('settings.php', ['method' => 'GET', 'session' => $tech]);
T::ok(!str_contains($r['body'], 'install_opnmgr_agent_pfsense.sh'), 'nor on Settings');
$r = call_endpoint('add_firewall_page.php', ['method' => 'GET']);
T::ok(!str_contains($r['body'], 'install_opnmgr_agent_pfsense.sh'), 'nor anyone signed out');

$hw = bin2hex(random_bytes(16));
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, agent_flavor, platform_family) VALUES (?, '192.0.2.77', ?, 'online', 'pfsense-agent', 'pfsense')")
    ->execute(['__pfinst_fw_' . bin2hex(random_bytes(3)), $hw]);
$fwId = (int)db()->lastInsertId();
$made['firewalls'][] = $fwId;
$det = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $fwId], 'session' => $admin]);
T::ok(str_contains($det['body'], "fetch -o - https://manager.test/downloads/pfsense/install_opnmgr_agent_pfsense.sh \\\n  | env OPNMGR_BASE_URL=https://manager.test \\\n        OPNMGR_AGENT_SHA256={$sha2} \\\n        OPNMGR_HARDWARE_ID={$hw} sh"),
      'a pfSense firewall\'s reinstall command uses the pfSense installer and its hardware id');

exit(T::summary());
