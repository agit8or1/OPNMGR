<?php
/**
 * GUI agent update on officially installed (tar) agents - GitHub issue #77.
 *
 * The manager's update command used `pkg add -f` / `pkg query` on the plugin archive, which the official installer
 * extracts and copies without registering a package, so every GUI update of an officially installed agent failed,
 * its rollback was package-based too, and the failure was recorded as `completed`.
 *
 * This suite EXECUTES the generated update command (inc/agent_update.php) with sh, exactly as the agent runs a queued
 * command (`sh -c "$command"`), against a fake firewall root (OPNMGR_ROOT) holding an installed agent, with stubs on
 * PATH for the FreeBSD-only tools (fetch, sha256, pkg, service, sysrc, crontab, id). The package is a real build
 * (scripts/build_agent_package.sh), the manifest is signed with a key made here, and the verifier is the agent's real
 * manifest_verify.py. update_apply.sh's detached finaliser really runs, restarts the stubbed agent and commits or
 * rolls back. Then the manager side runs through the real agent_checkin.php with signed requests.
 *
 *   1. tar-installed upgrade (agent with manifest_verify.py and a pinned key): committed, files exact, credentials kept
 *   2. tar-installed upgrade of an agent older than 1.9.5 (no verifier, no pinned key)
 *   3. pkg-registered agent: detected and refused, nothing changed
 *   4. the new agent does not start -> rollback restores the exact previous bytes and modes
 *   5. the agent starts but does not report the new version -> rollback
 *   6. invalid manifest signature; 7. checksum mismatch / corrupt package; 8. downgrade and reinstall refused
 *   9. interrupted install (killed mid-swap) -> recovery; 10. interrupted rollback -> recovery finishes it
 *  11. concurrent update refused; a dead holder's lock is taken over
 *  12. manager: FAILED / no marker -> failed; STAGED -> sent; committed -> completed; rollback / timeout -> failed;
 *      agent update commands are no longer settled as completed by the reboot sweep
 *  13. the command itself: no pkill-matching literal, size, refusals
 *  14. a corrupt (truncated) package the signer vouched for: refused as an archive, nothing changed
 *  15. the command killed after extraction, before any swap: nothing changed (a 0700 work dir is left, documented)
 *  16. downgrade policy vs rollback: rollback is the engine restoring its backup; the manager cannot downgrade;
 *      root running the installer by hand with an older package is a plain copy (documented)
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_update_tar_test.php
 *
 * Nothing here contacts a firewall or the network: fetch serves a local fixture directory, curl is a stub that fails.
 */

$releaseKp = sodium_crypto_sign_keypair();
$releaseSk = sodium_crypto_sign_secretkey($releaseKp);
$releasePk = base64_encode(sodium_crypto_sign_publickey($releaseKp));
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode($releaseSk));
putenv('APP_URL=https://manager.example.test');
$work = sys_get_temp_dir() . '/opnmgr-update-tar-' . getmypid();
$downloads = $work . '/downloads';
@mkdir($downloads . '/plugins', 0700, true);
putenv('OPNMGR_DOWNLOADS_DIR=' . $downloads);
putenv('OPNMGR_AGENT_PACKAGE_DIR=' . $downloads . '/plugins');

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_auth.php';
require_once TEST_ROOT . '/inc/agent_package.php';
require_once TEST_ROOT . '/inc/agent_update.php';
require_once TEST_ROOT . '/inc/command_results.php';
require_once TEST_ROOT . '/inc/agent_commands.php';

$version = AGENT_VERSION;
[$maj, $min, $pat] = array_map('intval', explode('.', $version));
$older = $maj . '.' . $min . '.' . max(0, $pat - 1);
$newer = $maj . '.' . $min . '.' . ($pat + 1);
$made = ['fw' => []];
$restoreMode = test_set_agent_auth_mode('require_signed');

register_shutdown_function(function () use (&$made, $work, $restoreMode) {
    foreach ($made['fw'] as $id) {
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'firewall_agents', 'system_logs'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    $restoreMode();
    // Stop every fake agent the service stub started.
    foreach (glob($work . '/root*/agent.pids') ?: [] as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES) ?: [] as $pid) {
            if (ctype_digit($pid)) { @posix_kill((int)$pid, 9); }
        }
    }
    exec('rm -rf ' . escapeshellarg($work));
});

/** Run argv with exactly $env; returns [exit, stdout+stderr]. */
function ut_run(array $cmd, array $env): array {
    $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, TEST_ROOT, $env);
    $out = (string)stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    return [proc_close($p), $out];
}

function ut_sign(string $path, array $manifest, string $sk): void {
    $body = json_encode($manifest, JSON_UNESCAPED_SLASHES);
    file_put_contents($path, json_encode([
        'algorithm'  => 'Ed25519',
        'public_key' => base64_encode(sodium_crypto_sign_publickey_from_secretkey($sk)),
        'signature'  => base64_encode(sodium_crypto_sign_detached($body, $sk)),
        'manifest'   => $body,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
}

// --- fixture: the real package, staged, the real installer, a signed manifest ----------------------------------------
[$rc, $out] = ut_run(['sh', TEST_ROOT . '/scripts/build_agent_package.sh'],
    ['OUT_DIR' => $work . '/build', 'PATH' => getenv('PATH'), 'HOME' => getenv('HOME') ?: '/tmp']);
$built = $work . '/build/' . agent_package_name($version);
if ($rc !== 0 || !is_file($built)) {
    fwrite(STDERR, "could not build the agent package: {$out}\n");
    exit(1);
}
$staged = agent_package_stage_local($built, ['source' => 'test-build'], $downloads . '/plugins');
copy(TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh', $downloads . '/plugins/install_opnmanager_agent.sh');
ut_sign($downloads . '/manifest.json', build_release_manifest($downloads), $releaseSk);
$artifact = 'plugins/' . agent_package_name($version);
$tree = $work . '/tree';
@mkdir($tree, 0700, true);
exec('tar -xzf ' . escapeshellarg($built) . ' -C ' . escapeshellarg($tree));
$S = 'opnsense/scripts/OPNsense/OPNManagerAgent';

// --- stubs for FreeBSD-only tools ------------------------------------------------------------------------------------
$bin = $work . '/bin';
@mkdir($bin, 0700, true);
$stubs = [
    // fetch -q -o OUT URL: serves $STUB_DOWNLOADS for the manager URL, nothing else.
    'fetch' => <<<'SH'
#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; -q) shift ;; *) url="$1"; shift ;; esac; done
echo "fetch $url" >> "$OPNMGR_ROOT/stub.log"
case "$url" in https://manager.example.test/downloads/*) rel="${url#https://manager.example.test/downloads/}" ;; *) echo "fetch: $url: No route to host" >&2; exit 1 ;; esac
[ -f "$STUB_DOWNLOADS/$rel" ] || { echo "fetch: $url: Not Found" >&2; exit 1; }
cp "$STUB_DOWNLOADS/$rel" "$out"
SH,
    'curl' => "#!/bin/sh\necho 'curl: (7) stub: no network in tests' >&2\nexit 7\n",
    // FreeBSD sha256 -q FILE
    'sha256' => "#!/bin/sh\n[ \"\$1\" = \"-q\" ] && shift\nsha256sum \"\$1\" | cut -d' ' -f1\n",
    // pkg info -e NAME / pkg query %v NAME: a package is registered when $OPNMGR_ROOT/var/db/pkg-stub/NAME exists.
    'pkg' => <<<'SH'
#!/bin/sh
echo "pkg $*" >> "$OPNMGR_ROOT/stub.log"
db="$OPNMGR_ROOT/var/db/pkg-stub"
case "$1" in
  info) [ "$2" = "-e" ] && [ -f "$db/$3" ] && exit 0; [ -f "$db/$2" ] && { echo "$2-$(cat "$db/$2")"; exit 0; }
        [ "$2" = "-e" ] || echo "pkg: No package(s) matching $2" >&2; exit 1 ;;
  query) [ -f "$db/$3" ] && { cat "$db/$3"; exit 0; }; exit 1 ;;
  add|create|delete) echo "stub pkg: $1 must not be used for a tar-installed agent" >&2; echo "pkg $*" >> "$OPNMGR_ROOT/pkg-misuse.log"; exit 70 ;;
esac
exit 1
SH,
    // service NAME restart: for opnmanager_agent, a fake agent process; the pid file is what daemon(8) writes, and
    // agent.running is what agent 1.9.7's main() writes (only an agent.sh that contains that code writes it).
    'service' => <<<'SH'
#!/bin/sh
echo "service $*" >> "$OPNMGR_ROOT/stub.log"
[ "$1" = "opnmanager_agent" ] || exit 0
pidf="$OPNMGR_ROOT/var/run/opnmanager_agent.pid"
old=$(cat "$pidf" 2>/dev/null); [ -n "$old" ] && kill "$old" 2>/dev/null; rm -f "$pidf"
[ "$2" = "stop" ] && exit 0
a="$OPNMGR_ROOT/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh"
v=$(grep '^AGENT_VERSION=' "$a" 2>/dev/null | head -1 | cut -d'"' -f2)
echo "start $v" >> "$OPNMGR_ROOT/stub.log"
[ -n "${STUB_AGENT_FAIL_VERSION:-}" ] && [ "$v" = "$STUB_AGENT_FAIL_VERSION" ] && { echo "agent $v crashed at start" >> "$OPNMGR_ROOT/stub.log"; exit 1; }
nohup sleep 300 < /dev/null > /dev/null 2>&1 &
pid=$!
echo "$pid" > "$pidf"; echo "$pid" >> "$OPNMGR_ROOT/agent.pids"
if grep -q 'agent.running' "$a" 2>/dev/null; then
  echo "$pid ${STUB_AGENT_REPORT_VERSION:-$v}" > "$OPNMGR_ROOT/var/db/opnmanager_agent/agent.running"
fi
exit 0
SH,
    'sysrc'   => "#!/bin/sh\necho \"sysrc \$*\" >> \"\$OPNMGR_ROOT/stub.log\"\n",
    'crontab' => "#!/bin/sh\necho \"crontab \$*\" >> \"\$OPNMGR_ROOT/stub.log\"\n[ \"\$1\" = \"-\" ] && cat > /dev/null\nexit 0\n",
    'id'      => "#!/bin/sh\n[ \"\$1\" = \"-u\" ] && { echo 0; exit 0; }\nexec /usr/bin/id \"\$@\"\n",
];
foreach ($stubs as $name => $text) {
    file_put_contents("$bin/$name", $text);
    chmod("$bin/$name", 0755);
}

// --- a fake firewall with an installed agent -------------------------------------------------------------------------
$credentials = [
    'usr/local/etc/opnmanager_hardware_id'  => bin2hex(random_bytes(16)) . "\n",
    'usr/local/etc/opnmanager_api_key'      => bin2hex(random_bytes(32)) . "\n",
    'usr/local/etc/opnmanager_api_secret'   => bin2hex(random_bytes(32)) . "\n",
    'var/db/opnmanager_agent/enrolment_proof' => bin2hex(random_bytes(32)),
    'conf/config.xml' => "<opnsense><OPNsense><OPNManagerAgent><general><enabled>1</enabled><serverUrl>https://manager.example.test</serverUrl></general></OPNManagerAgent></OPNsense></opnsense>\n",
    'etc/rc.conf' => "opnmanager_agent_enable=\"YES\"\n",
    'usr/local/etc/inc/config.inc' => "<?php // OPNsense marker\n",
];

/**
 * A root with agent $installed installed the way the official installer does it (files copied, nothing registered).
 * The previous agent's files differ from the package's, and two carry unusual modes, so a rollback has something exact
 * to restore. $verifier: whether it has manifest_verify.py (1.9.5+); $pinned: whether a release key is pinned.
 */
function ut_root(string $name, string $installed, bool $verifier = true, bool $pinned = true): string {
    global $work, $tree, $S, $credentials, $releasePk;
    $r = "$work/$name";
    exec('rm -rf ' . escapeshellarg($r));
    foreach (['var/run', 'var/log', 'var/db/opnmanager_agent', 'var/lib/php/tmp'] as $d) {
        @mkdir("$r/$d", 0755, true);
    }
    chmod("$r/var/db/opnmanager_agent", 0700);
    exec('cp -R ' . escapeshellarg("$tree/opnsense") . ' ' . escapeshellarg("$tree/etc") . ' ' . escapeshellarg("$r/usr/local/") . ' 2>&1', $o, $rc);
    if (!is_dir("$r/usr/local/opnsense")) {
        @mkdir("$r/usr/local", 0755, true);
        exec('cp -R ' . escapeshellarg("$tree/opnsense") . ' ' . escapeshellarg("$tree/etc") . ' ' . escapeshellarg("$r/usr/local/"));
    }
    file_put_contents("$r/usr/local/$S/agent.sh", "#!/bin/sh\n# previous agent (fixture)\nAGENT_VERSION=\"{$installed}\"\nsleep 300\n");
    chmod("$r/usr/local/$S/agent.sh", 0755);
    @unlink("$r/usr/local/$S/update_apply.sh");
    if (!$verifier) {
        @unlink("$r/usr/local/$S/manifest_verify.py");
        @unlink("$r/usr/local/$S/self_update.sh");
    }
    file_put_contents("$r/usr/local/$S/watchdog.sh", "#!/bin/sh\n# previous watchdog\n", FILE_APPEND);
    chmod("$r/usr/local/$S/watchdog.sh", 0700);
    file_put_contents("$r/usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc", "\n// previous\n", FILE_APPEND);
    chmod("$r/usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc", 0640);
    foreach ($credentials as $rel => $content) {
        @mkdir(dirname("$r/$rel"), 0755, true);
        file_put_contents("$r/$rel", $content);
        chmod("$r/$rel", 0600);
    }
    if ($pinned) {
        file_put_contents("$r/usr/local/etc/opnmanager_release_pubkey", $releasePk . "\n");
        chmod("$r/usr/local/etc/opnmanager_release_pubkey", 0644);
    }
    file_put_contents("$r/var/db/opnmanager_agent/update_refused", '1.0.0');
    // The previous agent is running.
    ut_service($r, []);
    return $r;
}

function ut_env(string $r, array $extra = []): array {
    global $bin, $downloads;
    return array_merge([
        'PATH' => $bin . ':/usr/bin:/bin', 'HOME' => $r, 'OPNMGR_ROOT' => $r, 'STUB_DOWNLOADS' => $downloads,
        'OPNMGR_UPDATE_RESTART_DELAY' => '0', 'OPNMGR_UPDATE_START_TIMEOUT' => '4', 'OPNMGR_UPDATE_STABLE_SECS' => '1',
        'TMPDIR' => $r . '/var/tmp',
    ], $extra);
}

function ut_service(string $r, array $extra): void {
    global $bin;
    @mkdir("$r/var/tmp", 0700, true);
    ut_run([$bin . '/service', 'opnmanager_agent', 'restart'], ut_env($r, $extra));
}

/** sha256 and mode of every file under the root, except logs, pids, stub logs and the agent's own run state. */
function ut_snapshot(string $r, bool $all = false): array {
    clearstatcache();
    $snap = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($r, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        $rel = substr($f->getPathname(), strlen($r) + 1);
        if (!$all && preg_match('#^(var/log|var/run|var/tmp|var/db/opnmanager_agent/(update|update\.lock|update_result|agent\.running)|stub\.log|agent\.pids)#', $rel)) {
            continue;
        }
        if ($f->isLink() || !$f->isFile()) { $snap[$rel] = 'special'; continue; }
        $snap[$rel] = hash_file('sha256', $f->getPathname()) . ' ' . decoct(fileperms($f->getPathname()) & 07777);
    }
    ksort($snap);
    return $snap;
}

function ut_wait_finalised(string $r, int $secs = 30): bool {
    $deadline = microtime(true) + $secs;
    while (microtime(true) < $deadline) {
        clearstatcache();
        if (!is_dir("$r/var/db/opnmanager_agent/update.lock") && !is_file("$r/var/db/opnmanager_agent/update/journal")) {
            return true;
        }
        usleep(200000);
    }
    return false;
}

function ut_marker(string $out): string {
    preg_match_all('/^OPNMGR_AGENT_UPDATE: .*$/m', $out, $m);
    return (string)end($m[0]);
}

function ut_result(string $r): string {
    return trim((string)@file_get_contents("$r/var/db/opnmanager_agent/update_result"));
}

$cmd = build_verified_agent_update_command($artifact, $version);
if (!$cmd['ok']) {
    fwrite(STDERR, "could not build the update command: {$cmd['error']}\n");
    exit(1);
}
$command = $cmd['command'];
$updateId = $cmd['update_id'];

/** Run the queued command the way the agent does. */
function ut_update(string $r, array $extra = [], ?string $text = null): array {
    global $command;
    return ut_run(['sh', '-c', $text ?? $command], ut_env($r, $extra));
}

function ut_credentials_kept(string $r, string $label): void {
    global $credentials, $releasePk;
    $ok = true;
    foreach ($credentials as $rel => $content) {
        $ok = $ok && is_file("$r/$rel") && file_get_contents("$r/$rel") === $content && (fileperms("$r/$rel") & 0777) === 0600;
    }
    $ok = $ok && (!is_file("$r/usr/local/etc/opnmanager_release_pubkey")
                  || file_get_contents("$r/usr/local/etc/opnmanager_release_pubkey") === $releasePk . "\n");
    T::ok($ok, "{$label}: identity, API key and secret, enrolment proof, pinned release key, config.xml and rc.conf byte-for-byte unchanged");
}

// ===========================================================================
T::group('1. tar-installed agent (1.9.5+ verifier, pinned key): verified, transactional upgrade');

$r = ut_root('root1', $older);
$before = ut_snapshot($r);
T::ok(!is_file("$r/var/db/pkg-stub/os-opnmanager-agent"), 'precondition: the agent is not registered with pkg, as the official installer leaves it');
[$rc, $out] = ut_update($r);
T::eq(0, $rc, 'the update command exits 0 ' . ($rc ? substr($out, -600) : ''));
T::ok(str_starts_with(ut_marker($out), "OPNMGR_AGENT_UPDATE: STAGED id={$updateId} from={$older} to={$version} format=tar"),
      'its last marker is STAGED for this update id (installed and verified on disk, not yet "completed")');
T::ok(str_contains($out, "VERIFIED by the installed agent's verifier against the release key pinned on this firewall"),
      'the signed manifest was verified by the installed manifest_verify.py against the pinned key');
T::ok(str_contains($out, 'Package and installer checksums (pinned by the manager): VERIFIED'), 'package and installer checksums verified');
T::ok(!is_file("$r/pkg-misuse.log"), 'pkg add / pkg create were never used');
T::ok(ut_wait_finalised($r), 'the detached finaliser finished');
T::ok(str_starts_with(ut_result($r), "result=committed id={$updateId} from={$older} to={$version}"), 'the update was committed after the agent started: ' . ut_result($r));
$log = (string)@file_get_contents("$r/stub.log");
T::ok(str_contains($log, "start {$version}"), 'the agent was restarted as the new version');
$exact = true;
foreach (explode("\n", trim(shell_exec('cd ' . escapeshellarg($tree) . ' && find opnsense etc -type f'))) as $rel) {
    $want = (preg_match('#\.(sh|py)$#', $rel) || str_starts_with($rel, 'etc/rc.d/')) ? 0755 : 0644;
    $exact = $exact && is_file("$r/usr/local/$rel") && hash_file('sha256', "$r/usr/local/$rel") === hash_file('sha256', "$tree/$rel")
        && (fileperms("$r/usr/local/$rel") & 0777) === $want;
}
T::ok($exact, 'every package file is installed byte-for-byte, scripts executable (755), the rest 644');
T::ok(!glob("$r/usr/local/$S/*.opnmgr-*"), 'no staging leftovers');
T::ok(!is_file("$r/var/db/opnmanager_agent/update/journal") && !is_dir("$r/var/db/opnmanager_agent/update.lock"), 'journal and lock removed');
T::ok(is_file("$r/var/db/opnmanager_agent/update/previous/backup/$S/watchdog.sh")
      && (fileperms("$r/var/db/opnmanager_agent/update/previous/backup/$S/watchdog.sh") & 0777) === 0700,
      'the exact previous files are kept (with their modes) for a manual rollback');
ut_credentials_kept($r, 'after the upgrade');
T::eq('1.0.0', (string)@file_get_contents("$r/var/db/opnmanager_agent/update_refused"), 'other agent state is untouched');
$committedRoot = $r;
$committedOut = $out;

// ===========================================================================
T::group('2. tar-installed agent older than 1.9.5 (no verifier, no pinned key)');

$r = ut_root('root2', '1.9.3', false, false);
[$rc, $out] = ut_update($r);
T::eq(0, $rc, 'the update command exits 0 ' . ($rc ? substr($out, -600) : ''));
T::ok(str_contains($out, 'VERIFIED by the verifier from the checksum-verified package (agent 1.9.3 has none) against the manager\'s release key carried in this command'),
      'it says which verifier and which key vouched for the update');
T::ok(ut_wait_finalised($r) && str_starts_with(ut_result($r), "result=committed id={$updateId} from=1.9.3 to={$version}"), 'committed: ' . ut_result($r));
T::ok(!is_file("$r/usr/local/etc/opnmanager_release_pubkey"), 'no key is pinned by an operator update (pinning stays with the installer/check-in)');
ut_credentials_kept($r, '1.9.3 upgrade');

// ===========================================================================
T::group('3. pkg-registered agent: detected and refused');

$r = ut_root('root3', $older);
@mkdir("$r/var/db/pkg-stub", 0755, true);
file_put_contents("$r/var/db/pkg-stub/os-opnmanager-agent", $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r);
T::ok($rc !== 0, 'the update command fails');
T::ok(str_starts_with(ut_marker($out), 'OPNMGR_AGENT_UPDATE: FAILED') && str_contains($out, 'registered with pkg as os-opnmanager-agent'),
      'with a FAILED marker naming the reason');
T::ok(str_contains(ut_marker($out), 'format=pkg'), 'the marker records the detected format');
T::eq($before, ut_snapshot($r), 'nothing on the firewall changed');
T::ok(!is_file("$r/pkg-misuse.log"), 'pkg add was not attempted');

// ===========================================================================
T::group('4. the new agent does not start: rollback to the exact previous files');

$r = ut_root('root4', $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r, ['STUB_AGENT_FAIL_VERSION' => $version]);
T::eq(0, $rc, 'the install itself succeeds (STAGED)');
T::ok(ut_wait_finalised($r), 'the finaliser finished');
T::ok(str_starts_with(ut_result($r), "result=rolled_back id={$updateId}") && str_contains(ut_result($r), 'did not start'),
      'the update was rolled back: ' . ut_result($r));
T::eq($before, ut_snapshot($r), 'every file is back: exact previous bytes and modes (watchdog 0700, plugin inc 0640), new files removed');
$log = (string)@file_get_contents("$r/stub.log");
T::ok(str_contains($log, "start {$older}") && substr_count($log, "start {$older}") >= 2, 'the previous agent was restarted');
ut_credentials_kept($r, 'after the rollback');
$rolledRoot = $r;

// ===========================================================================
T::group('5. the agent starts but does not report the new version: rollback');

$r = ut_root('root5', $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r, ['STUB_AGENT_REPORT_VERSION' => $older]);
T::ok($rc === 0 && ut_wait_finalised($r), 'installed, then finalised');
T::ok(str_starts_with(ut_result($r), 'result=rolled_back') && str_contains(ut_result($r), "did not report version {$version}"),
      'version verification failed and the update was rolled back: ' . ut_result($r));
T::eq($before, ut_snapshot($r), 'exact previous files restored');

// ===========================================================================
T::group('6. invalid manifest signature');

$good = file_get_contents("$downloads/manifest.json");
$otherSk = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
ut_sign("$downloads/manifest.json", build_release_manifest($downloads), $otherSk);
foreach ([['pinned key', true], ['no pinned key (the manager key in the command)', false]] as [$label, $pin]) {
    $r = ut_root('root6' . ($pin ? 'a' : 'b'), $older, true, $pin);
    $before = ut_snapshot($r);
    [$rc, $out] = ut_update($r);
    T::ok($rc !== 0 && str_starts_with(ut_marker($out), 'OPNMGR_AGENT_UPDATE: FAILED') && str_contains($out, 'does not vouch for this update'),
          "{$label}: a manifest signed by another key is refused");
    T::eq($before, ut_snapshot($r), "{$label}: nothing changed");
}
// Same key, tampered body.
$env = json_decode($good, true);
$env['manifest'] = str_replace('"manifest_version":1', '"manifest_version":1 ', $env['manifest']);
file_put_contents("$downloads/manifest.json", json_encode($env));
$r = ut_root('root6c', $older);
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, 'signature does not verify'), 'a manifest whose body was altered after signing is refused');
file_put_contents("$downloads/manifest.json", $good);

// ===========================================================================
T::group('7. checksum mismatch and corrupted package');

$pkgFile = "$downloads/$artifact";
$pkgGood = file_get_contents($pkgFile);
file_put_contents($pkgFile, substr($pkgGood, 0, -40) . str_repeat("\0", 40));
$r = ut_root('root7', $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, 'package checksum mismatch'), 'a corrupted package is refused before anything is changed');
T::eq($before, ut_snapshot($r), 'nothing changed');
file_put_contents($pkgFile, $pkgGood);
$instGood = file_get_contents("$downloads/plugins/install_opnmanager_agent.sh");
file_put_contents("$downloads/plugins/install_opnmanager_agent.sh", $instGood . "\n# tampered\n");
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, 'installer checksum mismatch'), 'an altered installer is refused');
file_put_contents("$downloads/plugins/install_opnmanager_agent.sh", $instGood);
T::eq($before, ut_snapshot($r), 'still nothing changed');

// ===========================================================================
T::group('8. downgrade and reinstall refused');

foreach ([[$newer, 'a newer agent (downgrade)'], [$version, 'the same version (reinstall)']] as [$inst, $label]) {
    $r = ut_root('root8' . md5($inst), $inst);
    $before = ut_snapshot($r);
    [$rc, $out] = ut_update($r);
    T::ok($rc !== 0 && str_contains($out, 'downgrade or reinstall refused'), "{$label} installed: the update is refused");
    T::eq($before, ut_snapshot($r), "{$label}: nothing changed");
}
// The engine refuses on its own as well (the installer's other callers).
$r = ut_root('root8e', $newer);
$before = ut_snapshot($r);
[$rc, $out] = ut_run(['sh', "$tree/$S/update_apply.sh", 'apply', '--tree', $tree, '--version', $version], ut_env($r));
T::ok($rc !== 0 && str_contains($out, 'downgrade or reinstall refused'), 'update_apply.sh itself refuses a downgrade');
T::eq($before, ut_snapshot($r), 'nothing changed');

// ===========================================================================
T::group('9. interrupted install (killed in the middle of the swap) and recovery');

$r = ut_root('root9', $older);
$before = ut_snapshot($r);
$victim = trim(shell_exec('cd ' . escapeshellarg($tree) . ' && find opnsense etc -type f | LC_ALL=C sort | sed -n 10p'));
[$rc, $out] = ut_run(['sh', "$tree/$S/update_apply.sh", 'apply', '--tree', $tree, '--version', $version, '--update-id', 'cafe0001'],
    ut_env($r, ['OPNMGR_TEST_DIE_AFTER' => $victim]));
T::ok($rc !== 0, 'the update process died mid-swap (kill -9 after ' . basename($victim) . ')');
$journal = (string)@file_get_contents("$r/var/db/opnmanager_agent/update/journal");
T::ok(str_contains($journal, 'phase=swapping'), 'the journal records the interrupted phase (swapping)');
T::ok(trim((string)@file_get_contents("$r/usr/local/$S/agent.sh")) !== '' && str_contains((string)file_get_contents("$r/usr/local/$S/agent.sh"), "AGENT_VERSION=\"{$version}\""),
      'agent.sh was swapped first, so the agent that starts next is one that runs recovery');
T::ok(is_dir("$r/var/db/opnmanager_agent/update.lock"), 'the dead process left its lock behind');
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, 'interrupted and is being recovered'), 'a new GUI update is refused while the interrupted one is recovered');
T::ok(ut_wait_finalised($r), 'the recovery it started finished');
T::ok(str_starts_with(ut_result($r), 'result=rolled_back id=cafe0001') && str_contains(ut_result($r), 'interrupted while swapping'),
      'the interrupted update was rolled back: ' . ut_result($r));
T::eq($before, ut_snapshot($r), 'exact previous files restored after the interruption');
// Recovery as agent.sh and the watchdog run it: the journal's own copy of the updater.
$r = ut_root('root9b', $older);
$before = ut_snapshot($r);
ut_run(['sh', "$tree/$S/update_apply.sh", 'apply', '--tree', $tree, '--version', $version, '--update-id', 'cafe0002'],
    ut_env($r, ['OPNMGR_TEST_DIE_AFTER' => "$S/agent.sh"]));
[$rc, $out] = ut_run(['sh', "$r/var/db/opnmanager_agent/update/txn/update_apply.sh", 'recover'], ut_env($r));
T::ok($rc === 0 && str_contains(ut_result($r), 'id=cafe0002') && str_contains(ut_result($r), 'rolled_back'), 'update_apply.sh recover (agent start / watchdog) rolls it back');
T::eq($before, ut_snapshot($r), 'exact previous files restored');
// Then the update can run again.
[$rc, $out] = ut_update($r);
T::ok($rc === 0 && ut_wait_finalised($r) && str_starts_with(ut_result($r), "result=committed id={$updateId}"), 'and a new update afterwards succeeds');

// ===========================================================================
T::group('10. interrupted rollback and recovery');

$r = ut_root('root10', $older);
$before = ut_snapshot($r);
ut_run(['sh', "$tree/$S/update_apply.sh", 'apply', '--tree', $tree, '--version', $version, '--update-id', 'cafe0003'],
    ut_env($r, ['OPNMGR_TEST_DIE_AFTER' => $victim]));
[$rc, $out] = ut_run(['sh', "$r/var/db/opnmanager_agent/update/txn/update_apply.sh", 'recover'],
    ut_env($r, ['OPNMGR_TEST_DIE_IN_ROLLBACK_AFTER' => "$S/watchdog.sh"]));
$journal = (string)@file_get_contents("$r/var/db/opnmanager_agent/update/journal");
T::ok($rc !== 0 && str_contains($journal, 'phase=rolling_back'), 'the rollback itself was killed part-way (journal: rolling_back)');
T::ok(ut_snapshot($r) !== $before, 'the files are in a mixed state');
[$rc, $out] = ut_run(['sh', "$r/var/db/opnmanager_agent/update/txn/update_apply.sh", 'recover'], ut_env($r));
T::ok($rc === 0 && str_contains(ut_result($r), 'rolled_back') && str_contains(ut_result($r), 'interrupted while rolling_back'),
      'running recovery again finishes the rollback: ' . ut_result($r));
T::eq($before, ut_snapshot($r), 'exact previous files restored after the interrupted rollback');
ut_credentials_kept($r, 'after the interrupted rollback');

// ===========================================================================
T::group('11. concurrent updates');

$r = ut_root('root11', $older);
$before = ut_snapshot($r);
// A live process that looks like an update holds the lock.
$holder = proc_open(['sh', '-c', 'sleep 30', 'update_apply.sh'], [], $hp, null, null);
$hpid = proc_get_status($holder)['pid'];
mkdir("$r/var/db/opnmanager_agent/update.lock");
file_put_contents("$r/var/db/opnmanager_agent/update.lock/pid", (string)$hpid);
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, "another agent update is in progress (pid {$hpid})"), 'a second update is refused while one runs');
[$rc, $out] = ut_run(['sh', "$tree/$S/update_apply.sh", 'apply', '--tree', $tree, '--version', $version], ut_env($r));
T::ok($rc !== 0 && str_contains($out, 'another agent update is in progress'), 'update_apply.sh refuses it too (the installer path)');
T::eq($before, ut_snapshot($r), 'nothing changed');
proc_terminate($holder, 9);
proc_close($holder);
// The holder is gone: its lock is stale and is taken over.
[$rc, $out] = ut_update($r);
T::ok($rc === 0 && str_contains($out, 'Taking over a stale update lock'), 'a dead holder\'s lock is taken over and the update runs');
T::ok(ut_wait_finalised($r) && str_starts_with(ut_result($r), "result=committed id={$updateId}"), 'committed');
// The automatic self-update's lock is respected.
$r = ut_root('root11b', $older);
mkdir("$r/var/db/opnmanager_agent/self_update.lock");
[$rc, $out] = ut_update($r);
T::ok($rc !== 0 && str_contains($out, "automatic self-update is running"), 'refused while the automatic self-update holds its lock');

// ===========================================================================
T::group('12. manager: how the result is recorded');

$hw  = md5('updtar-' . random_bytes(6));
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
db()->prepare("INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed,
                   api_key_issued_at, agent_signing_supported, status, platform_family, platform_verified_at, last_checkin, agent_version)
               VALUES ('__updtar__', ?, '198.51.100.77', ?, ?, 1, NOW(), 1, 'online', 'opnsense', NOW(), NOW(), ?)")
    ->execute([$hw, opnmgr_encrypt($key), opnmgr_encrypt($sec), $older]);
$fwId = (int)db()->lastInsertId();
$made['fw'][] = $fwId;

$post = function (array $body) use ($hw, $key, $sec): array {
    $json = json_encode(['hardware_id' => $hw] + $body);
    $ts = (string)time();
    $n = bin2hex(random_bytes(12));
    $r = call_endpoint('agent_checkin.php', ['body' => $json, 'headers' => [
        'X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $n, hash('sha256', $json)]), $sec)]]);
    return $r['json'] ?? ['_status' => $r['status'], '_body' => substr($r['body'], 0, 300)];
};
$queue = function (string $uid) use ($fwId, $command, $artifact, $version): int {
    // These check-ins carry no platform probe, which leaves the platform unverified; re-verify it for the queue gate.
    db()->prepare("UPDATE firewalls SET platform_family = 'opnsense', platform_verified_at = NOW() WHERE id = ?")->execute([$fwId]);
    $q = queue_firewall_command($fwId, $command, 'Verified agent update to v' . $version,
        ['is_raw' => false, 'action' => 'agent_update', 'risk' => 'HIGH',
         'parameters' => ['artifact' => $artifact, 'version' => $version, 'update_id' => $uid]]);
    if (!$q['ok']) {
        fwrite(STDERR, "could not queue the update command: {$q['error']}\n");
        exit(1);
    }
    db()->prepare("UPDATE firewall_commands SET status = 'sent', sent_at = NOW() WHERE id = ?")->execute([$q['command_id']]);
    return (int)$q['command_id'];
};
$row = fn(int $id): array => db()->query('SELECT status, result, completed_at FROM firewall_commands WHERE id = ' . $id)->fetch(PDO::FETCH_ASSOC);
$report = fn(int $id, string $out): array => $post(['command_id' => $id, 'status' => 'completed', 'result' => base64_encode($out)]);

// The exact output from issue #77, reported as the agent reports everything: "completed".
$id = $queue('');
$issueOut = "Fetching release manifest...\nArtifact checksum: VERIFIED\nInstalling...\nInstall failed; attempting rollback...\nUPDATE FAILED: package installation failed\n";
$j = $report($id, $issueOut);
T::ok(!empty($j['success']), 'the result is accepted ' . json_encode($j));
T::eq('failed', $row($id)['status'], 'issue #77: "UPDATE FAILED" reported with status completed is recorded as FAILED');

$id = $queue($updateId);
$report($id, $out = "something\nOPNMGR_AGENT_UPDATE: FAILED id={$updateId} from={$older} to={$version} format=tar reason=package checksum mismatch\n");
T::eq('failed', $row($id)['status'], 'a FAILED marker is recorded as failed');
T::ok(str_contains((string)$row($id)['result'], 'Update failed: package checksum mismatch'), 'with the reason');

$id = $queue($updateId);
$report($id, "Agent updated, trust me\n");
T::eq('failed', $row($id)['status'], 'output without an outcome marker is never completed');

// Real output of a successful run (group 1): staged, then confirmed by the new agent.
$id = $queue($updateId);
$report($id, $committedOut);
T::eq('sent', $row($id)['status'], 'STAGED: the command stays open (installed, not yet confirmed)');
T::ok($row($id)['completed_at'] === null, 'and has no completion time');
$post(['agent_version' => $older]);
T::eq('sent', $row($id)['status'], 'a check-in from the old agent before the restart does not settle it');
$post(['agent_version' => $version, 'agent_update_result' => ut_result($committedRoot)]);
T::eq('completed', $row($id)['status'], 'COMPLETED only once the restarted agent reports the new version and a committed result for this update id');
T::ok(str_contains((string)$row($id)['result'], "Verified: agent {$version} started"), 'with the verification note');
$aud = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE firewall_id = ? AND action IN ('agent.update.staged', 'agent.update.confirmed', 'agent.update.failed')");
$aud->execute([$fwId]);
T::ok((int)$aud->fetchColumn() >= 3, 'staged, confirmed and failed outcomes are audited');

// A rollback reported by the agent.
$id = $queue($updateId);
$report($id, $committedOut);
$post(['agent_version' => $version, 'agent_update_result' => "result=rolled_back id={$updateId} from={$older} to={$version} at=1 reason=the agent did not start within 4s"]);
T::eq('failed', $row($id)['status'], 'a rollback reported by the agent is recorded as failed');
T::ok(str_contains((string)$row($id)['result'], 'rolled back on the firewall: the agent did not start'), 'with the reason');

// Another update's result does not settle this one.
$id = $queue('feedfacefeedface');
$report($id, str_replace("id={$updateId}", 'id=feedfacefeedface', $committedOut));
$post(['agent_version' => $version, 'agent_update_result' => ut_result($committedRoot)]);
T::eq('sent', $row($id)['status'], 'a committed result for another update id does not complete this command');
// No confirmation in time (e.g. rolled back to an agent older than 1.9.7, which reports no result).
db()->prepare('UPDATE firewall_commands SET sent_at = DATE_SUB(NOW(), INTERVAL ? MINUTE) WHERE id = ?')->execute([AGENT_UPDATE_CONFIRM_MINUTES + 1, $id]);
$post(['agent_version' => $older]);
T::eq('failed', $row($id)['status'], 'unconfirmed after ' . AGENT_UPDATE_CONFIRM_MINUTES . ' minutes: failed');
T::ok(str_contains((string)$row($id)['result'], "reports version {$older}, not {$version}"), 'saying which version the agent reports');

// A STAGED marker for another update id is not accepted as this command's.
$id = $queue('0123456789abcdef');
$report($id, $committedOut);
T::eq('failed', $row($id)['status'], 'a STAGED marker for another update id is recorded as failed');

// The reboot/agent-restart sweep no longer settles an unanswered agent update as completed, nor redelivers it.
$id = $queue($updateId);
db()->prepare('UPDATE firewall_commands SET sent_at = DATE_SUB(NOW(), INTERVAL 15 MINUTE) WHERE id = ?')->execute([$id]);
T::ok(agent_command_is_unacknowledgeable($command), 'precondition: the command text matches the unacknowledgeable patterns');
settle_unacknowledgeable_commands($fwId, 10);
T::eq('sent', $row($id)['status'], 'settle_unacknowledgeable_commands() leaves it alone (it used to record it completed)');
$post(['agent_version' => $older]);
T::eq('sent', $row($id)['status'], 'the ten-minute redelivery sweep leaves it alone too');

// ===========================================================================
T::group('13. the generated command');

T::ok(!str_contains($command, 'OPNManagerAgent/agent.sh'), 'contains no literal the agent\'s rc.d `pkill -f` would match');
T::ok(!str_contains((string)file_get_contents("$tree/$S/update_apply.sh"), 'OPNManagerAgent/agent.sh'), 'nor does update_apply.sh');
T::ok(strlen($command) < 60000, 'fits the firewall_commands.command TEXT column (' . strlen($command) . ' bytes)');
T::ok(!preg_match('/\bpkg (add|create)\b/', $command), 'uses no pkg add / pkg create');
$again = build_verified_agent_update_command($artifact, $version);
T::ok($again['ok'] && $again['update_id'] !== $updateId, 'each command has its own update id');
$old = build_verified_agent_update_command('plugins/os-opnmanager-agent-1.9.6.tar.gz', '1.9.6');
T::ok(!$old['ok'], 'a target without the transactional updater is refused: ' . $old['error']);
T::ok(!build_verified_agent_update_command('plugins/x;rm -rf.tar.gz', $version)['ok'], 'an artifact name that is not an agent package is refused');
[$rc, $o] = ut_run(['sh', '-n', '-c', $command], ['PATH' => '/usr/bin:/bin']);
T::eq(0, $rc, 'the command parses with sh -n ' . $o);

// ===========================================================================
T::group('14. a corrupt package that the signer vouched for (truncated before signing)');

// Defence in depth: every digest matches because the manifest was signed over the broken bytes, so only the archive
// checks in the update command stand between it and the firewall.
$pkgGood = file_get_contents($pkgFile);
$manifestGood = file_get_contents("$downloads/manifest.json");
file_put_contents($pkgFile, substr($pkgGood, 0, intdiv(strlen($pkgGood), 2)));
ut_sign("$downloads/manifest.json", build_release_manifest($downloads), $releaseSk);
$corrupt = build_verified_agent_update_command($artifact, $version);
T::ok($corrupt['ok'] && str_contains($corrupt['command'], hash('sha256', (string)file_get_contents($pkgFile))), 'precondition: the manager pins the truncated package\'s digest');
$r = ut_root('root14', $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r, [], $corrupt['command']);
T::ok($rc !== 0 && str_starts_with(ut_marker($out), 'OPNMGR_AGENT_UPDATE: FAILED') && preg_match('/not a readable archive|could not be extracted/', $out) === 1,
      'it is refused as a corrupt archive, not installed: ' . substr(ut_marker($out), 0, 200));
T::eq($before, ut_snapshot($r), 'nothing changed');
file_put_contents($pkgFile, $pkgGood);
file_put_contents("$downloads/manifest.json", $manifestGood);

// ===========================================================================
T::group('15. the update command killed after extraction, before any file is replaced');

// A tar wrapper that extracts and then SIGKILLs the shell running the update command: the step between "downloaded and
// extracted" and "handed to the installer". Nothing is journalled yet, so there is nothing to recover.
$killBin = $work . '/bin-kill';
@mkdir($killBin, 0700, true);
file_put_contents("$killBin/tar", "#!/bin/sh\n/bin/tar \"\$@\"; rc=\$?\ncase \"\$*\" in *-xzf*gui-update.*/tree*) kill -9 \$PPID ;; esac\nexit \$rc\n");
chmod("$killBin/tar", 0755);
$r = ut_root('root15', $older);
$before = ut_snapshot($r);
[$rc, $out] = ut_update($r, ['PATH' => "$killBin:$bin:/usr/bin:/bin"]);
T::ok($rc !== 0 && ut_marker($out) === '', 'the update command died without an outcome marker (the manager records that as failed, group 12)');
$left = glob("$r/var/db/opnmanager_agent/gui-update.*") ?: [];
$afterKill = array_filter(ut_snapshot($r), fn($k) => !str_starts_with($k, 'var/db/opnmanager_agent/gui-update.'), ARRAY_FILTER_USE_KEY);
T::eq($before, $afterKill, 'every installed file, credential and the pinned key are exactly as before');
T::ok(!is_file("$r/var/db/opnmanager_agent/update/journal") && !is_dir("$r/var/db/opnmanager_agent/update.lock"), 'no journal or lock: nothing to recover');
// Actual behaviour, recorded rather than hidden: SIGKILL skips the EXIT trap, so the private work directory (the
// downloaded package, installer and manifest) stays in the agent's 0700 state directory until someone removes it.
T::ok(count($left) === 1 && (fileperms($left[0]) & 0777) === 0700, 'documented: the 0700 work directory is left behind under /var/db/opnmanager_agent (not cleaned automatically)');
[$rc, $out] = ut_update($r);
T::ok($rc === 0 && ut_wait_finalised($r) && str_starts_with(ut_result($r), "result=committed id={$updateId}"), 'the next update runs and commits normally');

// ===========================================================================
T::group('16. downgrade policy versus rollback');

// (a) Rollback is the transactional engine restoring the exact previous files (groups 4, 5, 9 and 10). It never goes
//     through the version check, so "previous is older" does not stop it; it is triggered only by the engine itself
//     (failed start, wrong version reported, interrupted journal), not by the manager.
T::ok(str_contains((string)file_get_contents("$tree/$S/update_apply.sh"), 'do_rollback'), 'rollback is update_apply.sh restoring its own backup (groups 4, 5, 9, 10 exercise it)');
T::ok(is_dir("$committedRoot/var/db/opnmanager_agent/update/previous/backup"), 'after a commit the exact previous files are kept on the firewall for a manual restore');

// (b) The manager cannot ask for an older agent: its command refuses (group 8), it offers none at check-in
//     (agent_manifest_verify_test.php group 4), and the installer refuses a non-upgrade when the manager's command
//     sets OPNMGR_REQUIRE_TRANSACTIONAL=1.
$noNohup = $work . '/bin-nohup';
@mkdir($noNohup, 0700, true);
// The plain install path schedules a delayed agent restart with nohup; in the test it is only logged.
file_put_contents("$noNohup/nohup", "#!/bin/sh\necho \"nohup \$*\" >> \"\$OPNMGR_ROOT/stub.log\"\n");
chmod("$noNohup/nohup", 0755);
$installEnv = fn(string $r, array $extra = []) => ut_env($r, $extra + ['PATH' => "$noNohup:$bin:/usr/bin:/bin",
    'OPNMGR_BASE_URL' => 'https://manager.example.test', 'OPNMGR_AGENT_PACKAGE' => $built,
    'OPNMGR_AGENT_SHA256' => hash_file('sha256', $built)]);
$r = ut_root('root16', $newer);
$before = ut_snapshot($r);
[$rc, $out] = ut_run(['sh', "$downloads/plugins/install_opnmanager_agent.sh"], $installEnv($r, ['OPNMGR_REQUIRE_TRANSACTIONAL' => '1']));
T::ok($rc !== 0 && str_contains(ut_marker($out), 'FAILED') && str_contains($out, 'transactional upgrade is not possible'),
      "the manager's form of the install ({$version} over {$newer}, REQUIRE_TRANSACTIONAL) is refused");
T::eq($before, ut_snapshot($r), 'nothing changed');

// (c) The one way to put an older agent on a firewall is explicit and local: root runs the installer by hand with an
//     older package. That is a plain copy - not transactional, no backup, no downgrade refusal - and it is recorded
//     only in the installer's own output on the firewall, not in the manager's audit log.
[$rc, $out] = ut_run(['sh', "$downloads/plugins/install_opnmanager_agent.sh"], $installEnv($r));
$installed = (string)@file_get_contents("$r/usr/local/$S/agent.sh");
T::ok($rc === 0 && str_contains($installed, "AGENT_VERSION=\"{$version}\"") && !str_contains($out, 'transactional'),
      "documented: root running the installer by hand puts {$version} over {$newer} as a plain copy (the console is the authorisation)");
T::ok(!is_file("$r/var/db/opnmanager_agent/update/journal") && !is_dir("$r/var/db/opnmanager_agent/update/previous"), 'with no transactional journal or backup');
ut_credentials_kept($r, 'after a manual downgrade');

exit(T::summary());
