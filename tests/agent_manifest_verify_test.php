<?php
/**
 * Agent 1.9.5 verifies the manager's signed release manifest itself (roadmap agent.manifest_verify).
 *
 *   1. manifest_verify.py (the agent's verifier, run with the system python3): its Ed25519 agrees with libsodium,
 *      a manifest signed with this manager's key verifies, and it refuses a bad signature, another signing key, a
 *      downgrade or same-version reinstall, a package or installer that differs from the manifest, a manifest entry
 *      for the wrong version, an installer for another version, and a malleated signature (s >= L).
 *   2. self_update.sh end to end on a real built 1.9.5 package, served from a local fixture (file://), through the
 *      real installer in verify-only mode: a verified update reaches the installer; every refusal stops before it.
 *   3. agent_checkin.php: agents that verify (update_verify = manifest-v1) are given the release key and offered only
 *      updates the manifest covers; agents that do not (1.9.4 and older) keep the update command, which now also
 *      pins the key through the new installer; a manager without a signing key keeps the old behaviour.
 *   4. Further refusals on both sides (manifest_verify.py and verify_release_manifest()): size mismatch, unknown
 *      format or algorithm, missing signature, truncated package, the pfSense package in place of the OPNsense one,
 *      an old manifest (documented: no expiry is enforced; replay cannot downgrade), and no downgrade offer at check-in.
 *   5. The project release records, through scripts/sign_agent_release.php as .github/workflows/release.yml runs it,
 *      with a disposable Ed25519 key: both platforms sign and verify, SHA256SUMS checks out, and wrong platform,
 *      truncated package, tampered record and wrong signer are refused.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agent_manifest_verify_test.php
 *
 * Every key is generated here. No firewall, network or production path is touched: the manifest, package and
 * installer live in a temporary directory (OPNMGR_DOWNLOADS_DIR, OPNMGR_AGENT_PACKAGE_DIR).
 */

// Before anything reads .env: this run signs with a key of its own and names a documentation host.
$releaseKp = sodium_crypto_sign_keypair();
$releaseSk = sodium_crypto_sign_secretkey($releaseKp);
$releasePk = base64_encode(sodium_crypto_sign_publickey($releaseKp));
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode($releaseSk));
putenv('APP_URL=https://manager.example.test');
$work = sys_get_temp_dir() . '/opnmgr-manifest-verify-' . getmypid();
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

$agentDir = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent';
$verifier = $agentDir . '/manifest_verify.py';
$selfUpdate = $agentDir . '/self_update.sh';
$version = AGENT_VERSION;
[$maj, $min, $pat] = array_map('intval', explode('.', $version));
$older = $maj . '.' . $min . '.' . max(0, $pat - 1);
$newer = $maj . '.' . $min . '.' . ($pat + 1);

$made = ['fw' => []];
$prevStage = db()->query("SELECT `value` FROM settings WHERE `name` = 'agent_rollout_stage'")->fetchColumn();
$prevVer = db()->query("SELECT `value` FROM settings WHERE `name` = 'agent_rollout_version'")->fetchColumn();
$restoreMode = test_set_agent_auth_mode('require_signed');

register_shutdown_function(function () use (&$made, $work, $prevStage, $prevVer, $restoreMode) {
    foreach ($made['fw'] as $id) {
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'firewall_agents', 'system_logs'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach (['agent_rollout_stage' => $prevStage, 'agent_rollout_version' => $prevVer] as $k => $v) {
        if ($v === false) {
            db()->prepare('DELETE FROM settings WHERE `name` = ?')->execute([$k]);
        } else {
            db()->prepare('UPDATE settings SET `value` = ? WHERE `name` = ?')->execute([$v, $k]);
        }
    }
    $restoreMode();
    exec('rm -rf ' . escapeshellarg($work));
});

/** Run a command; returns [exit, stdout, stderr]. $env adds to the inherited environment. */
function mv_run(array $cmd, array $env = []): array {
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT, $env ? array_merge(getenv(), $env) : null);
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return [proc_close($p), $out, $err];
}

/** Sign a manifest array with a secret key and write the envelope. */
function mv_write_manifest(string $path, array $manifest, string $sk): void {
    $body = json_encode($manifest, JSON_UNESCAPED_SLASHES);
    file_put_contents($path, json_encode([
        'algorithm'  => 'Ed25519',
        'public_key' => base64_encode(sodium_crypto_sign_publickey_from_secretkey($sk)),
        'signature'  => base64_encode(sodium_crypto_sign_detached($body, $sk)),
        'manifest'   => $body,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
}

function mv_verify(string $manifest, string $pin, string $current, string $offered, string $pkg, string $inst): array {
    global $verifier;
    return mv_run(['python3', '-I', '-B', $verifier, 'verify', '--manifest', $manifest, '--pubkey-file', $pin,
                   '--current', $current, '--offered', $offered, '--package', $pkg, '--installer', $inst]);
}

// --- fixture: a real 1.9.5 package, staged, with the real installer, signed into a manifest ------------------------
[$rc, $out, $err] = mv_run(['sh', TEST_ROOT . '/scripts/build_agent_package.sh'], ['OUT_DIR' => $work . '/build']);
$built = $work . '/build/' . agent_package_name($version);
if ($rc !== 0 || !is_file($built)) {
    fwrite(STDERR, "could not build the agent package: {$err}\n");
    exit(1);
}
$staged = agent_package_stage_local($built, ['source' => 'test-build'], $downloads . '/plugins');
copy(TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh', $downloads . '/plugins/install_opnmanager_agent.sh');
$manifest = build_release_manifest($downloads);
mv_write_manifest($downloads . '/manifest.json', $manifest, $releaseSk);
$pkgPath  = $downloads . '/plugins/' . agent_package_name($version);
$instPath = $downloads . '/plugins/install_opnmanager_agent.sh';
$pin = $work . '/release_pubkey';
file_put_contents($pin, $releasePk . "\n");

// ===========================================================================
T::group('1. manifest_verify.py: the agent-side verifier');

// compile() rather than py_compile, which would write a __pycache__ into the agent source tree.
[$rc, , $err] = mv_run(['python3', '-I', '-B', '-c', 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")', $verifier]);
T::eq(0, $rc, 'manifest_verify.py compiles ' . trim($err));

// Its Ed25519 must agree with libsodium, which signs the manifest.
$cases = [];
for ($i = 0; $i < 12; $i++) {
    $kp = sodium_crypto_sign_keypair();
    $msg = random_bytes(1 + $i * 53);
    $sig = sodium_crypto_sign_detached($msg, sodium_crypto_sign_secretkey($kp));
    $bad = $sig;
    $bad[$i % 64] = chr(ord($bad[$i % 64]) ^ 0x01);
    $cases[] = [bin2hex(sodium_crypto_sign_publickey($kp)), bin2hex($msg), bin2hex($sig), bin2hex($bad)];
}
// Malleated signature: s + L verifies in a naive implementation; RFC 8032 and libsodium refuse it.
$kp = sodium_crypto_sign_keypair();
$msg = 'malleability';
$sig = sodium_crypto_sign_detached($msg, sodium_crypto_sign_secretkey($kp));
// L = 2^252 + 27742317777372353535851937790883648493, little-endian like s; add byte by byte (no GMP needed).
$L = strrev((string)hex2bin('1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed'));
$sPlusL = '';
$carry = 0;
for ($i = 0; $i < 32; $i++) {
    $v = ord($sig[32 + $i]) + ord($L[$i]) + $carry;
    $sPlusL .= chr($v & 0xff);
    $carry = $v >> 8;
}
$malleated = substr($sig, 0, 32) . $sPlusL;   // s < L, so s + L < 2^256: no carry out
T::ok(!sodium_crypto_sign_verify_detached($malleated, $msg, sodium_crypto_sign_publickey($kp)), '(libsodium refuses s + L)');
file_put_contents($work . '/ed_cases.json', json_encode(['cases' => $cases,
    'malleated' => [bin2hex(sodium_crypto_sign_publickey($kp)), bin2hex($msg), bin2hex($malleated), bin2hex($sig)]]));
[$rc, $out, $err] = mv_run(['python3', '-I', '-B', '-c', '
import json, sys
sys.path.insert(0, sys.argv[1])
import manifest_verify as m
d = json.load(open(sys.argv[2]))
res = []
for pk, msg, sig, bad in d["cases"]:
    pk, msg, sig, bad = map(bytes.fromhex, (pk, msg, sig, bad))
    res.append([m.ed25519_verify(pk, msg, sig), m.ed25519_verify(pk, msg, bad), m.ed25519_verify(pk, msg + b"x", sig)])
pk, msg, mal, good = map(bytes.fromhex, d["malleated"])
print(json.dumps({"cases": res, "malleated": m.ed25519_verify(pk, msg, mal), "unmalleated": m.ed25519_verify(pk, msg, good)}))
', $agentDir, $work . '/ed_cases.json']);
$ed = json_decode($out, true);
T::ok($rc === 0 && is_array($ed), 'the Ed25519 cross-check ran ' . trim($err));
$cases = $ed['cases'] ?? [];
T::ok(count($cases) === 12 && !array_filter($cases, fn($c) => $c !== [true, false, false]),
      'it accepts 12 of 12 libsodium signatures and refuses each with a flipped bit or a changed message');
T::ok(($ed['unmalleated'] ?? false) === true && ($ed['malleated'] ?? true) === false, 'and refuses a malleated signature (s + L)');

[$rc, $out, $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 0 && trim($out) === $staged['sha256'], "a manifest signed by this manager verifies and yields the package checksum ({$rc}) " . trim($err));

[$rc, $out] = mv_run(['python3', '-I', '-B', $verifier, 'key-id', '--pubkey-file', $pin]);
T::eq(agent_release_key_id_b64($releasePk), trim($out), 'the agent and the manager compute the same key id');
[$rc] = mv_run(['python3', '-I', '-B', $verifier, 'check-key', base64_encode('not a key')]);
T::ok($rc !== 0, 'check-key refuses something that is not an Ed25519 key');

// Tampered body, same signature.
$env = json_decode((string)file_get_contents($downloads . '/manifest.json'), true);
$t = $env;
$t['manifest'] = str_replace($staged['sha256'], hash('sha256', 'evil'), $t['manifest']);
file_put_contents($work . '/tampered.json', json_encode($t));
[$rc, , $err] = mv_verify($work . '/tampered.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'signature does not verify'), 'a manifest edited after signing is refused: ' . trim($err));

// Re-signed by someone else's key, which names itself in the envelope.
$evil = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
mv_write_manifest($work . '/other_key.json', $manifest, $evil);
[$rc, , $err] = mv_verify($work . '/other_key.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'not the pinned key'), 'a manifest signed by another key is refused: ' . trim($err));
$t = json_decode((string)file_get_contents($work . '/other_key.json'), true);
$t['public_key'] = $releasePk;   // claims the pinned key, signature by the other
file_put_contents($work . '/other_key2.json', json_encode($t));
[$rc, , $err] = mv_verify($work . '/other_key2.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'signature does not verify'), 'also when the envelope claims the pinned key');

// Downgrade and reinstall.
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $version, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'downgrade refused'), 'the same version is refused: ' . trim($err));
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $newer, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'downgrade refused'), 'an older version than the running one is refused');
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $newer, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'does not list'), 'a version the manifest does not list is refused: ' . trim($err));

// Package and installer bytes.
copy($pkgPath, $work . '/pkg_tampered.tar.gz');
file_put_contents($work . '/pkg_tampered.tar.gz', 'x', FILE_APPEND);
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $version, $work . '/pkg_tampered.tar.gz', $instPath);
T::ok($rc === 1 && str_contains($err, 'package checksum mismatch'), 'a package that differs from the manifest is refused');
copy($instPath, $work . '/inst_tampered.sh');
file_put_contents($work . '/inst_tampered.sh', "\necho owned\n", FILE_APPEND);
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $version, $pkgPath, $work . '/inst_tampered.sh');
T::ok($rc === 1 && str_contains($err, 'installer checksum'), 'an installer that differs from the manifest is refused');

// Correctly signed, but internally inconsistent manifests.
$m2 = $manifest;
$m2['artifacts']['plugins/' . agent_package_name($version)]['version'] = $newer;
mv_write_manifest($work . '/wrong_version.json', $m2, $releaseSk);
[$rc, , $err] = mv_verify($work . '/wrong_version.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'lists'), 'a signed entry naming another version is refused: ' . trim($err));
$otherInst = str_replace('PLUGIN_VERSION="' . $version . '"', 'PLUGIN_VERSION="' . $older . '"', (string)file_get_contents($instPath));
file_put_contents($work . '/inst_older.sh', $otherInst);
$m3 = $manifest;
$m3['artifacts']['plugins/install_opnmanager_agent.sh']['sha256'] = hash('sha256', $otherInst);
mv_write_manifest($work . '/older_installer.json', $m3, $releaseSk);
[$rc, , $err] = mv_verify($work . '/older_installer.json', $pin, $older, $version, $pkgPath, $work . '/inst_older.sh');
T::ok($rc === 1 && str_contains($err, 'signed installer installs'), 'a signed installer for another version is refused: ' . trim($err));

// ===========================================================================
T::group('2. self_update.sh: end to end on the built package, through the real installer (verify-only)');

$base = 'file://' . $work;
$su = function (string $current, string $offered, array $env = [], ?string $server = null) use ($selfUpdate, $base, $pin, $work) {
    return mv_run(['sh', $selfUpdate, $server ?? $base, $offered, $current], $env + [
        'OPNMGR_RELEASE_PUBKEY_FILE' => $pin, 'OPNMGR_AGENT_STATE_DIR' => $work . '/state', 'OPNMGR_VERIFY_ONLY' => '1']);
};
[$rc, $out, $err] = $su($older, $version);
T::ok($rc === 0 && str_contains($out, 'VERIFIED') && str_contains($out, "Verified agent {$version}. OPNMGR_VERIFY_ONLY=1"),
      "a verified update reaches the installer, which verifies it again ({$rc}) " . trim($err));
T::ok(str_contains($out, 'Using the verified package'), 'the installer uses the package the agent verified rather than downloading again');
T::ok(!glob($work . '/state/update.*') && !is_dir($work . '/state/self_update.lock'), 'the work directory and the lock are removed');

[$rc, $out, $err] = $su($version, $version);
T::ok($rc !== 0 && str_contains($err, 'downgrade refused') && !str_contains($out, 'Verified agent'), 'the running version is not reinstalled');

// A substituted package on the server.
@mkdir($work . '/evil', 0700);
exec('cp -r ' . escapeshellarg($downloads) . ' ' . escapeshellarg($work . '/evil/downloads'));
file_put_contents($work . '/evil/downloads/plugins/' . agent_package_name($version), 'x', FILE_APPEND);
[$rc, $out, $err] = $su($older, $version, [], 'file://' . $work . '/evil');
T::ok($rc !== 0 && str_contains($err, 'package checksum mismatch') && !str_contains($out, 'Verified agent') && !str_contains($out, 'Installer'),
      'a substituted package is refused before the installer runs: ' . trim(strtok($err, "\n")));
// The same substitution with a manifest re-signed to match it, by any key but the pinned one.
mv_write_manifest($work . '/evil/downloads/manifest.json', build_release_manifest($work . '/evil/downloads'), $evil);
[$rc, $out, $err] = $su($older, $version, [], 'file://' . $work . '/evil');
T::ok($rc !== 0 && str_contains($err, 'not the pinned key') && !str_contains($out, 'Verified agent'),
      'a manifest re-signed to match it is refused (wrong key)');

$otherPin = $work . '/other_pubkey';
file_put_contents($otherPin, base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())));
[$rc, $out, $err] = $su($older, $version, ['OPNMGR_RELEASE_PUBKEY_FILE' => $otherPin]);
T::ok($rc !== 0 && str_contains($err, 'not the pinned key'), 'a manager whose key differs from the pinned one is refused');
[$rc, , $err] = $su($older, $version, ['OPNMGR_RELEASE_PUBKEY_FILE' => $work . '/missing']);
T::ok($rc !== 0 && str_contains($err, 'no release key pinned'), 'without a pinned key it does nothing');
[$rc, , $err] = $su($older, $version, ['OPNMGR_VERIFY_ONLY' => '']);
T::ok($rc !== 0 && str_contains($err, 'file:// is only accepted'), 'a local fixture URL is never used for a real install');
[$rc, , $err] = $su($older, '1.9.5; touch /tmp/x');
T::ok($rc !== 0 && str_contains($err, 'not a version'), 'an offered version that is not a version is refused');

// ===========================================================================
T::group('3. agent_checkin.php: offers per agent capability');

$hw  = md5('mverify-' . random_bytes(6));
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
db()->prepare("INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed,
                   api_key_issued_at, agent_signing_supported, status, platform_family, platform_verified_at, last_checkin,
                   agent_rollout_pilot)
               VALUES ('__mverify__', ?, '198.51.100.41', ?, ?, 1, NOW(), 1, 'online', 'opnsense', NOW(), NOW(), 1)")
    ->execute([$hw, opnmgr_encrypt($key), opnmgr_encrypt($sec)]);
$fwId = (int)db()->lastInsertId();
$made['fw'][] = $fwId;
foreach (['agent_rollout_stage' => 'pilot', 'agent_rollout_version' => $version] as $k => $v) {
    db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$k, $v]);
}

$checkin = function (array $extra) use ($fwId, $hw, $key, $sec, $older): array {
    $body = json_encode(['firewall_id' => $fwId, 'hardware_id' => $hw, 'agent_version' => $older] + $extra);
    $ts = (string)time();
    $n = bin2hex(random_bytes(12));
    $r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => [
        'X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $n, hash('sha256', $body)]), $sec)]]);
    return $r['json'] ?? ['_status' => $r['status'], '_body' => substr($r['body'], 0, 300)];
};
$verifying = ['update_verify' => 'manifest-v1', 'release_key_id' => ''];
$keyId = agent_release_key_id_b64($releasePk);

$j = $checkin([]);
T::ok(!empty($j['agent_update_available']) && str_contains((string)($j['update_command'] ?? ''), 'OPNMGR_AGENT_SHA256=' . $staged['sha256']),
      'an agent that does not verify (1.9.4) is offered the update command as before ' . json_encode(array_intersect_key($j, ['_status' => 1, '_body' => 1])));
T::ok(str_contains((string)($j['update_command'] ?? ''), 'OPNMGR_RELEASE_PUBKEY=' . $releasePk),
      'and the command passes the release key for the new installer to pin');
T::ok(!isset($j['agent_update_verify']) && !isset($j['release_public_key']), 'it is not told about manifest verification');

$j = $checkin($verifying);
T::ok(!empty($j['agent_update_available']) && ($j['agent_update_verify'] ?? '') === 'manifest-v1',
      'a verifying agent is offered the update with manifest verification');
T::eq($releasePk, $j['release_public_key'] ?? null, 'and is given the release key to pin');
$j = $checkin(['update_verify' => 'manifest-v1', 'release_key_id' => $keyId]);
T::ok(!empty($j['agent_update_available']) && ($j['agent_update_verify'] ?? '') === 'manifest-v1', 'also once it reports the pinned key id');

$j = $checkin(['update_verify' => 'manifest-v1', 'release_key_id' => str_repeat('0', 16)]);
T::ok(empty($j['agent_update_available']) && ($j['agent_rollout_stage'] ?? '') === 'release-key-mismatch',
      'an agent that pinned another key is held, not sent an update it would refuse');

// Stale manifest: signed, valid, but without the staged package (what a manager that never re-signed publishes).
$stale = $manifest;
unset($stale['artifacts']['plugins/' . agent_package_name($version)]);
mv_write_manifest($downloads . '/manifest.json', $stale, $releaseSk);
$j = $checkin($verifying);
T::ok(empty($j['agent_update_available']) && !empty($j['agent_update_held']) && ($j['agent_rollout_stage'] ?? '') === 'manifest-unverified',
      'with a stale manifest a verifying agent is held');
$j = $checkin([]);
T::ok(!empty($j['agent_update_available']), 'while an agent that does not verify is still offered the update');

file_put_contents($downloads . '/manifest.json', json_encode($t));   // signed by another key
$j = $checkin($verifying);
T::ok(empty($j['agent_update_available']) && ($j['agent_rollout_stage'] ?? '') === 'manifest-unverified', 'so is one with a manifest that does not verify');
mv_write_manifest($downloads . '/manifest.json', $manifest, $releaseSk);

// Installer changed after signing.
file_put_contents($instPath, "\n# edited\n", FILE_APPEND);
$j = $checkin($verifying);
T::ok(empty($j['agent_update_available']) && ($j['agent_rollout_stage'] ?? '') === 'manifest-unverified',
      'and one whose served installer no longer matches the manifest');
copy(TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh', $instPath);

// A manager with no release signing key: nothing new is sent, nothing is held for an agent with no key pinned.
putenv('OPNMGR_RELEASE_SIGNING_KEY=');
$j = $checkin($verifying);
T::ok(!empty($j['agent_update_available']) && !isset($j['agent_update_verify']) && !isset($j['release_public_key'])
      && !str_contains((string)($j['update_command'] ?? ''), 'OPNMGR_RELEASE_PUBKEY'),
      'without a signing key a verifying agent with nothing pinned gets the legacy offer (it falls back to it)');
$j = $checkin(['update_verify' => 'manifest-v1', 'release_key_id' => $keyId]);
T::ok(empty($j['agent_update_available']) && !empty($j['agent_update_held']), 'one that already pinned a key is held instead');
$j = $checkin([]);
T::ok(!empty($j['agent_update_available']), 'and an agent that does not verify is unaffected');
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode($releaseSk));

// ===========================================================================
T::group('4. further refusals, on both sides (manifest_verify.py on the firewall, verify_release_manifest() on the manager)');

// Signed and internally consistent, but the size the signer recorded is not the downloaded size.
$m4 = $manifest;
$m4['artifacts']['plugins/' . agent_package_name($version)]['size'] += 1;
mv_write_manifest($work . '/wrong_size.json', $m4, $releaseSk);
[$rc, , $err] = mv_verify($work . '/wrong_size.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'package size differs'), 'a package whose size differs from the signed size is refused: ' . trim($err));

// A manifest format this verifier does not know, an envelope naming another algorithm, an envelope without a signature.
$m5 = $manifest;
$m5['manifest_version'] = 2;
mv_write_manifest($work . '/format2.json', $m5, $releaseSk);
[$rc, , $err] = mv_verify($work . '/format2.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'unknown format'), 'a correctly signed manifest of an unknown format is refused: ' . trim($err));
$e = json_decode((string)file_get_contents($downloads . '/manifest.json'), true);
$e['algorithm'] = 'RSA';
file_put_contents($work . '/algo.json', json_encode($e));
[$rc, , $err] = mv_verify($work . '/algo.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'unsupported signature algorithm'), 'an envelope naming another algorithm is refused');
$e = json_decode((string)file_get_contents($downloads . '/manifest.json'), true);
unset($e['signature']);
file_put_contents($work . '/nosig.json', json_encode($e));
[$rc, , $err] = mv_verify($work . '/nosig.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'incomplete'), 'an envelope without a signature is refused');

// Truncated download (what a broken transfer leaves).
file_put_contents($work . '/pkg_truncated.tar.gz', substr((string)file_get_contents($pkgPath), 0, intdiv((int)filesize($pkgPath), 2)));
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $version, $work . '/pkg_truncated.tar.gz', $instPath);
T::ok($rc === 1 && str_contains($err, 'package checksum mismatch'), 'a truncated package is refused');

// Wrong platform: the pfSense agent package offered where the OPNsense one is expected.
[$rc, , $err] = mv_run(['sh', TEST_ROOT . '/scripts/build_pfsense_agent_package.sh'], ['OUT_DIR' => $work . '/build']);
$pfPkg = glob($work . '/build/opnmgr-agent-pfsense-*.tar.gz')[0] ?? '';
T::ok($rc === 0 && $pfPkg !== '', 'precondition: the pfSense agent package builds ' . trim($err));
[$rc, , $err] = mv_verify($downloads . '/manifest.json', $pin, $older, $version, $pfPkg, $instPath);
T::ok($rc === 1 && str_contains($err, 'package checksum mismatch'), 'the pfSense package in place of the OPNsense package is refused');
$m6 = ['manifest_version' => 1, 'generated_at' => gmdate('c'), 'artifacts' => [
    'pfsense/' . basename($pfPkg) => ['path' => 'downloads/pfsense/' . basename($pfPkg), 'sha256' => hash_file('sha256', $pfPkg),
                                       'size' => filesize($pfPkg), 'version' => $version],
    'plugins/install_opnmanager_agent.sh' => $manifest['artifacts']['plugins/install_opnmanager_agent.sh']]];
mv_write_manifest($work . '/pf_only.json', $m6, $releaseSk);
[$rc, , $err] = mv_verify($work . '/pf_only.json', $pin, $older, $version, $pfPkg, $instPath);
T::ok($rc === 1 && str_contains($err, 'does not list plugins/os-opnmanager-agent-'),
      'a signed manifest that vouches only for a pfSense package does not vouch for an OPNsense update: ' . trim($err));

// Freshness. The manifest carries generated_at but no expiry, and neither verifier checks its age: an old, correctly
// signed manifest still verifies (documented, not a pass for freshness). What an old manifest cannot do is move an
// agent backwards: the running version, not the manifest, sets the floor.
$m7 = $manifest;
$m7['generated_at'] = '2000-01-01T00:00:00+00:00';
mv_write_manifest($work . '/old.json', $m7, $releaseSk);
[$rc, , $err] = mv_verify($work . '/old.json', $pin, $older, $version, $pkgPath, $instPath);
T::ok($rc === 0, 'documented behaviour: a manifest generated in 2000 still verifies (no expiry is enforced) ' . trim($err));
[$rc, , $err] = mv_verify($work . '/old.json', $pin, $newer, $version, $pkgPath, $instPath);
T::ok($rc === 1 && str_contains($err, 'downgrade refused'), 'but replaying it to an agent that is already newer is a refused downgrade');

// The manager side of the same checks.
$env = json_decode((string)file_get_contents($downloads . '/manifest.json'), true);
$v = verify_release_manifest($env, $releasePk);
T::ok($v['ok'] && isset($v['manifest']['artifacts']['plugins/' . agent_package_name($version)]), 'verify_release_manifest(): the published manifest verifies against the manager key');
$v = verify_release_manifest($env, base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())));
T::ok(!$v['ok'] && str_contains($v['error'], 'unexpected key'), 'verify_release_manifest(): refused against another expected key');
$v = verify_release_manifest(json_decode((string)file_get_contents($work . '/other_key.json'), true), $releasePk);
T::ok(!$v['ok'] && str_contains($v['error'], 'unexpected key'), 'verify_release_manifest(): a manifest re-signed by another key is refused');
$t2 = $env;
$t2['manifest'] = str_replace('"manifest_version":1', '"manifest_version":1 ', $t2['manifest']);
$v = verify_release_manifest($t2, $releasePk);
T::ok(!$v['ok'] && str_contains($v['error'], 'signature is not valid'), 'verify_release_manifest(): a body changed after signing is refused');
$t2 = $env;
$t2['signature'] = base64_encode('short');
$v = verify_release_manifest($t2, $releasePk);
T::ok(!$v['ok'] && str_contains($v['error'], 'Malformed'), 'verify_release_manifest(): a malformed signature is refused');
$t2 = $env;
unset($t2['manifest']);
T::ok(!verify_release_manifest($t2, $releasePk)['ok'], 'verify_release_manifest(): an envelope without a body is refused');
$junk = 'not json';
$t2 = ['algorithm' => 'Ed25519', 'public_key' => $releasePk, 'manifest' => $junk,
       'signature' => base64_encode(sodium_crypto_sign_detached($junk, $releaseSk))];
$v = verify_release_manifest($t2, $releasePk);
T::ok(!$v['ok'] && str_contains($v['error'], 'not valid JSON'), 'verify_release_manifest(): a signed body that is not JSON is refused');

// The manager never offers an older agent: an agent newer than the published version is offered nothing.
$checkinAs = function (string $agentVersion, array $extra) use ($fwId, $hw, $key, $sec): array {
    $body = json_encode(['firewall_id' => $fwId, 'hardware_id' => $hw, 'agent_version' => $agentVersion] + $extra);
    $ts = (string)time();
    $n = bin2hex(random_bytes(12));
    $r = call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => [
        'X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $n, hash('sha256', $body)]), $sec)]]);
    return $r['json'] ?? [];
};
$j = $checkinAs($newer, $verifying);
T::ok(!empty($j['success']) && empty($j['agent_update_available']) && !isset($j['update_command']),
      "an agent running {$newer} (newer than the published {$version}) is offered nothing: the manager never offers a downgrade");
$j = $checkinAs($version, []);
T::ok(!empty($j['success']) && empty($j['agent_update_available']), 'nor a reinstall of the version it runs');

// ===========================================================================
T::group('5. project release records: the release workflow\'s own signer and verifier, with a disposable key');

// scripts/sign_agent_release.php exactly as .github/workflows/release.yml runs it, with an Ed25519 identity made here
// and pinned through OPNMGR_AGENT_RELEASE_KEYS_FILE. The project key and its secret are never used.
$rel = $work . '/release';
@mkdir($rel, 0700, true);
$opnPkg = $rel . '/' . basename($built);
$pfRelPkg = $rel . '/' . basename($pfPkg);
copy($built, $opnPkg);
copy($pfPkg, $pfRelPkg);
$opnRec = $rel . '/' . agent_release_record_name($version);
$pfRec = (string)preg_replace('/\.tar\.gz$/', '.release.json', $pfRelPkg);
$relKp = sodium_crypto_sign_keypair();
$relSecret = base64_encode(sodium_crypto_sign_secretkey($relKp));
file_put_contents($work . '/release_keys.pub', "# disposable test key\n" . base64_encode(sodium_crypto_sign_publickey($relKp)) . "\n");
$intruderKp = sodium_crypto_sign_keypair();
$intruderSecret = base64_encode(sodium_crypto_sign_secretkey($intruderKp));
$relEnv = ['OPNMGR_AGENT_RELEASE_KEYS_FILE' => $work . '/release_keys.pub', 'OPNMGR_AGENT_RELEASE_PUBKEYS' => '', 'GITHUB_SHA' => str_repeat('a', 40)];
$sign = fn(string $pkg, string $secret, array $extra = [], array $envExtra = []) => mv_run(
    array_merge(['php', TEST_ROOT . '/scripts/sign_agent_release.php', '--sign', $pkg], $extra),
    $envExtra + $relEnv + ['OPNMGR_AGENT_RELEASE_KEY' => $secret]);
$check = fn(string $pkg, ?string $record = null, array $extra = []) => mv_run(
    array_merge(['php', TEST_ROOT . '/scripts/sign_agent_release.php', '--verify', $pkg], $record !== null ? [$record] : [], $extra), $relEnv);

[$rc, , $err] = $sign($opnPkg, $relSecret);
T::ok($rc === 0 && is_file($opnRec), 'the OPNsense package is signed ' . trim($err));
[$rc, , $err] = $sign($pfRelPkg, $relSecret, ['--platform', 'pfsense']);
T::ok($rc === 0 && is_file($pfRec), 'the pfSense package is signed (platform pfsense) ' . trim($err));
[$rc, $out] = $check($opnPkg);
T::ok($rc === 0 && str_contains($out, 'OK  agent ' . $version), 'the OPNsense pair verifies as a manager would');
[$rc, $out] = $check($pfRelPkg, null, ['--platform', 'pfsense']);
T::ok($rc === 0 && str_starts_with($out, 'OK  agent '), 'the pfSense pair verifies');
$body = json_decode((string)(json_decode((string)file_get_contents($opnRec), true)['body'] ?? ''), true);
T::ok(($body['platform'] ?? '') === 'opnsense' && ($body['sha256'] ?? '') === hash_file('sha256', $opnPkg) && ($body['size'] ?? 0) === filesize($opnPkg)
      && ($body['package'] ?? '') === basename($opnPkg) && ($body['source_commit'] ?? '') === str_repeat('a', 40),
      'the signed record names the artifact, its platform, digest, size and source commit');

// SHA256SUMS as the workflow writes it, and as a user checks it.
[$rc, , $err] = mv_run(['sh', '-c', 'cd "$1" && sha256sum ./* > SHA256SUMS && sha256sum -c SHA256SUMS', 'sums', $rel]);
T::ok($rc === 0, 'SHA256SUMS over the packages and records checks out with sha256sum -c ' . trim($err));
$sums = (string)file_get_contents($rel . '/SHA256SUMS');
file_put_contents($work . '/SHA256SUMS.bad', preg_replace('/^[0-9a-f]{64}/', str_repeat('0', 64), $sums, 1));
[$rc] = mv_run(['sh', '-c', 'cd "$1" && sha256sum -c "$2"', 'sums', $rel, $work . '/SHA256SUMS.bad']);
T::ok($rc !== 0, 'and sha256sum -c fails when a file does not match its line');

// Refusals.
[$rc, , $err] = $check($opnPkg, $pfRec);
T::ok($rc !== 0, 'wrong platform: the OPNsense package against the pfSense record is refused: ' . trim((string)strtok($err, "\n")));
[$rc, , $err] = $check($pfRelPkg, $pfRec);
T::ok($rc !== 0 && str_contains($err, 'incompatible_platform'), 'wrong platform: the pfSense pair verified as an OPNsense release is refused');
file_put_contents($work . '/trunc.tar.gz', substr((string)file_get_contents($opnPkg), 0, intdiv((int)filesize($opnPkg), 2)));
[$rc, , $err] = $check($work . '/trunc.tar.gz', $opnRec);
T::ok($rc !== 0, 'a truncated package with a valid record is refused: ' . trim((string)strtok($err, "\n")));
$rec = json_decode((string)file_get_contents($opnRec), true);
$rec['body'] = str_replace('"agent_version":"' . $version . '"', '"agent_version":"' . $newer . '"', (string)$rec['body']);
file_put_contents($work . '/tampered.release.json', json_encode($rec));
[$rc, , $err] = $check($opnPkg, $work . '/tampered.release.json');
T::ok($rc !== 0 && str_contains($err, 'signature_invalid'), 'a record field changed after signing is refused: ' . trim((string)strtok($err, "\n")));
[$rc, , $err] = $sign($opnPkg, $intruderSecret, ['--out', $work . '/intruder.release.json']);
T::ok($rc !== 0 && str_contains($err, 'not pinned'), 'the signer refuses a key that is not pinned (managers would refuse the release)');
// A record really signed by another key (trusted while signing), then verified by a manager that pins only ours.
[$rc] = $sign($opnPkg, $intruderSecret, ['--out', $work . '/intruder.release.json'],
              ['OPNMGR_AGENT_RELEASE_PUBKEYS' => base64_encode(sodium_crypto_sign_publickey($intruderKp))]);
[$rc2, , $err] = $check($opnPkg, $work . '/intruder.release.json');
T::ok($rc === 0 && $rc2 !== 0 && str_contains($err, 'untrusted_key'), 'wrong signer: a record signed by a key the manager does not pin is refused: ' . trim((string)strtok($err, "\n")));

exit(T::summary());
