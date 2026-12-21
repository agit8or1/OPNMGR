<?php
/**
 * Verify and stage the OPNsense agent package this manager installs.
 *
 * Run once after installing or upgrading the manager, before enrolling a
 * firewall. Until a verified package is staged, Settings and Add Firewall show
 * why instead of an install command that would fail on the firewall.
 *
 *   php scripts/stage_agent_package.php
 *       Make enrollment ready. Already staged: re-verifies and stops. A package
 *       already on disk with no record (installs before 3.81.0) is adopted, as is,
 *       if its contents match a fresh build of the tracked source. Otherwise the
 *       package and its signed record are downloaded from this version's GitHub
 *       release (or, when this version has none, the newest published release that
 *       carries the same agent) and verified.
 *
 *   php scripts/stage_agent_package.php --import <dir | package.tar.gz> [record.json]
 *       Offline: verify and stage files you copied here yourself. A directory is
 *       searched for os-opnmanager-agent-<version>.tar.gz and its .release.json.
 *
 *   php scripts/stage_agent_package.php --build-local
 *       Build the package from plugin/os-opnmanager-agent/ on this manager and
 *       stage it, trusting the checkout rather than a release signature.
 *
 *   php scripts/stage_agent_package.php --status
 *       Report readiness and change nothing. Exit 0 ready, 1 not ready.
 *
 *   php scripts/stage_agent_package.php --platform pfsense [--status | --import ... | --build-local]
 *       The same for the pfSense agent (agent/pfsense/, inc/pfsense_agent_package.php):
 *       staged into downloads/pfsense/ beside its tracked installer, with a signed
 *       release record (platform "pfsense"), a local-build record, or adoption of
 *       a package already there whose contents match a build of the tracked source.
 *       Without --platform, --status also prints a line for the pfSense package;
 *       its exit code stays the OPNsense one.
 *
 * Options: --release-url <base> (or OPNMGR_AGENT_RELEASE_URL) to download from a
 * mirror; --no-manifest to skip re-signing downloads/manifest.json afterwards.
 *
 * Existing packages are never replaced or deleted, and nothing here touches the
 * database, enrolled firewalls, their credentials or the signing keys.
 *
 * @since 3.81.0
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("stage_agent_package.php may only be run from the command line\n");
}

require_once __DIR__ . '/../inc/agent_package.php';
require_once __DIR__ . '/../inc/pfsense_agent_package.php';

$args = $argv;
array_shift($args);
$has = fn(string $f) => in_array($f, $args, true);
$opt = function (string $name) use ($args): ?string {
    $i = array_search($name, $args, true);
    return ($i !== false && isset($args[$i + 1])) ? $args[$i + 1] : null;
};

$version = agent_expected_version();
$dir     = agent_package_dir();
$root    = agent_package_root();

/** Print a failure with its remediation and exit. */
function stage_fail(array $r, int $code = 1): void {
    fwrite(STDERR, "NOT READY [{$r['code']}]: {$r['error']}\n");
    if (!empty($r['remediation'])) {
        fwrite(STDERR, "What to do:\n");
        foreach ($r['remediation'] as $step) {
            fwrite(STDERR, "  - {$step}\n");
        }
    }
    exit($code);
}

/** Report success and re-sign the local agent update manifest. */
function stage_done(array $r, bool $republish): void {
    printf("READY: agent %s staged (%s)\n  sha256 %s\n", $r['version'], $r['source'], $r['sha256']);
    if (!empty($r['changed']) && $republish) {
        $m = agent_package_republish_manifest();
        echo $m['ok']
            ? "  {$m['message']}, so agent updates can verify this package too\n"
            : "  NOTE: downloads/manifest.json was not re-signed ({$m['message']}).\n"
              . "        Enrollment does not need it; agent updates do. Run: php scripts/sign_release.php --publish\n";
    }
    echo "Enrollment commands are now shown on Settings and Add Firewall.\n";
    exit(0);
}

/** Build the tracked source into a scratch directory. */
function stage_build_local(string $root, string $version): array {
    $tmp = sys_get_temp_dir() . '/opnmgr-agent-build-' . bin2hex(random_bytes(6));
    mkdir($tmp, 0700);
    exec('OUT_DIR=' . escapeshellarg($tmp) . ' sh ' . escapeshellarg($root . '/scripts/build_agent_package.sh') . ' 2>&1', $out, $rc);
    $path = $tmp . '/' . agent_package_name($version);
    if ($rc !== 0 || !is_file($path)) {
        return agent_package_error('build_failed', 'Building the agent from plugin/os-opnmanager-agent/ failed: '
            . trim(implode(' ', array_slice($out, -2))), ['Check the checkout is complete: git status plugin/']);
    }
    return ['ok' => true, 'path' => $path, 'tmp' => $tmp,
            'commit' => trim((string)@shell_exec('git -C ' . escapeshellarg($root) . ' rev-parse HEAD 2>/dev/null')) ?: null];
}

function stage_cleanup(?string $tmp): void {
    if ($tmp && is_dir($tmp)) {
        foreach (glob($tmp . '/*') ?: [] as $f) { @unlink($f); }
        @rmdir($tmp);
    }
}

/** Download one file with certificate checks and a size cap. */
function stage_download(string $url, string $dest): array {
    $ctx = stream_context_create([
        'http' => ['timeout' => 30, 'follow_location' => 1, 'max_redirects' => 5, 'ignore_errors' => true,
                   'header' => "User-Agent: OPNManager-stage-agent\r\n"],
        'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $in = @fopen($url, 'rb', false, $ctx);
    if (!$in) {
        $e = error_get_last()['message'] ?? 'connection failed';
        return ['ok' => false, 'error' => "cannot reach {$url} ({$e})", 'status' => 0];
    }
    $meta = stream_get_meta_data($in);
    $status = 0;
    foreach ($meta['wrapper_data'] ?? [] as $h) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) { $status = (int)$m[1]; }
    }
    if ($status !== 200) {
        fclose($in);
        return ['ok' => false, 'error' => "{$url} returned HTTP {$status}", 'status' => $status];
    }
    $data = stream_get_contents($in, 5 * 1024 * 1024 + 1);
    fclose($in);
    if ($data === false || strlen($data) > 5 * 1024 * 1024) {
        return ['ok' => false, 'error' => "{$url} is larger than an agent package can be", 'status' => $status];
    }
    file_put_contents($dest, $data);
    return ['ok' => true, 'error' => '', 'status' => $status];
}

/**
 * Where to download a release from: the explicit mirror if one was given, otherwise this
 * version's release, then (when that is missing) the newest published release carrying
 * the same agent files. Returns the bases to try, in order.
 */
function stage_release_bases(?string $explicit, array $names): array {
    if ($explicit !== null && $explicit !== '') {
        return [rtrim($explicit, '/')];
    }
    $own = 'v' . APP_VERSION;
    $bases = ['https://github.com/agit8or1/OPNMGR/releases/download/' . $own];
    $api = getenv('OPNMGR_AGENT_RELEASE_API') ?: 'https://api.github.com/repos/agit8or1/OPNMGR/releases?per_page=50';
    $ctx = stream_context_create([
        'http' => ['timeout' => 20, 'ignore_errors' => true,
                   'header' => "User-Agent: OPNManager-stage-agent\r\nAccept: application/vnd.github+json\r\n"],
        'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $json = @file_get_contents($api, false, $ctx, 0, 4 * 1024 * 1024);
    $list = is_string($json) ? json_decode($json, true) : null;
    $tag = is_array($list) ? agent_release_fallback_tag($list, $names, $own) : null;
    if ($tag !== null) {
        $bases[] = 'https://github.com/agit8or1/OPNMGR/releases/download/' . $tag;
    }
    return $bases;
}

/**
 * Download both files from the first base that has them. A 404 moves on to the next base;
 * any other failure stops, so a network problem is reported as one.
 */
function stage_fetch_pair(array $bases, array $files, string $label): array {
    $last = ['ok' => false, 'error' => 'no release to download from', 'status' => 404];
    foreach ($bases as $i => $base) {
        echo ($i === 0 ? "Downloading {$label} from {$base}/ ...\n" : "Not found there; trying {$base}/ ...\n");
        foreach ($files as [$name, $dest]) {
            $last = stage_download($base . '/' . $name, $dest);
            if (!$last['ok']) {
                break;
            }
        }
        if ($last['ok'] || $last['status'] !== 404) {
            return $last;
        }
    }
    return $last;
}

/** One informational line about the pfSense package, so --status covers both platforms. */
function stage_pfsense_status_line(): void {
    $p = pfsense_package_readiness();
    echo $p['ok']
        ? sprintf("pfSense: READY: pfSense agent %s (%s)\n  sha256 %s\n", $p['version'], $p['source'], $p['sha256'])
        : sprintf("pfSense: NOT READY [%s]: %s\n  Run: php scripts/stage_agent_package.php --platform pfsense --status\n", $p['code'], $p['error']);
}

$republish = !$has('--no-manifest') && getenv('OPNMGR_AGENT_PACKAGE_DIR') === false;

$platform = $opt('--platform') ?? 'opnsense';
if (!in_array($platform, ['opnsense', 'pfsense'], true)) {
    fwrite(STDERR, "--platform must be opnsense or pfsense\n");
    exit(2);
}
if ($platform === 'pfsense') {
    stage_pfsense($args, $opt, $has, $root, $republish);
}

/** Build the tracked pfSense source into a scratch directory. */
function stage_pfsense_build_local(string $root): array {
    $tmp = sys_get_temp_dir() . '/opnmgr-pfsense-build-' . bin2hex(random_bytes(6));
    mkdir($tmp, 0700);
    exec('OUT_DIR=' . escapeshellarg($tmp) . ' sh ' . escapeshellarg($root . '/scripts/build_pfsense_agent_package.sh') . ' 2>&1', $out, $rc);
    $path = $tmp . '/' . pfsense_package_name(pfsense_expected_version());
    if ($rc !== 0 || !is_file($path)) {
        stage_cleanup($tmp);
        return agent_package_error('build_failed', 'Building the pfSense agent from agent/pfsense/ failed: '
            . trim(implode(' ', array_slice($out, -2))), ['Check the checkout is complete: git status agent/pfsense downloads/pfsense']);
    }
    return ['ok' => true, 'path' => $path, 'tmp' => $tmp,
            'commit' => trim((string)@shell_exec('git -C ' . escapeshellarg($root) . ' rev-parse HEAD 2>/dev/null')) ?: null];
}

/** Report pfSense success, re-sign the manifest when something changed, and exit 0. */
function stage_pfsense_done(array $r, bool $republish): void {
    printf("READY: pfSense agent %s staged (%s)\n  sha256 %s\n", $r['version'], $r['source'], $r['sha256']);
    if (!empty($r['changed']) && $republish) {
        $m = pfsense_package_republish_manifest();
        echo $m['ok']
            ? "  {$m['message']}, so it covers the pfSense package and installer too\n"
            : "  NOTE: downloads/manifest.json was not re-signed ({$m['message']}).\n"
              . "        Enrollment does not need it. Run: php scripts/sign_release.php --publish\n";
    }
    echo "pfSense install commands are now shown on Settings and Add Firewall.\n";
    exit(0);
}

/**
 * The pfSense flow: --status, --import, --build-local, or the default (already
 * staged; adopt a matching unrecorded package; else download a signed release).
 * Always exits.
 */
function stage_pfsense(array $args, callable $opt, callable $has, string $root, bool $republish): void {
    $republish = $republish && getenv('OPNMGR_PFSENSE_PACKAGE_DIR') === false;
    $version = pfsense_expected_version();
    $dir = pfsense_package_dir();

    if ($has('--status')) {
        $r = pfsense_package_readiness();
        if ($r['ok']) {
            printf("READY: pfSense agent %s (%s)\n  sha256 %s\n", $r['version'], $r['source'], $r['sha256']);
            exit(0);
        }
        stage_fail($r);
    }

    if (($src = $opt('--import')) !== null) {
        $pkg = $src;
        $rec = $args[array_search('--import', $args, true) + 2] ?? null;
        if ($rec !== null && str_starts_with($rec, '--')) {
            $rec = null;
        }
        if (is_dir($src)) {
            $pkg = rtrim($src, '/') . '/' . pfsense_package_name($version);
            if (!is_file($pkg)) {
                stage_fail(agent_package_error('not_staged', sprintf('%s does not contain %s', $src, pfsense_package_name($version)),
                    pfsense_package_remediation($version)));
            }
        }
        $rec = $rec ?? (dirname($pkg) . '/' . pfsense_release_record_name($version));
        if (!is_file($rec)) {
            stage_fail(agent_package_error('release_missing', sprintf(
                'No signed release record beside the package (looked for %s)', basename($rec)), pfsense_package_remediation($version)));
        }
        $r = pfsense_package_stage_release($pkg, $rec);
        $r['ok'] ? stage_pfsense_done($r, $republish) : stage_fail($r);
    }

    if ($has('--build-local')) {
        $b = stage_pfsense_build_local($root);
        if (!$b['ok']) {
            stage_fail($b);
        }
        $r = pfsense_package_stage_local($b['path'], ['source' => 'local-build', 'source_commit' => $b['commit']]);
        stage_cleanup($b['tmp']);
        $r['ok'] ? stage_pfsense_done($r, $republish) : stage_fail($r);
    }

    $ready = pfsense_package_readiness();
    if ($ready['ok']) {
        printf("READY: pfSense agent %s already staged and verified (%s)\n  sha256 %s\n", $ready['version'], $ready['source'], $ready['sha256']);
        exit(0);
    }
    if ($ready['code'] !== 'not_staged' && $ready['code'] !== 'unverified') {
        stage_fail($ready);   // something is staged and it is wrong, or the installer is: do not paper over it
    }
    if ($ready['code'] === 'unverified') {
        echo 'Found ' . pfsense_package_name($version) . " with no record; comparing its contents with a build of the tracked source...\n";
        $b = stage_pfsense_build_local($root);
        if (!$b['ok']) {
            stage_fail($b);
        }
        $existing = $dir . '/' . pfsense_package_name($version);
        $have = pfsense_package_content_digest($existing);
        if ($have !== null && hash_equals($have, (string)pfsense_package_content_digest($b['path']))) {
            $r = pfsense_package_stage_local($existing, ['source' => 'adopted-matches-source', 'source_commit' => $b['commit']]);
            stage_cleanup($b['tmp']);
            $r['ok'] ? stage_pfsense_done($r, $republish) : stage_fail($r);
        }
        stage_cleanup($b['tmp']);
        stage_fail(agent_package_error('unverified', sprintf(
            '%s differs from what the tracked source builds, so it cannot be verified. It was left in place',
            pfsense_package_name($version)), [
            'If this manager is not on a release checkout, that explains it; check git status',
            'Firewalls may already run these bytes. To replace it, move it aside by hand, then run this again',
        ]));
    }

    $tmp = sys_get_temp_dir() . '/opnmgr-pfsense-fetch-' . bin2hex(random_bytes(6));
    mkdir($tmp, 0700);
    $pkg = $tmp . '/' . pfsense_package_name($version);
    $rec = $tmp . '/' . pfsense_release_record_name($version);
    $names = [pfsense_package_name($version), pfsense_release_record_name($version)];
    $d = stage_fetch_pair(stage_release_bases($opt('--release-url') ?? (getenv('OPNMGR_AGENT_RELEASE_URL') ?: null), $names),
        [[$names[0], $pkg], [$names[1], $rec]], "pfSense agent {$version}");
    if (!$d['ok']) {
        stage_cleanup($tmp);
        stage_fail(agent_package_error($d['status'] === 404 ? 'release_missing' : 'download_failed',
            'Could not download the pfSense release: ' . $d['error'], [
                'Releases made before the release workflow built the pfSense package do not carry it: '
                . 'php scripts/stage_agent_package.php --platform pfsense --build-local',
                'Offline: download both files elsewhere and run --platform pfsense --import <directory>',
            ]));
    }
    $r = pfsense_package_stage_release($pkg, $rec);
    stage_cleanup($tmp);
    $r['ok'] ? stage_pfsense_done($r, $republish) : stage_fail($r);
}

// ---------------------------------------------------------------------------
if ($has('--status')) {
    $r = agent_package_readiness();
    if ($r['ok']) {
        printf("READY: agent %s (%s)\n  sha256 %s\n", $r['version'], $r['source'], $r['sha256']);
        stage_pfsense_status_line();
        exit(0);
    }
    stage_pfsense_status_line();
    stage_fail($r);
}

// ---------------------------------------------------------------------------
if (($src = $opt('--import')) !== null) {
    $pkg = $src;
    $rec = $args[array_search('--import', $args, true) + 2] ?? null;
    if ($rec !== null && str_starts_with($rec, '--')) {
        $rec = null;
    }
    if (is_dir($src)) {
        $pkg = rtrim($src, '/') . '/' . agent_package_name($version);
        if (!is_file($pkg)) {
            $found = array_map('basename', glob(rtrim($src, '/') . '/os-opnmanager-agent-*.tar.gz') ?: []);
            stage_fail(agent_package_error($found ? 'incompatible_version' : 'not_staged', $found
                ? sprintf('%s holds %s, but this manager (%s) installs agent %s', $src, implode(', ', $found), APP_VERSION, $version)
                : sprintf('%s does not contain %s', $src, agent_package_name($version)),
                agent_package_remediation($version)));
        }
    }
    $rec = $rec ?? (dirname($pkg) . '/' . agent_release_record_name($version));
    if (!is_file($rec)) {
        stage_fail(agent_package_error('release_missing', sprintf(
            'No signed release record beside the package (looked for %s). Copy it from the same release',
            basename($rec)), agent_package_remediation($version)));
    }
    $r = agent_package_stage_release($pkg, $rec);
    $r['ok'] ? stage_done($r, $republish) : stage_fail($r);
}

// ---------------------------------------------------------------------------
if ($has('--build-local')) {
    $b = stage_build_local($root, $version);
    if (!$b['ok']) {
        stage_fail($b);
    }
    $r = agent_package_stage_local($b['path'], ['source' => 'local-build', 'source_commit' => $b['commit']]);
    stage_cleanup($b['tmp']);
    $r['ok'] ? stage_done($r, $republish) : stage_fail($r);
}

// ---------------------------------------------------------------------------
// Default: make it ready by the least surprising route.
$ready = agent_package_readiness();
if ($ready['ok']) {
    printf("READY: agent %s already staged and verified (%s)\n  sha256 %s\n", $ready['version'], $ready['source'], $ready['sha256']);
    exit(0);
}
if (in_array($ready['code'], ['package_corrupted', 'signature_invalid', 'untrusted_key', 'release_invalid',
                              'incompatible_version', 'incompatible_platform', 'incompatible_manager'], true)) {
    // Something is staged and it is wrong. Do not paper over it.
    stage_fail($ready);
}

if ($ready['code'] === 'unverified') {
    echo "Found " . agent_package_name($version) . " with no record; comparing its contents with a build of the tracked source...\n";
    $b = stage_build_local($root, $version);
    if (!$b['ok']) {
        stage_fail($b);
    }
    $existing = $dir . '/' . agent_package_name($version);
    // Contents, not bytes: packages built before 3.81.1 carry the building
    // checkout's permission bits, which no other checkout reproduces.
    $have = agent_package_content_digest($existing);
    if ($have !== null && hash_equals($have, (string)agent_package_content_digest($b['path']))) {
        $r = agent_package_stage_local($existing, ['source' => 'adopted-matches-source', 'source_commit' => $b['commit']]);
        stage_cleanup($b['tmp']);
        $r['ok'] ? stage_done($r, $republish) : stage_fail($r);
    }
    stage_cleanup($b['tmp']);
    stage_fail(agent_package_error('unverified', sprintf(
        '%s differs from what the tracked source builds, so it cannot be verified. It was left in place',
        agent_package_name($version)), [
        'If this manager is not on a release checkout, that explains it; check git status',
        'Firewalls may already run these bytes. To replace it, move it aside by hand, then run this again',
    ]));
}

// Nothing staged: fetch this version's release.
$tmp = sys_get_temp_dir() . '/opnmgr-agent-fetch-' . bin2hex(random_bytes(6));
mkdir($tmp, 0700);
$pkg = $tmp . '/' . agent_package_name($version);
$rec = $tmp . '/' . agent_release_record_name($version);
$names = [agent_package_name($version), agent_release_record_name($version)];
$d = stage_fetch_pair(stage_release_bases($opt('--release-url') ?? (getenv('OPNMGR_AGENT_RELEASE_URL') ?: null), $names),
    [[$names[0], $pkg], [$names[1], $rec]], "agent {$version}");
if (!$d['ok']) {
    stage_cleanup($tmp);
    stage_fail(agent_package_error($d['status'] === 404 ? 'release_missing' : 'download_failed',
        'Could not download the release: ' . $d['error'], [
            'Offline or behind a proxy: download both files elsewhere and run --import <directory>, or upload them on Add Firewall',
            'No published release carries agent ' . $version . ' (e.g. running from an unreleased commit): --build-local',
        ]));
}
$r = agent_package_stage_release($pkg, $rec);
stage_cleanup($tmp);
$r['ok'] ? stage_done($r, $republish) : stage_fail($r);
