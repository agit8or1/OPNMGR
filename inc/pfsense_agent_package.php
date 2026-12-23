<?php
/**
 * pfSense agent package: verification, staging and enrollment readiness.
 *
 * The same path the OPNsense package takes (inc/agent_package.php), for the
 * separate pfSense agent built from agent/pfsense/:
 *
 *   1. Built from tracked source, reproducibly (scripts/build_pfsense_agent_package.sh).
 *   2. Staged by scripts/stage_agent_package.php --platform pfsense: a signed
 *      release record (the project key, platform "pfsense"), a local build of the
 *      tracked source, or adoption of a package already on disk whose contents
 *      match that build. Staging writes the record, and the .sha256 file older
 *      installers fall back to, into downloads/pfsense/.
 *   3. pfsense_package_readiness() re-verifies on every page that would show an
 *      install command. A ready command pins the package's SHA-256, which the
 *      installer (downloads/pfsense/install_opnmgr_agent_pfsense.sh, tracked)
 *      checks before it changes anything.
 *
 * Staged packages are never replaced or deleted, as for OPNsense.
 *
 * The pfSense agent has not run on a real pfSense device (roadmap
 * testing.pfsense_lab); everything here is tested with stubs and fixtures.
 *
 * @since 3.122.x (feat/pfsense-install)
 */

require_once __DIR__ . '/agent_package.php';

if (!defined('PFSENSE_PACKAGE_FILES')) {
    /** Exactly what the package carries; the installer installs these three. */
    define('PFSENSE_PACKAGE_FILES', ['opnmgr_agent.rc', 'opnmgr_agent.sh', 'opnmgr_collect.php', 'opnmgr_status.php',
                                     'opnmanager_agent.widget.php', 'opnmanager_agent.inc', 'status_opnmanager_agent.php']);   // 1.0.5: status page
}

if (!function_exists('pfsense_package_dir')) {
    /** Where the pfSense package and its installer are served from. Overridable for tests. */
    function pfsense_package_dir(): string {
        $env = getenv('OPNMGR_PFSENSE_PACKAGE_DIR');
        return ($env !== false && $env !== '') ? rtrim($env, '/') : agent_package_root() . '/downloads/pfsense';
    }
}

if (!function_exists('pfsense_package_name')) {
    function pfsense_package_name(string $version): string {
        return 'opnmgr-agent-pfsense-' . $version . '.tar.gz';
    }
    function pfsense_release_record_name(string $version): string {
        return 'opnmgr-agent-pfsense-' . $version . '.release.json';
    }
    function pfsense_local_record_name(string $version): string {
        return 'opnmgr-agent-pfsense-' . $version . '.local.json';
    }
    function pfsense_installer_name(): string {
        return 'install_opnmgr_agent_pfsense.sh';
    }
    /** The one pfSense agent version this manager installs. */
    function pfsense_expected_version(): string {
        return PFSENSE_AGENT_VERSION;
    }
}

if (!function_exists('pfsense_package_remediation')) {
    function pfsense_package_remediation(?string $version = null): array {
        $v = $version ?? pfsense_expected_version();
        return [
            'Build it from the tracked source and stage it: php scripts/stage_agent_package.php --platform pfsense --build-local',
            'From a release that carries it (signed): php scripts/stage_agent_package.php --platform pfsense',
            sprintf('Offline: copy %s and %s from a release, then run '
                    . 'php scripts/stage_agent_package.php --platform pfsense --import <directory>',
                    pfsense_package_name($v), pfsense_release_record_name($v)),
        ];
    }
}

// ---------------------------------------------------------------------------
// Package contents
// ---------------------------------------------------------------------------

if (!function_exists('pfsense_package_inspect')) {
    /**
     * Look inside a pfSense package without installing it: a gzip'd tar of
     * exactly the three agent files, regular files only, flat, and an
     * opnmgr_agent.sh that declares its version. The OPNsense plugin is refused.
     *
     * @return array ok + agent_version + files, or an agent_package_error()
     */
    function pfsense_package_inspect(string $path): array {
        $rem = pfsense_package_remediation();
        if (!is_file($path) || !is_readable($path)) {
            return agent_package_error('not_staged', 'The package file is missing: ' . basename($path), $rem);
        }
        $fh = fopen($path, 'rb');
        $magic = $fh ? fread($fh, 2) : '';
        if ($fh) { fclose($fh); }
        if ($magic !== "\x1f\x8b") {
            return agent_package_error('package_corrupted', basename($path) . ' is not a gzip archive (truncated or the wrong file)', $rem);
        }
        exec('LC_ALL=C tar -tvzf ' . escapeshellarg($path) . ' 2>/dev/null', $lines, $rc1);
        exec('LC_ALL=C tar -tzf ' . escapeshellarg($path) . ' 2>/dev/null', $names, $rc2);
        if ($rc1 !== 0 || $rc2 !== 0 || count($names) !== count($lines)) {
            return agent_package_error('package_corrupted', basename($path) . ' could not be read as a tar.gz archive', $rem);
        }
        $files = [];
        foreach ($names as $i => $name) {
            $name = preg_replace('#^\./#', '', $name);
            if ($name === '' || $name === '.') {
                continue;
            }
            if (str_starts_with($name, 'opnsense/') || str_starts_with($name, 'etc/')) {
                return agent_package_error('incompatible_platform',
                    'This is the OPNsense agent package; pfSense firewalls need the pfSense agent', $rem);
            }
            if (($lines[$i][0] ?? '?') !== '-') {
                return agent_package_error('package_invalid', "The package contains something other than a regular file: {$name}", $rem);
            }
            if (!in_array($name, PFSENSE_PACKAGE_FILES, true)) {
                return agent_package_error('package_invalid', "The package contains an unexpected file: {$name}", $rem);
            }
            $files[] = $name;
        }
        $missing = array_values(array_diff(PFSENSE_PACKAGE_FILES, $files));
        if ($missing) {
            return agent_package_error('package_invalid', 'The package is missing ' . implode(', ', $missing), $rem);
        }
        $member = in_array('./opnmgr_agent.sh', $names, true) ? './opnmgr_agent.sh' : 'opnmgr_agent.sh';
        $agentSh = shell_exec('tar -xzOf ' . escapeshellarg($path) . ' ' . escapeshellarg($member) . ' 2>/dev/null');
        if (!is_string($agentSh) || !preg_match('/^AGENT_VERSION="(\d+\.\d+\.\d+)"/m', $agentSh, $m)) {
            return agent_package_error('package_invalid', 'The packaged opnmgr_agent.sh does not declare AGENT_VERSION', $rem);
        }
        return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'agent_version' => $m[1], 'files' => $files];
    }
}

if (!function_exists('pfsense_package_content_digest')) {
    /** What the package installs (name, exec bit, bytes), ignoring compression, owner and mtime. */
    function pfsense_package_content_digest(string $path): ?string {
        if (!pfsense_package_inspect($path)['ok']) {
            return null;
        }
        exec('LC_ALL=C tar -tvzf ' . escapeshellarg($path) . ' 2>/dev/null', $lines, $rc1);
        exec('LC_ALL=C tar -tzf ' . escapeshellarg($path) . ' 2>/dev/null', $names, $rc2);
        if ($rc1 !== 0 || $rc2 !== 0 || count($lines) !== count($names)) {
            return null;
        }
        $rows = [];
        foreach ($names as $i => $member) {
            $name = preg_replace('#^\./#', '', $member);
            if ($name === '' || $name === '.') {
                continue;
            }
            $mode = (string)substr($lines[$i], 0, 10);
            $data = (string)shell_exec('tar -xzOf ' . escapeshellarg($path) . ' ' . escapeshellarg($member) . ' 2>/dev/null');
            $rows[] = sprintf('f %s %s %s', $name, strpbrk(substr($mode, 1), 'x') !== false ? 'x' : '-', hash('sha256', $data));
        }
        sort($rows, SORT_STRING);
        return hash('sha256', implode("\n", $rows));
    }
}

// ---------------------------------------------------------------------------
// Release records (same envelope and keys as OPNsense, platform "pfsense")
// ---------------------------------------------------------------------------

if (!function_exists('pfsense_release_sign')) {
    /** @return array{ok:bool, error:string, envelope:array} */
    function pfsense_release_sign(string $packagePath, string $secretKey, array $meta = []): array {
        if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            return ['ok' => false, 'error' => 'The signing key is not an Ed25519 secret key', 'envelope' => []];
        }
        $inspect = pfsense_package_inspect($packagePath);
        if (!$inspect['ok']) {
            return ['ok' => false, 'error' => $inspect['error'], 'envelope' => []];
        }
        $version = $inspect['agent_version'];
        if (basename($packagePath) !== pfsense_package_name($version)) {
            return ['ok' => false, 'error' => sprintf('%s contains pfSense agent %s; it must be named %s',
                basename($packagePath), $version, pfsense_package_name($version)), 'envelope' => []];
        }
        $body = [
            'platform'            => 'pfsense',
            'package'             => pfsense_package_name($version),
            'agent_version'       => $version,
            'sha256'              => hash_file('sha256', $packagePath),
            'size'                => filesize($packagePath),
            'min_manager_version' => $meta['min_manager_version'] ?? APP_VERSION,
            'app_version'         => $meta['app_version'] ?? APP_VERSION,
            'source_commit'       => $meta['source_commit'] ?? null,
            'built_at'            => $meta['built_at'] ?? gmdate('c'),
        ];
        $json   = json_encode($body, JSON_UNESCAPED_SLASHES);
        $public = sodium_crypto_sign_publickey_from_secretkey($secretKey);
        return ['ok' => true, 'error' => '', 'envelope' => [
            'format'     => AGENT_RELEASE_FORMAT,
            'algorithm'  => 'Ed25519',
            'public_key' => base64_encode($public),
            'key_id'     => agent_release_key_id(base64_encode($public)),
            'signature'  => base64_encode(sodium_crypto_sign_detached((string)$json, $secretKey)),
            'body'       => $json,
        ]];
    }
}

if (!function_exists('pfsense_release_verify')) {
    /** Signature (pinned project keys) and compatibility of a pfSense release record. */
    function pfsense_release_verify($envelope, ?string $expectedVersion = null): array {
        $v   = $expectedVersion ?? pfsense_expected_version();
        $rem = pfsense_package_remediation($v);
        $sig = agent_release_verify_envelope($envelope, $rem);
        if (!$sig['ok']) {
            return $sig;
        }
        $body = $sig['body'];
        if (($body['platform'] ?? '') !== 'pfsense') {
            return agent_package_error('incompatible_platform', sprintf(
                'This is a %s agent release; pfSense firewalls need the pfSense agent', $body['platform'] ?? 'non-pfSense'), $rem);
        }
        if ($body['agent_version'] !== $v) {
            return agent_package_error('incompatible_version', sprintf(
                'The package is pfSense agent %s, but this manager (%s) installs %s', $body['agent_version'], APP_VERSION, $v), $rem);
        }
        $min = (string)($body['min_manager_version'] ?? '');
        if ($min !== '' && version_compare(APP_VERSION, $min, '<')) {
            return agent_package_error('incompatible_manager', sprintf(
                'pfSense agent %s needs OPNManager %s or newer; this manager is %s', $body['agent_version'], $min, APP_VERSION), []);
        }
        if (($body['package'] ?? '') !== pfsense_package_name($v) || !preg_match('/^[0-9a-f]{64}$/', (string)$body['sha256'])) {
            return agent_package_error('release_invalid', 'The release names an unexpected package or checksum', $rem);
        }
        return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'body' => $body];
    }
}

if (!function_exists('pfsense_package_verify_pair')) {
    /** Signature, compatibility, size, checksum and contents. */
    function pfsense_package_verify_pair(string $packagePath, $envelope, ?string $expectedVersion = null): array {
        $v   = $expectedVersion ?? pfsense_expected_version();
        $rem = pfsense_package_remediation($v);
        $rel = pfsense_release_verify($envelope, $v);
        if (!$rel['ok']) {
            return $rel;
        }
        $body = $rel['body'];
        if (!is_file($packagePath)) {
            return agent_package_error('not_staged', 'The package file is missing: ' . $body['package'], $rem);
        }
        if (isset($body['size']) && (int)$body['size'] !== filesize($packagePath)) {
            return agent_package_error('package_corrupted', sprintf('%s is %d bytes; the signed release says %d',
                basename($packagePath), filesize($packagePath), (int)$body['size']), $rem);
        }
        if (!hash_equals($body['sha256'], (string)hash_file('sha256', $packagePath))) {
            return agent_package_error('package_corrupted', sprintf(
                '%s does not match the signed checksum; it was altered or damaged in transit', basename($packagePath)), $rem);
        }
        $inspect = pfsense_package_inspect($packagePath);
        if (!$inspect['ok']) {
            return $inspect;
        }
        if ($inspect['agent_version'] !== $body['agent_version']) {
            return agent_package_error('package_invalid', sprintf('The signed release says %s but the packaged agent declares %s',
                $body['agent_version'], $inspect['agent_version']), $rem);
        }
        return $rel;
    }
}

// ---------------------------------------------------------------------------
// Staging
// ---------------------------------------------------------------------------

if (!function_exists('pfsense_package_write_sidecar')) {
    /** The `<package>.sha256` file installers without a pinned checksum fall back to. */
    function pfsense_package_write_sidecar(string $dir, string $version, string $sha): array {
        $tmp = tempnam(sys_get_temp_dir(), 'opnmgr-pfsum');
        file_put_contents((string)$tmp, $sha . '  ' . pfsense_package_name($version) . "\n");
        $r = agent_package_install_file((string)$tmp, pfsense_package_name($version) . '.sha256', $dir);
        @unlink((string)$tmp);
        return $r;
    }
}

if (!function_exists('pfsense_package_stage_release')) {
    function pfsense_package_stage_release(string $packagePath, string $recordPath, ?string $dir = null): array {
        $dir = $dir ?? pfsense_package_dir();
        $raw = @file_get_contents($recordPath);
        if ($raw === false) {
            return agent_package_error('release_missing', 'The signed release record is missing: ' . basename($recordPath),
                pfsense_package_remediation());
        }
        $v = pfsense_package_verify_pair($packagePath, json_decode($raw, true));
        if (!$v['ok']) {
            return $v;
        }
        $version = $v['body']['agent_version'];
        $pkg = agent_package_install_file($packagePath, pfsense_package_name($version), $dir);
        if (!$pkg['ok']) {
            return $pkg;
        }
        $rec = agent_package_install_file($recordPath, pfsense_release_record_name($version), $dir);
        if (!$rec['ok'] && $rec['code'] === 'conflict') {
            $rec = ['ok' => true, 'changed' => false];   // a re-signed record for the same bytes
        }
        if (!$rec['ok']) {
            return $rec;
        }
        $sum = pfsense_package_write_sidecar($dir, $version, $v['body']['sha256']);
        if (!$sum['ok']) {
            return $sum;
        }
        return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'version' => $version,
                'sha256' => $v['body']['sha256'], 'source' => 'signed-release',
                'changed' => $pkg['changed'] || $rec['changed'] || $sum['changed']];
    }
}

if (!function_exists('pfsense_package_stage_local')) {
    /** Stage a package built here from the tracked source, or adopt one whose contents match it. */
    function pfsense_package_stage_local(string $builtPath, array $meta = [], ?string $dir = null): array {
        $dir = $dir ?? pfsense_package_dir();
        $inspect = pfsense_package_inspect($builtPath);
        if (!$inspect['ok']) {
            return $inspect;
        }
        $version = $inspect['agent_version'];
        if ($version !== pfsense_expected_version()) {
            return agent_package_error('incompatible_version', sprintf(
                'The source tree builds pfSense agent %s, but this manager installs %s. The checkout and inc/version.php disagree',
                $version, pfsense_expected_version()), []);
        }
        $sha = (string)hash_file('sha256', $builtPath);
        $pkg = agent_package_install_file($builtPath, pfsense_package_name($version), $dir);
        if (!$pkg['ok']) {
            return $pkg;
        }
        $record = [
            'format'        => AGENT_RELEASE_FORMAT . '+local',
            'platform'      => 'pfsense',
            'source'        => $meta['source'] ?? 'local-build',
            'agent_version' => $version,
            'package'       => pfsense_package_name($version),
            'sha256'        => $sha,
            'size'          => filesize($builtPath),
            'source_commit' => $meta['source_commit'] ?? null,
            'built_at'      => gmdate('c'),
        ];
        $recPath = $dir . '/' . pfsense_local_record_name($version);
        if (@file_put_contents($recPath, json_encode($record, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", LOCK_EX) === false) {
            return agent_package_error('stage_failed', "Cannot write {$recPath}", []);
        }
        @chmod($recPath, 0644);
        $sum = pfsense_package_write_sidecar($dir, $version, $sha);
        if (!$sum['ok']) {
            return $sum;
        }
        return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'version' => $version,
                'sha256' => $sha, 'source' => $record['source'], 'changed' => true];
    }
}

// ---------------------------------------------------------------------------
// Readiness and install commands
// ---------------------------------------------------------------------------

if (!function_exists('pfsense_package_readiness')) {
    /**
     * Whether a pfSense firewall can be enrolled right now, and if not, why.
     *
     * @return array ok + version + sha256 + source + package, or an agent_package_error()
     */
    function pfsense_package_readiness(?string $dir = null): array {
        $dir     = $dir ?? pfsense_package_dir();
        $version = pfsense_expected_version();
        $pkgPath = $dir . '/' . pfsense_package_name($version);
        $relPath = $dir . '/' . pfsense_release_record_name($version);
        $locPath = $dir . '/' . pfsense_local_record_name($version);
        $rem     = pfsense_package_remediation($version);

        $installer = (string)@file_get_contents($dir . '/' . pfsense_installer_name());
        if ($installer === '') {
            return agent_package_error('installer_missing', sprintf(
                'The pfSense installer (downloads/pfsense/%s) is missing from this manager', pfsense_installer_name()),
                ['Restore it from the repository: git checkout -- downloads/pfsense/' . pfsense_installer_name()]);
        }
        if (!preg_match('/^AGENT_PKG_VERSION="([^"]+)"/m', $installer, $m) || $m[1] !== $version) {
            return agent_package_error('installer_mismatch', sprintf(
                'The pfSense installer installs %s, but this manager installs pfSense agent %s', $m[1] ?? 'an unknown version', $version),
                ['Restore the tracked installer: git checkout -- downloads/pfsense/' . pfsense_installer_name()]);
        }
        if (!is_file($pkgPath)) {
            return agent_package_error('not_staged', sprintf(
                'pfSense agent %s is not staged on this manager, so a pfSense firewall running the install command would fail to download it',
                $version), $rem);
        }
        $sha = (string)hash_file('sha256', $pkgPath);
        if (is_file($relPath)) {
            $rel = pfsense_release_verify(json_decode((string)file_get_contents($relPath), true), $version);
            if (!$rel['ok']) {
                return $rel;
            }
            if (!hash_equals($rel['body']['sha256'], $sha)) {
                return agent_package_error('package_corrupted', sprintf(
                    '%s does not match its signed checksum: it was changed after it was staged', pfsense_package_name($version)), $rem);
            }
            return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'version' => $version,
                    'sha256' => $sha, 'source' => 'signed-release', 'package' => pfsense_package_name($version)];
        }
        if (is_file($locPath)) {
            $rec = json_decode((string)file_get_contents($locPath), true);
            if (!is_array($rec) || ($rec['agent_version'] ?? '') !== $version || !hash_equals((string)($rec['sha256'] ?? ''), $sha)) {
                return agent_package_error('package_corrupted', sprintf(
                    '%s no longer matches the checksum recorded when it was staged here', pfsense_package_name($version)), $rem);
            }
            return ['ok' => true, 'code' => '', 'error' => '', 'remediation' => [], 'version' => $version,
                    'sha256' => $sha, 'source' => (string)($rec['source'] ?? 'local-build'), 'package' => pfsense_package_name($version)];
        }
        return agent_package_error('unverified', sprintf(
            '%s is present but has never been verified (no release or local record). It was built or copied in by hand',
            pfsense_package_name($version)), [
            'php scripts/stage_agent_package.php --platform pfsense adopts it as-is if its contents match the tracked source',
        ]);
    }
}

if (!function_exists('pfsense_install_command')) {
    /**
     * The pfSense install one-liner, or the reason there is none.
     *
     * @param array $opts enroll_key (base64, as Add Firewall issues it), enroll_key_placeholder (bool, Settings),
     *                    hardware_id (32 hex, to rejoin
     *                    an existing record), multiline
     * @return array{ok:bool, command:string, fetch:string, env:string[], code:string, error:string, remediation:string[], readiness:array}
     */
    function pfsense_install_command(array $opts = []): array {
        $fail = fn(string $code, string $error, array $rem, array $ready = []) => ['ok' => false, 'command' => '', 'fetch' => '',
            'env' => [], 'code' => $code, 'error' => $error, 'remediation' => $rem, 'readiness' => $ready];
        $base = opnmgr_server_url();
        if ($base === '') {
            return $fail('manager_url', "This manager's URL is not configured, so the command would point nowhere",
                ['Set Settings > General > Manager FQDN, or APP_URL in .env']);
        }
        $ready = pfsense_package_readiness();
        if (!$ready['ok']) {
            return $fail($ready['code'], $ready['error'], $ready['remediation'], $ready);
        }
        $env = ['OPNMGR_BASE_URL=' . $base, 'OPNMGR_AGENT_SHA256=' . $ready['sha256']];
        $hw = (string)($opts['hardware_id'] ?? '');
        if (preg_match('/^[0-9a-f]{32}$/', $hw)) {
            $env[] = 'OPNMGR_HARDWARE_ID=' . $hw;
        }
        // Base64 only, single-quoted: nothing in a key can reach the shell as syntax.
        $key = preg_replace('#[^A-Za-z0-9+/=]#', '', (string)($opts['enroll_key'] ?? ''));
        if ($key !== '') {
            $env[] = "OPNMGR_ENROLL_KEY='" . $key . "'";
        } elseif (!empty($opts['enroll_key_placeholder'])) {
            // Single-quoted literal text: the installer refuses it as a key, and the shell reads no syntax in it.
            $env[] = "OPNMGR_ENROLL_KEY='<enrollment key from Add Firewall>'";
        }
        $fetch = 'fetch -o - ' . $base . '/downloads/pfsense/' . pfsense_installer_name();
        $cmd = !empty($opts['multiline'])
            ? $fetch . " \\\n  | env " . implode(" \\\n        ", $env) . ' sh'
            : $fetch . ' | env ' . implode(' ', $env) . ' sh';
        return ['ok' => true, 'command' => $cmd, 'fetch' => $fetch, 'env' => $env, 'code' => '', 'error' => '',
                'remediation' => [], 'readiness' => $ready];
    }
}

if (!function_exists('pfsense_package_republish_manifest')) {
    /** Re-sign downloads/manifest.json so it covers the newly staged pfSense package. */
    function pfsense_package_republish_manifest(): array {
        if (getenv('OPNMGR_PFSENSE_PACKAGE_DIR') !== false) {
            return ['ok' => true, 'skipped' => true, 'message' => 'package directory overridden; manifest left alone'];
        }
        return agent_package_republish_manifest();
    }
}
