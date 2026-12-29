<?php
/**
 * OPNMGR Verified Agent Update
 *
 * Builds the shell the firewall runs when an operator updates its agent (api/trigger_agent_update.php, bulk
 * operations). It runs as a queued command, inside the agent it replaces.
 *
 * Until issue #77 was fixed (agent 1.9.7) this script installed the plugin archive with `pkg add -f`, backed up with `pkg create` and checked the
 * result with `pkg query`. The official installer never registers a package: it extracts the archive and copies the
 * files into /usr/local. So the update failed on every officially installed agent, its rollback could not work, and
 * the failure was recorded as completed (GitHub issue #77). Now:
 *
 *   1. It reads what is installed: agent.sh's version, and whether the agent is registered with pkg (refused, with
 *      the reason: the manager publishes the archive, not a package).
 *   2. It refuses while another update runs (update_apply.sh's lock, self_update.sh's lock) and while an interrupted
 *      update is being recovered.
 *   3. It downloads the signed manifest, the package and the installer, and checks the package and installer against
 *      the SHA-256 the manager pinned into this script.
 *   4. It verifies the manifest's Ed25519 signature, the version (no downgrade, no same-version reinstall) and both
 *      checksums with manifest_verify.py - the agent's own verifier (1.9.5+) when it is installed, otherwise the copy
 *      in the checksum-verified package - against the release key pinned on the firewall, or, if none is pinned, the
 *      manager's key carried in this script. Without python3 it says so and relies on HTTPS and the pinned SHA-256.
 *   5. It runs the verified installer on the verified package with OPNMGR_REQUIRE_TRANSACTIONAL=1, so the install is
 *      the package's update_apply.sh (agent 1.9.7+): the same mechanism the automatic self-update uses. That backs
 *      up the exact files, swaps them atomically, and hands a detached finaliser the restart, the start-up check and
 *      the rollback.
 *   6. Its last line is a marker the manager reads (inc/agent_update_result.php): FAILED, or STAGED - installed and
 *      verified on disk. The command is recorded as completed only when the restarted agent reports it started as
 *      the new version; a rollback, or no confirmation within AGENT_UPDATE_CONFIRM_MINUTES, is recorded as failed.
 *
 * @since 3.12.0 (rewritten for tar-installed agents with agent 1.9.7, GitHub issue #77)
 */

require_once __DIR__ . '/release_manifest.php';
require_once __DIR__ . '/backup_storage.php';

if (!defined('AGENT_TRANSACTIONAL_UPDATE_MIN')) {
    /** First agent package that contains update_apply.sh; older targets cannot be installed transactionally. */
    define('AGENT_TRANSACTIONAL_UPDATE_MIN', '1.9.7');
}

if (!function_exists('agent_update_script_template')) {
    /**
     * The update script, with @@PLACEHOLDERS@@. It must not contain the agent script's path as one literal string:
     * the agent's rc.d stop runs `pkill -f` on that path, and this script's text is part of its own command line.
     */
    function agent_update_script_template(): string {
        return <<<'SH'
#!/bin/sh
# OPNManager verified agent update (inc/agent_update.php)
# Artifact : @@ARTIFACT@@
# SHA-256  : @@SHA@@
# Version  : @@VERSION@@
# Update id: @@UPDATE_ID@@
set -u
umask 077
# Appended, not prepended: the agent already runs with the system PATH, and the test suite puts its stubs first.
PATH=${PATH:+$PATH:}/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

BASE='@@BASE@@'
ARTIFACT='@@ARTIFACT@@'
EXPECTED_SHA='@@SHA@@'
INSTALLER_SHA='@@INSTALLER_SHA@@'
EXPECTED_VERSION='@@VERSION@@'
PUBKEY='@@PUBKEY@@'
UPDATE_ID='@@UPDATE_ID@@'

# OPNMGR_ROOT is empty on a firewall; the test suite points it at a scratch directory.
ROOT="${OPNMGR_ROOT:-}"
SCRIPTS="$ROOT/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent"
AGENT="$SCRIPTS/agent.sh"
STATE="$ROOT/var/db/opnmanager_agent"
PINNED="$ROOT/usr/local/etc/opnmanager_release_pubkey"
UPDATE_LOG="$ROOT/var/log/opnmanager_agent_update.log"
CURRENT=""
FORMAT="tar"
WORK=""

fail() {
    echo "UPDATE FAILED: $1"
    echo "Nothing was changed by this step; the installed agent ${CURRENT:-} is in place."
    echo "OPNMGR_AGENT_UPDATE: FAILED id=$UPDATE_ID from=${CURRENT:-unknown} to=$EXPECTED_VERSION format=$FORMAT reason=$(printf '%s' "$1" | tr -c 'A-Za-z0-9._:,/+= -' '_' | cut -c1-300)"
    exit 1
}

sha256_of() {
    if command -v sha256 >/dev/null 2>&1; then sha256 -q "$1"; else sha256sum "$1" | cut -d' ' -f1; fi
}

# 0 if $1 is strictly newer than $2 (x.y.z)
newer_than() {
    echo "$1 $2" | awk '{ split($1, a, "."); split($2, b, ".");
        for (i = 1; i <= 3; i++) { if (a[i] + 0 > b[i] + 0) exit 0; if (a[i] + 0 < b[i] + 0) exit 1 } exit 1 }'
}

download() {
    # fetch(1) verifies the manager's certificate; curl is the fallback.
    rm -f "$2"
    fetch -q -o "$2" "$BASE/downloads/$1" 2>/dev/null \
        || curl -sSf -m 120 -o "$2" "$BASE/downloads/$1" 2>/dev/null \
        || fail "could not download $1 from $BASE"
    [ -s "$2" ] || fail "downloaded $1 is empty"
}

main() {
    # --- 1. what is installed --------------------------------------------------------------------------------------
    [ -f "$AGENT" ] || fail "no agent is installed under $SCRIPTS"
    CURRENT=$(grep '^AGENT_VERSION=' "$AGENT" | head -1 | cut -d'"' -f2)
    echo "$CURRENT" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "cannot read the installed agent version"
    if command -v pkg >/dev/null 2>&1 && pkg info -e os-opnmanager-agent >/dev/null 2>&1; then
        FORMAT="pkg"
        fail "this agent is registered with pkg as os-opnmanager-agent $(pkg query %v os-opnmanager-agent 2>/dev/null); the manager publishes the plugin archive, which would leave the package database wrong. Update it with pkg (System > Firmware > Plugins)."
    fi
    echo "Installed agent: $CURRENT (tar install: files under /usr/local, not registered with pkg)"

    # --- 2. one update at a time; an interrupted one is recovered first ------------------------------------------------
    if [ -d "$STATE/update.lock" ]; then
        HOLDER=$(cat "$STATE/update.lock/pid" 2>/dev/null)
        if [ -n "$HOLDER" ] && kill -0 "$HOLDER" 2>/dev/null; then
            fail "another agent update is in progress (pid $HOLDER)"
        fi
    fi
    if [ -d "$STATE/self_update.lock" ] && [ -z "$(find "$STATE/self_update.lock" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
        fail "the agent's automatic self-update is running"
    fi
    if [ -f "$STATE/update/journal" ]; then
        if [ -f "$STATE/update/txn/update_apply.sh" ]; then
            nohup sh "$STATE/update/txn/update_apply.sh" recover < /dev/null >> "$UPDATE_LOG" 2>&1 &
        fi
        fail "an earlier agent update was interrupted and is being recovered (finished or rolled back) now; retry in a few minutes"
    fi
    newer_than "$EXPECTED_VERSION" "$CURRENT" \
        || fail "agent $EXPECTED_VERSION is not newer than the installed $CURRENT (downgrade or reinstall refused)"

    # --- 3. download and check against the checksums the manager pinned -----------------------------------------------
    mkdir -p "$STATE" && chmod 700 "$STATE" || fail "cannot create $STATE"
    WORK=$(mktemp -d "$STATE/gui-update.XXXXXXXX") || fail "cannot create a work directory in $STATE"
    trap 'rm -rf "$WORK"' EXIT
    echo "Downloading the signed manifest, $ARTIFACT and the installer from $BASE..."
    download manifest.json "$WORK/manifest.json"
    download "$ARTIFACT" "$WORK/package.tar.gz"
    download plugins/install_opnmanager_agent.sh "$WORK/install.sh"
    ACTUAL=$(sha256_of "$WORK/package.tar.gz")
    [ "$ACTUAL" = "$EXPECTED_SHA" ] || fail "package checksum mismatch (expected $EXPECTED_SHA, got $ACTUAL)"
    ACTUAL=$(sha256_of "$WORK/install.sh")
    [ "$ACTUAL" = "$INSTALLER_SHA" ] || fail "installer checksum mismatch (expected $INSTALLER_SHA, got $ACTUAL)"
    echo "Package and installer checksums (pinned by the manager): VERIFIED"

    if tar -tzf "$WORK/package.tar.gz" > "$WORK/list" 2>/dev/null; then
        if grep -Eq '^/|(^|/)\.\.(/|$)' "$WORK/list"; then
            fail "the package contains an absolute or '..' path"
        fi
    else
        fail "the package is not a readable archive (corrupt download)"
    fi
    mkdir "$WORK/tree" && tar -xzf "$WORK/package.tar.gz" -C "$WORK/tree" 2>/dev/null \
        || fail "the package could not be extracted (corrupt download)"
    TREE_SCRIPTS="$WORK/tree/opnsense/scripts/OPNsense/OPNManagerAgent"
    PKG_VERSION=$(grep '^AGENT_VERSION=' "$TREE_SCRIPTS/agent.sh" 2>/dev/null | head -1 | cut -d'"' -f2)
    [ "$PKG_VERSION" = "$EXPECTED_VERSION" ] || fail "the package contains agent '${PKG_VERSION:-unknown}', not $EXPECTED_VERSION"
    [ -f "$TREE_SCRIPTS/update_apply.sh" ] \
        || fail "agent $EXPECTED_VERSION has no transactional updater (update_apply.sh, agent 1.9.7+)"

    # --- 4. the signed manifest: signature, version, checksums -----------------------------------------------------------
    PY=/usr/local/bin/python3
    [ -x "$PY" ] || PY=$(command -v python3 2>/dev/null)
    VERIFIER="$SCRIPTS/manifest_verify.py"
    VERIFIER_FROM="the installed agent's verifier"
    if [ ! -f "$VERIFIER" ]; then
        VERIFIER="$TREE_SCRIPTS/manifest_verify.py"
        VERIFIER_FROM="the verifier from the checksum-verified package (agent $CURRENT has none)"
    fi
    if [ -s "$PINNED" ]; then
        KEYFILE="$PINNED"
        KEY_FROM="the release key pinned on this firewall"
    else
        printf '%s\n' "$PUBKEY" > "$WORK/release_pubkey"
        KEYFILE="$WORK/release_pubkey"
        KEY_FROM="the manager's release key carried in this command (no key is pinned on this firewall)"
    fi
    if [ -n "$PY" ] && [ -f "$VERIFIER" ]; then
        SIGNED_SHA=$("$PY" -I "$VERIFIER" verify --manifest "$WORK/manifest.json" --pubkey-file "$KEYFILE" \
                         --current "$CURRENT" --offered "$EXPECTED_VERSION" \
                         --package "$WORK/package.tar.gz" --installer "$WORK/install.sh" 2>&1) \
            || fail "the signed release manifest does not vouch for this update: $SIGNED_SHA"
        [ "$SIGNED_SHA" = "$EXPECTED_SHA" ] || fail "the signed manifest lists another checksum ($SIGNED_SHA) than the manager pinned"
        echo "Manifest signature, version (no downgrade) and checksums: VERIFIED by $VERIFIER_FROM against $KEY_FROM"
    else
        echo "NOTE: python3 is not available, so the manifest signature cannot be checked on this firewall;"
        echo "      relying on HTTPS and the SHA-256 the manager pinned into this command."
    fi

    # --- 5. install through the verified installer, transactionally -----------------------------------------------------
    echo "Installing agent $EXPECTED_VERSION over $CURRENT..."
    env OPNMGR_ROOT="$ROOT" OPNMGR_BASE_URL="$BASE" OPNMGR_AGENT_SHA256="$EXPECTED_SHA" \
        OPNMGR_AGENT_PACKAGE="$WORK/package.tar.gz" OPNMGR_UPDATE_ID="$UPDATE_ID" OPNMGR_REQUIRE_TRANSACTIONAL=1 \
        OPNMGR_VERIFY_ONLY="" OPNMGR_HARDWARE_ID="" OPNMGR_RELEASE_PUBKEY="" \
        sh "$WORK/install.sh" > "$WORK/install.log" 2>&1
    RC=$?
    grep -v '^OPNMGR_AGENT_UPDATE: ' "$WORK/install.log"
    [ "$RC" -eq 0 ] || fail "the installer stopped with exit $RC: $(grep '^OPNMGR_AGENT_UPDATE: ' "$WORK/install.log" | tail -1 | sed 's/.*reason=//')"
    STAGED=$(grep '^OPNMGR_AGENT_UPDATE: STAGED ' "$WORK/install.log" | tail -1)
    [ -n "$STAGED" ] || fail "the installer did not report a transactional install"

    echo "Agent $EXPECTED_VERSION is installed and verified on disk. The agent restarts in about 25 seconds; the update"
    echo "is committed only if agent $EXPECTED_VERSION starts, otherwise the previous agent is restored. The manager records"
    echo "this command as completed when the restarted agent confirms it (transcript: /var/log/opnmanager_agent_update.log)."
    echo "$STAGED"
    exit 0
}

main "$@"; exit $?
SH;
    }
}

if (!function_exists('build_verified_agent_update_command')) {
    /**
     * Shell command that performs a verified, transactional agent update.
     *
     * @param string $artifact        Manifest key, e.g. 'plugins/os-opnmanager-agent-1.9.7.tar.gz'
     * @param string $expectedVersion Version the server expects to end up with
     * @return array{ok:bool, error:string, command:string, update_id:string}
     */
    function build_verified_agent_update_command(string $artifact, string $expectedVersion): array {
        $no = static fn(string $error): array => ['ok' => false, 'error' => $error, 'command' => '', 'update_id' => ''];
        $publicKey = release_public_key_b64();
        if ($publicKey === null) {
            return $no('No release signing key configured. Run: php scripts/sign_release.php --generate-key && php scripts/sign_release.php --publish');
        }

        $manifestPath = agent_release_downloads_dir() . '/manifest.json';
        if (!is_file($manifestPath)) {
            return $no('No published manifest. Run: php scripts/sign_release.php --publish');
        }

        $envelope = json_decode((string)file_get_contents($manifestPath), true);
        $verified = is_array($envelope)
            ? verify_release_manifest($envelope, $publicKey)
            : ['ok' => false, 'error' => 'Manifest is not valid JSON', 'manifest' => []];
        if (!$verified['ok']) {
            return $no('Published manifest is invalid: ' . $verified['error']);
        }
        if (!isset($verified['manifest']['artifacts'][$artifact])) {
            return $no("Artifact '{$artifact}' is not in the published manifest");
        }
        $installer = $verified['manifest']['artifacts']['plugins/install_opnmanager_agent.sh'] ?? null;
        if (!is_array($installer) || !preg_match('/^[0-9a-f]{64}$/', (string)($installer['sha256'] ?? ''))) {
            return $no('The published manifest does not list the installer (php scripts/sign_release.php --publish)');
        }

        $sha  = (string)($verified['manifest']['artifacts'][$artifact]['sha256'] ?? '');
        $base = opnmgr_server_url();

        // Every value interpolated below is server-controlled and validated here, and none can contain a quote.
        if (!preg_match('/^[0-9a-f]{64}$/', $sha)) {
            return $no('Manifest checksum is malformed');
        }
        if (!preg_match('#^plugins/os-opnmanager-agent-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz$#', $artifact)) {
            return $no('Artifact name is not an agent package');
        }
        if (!preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/', $expectedVersion)) {
            return $no('Expected version is malformed');
        }
        if (version_compare($expectedVersion, AGENT_TRANSACTIONAL_UPDATE_MIN, '<')) {
            return $no("Agent {$expectedVersion} predates the transactional updater (agent " . AGENT_TRANSACTIONAL_UPDATE_MIN
                . '); stage agent ' . AGENT_TRANSACTIONAL_UPDATE_MIN . ' or later to update agents from the manager');
        }
        if (!preg_match('#^https?://[A-Za-z0-9.\[\]:-]+(/[A-Za-z0-9._~/-]*)?$#', $base)) {
            return $no('The manager URL is not set or not a plain URL (Settings > General > Manager FQDN)');
        }
        if (!preg_match('#^[A-Za-z0-9+/]{43}=$#', $publicKey)) {
            return $no('The release public key is malformed');
        }

        $updateId = bin2hex(random_bytes(8));
        $script = strtr(agent_update_script_template(), [
            '@@BASE@@'          => rtrim($base, '/'),
            '@@ARTIFACT@@'      => $artifact,
            '@@SHA@@'           => $sha,
            '@@INSTALLER_SHA@@' => (string)$installer['sha256'],
            '@@VERSION@@'       => $expectedVersion,
            '@@PUBKEY@@'        => $publicKey,
            '@@UPDATE_ID@@'     => $updateId,
        ]);

        return ['ok' => true, 'error' => '', 'command' => $script, 'update_id' => $updateId];
    }
}

if (!function_exists('latest_agent_artifact')) {
    /**
     * Highest-versioned agent package in the published manifest.
     *
     * @return array{ok:bool, error:string, artifact:string, version:string}
     */
    function latest_agent_artifact(): array {
        $manifestPath = agent_release_downloads_dir() . '/manifest.json';
        if (!is_file($manifestPath)) {
            return ['ok' => false, 'error' => 'No published manifest', 'artifact' => '', 'version' => ''];
        }

        $envelope = json_decode((string)file_get_contents($manifestPath), true);
        $verified = is_array($envelope) ? verify_release_manifest($envelope, release_public_key_b64()) : ['ok' => false];
        if (empty($verified['ok'])) {
            return ['ok' => false, 'error' => 'Published manifest is invalid', 'artifact' => '', 'version' => ''];
        }

        $best = null;
        foreach ($verified['manifest']['artifacts'] as $name => $entry) {
            if (!str_contains($name, 'os-opnmanager-agent-') || empty($entry['version'])) {
                continue;
            }
            if ($best === null || version_compare($entry['version'], $best['version'], '>')) {
                $best = ['artifact' => $name, 'version' => $entry['version']];
            }
        }

        if ($best === null) {
            return ['ok' => false, 'error' => 'No agent package in the manifest', 'artifact' => '', 'version' => ''];
        }

        return ['ok' => true, 'error' => '', 'artifact' => $best['artifact'], 'version' => $best['version']];
    }
}

if (!function_exists('agent_release_downloads_dir')) {
    /** The directory downloads/manifest.json and its artifacts live in. OPNMGR_DOWNLOADS_DIR overrides it (tests). */
    function agent_release_downloads_dir(): string {
        $env = getenv('OPNMGR_DOWNLOADS_DIR');
        return ($env !== false && $env !== '') ? rtrim($env, '/') : dirname(__DIR__) . '/downloads';
    }
}

if (!function_exists('agent_release_key_id_b64')) {
    /** Key id of a base64 Ed25519 public key, as agent 1.9.5 reports it (release_key_id): 16 hex. */
    function agent_release_key_id_b64(string $publicKeyB64): string {
        return substr(hash('sha256', (string)base64_decode($publicKeyB64, true)), 0, 16);
    }
}

if (!function_exists('agent_manifest_update_offer')) {
    /**
     * Can an agent that verifies the signed release manifest itself (agent 1.9.5+,
     * check-in field update_verify = manifest-v1) be offered this update?
     *
     * The agent downloads downloads/manifest.json, the package and the installer,
     * and installs only if all three verify against the release key it pinned
     * (plugin/.../manifest_verify.py). Offering an update the manifest does not
     * cover would only make it refuse, so the manager checks the same things
     * first: its own key, the manifest signature, the package entry for exactly
     * this version with the staged package's checksum, and the installer entry
     * with the served installer's checksum.
     *
     * @param string $version    The agent version being offered
     * @param string $stagedSha  SHA-256 of the staged package (agent_package_readiness())
     * @param string $agentKeyId Key id the agent reports pinned ('' = none yet)
     * @return array{ok:bool, code:string, reason:string, public_key:?string}
     *         code: no_key (no release signing key here: the legacy update path),
     *               key_mismatch (the agent pinned another key), manifest_invalid, manifest_stale
     */
    function agent_manifest_update_offer(string $version, string $stagedSha, string $agentKeyId = ''): array {
        $publicKey = release_public_key_b64();
        $no = static function (string $code, string $reason) use ($publicKey): array {
            return ['ok' => false, 'code' => $code, 'reason' => $reason, 'public_key' => $publicKey];
        };
        if ($publicKey === null) {
            return $no('no_key', 'No release signing key is configured (php scripts/sign_release.php --generate-key)');
        }
        $keyId = agent_release_key_id_b64($publicKey);
        if ($agentKeyId !== '' && !hash_equals($keyId, $agentKeyId)) {
            return $no('key_mismatch', "The agent pinned release key {$agentKeyId}, but this manager signs with {$keyId}; "
                . 'delete /usr/local/etc/opnmanager_release_pubkey on the firewall only if the key was rotated on purpose');
        }

        $dir = agent_release_downloads_dir();
        $raw = @file_get_contents($dir . '/manifest.json');
        $envelope = is_string($raw) ? json_decode($raw, true) : null;
        $verified = is_array($envelope)
            ? verify_release_manifest($envelope, $publicKey)
            : ['ok' => false, 'error' => 'downloads/manifest.json is missing or not JSON', 'manifest' => []];
        if (!$verified['ok']) {
            return $no('manifest_invalid', 'The published release manifest does not verify: ' . $verified['error']
                . ' (php scripts/sign_release.php --publish)');
        }

        $artifacts = is_array($verified['manifest']['artifacts'] ?? null) ? $verified['manifest']['artifacts'] : [];
        $pkg = $artifacts['plugins/os-opnmanager-agent-' . $version . '.tar.gz'] ?? null;
        if (!is_array($pkg) || ($pkg['version'] ?? null) !== $version
            || !hash_equals($stagedSha, (string)($pkg['sha256'] ?? ''))) {
            return $no('manifest_stale', "The signed release manifest does not list the staged agent {$version} package "
                . '(php scripts/sign_release.php --publish)');
        }
        $installer = $dir . '/plugins/install_opnmanager_agent.sh';
        $inst = $artifacts['plugins/install_opnmanager_agent.sh'] ?? null;
        if (!is_array($inst) || !is_file($installer)
            || !hash_equals((string)($inst['sha256'] ?? ''), (string)hash_file('sha256', $installer))) {
            return $no('manifest_stale', 'The signed release manifest does not match the served installer '
                . '(php scripts/sign_release.php --publish)');
        }
        return ['ok' => true, 'code' => '', 'reason' => '', 'public_key' => $publicKey];
    }
}

if (!function_exists('agent_manual_update_queue')) {
    /**
     * Queue a manual agent update for one firewall: the firewall page (api/trigger_agent_update.php) and bulk
     * operations both come here (3.150.0), so they apply the same rules. The caller has checked agent.update and the
     * firewall's customer scope.
     *
     * The update must pass agent_manual_update_gate() (the rollout stage, or an administrator's audited override).
     * OPNsense: the newest package in the signed manifest through the verified, transactional updater. pfSense: its
     * installer re-run with the staged package's SHA-256 pinned (the same command check-in offers).
     *
     * @return array{ok:bool, status:int, code:string, error:string, command_id:int, version:string, artifact:string,
     *               override:bool, pfsense:bool}
     */
    function agent_manual_update_queue(int $firewallId, string $overrideReason = '', string $descriptionPrefix = ''): array {
        require_once __DIR__ . '/platform/platform.php';
        require_once __DIR__ . '/agent_rollout.php';
        require_once __DIR__ . '/agent_commands.php';
        $out = ['ok' => false, 'status' => 200, 'code' => '', 'error' => '', 'command_id' => 0, 'version' => '',
                'artifact' => '', 'override' => false, 'pfsense' => false];
        $fail = static fn(int $status, string $error, string $code = 'error'): array
            => ['ok' => false, 'status' => $status, 'code' => $code, 'error' => $error] + $out;

        $fw = $firewallId > 0 ? platform_firewall($firewallId) : null;
        if ($fw === null) {
            return $fail(404, 'Firewall not found', 'not_found');
        }
        $pfsense = ($fw['agent_flavor'] ?? '') === 'pfsense-agent' || ($fw['platform_family'] ?? '') === 'pfsense';

        if ($pfsense) {
            require_once __DIR__ . '/pfsense_agent_package.php';
            $ready = pfsense_package_readiness();
            $base = opnmgr_server_url();
            if (!$ready['ok'] || $base === '') {
                return $fail(503, $ready['ok'] ? 'The manager URL is not configured' : 'No verified pfSense agent package is staged');
            }
            $version = (string)PFSENSE_AGENT_VERSION;
            $command = 'fetch -o - ' . escapeshellarg($base . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh')
                     . ' | env OPNMGR_BASE_URL=' . escapeshellarg($base) . ' OPNMGR_AGENT_SHA256=' . $ready['sha256'] . ' sh';
            $artifact = '';
            $params = ['version' => $version, 'platform' => 'pfsense'];
            $label = 'pfSense agent update to v' . $version;
        } else {
            $target = latest_agent_artifact();
            if (!$target['ok']) {
                return $fail(503, $target['error']);
            }
            $version = $target['version'];
            $artifact = $target['artifact'];
            $command = '';
            $params = [];
            $label = 'Verified agent update to v' . $version;
        }

        // The rollout gate comes before the command is built, so a refused update leaves nothing behind.
        $gate = agent_manual_update_gate($fw, $version, $overrideReason);
        if (!$gate['allowed']) {
            return ['version' => $version] + $fail(409, $gate['message'], $gate['code']);
        }

        if (!$pfsense) {
            $built = build_verified_agent_update_command($artifact, $version);
            if (!$built['ok']) {
                return $fail(503, $built['error']);
            }
            $command = $built['command'];
            $params = ['artifact' => $artifact, 'version' => $version, 'update_id' => $built['update_id']];
        }
        if ($gate['override']) {
            $params['rollout_override'] = true;
        }

        $q = queue_firewall_command($firewallId, $command, $descriptionPrefix . $label,
            ['is_raw' => false, 'action' => 'agent_update', 'risk' => 'HIGH', 'parameters' => $params]);
        if (!$q['ok']) {
            return $fail($pfsense ? 409 : 404, (string)$q['error']);
        }
        return ['ok' => true, 'status' => 200, 'code' => $gate['code'], 'error' => '', 'command_id' => (int)$q['command_id'],
                'version' => $version, 'artifact' => $artifact, 'override' => $gate['override'], 'pfsense' => $pfsense];
    }
}
