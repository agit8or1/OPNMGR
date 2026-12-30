<?php
/**
 * Installation posture checks: files, keys, backups, agents and operations (Security Center > Installation).
 * Loaded by inc/security/installation_posture.php, which documents the result shape, the rules (read-only, no network,
 * unknown vs not_applicable) and the test seams. Each function takes the context array and returns one check.
 */

if (!function_exists('installation_posture_check_env_file')) {
    // -----------------------------------------------------------------------------------------------------------------
    // Files and permissions (from stat(), so the answer is the same whoever runs the check)
    // -----------------------------------------------------------------------------------------------------------------

    /** The web server user's uid and group ids, or null when it cannot be resolved. */
    function installation_posture_web_identity(array $ctx): ?array
    {
        if (!function_exists('posix_getpwnam')) {
            return null;
        }
        $pw = @posix_getpwnam((string)$ctx['web_user']);
        if (!is_array($pw)) {
            return null;
        }
        $gids = [(int)$pw['gid']];
        // Supplementary groups: every group listing the user as a member (bounded scan of /etc/group).
        foreach (preg_split('/\R/', (string)@file_get_contents('/etc/group', false, null, 0, 262144)) as $line) {
            $f = explode(':', $line);
            if (count($f) >= 4 && in_array((string)$ctx['web_user'], explode(',', $f[3]), true)) {
                $gids[] = (int)$f[2];
            }
        }
        return ['uid' => (int)$pw['uid'], 'gids' => array_values(array_unique($gids))];
    }

    /** Whether the web server user may write a path with this stat (root bypass ignored: the web server is not root). */
    function installation_posture_writable_by(array $st, array $who): bool
    {
        $m = (int)$st['mode'];
        if ((int)$st['uid'] === $who['uid']) {
            return ($m & 0200) !== 0;
        }
        if (in_array((int)$st['gid'], $who['gids'], true)) {
            return ($m & 0020) !== 0;
        }
        return ($m & 0002) !== 0;
    }

    function installation_posture_owner_name(int $uid): string
    {
        $pw = function_exists('posix_getpwuid') ? @posix_getpwuid($uid) : false;
        return is_array($pw) ? (string)$pw['name'] : "uid {$uid}";
    }

    function installation_posture_check_env_file(array $ctx): array
    {
        $f = rtrim((string)$ctx['root'], '/') . '/.env';
        clearstatcache();
        $st = @stat($f);
        if ($st === false) {
            return installation_posture_check('files.env', 'unknown', ['Path' => '<app>/.env', 'Present' => 'no'],
                'There is no .env in the application root (configuration may come from the environment).', ['Confirm where DB credentials and OPNMGR_MASTER_KEY are set.'], $ctx);
        }
        $mode = (int)$st['mode'] & 0777;
        $who = installation_posture_web_identity($ctx);
        $obs = ['Path' => '<app>/.env', 'Mode' => sprintf('%04o', $mode), 'Owner' => installation_posture_owner_name((int)$st['uid'])];
        $obs['Writable by the web server'] = $who === null ? 'unknown' : (installation_posture_writable_by($st, $who) ? 'yes' : 'no');
        if ($mode & 0004) {
            return installation_posture_check('files.env', 'fail', $obs, 'Every local user can read the database password and the secrets master key.',
                ['chmod 0640 .env and chown <code owner>:www-data .env.'], $ctx, ['severity' => 'critical']);
        }
        if ($who === null) {
            return installation_posture_check('files.env', 'unknown', $obs, 'Not world-readable, but the web server user (' . $ctx['web_user'] . ') could not be resolved to check write access.', [], $ctx);
        }
        if (installation_posture_writable_by($st, $who)) {
            return installation_posture_check('files.env', 'warn', $obs, 'The web server can rewrite its own configuration; it only needs to read it.',
                ['chmod 0640 .env and chown <code owner>:www-data .env.'], $ctx);
        }
        return installation_posture_check('files.env', 'pass', $obs, 'Readable by the owner and the web server group only, and not writable by the web server.', [], $ctx);
    }

    function installation_posture_check_code_writable(array $ctx): array
    {
        $who = installation_posture_web_identity($ctx);
        $root = rtrim((string)$ctx['root'], '/');
        $paths = ['', '/inc', '/inc/security', '/config', '/api', '/index.php', '/config.php', '/inc/bootstrap.php', '/inc/auth.php', '/inc/permissions.php', '/config/agent_release_keys.pub'];
        if ($who === null) {
            return installation_posture_check('files.code_writable', 'unknown', ['Web server user' => (string)$ctx['web_user'] . ' (not found)'],
                'The web server user could not be resolved, so write access cannot be computed.', [], $ctx);
        }
        $writable = [];
        $checked = 0;
        clearstatcache();
        foreach ($paths as $p) {
            $st = @stat($root . $p);
            if ($st === false) {
                continue;
            }
            $checked++;
            if (installation_posture_writable_by($st, $who)) {
                $writable[] = '<app>' . ($p === '' ? '/' : $p);
            }
        }
        $obs = ['Web server user' => (string)$ctx['web_user'], 'Code paths checked' => $checked, 'Writable by the web server' => $writable ? implode(', ', $writable) : 'none'];
        if ($writable) {
            return installation_posture_check('files.code_writable', 'fail', $obs, 'A flaw in any page could change the application itself and survive restarts.',
                ['Give the code to a separate owner, readable by the web server and not writable (scripts/install.sh step 5 does this): chmod -R go-w and chown -R <owner>:<owner>, except logs/, backups/, diagnostics/, keys/ and downloads/.'], $ctx);
        }
        return installation_posture_check('files.code_writable', 'pass', $obs, 'The web server can read the code but not change it.', [], $ctx);
    }

    function installation_posture_check_keys_dir(array $ctx): array
    {
        $dir = $ctx['keys_dir'];
        if ($dir === null) {
            require_once __DIR__ . '/../system_backup.php';
            $dir = sysbackup_keys_dir((string)$ctx['root']);
        }
        if ($dir === null) {
            return installation_posture_check('files.keys_dir', 'unknown', ['Key directory' => 'not found'],
                'Neither /etc/opnmgr/keys nor <app>/keys exists.', ['Run scripts/install.sh, which creates /etc/opnmgr/keys (0700 www-data).'], $ctx);
        }
        clearstatcache();
        $st = @stat($dir);
        if ($st === false) {
            return installation_posture_check('files.keys_dir', 'unknown', ['Key directory' => installation_posture_path($dir, (string)$ctx['root'])], 'The directory cannot be examined by this process.', [], $ctx);
        }
        $mode = (int)$st['mode'] & 0777;
        $obs = ['Key directory' => installation_posture_path($dir, (string)$ctx['root']), 'Mode' => sprintf('%04o', $mode), 'Owner' => installation_posture_owner_name((int)$st['uid'])];
        $list = @scandir($dir);
        $loose = 0;
        if (is_array($list)) {
            foreach ($list as $e) {
                if ($e === '.' || $e === '..' || !is_file("{$dir}/{$e}")) {
                    continue;
                }
                $fst = @stat("{$dir}/{$e}");
                if ($fst !== false && ((int)$fst['mode'] & 0077)) {
                    $loose++;
                }
            }
            $obs['Key files readable by group or others'] = $loose;
        } else {
            $obs['Key files readable by group or others'] = 'unknown (directory not listable by this process)';
        }
        if ($mode & 0007) {
            return installation_posture_check('files.keys_dir', 'fail', $obs, 'Other local users can reach the firewall SSH keys.', ['chmod 0700 the key directory.'], $ctx, ['severity' => 'critical']);
        }
        if ($loose > 0 || ($mode & 0070)) {
            return installation_posture_check('files.keys_dir', 'warn', $obs, 'Private keys should be readable by the web server user alone.', ['chmod 0700 the directory and 0600 every key file in it.'], $ctx);
        }
        if (!is_array($list)) {
            return installation_posture_check('files.keys_dir', 'unknown', $obs, 'The directory mode is private; the files in it could not be listed by this process (expected when the check runs as another user).', [], $ctx);
        }
        return installation_posture_check('files.keys_dir', 'pass', $obs, 'The directory and its key files are private.', [], $ctx);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Encryption and keys (presence and key-id prefixes only, never key material)
    // -----------------------------------------------------------------------------------------------------------------

    function installation_posture_check_master_key(array $ctx): array
    {
        require_once __DIR__ . '/../crypto.php';
        $s = opnmgr_crypto_status();
        $obs = ['Secrets encryption key' => $s['ok'] ? 'present and usable' : ['no_sodium' => 'sodium extension missing', 'missing_key' => 'not set', 'malformed_key' => 'set but malformed'][$s['reason']] ?? 'unusable'];
        if (!$s['ok']) {
            return installation_posture_check('keys.master_key', 'fail', $obs, 'Secrets cannot be encrypted; storing a new one is refused.', ['Run php scripts/generate_master_key.php (it never replaces an existing key).'], $ctx);
        }
        return installation_posture_check('keys.master_key', 'pass', $obs, 'Secrets at rest are encrypted with a key held outside the database.', [], $ctx);
    }

    function installation_posture_check_release_keys(array $ctx): array
    {
        require_once __DIR__ . '/../agent_package.php';
        $keys = agent_release_trusted_keys();
        $obs = ['Pinned keys' => count($keys), 'Key ids (prefix)' => $keys ? implode(', ', array_map(fn($k) => substr(agent_release_key_id($k), 0, 8) . '...', $keys)) : 'none'];
        if (!$keys) {
            return installation_posture_check('keys.agent_release_keys', 'fail', $obs, 'No release key is pinned, so no agent package can be verified before it is staged.',
                ['Restore config/agent_release_keys.pub from the repository.'], $ctx);
        }
        return installation_posture_check('keys.agent_release_keys', 'pass', $obs, 'Agent packages are staged only when their release record verifies against a pinned key.', [], $ctx);
    }

    function installation_posture_check_manifest(array $ctx): array
    {
        require_once __DIR__ . '/../release_manifest.php';
        require_once __DIR__ . '/../agent_update.php';
        $pub = release_public_key_b64();
        $obs = ['Manifest signing key' => $pub === null ? 'not configured' : 'configured, key id ' . substr(agent_release_key_id_b64($pub), 0, 8) . '...'];
        if ($pub === null) {
            return installation_posture_check('keys.release_manifest', 'warn', $obs, 'Without a signing key agents are updated over the legacy path, without a signed manifest.',
                ['Run php scripts/sign_release.php --generate-key, then --publish.'], $ctx);
        }
        $file = agent_release_downloads_dir() . '/manifest.json';
        if (!is_file($file)) {
            $obs['Published manifest'] = 'none';
            return installation_posture_check('keys.release_manifest', 'warn', $obs, 'No signed manifest is published.', ['Run php scripts/sign_release.php --publish.'], $ctx);
        }
        $env = json_decode((string)file_get_contents($file, false, null, 0, 4194304), true);
        $v = is_array($env) ? verify_release_manifest($env, $pub) : ['ok' => false, 'error' => 'not JSON'];
        $obs['Published manifest'] = $v['ok'] ? 'verifies' : 'does not verify';
        if (!$v['ok']) {
            return installation_posture_check('keys.release_manifest', 'fail', $obs, 'The published manifest does not verify; agents that check it refuse updates.',
                ['Run php scripts/sign_release.php --publish.'], $ctx);
        }
        return installation_posture_check('keys.release_manifest', 'pass', $obs, 'The published manifest verifies against the configured key.', [], $ctx);
    }

    function installation_posture_check_ssh_keys(array $ctx): array
    {
        $q = db()->query("SELECT COUNT(*) AS n, SUM(ssh_private_key IS NOT NULL AND ssh_private_key <> '') AS with_key
                            FROM firewalls WHERE hardware_id IS NOT NULL AND hardware_id <> ''")->fetch(PDO::FETCH_ASSOC);
        $n = (int)$q['n'];
        $obs = ['Enrolled firewalls' => $n, 'With a stored SSH key' => (int)$q['with_key']];
        if ($n === 0) {
            return installation_posture_check('keys.firewall_ssh_keys', 'not_applicable', $obs, 'No firewall is enrolled.', [], $ctx);
        }
        if ((int)$q['with_key'] < $n) {
            return installation_posture_check('keys.firewall_ssh_keys', 'warn', $obs, ($n - (int)$q['with_key']) . ' firewall(s) have no stored SSH key; on-demand tunnels to them fail.',
                ['Open the firewall and use Repair SSH access.'], $ctx);
        }
        return installation_posture_check('keys.firewall_ssh_keys', 'pass', $obs, 'Every enrolled firewall has a stored, encrypted SSH key.', [], $ctx);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Backups
    // -----------------------------------------------------------------------------------------------------------------

    function installation_posture_check_fw_backups(array $ctx): array
    {
        $rows = db()->query("SELECT f.id, TIMESTAMPDIFF(HOUR, MAX(b.created_at), NOW()) AS age_h
                               FROM firewalls f LEFT JOIN backups b ON b.firewall_id = f.id
                              WHERE f.hardware_id IS NOT NULL AND f.hardware_id <> '' GROUP BY f.id")->fetchAll(PDO::FETCH_ASSOC);
        if (!$rows) {
            return installation_posture_check('backup.firewall_configs', 'not_applicable', ['Enrolled firewalls' => 0], 'No firewall is enrolled.', [], $ctx);
        }
        $fresh = $stale = $never = 0;
        $oldest = 0;
        foreach ($rows as $r) {
            if ($r['age_h'] === null) {
                $never++;
            } elseif ((int)$r['age_h'] <= 48) {
                $fresh++;
            } else {
                $stale++;
                $oldest = max($oldest, (int)$r['age_h']);
            }
        }
        $obs = ['Enrolled firewalls' => count($rows), 'Backed up within 48 hours' => $fresh, 'Older backup only' => $stale . ($stale ? ' (oldest ' . (int)($oldest / 24) . ' days)' : ''), 'Never backed up' => $never];
        if ($never > 0 || $stale > 0) {
            return installation_posture_check('backup.firewall_configs', $never > 0 ? 'fail' : 'warn', $obs, ($never + $stale) . ' firewall(s) have no backup from the last 48 hours.',
                ['Check the nightly backup task on Settings > Scheduled tasks and the firewall\'s Backups tab.'], $ctx);
        }
        return installation_posture_check('backup.firewall_configs', 'pass', $obs, 'Every firewall has a recent configuration backup.', [], $ctx);
    }

    function installation_posture_check_self_backup(array $ctx): array
    {
        require_once __DIR__ . '/../system_backup.php';
        $dir = sysbackup_dir();
        $obs = ['Backup directory' => $dir];
        if (!is_dir($dir) || !is_readable($dir)) {
            return installation_posture_check('backup.manager_self', 'unknown', $obs + ['Readable' => 'no'],
                'The backup directory does not exist or is not readable by this process; a VM-level backup may also cover the installation.', ['Open System Backup as an administrator to create one.'], $ctx);
        }
        $list = sysbackup_list();
        $obs['Archives'] = count($list);
        if (!$list) {
            return installation_posture_check('backup.manager_self', 'warn', $obs, 'No backup of this installation (database, .env, keys) exists here. A VM snapshot may cover it; this check cannot see one.',
                ['System Backup: create a backup and copy it off the host.'], $ctx);
        }
        $age = (int)floor(((int)$ctx['now'] - (int)$list[0]['mtime']) / 86400);
        $obs['Newest archive'] = $age . ' day(s) old';
        if ($age > 30) {
            return installation_posture_check('backup.manager_self', 'warn', $obs, 'The newest backup of this installation is more than 30 days old.', ['System Backup: create a fresh backup.'], $ctx);
        }
        return installation_posture_check('backup.manager_self', 'pass', $obs, 'A backup from the last 30 days exists. Whether it is also stored off the host is not checked.', [], $ctx);
    }

    function installation_posture_check_restore(array $ctx): array
    {
        $q = db()->query("SELECT action, TIMESTAMPDIFF(DAY, MAX(occurred_at), NOW()) AS d FROM audit_log
                           WHERE action IN ('system_backup.restore', 'backup.restore.verified') AND success = 1 GROUP BY action")->fetchAll(PDO::FETCH_KEY_PAIR);
        $obs = ['Installation restore recorded' => isset($q['system_backup.restore']) ? $q['system_backup.restore'] . ' day(s) ago' : 'never',
                'Verified firewall restore recorded' => isset($q['backup.restore.verified']) ? $q['backup.restore.verified'] . ' day(s) ago' : 'never'];
        if (!$q) {
            return installation_posture_check('backup.restore_evidence', 'unknown', $obs, 'No restore is recorded, so whether the backups can be restored is not known.',
                ['Restore a firewall backup to a lab firewall, or this installation\'s backup to a test host, and keep the record.'], $ctx);
        }
        return installation_posture_check('backup.restore_evidence', 'pass', $obs, 'A successful restore is recorded in the audit log.', [], $ctx);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Agents and operations
    // -----------------------------------------------------------------------------------------------------------------

    /** Enrolled firewalls with a reported agent version: platform, version. */
    function installation_posture_agents(): array
    {
        return db()->query("SELECT COALESCE(platform_family, '') AS platform, COALESCE(agent_flavor, '') AS flavor, agent_version
                              FROM firewalls WHERE hardware_id IS NOT NULL AND hardware_id <> ''")->fetchAll(PDO::FETCH_ASSOC);
    }

    function installation_posture_is_pfsense(array $a): bool
    {
        return $a['platform'] === 'pfsense' || $a['flavor'] === 'pfsense-agent';
    }

    function installation_posture_check_agent_versions(array $ctx): array
    {
        $agents = installation_posture_agents();
        if (!$agents) {
            return installation_posture_check('agents.versions_current', 'not_applicable', ['Enrolled firewalls' => 0], 'No firewall is enrolled.', [], $ctx);
        }
        $old = ['opnsense' => 0, 'pfsense' => 0];
        $unknown = 0;
        foreach ($agents as $a) {
            $v = (string)$a['agent_version'];
            $pf = installation_posture_is_pfsense($a);
            if (!preg_match('/^\d+\.\d+\.\d+/', $v, $m)) {
                $unknown++;
                continue;
            }
            if (version_compare($m[0], $pf ? PFSENSE_AGENT_VERSION : AGENT_VERSION, '<')) {
                $old[$pf ? 'pfsense' : 'opnsense']++;
            }
        }
        $obs = ['Enrolled firewalls' => count($agents), 'Current OPNsense agent' => AGENT_VERSION, 'Current pfSense agent' => PFSENSE_AGENT_VERSION,
                'OPNsense agents behind' => $old['opnsense'], 'pfSense agents behind' => $old['pfsense'], 'Version not reported' => $unknown];
        if ($old['opnsense'] + $old['pfsense'] > 0) {
            return installation_posture_check('agents.versions_current', 'warn', $obs, ($old['opnsense'] + $old['pfsense']) . ' firewall(s) run an older agent.',
                ['Fleet updates: update the agents (pilot first).'], $ctx);
        }
        if ($unknown > 0) {
            return installation_posture_check('agents.versions_current', 'unknown', $obs, "{$unknown} firewall(s) have not reported an agent version.", [], $ctx);
        }
        return installation_posture_check('agents.versions_current', 'pass', $obs, 'Every firewall runs the current agent.', [], $ctx);
    }

    function installation_posture_check_agent_manifest(array $ctx): array
    {
        $opn = array_values(array_filter(installation_posture_agents(), fn($a) => !installation_posture_is_pfsense($a)));
        if (!$opn) {
            return installation_posture_check('agents.manifest_verification', 'not_applicable', ['OPNsense firewalls' => 0], 'No OPNsense firewall is enrolled (pfSense agents are packaged and checked separately).', [], $ctx);
        }
        $old = count(array_filter($opn, fn($a) => !preg_match('/^\d+\.\d+\.\d+/', (string)$a['agent_version'], $m)
            || version_compare($m[0], INSTALLATION_POSTURE_MANIFEST_AGENT, '<')));
        $obs = ['OPNsense firewalls' => count($opn), 'Agents older than ' . INSTALLATION_POSTURE_MANIFEST_AGENT . ' or unreported' => $old];
        if ($old > 0) {
            return installation_posture_check('agents.manifest_verification', 'warn', $obs, "{$old} agent(s) do not verify the signed release manifest themselves before installing an update.",
                ['Update those agents (Fleet updates).'], $ctx);
        }
        return installation_posture_check('agents.manifest_verification', 'pass', $obs, 'Every OPNsense agent verifies updates against its pinned release key.', [], $ctx);
    }

    function installation_posture_check_pilot(array $ctx): array
    {
        // Read the settings directly: agent_rollout_state() can auto-promote (a write), and this check must not.
        $s = installation_posture_settings(['agent_rollout_stage', 'agent_rollout_auto_promote', 'agent_rollout_version']);
        $pilots = (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE agent_rollout_pilot = 1")->fetchColumn();
        $total = (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE hardware_id IS NOT NULL AND hardware_id <> ''")->fetchColumn();
        $auto = $s['agent_rollout_auto_promote'] === '1';
        $obs = ['Stored rollout stage' => $s['agent_rollout_stage'] ?? 'held (default)', 'Auto-promote' => $auto ? 'on' : 'off', 'Pilot firewalls' => $pilots, 'Enrolled firewalls' => $total];
        if ($total === 0) {
            return installation_posture_check('agents.pilot_coverage', 'not_applicable', $obs, 'No firewall is enrolled.', [], $ctx);
        }
        if ($auto) {
            return installation_posture_check('agents.pilot_coverage', 'warn', $obs, 'A newly published agent goes to every firewall at once, without a pilot stage.',
                ['Fleet updates: turn auto-promote off and choose pilot firewalls, or record an exception.'], $ctx);
        }
        if ($pilots === 0 && $total > 1) {
            return installation_posture_check('agents.pilot_coverage', 'warn', $obs, 'No firewall is in the pilot group, so a release cannot be tried on a few firewalls first.',
                ['Fleet updates: mark one or two representative firewalls as pilot.'], $ctx, ['severity' => 'low']);
        }
        return installation_posture_check('agents.pilot_coverage', 'pass', $obs, 'Agent releases are promoted by hand, with a pilot stage available.', [], $ctx);
    }

    function installation_posture_check_emergency(array $ctx): array
    {
        $admins = count(array_filter(installation_posture_accounts(), fn($a) => $a['role'] === 'admin'));
        $blocks = db()->query("SELECT COUNT(*) AS n, SUM(expires_at IS NULL) AS permanent FROM emergency_blocks WHERE status = 'active'")->fetch(PDO::FETCH_ASSOC);
        $obs = ['Active administrators (local sign-in always allowed)' => $admins, 'Active emergency blocks' => (int)$blocks['n'], 'Of which permanent' => (int)$blocks['permanent']];
        if ($admins < 2) {
            return installation_posture_check('ops.emergency_access', 'warn', $obs, ($admins === 0 ? 'No administrator can sign in' : 'Only one administrator can sign in') . ': if that account is lost, nobody can recover access from the interface.',
                ['Create a second administrator account for break-glass use, with its own second factor, and store its credentials safely.'], $ctx);
        }
        if ((int)$blocks['permanent'] > 0) {
            return installation_posture_check('ops.emergency_access', 'pass', $obs, 'Two or more administrators. Permanent emergency blocks stay until removed; review them on Emergency blocking.', [], $ctx);
        }
        return installation_posture_check('ops.emergency_access', 'pass', $obs, 'Two or more administrators can sign in; emergency blocks expire on their own.', [], $ctx);
    }

    function installation_posture_check_credential_age(array $ctx): array
    {
        $d = INSTALLATION_POSTURE_CREDENTIAL_DAYS;
        $count = function (string $sql) use ($d): int {
            $st = db()->prepare($sql);
            $st->execute([$d]);
            return (int)$st->fetchColumn();
        };
        $agent = $count("SELECT COUNT(*) FROM firewalls WHERE agent_api_key IS NOT NULL AND agent_api_key <> ''
                         AND COALESCE(agent_credentials_rotated_at, api_key_issued_at, enrolled_at) < NOW() - INTERVAL ? DAY");
        $ssh = $count('SELECT COUNT(*) FROM firewall_ssh_keys WHERE is_active = 1 AND created_at < NOW() - INTERVAL ? DAY');
        $tok = $count('SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW()) AND created_at < NOW() - INTERVAL ? DAY');
        $obs = ["Agent credentials older than {$d} days" => $agent, "Active SSH keys older than {$d} days" => $ssh, "API tokens older than {$d} days" => $tok];
        if ($agent + $ssh + $tok > 0) {
            return installation_posture_check('credentials.age', 'warn', $obs, 'Some credentials have not been rotated for a year.',
                ['Agent authentication: request credential rotation for the listed firewalls.', 'Replace long-lived API tokens.'], $ctx);
        }
        return installation_posture_check('credentials.age', 'pass', $obs, "No credential is older than {$d} days.", [], $ctx);
    }

    function installation_posture_check_audit(array $ctx): array
    {
        $q = db()->query("SELECT COUNT(*) AS n, TIMESTAMPDIFF(MINUTE, MAX(occurred_at), NOW()) AS last_min,
                                 SUM(occurred_at > NOW() - INTERVAL 1 DAY) AS day, SUM(occurred_at > NOW() - INTERVAL 7 DAY) AS week,
                                 TIMESTAMPDIFF(DAY, MIN(occurred_at), NOW()) AS span
                            FROM audit_log")->fetch(PDO::FETCH_ASSOC);
        $gap = null;
        try {
            $gap = db()->query("SELECT MAX(g) FROM (SELECT TIMESTAMPDIFF(HOUR, LAG(occurred_at) OVER (ORDER BY id), occurred_at) AS g
                                  FROM audit_log WHERE occurred_at > NOW() - INTERVAL 7 DAY) x")->fetchColumn();
        } catch (Throwable $e) {
        }
        $obs = ['Rows' => (int)$q['n'], 'Last entry' => $q['last_min'] === null ? 'never' : (int)$q['last_min'] . ' minute(s) ago',
                'Entries in 24 hours' => (int)$q['day'], 'Entries in 7 days' => (int)$q['week'],
                'Longest quiet period in 7 days' => $gap === null || $gap === false ? 'n/a' : (int)$gap . ' hour(s)',
                'History kept' => ($q['span'] === null ? 0 : (int)$q['span']) . ' day(s); no automatic pruning'];
        if ((int)$q['n'] === 0) {
            return installation_posture_check('audit.health', 'unknown', $obs, 'The audit log is empty.', ['Sign in and out once; a sign-in must create an entry.'], $ctx);
        }
        if ((int)$q['week'] === 0) {
            return installation_posture_check('audit.health', 'warn', $obs, 'Nothing was audited in seven days: either the installation is unused or audit writes fail.',
                ['Check the PHP error log for "audit" errors and the database user\'s INSERT permission on audit_log.'], $ctx);
        }
        return installation_posture_check('audit.health', 'pass', $obs, 'The audit log is being written. It is never pruned automatically; plan storage accordingly.', [], $ctx);
    }

    function installation_posture_check_version(array $ctx): array
    {
        $file = installation_posture_version((string)$ctx['root']);
        $app = defined('APP_VERSION') ? (string)APP_VERSION : 'unknown';
        $obs = ['VERSION file' => $file, 'Application version' => $app];
        if ($file === 'unknown') {
            return installation_posture_check('install.version', 'unknown', $obs, 'The VERSION file is missing or malformed.', ['Redeploy the release.'], $ctx);
        }
        if ($app !== $file) {
            return installation_posture_check('install.version', 'warn', $obs, 'The code and the VERSION file disagree: a partial deployment?', ['Redeploy the release completely.'], $ctx);
        }
        return installation_posture_check('install.version', 'pass', $obs, 'The installation reports one consistent version. Whether it is the newest release is shown on System Updates.', [], $ctx);
    }

    function installation_posture_check_dependencies(array $ctx): array
    {
        $lock = json_decode((string)@file_get_contents(rtrim((string)$ctx['root'], '/') . '/composer.lock', false, null, 0, 4194304), true);
        $n = is_array($lock) ? count($lock['packages'] ?? []) : null;
        $obs = ['Composer packages locked' => $n === null ? 'composer.lock not readable' : $n, 'Dependency audit on this host' => 'not run'];
        return installation_posture_check('install.dependencies', 'unknown', $obs,
            'This installation does not run composer audit (it would contact the advisory database). The project audits each release in CI; that evidence is published with the release, not measured here.',
            ['On the server, run: composer audit --locked (from the application root, as the code owner).'], $ctx);
    }

    function installation_posture_check_feeds(array $ctx): array
    {
        require_once __DIR__ . '/feeds.php';
        $rows = db()->query('SELECT p.*, v.entry_count FROM security_feed_providers p
                               LEFT JOIN security_feed_versions v ON v.provider_id = p.id AND v.status = "active" WHERE p.enabled = 1')->fetchAll(PDO::FETCH_ASSOC);
        if (!$rows) {
            return installation_posture_check('feeds.staleness', 'not_applicable', ['Enabled feeds' => 0], 'No threat feed is enabled.', [], $ctx);
        }
        $held = array_map('intval', db()->query('SELECT DISTINCT provider_id FROM security_feed_versions WHERE status = "held"')->fetchAll(PDO::FETCH_COLUMN));
        $states = [];
        foreach ($rows as $p) {
            $st = security_feed_health($p, $p['entry_count'] !== null ? ['x' => 1] : null, in_array((int)$p['id'], $held, true))['state'];
            $states[$st] = ($states[$st] ?? 0) + 1;
        }
        ksort($states);
        $obs = ['Enabled feeds' => count($rows), 'By state' => implode(', ', array_map(fn($k, $v) => "{$k} {$v}", array_keys($states), $states))];
        $bad = array_sum(array_intersect_key($states, array_flip(['stale', 'failed', 'failing', 'never'])));
        if ($bad > 0) {
            return installation_posture_check('feeds.staleness', 'warn', $obs, "{$bad} enabled feed(s) are not up to date.", ['Security Center > Threat feeds: see the error for each feed.'], $ctx);
        }
        return installation_posture_check('feeds.staleness', 'pass', $obs, 'Every enabled feed is current.', [], $ctx);
    }

}
