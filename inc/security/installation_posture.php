<?php
/**
 * Installation posture: the local configuration health of THIS OPNManager installation (Security Center > Installation,
 * security_installation.php, docs/SECURITY_CENTER.md). It is not the managed firewalls' health (the Overview tab and the
 * exposure pages cover those) and it is not a compliance certification.
 *
 * Every check is read-only. Nothing here changes a setting, a file, a firewall or the host, and nothing opens a network
 * connection: the manager certificate is read from a local file only, the PHP runtime verdict is the one
 * scripts/php_security_check.php stored, and the dependency audit is reported as not measured here. What cannot be
 * measured from inside the installation is "unknown", never a pass; a check that does not apply (a feature that is
 * off) is "not_applicable".
 *
 * Each check returns:
 *   id, title, group, severity (critical|high|medium|low|info: how serious the finding is when it does not pass),
 *   scope {id,label} (what it covers; exceptions are recorded per check id + scope id),
 *   status (pass|warn|fail|unknown|not_applicable), observed (label => value, masked: counts, states, masked usernames,
 *   key-id prefixes; never a secret, a key, a hash, a TOTP secret or a firewall address), observed_at (UTC ISO 8601),
 *   reason, steps (recommended), verification, rollback, recheck.
 *
 * Results are cached for INSTALLATION_POSTURE_TTL seconds in the settings row installation_posture_cache (bounded:
 * one row, overwritten) so a page view does not re-run every query; scripts/installation_posture_refresh.php refreshes
 * the same row from the command line. Exceptions are applied when the result is read, so an expiry takes effect at once.
 *
 * Test seams ($ctx): now (unix time), sapi, ini (name => value), cookie (session_get_cookie_params() shape), root (the
 * application root), web_user, tls_cert_file, keys_dir.
 */

require_once __DIR__ . '/../permissions.php';
require_once __DIR__ . '/installation_posture_checks_access.php';
require_once __DIR__ . '/installation_posture_checks_host.php';

if (!defined('INSTALLATION_POSTURE_TTL')) {
    define('INSTALLATION_POSTURE_TTL', 300);
    define('INSTALLATION_POSTURE_SCHEMA', 'opnmgr.installation-posture/1');
    define('INSTALLATION_POSTURE_MAX_EXCEPTION_DAYS', 365);
    define('INSTALLATION_POSTURE_DORMANT_DAYS', 90);
    define('INSTALLATION_POSTURE_CREDENTIAL_DAYS', 365);
    // The first OPNsense agent that verifies the signed release manifest itself (inc/agent_update.php).
    define('INSTALLATION_POSTURE_MANIFEST_AGENT', '1.9.5');
}

if (!function_exists('installation_posture_catalog')) {
    /**
     * The checks: id => [title, group, severity, verification, rollback]. Severity is the default; a check may raise or
     * lower it for what it observed.
     * @return array<string, array{0:string,1:string,2:string,3:string,4:string}>
     */
    function installation_posture_catalog(): array
    {
        $settings = 'Recheck this page after the change.';
        return [
            'identity.mfa_coverage'        => ['Two-factor sign-in coverage', 'Identity and access', 'high', 'The MFA row shows every active staff account with a second factor and the requirement on.', 'Settings > Security policy: turn the requirement back off (not recommended).'],
            'identity.privileged_accounts' => ['Administrator accounts', 'Identity and access', 'medium', 'No dormant administrator is listed.', 'Re-enable the account on Users if it was disabled by mistake.'],
            'identity.excessive_permissions' => ['Breadth of staff permissions', 'Identity and access', 'medium', 'Administrators are a minority of staff and technicians are scoped where intended.', 'Change the role or scope back on Users.'],
            'identity.api_tokens'          => ['Public API tokens', 'Identity and access', 'medium', 'No active token is without an expiry date or unused for 90 days.', 'A revoked token cannot be restored; create a new one on your profile.'],
            'identity.retired_customer_accounts' => ['Retired customer accounts', 'Identity and access', 'high', 'No active account has the retired customer role.', 'None needed: OPNManager is staff-only.'],
            'identity.sso'                 => ['Single sign-on', 'Identity and access', 'medium', 'Each enabled method uses an encrypted transport and signed assertions.', 'Settings > Single sign-on: disable the method; local administrator sign-in always remains.'],
            'exposure.raw_shell'           => ['Raw shell on firewalls', 'Administrative exposure', 'high', 'The mode shows "off" or "approved commands only".', 'Settings > Security policy: choose the previous mode.'],
            'exposure.public_api'          => ['Public REST API', 'Administrative exposure', 'low', 'The API shows off, or on with an accepted exception.', 'Settings > Public API: turn it back on.'],
            'exposure.two_person'          => ['Two-person approval for changes', 'Administrative exposure', 'low', 'The mode shows high-impact or all changes.', 'Settings > Change approval: choose Off.'],
            'exposure.agent_auth'          => ['Agent authentication mode', 'Administrative exposure', 'high', 'The effective mode is require_signed.', 'Agent authentication: choose the previous mode with a reason (recorded).'],
            'exposure.integrations'        => ['Outbound integrations and Connect', 'Administrative exposure', 'info', 'The list matches the integrations you intend to run.', 'Re-enable the integration or Connect on its page.'],
            'exposure.login_page'          => ['Sign-in page reachability from the internet', 'Administrative exposure', 'medium', 'Test from outside your network (an external scanner or a phone off Wi-Fi).', 'Restore the previous firewall or reverse-proxy rule.'],
            'php.runtime_patch'            => ['PHP runtime patch level', 'PHP hardening', 'high', 'System Updates > PHP security shows "Verified and patched".', 'Package rollback is described on System Updates.'],
            'php.display_errors'           => ['PHP error display', 'PHP hardening', 'medium', 'display_errors reads Off in a web request.', 'Set display_errors back in the PHP-FPM pool and reload PHP-FPM.'],
            'php.expose_php'               => ['PHP version header', 'PHP hardening', 'low', 'expose_php reads Off in a web request.', 'Set expose_php back in php.ini and reload PHP-FPM.'],
            'php.session_cookies'          => ['Session cookie flags', 'PHP hardening', 'high', 'Secure, HttpOnly, SameSite and strict mode all show set.', 'Revert the php.ini or pool change and reload PHP-FPM.'],
            'tls.manager_certificate'      => ['Manager TLS certificate', 'TLS', 'high', 'The certificate shows more than 30 days left and names the manager host.', 'Restore the previous certificate files and reload nginx.'],
            'files.env'                    => ['.env file permissions', 'Files and permissions', 'high', 'Mode 0640, owner the code owner, group the web server.', 'chmod/chown back to the previous values.'],
            'files.code_writable'          => ['Code writable by the web server', 'Files and permissions', 'high', 'No code path is writable by the web server user.', 'Re-run scripts/install.sh step 5, or chmod/chown back.'],
            'files.keys_dir'               => ['Firewall key directory permissions', 'Files and permissions', 'high', 'Mode 0700 owned by the web server user, no key file readable by group or others.', 'chmod/chown back to the previous values.'],
            'keys.master_key'              => ['Secrets encryption key', 'Encryption and keys', 'critical', 'The row shows the key present and usable.', 'Restore the previous .env from the manager backup.'],
            'keys.agent_release_keys'      => ['Pinned agent release keys', 'Encryption and keys', 'high', 'At least one key id is listed.', 'Restore config/agent_release_keys.pub from the repository.'],
            'keys.release_manifest'        => ['Release manifest signing', 'Encryption and keys', 'medium', 'A signing key is configured and the published manifest verifies.', 'php scripts/sign_release.php --publish re-signs it.'],
            'keys.firewall_ssh_keys'       => ['Firewall SSH keys present', 'Encryption and keys', 'low', 'Every enrolled firewall has a stored key.', 'None needed; keys are regenerated per firewall.'],
            'backup.firewall_configs'      => ['Firewall configuration backups', 'Backups', 'high', 'Every firewall has a backup from the last 48 hours.', 'None needed.'],
            'backup.manager_self'          => ['Backup of this installation', 'Backups', 'high', 'System Backup lists an archive from the last 30 days.', 'Delete the archive on System Backup if it was made by mistake.'],
            'backup.restore_evidence'      => ['Restore tested', 'Backups', 'medium', 'The audit log holds a verified restore.', 'None needed.'],
            'agents.versions_current'      => ['Agent versions', 'Agents', 'medium', 'Every firewall runs the current agent.', 'Fleet updates: the previous agent is kept on the firewall for rollback.'],
            'agents.manifest_verification' => ['Agents that verify signed updates', 'Agents', 'high', 'Every OPNsense agent is ' . INSTALLATION_POSTURE_MANIFEST_AGENT . ' or newer.', 'None needed.'],
            'agents.pilot_coverage'        => ['Agent rollout pilot', 'Agents', 'medium', 'Pilot firewalls are assigned, or auto-promote is off.', 'Fleet updates: change the pilot group or auto-promote back.'],
            'ops.emergency_access'         => ['Break-glass access and emergency blocks', 'Operations', 'medium', 'Two or more active administrators; emergency blocks are expected ones.', 'None needed.'],
            'credentials.age'              => ['Credential age', 'Operations', 'low', 'No credential is older than ' . INSTALLATION_POSTURE_CREDENTIAL_DAYS . ' days.', 'Rotated credentials cannot be restored; the previous agent credential is accepted until the agent adopts the new one.'],
            'audit.health'                 => ['Audit log health', 'Operations', 'medium', 'Recent audit rows exist.', 'None needed.'],
            'install.version'              => ['Installed version consistency', 'Installation', 'low', 'VERSION and the application version agree.', 'Redeploy the previous release.'],
            'install.dependencies'         => ['Dependency audit', 'Installation', 'medium', 'composer audit on the installed lockfile reports no advisories.', 'None needed.'],
            'feeds.staleness'              => ['Threat feed freshness', 'Installation', 'low', 'Every enabled feed shows Healthy.', 'Security Center > Threat feeds: disable the feed.'],
        ];
    }

    /** Severities and statuses in display order. */
    function installation_posture_severities(): array
    {
        return ['critical', 'high', 'medium', 'low', 'info'];
    }

    function installation_posture_statuses(): array
    {
        return ['fail' => 'Fail', 'warn' => 'Warning', 'unknown' => 'Unknown', 'pass' => 'Pass', 'not_applicable' => 'Not applicable'];
    }

    /** a***e style: first and last character, the rest hidden. Never returns the name itself (except one character). */
    function installation_posture_mask_name(string $name): string
    {
        $len = mb_strlen($name);
        if ($len <= 1) {
            return $len === 0 ? '' : '*';
        }
        if ($len === 2) {
            return mb_substr($name, 0, 1) . '*';
        }
        return mb_substr($name, 0, 1) . str_repeat('*', min(6, $len - 2)) . mb_substr($name, -1);
    }

    /** The application root shown as <app> in paths. */
    function installation_posture_path(string $path, string $root): string
    {
        return str_starts_with($path, $root) ? '<app>' . substr($path, strlen($root)) : $path;
    }

    /** Build one check result from the catalog entry. */
    function installation_posture_check(string $id, string $status, array $observed, string $reason, array $steps, array $ctx, array $extra = []): array
    {
        $c = installation_posture_catalog()[$id];
        return [
            'id' => $id, 'title' => $c[0], 'group' => $c[1], 'severity' => $extra['severity'] ?? $c[2],
            'scope' => $extra['scope'] ?? ['id' => 'installation', 'label' => 'This installation'],
            'status' => $status, 'observed' => $observed, 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', (int)$ctx['now']),
            'reason' => $reason, 'steps' => array_values($steps), 'verification' => $c[3], 'rollback' => $c[4],
            'recheck' => 'Use "Recheck now" on this page, or run php scripts/installation_posture_refresh.php.',
        ];
    }

    /** One setting value, or null (no row or unreadable). */
    function installation_posture_setting(string $name): ?string
    {
        try {
            $q = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $q->execute([$name]);
            $v = $q->fetchColumn();
            return $v === false ? null : (string)$v;
        } catch (Throwable $e) {
            return null;
        }
    }

    /** @return array<string, ?string> */
    function installation_posture_settings(array $names): array
    {
        $out = array_fill_keys($names, null);
        try {
            $q = db()->prepare('SELECT `name`, `value` FROM settings WHERE `name` IN (' . implode(',', array_fill(0, count($names), '?')) . ')');
            $q->execute($names);
            foreach ($q->fetchAll(PDO::FETCH_KEY_PAIR) as $k => $v) {
                $out[$k] = (string)$v;
            }
        } catch (Throwable $e) {
        }
        return $out;
    }

    function installation_posture_default_ctx(array $ctx = []): array
    {
        return $ctx + [
            'now' => time(), 'sapi' => PHP_SAPI, 'ini' => [], 'cookie' => null, 'root' => dirname(__DIR__, 2),
            'web_user' => 'www-data', 'tls_cert_file' => null, 'keys_dir' => null,
        ];
    }

    /**
     * Run every check. A check that throws is reported as unknown with the error class, never as a pass.
     * @return array{schema:string, generated_at:string, version:string, checks:list<array>}
     */
    function installation_posture_compute(array $ctx = []): array
    {
        $ctx = installation_posture_default_ctx($ctx);
        $fns = [
            'identity.mfa_coverage' => 'installation_posture_check_mfa', 'identity.privileged_accounts' => 'installation_posture_check_admins',
            'identity.excessive_permissions' => 'installation_posture_check_breadth', 'identity.api_tokens' => 'installation_posture_check_api_tokens',
            'identity.retired_customer_accounts' => 'installation_posture_check_customer_accounts', 'identity.sso' => 'installation_posture_check_sso',
            'exposure.raw_shell' => 'installation_posture_check_raw_shell', 'exposure.public_api' => 'installation_posture_check_public_api',
            'exposure.two_person' => 'installation_posture_check_two_person', 'exposure.agent_auth' => 'installation_posture_check_agent_auth',
            'exposure.integrations' => 'installation_posture_check_integrations', 'exposure.login_page' => 'installation_posture_check_login_page',
            'php.runtime_patch' => 'installation_posture_check_php_runtime', 'php.display_errors' => 'installation_posture_check_display_errors',
            'php.expose_php' => 'installation_posture_check_expose_php', 'php.session_cookies' => 'installation_posture_check_session_cookies',
            'tls.manager_certificate' => 'installation_posture_check_tls', 'files.env' => 'installation_posture_check_env_file',
            'files.code_writable' => 'installation_posture_check_code_writable', 'files.keys_dir' => 'installation_posture_check_keys_dir',
            'keys.master_key' => 'installation_posture_check_master_key', 'keys.agent_release_keys' => 'installation_posture_check_release_keys',
            'keys.release_manifest' => 'installation_posture_check_manifest', 'keys.firewall_ssh_keys' => 'installation_posture_check_ssh_keys',
            'backup.firewall_configs' => 'installation_posture_check_fw_backups', 'backup.manager_self' => 'installation_posture_check_self_backup',
            'backup.restore_evidence' => 'installation_posture_check_restore', 'agents.versions_current' => 'installation_posture_check_agent_versions',
            'agents.manifest_verification' => 'installation_posture_check_agent_manifest', 'agents.pilot_coverage' => 'installation_posture_check_pilot',
            'ops.emergency_access' => 'installation_posture_check_emergency', 'credentials.age' => 'installation_posture_check_credential_age',
            'audit.health' => 'installation_posture_check_audit', 'install.version' => 'installation_posture_check_version',
            'install.dependencies' => 'installation_posture_check_dependencies', 'feeds.staleness' => 'installation_posture_check_feeds',
        ];
        $checks = [];
        foreach ($fns as $id => $fn) {
            try {
                $checks[] = $fn($ctx);
            } catch (Throwable $e) {
                $checks[] = installation_posture_check($id, 'unknown', [], 'The check could not run (' . get_class($e) . ').', ['See the PHP error log for details.'], $ctx);
            }
        }
        return ['schema' => INSTALLATION_POSTURE_SCHEMA, 'generated_at' => gmdate('Y-m-d\TH:i:s\Z', (int)$ctx['now']),
                'version' => installation_posture_version((string)$ctx['root']), 'checks' => $checks];
    }

    function installation_posture_version(string $root): string
    {
        $v = trim((string)@file_get_contents($root . '/VERSION'));
        return preg_match('/^\d+\.\d+\.\d+$/', $v) ? $v : 'unknown';
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Cache, exceptions, summary and export
    // -----------------------------------------------------------------------------------------------------------------

    /**
     * The posture, from the cache when it is fresher than the TTL, otherwise computed and cached.
     * @return array{schema:string, generated_at:string, version:string, checks:list<array>, cached:bool}
     */
    function installation_posture_result(bool $refresh = false, array $ctx = []): array
    {
        $ctx = installation_posture_default_ctx($ctx);
        if (!$refresh) {
            $c = json_decode((string)installation_posture_setting('installation_posture_cache'), true);
            if (is_array($c) && ($c['schema'] ?? '') === INSTALLATION_POSTURE_SCHEMA && isset($c['checks'], $c['generated_at'])
                && (int)$ctx['now'] - (int)strtotime((string)$c['generated_at']) < INSTALLATION_POSTURE_TTL
                && count($c['checks']) === count(installation_posture_catalog())) {
                return $c + ['cached' => true];
            }
        }
        $r = installation_posture_compute($ctx);
        try {
            db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
                ->execute(['installation_posture_cache', json_encode($r, JSON_UNESCAPED_SLASHES)]);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not cache the installation posture: ' . $e->getMessage());
        }
        return $r + ['cached' => false];
    }

    /**
     * Every exception, newest first, with its state: active | expired | revoked.
     * @return list<array>
     */
    function installation_posture_exceptions(?int $now = null): array
    {
        $now = $now ?? time();
        $rows = db()->query('SELECT * FROM installation_posture_exceptions ORDER BY id DESC LIMIT 1000')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $r['state'] = $r['revoked_at'] !== null ? 'revoked' : (strtotime((string)$r['expires_at']) <= $now ? 'expired' : 'active');
        }
        unset($r);
        return $rows;
    }

    /**
     * Mark the checks an active exception covers (status warn or fail only; a pass needs none). Expired and revoked
     * exceptions do not suppress; the newest expired one is noted so the page can say it lapsed.
     */
    function installation_posture_apply_exceptions(array $checks, array $exceptions): array
    {
        foreach ($checks as &$c) {
            $c['exception'] = null;
            $c['exception_lapsed'] = null;
            foreach ($exceptions as $e) {
                if ($e['check_id'] !== $c['id'] || $e['scope'] !== $c['scope']['id']) {
                    continue;
                }
                if ($e['state'] === 'active' && $c['exception'] === null && in_array($c['status'], ['warn', 'fail'], true)) {
                    $c['exception'] = $e;
                } elseif ($e['state'] === 'expired' && $c['exception_lapsed'] === null) {
                    $c['exception_lapsed'] = $e;
                }
            }
        }
        unset($c);
        return $checks;
    }

    /** Counts by status (an excepted finding counts as "accepted", not as warn/fail) and by severity of open findings. */
    function installation_posture_summary(array $checks): array
    {
        $s = ['total' => count($checks), 'pass' => 0, 'warn' => 0, 'fail' => 0, 'unknown' => 0, 'not_applicable' => 0, 'accepted' => 0,
              'open_by_severity' => array_fill_keys(installation_posture_severities(), 0)];
        foreach ($checks as $c) {
            if (!empty($c['exception'])) {
                $s['accepted']++;
                continue;
            }
            $s[$c['status']]++;
            if (in_array($c['status'], ['warn', 'fail'], true)) {
                $s['open_by_severity'][$c['severity']]++;
            }
        }
        return $s;
    }

    /**
     * Record an exception. Requires a known check id, the check's scope, a reason (10..500 characters), an owner that
     * is an active staff account, and an expiry 1..365 days ahead.
     * @return array{ok:bool, error:string, id?:int}
     */
    function installation_posture_exception_add(string $checkId, string $scope, string $reason, string $owner, string $expires, string $actor, ?int $now = null): array
    {
        $now = $now ?? time();
        if (!isset(installation_posture_catalog()[$checkId])) {
            return ['ok' => false, 'error' => 'Unknown check.'];
        }
        if (!preg_match('/^[a-z0-9_.-]{1,64}$/', $scope)) {
            return ['ok' => false, 'error' => 'Invalid scope.'];
        }
        $reason = trim($reason);
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 500) {
            return ['ok' => false, 'error' => 'Give a reason of 10 to 500 characters.'];
        }
        $q = db()->prepare("SELECT username FROM users WHERE username = ? AND is_active = 1 AND role IN ('admin', 'technician', 'readonly')");
        $q->execute([$owner]);
        $ownerName = $q->fetchColumn();
        if ($ownerName === false) {
            return ['ok' => false, 'error' => 'Choose an active staff account as the owner.'];
        }
        $t = preg_match('/^\d{4}-\d{2}-\d{2}$/', $expires) ? strtotime($expires . ' 23:59:59') : false;
        if ($t === false || $t <= $now) {
            return ['ok' => false, 'error' => 'Choose an expiry date in the future.'];
        }
        if ($t > $now + INSTALLATION_POSTURE_MAX_EXCEPTION_DAYS * 86400 + 86400) {
            return ['ok' => false, 'error' => 'An exception can last at most ' . INSTALLATION_POSTURE_MAX_EXCEPTION_DAYS . ' days.'];
        }
        db()->prepare('INSERT INTO installation_posture_exceptions (check_id, scope, reason, owner, expires_at, created_by) VALUES (?, ?, ?, ?, ?, ?)')
            ->execute([$checkId, $scope, $reason, (string)$ownerName, date('Y-m-d H:i:s', $t), $actor]);
        $id = (int)db()->lastInsertId();
        audit_log('security.installation_exception_add', ['object_type' => 'installation_posture_exception', 'object_id' => (string)$id,
            'message' => "Installation posture exception for {$checkId} until " . date('Y-m-d', $t),
            'metadata' => ['check_id' => $checkId, 'scope' => $scope, 'expires_at' => date('Y-m-d', $t), 'owner' => (string)$ownerName]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    /** Withdraw an active exception. The row is kept (history) with who withdrew it and why. */
    function installation_posture_exception_revoke(int $id, string $actor, string $why = ''): array
    {
        $q = db()->prepare('UPDATE installation_posture_exceptions SET revoked_at = NOW(), revoked_by = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL');
        $q->execute([$actor, mb_substr(trim($why), 0, 255) ?: null, $id]);
        if ($q->rowCount() !== 1) {
            return ['ok' => false, 'error' => 'No such active exception.'];
        }
        audit_log('security.installation_exception_revoke', ['object_type' => 'installation_posture_exception', 'object_id' => (string)$id,
            'message' => "Installation posture exception #{$id} withdrawn"]);
        return ['ok' => true, 'error' => ''];
    }

    /** What the report cannot tell. Shown on the page and in the export. */
    function installation_posture_limitations(): array
    {
        return [
            'This report is not a compliance certification.',
            'It describes this OPNManager installation only, not the managed firewalls (see the Security Center overview for those).',
            'Checks read local state only and make no network connection: internet reachability of the sign-in page and the dependency audit are reported as unknown.',
            'PHP settings are measured in the web request that computed the result; a result computed from the command line reports them as unknown.',
            'Files the web server user cannot read (root-only certificates, other users\' directories) are reported as unknown.',
            'Results are cached for up to ' . (INSTALLATION_POSTURE_TTL / 60) . ' minutes; exceptions apply immediately.',
        ];
    }

    /**
     * The machine-readable export. Contains no secret, key material, hash, TOTP secret, firewall address or hostname;
     * usernames appear masked (exception owners and creators, dormant administrators).
     */
    function installation_posture_export(array $result, array $exceptions): array
    {
        $checks = installation_posture_apply_exceptions($result['checks'], $exceptions);
        $out = [];
        foreach ($checks as $c) {
            $e = $c['exception'];
            unset($c['exception'], $c['exception_lapsed']);
            $c['accepted_by_exception'] = $e ? ['id' => (int)$e['id'], 'expires_at' => substr((string)$e['expires_at'], 0, 10)] : null;
            $out[] = $c;
        }
        return [
            'schema' => INSTALLATION_POSTURE_SCHEMA,
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'computed_at' => (string)$result['generated_at'],
            'installation_version' => (string)$result['version'],
            'scope' => 'This OPNManager installation (manager host configuration); not the managed firewalls.',
            'statement' => 'This report is not a compliance certification.',
            'summary' => installation_posture_summary($checks),
            'checks' => $out,
            'exceptions' => array_map(fn($e) => ['id' => (int)$e['id'], 'check_id' => $e['check_id'], 'scope' => $e['scope'], 'state' => $e['state'],
                'reason' => $e['reason'], 'owner' => installation_posture_mask_name((string)$e['owner']), 'expires_at' => substr((string)$e['expires_at'], 0, 10),
                'created_by' => installation_posture_mask_name((string)$e['created_by']), 'created_at' => substr((string)$e['created_at'], 0, 10),
                'revoked_at' => $e['revoked_at'] !== null ? substr((string)$e['revoked_at'], 0, 10) : null], $exceptions),
            'limitations' => installation_posture_limitations(),
        ];
    }
}
