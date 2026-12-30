<?php
/**
 * Installation posture checks: accounts and access, administrative exposure, PHP and TLS (Security Center > Installation).
 * Loaded by inc/security/installation_posture.php, which documents the result shape, the rules (read-only, no network,
 * unknown vs not_applicable) and the test seams. Each function takes the context array and returns one check.
 */

if (!function_exists('installation_posture_check_mfa')) {
    // -----------------------------------------------------------------------------------------------------------------
    // Identity and access
    // -----------------------------------------------------------------------------------------------------------------

    /** Active accounts: id, username, role, has_mfa, last_login_days (null = never), unscoped (staff without a scope row). */
    function installation_posture_accounts(): array
    {
        return db()->query("SELECT u.id, u.username, u.role, (u.totp_secret IS NOT NULL AND u.totp_secret <> '') AS has_mfa,
                                   CASE WHEN u.last_login IS NULL THEN NULL ELSE TIMESTAMPDIFF(DAY, u.last_login, NOW()) END AS last_login_days,
                                   TIMESTAMPDIFF(DAY, u.created_at, NOW()) AS age_days,
                                   NOT EXISTS (SELECT 1 FROM user_customer_scopes s WHERE s.user_id = u.id) AS unscoped
                              FROM users u WHERE u.is_active = 1 ORDER BY u.id")->fetchAll(PDO::FETCH_ASSOC);
    }

    function installation_posture_check_mfa(array $ctx): array
    {
        $byRole = [];
        foreach (installation_posture_accounts() as $a) {
            $r = (string)$a['role'];
            $byRole[$r] = $byRole[$r] ?? ['with' => 0, 'without' => 0];
            $byRole[$r][(int)$a['has_mfa'] ? 'with' : 'without']++;
        }
        $req = installation_posture_setting('require_mfa_for_admins');
        $required = $req === null || $req === '1';
        $obs = ['Administrator second factor required' => $required ? 'yes' . ($req === null ? ' (default: no settings row)' : '') : 'no'];
        foreach (['admin' => 'Administrators', 'technician' => 'Technicians', 'readonly' => 'Read-only'] as $r => $l) {
            if (isset($byRole[$r])) {
                $obs[$l] = $byRole[$r]['with'] . ' with two-factor, ' . $byRole[$r]['without'] . ' without';
            }
        }
        $adminsWithout = $byRole['admin']['without'] ?? 0;
        $staffWithout = ($byRole['technician']['without'] ?? 0) + ($byRole['readonly']['without'] ?? 0);
        if (!$required) {
            return installation_posture_check('identity.mfa_coverage', 'fail', $obs, 'Administrators can sign in with a password alone.',
                ['Settings > Security policy: require a second factor for administrators.', 'Ask each administrator to enrol on Profile > Two-factor.'], $ctx);
        }
        if ($adminsWithout > 0) {
            return installation_posture_check('identity.mfa_coverage', 'warn', $obs, "{$adminsWithout} active administrator(s) have not enrolled yet; they are sent to enrol at their next sign-in.",
                ['Ask them to sign in and enrol, or disable accounts that are no longer used.'], $ctx);
        }
        if ($staffWithout > 0) {
            return installation_posture_check('identity.mfa_coverage', 'warn', $obs, "{$staffWithout} technician or read-only account(s) have no second factor; the requirement covers administrators only.",
                ['Ask these users to enrol on Profile > Two-factor.'], $ctx, ['severity' => 'medium']);
        }
        return installation_posture_check('identity.mfa_coverage', 'pass', $obs, 'Every active staff account has a second factor.', [], $ctx);
    }

    function installation_posture_check_admins(array $ctx): array
    {
        $admins = array_values(array_filter(installation_posture_accounts(), fn($a) => $a['role'] === 'admin'));
        $dormant = array_values(array_filter($admins, fn($a) => $a['last_login_days'] === null
            ? (int)$a['age_days'] >= INSTALLATION_POSTURE_DORMANT_DAYS : (int)$a['last_login_days'] >= INSTALLATION_POSTURE_DORMANT_DAYS));
        $recent = array_filter(array_map(fn($a) => $a['last_login_days'], $admins), fn($d) => $d !== null);
        $obs = ['Active administrators' => count($admins),
                'Most recent administrator sign-in' => $recent ? min($recent) . ' day(s) ago' : 'none recorded',
                'Dormant (no sign-in for ' . INSTALLATION_POSTURE_DORMANT_DAYS . ' days)' => count($dormant)
                    . ($dormant ? ': ' . implode(', ', array_map(fn($a) => installation_posture_mask_name((string)$a['username']), $dormant)) : '')];
        if (!$admins) {
            return installation_posture_check('identity.privileged_accounts', 'fail', $obs, 'There is no active administrator.',
                ['Create one with php scripts/create_admin.php.'], $ctx, ['severity' => 'high']);
        }
        if ($dormant) {
            return installation_posture_check('identity.privileged_accounts', 'warn', $obs, count($dormant) . ' administrator account(s) have not signed in for ' . INSTALLATION_POSTURE_DORMANT_DAYS . ' days.',
                ['Disable administrator accounts that are no longer needed (Users), or lower their role.'], $ctx);
        }
        return installation_posture_check('identity.privileged_accounts', 'pass', $obs, 'Every administrator signed in within ' . INSTALLATION_POSTURE_DORMANT_DAYS . ' days.', [], $ctx);
    }

    function installation_posture_check_breadth(array $ctx): array
    {
        $staff = array_values(array_filter(installation_posture_accounts(), fn($a) => in_array($a['role'], OPNMGR_ROLES, true)));
        $admins = count(array_filter($staff, fn($a) => $a['role'] === 'admin'));
        $techs = array_values(array_filter($staff, fn($a) => $a['role'] === 'technician'));
        $unscoped = count(array_filter($techs, fn($a) => (int)$a['unscoped'] === 1));
        $obs = ['Active staff accounts' => count($staff), 'Administrators' => $admins,
                'Technicians' => count($techs), 'Technicians without a customer scope (all customers)' => $unscoped];
        if ($admins > 3 && $admins * 2 > count($staff)) {
            return installation_posture_check('identity.excessive_permissions', 'warn', $obs, "{$admins} of " . count($staff) . ' staff accounts are administrators; most day-to-day work needs only the technician role.',
                ['Lower accounts that do not manage users, settings or secrets to technician (Users).'], $ctx);
        }
        $reason = 'Administrators are a minority of staff.';
        if ($unscoped > 0) {
            $reason .= " {$unscoped} technician(s) can act on every customer; that is the default and is expected unless you run per-customer teams.";
        }
        return installation_posture_check('identity.excessive_permissions', 'pass', $obs, $reason,
            $unscoped > 0 ? ['If technicians should see only some customers, set their scope on Users.'] : [], $ctx);
    }

    function installation_posture_check_api_tokens(array $ctx): array
    {
        $enabled = installation_posture_setting('public_api_enabled') === '1';
        $q = db()->query("SELECT COUNT(*) AS active, SUM(expires_at IS NULL) AS no_expiry,
                                 SUM(COALESCE(last_used_at, created_at) < NOW() - INTERVAL 90 DAY) AS unused,
                                 SUM(created_at < NOW() - INTERVAL " . INSTALLATION_POSTURE_CREDENTIAL_DAYS . " DAY) AS old,
                                 SUM(FIND_IN_SET('write', scopes) > 0) AS writers
                            FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())")->fetch(PDO::FETCH_ASSOC);
        $n = (int)$q['active'];
        $obs = ['Public API' => $enabled ? 'on' : 'off', 'Active tokens' => $n, 'Without expiry' => (int)$q['no_expiry'],
                'Unused for 90 days' => (int)$q['unused'], 'Older than ' . INSTALLATION_POSTURE_CREDENTIAL_DAYS . ' days' => (int)$q['old'], 'With write scope' => (int)$q['writers']];
        if (!$enabled && $n === 0) {
            return installation_posture_check('identity.api_tokens', 'not_applicable', $obs, 'The public API is off and no token is active.', [], $ctx);
        }
        if ((int)$q['no_expiry'] > 0 || (int)$q['unused'] > 0) {
            return installation_posture_check('identity.api_tokens', 'warn', $obs, 'Some active tokens never expire or have not been used for 90 days.',
                ['Revoke unused tokens on Profile > API tokens (administrators: Users).', 'Create replacements with an expiry date.'], $ctx);
        }
        return installation_posture_check('identity.api_tokens', 'pass', $obs, 'Every active token expires and was used recently.'
            . (!$enabled ? ' The API is off, so they are refused until it is turned on.' : ''), [], $ctx);
    }

    function installation_posture_check_customer_accounts(array $ctx): array
    {
        // OPNManager is staff-only; the customer role is retired. Accounts that still carry it must not be able to sign in.
        $q = db()->query("SELECT COUNT(*) AS n, COALESCE(SUM(is_active = 1), 0) AS active FROM users WHERE role = 'customer'")->fetch(PDO::FETCH_ASSOC);
        $obs = ['Accounts with the retired customer role' => (int)$q['n'], 'Of which still active (able to sign in)' => (int)$q['active']];
        if ((int)$q['active'] > 0) {
            return installation_posture_check('identity.retired_customer_accounts', 'fail', $obs, (int)$q['active'] . ' account(s) with the retired customer role are still active.',
                ['Users: disable or delete those accounts. OPNManager is for MSP staff only.'], $ctx);
        }
        return installation_posture_check('identity.retired_customer_accounts', 'pass', $obs, 'No active account carries the retired customer role.', [], $ctx);
    }

    function installation_posture_check_sso(array $ctx): array
    {
        $s = installation_posture_settings(['sso_oidc_enabled', 'sso_ldap_enabled', 'sso_saml_enabled', 'sso_ldap_uri', 'sso_ldap_starttls',
                                            'sso_ldap_allow_plain', 'sso_saml_want_messages_signed', 'sso_oidc_local_login']);
        $on = array_filter(['OpenID Connect' => $s['sso_oidc_enabled'] === '1', 'LDAP' => $s['sso_ldap_enabled'] === '1', 'SAML' => $s['sso_saml_enabled'] === '1']);
        $obs = ['Enabled methods' => $on ? implode(', ', array_keys($on)) : 'none'];
        if (!$on) {
            return installation_posture_check('identity.sso', 'not_applicable', $obs, 'Single sign-on is off; only local accounts sign in.', [], $ctx);
        }
        $issues = [];
        if (isset($on['LDAP'])) {
            $plain = str_starts_with(strtolower((string)$s['sso_ldap_uri']), 'ldap://') && $s['sso_ldap_starttls'] !== '1';
            $obs['LDAP transport'] = $plain ? ($s['sso_ldap_allow_plain'] === '1' ? 'unencrypted (allowed by setting)' : 'unencrypted URI') : 'encrypted (ldaps or StartTLS)';
            if ($plain) {
                $issues[] = 'LDAP passwords travel without encryption.';
            }
        }
        if (isset($on['SAML'])) {
            $obs['SAML messages must be signed'] = $s['sso_saml_want_messages_signed'] === '1' ? 'yes' : 'assertions only';
        }
        if (isset($on['OpenID Connect'])) {
            $obs['Local password sign-in for staff'] = $s['sso_oidc_local_login'] === '0' ? 'administrators only (break-glass)' : 'allowed';
        }
        if ($issues) {
            return installation_posture_check('identity.sso', 'warn', $obs, implode(' ', $issues), ['Settings > Single sign-on: use ldaps:// or StartTLS.'], $ctx);
        }
        return installation_posture_check('identity.sso', 'pass', $obs, 'Enabled methods use encrypted transport.', [], $ctx, ['severity' => 'info']);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Administrative exposure
    // -----------------------------------------------------------------------------------------------------------------

    function installation_posture_check_raw_shell(array $ctx): array
    {
        require_once __DIR__ . '/../agent_commands.php';
        $mode = raw_command_mode();
        $obs = ['Raw shell mode' => ['off' => 'off', 'approved' => 'approved commands only', 'any' => 'any command'][$mode] ?? $mode];
        if ($mode === 'any') {
            return installation_posture_check('exposure.raw_shell', 'fail', $obs, 'Administrators can run any command as root on every firewall from the web interface.',
                ['Settings > Security policy: choose "approved commands only" or "off".'], $ctx);
        }
        if ($mode === 'approved') {
            return installation_posture_check('exposure.raw_shell', 'pass', $obs, 'Only commands from the approved catalogue can run.', [], $ctx, ['severity' => 'medium']);
        }
        return installation_posture_check('exposure.raw_shell', 'pass', $obs, 'The raw shell path is off; structured operations remain.', [], $ctx);
    }

    function installation_posture_check_public_api(array $ctx): array
    {
        $on = installation_posture_setting('public_api_enabled') === '1';
        $obs = ['Public API' => $on ? 'on' : 'off (default)'];
        if ($on) {
            return installation_posture_check('exposure.public_api', 'warn', $obs, 'The token-authenticated REST API (/api/v1/) answers requests. Keep it on only if an integration uses it.',
                ['Turn it off under Settings > Public API when nothing uses it, or record an exception with the reason.'], $ctx);
        }
        return installation_posture_check('exposure.public_api', 'pass', $obs, 'The REST API refuses every request.', [], $ctx);
    }

    function installation_posture_check_two_person(array $ctx): array
    {
        $v = installation_posture_setting('policy_two_person');
        $mode = in_array($v, ['off', 'high_impact', 'all'], true) ? $v : 'off';
        $obs = ['Two-person approval' => ['off' => 'off', 'high_impact' => 'high-impact changes', 'all' => 'every change'][$mode]];
        if ($mode === 'off') {
            return installation_posture_check('exposure.two_person', 'warn', $obs, 'One person can plan and approve a firewall policy change on their own.',
                ['Settings > Change approval: require a second person for high-impact changes (needs two administrators).'], $ctx);
        }
        return installation_posture_check('exposure.two_person', 'pass', $obs, 'Changes in scope need a second person to approve.', [], $ctx);
    }

    function installation_posture_check_agent_auth(array $ctx): array
    {
        require_once __DIR__ . '/../agent_auth_policy.php';
        $p = agent_auth_policy(true);
        $legacy = (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE hardware_id IS NOT NULL AND hardware_id <> '' AND agent_signing_supported = 0")->fetchColumn();
        $exempt = (int)db()->query('SELECT COUNT(*) FROM firewalls WHERE agent_auth_legacy_until > NOW()')->fetchColumn();
        $obs = ['Effective mode' => (string)$p['mode'], 'Stored setting' => $p['stored'] ?? 'none (secure default)',
                'Firewalls without signed requests' => $legacy, 'Temporary legacy exemptions' => $exempt];
        if ($p['mode'] === 'compatibility') {
            return installation_posture_check('exposure.agent_auth', 'fail', $obs, 'Agents may authenticate with a hardware id alone.',
                ['Agent authentication: upgrade the listed agents, then choose require_signed.'], $ctx);
        }
        if ($p['mode'] === 'prefer_signed') {
            return installation_posture_check('exposure.agent_auth', 'warn', $obs, 'Unsigned agent requests are still accepted.',
                ['Agent authentication: choose require_signed once every agent signs.'], $ctx);
        }
        if ($exempt > 0) {
            return installation_posture_check('exposure.agent_auth', 'warn', $obs, "require_signed is enforced, but {$exempt} firewall(s) hold a temporary legacy exemption.",
                ['Upgrade those agents and clear the exemptions on Agent authentication.'], $ctx, ['severity' => 'medium']);
        }
        return installation_posture_check('exposure.agent_auth', 'pass', $obs, 'Every agent request must be signed.', [], $ctx);
    }

    function installation_posture_check_integrations(array $ctx): array
    {
        $s = installation_posture_settings(['connect_enabled', 'connect_kill_switch', 'report_ai_enabled']);
        $dest = [];
        try {
            foreach (db()->query('SELECT type, COUNT(*) AS n FROM integration_destinations WHERE enabled = 1 GROUP BY type ORDER BY type')->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $dest[] = $r['type'] . ' x' . (int)$r['n'];
            }
        } catch (Throwable $e) {
            $dest = ['unreadable'];
        }
        $connect = $s['connect_enabled'] === '1';
        $obs = ['Agit8or Connect' => $connect ? ($s['connect_kill_switch'] === '1' ? 'on, kill switch engaged' : 'on') : 'off',
                'Enabled integration destinations' => $dest ? implode(', ', $dest) : 'none',
                'AI report summaries' => $s['report_ai_enabled'] === '1' ? 'on' : 'off'];
        if (!$connect && !$dest && $s['report_ai_enabled'] !== '1') {
            return installation_posture_check('exposure.integrations', 'not_applicable', $obs, 'No outbound integration is enabled.', [], $ctx);
        }
        return installation_posture_check('exposure.integrations', 'pass', $obs, 'Each enabled integration sends data to another system; review that the list is what you intend.',
            ['Integrations / Connected applications: disable anything not in use.'], $ctx);
    }

    function installation_posture_check_login_page(array $ctx): array
    {
        return installation_posture_check('exposure.login_page', 'unknown', ['Measured' => 'no'],
            'Whether the sign-in page is reachable from the internet can only be tested from outside; this installation makes no outbound probe.',
            ['Restrict the manager to your staff networks or a VPN at the firewall or reverse proxy, then test from outside.'], $ctx);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // PHP hardening
    // -----------------------------------------------------------------------------------------------------------------

    function installation_posture_check_php_runtime(array $ctx): array
    {
        $raw = installation_posture_setting('php_security_result');
        $r = $raw !== null ? json_decode($raw, true) : null;
        if (!is_array($r) || !isset($r['status'])) {
            return installation_posture_check('php.runtime_patch', 'unknown', ['Stored verdict' => 'none'], 'The PHP security checker has not stored a result yet.',
                ['Run php scripts/php_security_check.php (it reads package data only), or open System Updates.'], $ctx);
        }
        $age = isset($r['checked_at']) ? (int)(((int)$ctx['now'] - (int)$r['checked_at']) / 86400) : null;
        $label = ['green' => 'verified and patched', 'yellow' => 'attention needed', 'red' => 'vulnerable or unsupported', 'gray' => 'unable to verify'][$r['status']] ?? 'unknown';
        $obs = ['Stored verdict' => $label, 'Checked' => $age === null ? 'unknown' : $age . ' day(s) ago', 'Branch' => (string)($r['branch'] ?? 'unknown')];
        if ($age === null || $age > 7) {
            return installation_posture_check('php.runtime_patch', 'unknown', $obs, 'The stored verdict is more than 7 days old.',
                ['Run php scripts/php_security_check.php or open System Updates to refresh it.'], $ctx);
        }
        $map = ['green' => 'pass', 'yellow' => 'warn', 'red' => 'fail'];
        $status = $map[$r['status']] ?? 'unknown';
        return installation_posture_check('php.runtime_patch', $status, $obs, mb_substr((string)($r['summary'] ?? $label), 0, 300),
            $status === 'pass' ? [] : ['Follow the remediation on System Updates > PHP security.'], $ctx, ['severity' => $status === 'fail' ? 'critical' : 'high']);
    }

    function installation_posture_ini(array $ctx, string $name): ?string
    {
        if (array_key_exists($name, $ctx['ini'])) {
            return $ctx['ini'][$name] === null ? null : (string)$ctx['ini'][$name];
        }
        $v = ini_get($name);
        return $v === false ? null : (string)$v;
    }

    function installation_posture_ini_on(?string $v): bool
    {
        return in_array(strtolower(trim((string)$v)), ['1', 'on', 'yes', 'true', 'stdout', 'stderr'], true);
    }

    function installation_posture_web_only(string $id, array $ctx): ?array
    {
        if ($ctx['sapi'] === 'cli') {
            return installation_posture_check($id, 'unknown', ['Measured in' => 'command line'],
                'PHP settings of the web server (PHP-FPM) can only be read in a web request; this result was computed from the command line.',
                ['Use "Recheck now" on this page.'], $ctx);
        }
        return null;
    }

    function installation_posture_check_display_errors(array $ctx): array
    {
        if ($r = installation_posture_web_only('php.display_errors', $ctx)) {
            return $r;
        }
        $v = installation_posture_ini($ctx, 'display_errors');
        $obs = ['display_errors' => installation_posture_ini_on($v) ? 'On' : 'Off', 'Server API' => (string)$ctx['sapi']];
        if (installation_posture_ini_on($v)) {
            return installation_posture_check('php.display_errors', 'fail', $obs, 'PHP errors, with paths and sometimes query text, are shown to visitors.',
                ['Set display_errors = Off in the PHP-FPM pool (php_admin_flag[display_errors] = off) and reload PHP-FPM.'], $ctx);
        }
        return installation_posture_check('php.display_errors', 'pass', $obs, 'Errors are logged, not shown.', [], $ctx);
    }

    function installation_posture_check_expose_php(array $ctx): array
    {
        if ($r = installation_posture_web_only('php.expose_php', $ctx)) {
            return $r;
        }
        $v = installation_posture_ini($ctx, 'expose_php');
        $obs = ['expose_php' => installation_posture_ini_on($v) ? 'On' : 'Off'];
        if (installation_posture_ini_on($v)) {
            return installation_posture_check('php.expose_php', 'warn', $obs, 'Responses carry an X-Powered-By header naming the PHP version.',
                ['Set expose_php = Off in php.ini for PHP-FPM and reload it.'], $ctx);
        }
        return installation_posture_check('php.expose_php', 'pass', $obs, 'The PHP version is not advertised.', [], $ctx);
    }

    function installation_posture_check_session_cookies(array $ctx): array
    {
        if ($r = installation_posture_web_only('php.session_cookies', $ctx)) {
            return $r;
        }
        $c = is_array($ctx['cookie']) ? $ctx['cookie'] : session_get_cookie_params();
        $strict = installation_posture_ini_on(installation_posture_ini($ctx, 'session.use_strict_mode'));
        $flags = ['Secure' => !empty($c['secure']), 'HttpOnly' => !empty($c['httponly']),
                  'SameSite Lax or Strict' => in_array(strtolower((string)($c['samesite'] ?? '')), ['lax', 'strict'], true), 'Strict mode' => $strict];
        $obs = array_map(fn($b) => $b ? 'set' : 'not set', $flags);
        $missing = array_keys(array_filter($flags, fn($b) => !$b));
        if ($missing) {
            return installation_posture_check('php.session_cookies', 'fail', $obs, 'The session cookie is missing: ' . implode(', ', $missing) . '.',
                ['Serve the manager over HTTPS only and set session.cookie_secure, session.cookie_httponly, session.cookie_samesite = Lax and session.use_strict_mode = 1.'], $ctx);
        }
        return installation_posture_check('php.session_cookies', 'pass', $obs, 'The session cookie is HTTPS-only, hidden from scripts and not sent cross-site.', [], $ctx);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // TLS
    // -----------------------------------------------------------------------------------------------------------------

    function installation_posture_check_tls(array $ctx): array
    {
        $host = function_exists('opnmgr_server_host') ? opnmgr_server_host() : '';
        $file = $ctx['tls_cert_file'] ?: (getenv('OPNMGR_TLS_CERT_FILE') ?: ($host !== '' ? "/etc/letsencrypt/live/{$host}/cert.pem" : ''));
        $obs = ['Manager host configured' => $host !== '' ? 'yes' : 'no', 'Certificate file' => $file !== '' ? installation_posture_path($file, (string)$ctx['root']) : 'none known'];
        if ($file === '' || !is_readable($file) || !function_exists('openssl_x509_parse')) {
            return installation_posture_check('tls.manager_certificate', 'unknown', $obs,
                $file === '' ? 'No manager host or certificate file is configured.' : 'The certificate file is not readable by this process (certificates are often root-only) or OpenSSL is unavailable; no network probe is made.',
                ['Check the expiry on the server: openssl x509 -enddate -noout -in <certificate>, or set OPNMGR_TLS_CERT_FILE to a readable copy of the public certificate.'], $ctx);
        }
        $x = @openssl_x509_parse((string)file_get_contents($file, false, null, 0, 65536));
        if (!is_array($x) || !isset($x['validTo_time_t'])) {
            return installation_posture_check('tls.manager_certificate', 'unknown', $obs, 'The file is not a readable X.509 certificate.', ['Point OPNMGR_TLS_CERT_FILE at the PEM certificate.'], $ctx);
        }
        $days = (int)floor(((int)$x['validTo_time_t'] - (int)$ctx['now']) / 86400);
        $names = [];
        foreach (explode(',', (string)($x['extensions']['subjectAltName'] ?? '')) as $n) {
            $n = trim($n);
            if (str_starts_with($n, 'DNS:')) {
                $names[] = strtolower(substr($n, 4));
            }
        }
        $matches = $host === '' ? null : (in_array(strtolower($host), $names, true)
            || (bool)array_filter($names, fn($n) => str_starts_with($n, '*.') && str_ends_with(strtolower($host), substr($n, 1)) && substr_count($host, '.') === substr_count($n, '.')));
        $obs['Expires'] = gmdate('Y-m-d', (int)$x['validTo_time_t']) . " ({$days} days)";
        $obs['Names the manager host'] = $matches === null ? 'unknown' : ($matches ? 'yes' : 'no');
        if ($days < 0) {
            return installation_posture_check('tls.manager_certificate', 'fail', $obs, 'The certificate has expired; agents and browsers refuse the manager.', ['Renew it (ACME page or certbot) and reload nginx.'], $ctx, ['severity' => 'critical']);
        }
        if ($days < 14 || $matches === false) {
            $why = array_filter([$days < 14 ? 'The certificate expires within 14 days.' : '', $matches === false ? 'The certificate does not name the manager host.' : '']);
            return installation_posture_check('tls.manager_certificate', 'fail', $obs, implode(' ', $why),
                ['Renew or replace the certificate and reload nginx.'], $ctx);
        }
        if ($days < 30) {
            return installation_posture_check('tls.manager_certificate', 'warn', $obs, 'The certificate expires within 30 days; automatic renewal normally runs before then.', ['Confirm certbot renewal is scheduled.'], $ctx);
        }
        return installation_posture_check('tls.manager_certificate', 'pass', $obs, 'The certificate is valid for more than 30 days.', [], $ctx);
    }

}
