<?php
/**
 * Accounts for directory and SAML sign-in (roadmap security.sso_saml_ldap, docs/SSO.md).
 *
 * Shared by inc/sso_ldap.php and inc/sso_saml.php; the same rules as OpenID Connect (inc/sso_oidc.php):
 *   linked identity (sso_identities: method + provider + subject) -> that account
 *   else e-mail address stated by the directory / IdP (link_by_email) -> the one account with that address, linked now
 *   else auto-provision (off by default) -> a new account, role from the group mapping (SSO_OIDC_ROLE_RANK)
 * A deactivated account is never linked and never signed in; an account already linked to another identity of the same
 * method is not re-linked. Then the session: a local second factor is still due unless the method's IdP mode says
 * otherwise (SAML only), exactly the pending state login() sets.
 *
 * Break-glass (sso_local_login_permitted): administrators always keep local password sign-in; for everyone else it is
 * refused only when an enabled method has its "local sign-in for everyone" turned off.
 *
 */

require_once __DIR__ . '/sso_oidc.php';

const SSO_METHODS = ['ldap', 'saml'];

if (!function_exists('sso_link_key')) {
    function sso_link_key(string $method, string $provider, string $subject): string
    {
        return hash('sha256', $method . "\n" . $provider . "\n" . $subject);
    }

    /**
     * The most privileged role any of the groups maps to, or null. Groups and mapping keys are compared without case
     * (directory DNs and group names are case-insensitive in practice).
     *
     * @param list<string> $groups
     * @param array<string, string> $map
     */
    function sso_map_groups(array $groups, array $map): ?string
    {
        $lower = [];
        foreach ($map as $g => $r) {
            $lower[strtolower((string)$g)] = $r;
        }
        $best = null;
        foreach ($groups as $g) {
            $r = $lower[strtolower($g)] ?? null;
            if ($r !== null && ($best === null || SSO_OIDC_ROLE_RANK[$r] > SSO_OIDC_ROLE_RANK[$best])) {
                $best = $r;
            }
        }
        return $best;
    }

    function sso_method_label(string $method): string
    {
        return ['ldap' => 'directory (LDAP)', 'saml' => 'SAML', 'oidc' => 'single sign-on'][$method] ?? $method;
    }

    function sso_audit_failure(string $method, string $code, string $why, ?int $userId = null, ?string $username = null): void
    {
        error_log('SECURITY: ' . $method . ' sign-in refused (' . $code . '): ' . $why . ' - IP ' . ($_SERVER['REMOTE_ADDR'] ?? ''));
        if (function_exists('audit_log')) {
            audit_log('auth.' . $method . '.login', ['success' => false, 'actor_type' => 'anonymous', 'user_id' => $userId,
                'username' => $username, 'object_type' => $userId !== null ? 'user' : null,
                'object_id' => $userId !== null ? (string)$userId : null,
                'message' => 'Sign-in with ' . sso_method_label($method) . ' refused: ' . $why, 'metadata' => ['reason' => $code]]);
        }
    }

    /** The staff roles as a quoted SQL list (constants only, never input). */
    function sso_staff_roles_sql(): string
    {
        return implode(',', array_map(fn(string $r): string => "'" . $r . "'", OPNMGR_ROLES));
    }

    /**
     * The account an executed link lookup found, unless the identity touches a retired account: [user|null, refused].
     * Refused (audited) when the linked account's role is not a staff role, or when nothing is linked and the identity's
     * verified e-mail address belongs to a retired account, which must never be linked to or provisioned as staff.
     *
     * @return array{0: ?array<string, mixed>, 1: bool}
     */
    function sso_linked_staff_account(PDOStatement $lookup, string $email, bool $emailOk, string $method): array
    {
        $user = $lookup->fetch(PDO::FETCH_ASSOC);
        if (is_array($user) && !opnmgr_is_staff_role($user['role'] ?? null)) {
            opnmgr_audit_retired_identity((int)$user['id'], (string)$user['username'], $method, (string)$user['role']);
            return [null, true];
        }
        if (is_array($user)) {
            return [$user, false];
        }
        return [null, $emailOk && sso_email_has_retired_account($email)];
    }

    /**
     * Whether a (lower-case) e-mail address belongs to a retired ('customer') or unknown-role account. A database error
     * answers true, so the caller refuses (fail closed).
     */
    function sso_email_has_retired_account(string $email): bool
    {
        try {
            $s = db()->prepare('SELECT id, username, role FROM users WHERE LOWER(email) = ? AND role NOT IN (' . sso_staff_roles_sql() . ')');
            $s->execute([$email]);
            $row = $s->fetch(PDO::FETCH_ASSOC);
            if ($row) {
                opnmgr_audit_retired_identity((int)$row['id'], (string)$row['username'], 'single sign-on e-mail match', (string)$row['role']);
                return true;
            }
            return false;
        } catch (Throwable $e) {
            error_log('OPNMGR: could not check an e-mail address against retired accounts: ' . $e->getMessage());
            return true;
        }
    }

    /**
     * Which account this identity signs in as, linking or creating it when the configuration allows.
     *
     * @param array{method: string, provider: string, subject: string, email: ?string, groups: list<string>,
     *              username: ?string, given_name: ?string, family_name: ?string} $id
     * @param array<string, mixed> $cfg link_by_email, auto_provision, role_map, default_role, role_sync
     * @return array{user: ?array<string, mixed>, code: string, error: string, via: string, user_id: ?int}
     */
    function sso_resolve_identity(array $id, array $cfg): array
    {
        $no = fn(string $code, string $why, ?int $uid = null): array => ['user' => null, 'code' => $code, 'error' => $why, 'via' => '', 'user_id' => $uid];
        if ($id['subject'] === '' || strlen($id['subject']) > 512 || $id['provider'] === '') {
            return $no('token', 'the identity has no usable subject');
        }
        $key = sso_link_key($id['method'], $id['provider'], $id['subject']);
        $email = $id['email'] !== null ? strtolower(trim($id['email'])) : '';
        $emailOk = $email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;

        // Staff accounts only (3.150.0): an identity linked to a retired ('customer') or unknown-role account is refused
        // outright, never signed in, never re-linked or provisioned as someone else and never changed by role sync.
        $s = db()->prepare('SELECT u.* FROM sso_identities i JOIN users u ON u.id = i.user_id WHERE i.link_key = ?');
        $s->execute([$key]);
        [$user, $retired] = sso_linked_staff_account($s, $email, $emailOk, $id['method']);
        if ($retired) {
            return $no('no_account', 'no account is linked to this identity');
        }
        $via = 'linked';

        if ($user === null && !empty($cfg['link_by_email']) && $emailOk) {
            $s = db()->prepare('SELECT * FROM users WHERE LOWER(email) = ? AND role IN (' . sso_staff_roles_sql() . ')');
            $s->execute([$email]);
            $rows = $s->fetchAll(PDO::FETCH_ASSOC);
            if (count($rows) > 1) {
                return $no('ambiguous', 'more than one account has the e-mail address');
            }
            if (count($rows) === 1) {
                $user = $rows[0];
                if ((int)$user['is_active'] === 0) {
                    return $no('inactive', 'the account with this e-mail address is deactivated; not linked', (int)$user['id']);
                }
                if (!sso_identity_link($id, $key, (int)$user['id'], 'e-mail address')) {
                    return $no('linked', 'the account is already linked to another identity of this kind', (int)$user['id']);
                }
                $via = 'email';
            }
        }

        if ($user === null && !empty($cfg['auto_provision'])) {
            $role = sso_map_groups($id['groups'], $cfg['role_map']) ?? ($cfg['default_role'] !== '' ? $cfg['default_role'] : null);
            if (!opnmgr_is_staff_role($role)) {
                return $no('no_account', 'auto-provisioning found no role for this identity');
            }
            $user = sso_identity_provision($id, $key, $role, $emailOk ? $email : null);
            $via = 'provisioned';
        }

        if ($user === null) {
            return $no('no_account', 'no account is linked to this identity');
        }
        if ((int)$user['is_active'] === 0) {
            return $no('inactive', 'the account is deactivated', (int)$user['id']);
        }
        if (!empty($cfg['role_sync']) && $via !== 'provisioned') {
            $mapped = sso_map_groups($id['groups'], $cfg['role_map']);
            if (opnmgr_is_staff_role($mapped) && $mapped !== $user['role']) {
                db()->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$mapped, $user['id']]);
                audit_log('auth.' . $id['method'] . '.role_sync', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                    'user_id' => (int)$user['id'], 'username' => (string)$user['username'],
                    'message' => "Role changed from {$user['role']} to {$mapped} by the " . sso_method_label($id['method']) . ' group mapping']);
                $user['role'] = $mapped;
            }
        }
        db()->prepare('UPDATE sso_identities SET last_login_at = NOW() WHERE link_key = ?')->execute([$key]);
        return ['user' => $user, 'code' => '', 'error' => '', 'via' => $via, 'user_id' => (int)$user['id']];
    }

    /**
     * Record the link of an existing, active account. False when the account already has another identity of this
     * method, or the identity is linked elsewhere (both unique keys), or the account was deactivated meanwhile.
     *
     * @param array<string, mixed> $id
     */
    function sso_identity_link(array $id, string $key, int $userId, string $how): bool
    {
        try {
            $ins = db()->prepare('INSERT INTO sso_identities (user_id, method, provider, subject, link_key)
                                  SELECT id, ?, ?, ?, ? FROM users WHERE id = ? AND is_active = 1');
            $ins->execute([$id['method'], $id['provider'], $id['subject'], $key, $userId]);
            if ($ins->rowCount() !== 1) {
                return false;
            }
        } catch (PDOException $e) {
            if ((int)($e->errorInfo[1] ?? 0) === 1062) {
                return false;
            }
            throw $e;
        }
        audit_log('auth.' . $id['method'] . '.link', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$userId,
            'user_id' => $userId, 'message' => 'Linked to a ' . sso_method_label($id['method']) . ' identity by ' . $how,
            'metadata' => ['provider' => $id['provider']]]);
        return true;
    }

    /**
     * A new account for an identity, with a random password nobody knows (it signs in through the directory or IdP
     * only, unless an administrator sets a password).
     *
     * @param array<string, mixed> $id
     * @return array<string, mixed>
     */
    function sso_identity_provision(array $id, string $key, string $role, ?string $email): array
    {
        $base = is_string($id['username'] ?? null) && $id['username'] !== '' ? $id['username'] : ($email ?? 'sso-user');
        $base = substr(preg_replace('/[^A-Za-z0-9._@-]/', '', $base) ?: 'sso-user', 0, 56);
        $name = $base;
        for ($i = 2; $i < 1000; $i++) {
            $s = db()->prepare('SELECT 1 FROM users WHERE username = ?');
            $s->execute([$name]);
            if (!$s->fetchColumn()) {
                break;
            }
            $name = $base . '-' . $i;
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->prepare('INSERT INTO users (username, password, email, role, is_active, first_name, last_name) VALUES (?, ?, ?, ?, 1, ?, ?)')
                ->execute([$name, password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT), $email, $role,
                    $id['given_name'] !== null ? mb_substr($id['given_name'], 0, 100) : null,
                    $id['family_name'] !== null ? mb_substr($id['family_name'], 0, 100) : null]);
            $uid = (int)$pdo->lastInsertId();
            $pdo->prepare('INSERT INTO sso_identities (user_id, method, provider, subject, link_key) VALUES (?, ?, ?, ?, ?)')
                ->execute([$uid, $id['method'], $id['provider'], $id['subject'], $key]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        audit_log('auth.' . $id['method'] . '.provision', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$uid,
            'user_id' => $uid, 'username' => $name,
            'message' => 'Account created by ' . sso_method_label($id['method']) . " auto-provisioning with role {$role}",
            'metadata' => ['provider' => $id['provider']]]);
        $s = db()->prepare('SELECT * FROM users WHERE id = ?');
        $s->execute([$uid]);
        return $s->fetch(PDO::FETCH_ASSOC);
    }

    /**
     * Sign the resolved account in: the pending second-factor state when local TOTP is due (returns '2fa'), otherwise
     * a full session (returns 'session'). Either way after a new session id.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $meta audit metadata
     */
    function sso_complete_login(array $user, string $method, bool $idpMfa, array $meta): string
    {
        if (!$idpMfa && !empty($user['totp_secret'])) {
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            $_SESSION['pending_2fa_user_id'] = $user['id'];
            $_SESSION['pending_2fa_started'] = time();
            $_SESSION['pending_2fa_tries'] = 0;
            $_SESSION['pending_2fa_ip'] = (string)($_SERVER['REMOTE_ADDR'] ?? '');
            $_SESSION['pending_2fa_via'] = $method;
            audit_log('auth.' . $method . '.login', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                'user_id' => (int)$user['id'], 'username' => (string)$user['username'],
                'message' => 'Sign-in with ' . sso_method_label($method) . ' accepted; awaiting the local second factor', 'metadata' => $meta]);
            return '2fa';
        }
        sso_start_session($user, $method, $idpMfa);
        audit_log('auth.' . $method . '.login', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
            'message' => 'Signed in with ' . sso_method_label($method) . ($idpMfa ? ' (multi-factor at the identity provider)' : ''),
            'metadata' => $meta + ['idp_mfa' => $idpMfa]]);
        return 'session';
    }

    /**
     * Make this session the account's, exactly as a password sign-in does, after a new session id (fixation).
     *
     * @param array<string, mixed> $user
     */
    function sso_start_session(array $user, string $method, bool $idpMfa): void
    {
        // Staff only (3.150.0): never a session for a retired or unknown role, whatever resolved it.
        if (!opnmgr_is_staff_role($user['role'] ?? null)) {
            opnmgr_audit_retired_identity((int)$user['id'], (string)($user['username'] ?? ''), $method, (string)($user['role'] ?? ''));
            throw new RuntimeException('refused: not a staff account');
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'],
              $_SESSION['pending_2fa_tries'], $_SESSION['pending_2fa_via']);
        $now = time();
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role'] = $user['role'];
        $_SESSION['session_version'] = (int)($user['session_version'] ?? 0);
        $_SESSION['login_time'] = $now;
        $_SESSION['created_at'] = $now;
        $_SESSION['last_activity'] = $now;
        $_SESSION['last_regenerated'] = $now;
        $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'] ?? '';
        $_SESSION['user_agent'] = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
        $_SESSION['auth_method'] = $method;
        if ($idpMfa) {
            $_SESSION['mfa_via_idp'] = true;
        } else {
            unset($_SESSION['mfa_via_idp']);
        }
        try {
            db()->prepare('UPDATE users SET last_login = NOW() WHERE id = ?')->execute([$user['id']]);
        } catch (Throwable $e) {
            // non-fatal
        }
        if (function_exists('auth_sync_session')) {
            auth_sync_session(true);
        }
    }

    /**
     * Whether this account may sign in with its local password: always for administrators (break-glass); for everyone
     * else unless an enabled sign-in method (OpenID Connect, LDAP, SAML) has local sign-in for everyone turned off.
     *
     * @param array<string, mixed> $user
     */
    function sso_local_login_permitted(array $user): bool
    {
        // Administrators keep local sign-in as the break-glass path. (A non-staff account never gets this far: login()
        // refuses it first.)
        if (($user['role'] ?? '') === 'admin') {
            return true;
        }
        if (!sso_oidc_local_login_permitted($user)) {
            return false;
        }
        foreach (SSO_METHODS as $m) {
            $rows = sso_settings_rows($m);
            if (($rows["sso_{$m}_enabled"] ?? '0') === '1' && ($rows["sso_{$m}_local_login"] ?? '1') === '0') {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether the identity provider's multi-factor sign-in recorded in this session still counts: only while the
     * method that signed it in is enabled and still configured to accept it.
     */
    function sso_session_idp_mfa_accepted(): bool
    {
        if (empty($_SESSION['mfa_via_idp'])) {
            return false;
        }
        if (($_SESSION['auth_method'] ?? '') === 'saml') {
            $rows = sso_settings_rows('saml');
            return ($rows['sso_saml_enabled'] ?? '0') === '1' && ($rows['sso_saml_mfa_mode'] ?? '') === 'idp_authn_context';
        }
        $sso = sso_oidc_config();
        return $sso['enabled'] && $sso['mfa_mode'] === 'idp_amr';
    }

    /** @return array<string, string> the stored sso_<method>_* settings (no row = default) */
    function sso_settings_rows(string $method): array
    {
        try {
            $s = db()->prepare('SELECT `name`, `value` FROM settings WHERE `name` LIKE ?');
            $s->execute(['sso\\_' . $method . '\\_%']);
            return $s->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read the ' . $method . ' sign-in settings: ' . $e->getMessage());
            return [];
        }
    }

    /** Remove one account's link of one method (sso_settings.php). */
    function sso_identity_unlink(int $userId, string $method): bool
    {
        $d = db()->prepare('DELETE FROM sso_identities WHERE user_id = ? AND method = ?');
        $d->execute([$userId, $method]);
        if ($d->rowCount() === 1) {
            audit_log('auth.' . $method . '.unlink', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$userId,
                'message' => 'Link to a ' . sso_method_label($method) . ' identity removed']);
            return true;
        }
        return false;
    }

    /**
     * "group = role" lines for the settings pages; the parse is the one OpenID Connect uses.
     *
     * @return list<string> lines that do not parse
     */
    function sso_role_map_bad_lines(string $raw): array
    {
        $bad = [];
        foreach (explode("\n", str_replace("\r\n", "\n", $raw)) as $line) {
            $t = trim($line);
            if ($t !== '' && $t[0] !== '#' && sso_oidc_parse_role_map($t) === []) {
                $bad[] = $t;
            }
        }
        return $bad;
    }
}
