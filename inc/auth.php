<?php
/**
 * OPNManager Authentication Functions
 *
 * When loaded via bootstrap.php the session is already started, db() is
 * available, and config constants are defined.  When loaded standalone
 * (legacy path) this file bootstraps the minimum it needs so that existing
 * pages continue to work without changes.
 *
 * @since 1.0.0
 */

// ── Legacy / standalone mode ───────────────────────────────────────────────
// If bootstrap has NOT been loaded, set up session + DB ourselves so that
// pages still doing `require_once 'inc/auth.php'` keep working.
if (!defined('OPNMGR_BOOTSTRAPPED')) {
    // Session security
    if (session_status() === PHP_SESSION_NONE) {
        ini_set('session.cookie_httponly', 1);
        ini_set('session.cookie_secure', 1);
        ini_set('session.use_strict_mode', 1);
        ini_set('session.cookie_samesite', 'Lax');
        session_start();
    }

    // Regenerate session ID once per session
    if (!isset($_SESSION['initiated'])) {
        session_regenerate_id(true);
        $_SESSION['initiated'] = true;
    }

    // Load config if constants are not yet defined
    if (!defined('DB_HOST')) {
        require_once __DIR__ . '/../config.php';
    }

    // Provide db() if not already defined (e.g. bootstrap not loaded)
    if (!function_exists('db')) {
        function db(): PDO {
            static $pdo = null;
            if ($pdo === null) {
                $dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', DB_HOST, DB_NAME);
                $pdo = new PDO($dsn, DB_USER, DB_PASS, [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                ]);
            }
            return $pdo;
        }
    }
}

// ── Auth helpers ────────────────────────────────────────────────────────────

// Staff only (3.150.0): the staff roles, the retired roles and the refusal audit.
require_once __DIR__ . '/staff_roles.php';

/**
 * Session timeout settings, administrator-configurable.
 *
 * Falls back to the compiled defaults when the settings table is unavailable,
 * so a database hiccup cannot accidentally grant unlimited sessions.
 *
 * @return array{idle:int, absolute:int}
 */
function sessionTimeouts(): array {
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }

    $idle     = defined('SESSION_TIMEOUT') ? SESSION_TIMEOUT : 3600;
    $absolute = 43200; // 12 hours

    try {
        $stmt = db()->query(
            "SELECT `name`,`value` FROM settings
              WHERE `name` IN ('session_idle_timeout','session_absolute_timeout')"
        );
        $rows = $stmt->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];

        if (!empty($rows['session_idle_timeout']) && (int)$rows['session_idle_timeout'] >= 60) {
            $idle = (int)$rows['session_idle_timeout'];
        }
        if (!empty($rows['session_absolute_timeout']) && (int)$rows['session_absolute_timeout'] >= 300) {
            $absolute = (int)$rows['session_absolute_timeout'];
        }
    } catch (Throwable $e) {
        // keep the defaults
    }

    $cache = ['idle' => $idle, 'absolute' => $absolute];
    return $cache;
}

/**
 * Tear down the current session completely.
 */
function destroySession(): void {
    $_SESSION = [];
    if (ini_get('session.use_cookies') && isset($_COOKIE[session_name()])) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires'  => time() - 42000,
            'path'     => $params['path'],
            'domain'   => $params['domain'],
            'secure'   => $params['secure'],
            'httponly' => $params['httponly'],
            'samesite' => $params['samesite'] ?? 'Lax',
        ]);
    }
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
}

function isLoggedIn() {
    if (!isset($_SESSION['user_id'])) {
        return false;
    }

    $timeouts = sessionTimeouts();
    $now      = time();

    // Idle timeout
    if (isset($_SESSION['last_activity']) && ($now - $_SESSION['last_activity']) > $timeouts['idle']) {
        destroySession();
        return false;
    }

    // Absolute timeout: a session cannot be kept alive indefinitely by activity.
    $started = $_SESSION['login_time'] ?? $_SESSION['created_at'] ?? $now;
    if (($now - $started) > $timeouts['absolute']) {
        destroySession();
        return false;
    }

    // Bind the session to the user agent it was issued to. The values were
    // already being recorded at login but never checked, so a stolen cookie was
    // usable from anywhere. Deliberately not binding to IP: mobile and
    // multi-WAN clients legitimately change address mid-session.
    if (isset($_SESSION['user_agent'])
        && !hash_equals($_SESSION['user_agent'], (string)($_SERVER['HTTP_USER_AGENT'] ?? ''))) {
        error_log('SECURITY: session user-agent mismatch for user_id=' . $_SESSION['user_id'] . ' - session destroyed');
        destroySession();
        return false;
    }

    // The account is re-read on every request: deactivation, deletion, a
    // revoked session version and a changed role all take effect on the very
    // next request. This used to run once a minute and refresh nothing but
    // is_active, so a demoted administrator kept the role cached in
    // $_SESSION until they logged out, and a password reset left every
    // existing session working.
    if (!auth_sync_session()) {
        return false;
    }

    // Periodically roll the session id so a long-lived session does not keep
    // the same identifier for its whole life.
    if (!isset($_SESSION['last_regenerated']) || ($now - $_SESSION['last_regenerated']) > 900) {
        session_regenerate_id(true);
        $_SESSION['last_regenerated'] = $now;
    }

    $_SESSION['last_activity'] = $now;

    return true;
}

function isAdmin() {
    // A caller that checks isAdmin() without requireLogin() must still see the
    // role as it is now, not as it was at login.
    if (isset($_SESSION['user_id']) && !auth_sync_session()) {
        return false;
    }
    return isset($_SESSION['role']) && $_SESSION['role'] === 'admin';
}

/**
 * Re-validate the signed-in account against the database, once per request.
 *
 * Ends the session when the account is gone, disabled, or its
 * session_version has moved past the one this session was issued under, and
 * refreshes $_SESSION['role'] from the database so demotion and permission
 * removal apply immediately.
 *
 * A database error does not log everyone out (the previous behaviour, kept),
 * but it also grants nothing new: the cached role is only ever replaced by a
 * value read from the database.
 *
 * @since 3.79.0
 */
function auth_sync_session(bool $reset = false): bool {
    static $synced = null;   // user_id this request already validated
    if ($reset) {
        $synced = null;
        return true;
    }
    if (!isset($_SESSION['user_id'])) {
        return false;
    }
    $uid = (int) $_SESSION['user_id'];
    if ($synced === $uid) {
        return true;
    }

    try {
        try {
            $stmt = db()->prepare('SELECT is_active, role, session_version FROM users WHERE id = ?');
            $stmt->execute([$uid]);
        } catch (PDOException $e) {
            // Before migration 0030: no session_version column yet.
            $stmt = db()->prepare('SELECT is_active, role, 0 AS session_version FROM users WHERE id = ?');
            $stmt->execute([$uid]);
        }
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($row === false || (array_key_exists('is_active', $row) && (int) $row['is_active'] === 0)) {
            error_log('SECURITY: session for deactivated or removed user_id=' . $uid . ' - session destroyed');
            destroySession();
            return false;
        }
        if ((int) $row['session_version'] !== (int) ($_SESSION['session_version'] ?? 0)) {
            error_log('SECURITY: session for user_id=' . $uid . ' was revoked (session version changed) - session destroyed');
            destroySession();
            return false;
        }
        // Staff only (3.150.0): a retired ('customer') or unknown role holds no session, whatever the session says.
        if (!opnmgr_is_staff_role($row['role'])) {
            error_log('SECURITY: session for non-staff user_id=' . $uid . ' - session destroyed');
            opnmgr_audit_retired_identity($uid, isset($_SESSION['username']) ? (string)$_SESSION['username'] : null,
                'session', (string)$row['role']);
            destroySession();
            return false;
        }
        if (($_SESSION['role'] ?? null) !== $row['role']) {
            error_log(sprintf('OPNMGR: role for user_id=%d changed %s -> %s; session updated',
                $uid, $_SESSION['role'] ?? 'none', $row['role']));
            $_SESSION['role'] = $row['role'];
        }
        $_SESSION['active_checked_at'] = time();
        $synced = $uid;
        return true;
    } catch (Throwable $e) {
        error_log('OPNMGR: could not verify account status: ' . $e->getMessage());
        // Nothing new is granted on a database error, and a session whose cached role is not a staff role ends.
        if (!opnmgr_is_staff_role($_SESSION['role'] ?? null)) {
            destroySession();
            return false;
        }
        return true;
    }
}

/**
 * Staff-only session gate, run by inc/bootstrap.php on every request (3.150.0; replaces the customer portal guard).
 *
 * Re-reads the signed-in account from the database before any page code runs, so a session of a retired ('customer')
 * or unknown-role account, or one whose role was changed to such a role, is destroyed here and the page sees a
 * signed-out request. Staff and anonymous requests pass untouched; command-line scripts have no browser session.
 */
function auth_staff_session_guard(): void {
    if (PHP_SAPI === 'cli' && empty($_SERVER['REQUEST_METHOD'])) {
        return;
    }
    if (isset($_SESSION['user_id'])) {
        auth_sync_session();
    }
}

/**
 * End every existing session of an account.
 *
 * Call after a password change or reset, a two-factor change, deactivation,
 * or anything else that should force the account to authenticate again.
 * With $keepCurrent the caller's own session (when it is that account's) is
 * moved to the new version, so changing your own password does not log you
 * out of the page you did it from - but does log out everywhere else.
 *
 * @since 3.79.0
 */
function auth_revoke_sessions(int $userId, string $reason, bool $keepCurrent = false): void {
    db()->prepare('UPDATE users SET session_version = session_version + 1 WHERE id = ?')->execute([$userId]);
    if ($keepCurrent && (int) ($_SESSION['user_id'] ?? 0) === $userId) {
        $stmt = db()->prepare('SELECT session_version FROM users WHERE id = ?');
        $stmt->execute([$userId]);
        $_SESSION['session_version'] = (int) $stmt->fetchColumn();
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }
    auth_sync_session(true);
    if (function_exists('audit_log')) {
        audit_log('auth.sessions.revoked', [
            'object_type' => 'user',
            'object_id'   => (string) $userId,
            'message'     => 'Existing sessions revoked: ' . $reason,
        ]);
    }
}

/**
 * Is this account required to hold a second factor, and does it not yet?
 *
 * require_mfa_for_admins has sat in the settings table with nothing reading it.
 * An operator who turned it on got a stored 1 and no change in behaviour - the
 * same shape as users.is_active before 3.37.0, and of the 2FA enforcement that
 * did not exist before 3.35.0.
 *
 * Enrolment, not refusal: an administrator who has not set up a second factor
 * is sent to do so rather than locked out. Turning this on can therefore never
 * strand the person who turned it on, which matters for a setting whose whole
 * purpose is to apply to administrators.
 */
function mfa_enrolment_required(): bool {
    if (($_SESSION['role'] ?? '') !== 'admin') {
        return false;
    }

    // A single sign-on session whose identity provider asserted multi-factor sign-in (OpenID Connect: amr contains
    // "mfa"; SAML: an accepted AuthnContextClassRef) satisfies the requirement, but only while that method is still
    // configured to accept it (sso_oidc_mfa_mode = idp_amr, sso_saml_mfa_mode = idp_authn_context, docs/SSO.md).
    // The default modes keep requiring local TOTP.
    if (!empty($_SESSION['mfa_via_idp'])) {
        require_once __DIR__ . '/sso_accounts.php';
        if (sso_session_idp_mfa_accepted()) {
            return false;
        }
    }

    try {
        $stmt = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
        $stmt->execute(['require_mfa_for_admins']);
        // No row means required (3.80.1): a fresh install from schema.sql
        // has no settings rows, and opt-in MFA left every administrator on a
        // password alone. Installs that stored '0' keep it.
        $v = $stmt->fetchColumn();
        if ($v !== false && (string) $v !== '1') {
            return false;
        }

        return mfa_account_has_no_factor();
    } catch (Throwable $e) {
        // A settings or database problem must not lock administrators out of
        // the interface; the requirement reasserts on the next request.
        error_log('OPNMGR: could not evaluate the MFA requirement: ' . $e->getMessage());
        return false;
    }
}

/** The signed-in account has no second factor enrolled. A database error counts as enrolled (nothing to redirect to). */
function mfa_account_has_no_factor(): bool {
    try {
        $stmt = db()->prepare('SELECT totp_secret FROM users WHERE id = ?');
        $stmt->execute([$_SESSION['user_id'] ?? 0]);
        return empty($stmt->fetchColumn());
    } catch (Throwable $e) {
        error_log('OPNMGR: could not read the second factor of an account: ' . $e->getMessage());
        return false;
    }
}

function requireLogin() {
    if (!isLoggedIn()) {
        // Return JSON 401 for API requests, redirect for page requests
        if (strpos($_SERVER['REQUEST_URI'] ?? '', '/api/') !== false ||
            (isset($_SERVER['HTTP_ACCEPT']) && strpos($_SERVER['HTTP_ACCEPT'], 'application/json') !== false)) {
            http_response_code(401);
            header('Content-Type: application/json');
            echo json_encode(['success' => false, 'message' => 'Not authenticated']);
            exit;
        }
        header('Location: /login.php');
        exit;
    }

    // Pages that must stay reachable, or an administrator sent to enrol would
    // have nowhere to do it and no way out.
    // The script that is actually running, not the URL: with PATH_INFO,
    // /dashboard.php/twofactor_setup.php runs dashboard.php but its URL ends
    // in an exempt name.
    $path = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
    $exempt = ['twofactor_setup.php', 'verify2fa.php', 'logout.php', 'login.php'];

    if (!in_array($path, $exempt, true) && mfa_enrolment_required()) {
        if (strpos($_SERVER['REQUEST_URI'] ?? '', '/api/') !== false) {
            http_response_code(403);
            header('Content-Type: application/json');
            echo json_encode([
                'success' => false,
                'message' => 'Two-factor authentication is required for administrators. '
                           . 'Enrol at /twofactor_setup.php.',
            ]);
            exit;
        }
        header('Location: /twofactor_setup.php?required=1');
        exit;
    }
}

/**
 * Audit a requireAdmin() refusal as authz.denied (3.150.0), like require_permission() does for a capability. At most one
 * row per user and script every AUTH_ADMIN_DENIED_AUDIT_SECONDS, remembered in the session, so a page that polls or a
 * repeated click cannot flood the log. Returns whether a row was written.
 */
if (!defined('AUTH_ADMIN_DENIED_AUDIT_SECONDS')) { define('AUTH_ADMIN_DENIED_AUDIT_SECONDS', 600); }
function auth_audit_admin_denied(): bool {
    if (!function_exists('audit_log')) {
        return false;
    }
    $script = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
    $key = ($_SESSION['user_id'] ?? 0) . '|' . $script;
    $seen = (int)($_SESSION['authz_admin_denied_at'][$key] ?? 0);
    if ($seen > 0 && time() - $seen < AUTH_ADMIN_DENIED_AUDIT_SECONDS) {
        return false;
    }
    $_SESSION['authz_admin_denied_at'][$key] = time();
    audit_log('authz.denied', [
        'success'     => false,
        'object_type' => 'page',
        'object_id'   => substr($script, 0, 64),
        'message'     => sprintf('Role "%s" denied administrator-only %s', (string)($_SESSION['role'] ?? 'unknown'), $script),
        'metadata'    => ['required' => 'admin', 'script' => $script],
    ]);
    return true;
}

function requireAdmin() {
    requireLogin();
    if (!isAdmin()) {
        auth_audit_admin_denied();
        // An API caller gets a refusal it can read, as requireLogin() and require_permission() give: a redirect to the
        // dashboard answered a JSON request with a 302 and an HTML page.
        if (strpos($_SERVER['REQUEST_URI'] ?? '', '/api/') !== false
            || strpos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false) {
            http_response_code(403);
            header('Content-Type: application/json');
            echo json_encode(['success' => false, 'message' => 'Administrator access required']);
            exit;
        }
        header('Location: /dashboard.php');
        exit;
    }
}

function getUserById($userId) {
    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    return $stmt->fetch();
}

/**
 * A bcrypt hash (PHP's PASSWORD_DEFAULT, cost 10) of a random value nobody knows. An unknown user name, or an account
 * whose stored password is not a hash (single sign-on only), is verified against it, so every login attempt costs one
 * full password hash and the response time does not tell whether the user name exists. tests/deferred_security_ops_test.php
 * checks it matches what password_hash() makes today.
 */
const AUTH_DUMMY_PASSWORD_HASH = '$2y$10$EMeUa/zHKVG5xGjrkENJWu0pu5a45rUDv7Y2zClcbVal0.2OlwmFm';

/**
 * The one password check of a login: exactly one password_verify() whether or not the account exists. The count of
 * verifications in this process is kept in $GLOBALS['OPNMGR_AUTH_VERIFY_COUNT'] (read by the tests).
 */
function auth_password_verify(string $password, ?string $hash): bool {
    $GLOBALS['OPNMGR_AUTH_VERIFY_COUNT'] = (int)($GLOBALS['OPNMGR_AUTH_VERIFY_COUNT'] ?? 0) + 1;
    $real = $hash !== null && $hash !== '' && password_get_info($hash)['algo'] !== null;
    $ok = password_verify($password, $real ? $hash : AUTH_DUMMY_PASSWORD_HASH);
    return $real && $ok;
}

function login($username, $password) {
    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
    $stmt->execute([$username]);
    $user = $stmt->fetch();
    // Verified once, for known and unknown user names alike: each call costs a full password hash.
    $passwordOk = auth_password_verify((string)$password, $user ? (string)$user['password'] : null) && $user;

    // Staff only (3.150.0): a retired ('customer') or unknown role never signs in, enabled or not. The caller shows
    // the same "Invalid username or password" as for a wrong password; only the audit trail records why.
    if ($passwordOk && !opnmgr_is_staff_role($user['role'] ?? null)) {
        opnmgr_audit_retired_identity((int) $user['id'], (string) $user['username'], 'password', (string) $user['role']);
        return false;
    }

    // users.is_active has existed in the schema without a single line reading
    // it. Setting it to 0 looked like disabling an account and did nothing at
    // all - the account kept logging in. It is enforced here, so the column
    // means what an operator would assume it means.
    //
    // Checked after password verification so a wrong password and a disabled
    // account are indistinguishable from outside.
    if ($passwordOk
        && array_key_exists('is_active', $user) && (int) $user['is_active'] === 0) {

        if (function_exists('audit_log')) {
            audit_log('auth.login', [
                'success'     => false,
                'object_type' => 'user',
                'object_id'   => (string) $user['id'],
                'username'    => $username,
                'message'     => 'Login refused: account is deactivated',
            ]);
        }
        return false;
    }

    // Single sign-on, LDAP or SAML with local sign-in turned off (security.sso, security.sso_saml_ldap): the password
    // is refused for everyone but administrators, who always keep local sign-in as the break-glass path. Checked after
    // the password, like is_active, so the answer reveals nothing to someone who does not know it.
    if ($passwordOk) {
        require_once __DIR__ . '/sso_accounts.php';
        if (!sso_local_login_permitted($user)) {
            if (function_exists('audit_log')) {
                audit_log('auth.login', [
                    'success'     => false,
                    'object_type' => 'user',
                    'object_id'   => (string) $user['id'],
                    'username'    => $username,
                    'message'     => 'Login refused: local sign-in is turned off; use single sign-on',
                ]);
            }
            return false;
        }
    }

    if ($passwordOk) {
        // Regenerate session ID to prevent session fixation
        session_regenerate_id(true);

        // A password alone used to be a full session even for an account with
        // two-factor enrolled: nothing here read totp_secret, nothing sent the
        // browser to verify2fa.php, and that page was unreachable from the
        // login flow. So an account showing "2FA enabled" on its profile was
        // protected by a password and nothing else - the badge asserted a
        // control that did not exist.
        //
        // The second factor is now held here. No user_id is set, so
        // isLoggedIn() is false and every requireLogin() page refuses, until
        // verify2fa.php confirms the code and promotes the session.
        if (!empty($user['totp_secret'])) {
            $_SESSION['pending_2fa_user_id'] = $user['id'];
            $_SESSION['pending_2fa_started'] = time();
            $_SESSION['pending_2fa_tries']   = 0;
            $_SESSION['pending_2fa_ip']      = $_SERVER['REMOTE_ADDR'] ?? '';

            if (function_exists('audit_log')) {
                audit_log('auth.login.2fa_required', [
                    'success'     => true,
                    'object_type' => 'user',
                    'object_id'   => (string) $user['id'],
                    'message'     => 'Password accepted; awaiting second factor',
                ]);
            }

            return '2fa';
        }

        // Set session variables
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role'] = $user['role'];
        $_SESSION['session_version'] = (int) ($user['session_version'] ?? 0);
        $_SESSION['login_time'] = time();
        $_SESSION['created_at'] = time();
        $_SESSION['last_activity'] = time();
        $_SESSION['last_regenerated'] = time();
        $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'] ?? '';
        $_SESSION['user_agent'] = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');

        // Transparently upgrade weaker legacy hashes on successful login.
        if (password_needs_rehash($user['password'], PASSWORD_DEFAULT)) {
            try {
                $pdo->prepare('UPDATE users SET password = ? WHERE id = ?')
                    ->execute([password_hash($password, PASSWORD_DEFAULT), $user['id']]);
            } catch (Throwable $e) {
                error_log('OPNMGR: password rehash failed for user ' . $user['id'] . ': ' . $e->getMessage());
            }
        }

        try {
            db()->prepare('UPDATE users SET last_login = NOW() WHERE id = ?')->execute([$user['id']]);
        } catch (Throwable $e) {
            // non-fatal
        }

        if (function_exists('audit_log')) {
            audit_log('auth.login', [
                'success'     => true,
                'object_type' => 'user',
                'object_id'   => (string)$user['id'],
                'message'     => 'Successful login',
            ]);
        }

        return true;
    }

    if (function_exists('audit_log')) {
        audit_log('auth.login', [
            'success'  => false,
            'username' => $username,
            'user_id'  => null,
            'actor_type' => 'anonymous',
            'message'  => 'Failed login attempt',
        ]);
    }

    return false;
}

function logout() {
    if (function_exists('audit_log') && isset($_SESSION['user_id'])) {
        audit_log('auth.logout', [
            'success'     => true,
            'object_type' => 'user',
            'object_id'   => (string)$_SESSION['user_id'],
            'message'     => 'User logged out',
        ]);
    }

    destroySession();

    header('Location: /login.php');
    exit;
}

if (!function_exists('auth_totp_consume')) {
    /**
     * Accept a two-factor code once (3.109.2). The code must be valid for a time step later than the last accepted one;
     * the check and the record are one UPDATE, so the same code cannot pass twice, even in two concurrent requests.
     */
    function auth_totp_consume(int $userId, string $storedSecret, string $code, ?int $now = null): bool {
        require_once __DIR__ . '/../src/TwoFactorAuth.php';
        $step = TwoFactorAuth::matchStored($storedSecret, $code, 1, $now);
        if ($step === null) {
            return false;
        }
        $u = db()->prepare('UPDATE users SET totp_last_counter = ? WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)');
        $u->execute([$step, $userId, $step]);
        if ($u->rowCount() !== 1) {
            audit_log('auth.totp_replay', ['success' => false, 'object_type' => 'user', 'object_id' => (string)$userId,
                'message' => 'A two-factor code that was already used was refused']);
            return false;
        }
        return true;
    }
}

