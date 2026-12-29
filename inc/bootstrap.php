<?php
/**
 * OPNManager Bootstrap - Web Page Requests
 *
 * Single include for all web-facing pages. Provides:
 *   - BASE_PATH constant
 *   - Config (DB constants, session timeout, etc.)
 *   - Version constants
 *   - Lazy db() singleton
 *   - Secure session handling
 *   - Auth functions (requireLogin, requireAdmin, etc.)
 *   - CSRF helpers
 *   - JSON response helpers
 *
 * Usage (root-level page):
 *   require_once __DIR__ . '/inc/bootstrap.php';
 *
 * Usage (api/ subdirectory page):
 *   require_once __DIR__ . '/../inc/bootstrap.php';
 *
 * @since 2.3.0
 */

// Prevent double-include
if (defined('OPNMGR_BOOTSTRAPPED')) {
    return;
}
define('OPNMGR_BOOTSTRAPPED', true);

// ---------------------------------------------------------------------------
// 1. Base path
// ---------------------------------------------------------------------------
if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__));
}

// ---------------------------------------------------------------------------
// 2. Configuration (DB constants, session timeout, security settings, etc.)
// ---------------------------------------------------------------------------
require_once BASE_PATH . '/config.php';

// ---------------------------------------------------------------------------
// 3. Version constants
// ---------------------------------------------------------------------------
require_once __DIR__ . '/version.php';

// ---------------------------------------------------------------------------
// 4. Lazy database connection singleton
// ---------------------------------------------------------------------------
if (!function_exists('db')) {
    /**
     * Return a shared PDO connection, created on first call.
     *
     * @return PDO
     * @throws PDOException on connection failure (caught and logged)
     */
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

// Legacy compat: expose $DB global so files using `global $DB; $DB->...` keep working
$DB = db();

// Separate origin for firewall web UIs (security.tunnel_origin): when one is configured, a request addressed to it is
// served only by the tunnel proxy and its hand-over; every manager page answers 404 there.
require_once __DIR__ . '/tunnel_origin.php';
tunnel_origin_guard();

// ---------------------------------------------------------------------------
// 5. Secure session handling (only if not already started)
// ---------------------------------------------------------------------------
// A command-line script that loads this bootstrap (scripts/set_tunnel_origin.php, a test suite) has no browser, no
// cookie and no response to carry one: it gets an empty in-memory session. Starting a real one there wrote a stray
// session file into the save path on every run, and once the script had printed anything
// every ini_set() below, session_start() and session_regenerate_id() warned "headers already sent".
// tests/runner.php emulates a web request (it sets REQUEST_METHOD) and keeps the real session handling.
$opnmgrCliScript = PHP_SAPI === 'cli' && empty($_SERVER['REQUEST_METHOD']);
if ($opnmgrCliScript) {
    if (session_status() === PHP_SESSION_NONE && !isset($_SESSION)) {
        $_SESSION = [];
    }
} elseif (session_status() === PHP_SESSION_NONE) {
    // Detect HTTPS behind the local reverse proxy as well as directly.
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') == 443)
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

    ini_set('session.cookie_httponly', '1');
    // Only set Secure when the request actually is HTTPS. Setting it
    // unconditionally silently breaks sessions for anyone reaching the
    // application over the plain-HTTP vhost.
    ini_set('session.cookie_secure', $isHttps ? '1' : '0');
    ini_set('session.use_strict_mode', '1');   // reject attacker-supplied session ids
    ini_set('session.use_only_cookies', '1');  // never accept a session id from the URL
    ini_set('session.use_trans_sid', '0');     // never put a session id into URLs
    ini_set('session.cookie_samesite', 'Lax');
    ini_set('session.sid_length', '48');
    ini_set('session.sid_bits_per_character', '5');

    session_start();
}

// Regenerate session ID once per session to prevent fixation
if (session_status() === PHP_SESSION_ACTIVE && !isset($_SESSION['initiated'])) {
    session_regenerate_id(true);
    $_SESSION['initiated'] = true;
    $_SESSION['created_at'] = time();
}

// ---------------------------------------------------------------------------
// 6. Auth functions (requireLogin, requireAdmin, isLoggedIn, login, etc.)
// ---------------------------------------------------------------------------
require_once __DIR__ . '/auth.php';

// ---------------------------------------------------------------------------
// 6b. Role-based access control (can(), require_permission())
// ---------------------------------------------------------------------------
require_once __DIR__ . '/permissions.php';
require_once __DIR__ . '/scope.php';

// ---------------------------------------------------------------------------
// 6b2. Staff only (3.150.0): the account behind a session is re-read from the
//      database before any page runs; a retired ('customer') or unknown role
//      ends the session here (auth_staff_session_guard, inc/auth.php).
// ---------------------------------------------------------------------------
auth_staff_session_guard();

// ---------------------------------------------------------------------------
// 6c. Where this installation lives (opnmgr_server_url / opnmgr_server_host)
// ---------------------------------------------------------------------------
require_once __DIR__ . '/server_identity.php';

// ---------------------------------------------------------------------------
// 7. CSRF helpers
// ---------------------------------------------------------------------------
require_once __DIR__ . '/csrf.php';

// Audit trail helpers (audit_log / audit_log_agent)
require_once __DIR__ . '/audit.php';

// ---------------------------------------------------------------------------
// 8. JSON response helpers
// ---------------------------------------------------------------------------
if (!function_exists('jsonResponse')) {
    /**
     * Send a JSON response with the given HTTP status code and exit.
     *
     * @param mixed $data   Data to encode as JSON
     * @param int   $status HTTP status code (default 200)
     */
    function jsonResponse($data, int $status = 200): void {
        http_response_code($status);
        header('Content-Type: application/json');
        echo json_encode($data, JSON_UNESCAPED_SLASHES);
        exit;
    }

    /**
     * Send a JSON success response and exit.
     *
     * @param mixed       $data    Payload (placed under "data" key)
     * @param string|null $message Optional message
     */
    function jsonSuccess($data = null, ?string $message = null): void {
        $response = ['success' => true];
        if ($message !== null) {
            $response['message'] = $message;
        }
        if ($data !== null) {
            $response['data'] = $data;
        }
        jsonResponse($response, 200);
    }

    /**
     * Send a JSON error response and exit.
     *
     * @param string $message Error description
     * @param int    $status  HTTP status code (default 400)
     */
    function jsonError(string $message, int $status = 400): void {
        jsonResponse(['success' => false, 'message' => $message], $status);
    }
}
