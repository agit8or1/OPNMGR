<?php
/**
 * Customer logins and tenant isolation (roadmap msp.tenant_logins, docs/CUSTOMER_PORTAL.md).
 *
 * A customer account (users.role = 'customer') belongs to exactly one customer (users.customer_id) and sees a narrow,
 * read-only portal: its customer's firewalls, their open alerts, the reports staff published to it, and its own
 * account. Nothing else.
 *
 * Deny by default, in three layers:
 *   1. customer_portal_guard() runs in inc/bootstrap.php for every request that loads it. A customer session that asks
 *      for any script not in CUSTOMER_PORTAL_PAGES is answered 403 before the script's own code runs, so no staff
 *      page, API or AJAX endpoint has to know the role exists (tests/customer_portal_test.php runs every one of them).
 *   2. The role holds no capability: it is not in OPNMGR_ROLES, current_role() reports it as 'customer' and the
 *      permission matrix lists it nowhere, so can() is false for everything; scope_customer_ids() limits it to its own
 *      customer.
 *   3. The portal pages read only through inc/portal/data.php, whose every query is bound to the account's customer.
 *      Another customer's firewall or report id answers 404, exactly like one that does not exist.
 *
 * Customer logins are off unless an administrator turns them on (settings.customer_logins_enabled = '1'; no row = off).
 * While off, a customer account cannot sign in and any session it still has ends on its next request.
 *
 * Designed to stay small so the same view can later be served by Clientst0r instead.
 */

if (!defined('CUSTOMER_PORTAL_ROLE')) {
    define('CUSTOMER_PORTAL_ROLE', 'customer');
}

/**
 * The only scripts (paths from the application root) a customer session may run. Shrink with care, grow never without
 * a review: every entry is reachable by a customer.
 */
const CUSTOMER_PORTAL_PAGES = [
    'portal/index.php',
    'portal/firewall.php',
    'portal/alerts.php',
    'portal/reports.php',
    'portal/report.php',
    'portal/account.php',
    'login.php',
    'logout.php',
    'verify2fa.php',
    'branding_logo.php',
];

/** Minimum length of a customer account's password (set by an administrator or changed by the customer). */
const PORTAL_PASSWORD_MIN = 12;

/** The portal's home page. */
const CUSTOMER_PORTAL_HOME = '/portal/index.php';

if (!function_exists('customer_portal_setting')) {
    /** A settings value, or null when there is no row or the table cannot be read. */
    function customer_portal_setting(string $name): ?string
    {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return $v === false ? null : (string)$v;
        } catch (Throwable $e) {
            return null;
        }
    }
}

if (!function_exists('customer_logins_enabled')) {
    /** Customer logins are on only when an administrator stored '1'. No row, or an unreadable table, is off. */
    function customer_logins_enabled(): bool
    {
        return customer_portal_setting('customer_logins_enabled') === '1';
    }
}

if (!function_exists('customer_logins_require_mfa')) {
    /** Customer accounts must enrol a second factor unless an administrator stored '0' (no row = required). */
    function customer_logins_require_mfa(): bool
    {
        return customer_portal_setting('customer_logins_require_mfa') !== '0';
    }
}

if (!function_exists('customer_portal_is_customer_session')) {
    function customer_portal_is_customer_session(): bool
    {
        return isset($_SESSION['user_id']) && ($_SESSION['role'] ?? '') === CUSTOMER_PORTAL_ROLE;
    }
}

if (!function_exists('customer_portal_account')) {
    /**
     * The customer a customer account belongs to, read from the database: ['customer_id' => int, 'customer_name' =>
     * string], or null when the account is not a customer account, has no customer, or that customer is gone or
     * inactive. Cached per request and user id; customer_portal_account(null, true) clears the cache.
     *
     * @return array{customer_id:int, customer_name:string}|null
     */
    function customer_portal_account(?int $userId = null, bool $forget = false): ?array
    {
        static $cache = [];
        if ($forget) {
            $cache = [];
            return null;
        }
        $userId = $userId ?? (isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : 0);
        if ($userId <= 0) {
            return null;
        }
        if (!array_key_exists($userId, $cache)) {
            $cache[$userId] = null;
            try {
                $s = db()->prepare("SELECT u.customer_id, c.name FROM users u JOIN customers c ON c.id = u.customer_id
                                     WHERE u.id = ? AND u.role = 'customer' AND c.is_active = 1");
                $s->execute([$userId]);
                $row = $s->fetch(PDO::FETCH_ASSOC);
                if ($row) {
                    $cache[$userId] = ['customer_id' => (int)$row['customer_id'], 'customer_name' => (string)$row['name']];
                }
            } catch (Throwable $e) {
                error_log('OPNMGR: could not read the customer of a customer account: ' . $e->getMessage());
            }
        }
        return $cache[$userId];
    }
}

if (!function_exists('customer_portal_sign_in_refusal')) {
    /**
     * Why a customer account may not hold a session right now, or null when it may. Every failure, including a
     * database error, refuses.
     */
    function customer_portal_sign_in_refusal(int $userId): ?string
    {
        if (!customer_logins_enabled()) {
            return 'customer logins are turned off';
        }
        if (customer_portal_account($userId) === null) {
            return 'the account has no active customer';
        }
        return null;
    }
}

if (!function_exists('customer_portal_audit_sign_in')) {
    /**
     * Audit a customer account's sign-in step (password, second factor or refusal) with its customer, so a customer's
     * sign-ins can be read back per customer.
     */
    function customer_portal_audit_sign_in(array $user, bool $success, string $message): void
    {
        if (!function_exists('audit_log')) {
            return;
        }
        $account = customer_portal_account((int)$user['id']);
        audit_log('customer.sign_in', [
            'success'     => $success,
            'object_type' => 'user',
            'object_id'   => (string)$user['id'],
            'user_id'     => (int)$user['id'],
            'username'    => (string)$user['username'],
            'customer_id' => $account['customer_id'] ?? (isset($user['customer_id']) ? (int)$user['customer_id'] : null),
            'message'     => $message,
        ]);
    }
}

if (!function_exists('customer_portal_home_for')) {
    /** Where a freshly signed-in account goes: the portal for a customer account, the dashboard for staff. */
    function customer_portal_home_for(?string $role): string
    {
        return $role === CUSTOMER_PORTAL_ROLE ? CUSTOMER_PORTAL_HOME : '/dashboard.php';
    }
}

if (!function_exists('customer_portal_current_script')) {
    /**
     * The running script as a path from the application root, or null when it cannot be established. Both the file
     * that runs (SCRIPT_FILENAME) and the URL path (SCRIPT_NAME) must agree, so neither a PATH_INFO suffix
     * (/dashboard.php/portal/index.php) nor a rewritten URL can make a staff script look like a portal page.
     */
    function customer_portal_current_script(): ?string
    {
        $base = realpath(defined('BASE_PATH') ? BASE_PATH : dirname(__DIR__));
        $file = realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? ''));
        if ($base === false || $file === false || !str_starts_with($file, $base . DIRECTORY_SEPARATOR)) {
            return null;
        }
        $rel = str_replace(DIRECTORY_SEPARATOR, '/', substr($file, strlen($base) + 1));
        $name = '/' . ltrim(str_replace('\\', '/', (string)($_SERVER['SCRIPT_NAME'] ?? '')), '/');
        return str_ends_with($name, '/' . $rel) ? $rel : null;
    }
}

if (!function_exists('customer_portal_deny')) {
    /** Refuse a customer session's request for something outside the portal, and stop. */
    function customer_portal_deny(?string $script): void
    {
        if (function_exists('audit_log')) {
            $account = customer_portal_account();
            audit_log('authz.customer_denied', [
                'success'     => false,
                'object_type' => 'page',
                'object_id'   => $script ?? '(unknown)',
                'customer_id' => $account['customer_id'] ?? null,
                'message'     => 'Customer account refused outside the customer portal',
            ]);
        }
        http_response_code(403);
        header('Cache-Control: no-store');
        $uri = (string)($_SERVER['REQUEST_URI'] ?? '');
        $wantsJson = str_contains($uri, '/api/') || str_contains($uri, '/ajax/')
            || str_contains((string)($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json')
            || strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')) === 'xmlhttprequest';
        if ($wantsJson) {
            header('Content-Type: application/json');
            echo json_encode(['success' => false, 'error' => 'not_available_to_customer_accounts',
                              'message' => 'This is not part of the customer portal']);
            exit;
        }
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Not available</title></head>'
           . '<body data-customer-portal-denied="1"><main><h1>Not available</h1>'
           . '<p>This page is not part of the customer portal.</p>'
           . '<p><a href="' . CUSTOMER_PORTAL_HOME . '">Go to the customer portal</a></p></main></body></html>';
        exit;
    }
}

if (!function_exists('customer_portal_guard')) {
    /**
     * Central deny-by-default gate, run by inc/bootstrap.php on every request. Staff and anonymous requests pass
     * untouched. A customer session passes only to CUSTOMER_PORTAL_PAGES; anything else is refused with 403.
     *
     * The role is re-read from the database first (auth_sync_session), so a session cannot keep a stale role, and a
     * customer session ends here when customer logins were turned off or its customer was removed.
     */
    function customer_portal_guard(): void
    {
        if (PHP_SAPI === 'cli' && empty($_SERVER['REQUEST_METHOD'])) {
            return;   // a command-line script: no browser session
        }
        if (!isset($_SESSION['user_id'])) {
            return;
        }
        if (function_exists('auth_sync_session') && !auth_sync_session()) {
            return;   // the session ended; the page treats the request as signed out
        }
        if (!customer_portal_is_customer_session()) {
            return;
        }
        $script = customer_portal_current_script();
        if ($script !== null && in_array($script, CUSTOMER_PORTAL_PAGES, true)) {
            return;
        }
        customer_portal_deny($script);
    }
}

if (!function_exists('customer_portal_require')) {
    /**
     * The gate of every portal page: a signed-in customer account with an active customer. Returns that customer.
     * Staff are sent to their dashboard (the portal shows one customer's view, and staff have none); anonymous
     * requests to the sign-in page (requireLogin()).
     *
     * @return array{customer_id:int, customer_name:string}
     */
    function customer_portal_require(): array
    {
        requireLogin();
        if (!customer_portal_is_customer_session()) {
            header('Location: /dashboard.php');
            exit;
        }
        $account = customer_portal_account();
        if ($account === null) {
            // auth_sync_session() ends such a session; this is the second lock.
            customer_portal_deny(customer_portal_current_script());
        }
        return $account;
    }
}

if (!function_exists('customer_portal_not_found')) {
    /** The answer for an id that is not the customer's: identical to one that does not exist. */
    function customer_portal_not_found(string $what, int $id): void
    {
        if (function_exists('audit_log')) {
            $account = customer_portal_account();
            audit_log('authz.scope_denied', [
                'success'     => false,
                'object_type' => $what,
                'object_id'   => (string)$id,
                'customer_id' => $account['customer_id'] ?? null,
                'message'     => 'Customer portal: ' . $what . ' not found for this customer',
            ]);
        }
        http_response_code(404);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Not found';
        exit;
    }
}
