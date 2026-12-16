<?php
/**
 * Content-Security-Policy for the application shell (inc/header.php), and, through csp_send_strict(), for the standalone
 * pages that render their own shell (sign-in, two-factor, monitor, tunnel connect, agent reset).
 *
 * Until now every page was sent `script-src 'self' 'unsafe-inline'`, so CSP did nothing against injected script. A page
 * is now sent a strict script policy, `script-src 'self' 'nonce-<random per request>'`, unless it is listed in
 * CSP_INLINE_LEGACY_PAGES below: those still carry inline event handlers (onclick= and similar) or javascript: URLs,
 * which no nonce can allow. A legacy page keeps the old enforced policy and is also sent the strict one as
 * Content-Security-Policy-Report-Only, so a browser's console names what still has to move.
 *
 * Inline <script> blocks carry nonce="<?= csp_nonce() ?>". tests/deferred_security_ops_test.php derives the legacy set
 * from the source (a page, or a shared include it uses, with an inline handler, a javascript: URL or an inline script
 * without the nonce) and fails if this list differs from it in either direction, and renders the strict pages to check
 * the header and the markup. Converting a page means moving its handlers into script and deleting it from the list.
 *
 * style-src keeps 'unsafe-inline' (inline styles cannot run script).
 */

/** Pages (paths from the application root) that still need inline script handlers. Shrink only. */
const CSP_INLINE_LEGACY_PAGES = [
    'add_firewall_page.php', 'admin_queue.php', 'ai_reports.php', 'ai_settings.php',
    'firewall_connect.php', 'firewall_details.php', 'firewall_view.php', 'firewalls.php',
    'manage_tags_ui.php',
    'settings.php', 'sites.php',
];

if (!function_exists('csp_nonce')) {
    /** The nonce for this request (base64 of 18 random bytes), the same for every call within it. */
    function csp_nonce(): string
    {
        if (empty($GLOBALS['OPNMGR_CSP_NONCE'])) {
            $GLOBALS['OPNMGR_CSP_NONCE'] = base64_encode(random_bytes(18));
        }
        return (string)$GLOBALS['OPNMGR_CSP_NONCE'];
    }
}

if (!function_exists('csp_page_is_legacy')) {
    /** Whether the running page is still on the inline-handler policy. */
    function csp_page_is_legacy(?string $script = null): bool
    {
        // The script's URL path (SCRIPT_NAME), or its file (SCRIPT_FILENAME); either ending in a listed page counts,
        // so an installation under a sub-path still matches.
        $paths = $script !== null ? [$script]
            : [(string)($_SERVER['SCRIPT_NAME'] ?? ''), (string)($_SERVER['SCRIPT_FILENAME'] ?? '')];
        foreach ($paths as $p) {
            $p = '/' . ltrim(str_replace('\\', '/', $p), '/');
            foreach (CSP_INLINE_LEGACY_PAGES as $page) {
                if (str_ends_with($p, '/' . $page)) {
                    return true;
                }
            }
        }
        return false;
    }
}

if (!function_exists('csp_policies')) {
    /**
     * The policies to send: [enforced, report-only or null].
     *
     * @return array{0: string, 1: ?string}
     */
    function csp_policies(bool $legacy, string $tileSrc = '', string $tileConnect = ''): array
    {
        $tiles = $tileSrc !== '' ? ' ' . $tileSrc : '';
        $connect = $tileConnect !== '' ? ' ' . $tileConnect : '';
        $rest = "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:{$tiles}; connect-src 'self'{$connect}; "
              . "object-src 'none'; base-uri 'self'; frame-ancestors 'none';";
        $strict = "default-src 'self'; script-src 'self' 'nonce-" . csp_nonce() . "'; " . $rest;
        if (!$legacy) {
            return [$strict, null];
        }
        return ["default-src 'self'; script-src 'self' 'unsafe-inline'; " . $rest, $strict];
    }
}

if (!function_exists('csp_send_strict')) {
    /**
     * Send the strict policy, csp_policies(false), from a page that does not use inc/header.php (login.php,
     * verify2fa.php, monitor.php, firewall_proxy_ondemand.php, admin/reset_agent.php). Their inline scripts carry
     * csp_nonce(). The policy sent is also kept in $GLOBALS['OPNMGR_CSP_SENT'] so the test runner can report it (the CLI
     * SAPI keeps no header list).
     */
    function csp_send_strict(): void
    {
        [$policy] = csp_policies(false);
        $GLOBALS['OPNMGR_CSP_SENT'] = $policy;
        header('Content-Security-Policy: ' . $policy);
    }
}
