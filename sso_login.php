<?php
/**
 * Start an OpenID Connect sign-in (security.sso, docs/SSO.md).
 *
 * POST with the sign-in page's CSRF token only: a GET or a cross-site form cannot start a sign-in in a visitor's
 * session. Answers with a redirect to the identity provider (inc/sso_oidc.php, sso_oidc_begin()), or back to the
 * sign-in page with a fixed error code.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/sso_oidc.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /login.php');
    exit;
}
if (!csrf_verify($_POST['csrf_token'] ?? '')) {
    sso_oidc_audit_failure('state', 'sign-in start without a valid CSRF token');
    header('Location: /login.php?sso_error=state');
    exit;
}
if ((new BruteForceProtection(db()))->is_locked_out(SSO_OIDC_RATE_KEY, (string)($_SERVER['REMOTE_ADDR'] ?? ''))['locked']) {
    header('Location: /login.php?sso_error=locked');
    exit;
}
$start = sso_oidc_begin();
header('Location: ' . ($start['ok'] ? $start['url'] : '/login.php?sso_error=' . $start['code']));
exit;
