<?php
/**
 * SAML Assertion Consumer Service (security.sso_saml_ldap, docs/SSO.md): the HTTP-POST binding endpoint to register at
 * the IdP. POST only.
 *
 * CSRF exemption, and why it is narrow. The IdP's page posts the SAMLResponse here cross-site, so it cannot carry this
 * site's CSRF token, and the session cookie (SameSite=Lax) is not sent with it either. So the request is handled in
 * two steps:
 *   1. The cross-site POST (no opnmgr_relay field) starts no session, reads no database and changes nothing: it only
 *      answers a page that posts the same SAMLResponse back here (assets/js/saml_relay.js, or the Continue button).
 *   2. That same-site POST (opnmgr_relay=1) carries the session and goes to sso_saml_complete(), which accepts a
 *      response only when its InResponseTo is the ID of the AuthnRequest this session started (single use, ten
 *      minutes, same address), when it is signed by the configured IdP certificate, and only once. A response forged,
 *      replayed or posted into someone else's browser therefore cannot sign anyone in (no login CSRF): an attacker
 *      would need the victim session's pending request ID, which never leaves the victim's session and the IdP.
 * RelayState is ignored: the browser always goes to the dashboard, verify2fa.php or the sign-in page (no open redirect).
 */

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Location: /login.php');
    exit;
}

$samlResponse = $_POST['SAMLResponse'] ?? null;
if (($_POST['opnmgr_relay'] ?? '') !== '1') {
    // Step 1: no session, no database. Only something that looks like a SAMLResponse is echoed back, escaped.
    require_once __DIR__ . '/inc/csp.php';
    csp_send_strict();
    header('Cache-Control: no-store');
    header('Referrer-Policy: no-referrer');
    if (!is_string($samlResponse) || $samlResponse === '' || strlen($samlResponse) > 262144
        || !preg_match('#^[A-Za-z0-9+/=\s]+$#', $samlResponse)) {
        header('Location: /login.php?sso_error=token');
        exit;
    }
    $nonce = htmlspecialchars(csp_nonce(), ENT_QUOTES);
    ?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Signing in</title>
<link rel="stylesheet" href="/assets/css/auth.css"></head>
<body>
<main class="login-wrapper">
    <form method="post" action="/saml_acs.php" id="saml-relay">
        <input type="hidden" name="SAMLResponse" value="<?php echo htmlspecialchars($samlResponse, ENT_QUOTES); ?>">
        <input type="hidden" name="opnmgr_relay" value="1">
        <p>Completing the sign-in.</p>
        <button type="submit" class="btn btn-login">Continue</button>
    </form>
</main>
<script src="/assets/js/saml_relay.js" nonce="<?php echo $nonce; ?>"></script>
</body>
</html>
    <?php
    exit;
}

// Step 2: the same-site POST with this browser's session.
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/sso_saml.php';
$result = sso_saml_complete($_POST);
header('Location: ' . $result['redirect']);
exit;
