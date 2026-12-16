<?php
/**
 * The identity provider's redirect back (security.sso, docs/SSO.md): the redirect URI to register at the provider.
 *
 * Everything is checked in inc/sso_oidc.php, sso_oidc_complete(): the state must match the sign-in this session
 * started (it is single use, so a replayed callback fails), then the code exchange with PKCE, the ID token's
 * signature and claims, and the account. The browser is sent to the dashboard, to verify2fa.php when the local
 * second factor is still due, or back to the sign-in page with a fixed error code.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/sso_oidc.php';

$result = sso_oidc_complete($_GET);
header('Location: ' . $result['redirect']);
exit;
