<?php
/**
 * This installation's SAML service provider metadata (security.sso_saml_ldap, docs/SSO.md): entity ID, ACS URL and
 * NameID format, to give to the IdP. Nothing secret is in it (no SP key is used). Served while SAML sign-in is enabled,
 * or to an administrator who is setting it up; otherwise 404.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/sso_saml.php';

$cfg = sso_saml_config();
if ((!$cfg['enabled'] && !(isLoggedIn() && can('settings.manage'))) || !sso_saml_available() || $cfg['sp_entity_id'] === ''
    || !str_starts_with((string)$cfg['acs_url'], 'https://')) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Not found\n";
    exit;
}
header('Content-Type: application/samlmetadata+xml; charset=utf-8');
header('X-Content-Type-Options: nosniff');
if (($_GET['download'] ?? '') === '1') {
    header('Content-Disposition: attachment; filename="opnmanager-sp-metadata.xml"');
}
echo sso_saml_sp_metadata($cfg);
