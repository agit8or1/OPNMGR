<?php
/**
 * SAML 2.0 sign-in, SP-initiated (roadmap security.sso_saml_ldap, docs/SSO.md).
 *
 * The protocol and XML signature checks are onelogin/php-saml (with robrichards/xmlseclibs), in strict mode; nothing
 * here verifies a signature itself. Off unless sso_saml_enabled = 1 (no row = off).
 *
 *   saml_login.php    POST + CSRF -> sso_saml_begin(): an AuthnRequest (HTTP-Redirect binding); its ID, the time and
 *                     the address are kept in the session (one pending sign-in, 10 minutes)
 *   saml_acs.php      POST (HTTP-POST binding). The IdP's cross-site POST carries no session cookie (SameSite=Lax), so
 *                     the first request only answers a page that posts the same fields back to this site; that
 *                     same-site POST carries the session and reaches sso_saml_complete():
 *                       the pending request is taken out of the session first (single use)
 *                       the response is size-capped, parsed without DTDs, refused when encrypted (no SP key is held)
 *                       or signed with SHA-1, or when a ds:KeyInfo holds anything but a KeyName or the configured
 *                       certificate (so no key from a message is ever parsed; "xmlseclibs advisory" in docs/SSO.md)
 *                       php-saml: Response signature or Assertion signature (wantAssertionsSigned is always on), one
 *                       assertion, XSW-safe reference checks, schema validation, Destination = our ACS URL exactly,
 *                       Audience = our SP entity ID (an assertion without an AudienceRestriction is refused here),
 *                       Issuer, NotBefore / NotOnOrAfter, bearer SubjectConfirmation, InResponseTo = the pending ID
 *                       the Response ID and Assertion ID are recorded until NotOnOrAfter: a response is accepted once
 *                     Then the account, as for OpenID Connect (inc/sso_accounts.php).
 *   saml_metadata.php the SP metadata (entity ID, ACS URL, NameID format)
 *
 * Second factor: local TOTP is still required by default. With sso_saml_mfa_mode = idp_authn_context, and only when
 * the assertion's AuthnContextClassRef is one of sso_saml_mfa_contexts, the IdP's sign-in counts instead.
 */

require_once __DIR__ . '/brute_force_protection.php';
require_once __DIR__ . '/sso_accounts.php';
if (is_file(dirname(__DIR__) . '/vendor/autoload.php')) {
    require_once dirname(__DIR__) . '/vendor/autoload.php';
}

const SSO_SAML_PENDING_TTL = 600;
const SSO_SAML_MAX_RESPONSE_BYTES = 262144;   // base64 of the SAMLResponse field
const SSO_SAML_RATE_KEY = '~sso-saml';
const SSO_SAML_NS_DSIG = 'http://www.w3.org/2000/09/xmldsig#';
const SSO_SAML_NAMEID_TRANSIENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
const SSO_SAML_NAMEID_EMAIL = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const SSO_SAML_NAMEID_FORMATS = [
    'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
    'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
];
/** SHA-1 signature and digest algorithms: refused. */
const SSO_SAML_WEAK_ALGS = ['http://www.w3.org/2000/09/xmldsig#rsa-sha1', 'http://www.w3.org/2000/09/xmldsig#sha1',
                            'http://www.w3.org/2000/09/xmldsig#dsa-sha1',
                            'http://www.w3.org/2001/04/xmlenc#ripemd160'];   // php-saml 4.7 still accepts RIPEMD-160 digests

if (!function_exists('sso_saml_config')) {
    /** Whether the SAML library is installed (composer install). */
    function sso_saml_available(): bool
    {
        return class_exists(\OneLogin\Saml2\Response::class);
    }

    /**
     * The stored configuration, with the safe defaults: off, assertions must be signed, no auto-provisioning, local
     * sign-in allowed, local TOTP still required.
     *
     * @return array<string, mixed>
     */
    function sso_saml_config(): array
    {
        $rows = sso_settings_rows('saml');
        $g = fn(string $k, string $d = ''): string => array_key_exists('sso_saml_' . $k, $rows) ? (string)$rows['sso_saml_' . $k] : $d;
        $base = rtrim(trim($g('base_url')), '/');
        if ($base === '' && function_exists('opnmgr_server_url')) {
            $base = rtrim(opnmgr_server_url(), '/');
        }
        $nameIdFormat = $g('nameid_format');
        return [
            'enabled'        => $g('enabled', '0') === '1',
            'label'          => trim($g('label')) !== '' ? trim($g('label')) : 'SAML',
            'idp_entity_id'  => trim($g('idp_entity_id')),
            'idp_sso_url'    => trim($g('idp_sso_url')),
            'idp_certs'      => sso_saml_parse_certs($g('idp_cert')),
            'base_url'       => $base,
            'sp_entity_id'   => trim($g('sp_entity_id')) !== '' ? trim($g('sp_entity_id')) : ($base !== '' ? $base . '/saml_metadata.php' : ''),
            'acs_url'        => $base !== '' ? $base . '/saml_acs.php' : '',
            'want_messages_signed' => $g('want_messages_signed', '0') === '1',
            'nameid_format'  => in_array($nameIdFormat, SSO_SAML_NAMEID_FORMATS, true) ? $nameIdFormat : SSO_SAML_NAMEID_FORMATS[0],
            'email_attr'     => trim($g('email_attr')) !== '' ? trim($g('email_attr')) : 'email',
            'group_attr'     => trim($g('group_attr')) !== '' ? trim($g('group_attr')) : 'groups',
            'username_attr'  => trim($g('username_attr')),
            'role_map'       => sso_oidc_parse_role_map($g('role_map')),
            'default_role'   => in_array($g('default_role'), OPNMGR_ROLES_FOR_SSO, true) ? $g('default_role') : '',
            'auto_provision' => $g('auto_provision', '0') === '1',
            'link_by_email'  => $g('link_by_email', '1') === '1',
            'role_sync'      => $g('role_sync', '0') === '1',
            'local_login'    => $g('local_login', '1') !== '0',
            'mfa_mode'       => $g('mfa_mode') === 'idp_authn_context' ? 'idp_authn_context' : 'local_totp',
            'mfa_contexts'   => array_values(array_filter(array_map('trim', preg_split('/\r?\n/', $g('mfa_contexts')) ?: []))),
        ];
    }

    /**
     * Certificates from pasted text: PEM blocks, or one bare base64 body. Each normalised to PEM.
     *
     * @return list<string>
     */
    function sso_saml_parse_certs(string $raw): array
    {
        $raw = trim($raw);
        if ($raw === '') {
            return [];
        }
        $bodies = preg_match_all('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $raw, $m) ? $m[1] : [$raw];
        $out = [];
        foreach ($bodies as $b) {
            $b = preg_replace('/\s+/', '', $b) ?? '';
            if ($b !== '' && preg_match('#^[A-Za-z0-9+/]+=*$#', $b)) {
                $out[] = "-----BEGIN CERTIFICATE-----\n" . chunk_split($b, 64, "\n") . "-----END CERTIFICATE-----\n";
            }
        }
        return $out;
    }

    /** What is wrong with a certificate for verifying IdP signatures, or ''. RSA of at least 2048 bits only. */
    function sso_saml_cert_error(string $pem): string
    {
        $x = @openssl_x509_read($pem);
        if ($x === false) {
            return 'not a readable X.509 certificate';
        }
        $k = openssl_pkey_get_details(openssl_pkey_get_public($x) ?: throw new RuntimeException('no public key')) ?: [];
        if (($k['type'] ?? -1) !== OPENSSL_KEYTYPE_RSA) {
            return 'the certificate key is not RSA (php-saml verifies RSA signatures only)';
        }
        if ((int)($k['bits'] ?? 0) < SSO_OIDC_MIN_RSA_BITS) {
            return 'the RSA key is shorter than ' . SSO_OIDC_MIN_RSA_BITS . ' bits';
        }
        return '';
    }

    /**
     * What keeps the configuration from being used, or ''.
     *
     * @param array<string, mixed> $cfg
     */
    function sso_saml_config_error(array $cfg): string
    {
        if (!sso_saml_available()) {
            return 'the SAML library is not installed (composer install)';
        }
        if (!str_starts_with((string)$cfg['acs_url'], 'https://')) {
            return 'the manager\'s https address is not known (set the server URL, or the base URL here)';
        }
        if ($cfg['idp_entity_id'] === '' || strlen((string)$cfg['idp_entity_id']) > 255) {
            return 'the IdP entity ID is required';
        }
        if (!preg_match('~^https://[^\s]+$~', (string)$cfg['idp_sso_url'])) {
            return 'the IdP sign-in URL must be https';
        }
        if (!$cfg['idp_certs']) {
            return 'the IdP signing certificate is required';
        }
        foreach ($cfg['idp_certs'] as $pem) {
            $e = sso_saml_cert_error($pem);
            if ($e !== '') {
                return 'IdP certificate: ' . $e;
            }
        }
        return '';
    }

    /**
     * php-saml settings. Strict, signed assertions required, unsolicited responses refused, Destination required and
     * compared exactly, no SP key (requests are not signed, encrypted assertions are not accepted).
     *
     * @param array<string, mixed> $cfg
     * @return array<string, mixed>
     */
    function sso_saml_settings(array $cfg): array
    {
        $idp = ['entityId' => $cfg['idp_entity_id'],
                'singleSignOnService' => ['url' => $cfg['idp_sso_url'], 'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect']];
        if (count($cfg['idp_certs']) > 1) {
            $idp['x509certMulti'] = ['signing' => $cfg['idp_certs']];
        } else {
            $idp['x509cert'] = $cfg['idp_certs'][0] ?? '';
        }
        return [
            'strict' => true,
            'debug' => false,
            'baseurl' => $cfg['base_url'] . '/',
            'sp' => ['entityId' => $cfg['sp_entity_id'], 'NameIDFormat' => $cfg['nameid_format'],
                     'assertionConsumerService' => ['url' => $cfg['acs_url'], 'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST']],
            'idp' => $idp,
            'security' => [
                'wantAssertionsSigned' => true,
                'wantMessagesSigned' => (bool)$cfg['want_messages_signed'],
                'wantNameId' => true,
                'wantXMLValidation' => true,
                'rejectUnsolicitedResponsesWithInResponseTo' => true,
                'requireDestination' => true,
                'destinationStrictlyMatches' => true,
                'relaxDestinationValidation' => false,
                'requestedAuthnContext' => false,
                'authnRequestsSigned' => false,
                'wantAssertionsEncrypted' => false,
                'wantNameIdEncrypted' => false,
                'allowRepeatAttributeName' => false,
            ],
        ];
    }

    /** The SP metadata XML (no IdP settings needed). */
    function sso_saml_sp_metadata(array $cfg): string
    {
        $s = new \OneLogin\Saml2\Settings(sso_saml_settings($cfg), true);
        return $s->getSPMetadata();
    }

    /**
     * IdP metadata pasted on the settings page: entity ID, the HTTP-Redirect sign-in URL and the signing certificates.
     *
     * @return array{ok: bool, error: string, entity_id: string, sso_url: string, certs: list<string>}
     */
    function sso_saml_parse_idp_metadata(string $xml): array
    {
        $fail = fn(string $e): array => ['ok' => false, 'error' => $e, 'entity_id' => '', 'sso_url' => '', 'certs' => []];
        if (strlen($xml) > 1048576 || stripos($xml, '<!DOCTYPE') !== false) {
            return $fail('the metadata is too large or has a DOCTYPE');
        }
        try {
            $info = \OneLogin\Saml2\IdPMetadataParser::parseXML($xml);
        } catch (Throwable $e) {
            return $fail('the metadata could not be read');
        }
        $idp = $info['idp'] ?? [];
        $certs = $idp['x509certMulti']['signing'] ?? (isset($idp['x509cert']) ? [$idp['x509cert']] : []);
        $certs = sso_saml_parse_certs(implode("\n", array_map(fn($c) => "-----BEGIN CERTIFICATE-----\n" . $c . "\n-----END CERTIFICATE-----", $certs)));
        if (empty($idp['entityId']) || empty($idp['singleSignOnService']['url']) || !$certs) {
            return $fail('the metadata has no IdP entity ID, sign-in URL or signing certificate');
        }
        return ['ok' => true, 'error' => '', 'entity_id' => (string)$idp['entityId'], 'sso_url' => (string)$idp['singleSignOnService']['url'], 'certs' => $certs];
    }

    /**
     * Start a sign-in: the AuthnRequest and the IdP URL to redirect to. Replaces any earlier pending sign-in.
     *
     * @return array{ok: bool, url: string, error: string, code: string}
     */
    function sso_saml_begin(?array $cfg = null): array
    {
        $cfg ??= sso_saml_config();
        if (!$cfg['enabled']) {
            return ['ok' => false, 'url' => '', 'error' => 'SAML sign-in is not enabled', 'code' => 'disabled'];
        }
        $bad = sso_saml_config_error($cfg);
        if ($bad !== '') {
            sso_audit_failure('saml', 'provider', 'configuration: ' . $bad);
            return ['ok' => false, 'url' => '', 'error' => $bad, 'code' => 'provider'];
        }
        $req = new \OneLogin\Saml2\AuthnRequest(new \OneLogin\Saml2\Settings(sso_saml_settings($cfg)));
        $_SESSION['sso_saml_pending'] = ['id' => $req->getId(), 'started' => time(), 'ip' => (string)($_SERVER['REMOTE_ADDR'] ?? ''),
                                         'idp' => $cfg['idp_entity_id'], 'acs' => $cfg['acs_url']];
        $url = (string)$cfg['idp_sso_url'];
        return ['ok' => true, 'url' => $url . (str_contains($url, '?') ? '&' : '?') . http_build_query(['SAMLRequest' => $req->getRequest()], '', '&'),
                'error' => '', 'code' => ''];
    }

    /**
     * Whether the received response may go to php-saml: size-capped, strict base64, no DTD, one Response with exactly
     * one Assertion, no encryption, no SHA-1, and every ds:KeyInfo limited to a KeyName and X509Data whose certificates
     * are configured ones. The document is not changed (a nested signature can be covered by the Response signature).
     *
     * @param list<string> $certs the configured IdP certificates (PEM)
     * @return array{0: ?string, 1: string} [base64 of the XML, error]
     */
    function sso_saml_prepare_response(string $b64, array $certs): array
    {
        if ($b64 === '' || strlen($b64) > SSO_SAML_MAX_RESPONSE_BYTES) {
            return [null, 'no response, or a response larger than ' . SSO_SAML_MAX_RESPONSE_BYTES . ' bytes'];
        }
        $xml = base64_decode(preg_replace('/\s+/', '', $b64) ?? '', true);
        if ($xml === false || $xml === '') {
            return [null, 'the response is not base64'];
        }
        if (preg_match('/<!DOCTYPE|<!ENTITY/i', $xml)) {
            return [null, 'the response has a DOCTYPE'];
        }
        $dom = new DOMDocument();
        if (!@$dom->loadXML($xml, LIBXML_NONET | LIBXML_COMPACT) || $dom->documentElement === null || $dom->doctype !== null) {
            return [null, 'the response is not well-formed XML'];
        }
        $xp = new DOMXPath($dom);
        $xp->registerNamespace('ds', SSO_SAML_NS_DSIG);
        // One Response and exactly one Assertion anywhere in the document, in the SAML namespaces (php-saml counts by
        // local name too; this is the same rule, checked before any signature work).
        $root = $dom->documentElement;
        if ($root->localName !== 'Response' || $root->namespaceURI !== 'urn:oasis:names:tc:SAML:2.0:protocol') {
            return [null, 'the document is not a SAML Response'];
        }
        $assertions = $xp->query('//*[local-name()="Assertion"]');
        if ($assertions === false || $assertions->length !== 1
            || $assertions->item(0)?->namespaceURI !== 'urn:oasis:names:tc:SAML:2.0:assertion') {
            return [null, 'the response must contain exactly one assertion'];
        }
        foreach (['EncryptedAssertion', 'EncryptedID', 'EncryptedAttribute', 'EncryptedData', 'EncryptedKey'] as $n) {
            if ($xp->query('//*[local-name()="' . $n . '"]')->length > 0) {
                return [null, 'encrypted assertions are not supported'];
            }
        }
        foreach ($xp->query('//ds:SignatureMethod/@Algorithm | //ds:DigestMethod/@Algorithm') ?: [] as $alg) {
            if (in_array(trim((string)$alg->nodeValue), SSO_SAML_WEAK_ALGS, true)) {
                return [null, 'SHA-1 and RIPEMD-160 signatures are not accepted'];
            }
        }
        $bad = sso_saml_keyinfo_error($xp, $certs);
        return $bad !== '' ? [null, $bad] : [base64_encode($xml), ''];
    }

    /**
     * xmlseclibs loads whatever key a KeyInfo holds before php-saml verifies with the configured certificate; before
     * 5.0.3 an oversized RSAKeyValue cost unbounded CPU there (GHSA-c6f7-963g-57x7). 5.0.3 is installed since 3.152.0;
     * this check stays as a second barrier. A KeyInfo may hold only KeyName and X509Data, and every X509Certificate must
     * be one of the configured ones: the only key material ever parsed is the administrator's. Matched by local name, as
     * xmlseclibs matches.
     *
     * @param list<string> $certs
     */
    function sso_saml_keyinfo_error(DOMXPath $xp, array $certs): string
    {
        $known = array_map(fn($pem) => preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), $certs);
        foreach ($xp->query('//*[local-name()="KeyInfo"]') ?: [] as $ki) {
            foreach ($ki->childNodes as $child) {
                if ($child instanceof DOMElement && !in_array($child->localName, ['KeyName', 'X509Data'], true)) {
                    return 'a signature KeyInfo holds ' . $child->localName . ' (only KeyName and the configured certificate are accepted)';
                }
            }
        }
        foreach ($xp->query('//*[local-name()="KeyInfo"]//*[local-name()="X509Certificate"]') ?: [] as $c) {
            if (!in_array(preg_replace('/\s+/', '', (string)$c->textContent), $known, true)) {
                return 'the response is signed with a certificate that is not configured';
            }
        }
        return '';
    }

    /**
     * Finish a sign-in from the ACS POST. Returns where to send the browser.
     *
     * @param array<string, mixed> $post
     * @return array{ok: bool, redirect: string, error: string, code: string, user_id: ?int}
     */
    function sso_saml_complete(array $post, ?array $cfg = null, ?int $now = null): array
    {
        $cfg ??= sso_saml_config();
        $now ??= time();
        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        $fail = function (string $code, string $why, ?int $userId = null) use ($ip): array {
            sso_audit_failure('saml', $code, $why, $userId);
            if (!in_array($code, ['disabled', 'locked'], true)) {
                (new BruteForceProtection(db()))->record_failed_attempt(SSO_SAML_RATE_KEY, $ip);
            }
            return ['ok' => false, 'redirect' => '/login.php?sso_error=' . $code, 'error' => $why, 'code' => $code, 'user_id' => null];
        };

        // Single use: out of the session before anything else.
        $pending = $_SESSION['sso_saml_pending'] ?? null;
        unset($_SESSION['sso_saml_pending']);

        if (!$cfg['enabled']) {
            return $fail('disabled', 'SAML sign-in is not enabled');
        }
        if ((new BruteForceProtection(db()))->is_locked_out(SSO_SAML_RATE_KEY, $ip)['locked']) {
            return $fail('locked', 'too many failed SAML sign-ins from this address');
        }
        if (!is_array($pending) || !is_string($pending['id'] ?? null)) {
            return $fail('state', 'no SAML sign-in was started in this session (unsolicited responses are refused)');
        }
        if ($now - (int)$pending['started'] > SSO_SAML_PENDING_TTL || $now < (int)$pending['started']) {
            return $fail('state', 'the sign-in started too long ago');
        }
        if ((string)$pending['ip'] !== $ip) {
            return $fail('state', 'the sign-in came back from another address');
        }
        if ($pending['idp'] !== $cfg['idp_entity_id'] || $pending['acs'] !== $cfg['acs_url']) {
            return $fail('state', 'the configuration changed during the sign-in');
        }
        $bad = sso_saml_config_error($cfg);
        if ($bad !== '') {
            return $fail('provider', 'configuration: ' . $bad);
        }
        [$clean, $err] = sso_saml_prepare_response(is_string($post['SAMLResponse'] ?? null) ? $post['SAMLResponse'] : '', $cfg['idp_certs']);
        if ($clean === null) {
            return $fail('token', 'response refused: ' . $err);
        }
        $v = sso_saml_validate($clean, $cfg, (string)$pending['id']);
        if ($v['error'] !== '') {
            return $fail('token', 'response refused: ' . $v['error']);
        }
        if (!sso_saml_record_ids($v['ids'], $v['expires'])) {
            return $fail('token', 'response refused: already used');
        }

        $res = sso_resolve_identity($v['identity'], $cfg);
        if ($res['user'] === null) {
            return $fail($res['code'], $res['error'], $res['user_id']);
        }
        (new BruteForceProtection(db()))->clear_attempts(SSO_SAML_RATE_KEY, $ip);
        $idpMfa = $cfg['mfa_mode'] === 'idp_authn_context' && $v['authn_context'] !== '' && in_array($v['authn_context'], $cfg['mfa_contexts'], true);
        $done = sso_complete_login($res['user'], 'saml', $idpMfa, ['idp' => $cfg['idp_entity_id'], 'via' => $res['via'],
            'authn_context' => $v['authn_context']]);
        return ['ok' => true, 'redirect' => $done === '2fa' ? '/verify2fa.php' : '/dashboard.php', 'error' => '', 'code' => '',
                'user_id' => (int)$res['user']['id']];
    }

    /**
     * php-saml's validation of a cleaned response, then what this application needs from it.
     *
     * @param array<string, mixed> $cfg
     * @return array{error: string, identity: array<string, mixed>, ids: list<string>, expires: int, authn_context: string}
     */
    function sso_saml_validate(string $cleanB64, array $cfg, string $requestId): array
    {
        $out = ['error' => '', 'identity' => [], 'ids' => [], 'expires' => 0, 'authn_context' => ''];
        // php-saml compares Destination and Recipient with the URL of this request; pin it to the configured ACS URL so
        // a Host header cannot choose it.
        $savedServer = $_SERVER;
        $_SERVER['REQUEST_URI'] = (string)parse_url((string)$cfg['acs_url'], PHP_URL_PATH);
        $_SERVER['SCRIPT_NAME'] = $_SERVER['REQUEST_URI'];
        unset($_SERVER['QUERY_STRING'], $_SERVER['PATH_INFO']);
        try {
            $settings = new \OneLogin\Saml2\Settings(sso_saml_settings($cfg));
            $r = new \OneLogin\Saml2\Response($settings, $cleanB64);
            if (!$r->isValid($requestId)) {
                $out['error'] = (string)$r->getError();
                return $out;
            }
            if ($r->getAudiences() === []) {
                $out['error'] = 'the assertion has no AudienceRestriction';
                return $out;
            }
            $nameId = trim((string)$r->getNameId());
            $format = (string)$r->getNameIdFormat();
            if ($nameId === '' || $format === SSO_SAML_NAMEID_TRANSIENT) {
                $out['error'] = 'the NameID is empty or transient (configure a persistent or e-mail NameID at the IdP)';
                return $out;
            }
            $attrs = $r->getAttributes();
            $first = fn(string $k): ?string => $k !== '' && isset($attrs[$k][0]) && is_string($attrs[$k][0]) && trim($attrs[$k][0]) !== '' ? trim($attrs[$k][0]) : null;
            $email = $first((string)$cfg['email_attr']) ?? ($format === SSO_SAML_NAMEID_EMAIL ? $nameId : null);
            $groups = array_values(array_filter((array)($attrs[(string)$cfg['group_attr']] ?? []), 'is_string'));
            $xp = new DOMXPath($r->document);
            $xp->registerNamespace('saml', 'urn:oasis:names:tc:SAML:2.0:assertion');
            $ctx = $xp->query('/*/saml:Assertion/saml:AuthnStatement/saml:AuthnContext/saml:AuthnContextClassRef');
            $out['authn_context'] = $ctx !== false && $ctx->length === 1 ? trim((string)$ctx->item(0)?->textContent) : '';
            $out['identity'] = ['method' => 'saml', 'provider' => (string)$cfg['idp_entity_id'], 'subject' => $nameId,
                'email' => $email, 'groups' => $groups, 'username' => $first((string)$cfg['username_attr']) ?? $email ?? $nameId,
                'given_name' => $first('givenName') ?? $first('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname'),
                'family_name' => $first('sn') ?? $first('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname')];
            $out['ids'] = ['response:' . (string)$r->getId(), 'assertion:' . (string)$r->getAssertionId()];
            $out['expires'] = max((int)($r->getAssertionNotOnOrAfter() ?? 0), (int)($r->getSessionNotOnOrAfter() ?? 0), time() + SSO_SAML_PENDING_TTL)
                + \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT;
            return $out;
        } catch (Throwable $e) {
            $out['error'] = 'the response could not be processed: ' . substr($e->getMessage(), 0, 200);
            return $out;
        } finally {
            $_SERVER = $savedServer;
        }
    }

    /**
     * Record the Response and Assertion IDs; false when either was accepted before (a replay).
     *
     * @param list<string> $ids
     */
    function sso_saml_record_ids(array $ids, int $expires): bool
    {
        db()->exec('DELETE FROM sso_saml_replay WHERE expires_at < NOW()');
        $pdo = db();
        $pdo->beginTransaction();
        try {
            foreach ($ids as $id) {
                $pdo->prepare('INSERT INTO sso_saml_replay (id_sha256, expires_at) VALUES (?, FROM_UNIXTIME(?))')
                    ->execute([hash('sha256', $id), $expires]);
            }
            $pdo->commit();
            return true;
        } catch (PDOException $e) {
            $pdo->rollBack();
            if ((int)($e->errorInfo[1] ?? 0) === 1062) {
                return false;
            }
            throw $e;
        }
    }
}
