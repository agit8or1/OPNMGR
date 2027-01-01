<?php
/**
 * SAML 2.0 sign-in (security.sso_saml_ldap, inc/sso_saml.php, saml_login.php, saml_acs.php, saml_metadata.php,
 * docs/SSO.md).
 *
 * A throwaway identity provider is made here: a fresh RSA key and self-signed certificate, and real responses signed
 * with robrichards/xmlseclibs (enveloped, exclusive C14N, RSA-SHA256), exactly as an IdP would send them. Everything
 * that receives them is the real code: the AuthnRequest and the pending request in the session, the response pre-checks,
 * php-saml's strict validation, replay protection, account resolution, the session and the audit log.
 *
 * Proven: a valid response is accepted; unsigned, signed with another key, tampered, expired, wrong audience, wrong
 * InResponseTo or none, replayed, and XML signature wrapping (XSW) variants are refused.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_sso && DB_NAME=opnsense_fw_test_sso php tests/sso_saml_test.php
 */

ob_start();
session_save_path(sys_get_temp_dir());

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/sso_saml.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

const SAML_TEST_IP = '203.0.113.99';
const IDP = 'https://idp.example.test/saml/metadata';
const IDP_SSO = 'https://idp.example.test/saml/sso';
const MGR = 'https://manager.example.com';
const ACS = MGR . '/saml_acs.php';
const SP = MGR . '/saml_metadata.php';
const NS_P = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_A = 'urn:oasis:names:tc:SAML:2.0:assertion';

$_SERVER['REMOTE_ADDR'] = SAML_TEST_IP;
$_SERVER['HTTP_USER_AGENT'] = 'saml-test';

if (!sso_saml_available()) {
    fwrite(STDERR, "onelogin/php-saml is not installed: run composer install\n");
    exit(1);
}

$made = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name LIKE 'sso\\_saml\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$made, $saved) {
    foreach ($made as $id) {
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
    }
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_samlprov%' OR username = 'saml.user@corp.example.com'");
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_saml\\_%'");
    foreach ($saved as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    db()->exec('DELETE FROM sso_saml_replay');
    db()->prepare('DELETE FROM login_attempts WHERE ip_address IN (?, ?)')->execute([SAML_TEST_IP, '198.51.100.7']);
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
});

/** A key pair and a self-signed certificate. @return array{0: string, 1: string} [private PEM, certificate PEM] */
function make_idp_keys(int $bits = 2048): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
    $csr = openssl_csr_new(['commonName' => 'test idp ' . bin2hex(random_bytes(3))], $key, ['digest_alg' => 'sha256']);
    $crt = openssl_csr_sign($csr, null, $key, 2, ['digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX));
    openssl_pkey_export($key, $priv);
    openssl_x509_export($crt, $pem);
    return [$priv, $pem];
}
[$idpKey, $idpCert] = make_idp_keys();
[$evilKey, $evilCert] = make_idp_keys();

function iso(int $t): string { return gmdate('Y-m-d\TH:i:s\Z', $t); }

/**
 * A Response as an IdP builds it (one Assertion, bearer confirmation), not yet signed.
 *
 * @param array<string, mixed> $o overrides
 */
function build_response(array $o = []): DOMDocument
{
    $now = time();
    $o += ['in_response_to' => $GLOBALS['pendingId'] ?? 'none', 'destination' => ACS, 'audience' => SP, 'issuer' => IDP,
           'recipient' => ACS, 'not_before' => $now - 60, 'not_on_or_after' => $now + 300, 'nameid' => 'user-123',
           'nameid_format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', 'email' => 'saml.user@corp.example.com',
           'groups' => ['NOC'], 'authn_context' => 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
           'audience_restriction' => true, 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Success'];
    $rid = '_r' . bin2hex(random_bytes(16));
    $aid = '_a' . bin2hex(random_bytes(16));
    $h = fn($v) => htmlspecialchars((string)$v, ENT_XML1 | ENT_QUOTES);
    $irt = $o['in_response_to'] === null ? '' : ' InResponseTo="' . $h($o['in_response_to']) . '"';
    $groups = implode('', array_map(fn($g) => '<saml:AttributeValue>' . $h($g) . '</saml:AttributeValue>', $o['groups']));
    $aud = $o['audience_restriction'] ? '<saml:AudienceRestriction><saml:Audience>' . $h($o['audience']) . '</saml:Audience></saml:AudienceRestriction>' : '';
    $xml = '<samlp:Response xmlns:samlp="' . NS_P . '" xmlns:saml="' . NS_A . '" ID="' . $rid . '" Version="2.0" IssueInstant="' . iso($now)
        . '" Destination="' . $h($o['destination']) . '"' . $irt . '>'
        . '<saml:Issuer>' . $h($o['issuer']) . '</saml:Issuer>'
        . '<samlp:Status><samlp:StatusCode Value="' . $h($o['status']) . '"/></samlp:Status>'
        . '<saml:Assertion ID="' . $aid . '" Version="2.0" IssueInstant="' . iso($now) . '">'
        . '<saml:Issuer>' . $h($o['issuer']) . '</saml:Issuer>'
        . '<saml:Subject><saml:NameID Format="' . $h($o['nameid_format']) . '">' . $h($o['nameid']) . '</saml:NameID>'
        . '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="'
        . iso($o['not_on_or_after']) . '" Recipient="' . $h($o['recipient']) . '"' . $irt . '/></saml:SubjectConfirmation></saml:Subject>'
        . '<saml:Conditions NotBefore="' . iso($o['not_before']) . '" NotOnOrAfter="' . iso($o['not_on_or_after']) . '">' . $aud . '</saml:Conditions>'
        . '<saml:AuthnStatement AuthnInstant="' . iso($now) . '" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>'
        . $h($o['authn_context']) . '</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
        . '<saml:AttributeStatement>'
        . '<saml:Attribute Name="email"><saml:AttributeValue>' . $h($o['email']) . '</saml:AttributeValue></saml:Attribute>'
        . '<saml:Attribute Name="groups">' . $groups . '</saml:Attribute>'
        . '</saml:AttributeStatement></saml:Assertion></samlp:Response>';
    $d = new DOMDocument();
    $d->loadXML($xml);
    return $d;
}

/** Sign one element (enveloped, exclusive C14N) and put the signature after its Issuer, as SAML requires. */
function sign_el(DOMElement $el, string $privPem, string $certPem, string $alg = XMLSecurityKey::RSA_SHA256, string $digest = XMLSecurityDSig::SHA256): void
{
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($el, $digest, ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
        ['id_name' => 'ID', 'overwrite' => false]);
    $key = new XMLSecurityKey($alg, ['type' => 'private']);
    $key->loadKey($privPem);
    $dsig->sign($key);
    $dsig->add509Cert($certPem);
    $issuer = null;
    foreach ($el->childNodes as $c) {
        if ($c instanceof DOMElement && $c->localName === 'Issuer') { $issuer = $c; break; }
    }
    $dsig->insertSignature($el, $issuer?->nextSibling);
}

function assertion_of(DOMDocument $d): DOMElement { return $d->getElementsByTagNameNS(NS_A, 'Assertion')->item(0); }
function signed_response(array $o = [], bool $signAssertion = true, bool $signResponse = false, ?string $key = null, ?string $cert = null): DOMDocument
{
    global $idpKey, $idpCert;
    $d = build_response($o);
    if ($signAssertion) { sign_el(assertion_of($d), $key ?? $idpKey, $cert ?? $idpCert); }
    if ($signResponse) { sign_el($d->documentElement, $key ?? $idpKey, $cert ?? $idpCert); }
    return $d;
}
function b64(DOMDocument $d): string { return base64_encode($d->saveXML()); }

function saml_set(array $s): void
{
    foreach ($s as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute(['sso_saml_' . $k, (string)$v]);
    }
}
function saml_reset(array $extra = []): void
{
    global $idpCert;
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_saml\\_%'");
    saml_set($extra + ['enabled' => 1, 'idp_entity_id' => IDP, 'idp_sso_url' => IDP_SSO, 'idp_cert' => $idpCert, 'base_url' => MGR]);
    db()->prepare('DELETE FROM login_attempts WHERE ip_address IN (?, ?)')->execute([SAML_TEST_IP, '198.51.100.7']);
    $_SERVER['REMOTE_ADDR'] = SAML_TEST_IP;
}
/** Start a sign-in like saml_login.php; returns the AuthnRequest ID. */
function begin(): string
{
    $_SESSION = ['initiated' => true];
    if (empty($GLOBALS['keepAttempts'])) {
        db()->prepare('DELETE FROM login_attempts WHERE ip_address IN (?, ?)')->execute([SAML_TEST_IP, '198.51.100.7']);
    }
    $b = sso_saml_begin();
    if (!$b['ok']) { return ''; }
    parse_str((string)parse_url($b['url'], PHP_URL_QUERY), $q);
    $xml = gzinflate(base64_decode($q['SAMLRequest']));
    preg_match('/ID="([^"]+)"/', (string)$xml, $m);
    $GLOBALS['pendingId'] = $m[1] ?? '';
    $GLOBALS['lastRequestXml'] = (string)$xml;
    return $GLOBALS['pendingId'];
}
/** begin() and post the response built by $make (called after begin, so it can use the pending ID). */
function flow(callable $make): array
{
    begin();
    return sso_saml_complete(['SAMLResponse' => $make()]);
}
function saml_mk_user(string $role, array $extra = []): array
{
    global $made;
    $name = '__saml_' . $role . '_' . bin2hex(random_bytes(3));
    $row = $extra + ['email' => $name . '@corp.example.com', 'is_active' => 1, 'totp_secret' => null];
    db()->prepare('INSERT INTO users (username, password, role, email, is_active, totp_secret) VALUES (?,?,?,?,?,?)')
        ->execute([$name, password_hash('local pw', PASSWORD_DEFAULT), $role, $row['email'], $row['is_active'], $row['totp_secret']]);
    $id = (int)db()->lastInsertId();
    $made[] = $id;
    return ['id' => $id, 'username' => $name];
}
function last_audit(string $action): ?array
{
    $s = db()->prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1');
    $s->execute([$action]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}
function refused(array $r, string $needle = ''): bool
{
    if (getenv('SAML_TEST_DEBUG')) { fwrite(STDERR, '[' . $r['code'] . '] ' . $r['error'] . "\n"); }
    return !$r['ok'] && !isset($_SESSION['user_id']) && str_starts_with($r['redirect'], '/login.php?sso_error=')
        && ($needle === '' || stripos($r['error'], $needle) !== false);
}

$user = saml_mk_user('technician', ['email' => 'saml.user@corp.example.com']);

// ================================================================================================================
T::group('Configuration and the AuthnRequest');

db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_saml\\_%'");
$c = sso_saml_config();
T::ok(!$c['enabled'] && !$c['auto_provision'] && $c['local_login'] && $c['mfa_mode'] === 'local_totp' && !$c['want_messages_signed'],
    'no settings: off, no auto-provisioning, local sign-in kept, local TOTP required');
$s = sso_saml_settings(['base_url' => MGR, 'acs_url' => ACS] + $c);
T::ok($s['strict'] === true && $s['security']['wantAssertionsSigned'] === true && $s['security']['rejectUnsolicitedResponsesWithInResponseTo'] === true
    && $s['security']['requireDestination'] === true && $s['security']['destinationStrictlyMatches'] === true,
    'php-saml runs strict: signed assertions, no unsolicited responses, Destination required and matched exactly');
$_SESSION = ['initiated' => true];
T::eq('disabled', sso_saml_begin()['code'], 'disabled: no sign-in starts');
T::eq('disabled', sso_saml_complete(['SAMLResponse' => 'x'])['code'], 'disabled: the ACS accepts nothing');
[, $weakCert] = make_idp_keys(1024);
T::ok(sso_saml_cert_error($weakCert) !== '' && sso_saml_cert_error($idpCert) === '', 'IdP certificates: RSA under 2048 bits refused');

saml_reset();
$c = sso_saml_config();
T::ok($c['acs_url'] === ACS && $c['sp_entity_id'] === SP, 'ACS URL and SP entity ID derived from the base URL');
$id = begin();
T::ok($id !== '' && ($_SESSION['sso_saml_pending']['id'] ?? '') === $id && str_contains($GLOBALS['lastRequestXml'], 'AssertionConsumerServiceURL="' . ACS . '"')
    && str_contains($GLOBALS['lastRequestXml'], 'Destination="' . IDP_SSO . '"'), 'AuthnRequest: its ID is pending in the session; ACS URL and destination set');
$md = sso_saml_sp_metadata($c);
T::ok(str_contains($md, 'entityID="' . SP . '"') && str_contains($md, 'Location="' . ACS . '"') && str_contains($md, 'WantAssertionsSigned="true"'),
    'SP metadata: entity ID, ACS URL, WantAssertionsSigned');

// ================================================================================================================
T::group('A valid response');

saml_reset();
$r = flow(fn() => b64(signed_response()));
T::ok($r['ok'] && $r['redirect'] === '/dashboard.php' && (int)($_SESSION['user_id'] ?? 0) === $user['id'] && ($_SESSION['auth_method'] ?? '') === 'saml',
    'signed assertion, right InResponseTo, audience, destination and times: signed in (linked by e-mail address)');
$lk = db()->prepare("SELECT * FROM sso_identities WHERE user_id = ? AND method = 'saml'");
$lk->execute([$user['id']]);
$row = $lk->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['provider'] === IDP && $row['subject'] === 'user-123', 'the link is recorded (IdP entity ID, NameID)');
T::ok(!isset($_SESSION['sso_saml_pending']), 'the pending request is consumed');
saml_reset();
$r = flow(fn() => b64(signed_response(['email' => 'other@corp.example.com'], true, true)));
T::ok($r['ok'] && (int)$_SESSION['user_id'] === $user['id'], 'response and assertion both signed: accepted; the link is used, not the address');
saml_reset(['want_messages_signed' => 1]);
T::ok(refused(flow(fn() => b64(signed_response()))), 'whole-response signature required: an unsigned Response is refused');
T::ok(flow(fn() => b64(signed_response([], true, true)))['ok'], 'whole-response signature required: a signed Response is accepted');

// ================================================================================================================
T::group('Refused responses');

saml_reset();
T::ok(refused(flow(fn() => b64(signed_response([], false, false))), 'not signed'), 'unsigned: refused');
T::ok(refused(flow(fn() => b64(signed_response([], false, true))), 'assertion'), 'only the Response signed (assertion unsigned): refused');
T::ok(refused(flow(fn() => b64(signed_response([], true, false, $evilKey, $evilCert))), 'not configured'), 'signed with another key (its certificate in KeyInfo): refused');
T::ok(refused(flow(function () {
    global $evilKey, $evilCert, $idpCert;
    // The attacker's signature, but the configured certificate in KeyInfo: passes the pre-check, fails verification.
    $d = signed_response([], true, false, $evilKey, $evilCert);
    $d->getElementsByTagNameNS(SSO_SAML_NS_DSIG, 'X509Certificate')->item(0)->nodeValue = preg_replace('/-----[A-Z ]+-----|\s+/', '', $idpCert);
    return b64($d);
}), 'Signature validation failed'), 'signed with another key, the configured certificate named in KeyInfo: the signature does not verify');
T::ok(refused(flow(function () {
    $d = signed_response();
    $d->getElementsByTagNameNS(NS_A, 'NameID')->item(0)->nodeValue = 'admin';
    return b64($d);
}), 'validation failed'), 'tampered after signing (NameID changed): refused');
T::ok(refused(flow(function () {
    $d = signed_response();
    foreach ($d->getElementsByTagNameNS(NS_A, 'AttributeValue') as $v) { if ($v->nodeValue === 'NOC') { $v->nodeValue = 'Admins'; } }
    return b64($d);
}), 'validation failed'), 'tampered after signing (group changed): refused');
T::ok(refused(flow(fn() => b64(signed_response(['not_before' => time() - 3600, 'not_on_or_after' => time() - 600])))), 'expired: refused');
T::ok(refused(flow(fn() => b64(signed_response(['not_before' => time() + 3600])))), 'not yet valid: refused');
T::ok(refused(flow(fn() => b64(signed_response(['audience' => 'https://other-sp.example.com/metadata']))), 'audience'), 'wrong audience: refused');
T::ok(refused(flow(fn() => b64(signed_response(['audience_restriction' => false]))), 'AudienceRestriction'), 'no AudienceRestriction: refused');
T::ok(refused(flow(fn() => b64(signed_response(['in_response_to' => '_not-the-request']))), 'InResponseTo'), 'wrong InResponseTo: refused');
T::ok(refused(flow(fn() => b64(signed_response(['in_response_to' => null]))), 'InResponseTo'), 'no InResponseTo (unsolicited, IdP-initiated): refused');
T::ok(refused(flow(fn() => b64(signed_response(['destination' => 'https://evil.example.com/saml_acs.php'])))), 'wrong Destination: refused');
T::ok(refused(flow(fn() => b64(signed_response(['recipient' => 'https://evil.example.com/acs'])))), 'wrong SubjectConfirmation Recipient: refused');
T::ok(refused(flow(fn() => b64(signed_response(['issuer' => 'https://evil-idp.example.com'])))), 'wrong Issuer: refused');
T::ok(refused(flow(fn() => b64(signed_response(['status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder'])))), 'status not Success: refused');
T::ok(refused(flow(fn() => b64(signed_response(['nameid_format' => SSO_SAML_NAMEID_TRANSIENT]))), 'transient'), 'transient NameID: refused');
T::ok(refused(flow(function () {
    global $idpKey, $idpCert;
    $d = build_response();
    sign_el(assertion_of($d), $idpKey, $idpCert, XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1);
    return b64($d);
}), 'SHA-1'), 'signed with RSA-SHA1: refused');
T::ok(refused(flow(function () {
    global $idpKey, $idpCert;
    $d = build_response();
    sign_el(assertion_of($d), $idpKey, $idpCert, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::RIPEMD160);
    return b64($d);
}), 'RIPEMD-160'), 'a RIPEMD-160 digest: refused');
T::ok(refused(flow(fn() => base64_encode('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]>' . substr(signed_response()->saveXML(), 22))), 'DOCTYPE'),
    'a DOCTYPE: refused before parsing');
T::ok(refused(flow(fn() => base64_encode(str_replace(['<saml:Assertion ', '</saml:Assertion>'], ['<saml:EncryptedAssertion ', '</saml:EncryptedAssertion>'], signed_response()->saveXML())))),
    'an encrypted (or renamed) assertion: refused');
T::ok(refused(flow(fn() => str_repeat('A', SSO_SAML_MAX_RESPONSE_BYTES + 4))), 'an oversized response: refused before decoding');

// Replay: the same response twice. The pending request is single use, so a second post in the same session fails on
// state; and even with the same request ID pending again, the recorded Response/Assertion IDs refuse it.
saml_reset();
begin();
$once = b64(signed_response());
$pid = $GLOBALS['pendingId'];
T::ok(sso_saml_complete(['SAMLResponse' => $once])['ok'], 'replay: the first use is accepted');
$_SESSION = ['initiated' => true];
T::ok(refused(sso_saml_complete(['SAMLResponse' => $once]), 'no SAML sign-in'), 'replay: posted again, no pending request: refused');
$_SESSION = ['initiated' => true, 'sso_saml_pending' => ['id' => $pid, 'started' => time(), 'ip' => SAML_TEST_IP, 'idp' => IDP, 'acs' => ACS]];
T::ok(refused(sso_saml_complete(['SAMLResponse' => $once]), 'already used'), 'replay: even with its request ID pending again, the recorded IDs refuse it');

// Pending request checks.
saml_reset();
begin();
$resp = b64(signed_response());
$_SESSION['sso_saml_pending']['started'] = time() - SSO_SAML_PENDING_TTL - 5;
T::ok(refused(sso_saml_complete(['SAMLResponse' => $resp]), 'too long ago'), 'a sign-in started more than ten minutes ago: refused');
begin();
$resp = b64(signed_response());
$_SERVER['REMOTE_ADDR'] = '198.51.100.7';
T::ok(refused(sso_saml_complete(['SAMLResponse' => $resp]), 'another address'), 'the response comes back from another address: refused');
$_SERVER['REMOTE_ADDR'] = SAML_TEST_IP;

// ================================================================================================================
T::group('XML signature wrapping (XSW)');

/** The signed assertion plus an attacker's unsigned one with another NameID, arranged by $arrange. */
function xsw(callable $arrange): string
{
    $d = signed_response();
    $orig = assertion_of($d);
    $evil = $orig->cloneNode(true);
    if (!$evil instanceof DOMElement) {
        throw new RuntimeException('clone failed');
    }
    $evil->setAttribute('ID', '_evil' . bin2hex(random_bytes(4)));
    foreach (iterator_to_array($evil->getElementsByTagNameNS(SSO_SAML_NS_DSIG, 'Signature')) as $sig) { $sig->parentNode->removeChild($sig); }
    $evil->getElementsByTagNameNS(NS_A, 'NameID')->item(0)->nodeValue = 'admin';
    $arrange($d, $orig, $evil);
    return b64($d);
}
$xsw = [
    'evil assertion before the signed one' => fn($d, $o, $e) => $o->parentNode->insertBefore($e, $o),
    'evil assertion after the signed one' => fn($d, $o, $e) => $o->parentNode->appendChild($e),
    'signed assertion moved into samlp:Extensions, evil one in its place' => function ($d, $o, $e) {
        $ext = $d->createElementNS(NS_P, 'samlp:Extensions');
        $o->parentNode->replaceChild($e, $o);
        $ext->appendChild($o);
        $d->documentElement->insertBefore($ext, $d->getElementsByTagNameNS(NS_P, 'Status')->item(0));
    },
    'evil assertion wrapping the signed one (in Advice)' => function ($d, $o, $e) {
        $adv = $d->createElementNS(NS_A, 'saml:Advice');
        $o->parentNode->replaceChild($e, $o);
        $adv->appendChild($o);
        $e->insertBefore($adv, $e->getElementsByTagNameNS(NS_A, 'AuthnStatement')->item(0));
    },
    'evil assertion with the signed one\'s ID, signed one hidden in the signature\'s Object' => function ($d, $o, $e) {
        $sig = $o->getElementsByTagNameNS(SSO_SAML_NS_DSIG, 'Signature')->item(0);
        $o->removeChild($sig);
        $e->setAttribute('ID', $o->getAttribute('ID'));
        $o->parentNode->replaceChild($e, $o);
        $obj = $d->createElementNS(SSO_SAML_NS_DSIG, 'ds:Object');
        $sig->appendChild($obj);
        $obj->appendChild($o);
        $e->insertBefore($sig, $e->getElementsByTagNameNS(NS_A, 'Subject')->item(0));
    },
    'evil assertion in another namespace prefix next to the signed one' => function ($d, $o, $e) {
        $x = $d->createElementNS(NS_A, 'saml2:Assertion');
        foreach ($e->attributes as $a) { $x->setAttribute($a->name, $a->value); }
        while ($e->firstChild) { $x->appendChild($e->firstChild); }
        $o->parentNode->insertBefore($x, $o);
    },
];
saml_reset();
foreach ($xsw as $name => $arrange) {
    begin();
    $resp = xsw($arrange);
    $r = sso_saml_complete(['SAMLResponse' => $resp]);
    T::ok(refused($r), "XSW: {$name}: refused ({$r['error']})");
    // The same response straight to php-saml, without this application's own one-assertion pre-check: refused too.
    $v = sso_saml_validate($resp, sso_saml_config(), $GLOBALS['pendingId']);
    T::ok($v['error'] !== '', "XSW: {$name}: php-saml alone refuses it as well");
}

// ================================================================================================================
T::group('KeyInfo is never a source of keys (xmlseclibs advisory GHSA-c6f7-963g-57x7)');

/** A valid signed response whose assertion signature KeyInfo is replaced by $fill(DOMDocument, KeyInfo). */
function keyinfo_response(callable $fill): string
{
    $d = signed_response();
    $ki = $d->getElementsByTagNameNS(SSO_SAML_NS_DSIG, 'KeyInfo')->item(0);
    while ($ki->firstChild) { $ki->removeChild($ki->firstChild); }
    $fill($d, $ki);
    return b64($d);
}
saml_reset();
begin();
$huge = keyinfo_response(function ($d, $ki) {
    $kv = $d->createElementNS(SSO_SAML_NS_DSIG, 'ds:KeyValue');
    $rsa = $d->createElementNS(SSO_SAML_NS_DSIG, 'ds:RSAKeyValue');
    $rsa->appendChild($d->createElementNS(SSO_SAML_NS_DSIG, 'ds:Modulus', base64_encode(str_repeat("\xff", 131072))));
    $rsa->appendChild($d->createElementNS(SSO_SAML_NS_DSIG, 'ds:Exponent', base64_encode(str_repeat("\xff", 4096))));
    $kv->appendChild($rsa);
    $ki->appendChild($kv);
});
$t0 = microtime(true);
$r = sso_saml_complete(['SAMLResponse' => $huge]);
T::ok(refused($r, 'KeyValue') && microtime(true) - $t0 < 5, 'a 1 Mbit RSAKeyValue in KeyInfo: refused before xmlseclibs could parse it');
T::ok(sso_saml_prepare_response($huge, [$idpCert])[0] === null, 'the pre-check refuses it on its own');
begin();
T::ok(refused(sso_saml_complete(['SAMLResponse' => keyinfo_response(function ($d, $ki) use ($evilCert) {
    $x = $d->createElementNS(SSO_SAML_NS_DSIG, 'ds:X509Data');
    $x->appendChild($d->createElementNS(SSO_SAML_NS_DSIG, 'ds:X509Certificate', preg_replace('/-----[A-Z ]+-----|\s+/', '', $evilCert)));
    $ki->appendChild($x);
})]), 'not configured'), 'a certificate in KeyInfo that is not configured: refused before parsing');
begin();
$r = sso_saml_complete(['SAMLResponse' => keyinfo_response(fn($d, $ki) => $ki->appendChild($d->createElementNS(SSO_SAML_NS_DSIG, 'ds:KeyName', 'idp-key')))]);
T::ok($r['ok'], 'KeyInfo with only a KeyName: accepted (the configured certificate verifies)');
begin();
$r = sso_saml_complete(['SAMLResponse' => keyinfo_response(fn($d, $ki) => null)]);
T::ok(refused($r, 'schema'), 'an empty KeyInfo (not schema-valid): refused');

// ================================================================================================================
T::group('Accounts and the second factor');

saml_reset();
db()->prepare('DELETE FROM sso_identities WHERE user_id = ?')->execute([$user['id']]);
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$user['id']]);
$r = flow(fn() => b64(signed_response()));
T::ok(refused($r) && $r['code'] === 'inactive', 'deactivated account: never linked or signed in');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$user['id']]);
T::eq('no_account', flow(fn() => b64(signed_response(['nameid' => 'unknown-1', 'email' => 'nobody@corp.example.com'])))['code'],
    'unknown identity and auto-provisioning off: no account');
saml_reset(['auto_provision' => 1, 'role_map' => "noc = technician\nadmins = admin"]);
$r = flow(fn() => b64(signed_response(['nameid' => '__samlprov1', 'email' => '__samlprov1@corp.example.com', 'groups' => ['NOC', 'Admins']])));
$p = db()->query("SELECT * FROM users WHERE email = '__samlprov1@corp.example.com'")->fetch(PDO::FETCH_ASSOC);
T::ok($r['ok'] && $p && $p['role'] === 'admin', 'auto-provisioned; the most privileged mapped group wins');
db()->exec("DELETE FROM users WHERE email = '__samlprov1@corp.example.com'");

$totpUser = saml_mk_user('technician', ['email' => 'mfa.user@corp.example.com', 'totp_secret' => bin2hex(random_bytes(16))]);
saml_reset();
$r = flow(fn() => b64(signed_response(['nameid' => 'mfa-1', 'email' => 'mfa.user@corp.example.com'])));
T::ok($r['ok'] && $r['redirect'] === '/verify2fa.php' && (int)($_SESSION['pending_2fa_user_id'] ?? 0) === $totpUser['id'] && !isset($_SESSION['user_id']),
    'account with TOTP: the local second factor is still due by default');
$mfaCtx = 'http://schemas.microsoft.com/claims/multipleauthn';
saml_reset(['mfa_mode' => 'idp_authn_context', 'mfa_contexts' => $mfaCtx]);
$r = flow(fn() => b64(signed_response(['nameid' => 'mfa-1', 'email' => 'mfa.user@corp.example.com'])));
T::ok($r['redirect'] === '/verify2fa.php', 'IdP mode, but the AuthnContextClassRef is not a listed multi-factor one: TOTP still due');
$r = flow(fn() => b64(signed_response(['nameid' => 'mfa-1', 'authn_context' => $mfaCtx])));
T::ok($r['ok'] && $r['redirect'] === '/dashboard.php' && !empty($_SESSION['mfa_via_idp']) && sso_session_idp_mfa_accepted(),
    'IdP mode with a listed AuthnContextClassRef: the IdP sign-in counts as the second factor');
saml_set(['mfa_mode' => 'local_totp']);
T::ok(!sso_session_idp_mfa_accepted(), 'switching the mode back withdraws that at the next request');

// Lockout.
saml_reset();
$GLOBALS['keepAttempts'] = true;
for ($i = 0; $i < MAX_LOGIN_ATTEMPTS; $i++) {
    flow(fn() => b64(signed_response(['audience' => 'x'])));
}
T::eq('locked', flow(fn() => b64(signed_response()))['code'], 'after ' . MAX_LOGIN_ATTEMPTS . ' failures from one address even a valid response is refused');
$GLOBALS['keepAttempts'] = false;

// ================================================================================================================
T::group('Pages');

saml_reset();
$r = call_endpoint('saml_acs.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::ok(in_array($r['status'], [302, 303], true), 'saml_acs.php GET: redirected, nothing processed');
$payload = b64(signed_response());
$r = call_endpoint('saml_acs.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'post' => ['SAMLResponse' => $payload, 'RelayState' => '"><script>x</script>']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'name="opnmgr_relay" value="1"') && str_contains($r['body'], htmlspecialchars($payload, ENT_QUOTES))
    && !str_contains($r['body'], '<script>x') && str_contains($r['body'], '/assets/js/saml_relay.js'),
    'saml_acs.php cross-site POST: only a relay form back to this site (RelayState not echoed)');
$r = call_endpoint('saml_acs.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'post' => ['SAMLResponse' => '<xml>']]);
T::ok(in_array($r['status'], [302, 303], true), 'saml_acs.php: a value that is not base64 is not echoed');
$r = call_endpoint('saml_acs.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'post' => ['SAMLResponse' => $payload, 'opnmgr_relay' => '1']]);
$a = last_audit('auth.saml.login');
T::ok(in_array($r['status'], [302, 303], true) && $a !== null && (int)$a['success'] === 0 && str_contains((string)$a['message'], 'no SAML sign-in'),
    'saml_acs.php relay POST without a pending request (forged, login CSRF): refused and audited');
$acs = (string)file_get_contents(TEST_ROOT . '/saml_acs.php');
T::ok(strpos($acs, "'opnmgr_relay'") < strpos($acs, "inc/bootstrap.php"), 'saml_acs.php: the cross-site step returns before the session starts');
$r = call_endpoint('saml_login.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::ok(in_array($r['status'], [302, 303], true), 'saml_login.php GET: redirected, nothing started');
$r = call_endpoint('saml_login.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'post' => ['csrf_token' => 'forged']]);
$a = last_audit('auth.saml.login');
T::ok(in_array($r['status'], [302, 303], true) && $a !== null && str_contains((string)$a['message'], 'CSRF'), 'saml_login.php with a forged CSRF token: refused and audited');
$r = call_endpoint('saml_metadata.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'entityID="' . SP . '"'), 'saml_metadata.php: served while SAML is enabled');
saml_set(['enabled' => 0]);
$r = call_endpoint('saml_metadata.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::eq(404, $r['status'], 'saml_metadata.php: 404 to anonymous visitors while SAML is disabled');
$r = call_endpoint('login.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'saml-sign-in'), 'login.php: no SAML button while disabled');
saml_set(['enabled' => 1, 'label' => 'Corp <IdP>']);
$r = call_endpoint('login.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'id="saml-sign-in"') && str_contains($r['body'], 'Corp &lt;IdP&gt;'), 'login.php: the SAML button when enabled, label escaped');

$adminId = saml_mk_user('admin')['id'];
$restoreMfa = db()->query("SELECT value FROM settings WHERE name = 'require_mfa_for_admins'")->fetchColumn();
db()->exec("INSERT INTO settings (name, value) VALUES ('require_mfa_for_admins', '0') ON DUPLICATE KEY UPDATE value = '0'");
$admin = ['user_id' => $adminId, 'username' => (string)db()->query('SELECT username FROM users WHERE id = ' . $adminId)->fetchColumn(), 'role' => 'admin',
          'initiated' => true, 'csrf_token' => 'tok', 'login_time' => time(), 'created_at' => time(), 'last_activity' => time(),
          'last_regenerated' => time(), 'ip_address' => SAML_TEST_IP, 'user_agent' => ''];
$r = call_endpoint('sso_settings.php', ['method' => 'GET', 'remote_addr' => SAML_TEST_IP, 'session' => $admin, 'get' => ['tab' => 'saml']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'value="saml_save"') && str_contains($r['body'], htmlspecialchars(ACS)), 'settings SAML tab renders with the ACS URL');
$metadata = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp2.example.test/md">'
    . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'
    . preg_replace('/-----[A-Z ]+-----|\s+/', '', $idpCert) . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
    . '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp2.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>';
$r = call_endpoint('sso_settings.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'session' => $admin,
    'post' => ['csrf' => 'tok', 'action' => 'saml_save', 'enabled' => '1', 'idp_metadata' => $metadata, 'base_url' => MGR, 'role_map' => 'noc = technician']]);
$c = sso_saml_config();
T::ok(in_array($r['status'], [302, 303], true) && $c['idp_entity_id'] === 'https://idp2.example.test/md' && $c['idp_sso_url'] === 'https://idp2.example.test/sso'
    && count($c['idp_certs']) === 1 && $c['enabled'], 'pasted IdP metadata fills entity ID, sign-in URL and certificate');
$r = call_endpoint('sso_settings.php', ['method' => 'POST', 'remote_addr' => SAML_TEST_IP, 'session' => $admin,
    'post' => ['csrf' => 'tok', 'action' => 'saml_save', 'enabled' => '1', 'idp_entity_id' => IDP, 'idp_sso_url' => IDP_SSO, 'idp_cert' => $weakCert, 'base_url' => MGR]]);
T::ok($r['status'] === 200 && str_contains($r['body'], '2048') && sso_saml_config()['idp_entity_id'] === 'https://idp2.example.test/md', 'a 1024-bit IdP certificate: refused, nothing saved');
db()->prepare("INSERT INTO settings (name, value) VALUES ('require_mfa_for_admins', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$restoreMfa === false ? '1' : $restoreMfa]);
if ($restoreMfa === false) {
    db()->exec("DELETE FROM settings WHERE name = 'require_mfa_for_admins'");
}

// ================================================================================================================
T::group('Dependencies: the xmlseclibs fix is installed and its exception is gone (3.152.0)');

$composer = json_decode((string)file_get_contents(TEST_ROOT . '/composer.json'), true);
T::eq([], array_keys($composer['config']['audit']['ignore'] ?? []), 'composer audit ignores no advisory');
T::ok(!str_contains((string)file_get_contents(TEST_ROOT . '/osv-scanner.toml'), '[[IgnoredVulns]]')
    && !str_contains((string)file_get_contents(TEST_ROOT . '/.github/workflows/ci.yml'), 'allow-ghsas'), 'nor do OSV-Scanner and the dependency review');
$xmlsec = (string)\Composer\InstalledVersions::getPrettyVersion('robrichards/xmlseclibs');
T::ok(version_compare($xmlsec, '5.0.3', '>='), "robrichards/xmlseclibs {$xmlsec} has the fix for GHSA-c6f7-963g-57x7 (5.0.3)");

exit(T::summary());
