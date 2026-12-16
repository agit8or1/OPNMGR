<?php
/**
 * Single sign-on with OpenID Connect (security.sso, inc/sso_oidc.php, docs/SSO.md).
 *
 * A fake identity provider is built here: fresh RSA and EC keys, a discovery document, a JWK set and a token
 * endpoint that checks the client secret, the redirect URI and the PKCE verifier and issues each code once. It is
 * reached through the transport seam $GLOBALS['OPNMGR_SSO_TRANSPORT'], after the same URL validation and address
 * pinning as the real transport. Everything else is the real code: discovery checks, the openssl JWS verifier, the
 * claim checks, replay protection, account resolution, the session and the audit log.
 *
 * The verifier is also checked against the published vectors of RFC 7515 (A.2 RS256, A.3 ES256).
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_sso && DB_NAME=opnsense_fw_test_sso php tests/sso_oidc_test.php
 */

// session_regenerate_id() refuses once output has been sent, so this suite's output is buffered until the end
// (the shutdown handler prints it) and the session fixation checks can see the id change.
ob_start();
session_save_path(sys_get_temp_dir());

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/sso_oidc.php';

const ISS = 'https://idp.example.com/realms/staff';
const CLIENT = 'opnmgr-test-client';
const REDIRECT = 'https://manager.example.com/sso_callback.php';
const TEST_IP = '203.0.113.77';

$_SERVER['REMOTE_ADDR'] = TEST_IP;
$_SERVER['HTTP_USER_AGENT'] = 'sso-test';
$clientSecret = 'test-client-secret-' . bin2hex(random_bytes(8));  // gitleaks:allow (random per run)

$made = [];
$savedSso = db()->query("SELECT name, value FROM settings WHERE name LIKE 'sso\\_oidc\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$made, $savedSso) {
    foreach ($made as $id) {
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
    }
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_ssoprov%'");
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_oidc\\_%'");
    foreach ($savedSso as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    db()->exec('DELETE FROM sso_oidc_replay');
    db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute([TEST_IP]);
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
});
db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute([TEST_IP]);

// --- the fake identity provider ---------------------------------------------------------------------------------

function b64u(string $b): string { return rtrim(strtr(base64_encode($b), '+/', '-_'), '='); }

/** ECDSA DER signature -> JOSE r||s. */
function der_to_raw(string $der, int $len): string
{
    $o = 2;
    if (ord($der[1]) & 0x80) { $o += ord($der[1]) & 0x7f; }
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        $l = ord($der[$o + 1]);
        $int = ltrim(substr($der, $o + 2, $l), "\0");
        $out .= str_pad($int, $len, "\0", STR_PAD_LEFT);
        $o += 2 + $l;
    }
    return $out;
}

final class FakeIdp
{
    public array $keys = [];          // kid => [alg, OpenSSLAsymmetricKey private]
    public array $jwks = ['keys' => []];
    public array $codes = [];
    public array $discovery;
    public string $signKid = 'rsa1';
    /** @var callable|null fn(array $claims): array */
    public $claimHook = null;
    public ?string $forceToken = null;
    public array $log = [];
    public string $lastToken = '';

    public function __construct(public string $secret)
    {
        $rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $d = openssl_pkey_get_details($rsa);
        $this->keys['rsa1'] = ['RS256', $rsa];
        $this->jwks['keys'][] = ['kty' => 'RSA', 'kid' => 'rsa1', 'use' => 'sig', 'alg' => 'RS256', 'n' => b64u($d['rsa']['n']), 'e' => b64u($d['rsa']['e'])];
        $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $d = openssl_pkey_get_details($ec);
        $this->keys['ec1'] = ['ES256', $ec];
        $this->jwks['keys'][] = ['kty' => 'EC', 'kid' => 'ec1', 'crv' => 'P-256', 'x' => b64u(str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT)), 'y' => b64u(str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT))];
        $this->discovery = [
            'issuer' => ISS, 'authorization_endpoint' => ISS . '/protocol/openid-connect/auth',
            'token_endpoint' => ISS . '/protocol/openid-connect/token', 'jwks_uri' => ISS . '/protocol/openid-connect/certs',
            'code_challenge_methods_supported' => ['S256'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
        ];
    }

    public function sign(array $claims, ?string $kid = null, ?array $header = null, $key = null): string
    {
        $kid ??= $this->signKid;
        [$alg, $priv] = $this->keys[$kid];
        $h = $header ?? ['alg' => $alg, 'typ' => 'JWT', 'kid' => $kid];
        $input = b64u(json_encode($h)) . '.' . b64u(json_encode($claims));
        openssl_sign($input, $sig, $key ?? $priv, OPENSSL_ALGO_SHA256);
        if ($alg === 'ES256') { $sig = der_to_raw($sig, 32); }
        return $input . '.' . b64u($sig);
    }

    /** What the browser does at the provider: the user signs in, the provider redirects back with a code. */
    public function authorize(string $url, array $claims): array
    {
        parse_str((string)parse_url($url, PHP_URL_QUERY), $q);
        $code = b64u(random_bytes(16));
        $this->codes[$code] = ['q' => $q, 'claims' => $claims, 'used' => false];
        return ['code' => $code, 'state' => $q['state'] ?? ''];
    }

    public function transport(string $method, string $url, array $headers, ?string $body): array
    {
        $this->log[] = [$method, $url, $headers, $body];
        if ($method === 'GET' && $url === ISS . '/.well-known/openid-configuration') {
            return ['status' => 200, 'body' => json_encode($this->discovery)];
        }
        if ($method === 'GET' && $url === $this->discovery['jwks_uri']) {
            return ['status' => 200, 'body' => json_encode($this->jwks)];
        }
        if ($method === 'POST' && $url === $this->discovery['token_endpoint']) {
            parse_str((string)$body, $f);
            $auth = '';
            foreach ($headers as $hd) { if (stripos($hd, 'Authorization: Basic ') === 0) { $auth = base64_decode(substr($hd, 21)); } }
            if ($auth !== rawurlencode(CLIENT) . ':' . rawurlencode($this->secret)) {
                return ['status' => 401, 'body' => '{"error":"invalid_client"}'];
            }
            $c = $this->codes[$f['code'] ?? ''] ?? null;
            if ($c === null || $c['used']) {
                return ['status' => 400, 'body' => '{"error":"invalid_grant"}'];
            }
            $this->codes[$f['code']]['used'] = true;
            // PKCE (RFC 7636 4.6): S256 of the verifier must equal the challenge sent to the authorization endpoint.
            if (($c['q']['code_challenge_method'] ?? '') !== 'S256'
                || b64u(hash('sha256', (string)($f['code_verifier'] ?? ''), true)) !== ($c['q']['code_challenge'] ?? '')) {
                return ['status' => 400, 'body' => '{"error":"invalid_grant","error_description":"PKCE"}'];
            }
            if (($f['redirect_uri'] ?? '') !== ($c['q']['redirect_uri'] ?? '-')) {
                return ['status' => 400, 'body' => '{"error":"invalid_grant"}'];
            }
            $now = time();
            $claims = $c['claims'] + ['iss' => ISS, 'aud' => CLIENT, 'iat' => $now, 'exp' => $now + 300, 'nonce' => $c['q']['nonce'] ?? ''];
            if ($this->claimHook) { $claims = ($this->claimHook)($claims); }
            $tok = $this->forceToken ?? $this->sign($claims);
            $this->lastToken = $tok;
            return ['status' => 200, 'body' => json_encode(['access_token' => 'at', 'token_type' => 'Bearer', 'id_token' => $tok])];
        }
        return ['status' => 404, 'body' => ''];
    }
}

$idp = new FakeIdp($clientSecret);
$GLOBALS['OPNMGR_SSO_TRANSPORT'] = fn($m, $u, $h, $b) => $idp->transport($m, $u, $h, $b);
$resolveTo = '100.0.0.1';   // public (not special-use) address: the pinning check passes; the seam means no connection
$GLOBALS['OPNMGR_INTEGRATION_RESOLVER'] = function ($host) use (&$resolveTo) { return [$resolveTo]; };

function sso_set(array $s): void
{
    foreach ($s as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute(['sso_oidc_' . $k, (string)$v]);
    }
}
function sso_reset(): void
{
    global $clientSecret, $idp, $resolveTo;
    db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_oidc\\_%'");
    save_secret_setting('sso_oidc_client_secret', $clientSecret);
    sso_set(['enabled' => 1, 'issuer' => ISS, 'client_id' => CLIENT, 'redirect_uri' => REDIRECT]);
    db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute([TEST_IP]);
    $idp->claimHook = null;
    $idp->forceToken = null;
    $idp->signKid = 'rsa1';
    $resolveTo = '100.0.0.1';
    $_SERVER['REMOTE_ADDR'] = TEST_IP;
}

function sso_mk_user(string $role, array $extra = []): array
{
    global $made;
    $name = '__sso_' . $role . '_' . bin2hex(random_bytes(3));
    $row = $extra + ['email' => $name . '@corp.example.com', 'is_active' => 1, 'totp_secret' => null];
    db()->prepare('INSERT INTO users (username, password, role, email, is_active, totp_secret) VALUES (?,?,?,?,?,?)')
        ->execute([$name, password_hash('correct horse', PASSWORD_DEFAULT), $role, $row['email'], $row['is_active'], $row['totp_secret']]);
    $id = (int)db()->lastInsertId();
    $made[] = $id;
    return ['id' => $id, 'username' => $name, 'email' => $row['email'], 'role' => $role];
}
function user_row(int $id): array
{
    $s = db()->prepare('SELECT * FROM users WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}

/** A whole sign-in: start, the provider's redirect, the callback. $mutate can change the callback query. */
function sso_flow(array $claims, ?callable $mutate = null): array
{
    global $idp;
    $_SESSION = ['initiated' => true];
    $start = sso_oidc_begin();
    if (!$start['ok']) {
        return ['ok' => false, 'code' => 'begin:' . $start['code'], 'error' => $start['error'], 'redirect' => '', 'user_id' => null, 'start' => $start];
    }
    $q = $idp->authorize($start['url'], $claims);
    if ($mutate) { $q = $mutate($q); }
    return sso_oidc_complete($q) + ['start' => $start, 'query' => $q];
}
function last_audit(string $action): ?array
{
    $s = db()->prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1');
    $s->execute([$action]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}

// ================================================================================================================
T::group('JWS verifier against RFC 7515 vectors');

$rfcPayload = 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
$rfcRsa = ['kty' => 'RSA', 'e' => 'AQAB', 'n' => 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ'];
$rfcRs256 = 'eyJhbGciOiJSUzI1NiJ9.' . $rfcPayload . '.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw';
$rfcEc = ['kty' => 'EC', 'crv' => 'P-256', 'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', 'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0'];
$rfcEs256 = 'eyJhbGciOiJFUzI1NiJ9.' . $rfcPayload . '.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';

$v = sso_oidc_jws_verify($rfcRs256, ['keys' => [$rfcRsa]]);
T::ok($v['ok'] && $v['claims']['iss'] === 'joe' && $v['claims']['exp'] === 1300819380, 'RFC 7515 A.2 (RS256) verifies and decodes');
$v = sso_oidc_jws_verify($rfcEs256, ['keys' => [$rfcEc]]);
T::ok($v['ok'] && $v['claims']['iss'] === 'joe', 'RFC 7515 A.3 (ES256) verifies and decodes');
$tampered = 'eyJhbGciOiJSUzI1NiJ9.' . b64u('{"iss":"joe","exp":1300819381}') . '.' . explode('.', $rfcRs256)[2];
T::ok(!sso_oidc_jws_verify($tampered, ['keys' => [$rfcRsa]])['ok'], 'RS256: a changed payload fails');
$flip = explode('.', $rfcEs256);
$flip[2] = b64u(substr_replace(sso_oidc_b64url_decode($flip[2]), chr(ord(sso_oidc_b64url_decode($flip[2])[5]) ^ 1), 5, 1));
T::ok(!sso_oidc_jws_verify(implode('.', $flip), ['keys' => [$rfcEc]])['ok'], 'ES256: a changed signature fails');
T::ok(!sso_oidc_jws_verify($rfcRs256, ['keys' => [$rfcEc]])['ok'], 'RS256 token with only an EC key: refused');
T::ok(!sso_oidc_jws_verify($rfcEs256, ['keys' => [$rfcRsa]])['ok'], 'ES256 token with only an RSA key: refused');
$badCurve = $rfcEc;
$badCurve['y'] = 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI6a0';   // one byte of y changed
T::ok(!sso_oidc_jws_verify($rfcEs256, ['keys' => [$badCurve]])['ok'], 'EC key whose point is not on the curve: refused');
T::ok(!sso_oidc_jws_verify($rfcRs256, ['keys' => [$rfcRsa + ['use' => 'enc']]])['ok'], 'key marked use=enc: refused');
T::ok(!sso_oidc_jws_verify($rfcRs256, ['keys' => [$rfcRsa + ['alg' => 'RS512']]])['ok'], 'key declared for another alg: refused');

// Algorithm confusion: alg none, and HS256 keyed with the provider's public key.
$none = b64u('{"alg":"none"}') . '.' . $rfcPayload . '.';
T::ok(!sso_oidc_jws_verify($none, ['keys' => [$rfcRsa]])['ok'], 'alg none: refused');
$pem = openssl_pkey_get_details(sso_oidc_jwk_public_key($rfcRsa, 'RS256')[0])['key'];
$hsInput = b64u('{"alg":"HS256"}') . '.' . $rfcPayload;
$hs = $hsInput . '.' . b64u(hash_hmac('sha256', $hsInput, $pem, true));
$r = sso_oidc_jws_verify($hs, ['keys' => [$rfcRsa]]);
T::ok(!$r['ok'] && str_contains($r['error'], 'HS256'), 'HS256 signed with the public key (algorithm confusion): refused');
$weak = openssl_pkey_get_details(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]));
T::ok(sso_oidc_jwk_public_key(['kty' => 'RSA', 'n' => b64u($weak['rsa']['n']), 'e' => b64u($weak['rsa']['e'])], 'RS256')[0] === null, 'RSA key under 2048 bits: refused');
T::ok(sso_oidc_b64url_decode('ab+c') === null && sso_oidc_b64url_decode('abc=') === null && sso_oidc_b64url_decode('AB') === null,
    'base64url decoding is strict (alphabet, no padding, canonical trailing bits)');

// ================================================================================================================
T::group('Valid sign-in (RS256 and ES256)');

sso_reset();
$tech = sso_mk_user('technician');
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')
    ->execute([ISS, 'sub-tech', sso_oidc_link_key(ISS, 'sub-tech'), $tech['id']]);
if (session_status() !== PHP_SESSION_ACTIVE) { @session_start(); }
$sidBefore = session_id();
$r = sso_flow(['sub' => 'sub-tech']);
T::ok($r['ok'] && $r['redirect'] === '/dashboard.php', 'a linked identity signs in (' . ($r['error'] ?: 'ok') . ')');
T::eq((int)$tech['id'], (int)($_SESSION['user_id'] ?? 0), 'the session is the linked account');
T::eq('oidc', $_SESSION['auth_method'] ?? null, 'the session records how it signed in');
T::ok($sidBefore !== '' && session_id() !== $sidBefore, 'the session id was regenerated (fixation)');
T::ok(!isset($_SESSION['sso_oidc_pending']), 'the pending sign-in is gone');
auth_sync_session(true);
T::ok(isLoggedIn(), 'isLoggedIn() accepts the session');
$a = last_audit('auth.sso.login');
T::ok($a !== null && (int)$a['success'] === 1 && (int)$a['user_id'] === $tech['id'], 'success is audited for the account');

$start = $r['start']['url'];
parse_str((string)parse_url($start, PHP_URL_QUERY), $aq);
T::ok(($aq['code_challenge_method'] ?? '') === 'S256' && strlen($aq['code_challenge'] ?? '') === 43, 'PKCE: S256 challenge sent');
T::ok(strlen($aq['state'] ?? '') >= 43 && strlen($aq['nonce'] ?? '') >= 43 && $aq['state'] !== $aq['nonce'], 'state and nonce are fresh 256-bit values');
T::ok(($aq['redirect_uri'] ?? '') === REDIRECT && ($aq['client_id'] ?? '') === CLIENT && str_contains($aq['scope'] ?? '', 'openid'), 'authorization request carries client, redirect URI and openid scope');
$tokenCall = array_values(array_filter($idp->log, fn($l) => $l[0] === 'POST'));
T::ok($tokenCall && !str_contains((string)end($tokenCall)[3], $clientSecret), 'client secret goes in the Authorization header, not the body');

$idp->signKid = 'ec1';
$r = sso_flow(['sub' => 'sub-tech']);
T::ok($r['ok'], 'an ES256-signed ID token signs in (' . ($r['error'] ?: 'ok') . ')');

// ================================================================================================================
T::group('ID token checks');

sso_reset();
$cases = [
    'bad signature (another key, same kid)' => function () use ($idp) {
        $other = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $idp->claimHook = function ($c) use ($idp, $other) { $idp->forceToken = $idp->sign($c, 'rsa1', null, $other); return $c; };
    },
    'wrong audience' => fn() => $idp->claimHook = fn($c) => ['aud' => 'someone-else'] + $c,
    'wrong issuer' => fn() => $idp->claimHook = fn($c) => ['iss' => 'https://evil.example.net'] + $c,
    'several audiences without azp' => fn() => $idp->claimHook = fn($c) => ['aud' => [CLIENT, 'other']] + $c,
    'azp names another client' => fn() => $idp->claimHook = fn($c) => ['azp' => 'other'] + $c,
    'expired' => fn() => $idp->claimHook = fn($c) => ['exp' => time() - 120] + $c,
    'expired just past the skew allowance' => fn() => $idp->claimHook = fn($c) => ['exp' => time() - SSO_OIDC_DEFAULT_SKEW] + $c,
    'issued in the future' => fn() => $idp->claimHook = fn($c) => ['iat' => time() + 600] + $c,
    'issued too long ago' => fn() => $idp->claimHook = fn($c) => ['iat' => time() - 3600] + $c,
    'not yet valid (nbf)' => fn() => $idp->claimHook = fn($c) => $c + ['nbf' => time() + 600],
    'nonce mismatch' => fn() => $idp->claimHook = fn($c) => ['nonce' => 'not-the-nonce'] + $c,
    'no nonce' => fn() => $idp->claimHook = function ($c) { unset($c['nonce']); return $c; },
    'no exp' => fn() => $idp->claimHook = function ($c) { unset($c['exp']); return $c; },
    'alg none' => fn() => $idp->claimHook = function ($c) use ($idp) { $idp->forceToken = b64u('{"alg":"none"}') . '.' . b64u(json_encode($c)) . '.'; return $c; },
    'unknown kid' => fn() => $idp->claimHook = function ($c) use ($idp) {
        $idp->forceToken = $idp->sign($c, 'rsa1', ['alg' => 'RS256', 'kid' => 'nope']); return $c; },
];
foreach ($cases as $what => $setup) {
    sso_reset();
    $setup();
    $r = sso_flow(['sub' => 'sub-tech']);
    T::ok(!$r['ok'] && $r['code'] === 'token' && !isset($_SESSION['user_id']), "{$what}: refused ({$r['error']})");
}
sso_reset();
$idp->claimHook = fn($c) => ['exp' => time() - 30] + $c;
$r = sso_flow(['sub' => 'sub-tech']);
T::ok($r['ok'], 'expired 30 s ago, within the 60 s clock skew: accepted');
sso_reset();
sso_set(['clock_skew' => 100000]);
T::eq(SSO_OIDC_MAX_SKEW, sso_oidc_config()['clock_skew'], 'the clock skew setting is capped at ' . SSO_OIDC_MAX_SKEW . ' s');
$a = last_audit('auth.sso.login');
sso_reset();
$idp->claimHook = fn($c) => ['aud' => 'someone-else'] + $c;
sso_flow(['sub' => 'sub-tech']);
$a = last_audit('auth.sso.login');
T::ok($a !== null && (int)$a['success'] === 0 && str_contains((string)$a['message'], 'audience'), 'a refusal is audited with the reason');

// ================================================================================================================
T::group('State, CSRF, replay and PKCE');

sso_reset();
$r = sso_flow(['sub' => 'sub-tech'], fn($q) => ['state' => 'forged'] + $q);
T::ok(!$r['ok'] && $r['code'] === 'state', 'state mismatch: refused');
$r = sso_flow(['sub' => 'sub-tech'], function ($q) { unset($q['state']); return $q; });
T::ok(!$r['ok'] && $r['code'] === 'state', 'no state: refused');
// Login CSRF: a callback the victim did not start (no pending sign-in in this session).
$_SESSION = ['initiated' => true];
$r = sso_oidc_complete(['code' => 'attacker-code', 'state' => 'attacker-state']);
T::ok(!$r['ok'] && $r['code'] === 'state' && !isset($_SESSION['user_id']), 'callback without a sign-in started in this session: refused');

sso_reset();
$_SESSION = ['initiated' => true];
$start = sso_oidc_begin();
$q = $idp->authorize($start['url'], ['sub' => 'sub-tech']);
$saved = $_SESSION['sso_oidc_pending'];
$first = sso_oidc_complete($q);
T::ok($first['ok'], 'first use of the callback signs in');
$_SESSION = ['initiated' => true];
$second = sso_oidc_complete($q);
T::ok(!$second['ok'] && $second['code'] === 'state', 'the same callback again: refused (state is single use)');
// Replay of the same ID token into a fresh, legitimately started sign-in (e.g. a captured token).
$_SESSION = ['initiated' => true, 'sso_oidc_pending' => $saved];
$idp->forceToken = $idp->lastToken;
$q2 = $idp->authorize(sso_oidc_begin()['url'], []);
$_SESSION['sso_oidc_pending']['nonce'] = $saved['nonce'];   // even with the nonce it was issued for
$r = sso_oidc_complete($q2);
T::ok(!$r['ok'] && $r['code'] === 'token' && str_contains($r['error'], 'already used'), 'an ID token accepted once is never accepted again');

sso_reset();
$_SESSION = ['initiated' => true];
$start = sso_oidc_begin();
$q = $idp->authorize($start['url'], ['sub' => 'sub-tech']);
$_SESSION['sso_oidc_pending']['verifier'] = sso_oidc_b64url_encode(random_bytes(48));
$r = sso_oidc_complete($q);
T::ok(!$r['ok'] && $r['code'] === 'provider', 'PKCE: a verifier that does not match the challenge gets no token');
sso_reset();
$_SESSION = ['initiated' => true];
$start = sso_oidc_begin();
$q = $idp->authorize($start['url'], ['sub' => 'sub-tech']);
$_SESSION['sso_oidc_pending']['started'] = time() - SSO_OIDC_PENDING_TTL - 1;
T::ok(sso_oidc_complete($q)['code'] === 'state', 'a sign-in older than ' . SSO_OIDC_PENDING_TTL . ' s: refused');
sso_reset();
$_SESSION = ['initiated' => true];
$q = $idp->authorize(sso_oidc_begin()['url'], ['sub' => 'sub-tech']);
$_SERVER['REMOTE_ADDR'] = '203.0.113.99';
T::ok(sso_oidc_complete($q)['code'] === 'state', 'a callback from another address: refused');
db()->prepare('DELETE FROM login_attempts WHERE ip_address = ?')->execute(['203.0.113.99']);
sso_reset();
$r = sso_flow(['sub' => 'sub-tech'], fn($q) => ['error' => 'access_denied', 'state' => $q['state']]);
T::ok(!$r['ok'] && $r['code'] === 'denied', 'an error from the provider: refused');
$r = sso_flow(['sub' => 'sub-tech'], fn($q) => ['iss' => 'https://evil.example.net'] + $q);
T::ok(!$r['ok'] && $r['code'] === 'state', 'authorization response naming another issuer (RFC 9207): refused');

// ================================================================================================================
T::group('Discovery and outbound requests');

sso_reset();
$idp->discovery['code_challenge_methods_supported'] = ['plain'];
T::ok(str_contains(sso_flow(['sub' => 'sub-tech'])['error'], 'PKCE'), 'a provider without PKCE S256: refused');
$idp->discovery['code_challenge_methods_supported'] = ['S256'];
$idp->discovery['issuer'] = 'https://other.example.com';
T::ok(sso_flow(['sub' => 'sub-tech'])['code'] === 'begin:provider', 'discovery naming another issuer: refused');
$idp->discovery['issuer'] = ISS;
$idp->discovery['token_endpoint'] = 'http://idp.example.com/token';
T::ok(sso_flow(['sub' => 'sub-tech'])['code'] === 'begin:provider', 'an endpoint that is not https: refused');
$idp->discovery['token_endpoint'] = ISS . '/protocol/openid-connect/token';
sso_set(['issuer' => 'http://idp.example.com/realms/staff']);
T::ok(sso_flow(['sub' => 'sub-tech'])['code'] === 'begin:provider', 'an http issuer: refused');
sso_reset();
$resolveTo = '10.1.2.3';
$r = sso_flow(['sub' => 'sub-tech']);
T::ok($r['code'] === 'begin:provider' && str_contains($r['error'], 'blocked'), 'a provider on a private address: refused by default (SSRF)');
sso_set(['allow_internal' => 1]);
T::ok(sso_flow(['sub' => 'sub-tech'])['ok'], 'and allowed once the administrator says the provider is internal');
sso_reset();
$resolveTo = '169.254.169.254';
T::ok(sso_flow(['sub' => 'sub-tech'])['code'] === 'begin:provider', 'cloud metadata address: refused');
sso_reset();
$idp->discovery['token_endpoint_auth_methods_supported'] = ['client_secret_post'];
T::eq('client_secret_post', sso_oidc_token_auth_method($idp->discovery), 'a provider that only takes client_secret_post gets it');
$idp->discovery['token_endpoint_auth_methods_supported'] = ['client_secret_basic'];

// ================================================================================================================
T::group('Accounts: linking, disabled users, auto-provisioning, roles');

sso_reset();
$byMail = sso_mk_user('readonly', ['email' => 'Pat.Smith@corp.example.com']);
$r = sso_flow(['sub' => 'sub-pat', 'email' => 'pat.smith@corp.example.com', 'email_verified' => true]);
$row = user_row($byMail['id']);
T::ok($r['ok'] && (int)$r['user_id'] === $byMail['id'], 'a verified e-mail address links the existing account');
T::ok($row['oidc_subject'] === 'sub-pat' && $row['oidc_issuer'] === ISS && $row['oidc_link_key'] === sso_oidc_link_key(ISS, 'sub-pat'), 'the sub is recorded on the account');
T::ok(last_audit('auth.sso.link') !== null && (int)last_audit('auth.sso.link')['user_id'] === $byMail['id'], 'linking is audited');
$r = sso_flow(['sub' => 'sub-pat', 'email' => 'changed@corp.example.com', 'email_verified' => true]);
T::ok($r['ok'] && (int)$r['user_id'] === $byMail['id'], 'once linked, the sub decides (the e-mail may change)');

$unverified = sso_mk_user('technician', ['email' => 'unverified@corp.example.com']);
$r = sso_flow(['sub' => 'sub-unv', 'email' => 'unverified@corp.example.com', 'email_verified' => false]);
T::ok(!$r['ok'] && $r['code'] === 'no_account' && user_row($unverified['id'])['oidc_link_key'] === null, 'an unverified e-mail address links nothing');
$other = sso_mk_user('technician', ['email' => 'taken@corp.example.com']);
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')->execute([ISS, 'sub-a', sso_oidc_link_key(ISS, 'sub-a'), $other['id']]);
$r = sso_flow(['sub' => 'sub-b', 'email' => 'taken@corp.example.com', 'email_verified' => true]);
T::ok(!$r['ok'] && $r['code'] === 'linked', 'an account linked to another identity is not re-linked by e-mail');
sso_set(['link_by_email' => 0]);
$plain = sso_mk_user('technician', ['email' => 'nolink@corp.example.com']);
$r = sso_flow(['sub' => 'sub-nolink', 'email' => 'nolink@corp.example.com', 'email_verified' => true]);
T::ok(!$r['ok'] && user_row($plain['id'])['oidc_link_key'] === null, 'e-mail linking can be turned off');

sso_reset();
$off = sso_mk_user('technician', ['email' => 'gone@corp.example.com', 'is_active' => 0]);
$r = sso_flow(['sub' => 'sub-gone', 'email' => 'gone@corp.example.com', 'email_verified' => true]);
T::ok(!$r['ok'] && $r['code'] === 'inactive' && user_row($off['id'])['oidc_link_key'] === null, 'a disabled account is never linked');
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$tech['id']]);
$r = sso_flow(['sub' => 'sub-tech']);
T::ok(!$r['ok'] && $r['code'] === 'inactive' && !isset($_SESSION['user_id']), 'a linked account that was disabled cannot sign in');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$tech['id']]);

sso_reset();
$before = (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn();
$r = sso_flow(['sub' => 'sub-new', 'email' => 'new@corp.example.com', 'email_verified' => true, 'groups' => ['opnmgr-admins']]);
T::ok(!$r['ok'] && $r['code'] === 'no_account', 'an unknown identity is refused (auto-provisioning is off by default)');
T::eq($before, (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn(), 'and no account is created');

sso_set(['auto_provision' => 1, 'role_map' => "noc = technician\nopnmgr-admins = admin\nauditors = readonly"]);
$r = sso_flow(['sub' => 'sub-new', 'email' => 'new@corp.example.com', 'email_verified' => true, 'preferred_username' => '__ssoprov_new', 'groups' => ['noc', 'opnmgr-admins']]);
$prov = $r['ok'] ? user_row((int)$r['user_id']) : [];
T::ok($r['ok'] && ($prov['role'] ?? '') === 'admin', 'auto-provisioning: the most privileged mapped group decides the role');
T::ok(($prov['oidc_subject'] ?? '') === 'sub-new' && ($prov['username'] ?? '') === '__ssoprov_new' && ($prov['email'] ?? '') === 'new@corp.example.com', 'the new account carries the sub, username and e-mail');
T::ok(!password_verify('', (string)($prov['password'] ?? '')) && last_audit('auth.sso.provision') !== null, 'it has no usable password, and provisioning is audited');
$r = sso_flow(['sub' => 'sub-nogroup', 'email' => 'nogroup@corp.example.com', 'email_verified' => true, 'preferred_username' => '__ssoprov_x', 'groups' => ['unmapped']]);
T::ok(!$r['ok'] && $r['code'] === 'no_account', 'no mapped group and no default role: not provisioned');
sso_set(['default_role' => 'readonly']);
$r = sso_flow(['sub' => 'sub-nogroup', 'email' => 'nogroup@corp.example.com', 'email_verified' => true, 'preferred_username' => '__ssoprov_x', 'groups' => 'unmapped']);
T::ok($r['ok'] && user_row((int)$r['user_id'])['role'] === 'readonly', 'with a default role: provisioned as that role');
T::eq(['a' => 'admin'], sso_oidc_parse_role_map("a = admin\nb = root\n# c = admin\nbroken"), 'role mapping ignores unknown roles, comments and malformed lines');

sso_reset();
sso_set(['role_map' => 'noc = technician', 'role_sync' => 0]);
$r = sso_flow(['sub' => 'sub-pat', 'groups' => ['noc']]);
T::eq('readonly', user_row($byMail['id'])['role'], 'role sync off (default): the role is left alone');
sso_set(['role_sync' => 1]);
$r = sso_flow(['sub' => 'sub-pat', 'groups' => ['noc']]);
T::ok($r['ok'] && user_row($byMail['id'])['role'] === 'technician' && last_audit('auth.sso.role_sync') !== null, 'role sync on: the mapped role is applied and audited');

sso_reset();
sso_set(['allowed_domains' => 'corp.example.com']);
$r = sso_flow(['sub' => 'sub-tech', 'email' => 'x@elsewhere.example.org', 'email_verified' => true]);
T::ok(!$r['ok'] && $r['code'] === 'domain', 'allowed domains: an address in another domain is refused');
$r = sso_flow(['sub' => 'sub-tech']);
T::ok(!$r['ok'] && $r['code'] === 'domain', 'allowed domains: no verified address is refused');
$r = sso_flow(['sub' => 'sub-tech', 'email' => 'x@corp.example.com', 'email_verified' => true]);
T::ok($r['ok'], 'allowed domains: an address in the domain signs in');

// ================================================================================================================
T::group('Second factor');

sso_reset();
$admin2fa = sso_mk_user('admin', ['totp_secret' => 'enc:v1:test-fixture-enrolled']);
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')->execute([ISS, 'sub-adm', sso_oidc_link_key(ISS, 'sub-adm'), $admin2fa['id']]);
$r = sso_flow(['sub' => 'sub-adm', 'amr' => ['pwd']]);
T::ok($r['ok'] && $r['redirect'] === '/verify2fa.php', 'default: an account with local TOTP still has to enter it');
T::ok(!isset($_SESSION['user_id']) && (int)($_SESSION['pending_2fa_user_id'] ?? 0) === $admin2fa['id'] && ($_SESSION['pending_2fa_ip'] ?? '') === TEST_IP, 'the session is only pending until verify2fa.php accepts the code');
$r = sso_flow(['sub' => 'sub-adm', 'amr' => ['pwd', 'mfa']]);
T::ok($r['redirect'] === '/verify2fa.php', 'default: even amr=mfa from the provider does not replace local TOTP');

sso_set(['mfa_mode' => 'idp_amr']);
$r = sso_flow(['sub' => 'sub-adm', 'amr' => ['pwd', 'mfa']]);
T::ok($r['ok'] && $r['redirect'] === '/dashboard.php' && !empty($_SESSION['mfa_via_idp']), 'idp_amr mode: amr containing mfa completes the sign-in');
$r = sso_flow(['sub' => 'sub-adm', 'amr' => ['pwd']]);
T::ok($r['redirect'] === '/verify2fa.php', 'idp_amr mode: without mfa in amr, local TOTP is still required');

$adminNo2fa = sso_mk_user('admin');
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')->execute([ISS, 'sub-adm2', sso_oidc_link_key(ISS, 'sub-adm2'), $adminNo2fa['id']]);
sso_set(['mfa_mode' => 'local_totp']);
db()->exec("INSERT INTO settings (name, value) VALUES ('require_mfa_for_admins', '1') ON DUPLICATE KEY UPDATE value = '1'");
sso_flow(['sub' => 'sub-adm2', 'amr' => ['mfa']]);
auth_sync_session(true);
T::ok(isset($_SESSION['user_id']) && mfa_enrolment_required(), 'default: an administrator without TOTP is sent to enrol even after amr=mfa');
sso_set(['mfa_mode' => 'idp_amr']);
sso_flow(['sub' => 'sub-adm2', 'amr' => ['mfa']]);
T::ok(!mfa_enrolment_required(), 'idp_amr mode: the provider\'s multi-factor sign-in satisfies require_mfa_for_admins');
sso_set(['mfa_mode' => 'local_totp']);
T::ok(mfa_enrolment_required(), 'and stops satisfying it as soon as the mode is switched back');
sso_set(['mfa_mode' => 'idp_amr']);
sso_flow(['sub' => 'sub-adm2', 'amr' => ['pwd']]);
T::ok(mfa_enrolment_required(), 'idp_amr mode without mfa in amr: enrolment still required');

// ================================================================================================================
T::group('Break-glass local sign-in');

sso_reset();
$techPw = sso_mk_user('technician');
$adminPw = sso_mk_user('admin', ['totp_secret' => 'enc:v1:test-fixture-enrolled']);
$adminPlain = sso_mk_user('admin');
$_SESSION = [];
T::ok(login($techPw['username'], 'correct horse') === true, 'local sign-in allowed (default): a technician signs in with a password');
sso_set(['local_login' => 0]);
$_SESSION = [];
T::ok(login($techPw['username'], 'correct horse') === false && !isset($_SESSION['user_id']), 'local sign-in off: a technician\'s correct password is refused');
$a = last_audit('auth.login');
T::ok($a !== null && (int)$a['success'] === 0 && str_contains((string)$a['message'], 'single sign-on'), 'and the refusal is audited');
$_SESSION = [];
T::ok(login($adminPw['username'], 'correct horse') === '2fa', 'local sign-in off: an administrator still signs in (then TOTP)');
$_SESSION = [];
T::ok(login($adminPlain['username'], 'correct horse') === true, 'local sign-in off: an administrator without TOTP still signs in (break-glass)');
$_SESSION = [];
T::ok(login($techPw['username'], 'wrong') === false, 'a wrong password is still a wrong password');
sso_set(['enabled' => 0]);
$_SESSION = [];
T::ok(login($techPw['username'], 'correct horse') === true, 'local sign-in off but SSO disabled: passwords work for everyone');
T::ok(sso_oidc_local_login_permitted(['role' => 'admin'], ['enabled' => true, 'local_login' => false]), 'sso_oidc_local_login_permitted(): administrators always');

// ================================================================================================================
T::group('Off by default, rate limit');

db()->exec("DELETE FROM settings WHERE name LIKE 'sso\\_oidc\\_%'");
$c = sso_oidc_config();
T::ok(!$c['enabled'] && !$c['auto_provision'] && $c['local_login'] && $c['mfa_mode'] === 'local_totp' && !$c['allow_internal'] && $c['link_by_email'] && !$c['role_sync'],
    'no settings: off, no auto-provisioning, local sign-in on, local TOTP required, no internal providers');
$_SESSION = ['initiated' => true];
T::ok(sso_oidc_begin()['code'] === 'disabled', 'disabled: no sign-in starts');
T::ok(sso_oidc_complete(['code' => 'x', 'state' => 'y'])['code'] === 'disabled', 'disabled: no callback completes');

sso_reset();
for ($i = 0; $i < MAX_LOGIN_ATTEMPTS; $i++) {
    sso_flow(['sub' => 'sub-tech'], fn($q) => ['state' => 'forged'] + $q);
}
$r = sso_flow(['sub' => 'sub-tech']);
T::ok(!$r['ok'] && $r['code'] === 'locked' && !isset($_SESSION['user_id']), 'after ' . MAX_LOGIN_ATTEMPTS . ' failures from one address, even a valid sign-in is refused');

// ================================================================================================================
T::group('Pages');

$src = fn($f) => (string)file_get_contents(TEST_ROOT . '/' . $f);
$login = $src('sso_login.php');
T::ok(strpos($login, "!== 'POST'") !== false && strpos($login, 'csrf_verify(') < strpos($login, '$start = sso_oidc_begin('), 'sso_login.php: POST only, CSRF checked before a sign-in starts');
T::ok(strpos($src('sso_callback.php'), 'sso_oidc_complete($_GET)') !== false, 'sso_callback.php hands the whole query to sso_oidc_complete()');
$settings = $src('sso_settings.php');
T::ok(strpos($settings, "require_permission('settings.manage')") < strpos($settings, 'save_setting('), 'sso_settings.php: settings.manage before any write');
T::ok(strpos($settings, "save_secret_setting('sso_oidc_client_secret'") !== false && !preg_match('/value="<\?php[^>]*client_secret/', $settings), 'the client secret is stored encrypted and never written into the page');
T::ok(in_array('sso_oidc_client_secret', opnmgr_secret_settings(), true), 'the client secret is a registered secret setting');
T::ok(str_contains($src('login.php'), 'SSO_OIDC_ERRORS[$ssoError]') && !preg_match('/echo[^;]*\$_GET\[.sso_error/', $src('login.php')), 'login.php shows only fixed error messages');

sso_reset();
$r = call_endpoint('sso_login.php', ['method' => 'GET', 'remote_addr' => TEST_IP]);
T::ok(in_array($r['status'], [302, 303], true), 'sso_login.php GET: redirected, nothing started');
$r = call_endpoint('sso_login.php', ['method' => 'POST', 'remote_addr' => TEST_IP, 'post' => ['csrf_token' => 'forged']]);
$a = last_audit('auth.sso.login');
T::ok(in_array($r['status'], [302, 303], true) && $a !== null && (int)$a['success'] === 0 && str_contains((string)$a['message'], 'CSRF'), 'sso_login.php POST with a forged CSRF token: refused and audited');
$r = call_endpoint('sso_callback.php', ['method' => 'GET', 'remote_addr' => TEST_IP, 'get' => ['code' => 'c', 'state' => 's']]);
$a = last_audit('auth.sso.login');
T::ok(in_array($r['status'], [302, 303], true) && $a !== null && str_contains((string)$a['message'], 'state'), 'sso_callback.php with no sign-in in progress: refused and audited');

exit(T::summary());
