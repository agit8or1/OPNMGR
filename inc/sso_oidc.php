<?php
/**
 * Single sign-on with OpenID Connect (roadmap security.sso, docs/SSO.md).
 *
 * Authorization code flow with PKCE (S256), state and nonce, against one identity provider configured on
 * sso_settings.php. Off unless sso_oidc_enabled = 1 (no row = off).
 *
 *   sso_login.php     POST + CSRF -> sso_oidc_begin(): discovery, then a redirect to the provider with a fresh
 *                     state, nonce and PKCE verifier held in the session (one pending sign-in at a time, 10 minutes)
 *   sso_callback.php  GET -> sso_oidc_complete(): the pending state is taken out of the session first (single use),
 *                     the code is exchanged at the token endpoint (client secret + code_verifier), the ID token is
 *                     verified against the provider's JWKS (RS256/384/512, ES256/384/512; never none or HS*), its
 *                     claims checked (iss, aud, azp, exp, iat, nbf, nonce, bounded clock skew), the token recorded
 *                     so it can never be accepted again, and then the account is resolved:
 *                       linked identity (issuer + sub)  -> that account
 *                       else verified e-mail            -> the one account with that address, linked now
 *                       else auto-provision (off)       -> a new account, role from the group mapping
 *                     A disabled account is never signed in and never linked.
 *
 * Second factor (decided here, documented in docs/SSO.md): by default an identity provider replaces the password,
 * not the second factor. An account with local TOTP is sent to verify2fa.php exactly like a password sign-in. Only
 * with sso_oidc_mfa_mode = idp_amr, and only when the ID token's amr claim contains "mfa", does the provider's
 * multi-factor sign-in count instead (and then it also satisfies require_mfa_for_admins for that session).
 *
 * Break-glass: with sso_oidc_local_login = 0 local password sign-in is refused for everyone except administrators,
 * who always keep it, so a broken or unreachable provider can never lock the installation out.
 *
 * Outbound HTTP: HTTPS only with certificate verification, SSRF-validated and DNS-pinned through
 * integration_http_request() (inc/integrations/http.php); redirects are not followed; internal addresses only with
 * sso_oidc_allow_internal = 1. Test seam: $GLOBALS['OPNMGR_SSO_TRANSPORT'] = fn(string $method, string $url,
 * array $headers, ?string $body): array{status:int, body:string, error?:string}, called only after the same URL
 * validation and address pinning as the real transport.
 *
 * @since 3.123.0
 */

require_once __DIR__ . '/integrations/http.php';
require_once __DIR__ . '/secrets.php';
require_once __DIR__ . '/brute_force_protection.php';

if (!defined('OPNMGR_ROLES_FOR_SSO')) {
    define('OPNMGR_ROLES_FOR_SSO', ['admin', 'technician', 'readonly']);
}

const SSO_OIDC_ALGS = ['RS256' => OPENSSL_ALGO_SHA256, 'RS384' => OPENSSL_ALGO_SHA384, 'RS512' => OPENSSL_ALGO_SHA512,
                       'ES256' => OPENSSL_ALGO_SHA256, 'ES384' => OPENSSL_ALGO_SHA384, 'ES512' => OPENSSL_ALGO_SHA512];
/** alg => [curve, coordinate length in bytes] */
const SSO_OIDC_EC_CURVES = ['ES256' => ['P-256', 32], 'ES384' => ['P-384', 48], 'ES512' => ['P-521', 66]];
const SSO_OIDC_PENDING_TTL = 600;        // a sign-in started at the provider must come back within 10 minutes
const SSO_OIDC_MAX_TOKEN_AGE = 600;      // an ID token issued more than 10 minutes ago is refused
const SSO_OIDC_DEFAULT_SKEW = 60;
const SSO_OIDC_MAX_SKEW = 300;           // the configurable clock-skew allowance is capped at 5 minutes
const SSO_OIDC_MIN_RSA_BITS = 2048;
const SSO_OIDC_MAX_BYTES = 262144;
const SSO_OIDC_ROLE_RANK = ['readonly' => 1, 'technician' => 2, 'admin' => 3];
const SSO_OIDC_RATE_KEY = '~sso-oidc';   // login_attempts username for sign-in failures that have no account yet

/** User-facing messages for ?sso_error= on login.php. Fixed text only: nothing from the request is reflected. */
const SSO_OIDC_ERRORS = [
    'disabled'    => 'Single sign-on is not enabled.',
    'locked'      => 'Too many failed sign-in attempts from this address. Try again later.',
    'provider'    => 'The identity provider could not be reached or answered unexpectedly.',
    'denied'      => 'The identity provider did not sign you in.',
    'state'       => 'The sign-in expired or did not start here. Please try again.',
    'token'       => 'The identity provider\'s answer could not be verified.',
    'no_account'  => 'No account is linked to this identity. Ask an administrator.',
    'inactive'    => 'This account is deactivated.',
    'domain'      => 'Your e-mail domain is not allowed to sign in here.',
    'ambiguous'   => 'More than one account uses this e-mail address. Ask an administrator to link your account.',
    'linked'      => 'This account is already linked to another identity.',
];

if (!function_exists('sso_oidc_config')) {
    /**
     * The stored configuration, with defaults. No row = the default; the defaults are the safe ones (off, no
     * auto-provisioning, local login allowed, local TOTP still required).
     *
     * @return array<string, mixed>
     */
    function sso_oidc_config(): array
    {
        $rows = [];
        try {
            $rows = db()->query("SELECT `name`, `value` FROM settings WHERE `name` LIKE 'sso\\_oidc\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read the single sign-on settings: ' . $e->getMessage());
        }
        $g = fn(string $k, string $d = ''): string => array_key_exists('sso_oidc_' . $k, $rows) ? (string)$rows['sso_oidc_' . $k] : $d;
        $secret = $g('client_secret');
        $skew = (int)$g('clock_skew', (string)SSO_OIDC_DEFAULT_SKEW);
        $redirect = trim($g('redirect_uri'));
        if ($redirect === '' && function_exists('opnmgr_server_url') && opnmgr_server_url() !== '') {
            $redirect = opnmgr_server_url() . '/sso_callback.php';
        }
        return [
            'enabled'        => $g('enabled', '0') === '1',
            'label'          => trim($g('label')) !== '' ? trim($g('label')) : 'single sign-on',
            'issuer'         => trim($g('issuer')),
            'client_id'      => trim($g('client_id')),
            'client_secret'  => $secret === '' ? '' : (string)(opnmgr_decrypt($secret) ?? ''),
            'redirect_uri'   => $redirect,
            'scopes'         => trim($g('scopes')) !== '' ? trim($g('scopes')) : 'openid email profile',
            'allowed_domains'=> sso_oidc_parse_domains($g('allowed_domains')),
            'role_claim'     => trim($g('role_claim')) !== '' ? trim($g('role_claim')) : 'groups',
            'role_map'       => sso_oidc_parse_role_map($g('role_map')),
            'default_role'   => in_array($g('default_role'), OPNMGR_ROLES_FOR_SSO, true) ? $g('default_role') : '',
            'auto_provision' => $g('auto_provision', '0') === '1',
            'link_by_email'  => $g('link_by_email', '1') === '1',
            'role_sync'      => $g('role_sync', '0') === '1',
            'local_login'    => $g('local_login', '1') !== '0',
            'mfa_mode'       => $g('mfa_mode') === 'idp_amr' ? 'idp_amr' : 'local_totp',
            'allow_internal' => $g('allow_internal', '0') === '1',
            'clock_skew'     => max(0, min(SSO_OIDC_MAX_SKEW, $skew)),
        ];
    }
}

if (!function_exists('sso_oidc_parse_domains')) {
    /** @return list<string> lower-case domains from a comma, space or newline separated list */
    function sso_oidc_parse_domains(string $raw): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', strtolower($raw)) ?: [] as $d) {
            $d = ltrim(trim($d), '@');
            if ($d !== '' && preg_match('/^[a-z0-9.-]+$/', $d)) {
                $out[] = $d;
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * "group = role" lines. Unknown roles and malformed lines are dropped (the settings page reports them).
     *
     * @return array<string, string>
     */
    function sso_oidc_parse_role_map(string $raw): array
    {
        $map = [];
        foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || !str_contains($line, '=')) {
                continue;
            }
            $eq = strrpos($line, '=');
            $group = trim(substr($line, 0, (int)$eq));
            $role = strtolower(trim(substr($line, (int)$eq + 1)));
            if ($group !== '' && in_array($role, OPNMGR_ROLES_FOR_SSO, true)) {
                $map[$group] = $role;
            }
        }
        return $map;
    }

    /**
     * The role the claim maps to: the most privileged mapped value present, or null when nothing maps.
     *
     * @param array<string, mixed> $claims
     * @param array<string, string> $map
     */
    function sso_oidc_map_role(array $claims, string $claim, array $map): ?string
    {
        $values = $claims[$claim] ?? [];
        if (is_string($values)) {
            $values = [$values];
        }
        if (!is_array($values)) {
            return null;
        }
        $best = null;
        foreach ($values as $v) {
            if (!is_string($v) || !isset($map[$v])) {
                continue;
            }
            if ($best === null || SSO_OIDC_ROLE_RANK[$map[$v]] > SSO_OIDC_ROLE_RANK[$best]) {
                $best = $map[$v];
            }
        }
        return $best;
    }
}

// --- encoding and keys ---------------------------------------------------------------------------------------

if (!function_exists('sso_oidc_b64url_decode')) {
    /** Strict base64url (no padding, no other characters); null when malformed. */
    function sso_oidc_b64url_decode(string $s): ?string
    {
        if ($s === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $s) || strlen($s) % 4 === 1) {
            return $s === '' ? '' : null;
        }
        $bin = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        // Canonical only: unused trailing bits must be zero, so one value has exactly one encoding.
        return $bin === false || sso_oidc_b64url_encode($bin) !== $s ? null : $bin;
    }

    function sso_oidc_b64url_encode(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    function sso_oidc_der_len(int $n): string
    {
        if ($n < 0x80) {
            return chr($n);
        }
        $b = ltrim(pack('N', $n), "\0");
        return chr(0x80 | strlen($b)) . $b;
    }

    function sso_oidc_der(int $tag, string $content): string
    {
        return chr($tag) . sso_oidc_der_len(strlen($content)) . $content;
    }

    /** A DER INTEGER from an unsigned big-endian byte string. */
    function sso_oidc_der_uint(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");
        if ($bytes === '' || (ord($bytes[0]) & 0x80)) {
            $bytes = "\0" . $bytes;
        }
        return sso_oidc_der(0x02, $bytes);
    }

    /**
     * A public key from a JWK, as an OpenSSL key, for the given alg. Refuses a key whose type, curve, declared alg
     * or use does not fit, and RSA keys under 2048 bits.
     *
     * @param array<string, mixed> $jwk
     * @return array{0: ?OpenSSLAsymmetricKey, 1: string} [key, error]
     */
    function sso_oidc_jwk_public_key(array $jwk, string $alg): array
    {
        if (isset($jwk['use']) && $jwk['use'] !== 'sig') {
            return [null, 'key is not a signing key'];
        }
        if (isset($jwk['alg']) && $jwk['alg'] !== $alg) {
            return [null, 'key is declared for another algorithm'];
        }
        if (isset($jwk['key_ops']) && (!is_array($jwk['key_ops']) || !in_array('verify', $jwk['key_ops'], true))) {
            return [null, 'key may not be used to verify'];
        }
        $kty = $jwk['kty'] ?? '';
        if ($alg[0] === 'R') {
            if ($kty !== 'RSA' || !is_string($jwk['n'] ?? null) || !is_string($jwk['e'] ?? null)) {
                return [null, 'not an RSA key'];
            }
            $n = sso_oidc_b64url_decode($jwk['n']);
            $e = sso_oidc_b64url_decode($jwk['e']);
            if ($n === null || $e === null || $n === '' || $e === '') {
                return [null, 'malformed RSA key'];
            }
            $rsa = sso_oidc_der(0x30, sso_oidc_der_uint($n) . sso_oidc_der_uint($e));
            $algId = sso_oidc_der(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" . "\x05\x00");
            $spki = sso_oidc_der(0x30, $algId . sso_oidc_der(0x03, "\0" . $rsa));
        } else {
            [$crv, $len] = SSO_OIDC_EC_CURVES[$alg];
            if ($kty !== 'EC' || ($jwk['crv'] ?? '') !== $crv || !is_string($jwk['x'] ?? null) || !is_string($jwk['y'] ?? null)) {
                return [null, 'not a ' . $crv . ' key'];
            }
            $x = sso_oidc_b64url_decode($jwk['x']);
            $y = sso_oidc_b64url_decode($jwk['y']);
            if ($x === null || $y === null || strlen($x) !== $len || strlen($y) !== $len) {
                return [null, 'malformed EC key'];
            }
            $curveOid = ['P-256' => "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 'P-384' => "\x06\x05\x2b\x81\x04\x00\x22",
                         'P-521' => "\x06\x05\x2b\x81\x04\x00\x23"][$crv];
            $algId = sso_oidc_der(0x30, "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" . $curveOid);
            $spki = sso_oidc_der(0x30, $algId . sso_oidc_der(0x03, "\0\x04" . $x . $y));
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        // OpenSSL rejects an EC point that is not on the curve here.
        $key = @openssl_pkey_get_public($pem);
        if ($key === false) {
            return [null, 'key rejected by OpenSSL'];
        }
        $details = openssl_pkey_get_details($key);
        if ($alg[0] === 'R' && (int)($details['bits'] ?? 0) < SSO_OIDC_MIN_RSA_BITS) {
            return [null, 'RSA key shorter than ' . SSO_OIDC_MIN_RSA_BITS . ' bits'];
        }
        return [$key, ''];
    }

    /**
     * Verify a compact JWS against a JWK set. Only the algorithms in $allowed are accepted; the key is chosen by kid
     * (when the header has one) and must fit the header's alg. The signature is checked before anything in the
     * payload is trusted.
     *
     * @param array<string, mixed> $jwks
     * @param list<string> $allowed
     * @return array{ok: bool, error: string, header: array<string, mixed>, claims: array<string, mixed>, kid_missing: bool}
     */
    function sso_oidc_jws_verify(string $jwt, array $jwks, array $allowed = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512']): array
    {
        $fail = fn(string $e, bool $kidMissing = false): array => ['ok' => false, 'error' => $e, 'header' => [], 'claims' => [], 'kid_missing' => $kidMissing];
        $parts = explode('.', $jwt);
        if (count($parts) !== 3 || strlen($jwt) > 16384) {
            return $fail('not a compact JWS');
        }
        $headerJson = sso_oidc_b64url_decode($parts[0]);
        $payloadJson = sso_oidc_b64url_decode($parts[1]);
        $sig = sso_oidc_b64url_decode($parts[2]);
        if ($headerJson === null || $payloadJson === null || $sig === null || $sig === '') {
            return $fail('malformed encoding');
        }
        $header = json_decode($headerJson, true);
        if (!is_array($header)) {
            return $fail('malformed header');
        }
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || !isset(SSO_OIDC_ALGS[$alg]) || !in_array($alg, $allowed, true)) {
            return $fail('algorithm not accepted: ' . (is_string($alg) ? $alg : 'none given'));
        }
        if (isset($header['crit'])) {
            return $fail('critical header extensions are not supported');
        }
        $kid = $header['kid'] ?? null;
        if ($kid !== null && !is_string($kid)) {
            return $fail('malformed kid');
        }
        $candidates = [];
        foreach ((is_array($jwks['keys'] ?? null) ? $jwks['keys'] : []) as $jwk) {
            if (!is_array($jwk)) {
                continue;
            }
            if ($kid !== null && ($jwk['kid'] ?? null) !== $kid) {
                continue;
            }
            $candidates[] = $jwk;
        }
        if (!$candidates) {
            return $fail('no key in the provider\'s key set matches the token', true);
        }
        if ($alg[0] === 'E') {
            $len = SSO_OIDC_EC_CURVES[$alg][1];
            if (strlen($sig) !== 2 * $len) {
                return $fail('ECDSA signature has the wrong length');
            }
            $sig = sso_oidc_der(0x30, sso_oidc_der_uint(substr($sig, 0, $len)) . sso_oidc_der_uint(substr($sig, $len)));
        }
        $input = $parts[0] . '.' . $parts[1];
        $why = 'no usable key';
        foreach ($candidates as $jwk) {
            [$key, $err] = sso_oidc_jwk_public_key($jwk, $alg);
            if ($key === null) {
                $why = $err;
                continue;
            }
            if (openssl_verify($input, $sig, $key, SSO_OIDC_ALGS[$alg]) === 1) {
                $claims = json_decode($payloadJson, true);
                if (!is_array($claims)) {
                    return $fail('malformed payload');
                }
                return ['ok' => true, 'error' => '', 'header' => $header, 'claims' => $claims, 'kid_missing' => false];
            }
            $why = 'signature does not verify';
        }
        return $fail($why);
    }

    /**
     * The ID token claim checks of OpenID Connect Core 3.1.3.7 that apply to the code flow.
     *
     * @param array<string, mixed> $c
     * @param array{issuer: string, client_id: string, nonce: string, now: int, skew: int} $want
     */
    function sso_oidc_validate_claims(array $c, array $want): string
    {
        $now = $want['now'];
        $skew = max(0, min(SSO_OIDC_MAX_SKEW, $want['skew']));
        if (!is_string($c['iss'] ?? null) || $c['iss'] !== $want['issuer']) {
            return 'issuer mismatch';
        }
        $aud = $c['aud'] ?? null;
        $aud = is_string($aud) ? [$aud] : $aud;
        if (!is_array($aud) || !in_array($want['client_id'], $aud, true)) {
            return 'audience mismatch';
        }
        if (isset($c['azp']) && $c['azp'] !== $want['client_id']) {
            return 'authorized party mismatch';
        }
        if (count($aud) > 1 && !isset($c['azp'])) {
            return 'several audiences and no authorized party';
        }
        foreach (['exp', 'iat'] as $k) {
            if (!isset($c[$k]) || !is_int($c[$k]) && !is_float($c[$k])) {
                return "{$k} missing";
            }
        }
        if ($now >= (int)$c['exp'] + $skew) {
            return 'token expired';
        }
        if ((int)$c['iat'] > $now + $skew) {
            return 'token issued in the future';
        }
        if ($now - (int)$c['iat'] > SSO_OIDC_MAX_TOKEN_AGE + $skew) {
            return 'token issued too long ago';
        }
        if (isset($c['nbf']) && (!is_numeric($c['nbf']) || (int)$c['nbf'] > $now + $skew)) {
            return 'token not yet valid';
        }
        if (!is_string($c['nonce'] ?? null) || $want['nonce'] === '' || !hash_equals($want['nonce'], $c['nonce'])) {
            return 'nonce mismatch';
        }
        if (!is_string($c['sub'] ?? null) || $c['sub'] === '' || strlen($c['sub']) > 255) {
            return 'subject missing';
        }
        return '';
    }
}

// --- provider communication ----------------------------------------------------------------------------------

if (!function_exists('sso_oidc_http')) {
    /**
     * One request to the provider. HTTPS only, certificate verified, SSRF-checked and DNS-pinned, redirects refused.
     *
     * @param list<string> $headers
     * @return array{ok: bool, status: int, body: string, error: string}
     */
    function sso_oidc_http(string $method, string $url, array $headers, ?string $body, bool $allowInternal): array
    {
        if (strtolower((string)parse_url($url, PHP_URL_SCHEME)) !== 'https') {
            return ['ok' => false, 'status' => 0, 'body' => '', 'error' => 'only https is allowed'];
        }
        if (isset($GLOBALS['OPNMGR_SSO_TRANSPORT']) && is_callable($GLOBALS['OPNMGR_SSO_TRANSPORT'])) {
            $pin = integration_pin_target($url, $allowInternal);
            if (!$pin['ok']) {
                return ['ok' => false, 'status' => 0, 'body' => '', 'error' => $pin['error']];
            }
            $r = ($GLOBALS['OPNMGR_SSO_TRANSPORT'])($method, $url, $headers, $body);
            $status = (int)($r['status'] ?? 0);
            $err = (string)($r['error'] ?? '');
            $out = substr((string)($r['body'] ?? ''), 0, SSO_OIDC_MAX_BYTES);
        } else {
            $r = integration_http_request($url, ['method' => $method, 'headers' => $headers, 'body' => $body, 'timeout' => 10,
                'allow_internal' => $allowInternal, 'max_bytes' => SSO_OIDC_MAX_BYTES]);
            $status = $r['status'];
            $err = $r['error'];
            $out = $r['body'];
        }
        $ok = $err === '' && $status >= 200 && $status < 300;
        return ['ok' => $ok, 'status' => $status, 'body' => $out, 'error' => $ok ? '' : ($err !== '' ? $err : 'HTTP ' . $status)];
    }

    /** @return array{0: ?array<string, mixed>, 1: string} */
    function sso_oidc_get_json(string $url, bool $allowInternal): array
    {
        $r = sso_oidc_http('GET', $url, ['Accept: application/json'], null, $allowInternal);
        if (!$r['ok']) {
            return [null, $r['error']];
        }
        $j = json_decode($r['body'], true);
        return is_array($j) ? [$j, ''] : [null, 'the answer is not JSON'];
    }

    /**
     * The provider's discovery document, checked: its issuer must be exactly the configured one, every endpoint
     * HTTPS, and PKCE S256 supported when the provider lists its methods.
     *
     * @param array<string, mixed> $cfg
     * @return array{0: ?array<string, mixed>, 1: string}
     */
    function sso_oidc_discover(array $cfg): array
    {
        $issuer = (string)$cfg['issuer'];
        if (!preg_match('~^https://[^/?#\s]+(/[^?#\s]*)?$~', $issuer)) {
            return [null, 'the issuer must be an https URL without query or fragment'];
        }
        [$doc, $err] = sso_oidc_get_json(rtrim($issuer, '/') . '/.well-known/openid-configuration', (bool)$cfg['allow_internal']);
        if ($doc === null) {
            return [null, 'discovery failed: ' . $err];
        }
        if (($doc['issuer'] ?? null) !== $issuer) {
            return [null, 'the discovery document names another issuer'];
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $k) {
            if (!is_string($doc[$k] ?? null) || strtolower((string)parse_url($doc[$k], PHP_URL_SCHEME)) !== 'https') {
                return [null, "the discovery document has no https {$k}"];
            }
        }
        if (isset($doc['code_challenge_methods_supported'])
            && (!is_array($doc['code_challenge_methods_supported']) || !in_array('S256', $doc['code_challenge_methods_supported'], true))) {
            return [null, 'the provider does not support PKCE with S256'];
        }
        return [$doc, ''];
    }

    /**
     * client_secret_basic unless the provider lists only client_secret_post.
     *
     * @param array<string, mixed> $doc
     */
    function sso_oidc_token_auth_method(array $doc): string
    {
        $m = $doc['token_endpoint_auth_methods_supported'] ?? null;
        if (is_array($m) && !in_array('client_secret_basic', $m, true) && in_array('client_secret_post', $m, true)) {
            return 'client_secret_post';
        }
        return 'client_secret_basic';
    }
}

// --- the flow ------------------------------------------------------------------------------------------------

if (!function_exists('sso_oidc_begin')) {
    /**
     * Start a sign-in: discovery, then the provider's authorization URL. The state, nonce and PKCE verifier are kept
     * in the session; a new start replaces any earlier pending one.
     *
     * @return array{ok: bool, url: string, error: string, code: string}
     */
    function sso_oidc_begin(?array $cfg = null): array
    {
        $cfg ??= sso_oidc_config();
        if (!$cfg['enabled'] || $cfg['issuer'] === '' || $cfg['client_id'] === '') {
            return ['ok' => false, 'url' => '', 'error' => 'single sign-on is not enabled', 'code' => 'disabled'];
        }
        if (!str_starts_with((string)$cfg['redirect_uri'], 'https://')) {
            return ['ok' => false, 'url' => '', 'error' => 'the redirect URI is not https', 'code' => 'provider'];
        }
        [$doc, $err] = sso_oidc_discover($cfg);
        if ($doc === null) {
            sso_oidc_audit_failure('discovery', $err);
            return ['ok' => false, 'url' => '', 'error' => $err, 'code' => 'provider'];
        }
        $state = sso_oidc_b64url_encode(random_bytes(32));
        $nonce = sso_oidc_b64url_encode(random_bytes(32));
        $verifier = sso_oidc_b64url_encode(random_bytes(48));    // 64 characters (RFC 7636: 43 to 128)
        $_SESSION['sso_oidc_pending'] = [
            'state' => $state, 'nonce' => $nonce, 'verifier' => $verifier, 'started' => time(),
            'ip' => (string)($_SERVER['REMOTE_ADDR'] ?? ''), 'issuer' => $cfg['issuer'], 'client_id' => $cfg['client_id'],
            'token_endpoint' => $doc['token_endpoint'], 'jwks_uri' => $doc['jwks_uri'],
            'auth_method' => sso_oidc_token_auth_method($doc), 'redirect_uri' => $cfg['redirect_uri'],
        ];
        $q = http_build_query([
            'response_type' => 'code', 'client_id' => $cfg['client_id'], 'redirect_uri' => $cfg['redirect_uri'],
            'scope' => $cfg['scopes'], 'state' => $state, 'nonce' => $nonce,
            'code_challenge' => sso_oidc_b64url_encode(hash('sha256', $verifier, true)), 'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);
        $ep = (string)$doc['authorization_endpoint'];
        return ['ok' => true, 'url' => $ep . (str_contains($ep, '?') ? '&' : '?') . $q, 'error' => '', 'code' => ''];
    }

    /**
     * Finish a sign-in from the provider's redirect. Returns where to send the browser: the dashboard (signed in),
     * verify2fa.php (local second factor still due) or login.php with an error code.
     *
     * @param array<string, mixed> $query the callback's query parameters
     * @return array{ok: bool, redirect: string, error: string, code: string, user_id: ?int}
     */
    function sso_oidc_complete(array $query, ?array $cfg = null, ?int $now = null): array
    {
        $cfg ??= sso_oidc_config();
        $now ??= time();
        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        $fail = function (string $code, string $why, ?int $userId = null) use ($ip): array {
            sso_oidc_audit_failure($code, $why, $userId);
            if (!in_array($code, ['disabled', 'locked'], true)) {
                (new BruteForceProtection(db()))->record_failed_attempt(SSO_OIDC_RATE_KEY, $ip);
            }
            return ['ok' => false, 'redirect' => '/login.php?sso_error=' . $code, 'error' => $why, 'code' => $code, 'user_id' => null];
        };

        // The pending sign-in is single use: taken out of the session before anything else, so a callback that is
        // replayed, or that fails half-way, can never be completed a second time.
        $pending = $_SESSION['sso_oidc_pending'] ?? null;
        unset($_SESSION['sso_oidc_pending']);

        if (!$cfg['enabled']) {
            return $fail('disabled', 'single sign-on is not enabled');
        }
        if ((new BruteForceProtection(db()))->is_locked_out(SSO_OIDC_RATE_KEY, $ip)['locked']) {
            return $fail('locked', 'too many failed single sign-on attempts from this address');
        }
        $state = $query['state'] ?? null;
        if (!is_array($pending) || !is_string($state) || $state === '' || !hash_equals((string)$pending['state'], $state)) {
            return $fail('state', 'state missing or does not match a sign-in started in this session');
        }
        if ($now - (int)$pending['started'] > SSO_OIDC_PENDING_TTL || $now < (int)$pending['started']) {
            return $fail('state', 'the sign-in started too long ago');
        }
        if ((string)$pending['ip'] !== $ip) {
            return $fail('state', 'the sign-in came back from another address');
        }
        if ($pending['issuer'] !== $cfg['issuer'] || $pending['client_id'] !== $cfg['client_id']) {
            return $fail('state', 'the configuration changed during the sign-in');
        }
        if (isset($query['error'])) {
            return $fail('denied', 'the provider returned an error: ' . substr(preg_replace('/[^\x20-\x7e]/', '', (string)$query['error']) ?? '', 0, 64));
        }
        if (isset($query['iss']) && $query['iss'] !== $cfg['issuer']) {
            return $fail('state', 'the authorization response names another issuer (RFC 9207)');
        }
        $code = $query['code'] ?? null;
        if (!is_string($code) || $code === '' || strlen($code) > 2048) {
            return $fail('denied', 'no authorization code');
        }

        // Code for tokens, with the PKCE verifier and the client secret.
        $form = ['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => $pending['redirect_uri'],
                 'code_verifier' => $pending['verifier'], 'client_id' => $cfg['client_id']];
        $headers = ['Accept: application/json', 'Content-Type: application/x-www-form-urlencoded'];
        if ($pending['auth_method'] === 'client_secret_post') {
            $form['client_secret'] = $cfg['client_secret'];
        } else {
            $headers[] = 'Authorization: Basic ' . base64_encode(rawurlencode($cfg['client_id']) . ':' . rawurlencode($cfg['client_secret']));
        }
        $tr = sso_oidc_http('POST', (string)$pending['token_endpoint'], $headers, http_build_query($form, '', '&'), $cfg['allow_internal']);
        if (!$tr['ok']) {
            return $fail('provider', 'token request failed: ' . $tr['error']);
        }
        $tokens = json_decode($tr['body'], true);
        if (!is_array($tokens) || !is_string($tokens['id_token'] ?? null)) {
            return $fail('provider', 'the token answer has no id_token');
        }
        $idToken = $tokens['id_token'];

        // Signature first, against the provider's current keys; one refetch is not needed since the key set is
        // fetched fresh for every sign-in (a rotated key is therefore always found).
        [$jwks, $err] = sso_oidc_get_json((string)$pending['jwks_uri'], $cfg['allow_internal']);
        if ($jwks === null) {
            return $fail('provider', 'key set download failed: ' . $err);
        }
        $v = sso_oidc_jws_verify($idToken, $jwks);
        if (!$v['ok']) {
            return $fail('token', 'ID token rejected: ' . $v['error']);
        }
        $claims = $v['claims'];
        $bad = sso_oidc_validate_claims($claims, ['issuer' => $cfg['issuer'], 'client_id' => $cfg['client_id'],
            'nonce' => (string)$pending['nonce'], 'now' => $now, 'skew' => $cfg['clock_skew']]);
        if ($bad !== '') {
            return $fail('token', 'ID token rejected: ' . $bad);
        }
        if (!sso_oidc_record_token($idToken, (int)$claims['exp'] + $cfg['clock_skew'])) {
            return $fail('token', 'ID token rejected: already used');
        }

        // The account.
        $res = sso_oidc_resolve_user($claims, $cfg);
        if ($res['user'] === null) {
            return $fail($res['code'], $res['error'], $res['user_id']);
        }
        $user = $res['user'];
        (new BruteForceProtection(db()))->clear_attempts(SSO_OIDC_RATE_KEY, $ip);

        $amr = is_array($claims['amr'] ?? null) ? $claims['amr'] : [];
        $idpMfa = $cfg['mfa_mode'] === 'idp_amr' && in_array('mfa', $amr, true);
        if (!$idpMfa && !empty($user['totp_secret'])) {
            // The provider replaced the password, not the second factor: the same pending state login() sets.
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            $_SESSION['pending_2fa_user_id'] = $user['id'];
            $_SESSION['pending_2fa_started'] = $now;
            $_SESSION['pending_2fa_tries'] = 0;
            $_SESSION['pending_2fa_ip'] = $ip;
            $_SESSION['pending_2fa_via'] = 'oidc';
            audit_log('auth.sso.login', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                'user_id' => (int)$user['id'], 'username' => (string)$user['username'],
                'message' => 'Single sign-on accepted; awaiting the local second factor',
                'metadata' => ['issuer' => $cfg['issuer'], 'via' => $res['via']]]);
            return ['ok' => true, 'redirect' => '/verify2fa.php', 'error' => '', 'code' => '', 'user_id' => (int)$user['id']];
        }
        sso_oidc_start_session($user, $idpMfa);
        audit_log('auth.sso.login', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
            'message' => 'Signed in with single sign-on' . ($idpMfa ? ' (multi-factor at the identity provider)' : ''),
            'metadata' => ['issuer' => $cfg['issuer'], 'via' => $res['via'], 'idp_mfa' => $idpMfa]]);
        return ['ok' => true, 'redirect' => '/dashboard.php', 'error' => '', 'code' => '', 'user_id' => (int)$user['id']];
    }

    /** Record an accepted ID token; false when it was accepted before (a replay). */
    function sso_oidc_record_token(string $idToken, int $expires): bool
    {
        db()->exec('DELETE FROM sso_oidc_replay WHERE expires_at < NOW()');
        try {
            db()->prepare('INSERT INTO sso_oidc_replay (token_sha256, expires_at) VALUES (?, FROM_UNIXTIME(?))')
                ->execute([hash('sha256', $idToken), max($expires, time() + 60)]);
            return true;
        } catch (PDOException $e) {
            if ((int)($e->errorInfo[1] ?? 0) === 1062) {
                return false;
            }
            throw $e;
        }
    }

    function sso_oidc_link_key(string $issuer, string $sub): string
    {
        return hash('sha256', $issuer . "\n" . $sub);
    }

    /**
     * Which account this identity signs in as (linking or creating it when the configuration allows).
     *
     * @param array<string, mixed> $c
     * @param array<string, mixed> $cfg
     * @return array{user: ?array<string, mixed>, code: string, error: string, via: string, user_id: ?int}
     */
    function sso_oidc_resolve_user(array $c, array $cfg): array
    {
        $no = fn(string $code, string $why, ?int $uid = null): array => ['user' => null, 'code' => $code, 'error' => $why, 'via' => '', 'user_id' => $uid];
        $issuer = (string)$cfg['issuer'];
        $sub = (string)$c['sub'];
        $key = sso_oidc_link_key($issuer, $sub);
        $verified = ($c['email_verified'] ?? false) === true || ($c['email_verified'] ?? null) === 'true';
        $email = is_string($c['email'] ?? null) ? strtolower(trim($c['email'])) : '';
        $emailOk = $verified && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;

        if ($cfg['allowed_domains']) {
            $domain = $emailOk ? substr($email, strrpos($email, '@') + 1) : '';
            if ($domain === '' || !in_array($domain, $cfg['allowed_domains'], true)) {
                return $no('domain', 'no verified e-mail address in an allowed domain');
            }
        }

        // Staff accounts only (msp.tenant_logins): a customer account is never found here, so it is never signed in,
        // linked by e-mail or changed by role sync.
        $s = db()->prepare("SELECT * FROM users WHERE oidc_link_key = ? AND role <> 'customer'");
        $s->execute([$key]);
        $user = $s->fetch(PDO::FETCH_ASSOC) ?: null;
        $via = 'linked';

        if ($user === null && $cfg['link_by_email'] && $emailOk) {
            $s = db()->prepare("SELECT * FROM users WHERE LOWER(email) = ? AND role <> 'customer'");
            $s->execute([$email]);
            $rows = $s->fetchAll(PDO::FETCH_ASSOC);
            if (count($rows) > 1) {
                return $no('ambiguous', 'more than one account has the e-mail address');
            }
            if (count($rows) === 1) {
                $user = $rows[0];
                if ((int)$user['is_active'] === 0) {
                    return $no('inactive', 'the account with this e-mail address is deactivated; not linked', (int)$user['id']);
                }
                if (!empty($user['oidc_link_key']) && $user['oidc_link_key'] !== $key) {
                    return $no('linked', 'the account is linked to another identity', (int)$user['id']);
                }
                $u = db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ?, oidc_linked_at = NOW()
                                     WHERE id = ? AND is_active = 1 AND (oidc_link_key IS NULL OR oidc_link_key = ?)');
                $u->execute([$issuer, $sub, $key, $user['id'], $key]);
                if ($u->rowCount() !== 1) {
                    return $no('linked', 'the account changed while it was being linked', (int)$user['id']);
                }
                audit_log('auth.sso.link', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                    'user_id' => (int)$user['id'], 'username' => (string)$user['username'],
                    'message' => 'Linked to a single sign-on identity by verified e-mail address',
                    'metadata' => ['issuer' => $issuer]]);
                $via = 'email';
            }
        }

        if ($user === null && $cfg['auto_provision']) {
            $role = sso_oidc_map_role($c, (string)$cfg['role_claim'], $cfg['role_map']) ?? ($cfg['default_role'] !== '' ? $cfg['default_role'] : null);
            if ($role === null) {
                return $no('no_account', 'auto-provisioning found no role for this identity');
            }
            $user = sso_oidc_provision($c, $issuer, $sub, $key, $role, $emailOk ? $email : null);
            $via = 'provisioned';
        }

        if ($user === null) {
            return $no('no_account', 'no account is linked to this identity');
        }
        if ((int)$user['is_active'] === 0) {
            return $no('inactive', 'the account is deactivated', (int)$user['id']);
        }

        if ($cfg['role_sync'] && $via !== 'provisioned') {
            $mapped = sso_oidc_map_role($c, (string)$cfg['role_claim'], $cfg['role_map']);
            if ($mapped !== null && $mapped !== $user['role']) {
                db()->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$mapped, $user['id']]);
                audit_log('auth.sso.role_sync', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                    'user_id' => (int)$user['id'], 'username' => (string)$user['username'],
                    'message' => "Role changed from {$user['role']} to {$mapped} by the identity provider's group mapping"]);
                $user['role'] = $mapped;
            }
        }
        return ['user' => $user, 'code' => '', 'error' => '', 'via' => $via, 'user_id' => (int)$user['id']];
    }

    /**
     * A new account for a provider identity. It has no usable password (a random one nobody knows): it signs in
     * through the provider only, unless an administrator sets a password.
     *
     * @param array<string, mixed> $c
     * @return array<string, mixed>
     */
    function sso_oidc_provision(array $c, string $issuer, string $sub, string $key, string $role, ?string $email): array
    {
        $base = is_string($c['preferred_username'] ?? null) ? $c['preferred_username'] : ($email ?? 'sso-user');
        $base = substr(preg_replace('/[^A-Za-z0-9._@-]/', '', $base) ?: 'sso-user', 0, 56);
        $name = $base;
        for ($i = 2; $i < 1000; $i++) {
            $s = db()->prepare('SELECT 1 FROM users WHERE username = ?');
            $s->execute([$name]);
            if (!$s->fetchColumn()) {
                break;
            }
            $name = $base . '-' . $i;
        }
        db()->prepare('INSERT INTO users (username, password, email, role, is_active, first_name, last_name,
                                          oidc_issuer, oidc_subject, oidc_link_key, oidc_linked_at)
                       VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NOW())')
            ->execute([$name, password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT), $email, $role,
                is_string($c['given_name'] ?? null) ? mb_substr($c['given_name'], 0, 100) : null,
                is_string($c['family_name'] ?? null) ? mb_substr($c['family_name'], 0, 100) : null,
                $issuer, $sub, $key]);
        $id = (int)db()->lastInsertId();
        audit_log('auth.sso.provision', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$id,
            'user_id' => $id, 'username' => $name,
            'message' => "Account created by single sign-on auto-provisioning with role {$role}", 'metadata' => ['issuer' => $issuer]]);
        $s = db()->prepare('SELECT * FROM users WHERE id = ?');
        $s->execute([$id]);
        return $s->fetch(PDO::FETCH_ASSOC);
    }

    /**
     * Make this session the account's, exactly as a password sign-in does, after a new session id (fixation).
     *
     * @param array<string, mixed> $user
     */
    function sso_oidc_start_session(array $user, bool $idpMfa): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started'], $_SESSION['pending_2fa_ip'],
              $_SESSION['pending_2fa_tries'], $_SESSION['pending_2fa_via']);
        $now = time();
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role'] = $user['role'];
        $_SESSION['session_version'] = (int)($user['session_version'] ?? 0);
        $_SESSION['login_time'] = $now;
        $_SESSION['created_at'] = $now;
        $_SESSION['last_activity'] = $now;
        $_SESSION['last_regenerated'] = $now;
        $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'] ?? '';
        $_SESSION['user_agent'] = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
        $_SESSION['auth_method'] = 'oidc';
        if ($idpMfa) {
            $_SESSION['mfa_via_idp'] = true;
        } else {
            unset($_SESSION['mfa_via_idp']);
        }
        try {
            db()->prepare('UPDATE users SET last_login = NOW() WHERE id = ?')->execute([$user['id']]);
        } catch (Throwable $e) {
            // non-fatal
        }
        if (function_exists('auth_sync_session')) {
            auth_sync_session(true);
        }
    }

    function sso_oidc_audit_failure(string $code, string $why, ?int $userId = null): void
    {
        error_log('SECURITY: single sign-on refused (' . $code . '): ' . $why . ' - IP ' . ($_SERVER['REMOTE_ADDR'] ?? ''));
        if (function_exists('audit_log')) {
            audit_log('auth.sso.login', ['success' => false, 'actor_type' => 'anonymous', 'user_id' => $userId, 'username' => null,
                'object_type' => $userId !== null ? 'user' : null, 'object_id' => $userId !== null ? (string)$userId : null,
                'message' => 'Single sign-on refused: ' . $why, 'metadata' => ['reason' => $code]]);
        }
    }

    /**
     * Whether this account may sign in with its local password. Always for administrators (break-glass), and for
     * everyone unless single sign-on is enabled with local sign-in turned off.
     *
     * @param array<string, mixed> $user
     */
    function sso_oidc_local_login_permitted(array $user, ?array $cfg = null): bool
    {
        // Administrators keep local sign-in as the break-glass path; customer accounts (msp.tenant_logins) have only
        // local sign-in, as single sign-on is for staff.
        if (in_array($user['role'] ?? '', ['admin', 'customer'], true)) {
            return true;
        }
        $cfg ??= sso_oidc_config();
        return !$cfg['enabled'] || $cfg['local_login'];
    }

    /**
     * Unlink an account from its provider identity (sso_settings.php).
     */
    function sso_oidc_unlink(int $userId): bool
    {
        $u = db()->prepare('UPDATE users SET oidc_issuer = NULL, oidc_subject = NULL, oidc_link_key = NULL, oidc_linked_at = NULL
                             WHERE id = ? AND oidc_link_key IS NOT NULL');
        $u->execute([$userId]);
        if ($u->rowCount() === 1) {
            audit_log('auth.sso.unlink', ['success' => true, 'object_type' => 'user', 'object_id' => (string)$userId,
                'message' => 'Single sign-on link removed']);
            return true;
        }
        return false;
    }
}
