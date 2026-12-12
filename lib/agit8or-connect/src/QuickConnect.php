<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Protocol revision 1.1: Quick Connect extensions (QUICK_CONNECT_SPECIFICATION.md): qc-bootstrap/1 (signed
 * invitation, authorisation code + PKCE S256, signed acceptance, DPoP-bound exchange answered by the unchanged v1
 * ack), qc-source-binding/1 (signed egress declarations) and qc-diagnostics/1 (qc_probe).
 *
 * A straight port of python/agit8or_connect/quick_connect.py: pure functions, same check order and codes,
 * byte-exact with test-vectors/qc-*.json.
 */
final class QuickConnect
{
    public const REVISION = '1.1';
    public const PROTOCOL_ID_1_1 = 'agit8or-connect/1.1';
    public const EXT_BOOTSTRAP = 'qc-bootstrap';
    public const EXT_SOURCE_BINDING = 'qc-source-binding';
    public const EXT_DIAGNOSTICS = 'qc-diagnostics';
    public const BOOTSTRAP_ID = 'qc-bootstrap/1';
    public const SUPPORTED_EXTENSIONS = ['qc-bootstrap' => [1], 'qc-source-binding' => [1], 'qc-diagnostics' => [1]];
    public const EXTENSION_ENDPOINTS = ['qc-bootstrap' => ['qc_authorize', 'qc_exchange'], 'qc-source-binding' => [], 'qc-diagnostics' => ['qc_probe']];
    public const EXTENSION_REQUIRES = ['qc-bootstrap' => ['qc-source-binding']];
    public const TYP_INVITATION = 'agit8or-qc-invitation+jwt';
    public const TYP_ACCEPT = 'agit8or-qc-accept+jwt';
    public const TYP_EXCHANGE = 'agit8or-qc-exchange+jwt';
    public const INVITATION_MAX_LIFETIME = 600;
    public const ACCEPT_MAX_LIFETIME = 600;
    public const EXCHANGE_MAX_LIFETIME = 120;
    public const CODE_TTL = 120;
    public const TEMPORARY_RULE_TTL = 900;
    public const MAX_INVITATION_LENGTH = 4096;
    public const MAX_EGRESS = 8;
    public const MAX_NOTE = 100;
    public const MAX_URL = 512;
    public const SKEW = 120;
    public const API = '/connect/v1';
    public const AUTHORIZE_ENTRY_PATH = '/agit8or-connect/qc-authorize';
    public const EXCHANGE_PATH = '/connect/v1/qc/exchange';
    public const PROBE_PATH = '/connect/v1/qc/probe';
    public const NS_INVITATION = 'qc-inv';
    public const NS_EXCHANGE = 'qc-exchange';
    public const NS_CODE = 'qc-code';
    public const PROBE_SOURCE_CHECKS = ['ok', 'not_authorised', 'not_enforced'];

    private const B64URL_RE = '/^[A-Za-z0-9_-]+$/D';
    private const JTI_RE = '/^[A-Za-z0-9_-]{16,128}$/D';
    private const VERIFIER_RE = '/^[A-Za-z0-9._~-]{43,128}$/D';
    private const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    private const REFUSED_NETS = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4', '100.100.100.200/32',
                                  '192.0.0.192/32', '::/128', '::1/128', '::ffff:0:0/96', 'fe80::/10', 'ff00::/8', 'fd00:ec2::254/128'];
    private const PRIVATE_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'];
    private const MIN_PREFIX = [4 => 16, 6 => 32];
    private const NET_SYNTAX = '/^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]{2,45})(?:\/(?:0|[1-9][0-9]{0,2}))?$/D';
    private const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';

    private static function now(?int $now): int
    {
        return $now ?? time();
    }

    private static function nets(array $list): array
    {
        return array_map([Ip::class, 'net'], $list);
    }

    // --- random values -----------------------------------------------------------------------------

    public static function generateCode(): string
    {
        return Bytes::b64url(random_bytes(32));
    }

    public static function generateState(): string
    {
        return Bytes::b64url(random_bytes(32));
    }

    public static function generateNonce(): string
    {
        return Bytes::b64url(random_bytes(32));
    }

    public static function generatePkceVerifier(): string
    {
        return Bytes::b64url(random_bytes(32));
    }

    public static function pkceChallenge(mixed $verifier): string
    {
        if (!is_string($verifier) || !preg_match(self::VERIFIER_RE, $verifier)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'code_verifier malformed');
        }
        return Bytes::sha256B64url($verifier);
    }

    // --- addresses and URLs ------------------------------------------------------------------------

    public static function normalizeNet(mixed $value): string
    {
        if (!is_string($value) || !preg_match(self::NET_SYNTAX, $value)) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'address malformed');
        }
        $net = Ip::parseNet($value, true);
        if ($net === null) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'address malformed');
        }
        if ($net[0] === 6 && Ip::overlaps($net, Ip::net('::ffff:0:0/96'))) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'IPv4-mapped IPv6 addresses are not accepted');
        }
        return Ip::netText($net);
    }

    public static function isPrivateNet(string $net): bool
    {
        $n = Ip::net(self::normalizeNet($net));
        foreach (self::nets(self::PRIVATE_NETS) as $p) {
            if (Ip::overlaps($n, $p)) {
                return true;
            }
        }
        return false;
    }

    public static function checkNet(mixed $value): string
    {
        $canon = self::normalizeNet($value);
        if ($canon !== $value) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'address is not in canonical form');
        }
        $n = Ip::net($canon);
        if ($n[2] < self::MIN_PREFIX[$n[0]]) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'address range too broad');
        }
        foreach (self::nets(self::REFUSED_NETS) as $r) {
            if (Ip::overlaps($n, $r)) {
                throw new ConnectError(ConnectError::INVALID_EGRESS, 'loopback, link-local, multicast, unspecified, mapped or metadata address');
            }
        }
        return $canon;
    }

    /** Builder helper: [['net' => canonical, 'note' => string]] in the given order. */
    public static function egressEntries(array $nets, array $notes = []): array
    {
        $out = [];
        foreach ($nets as $item) {
            [$net, $note] = is_array($item) ? [$item['net'] ?? null, $item['note'] ?? ''] : [$item, ''];
            $canon = self::normalizeNet($net);
            $out[] = ['net' => $canon, 'note' => mb_substr((string)(($notes[$canon] ?? $note) ?: ''), 0, self::MAX_NOTE)];
        }
        return self::validateEgress($out);
    }

    public static function validateEgress(mixed $entries): array
    {
        if (!is_array($entries) || !array_is_list($entries) || count($entries) < 1 || count($entries) > self::MAX_EGRESS) {
            throw new ConnectError(ConnectError::INVALID_EGRESS, 'egress must list 1 to 8 addresses');
        }
        $seen = [];
        foreach ($entries as $e) {
            $e = Json::members($e);
            if ($e === null || !is_string($e['net'] ?? null)) {
                throw new ConnectError(ConnectError::INVALID_EGRESS, 'egress entry malformed');
            }
            $note = $e['note'] ?? '';
            if (!is_string($note) || mb_strlen($note) > self::MAX_NOTE) {
                throw new ConnectError(ConnectError::INVALID_EGRESS, 'egress note malformed');
            }
            $net = self::checkNet($e['net']);
            if (isset($seen[$net])) {
                throw new ConnectError(ConnectError::INVALID_EGRESS, 'egress address listed twice');
            }
            $seen[$net] = true;
        }
        return $entries;
    }

    public static function egressNets(array $entries): array
    {
        return array_map(static fn($e) => (Json::members($e) ?? [])['net'] ?? '', $entries);
    }

    public static function sourceInEgress(string $source, array $entries): bool
    {
        $a = Ip::parse($source);
        if ($a === null) {
            return false;
        }
        $a = Ip::mappedV4($a) ?? $a;
        foreach ($entries as $e) {
            $n = Ip::parseNet((Json::members($e) ?? [])['net'] ?? null, false);
            if ($n !== null && Ip::contains($n, $a)) {
                return true;
            }
        }
        return false;
    }

    private static function ascii(mixed $s): bool
    {
        return is_string($s) && $s !== '' && preg_match('/^[\x21-\x7e]+$/D', $s) === 1;
    }

    /** @return array{0:string,1:int,2:string} [host, port, path] in the strict canonical grammar (§4.3) */
    public static function parseHttpsUrl(mixed $url, string $code = ConnectError::INVALID_BASE): array
    {
        if (!self::ascii($url) || strlen($url) > self::MAX_URL) {
            throw new ConnectError($code, 'URL malformed');
        }
        $re = '/^https:\/\/(' . self::LABEL . '(?:\.' . self::LABEL . ')*|\[[0-9a-f:.]+\])(?::([1-9][0-9]{0,4}))?((?:\/[A-Za-z0-9._~-]+)*)$/D';
        if (!preg_match($re, $url, $m)) {
            throw new ConnectError($code, 'URL is not in canonical form');
        }
        $host = $m[1];
        $portS = $m[2] ?? '';
        $path = $m[3] ?? '';
        foreach (explode('/', $path) as $seg) {
            if ($seg === '.' || $seg === '..') {
                throw new ConnectError($code, 'URL path malformed');
            }
        }
        $port = $portS !== '' ? (int)$portS : 443;
        if ($port > 65535 || ($port === 443 && $portS !== '')) {
            throw new ConnectError($code, 'URL port malformed');
        }
        if (str_starts_with($host, '[')) {
            $inner = substr($host, 1, -1);
            $ip = Ip::parse($inner);
            if ($ip === null || $ip[0] !== 6) {
                throw new ConnectError($code, 'URL host malformed');
            }
            if (Ip::mappedV4($ip) !== null || Ip::format($ip) !== $inner) {
                throw new ConnectError($code, 'URL host is not canonical');
            }
        } elseif (preg_match('/^[0-9.]+$/D', $host)) {
            $ip = Ip::parse($host);
            if ($ip === null || $ip[0] !== 4) {
                throw new ConnectError($code, 'URL host malformed');
            }
            if (Ip::format($ip) !== $host) {
                throw new ConnectError($code, 'URL host is not canonical');
            }
        } elseif (strlen($host) > 253) {
            throw new ConnectError($code, 'URL host too long');
        }
        return [$host, $port, $path];
    }

    public static function originOf(mixed $url, string $code = ConnectError::INVALID_BASE): string
    {
        [$host, $port] = self::parseHttpsUrl($url, $code);
        return "https://{$host}" . ($port !== 443 ? ":{$port}" : '');
    }

    /** @return array{0:string,1:int} */
    public static function originHostPort(string $origin): array
    {
        [$host, $port] = self::parseHttpsUrl($origin);
        return [str_starts_with($host, '[') ? substr($host, 1, -1) : $host, $port];
    }

    public static function checkBase(mixed $url, array $allowedPorts = [443]): string
    {
        [$host, $port] = self::parseHttpsUrl($url, ConnectError::INVALID_BASE);
        if (!in_array($port, $allowedPorts, true)) {
            throw new ConnectError(ConnectError::INVALID_BASE, 'base port not allowed');
        }
        if ($host === 'localhost' || str_ends_with($host, '.localhost')) {
            throw new ConnectError(ConnectError::INVALID_BASE, 'base host not allowed');
        }
        $ip = Ip::parse(trim($host, '[]'));
        if ($ip !== null) {
            foreach (self::nets(self::REFUSED_NETS) as $r) {
                if (Ip::contains($r, $ip)) {
                    throw new ConnectError(ConnectError::INVALID_BASE, 'base host not allowed');
                }
            }
        }
        return $url;
    }

    public static function checkRedirectUri(mixed $redirectUri, string $base): string
    {
        [, , $path] = self::parseHttpsUrl($redirectUri, ConnectError::INVALID_REDIRECT_URI);
        if ($path === '') {
            throw new ConnectError(ConnectError::INVALID_REDIRECT_URI, 'redirect_uri needs a path');
        }
        if (self::originOf($redirectUri, ConnectError::INVALID_REDIRECT_URI) !== self::originOf($base, ConnectError::INVALID_REDIRECT_URI)) {
            throw new ConnectError(ConnectError::INVALID_REDIRECT_URI, 'redirect_uri is not on the initiator origin');
        }
        return $redirectUri;
    }

    // --- extensions and negotiation -----------------------------------------------------------------

    /** @return int[] */
    private static function versions(mixed $value): array
    {
        if (is_bool($value)) {
            return [];
        }
        if (is_int($value)) {
            $value = [$value];
        }
        if (!is_array($value) || !array_is_list($value)) {
            return [];
        }
        $out = [];
        foreach ($value as $v) {
            if (is_int($v) && $v > 0 && $v < 1000) {
                $out[$v] = $v;
            }
        }
        sort($out);
        return array_values($out);
    }

    /** @return array<string, int[]> */
    public static function normalizeExtensions(mixed $value): array
    {
        $out = [];
        $m = Json::members($value);
        foreach ($m ?? [] as $name => $v) {
            $vs = self::versions($v);
            if (is_string($name) && $vs && strlen($name) <= 64) {
                $out[$name] = $vs;
            }
        }
        return $out;
    }

    public static function signedExtensions(array $supported = self::SUPPORTED_EXTENSIONS): array
    {
        return self::normalizeExtensions($supported);
    }

    /** scheme://host:port, as discovery.origin in the Python SDK (used to compare endpoint origins). */
    public static function urlOrigin(string $url): string
    {
        $p = parse_url($url);
        if ($p === false) {
            return '';
        }
        $scheme = strtolower($p['scheme'] ?? '');
        $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
        return $scheme . '://' . strtolower(trim($p['host'] ?? '', '[]')) . ':' . $port;
    }

    public static function advertisedExtensions(mixed $doc, string $discoveryUrl): array
    {
        $d = Json::members($doc);
        if ($d === null) {
            return [];
        }
        $ext = self::normalizeExtensions($d['extensions'] ?? null);
        $eps = Json::members($d['endpoints'] ?? null) ?? [];
        $want = self::urlOrigin($discoveryUrl);
        foreach (self::EXTENSION_ENDPOINTS as $name => $needed) {
            if (!isset($ext[$name])) {
                continue;
            }
            foreach ($needed as $ep) {
                $v = $eps[$ep] ?? null;
                if (!is_string($v) || $v === '' || !self::ascii($v) || self::urlOrigin($v) !== $want) {
                    unset($ext[$name]);
                    break;
                }
            }
        }
        return $ext;
    }

    /** @return array<string,int> name => highest common version */
    public static function negotiateExtensions(array $theirs, array $ours = self::SUPPORTED_EXTENSIONS, array $requires = self::EXTENSION_REQUIRES): array
    {
        $out = [];
        foreach ($ours as $name => $ourVersions) {
            $common = array_intersect($ourVersions, self::versions(array_values((array)($theirs[$name] ?? []))));
            if ($common) {
                $out[$name] = max($common);
            }
        }
        foreach ($requires as $name => $needs) {
            if (isset($out[$name])) {
                foreach ($needs as $n) {
                    if (!isset($out[$n])) {
                        unset($out[$name]);
                        break;
                    }
                }
            }
        }
        ksort($out, SORT_STRING);
        return $out;
    }

    public static function pairingFlow(array $negotiated): string
    {
        return ($negotiated[self::EXT_BOOTSTRAP] ?? null) === 1 ? self::BOOTSTRAP_ID : 'code';
    }

    public static function checkNoDowngrade(mixed $signed, mixed $discovered, array $ours = self::SUPPORTED_EXTENSIONS): void
    {
        $disc = self::normalizeExtensions($discovered);
        foreach (self::normalizeExtensions($signed) as $name => $versions) {
            if (!isset($ours[$name])) {
                continue;
            }
            foreach ($versions as $v) {
                if (in_array($v, $ours[$name], true) && !in_array($v, $disc[$name] ?? [], true)) {
                    throw new ConnectError(ConnectError::DOWNGRADE_DETECTED, "discovery no longer advertises {$name}", 403);
                }
            }
        }
    }

    public static function discoveryEndpoints(string $base, ?string $authorizeUrl = null, array $extensions = self::SUPPORTED_EXTENSIONS): array
    {
        $b = rtrim($base, '/');
        $out = [];
        if (isset($extensions[self::EXT_BOOTSTRAP])) {
            $out['qc_authorize'] = $authorizeUrl ?? $b . self::AUTHORIZE_ENTRY_PATH;
            $out['qc_exchange'] = $b . self::EXCHANGE_PATH;
        }
        if (isset($extensions[self::EXT_DIAGNOSTICS])) {
            $out['qc_probe'] = $b . self::PROBE_PATH;
        }
        return $out;
    }

    public static function extendDiscoveryDocument(array $doc, string $base, ?string $authorizeUrl = null, array $extensions = self::SUPPORTED_EXTENSIONS): array
    {
        $doc['revision'] = self::REVISION;
        $ext = [];
        foreach (self::signedExtensions($extensions) as $k => $v) {
            $ext[$k] = count($v) === 1 ? $v[0] : $v;
        }
        $doc['extensions'] = $ext;
        $doc['endpoints'] = array_merge(Json::members($doc['endpoints'] ?? null) ?? [], self::discoveryEndpoints($base, $authorizeUrl, $extensions));
        return $doc;
    }

    // --- browser legs ------------------------------------------------------------------------------

    private static function qencode(string $s): string
    {
        return str_replace('%20', '+', rawurlencode($s));
    }

    private static function urlencodePairs(array $pairs): string
    {
        return implode('&', array_map(fn($p) => self::qencode($p[0]) . '=' . self::qencode($p[1]), $pairs));
    }

    /** Single-valued query parameters; a repeated parameter is refused. */
    public static function parseQuery(string $urlOrQuery): array
    {
        $q = str_contains($urlOrQuery, '?') ? explode('?', $urlOrQuery, 2)[1] : $urlOrQuery;
        $q = explode('#', $q, 2)[0];
        $out = [];
        foreach (explode('&', $q) as $pair) {
            if ($pair === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, '');
            $k = urldecode($k);
            if (array_key_exists($k, $out)) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "parameter {$k} repeated");
            }
            $out[$k] = urldecode($v);
        }
        return $out;
    }

    private static function checkState(mixed $state): string
    {
        if (!is_string($state) || !preg_match(self::B64URL_RE, $state) || strlen($state) < 22 || strlen($state) > 128) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'state malformed');
        }
        return $state;
    }

    public static function authorizationUrl(string $authorizeEndpoint, string $invitation, string $state): string
    {
        self::checkState($state);
        $sep = str_contains($authorizeEndpoint, '?') ? '&' : '?';
        return $authorizeEndpoint . $sep . self::urlencodePairs([['invitation', $invitation], ['state', $state]]);
    }

    public static function authorizationResponseUrl(string $redirectUri, string $state, ?string $code = null,
                                                    ?string $accept = null, ?string $error = null): string
    {
        self::checkState($state);
        if ($error !== null) {
            $params = [['error', $error], ['state', $state]];
        } else {
            if (!$code || !$accept) {
                throw new \InvalidArgumentException('code and accept are required');
            }
            $params = [['accept', $accept], ['code', $code], ['state', $state]];
        }
        return $redirectUri . '?' . self::urlencodePairs($params);
    }

    public static function parseAuthorizationResponse(string $url, string $expectedState): array
    {
        $q = self::parseQuery($url);
        $state = $q['state'] ?? '';
        if ($state === '' || !hash_equals($expectedState, $state)) {
            throw new ConnectError(ConnectError::STATE_MISMATCH, 'state does not match this attempt', 400);
        }
        if (array_key_exists('error', $q)) {
            $err = preg_match('/^[a-z_]{1,64}$/D', $q['error']) ? $q['error'] : ConnectError::INVALID_REQUEST;
            throw new ConnectError($err, 'the other application refused the request', 400);
        }
        $code = $q['code'] ?? '';
        $accept = $q['accept'] ?? '';
        if (!preg_match(self::B64URL_RE, $code) || strlen($code) !== 43 || $accept === '') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'authorisation response incomplete');
        }
        return ['code' => $code, 'accept' => $accept, 'state' => $state];
    }

    // --- shared claim checks -----------------------------------------------------------------------

    private static function app(mixed $app): array
    {
        $a = Json::members($app) ?? [];
        $out = [];
        foreach (['type', 'version', 'display_name', 'installation_id'] as $k) {
            $out[$k] = (string)($a[$k] ?? '');
        }
        return $out;
    }

    private static function requireStr(array $claims, string $name, ?string $pattern = null, string $code = ConnectError::INVALID_REQUEST): string
    {
        $v = $claims[$name] ?? null;
        if (!is_string($v) || $v === '' || ($pattern !== null && !preg_match($pattern, $v))) {
            throw new ConnectError($code, "{$name} malformed");
        }
        return $v;
    }

    private static function checkExtensionClaims(array $claims): void
    {
        if (($claims['protocol'] ?? null) !== self::PROTOCOL_ID_1_1 || ($claims['ext'] ?? null) !== self::BOOTSTRAP_ID) {
            throw new ConnectError(ConnectError::UNSUPPORTED_VERSION, 'not an agit8or-connect/1.1 qc-bootstrap/1 message');
        }
    }

    private static function checkSignedExtensions(array $claims): array
    {
        $ext = self::normalizeExtensions($claims['extensions'] ?? null);
        if (!in_array(1, $ext[self::EXT_BOOTSTRAP] ?? [], true) || !in_array(1, $ext[self::EXT_SOURCE_BINDING] ?? [], true)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'extensions must include qc-bootstrap/1 and qc-source-binding/1');
        }
        return $ext;
    }

    /** @return array{0: array, 1: PublicKey} */
    private static function headerKey(mixed $token, string $typ): array
    {
        $header = Jws::unverifiedHeader($token);
        if (($header['typ'] ?? null) !== $typ) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, "expected a {$typ} token", 401);
        }
        try {
            $key = Keys::fromJwk($header['jwk'] ?? null);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, $e->safeMessage, 401);
        }
        if (isset($header['kid']) && $header['kid'] !== Keys::thumbprint($key)) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'kid does not match the header key', 401);
        }
        return [$header, $key];
    }

    private static function sortedUnique(array $a): array
    {
        $a = array_values(array_unique(array_map('strval', $a)));
        sort($a, SORT_STRING);
        return $a;
    }

    // --- invitation --------------------------------------------------------------------------------

    /** @return array{0: string, 1: array} */
    public static function buildInvitation(PrivateKey $key, array $initiatorApp, string $responderOrigin, string $attempt,
                                           string $base, string $redirectUri, array $egress, array $requestedScopes,
                                           string $codeChallenge, string $nonce, ?string $responderInstallation = null,
                                           array $extensions = self::SUPPORTED_EXTENSIONS, ?int $now = null,
                                           ?string $jti = null, int $lifetime = self::INVITATION_MAX_LIFETIME): array
    {
        if ($lifetime <= 0 || $lifetime > 3600) {
            throw new \InvalidArgumentException('lifetime out of range');
        }
        $iat = self::now($now);
        $jwk = Keys::publicJwk($key);
        $claims = [
            'protocol' => self::PROTOCOL_ID_1_1, 'ext' => self::BOOTSTRAP_ID, 'extensions' => self::signedExtensions($extensions),
            'iss' => $initiatorApp['installation_id'], 'aud' => self::originOf($responderOrigin),
            'iat' => $iat, 'exp' => $iat + $lifetime, 'jti' => $jti ?? Bytes::b64url(random_bytes(18)),
            'attempt' => $attempt, 'app' => self::app($initiatorApp), 'base' => $base, 'redirect_uri' => $redirectUri,
            'egress' => self::egressEntries($egress), 'requested_scopes' => self::sortedUnique($requestedScopes),
            'code_challenge' => $codeChallenge, 'code_challenge_method' => 'S256', 'nonce' => $nonce,
        ];
        if ($responderInstallation) {
            $claims['responder_installation'] = $responderInstallation;
        }
        $token = Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_INVITATION, 'kid' => $jwk['kid'], 'jwk' => $jwk], $claims);
        return [$token, $claims];
    }

    /** @return array{0: array, 1: array} [claims, initiator public JWK] */
    public static function verifyInvitation(mixed $token, string $responderOrigin, ReplayStore $replay, ?int $now = null,
                                            ?string $responderInstallation = null, array $allowedPorts = [443]): array
    {
        if (is_string($token) && strlen($token) > self::MAX_INVITATION_LENGTH) {
            throw new ConnectError(ConnectError::TOO_LARGE, 'invitation too large', 413);
        }
        [, $key] = self::headerKey($token, self::TYP_INVITATION);
        try {
            $claims = Jws::verify($token, $key, typ: self::TYP_INVITATION, now: $now, maxLifetime: self::INVITATION_MAX_LIFETIME,
                skew: self::SKEW, required: ['protocol', 'ext', 'iss', 'aud', 'iat', 'exp', 'jti', 'attempt', 'app', 'base',
                    'redirect_uri', 'egress', 'code_challenge', 'code_challenge_method', 'nonce', 'extensions']);
        } catch (ConnectError $e) {
            if ($e->errorCode === ConnectError::EXPIRED) {
                throw new ConnectError(ConnectError::INVITATION_EXPIRED, 'invitation expired', 400);
            }
            throw $e;
        }
        self::checkExtensionClaims($claims);
        if (($claims['aud'] ?? null) !== self::originOf($responderOrigin)) {
            throw new ConnectError(ConnectError::WRONG_AUDIENCE, 'invitation is for another application', 400);
        }
        if (array_key_exists('responder_installation', $claims) && $claims['responder_installation'] !== $responderInstallation) {
            throw new ConnectError(ConnectError::WRONG_AUDIENCE, 'invitation is for another installation', 400);
        }
        self::requireStr($claims, 'iss', self::UUID_RE);
        self::requireStr($claims, 'jti', self::JTI_RE);
        self::requireStr($claims, 'attempt', self::UUID_RE);
        $app = Json::members($claims['app'] ?? null);
        if ($app === null || ($app['installation_id'] ?? null) !== $claims['iss']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'app identity does not match the issuer');
        }
        if (($claims['code_challenge_method'] ?? null) !== 'S256') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'only S256 is accepted');
        }
        $cc = $claims['code_challenge'] ?? null;
        if (!is_string($cc) || strlen($cc) !== 43 || !preg_match(self::B64URL_RE, $cc)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'code_challenge malformed');
        }
        $n = $claims['nonce'] ?? null;
        if (!is_string($n) || strlen($n) < 22 || strlen($n) > 128 || !preg_match(self::B64URL_RE, $n)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'nonce malformed');
        }
        $scopes = $claims['requested_scopes'] ?? [];
        if (!is_array($scopes) || !array_is_list($scopes) || array_filter($scopes, fn($s) => !is_string($s))) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'requested_scopes must be a list of strings');
        }
        self::checkBase($claims['base'], $allowedPorts);
        self::checkRedirectUri($claims['redirect_uri'], $claims['base']);
        self::validateEgress($claims['egress']);
        self::checkSignedExtensions($claims);
        if (!$replay->add(self::NS_INVITATION, "{$claims['iss']}:{$claims['jti']}", $claims['exp'] + self::SKEW)) {
            throw new ConnectError(ConnectError::INVITATION_USED, 'invitation already used', 400);
        }
        return [$claims, Keys::publicJwk($key)];
    }

    // --- accept ------------------------------------------------------------------------------------

    public static function buildAccept(PrivateKey $key, array $responderApp, array $invitation, string $invitationJws,
                                       string $connectionId, string $base, array $egress, string $code,
                                       array $extensions = self::SUPPORTED_EXTENSIONS, ?int $now = null,
                                       int $lifetime = self::ACCEPT_MAX_LIFETIME): string
    {
        $iat = self::now($now);
        $jwk = Keys::publicJwk($key);
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_ACCEPT, 'kid' => $jwk['kid'], 'jwk' => $jwk], [
            'protocol' => self::PROTOCOL_ID_1_1, 'ext' => self::BOOTSTRAP_ID, 'extensions' => self::signedExtensions($extensions),
            'iss' => $responderApp['installation_id'], 'aud' => $invitation['iss'], 'iat' => $iat, 'exp' => $iat + $lifetime,
            'attempt' => $invitation['attempt'], 'invitation' => $invitation['jti'],
            'invitation_sha256' => Bytes::sha256Hex($invitationJws), 'connection_id' => $connectionId,
            'app' => self::app($responderApp), 'base' => $base, 'egress' => self::egressEntries($egress),
            'code_sha256' => Bytes::sha256Hex($code)]);
    }

    /** @return array{0: array, 1: array} [claims, responder public JWK] */
    public static function verifyAccept(mixed $token, array $invitation, string $invitationJws, mixed $code, ?int $now = null,
                                        array $allowedPorts = [443]): array
    {
        [, $key] = self::headerKey($token, self::TYP_ACCEPT);
        $claims = Jws::verify($token, $key, typ: self::TYP_ACCEPT, now: $now, maxLifetime: self::ACCEPT_MAX_LIFETIME, skew: self::SKEW,
            required: ['protocol', 'ext', 'extensions', 'iss', 'aud', 'iat', 'exp', 'attempt', 'invitation', 'invitation_sha256',
                'connection_id', 'app', 'base', 'egress', 'code_sha256']);
        self::checkExtensionClaims($claims);
        if (($claims['aud'] ?? null) !== $invitation['iss']) {
            throw new ConnectError(ConnectError::WRONG_AUDIENCE, 'acceptance is for another installation', 401);
        }
        if (($claims['invitation'] ?? null) !== $invitation['jti'] || ($claims['attempt'] ?? null) !== $invitation['attempt']
            || ($claims['invitation_sha256'] ?? null) !== Bytes::sha256Hex($invitationJws)) {
            throw new ConnectError(ConnectError::WRONG_ATTEMPT, 'acceptance is for another attempt', 401);
        }
        if (!is_string($code) || !hash_equals((string)($claims['code_sha256'] ?? ''), Bytes::sha256Hex($code))) {
            throw new ConnectError(ConnectError::INVALID_GRANT, 'code does not belong to this acceptance', 401);
        }
        self::requireStr($claims, 'iss', self::UUID_RE);
        self::requireStr($claims, 'connection_id', self::UUID_RE);
        $app = Json::members($claims['app'] ?? null);
        if ($app === null || ($app['installation_id'] ?? null) !== $claims['iss']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'app identity does not match the issuer');
        }
        self::checkBase($claims['base'], $allowedPorts);
        if (self::originOf($claims['base']) !== $invitation['aud']) {
            throw new ConnectError(ConnectError::DESTINATION_MISMATCH, 'the answering application is not the approved destination', 401);
        }
        self::validateEgress($claims['egress']);
        self::checkSignedExtensions($claims);
        return [$claims, Keys::publicJwk($key)];
    }

    public static function checkDiscoveredIdentity(array $accept, mixed $discoveryDoc, string $discoveryUrl): array
    {
        $d = Json::members($discoveryDoc) ?? [];
        $app = Json::members($d['app'] ?? null);
        if ($app === null || ($app['installation_id'] ?? null) !== $accept['iss']) {
            throw new ConnectError(ConnectError::IDENTITY_MISMATCH, 'discovery identity differs from the signed acceptance', 403);
        }
        $adv = self::advertisedExtensions($discoveryDoc, $discoveryUrl);
        self::checkNoDowngrade($accept['extensions'] ?? [], $adv);
        $negotiated = self::negotiateExtensions($adv);
        if (self::pairingFlow($negotiated) !== self::BOOTSTRAP_ID) {
            throw new ConnectError(ConnectError::DOWNGRADE_DETECTED, 'qc-bootstrap/1 not negotiated', 403);
        }
        return $negotiated;
    }

    // --- exchange ----------------------------------------------------------------------------------

    /** @return array{0: string, 1: array} */
    public static function buildExchange(PrivateKey $key, array $invitation, array $accept, string $acceptJws, string $code,
                                         string $codeVerifier, array $initiatorApp, string $discoveryUrl, array $requestedScopes,
                                         array $proposedTenants = [], ?int $now = null, ?string $jti = null, int $lifetime = 60): array
    {
        if ($lifetime <= 0 || $lifetime > self::EXCHANGE_MAX_LIFETIME) {
            throw new \InvalidArgumentException('lifetime out of range');
        }
        $iat = self::now($now);
        $jwk = Keys::publicJwk($key);
        $tenants = [];
        foreach ($proposedTenants as $t) {
            $t = Json::members($t) ?? [];
            $tenants[] = ['id' => (string)$t['id'], 'label' => mb_substr((string)($t['label'] ?? ''), 0, 200)];
        }
        $claims = [
            'protocol' => self::PROTOCOL_ID_1_1, 'ext' => self::BOOTSTRAP_ID, 'iss' => $initiatorApp['installation_id'],
            'aud' => $accept['iss'], 'iat' => $iat, 'exp' => $iat + $lifetime, 'jti' => $jti ?? Bytes::b64url(random_bytes(18)),
            'code' => $code, 'code_verifier' => $codeVerifier, 'invitation' => $invitation['jti'],
            'accept_sha256' => Bytes::sha256Hex($acceptJws), 'app' => self::app($initiatorApp),
            'connection_id' => $invitation['attempt'], 'discovery_url' => $discoveryUrl, 'connection_key' => $jwk,
            'requested_scopes' => self::sortedUnique($requestedScopes), 'proposed_tenants' => $tenants,
        ];
        return [Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_EXCHANGE, 'kid' => $jwk['kid']], $claims), $claims];
    }

    public static function exchangeCodeSha256(mixed $token): string
    {
        try {
            $code = Jws::unverifiedPayload($token)['code'] ?? null;
        } catch (ConnectError) {
            return '';
        }
        return (is_string($code) && $code !== '') ? Bytes::sha256Hex($code) : '';
    }

    /** Responder, at POST qc_exchange, after the source-address layer passed. Order is normative (§6.4). */
    public static function verifyExchange(mixed $token, string $dpop, string $url, array $invitation, mixed $invitationJwk,
                                          string $acceptJws, string $codeSha256, int $codeExpiresAt, string $responderInstallation,
                                          ReplayStore $replay, ?int $now = null): array
    {
        $nowI = self::now($now);
        $header = Jws::unverifiedHeader($token);
        if (($header['typ'] ?? null) !== self::TYP_EXCHANGE) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'expected a ' . self::TYP_EXCHANGE . ' token', 401);
        }
        $key = Keys::fromJwk($invitationJwk);
        $kid = Keys::thumbprint($key);
        if (($header['kid'] ?? null) !== $kid) {
            throw new ConnectError(ConnectError::KEY_MISMATCH, 'exchange not signed by the invitation key', 401);
        }
        $claims = Jws::verify($token, $key, typ: self::TYP_EXCHANGE, now: $nowI, maxLifetime: self::EXCHANGE_MAX_LIFETIME,
            skew: self::SKEW, required: ['protocol', 'ext', 'iss', 'aud', 'iat', 'exp', 'jti', 'code', 'code_verifier',
                'invitation', 'accept_sha256', 'app', 'connection_id', 'connection_key']);
        self::checkExtensionClaims($claims);
        if (($claims['aud'] ?? null) !== $responderInstallation) {
            throw new ConnectError(ConnectError::WRONG_AUDIENCE, 'exchange is for another installation', 401);
        }
        if (($claims['iss'] ?? null) !== $invitation['iss'] || ($claims['invitation'] ?? null) !== $invitation['jti']
            || ($claims['connection_id'] ?? null) !== $invitation['attempt'] || ($claims['accept_sha256'] ?? null) !== Bytes::sha256Hex($acceptJws)) {
            throw new ConnectError(ConnectError::WRONG_ATTEMPT, 'exchange is for another attempt', 401);
        }
        try {
            $announced = Keys::thumbprint(Keys::fromJwk($claims['connection_key'] ?? null));
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::KEY_MISMATCH, $e->safeMessage, 401);
        }
        if ($announced !== $kid) {
            throw new ConnectError(ConnectError::KEY_MISMATCH, 'connection_key is not the invitation key', 401);
        }
        $app = Json::members($claims['app'] ?? null);
        if ($app === null || ($app['installation_id'] ?? null) !== $claims['iss']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'app identity does not match the issuer');
        }
        self::requireStr($claims, 'jti', self::JTI_RE);
        if (array_key_exists('requested_scopes', $claims) && !(is_array($claims['requested_scopes']) && array_is_list($claims['requested_scopes']))) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'requested_scopes must be a list');
        }
        $code = $claims['code'] ?? null;
        if (!is_string($code) || !hash_equals($codeSha256, Bytes::sha256Hex($code))) {
            throw new ConnectError(ConnectError::INVALID_GRANT, 'unknown authorisation code', 400);
        }
        if ($nowI >= $codeExpiresAt) {
            throw new ConnectError(ConnectError::CODE_EXPIRED, 'authorisation code expired', 400);
        }
        $verifier = $claims['code_verifier'] ?? null;
        if (!is_string($verifier) || !preg_match(self::VERIFIER_RE, $verifier)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'code_verifier malformed');
        }
        if (!hash_equals((string)($invitation['code_challenge'] ?? ''), self::pkceChallenge($verifier))) {
            throw new ConnectError(ConnectError::PKCE_MISMATCH, 'code_verifier does not match the challenge', 400);
        }
        Tokens::verifyDpopProof($dpop, 'POST', $url, $replay, $nowI, null, $kid);
        if (!$replay->add(self::NS_EXCHANGE, "{$claims['iss']}:{$claims['jti']}", $claims['exp'] + self::SKEW)) {
            throw new ConnectError(ConnectError::REPLAYED, 'exchange already submitted', 401);
        }
        if (!$replay->add(self::NS_CODE, $codeSha256, $codeExpiresAt + self::SKEW)) {
            throw new ConnectError(ConnectError::CODE_USED, 'authorisation code already used', 400);
        }
        return $claims;
    }

    // --- transcript and SAS ------------------------------------------------------------------------

    public static function transcriptHash(string $invitationJws, string $acceptJws, string $exchangeJws, string $initiatorInstallation,
                                          string $initiatorJkt, array $initiatorEgress, string $responderInstallation,
                                          string $responderJkt, array $responderEgress, string $destinationHost, int $destinationPort): string
    {
        return Bytes::sha256Hex(Json::canonical([
            'v' => self::PROTOCOL_ID_1_1 . ' qc-transcript',
            'invitation_sha256' => Bytes::sha256Hex($invitationJws),
            'accept_sha256' => Bytes::sha256Hex($acceptJws),
            'exchange_sha256' => Bytes::sha256Hex($exchangeJws),
            'initiator' => ['installation_id' => $initiatorInstallation, 'jkt' => $initiatorJkt, 'egress' => array_values($initiatorEgress)],
            'responder' => ['installation_id' => $responderInstallation, 'jkt' => $responderJkt, 'egress' => array_values($responderEgress)],
            'destination' => ['host' => $destinationHost, 'port' => $destinationPort],
        ]));
    }

    /** Call only with messages this side has already verified. */
    public static function transcriptFromMessages(string $invitationJws, string $acceptJws, string $exchangeJws): string
    {
        $inv = Jws::unverifiedPayload($invitationJws);
        $acc = Jws::unverifiedPayload($acceptJws);
        $ka = Keys::fromJwk(Jws::unverifiedHeader($invitationJws)['jwk'] ?? null);
        $kb = Keys::fromJwk(Jws::unverifiedHeader($acceptJws)['jwk'] ?? null);
        [$host, $port] = self::originHostPort($inv['aud']);
        return self::transcriptHash($invitationJws, $acceptJws, $exchangeJws, $inv['iss'], Keys::thumbprint($ka),
            self::egressNets($inv['egress']), $acc['iss'], Keys::thumbprint($kb), self::egressNets($acc['egress']), $host, $port);
    }

    public static function sas(string $transcript): string
    {
        return Pairing::shortAuthenticationString($transcript);
    }

    public static function checkAckKey(mixed $ackJwk, mixed $acceptJwk): void
    {
        if (Keys::thumbprint(Keys::fromJwk($ackJwk)) !== Keys::thumbprint(Keys::fromJwk($acceptJwk))) {
            throw new ConnectError(ConnectError::KEY_MISMATCH, 'ack not signed by the acceptance key', 401);
        }
    }

    // --- qc-diagnostics/1 --------------------------------------------------------------------------

    public static function probeRequestBody(?string $nonce = null): array|\stdClass
    {
        return $nonce ? ['nonce' => $nonce] : new \stdClass();
    }

    public static function buildProbeResponse(string $observedSource, int $serverTime, string $connectionState, string $sourceCheck,
                                              string $tokenCheck = 'ok', ?int $peerReachedAt = null, ?string $nonce = null): array
    {
        $ip = Ip::parse($observedSource);
        if ($ip === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'observed_source malformed');
        }
        $out = ['protocol' => self::PROTOCOL_ID_1_1, 'observed_source' => Ip::format($ip), 'server_time' => $serverTime,
                'connection_state' => $connectionState, 'checks' => ['source' => $sourceCheck, 'token' => $tokenCheck],
                'peer_reached_at' => $peerReachedAt];
        if ($nonce) {
            $out['nonce'] = $nonce;
        }
        return self::validateProbeResponse($out, $nonce);
    }

    public static function validateProbeResponse(mixed $obj, ?string $nonce = null): array
    {
        $o = Json::members($obj);
        if ($o === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'probe response must be an object');
        }
        $src = $o['observed_source'] ?? null;
        $ip = (is_string($src) && preg_match('/^[0-9A-Fa-f:.]{2,45}$/D', $src)) ? Ip::parse($src) : null;
        if ($ip === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'observed_source malformed');
        }
        if (Ip::mappedV4($ip) !== null || Ip::format($ip) !== $src) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'observed_source not canonical');
        }
        if (!is_int($o['server_time'] ?? null)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'server_time malformed');
        }
        $checks = Json::members($o['checks'] ?? null);
        if ($checks === null || !in_array($checks['source'] ?? null, self::PROBE_SOURCE_CHECKS, true) || ($checks['token'] ?? null) !== 'ok') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'checks malformed');
        }
        if (!is_string($o['connection_state'] ?? null)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'connection_state malformed');
        }
        $pr = $o['peer_reached_at'] ?? null;
        if ($pr !== null && !is_int($pr)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'peer_reached_at malformed');
        }
        if ($nonce !== null && ($o['nonce'] ?? null) !== $nonce) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'probe nonce not echoed');
        }
        return $o;
    }
}
