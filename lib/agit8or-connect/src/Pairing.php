<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Pairing (PROTOCOL.md §5): invitation codes, request / ack / poll / result messages, the transcript hash and
 * the short authentication string (SAS). Same bytes and checks as the Python SDK (test-vectors/pairing.json).
 */
final class Pairing
{
    public const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    public const CODE_LENGTH = 10;
    public const CODE_TTL = 600;
    public const MAX_ATTEMPTS = 5;
    public const REQUEST_MAX_LIFETIME = 600;
    public const POLL_MAX_LIFETIME = 120;
    public const RESULT_MAX_LIFETIME = 3600;
    public const TYP_REQUEST = 'agit8or-pairing-request+jwt';
    public const TYP_ACK = 'agit8or-pairing-ack+jwt';
    public const TYP_RESULT = 'agit8or-pairing-result+jwt';
    public const TYP_POLL = 'agit8or-pairing-poll+jwt';

    public static function generateCode(): string
    {
        $raw = '';
        for ($i = 0; $i < self::CODE_LENGTH; $i++) {
            $raw .= self::CODE_ALPHABET[random_int(0, 31)];
        }
        return substr($raw, 0, 5) . '-' . substr($raw, 5);
    }

    /** Upper-case, drop separators and spaces, map O->0 and I/L->1; invalid_pairing_code otherwise. */
    public static function normalizeCode(mixed $code): string
    {
        if (!is_string($code) || strlen($code) > 32) {
            throw new ConnectError(ConnectError::INVALID_PAIRING_CODE, 'pairing code malformed');
        }
        $s = strtr(str_replace(['-', ' ', "\t"], '', strtoupper($code)), ['O' => '0', 'I' => '1', 'L' => '1']);
        if (strlen($s) !== self::CODE_LENGTH || strspn($s, self::CODE_ALPHABET) !== self::CODE_LENGTH) {
            throw new ConnectError(ConnectError::INVALID_PAIRING_CODE, 'pairing code malformed');
        }
        return $s;
    }

    /** HMAC-SHA256(pepper, "agit8or-connect/1 pairing-code\n" + normalized), hex. */
    public static function hashCode(string $code, string $pepper): string
    {
        if ($pepper === '') {
            throw new \InvalidArgumentException('a pairing code pepper is required');
        }
        return hash_hmac('sha256', "agit8or-connect/1 pairing-code\n" . self::normalizeCode($code), $pepper);
    }

    public static function codeMatches(string $code, string $storedHash, string $pepper): bool
    {
        try {
            return hash_equals($storedHash, self::hashCode($code, $pepper));
        } catch (ConnectError) {
            return false;
        }
    }

    public static function qrPayload(string $discoveryUrl, string $code, string $installationId): string
    {
        return 'agit8or-connect:pair?v=1&url=' . rawurlencode($discoveryUrl) . '&code=' . rawurlencode($code)
            . '&id=' . rawurlencode($installationId);
    }

    public static function parseQrPayload(string $text): array
    {
        if (!str_starts_with($text, 'agit8or-connect:pair')) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'not an Agit8or Connect pairing QR code');
        }
        $q = [];
        $qs = strpos($text, '?');
        foreach (explode('&', $qs === false ? '' : substr($text, $qs + 1)) as $pair) {
            if ($pair === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, '');
            $k = urldecode($k);
            $q[$k] ??= urldecode($v);
        }
        return ['url' => $q['url'] ?? '', 'code' => $q['code'] ?? '', 'installation_id' => $q['id'] ?? ''];
    }

    public static function transcriptHash(string $requestJws, string $requestJti, string $initiatorInstallation,
                                          string $initiatorJkt, string $responderInstallation, string $responderJkt): string
    {
        return Bytes::sha256Hex(Json::canonical([
            'v' => Protocol::ID . ' pairing-transcript',
            'request_sha256' => Bytes::sha256Hex($requestJws),
            'request_jti' => $requestJti,
            'initiator' => ['installation_id' => $initiatorInstallation, 'jkt' => $initiatorJkt],
            'responder' => ['installation_id' => $responderInstallation, 'jkt' => $responderJkt],
        ]));
    }

    /** 8 decimal digits shown as NNNN-NNNN: first 8 bytes of sha256 as big-endian integer mod 10^8. */
    public static function shortAuthenticationString(string $transcript): string
    {
        $d = substr(hash('sha256', Protocol::ID . " sas\n" . $transcript, true), 0, 8);
        // 64-bit unsigned mod 10^8 without overflow: split into two 32-bit halves.
        $hi = unpack('N', substr($d, 0, 4))[1];
        $lo = unpack('N', substr($d, 4, 4))[1];
        $m = 100000000;
        $n = (int)((($hi % $m) * (4294967296 % $m)) % $m + $lo % $m) % $m;
        $s = sprintf('%08d', $n);
        return substr($s, 0, 4) . '-' . substr($s, 4);
    }

    private static function app(array $app): array
    {
        $out = [];
        foreach (['type', 'version', 'display_name', 'installation_id'] as $k) {
            $out[$k] = (string)($app[$k] ?? '');
        }
        return $out;
    }

    /** @return array{0: string, 1: array} */
    public static function buildRequest(PrivateKey $key, array $initiatorApp, string $responderInstallation, string $pairingCode,
                                        string $connectionId, string $discoveryUrl, array $requestedScopes,
                                        array $proposedTenants = [], ?int $now = null, ?string $jti = null, int $lifetime = 300): array
    {
        $iat = $now ?? time();
        $jwk = Keys::publicJwk($key);
        $scopes = array_values(array_unique(array_map('strval', $requestedScopes)));
        sort($scopes, SORT_STRING);
        $tenants = [];
        foreach ($proposedTenants as $t) {
            $tenants[] = ['id' => (string)$t['id'], 'label' => mb_substr((string)($t['label'] ?? ''), 0, 200)];
        }
        $claims = [
            'protocol' => Protocol::ID, 'iss' => $initiatorApp['installation_id'], 'aud' => $responderInstallation,
            'iat' => $iat, 'exp' => $iat + $lifetime, 'jti' => $jti ?? Bytes::randomToken(24),
            'pairing_code' => $pairingCode, 'app' => self::app($initiatorApp), 'connection_id' => $connectionId,
            'discovery_url' => $discoveryUrl, 'connection_key' => $jwk, 'requested_scopes' => $scopes,
            'proposed_tenants' => $tenants,
        ];
        $header = ['alg' => 'EdDSA', 'typ' => self::TYP_REQUEST, 'kid' => $jwk['kid'], 'jwk' => $jwk];
        return [Jws::sign($key, $header, $claims), $claims];
    }

    /**
     * [claims, initiator public JWK]. The signature is made with the key in the header (proof of possession).
     * Responders call with $replay = null, compare the code, then recordRequest() only for a matching code.
     *
     * @return array{0: array, 1: array}
     */
    public static function verifyRequest(mixed $token, string $responderInstallation, ?ReplayStore $replay, ?int $now = null): array
    {
        $header = Jws::unverifiedHeader($token);
        try {
            $key = Keys::fromJwk($header['jwk'] ?? null);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, $e->safeMessage, 401);
        }
        $claims = Jws::verify($token, $key, typ: self::TYP_REQUEST, audience: $responderInstallation, now: $now,
            maxLifetime: self::REQUEST_MAX_LIFETIME,
            required: ['protocol', 'iss', 'aud', 'iat', 'exp', 'jti', 'pairing_code', 'app', 'connection_id', 'connection_key']);
        if (($claims['protocol'] ?? null) !== Protocol::ID) {
            throw new ConnectError(ConnectError::UNSUPPORTED_VERSION, 'pairing request protocol not supported');
        }
        try {
            $announced = Keys::fromJwk($claims['connection_key'] ?? null);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, $e->safeMessage);
        }
        if (Keys::thumbprint($announced) !== Keys::thumbprint($key)) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'request not signed by the announced connection key', 401);
        }
        $app = Json::members($claims['app'] ?? null);
        if ($app === null || ($app['installation_id'] ?? null) !== $claims['iss']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'app identity does not match the issuer');
        }
        if (array_key_exists('requested_scopes', $claims) && !(is_array($claims['requested_scopes']) && array_is_list($claims['requested_scopes']))) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'requested_scopes must be a list');
        }
        if ($replay !== null) {
            self::recordRequest($replay, $claims);
        }
        return [$claims, Keys::publicJwk($key)];
    }

    public static function recordRequest(ReplayStore $replay, array $claims): void
    {
        if (!$replay->add('pairing', "{$claims['iss']}:{$claims['jti']}", $claims['exp'] + 120)) {
            throw new ConnectError(ConnectError::REPLAYED, 'pairing request already submitted', 401);
        }
    }

    public static function buildAck(PrivateKey $key, array $responderApp, string $initiatorInstallation, string $requestId,
                                    string $requestJti, string $connectionId, ?int $now = null, int $lifetime = self::RESULT_MAX_LIFETIME): string
    {
        $iat = $now ?? time();
        $jwk = Keys::publicJwk($key);
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_ACK, 'kid' => $jwk['kid'], 'jwk' => $jwk], [
            'protocol' => Protocol::ID, 'iss' => $responderApp['installation_id'], 'aud' => $initiatorInstallation,
            'iat' => $iat, 'exp' => $iat + $lifetime, 'request_id' => $requestId, 'request_jti' => $requestJti,
            'connection_id' => $connectionId, 'app' => self::app($responderApp), 'connection_key' => $jwk,
            'status' => 'pending_approval']);
    }

    /** @return array{0: array, 1: array} [claims, responder public JWK] */
    public static function verifyAck(mixed $token, string $initiatorInstallation, string $responderInstallation,
                                     string $requestJti, ?int $now = null): array
    {
        $header = Jws::unverifiedHeader($token);
        $key = Keys::fromJwk($header['jwk'] ?? null);
        $claims = Jws::verify($token, $key, typ: self::TYP_ACK, audience: $initiatorInstallation,
            issuer: $responderInstallation, now: $now, maxLifetime: self::RESULT_MAX_LIFETIME,
            required: ['iss', 'aud', 'iat', 'exp', 'request_id', 'request_jti', 'connection_id', 'connection_key']);
        if (($claims['request_jti'] ?? null) !== $requestJti) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'ack is for another pairing request', 401);
        }
        if (Keys::thumbprint(Keys::fromJwk($claims['connection_key'])) !== Keys::thumbprint($key)) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'ack not signed by the announced key', 401);
        }
        return [$claims, Keys::publicJwk($key)];
    }

    public static function buildPoll(PrivateKey $key, string $initiatorInstallation, string $responderInstallation,
                                     string $requestId, ?int $now = null, ?string $jti = null): string
    {
        $iat = $now ?? time();
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_POLL, 'kid' => Keys::thumbprint($key)], [
            'iss' => $initiatorInstallation, 'aud' => $responderInstallation, 'iat' => $iat, 'exp' => $iat + 60,
            'jti' => $jti ?? Bytes::randomToken(18), 'request_id' => $requestId]);
    }

    public static function verifyPoll(mixed $token, PublicKey $initiatorKey, string $initiatorInstallation,
                                      string $responderInstallation, string $requestId, ReplayStore $replay, ?int $now = null): array
    {
        $claims = Jws::verify($token, $initiatorKey, typ: self::TYP_POLL, audience: $responderInstallation,
            issuer: $initiatorInstallation, now: $now, maxLifetime: self::POLL_MAX_LIFETIME,
            required: ['iss', 'aud', 'iat', 'exp', 'jti', 'request_id']);
        if (($claims['request_id'] ?? null) !== $requestId) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'proof is for another pairing request', 401);
        }
        if (!$replay->add('poll', "{$requestId}:{$claims['jti']}", $claims['exp'] + 120)) {
            throw new ConnectError(ConnectError::REPLAYED, 'status proof already used', 401);
        }
        return $claims;
    }

    public static function buildResult(PrivateKey $key, string $responderInstallation, string $initiatorInstallation,
                                       string $requestId, string $requestJti, string $status, string $connectionId,
                                       array $grantedScopes = [], array $tenantGrants = [], array $requestedScopes = [],
                                       array $endpoints = [], ?int $now = null, int $lifetime = self::RESULT_MAX_LIFETIME): string
    {
        if (!in_array($status, ['approved', 'rejected'], true)) {
            throw new \InvalidArgumentException('status must be approved or rejected');
        }
        $iat = $now ?? time();
        $su = static function (array $a): array {
            $a = array_values(array_unique(array_map('strval', $a)));
            sort($a, SORT_STRING);
            return $a;
        };
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_RESULT, 'kid' => Keys::thumbprint($key)], [
            'protocol' => Protocol::ID, 'iss' => $responderInstallation, 'aud' => $initiatorInstallation, 'iat' => $iat,
            'exp' => $iat + $lifetime, 'request_id' => $requestId, 'request_jti' => $requestJti, 'status' => $status,
            'connection_id' => $connectionId, 'granted_scopes' => $su($grantedScopes),
            'tenant_grants' => array_values($tenantGrants), 'requested_scopes' => $su($requestedScopes),
            'endpoints' => Json::obj($endpoints)]);
    }

    public static function verifyResult(mixed $token, PublicKey $responderKey, string $initiatorInstallation,
                                        string $responderInstallation, string $requestJti, ?int $now = null): array
    {
        $claims = Jws::verify($token, $responderKey, typ: self::TYP_RESULT, audience: $initiatorInstallation,
            issuer: $responderInstallation, now: $now, maxLifetime: self::RESULT_MAX_LIFETIME,
            required: ['iss', 'aud', 'iat', 'exp', 'request_id', 'request_jti', 'status', 'connection_id']);
        if (($claims['request_jti'] ?? null) !== $requestJti) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'result is for another pairing request', 401);
        }
        if (!in_array($claims['status'] ?? null, ['approved', 'rejected'], true)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown pairing status');
        }
        foreach (['granted_scopes', 'requested_scopes', 'tenant_grants'] as $name) {
            if (array_key_exists($name, $claims) && !(is_array($claims[$name]) && array_is_list($claims[$name]))) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "{$name} must be a list");
            }
        }
        return $claims;
    }
}
