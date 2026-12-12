<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Client assertions (RFC 7523, private_key_jwt), access tokens (RFC 9068 profile, sender-constrained with
 * cnf.jkt) and DPoP proofs (RFC 9449). PROTOCOL.md §6. Same checks, order and codes as the Python SDK.
 *
 * Key sources are [kid => PublicKey] arrays or callables kid -> ?PublicKey.
 */
final class Tokens
{
    public const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    public const TYP_ASSERTION = 'client-authentication+jwt';
    public const TYP_ACCESS_TOKEN = 'at+jwt';
    public const TYP_DPOP = 'dpop+jwt';
    public const ASSERTION_MAX_LIFETIME = 60;
    public const ACCESS_TOKEN_LIFETIME = 300;
    public const DPOP_MAX_AGE = 120;
    public const SKEW = 120;

    private static function lookup(array|callable $source, string $kid): ?PublicKey
    {
        if (is_callable($source) && !is_array($source)) {
            return $source($kid);
        }
        return $source[$kid] ?? null;
    }

    public static function newJti(): string
    {
        return Bytes::randomToken(24);
    }

    // --- client assertion --------------------------------------------------------------------------

    public static function buildClientAssertion(PrivateKey $key, string $clientId, string $tokenEndpoint,
                                                ?int $now = null, ?string $jti = null, int $lifetime = 60): string
    {
        if ($lifetime <= 0 || $lifetime > self::ASSERTION_MAX_LIFETIME) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'assertion lifetime must be 1..60 s');
        }
        $iat = $now ?? time();
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_ASSERTION, 'kid' => Keys::thumbprint($key)],
            ['iss' => $clientId, 'sub' => $clientId, 'aud' => $tokenEndpoint, 'iat' => $iat,
             'exp' => $iat + $lifetime, 'jti' => $jti ?? self::newJti()]);
    }

    /** @return array{0: array, 1: string} [claims, kid] */
    public static function verifyClientAssertion(mixed $assertion, array|callable $keys, string $clientId,
                                                 string $tokenEndpoint, ReplayStore $replay, ?int $now = null): array
    {
        try {
            $header = Jws::unverifiedHeader($assertion);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_CLIENT, $e->safeMessage, 401);
        }
        $kid = (string)($header['kid'] ?? '');
        $key = self::lookup($keys, $kid);
        if ($key === null) {
            throw new ConnectError(ConnectError::INVALID_CLIENT, 'unknown client key', 401);
        }
        try {
            $claims = Jws::verify($assertion, $key, typ: self::TYP_ASSERTION, audience: $tokenEndpoint,
                issuer: $clientId, now: $now, maxLifetime: self::ASSERTION_MAX_LIFETIME, skew: self::SKEW,
                required: ['iss', 'sub', 'aud', 'iat', 'exp', 'jti']);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_CLIENT, $e->safeMessage, 401);
        }
        if (($claims['sub'] ?? null) !== $clientId || !is_string($claims['jti'] ?? null) || $claims['jti'] === '') {
            throw new ConnectError(ConnectError::INVALID_CLIENT, 'assertion subject or jti invalid', 401);
        }
        if (!$replay->add('assertion', "{$clientId}:{$claims['jti']}", $claims['exp'] + self::SKEW)) {
            throw new ConnectError(ConnectError::REPLAYED, 'client assertion already used', 401);
        }
        return [$claims, $kid];
    }

    // --- access tokens -----------------------------------------------------------------------------

    /** @return array{0: string, 1: array} [token, claims] */
    public static function issueAccessToken(PrivateKey $key, string $issuer, string $clientId, array $scopes,
                                            string $jkt, ?int $now = null, int $lifetime = self::ACCESS_TOKEN_LIFETIME,
                                            ?string $jti = null, array $extra = []): array
    {
        if ($lifetime <= 0 || $lifetime > self::ACCESS_TOKEN_LIFETIME) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'access token lifetime must be 1..300 s');
        }
        $iat = $now ?? time();
        $scopes = array_values(array_unique(array_map('strval', $scopes)));
        sort($scopes, SORT_STRING);
        $claims = array_merge($extra, [
            'iss' => $issuer, 'aud' => $issuer, 'sub' => $clientId, 'client_id' => $clientId,
            'scope' => implode(' ', $scopes), 'iat' => $iat, 'nbf' => $iat, 'exp' => $iat + $lifetime,
            'jti' => $jti ?? self::newJti(), 'cnf' => ['jkt' => $jkt],
        ]);
        $token = Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_ACCESS_TOKEN, 'kid' => Keys::thumbprint($key)], $claims);
        return [$token, $claims];
    }

    public static function verifyAccessToken(mixed $token, array|callable $keys, string $issuer, ?int $now = null): array
    {
        try {
            $header = Jws::unverifiedHeader($token);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, $e->safeMessage, 401);
        }
        $key = self::lookup($keys, (string)($header['kid'] ?? ''));
        if ($key === null) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'token signed by an unknown key', 401);
        }
        try {
            $claims = Jws::verify($token, $key, typ: self::TYP_ACCESS_TOKEN, audience: $issuer, issuer: $issuer,
                now: $now, maxLifetime: self::ACCESS_TOKEN_LIFETIME, skew: 0,
                required: ['iss', 'aud', 'sub', 'client_id', 'scope', 'iat', 'exp', 'jti', 'cnf']);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, $e->safeMessage, 401);
        }
        $cnf = Json::members($claims['cnf'] ?? null);
        if ($cnf === null || !is_string($cnf['jkt'] ?? null) || $cnf['jkt'] === '') {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'token is not sender-constrained', 401);
        }
        if (($claims['sub'] ?? null) !== ($claims['client_id'] ?? null)) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'token subject mismatch', 401);
        }
        $claims['scopes'] = Scopes::parse($claims['scope'] ?? '');
        return $claims;
    }

    /** client_id of a token WITHOUT verification: only to pick the connection whose keys then verify it. */
    public static function tokenClientId(mixed $token): string
    {
        try {
            $cid = Jws::unverifiedPayload($token)['client_id'] ?? '';
            return is_string($cid) ? $cid : '';
        } catch (ConnectError) {
            return '';
        }
    }

    // --- DPoP --------------------------------------------------------------------------------------

    /** RFC 9449 §4.3: scheme and host lower-cased, default port dropped, no query or fragment. */
    public static function normalizeHtu(string $url): string
    {
        $p = parse_url($url);
        if ($p === false) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'malformed URL', 401);
        }
        $scheme = strtolower($p['scheme'] ?? '');
        $host = strtolower(trim($p['host'] ?? '', '[]'));
        if (str_contains($host, ':')) {
            $host = "[{$host}]";
        }
        $port = $p['port'] ?? null;
        $netloc = ($port === null || ($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80))
            ? $host : "{$host}:{$port}";
        $path = $p['path'] ?? '';
        return "{$scheme}://{$netloc}" . ($path === '' ? '/' : $path);
    }

    public static function accessTokenHash(string $accessToken): string
    {
        return Bytes::sha256B64url($accessToken);
    }

    public static function buildDpopProof(PrivateKey $key, string $method, string $url, ?int $now = null,
                                          ?string $jti = null, ?string $accessToken = null, ?string $nonce = null): string
    {
        $claims = ['jti' => $jti ?? self::newJti(), 'htm' => strtoupper($method), 'htu' => self::normalizeHtu($url),
                   'iat' => $now ?? time()];
        if ($accessToken !== null && $accessToken !== '') {
            $claims['ath'] = self::accessTokenHash($accessToken);
        }
        if ($nonce !== null && $nonce !== '') {
            $claims['nonce'] = $nonce;
        }
        $jwk = Keys::publicJwk($key);
        $header = ['alg' => 'EdDSA', 'typ' => self::TYP_DPOP, 'jwk' => ['kty' => $jwk['kty'], 'crv' => $jwk['crv'], 'x' => $jwk['x']]];
        return Jws::sign($key, $header, $claims);
    }

    /**
     * @param string[]|null $allowedJkts the connection's key thumbprints (token endpoint)
     * @param callable|null $nonceCheck dpop-nonce/1: fn(?string $nonce): void, throws use_dpop_nonce
     * @return array{0: string, 1: array} [jkt, claims]
     */
    public static function verifyDpopProof(mixed $proof, string $method, string $url, ReplayStore $replay,
                                           ?int $now = null, ?string $accessToken = null, ?string $expectedJkt = null,
                                           ?array $allowedJkts = null, ?callable $nonceCheck = null): array
    {
        if (!is_string($proof) || $proof === '') {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'DPoP proof missing', 401);
        }
        try {
            $header = Jws::unverifiedHeader($proof);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_DPOP, $e->safeMessage, 401);
        }
        try {
            $key = Keys::fromJwk($header['jwk'] ?? null);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_DPOP, $e->safeMessage, 401);
        }
        $jkt = Keys::thumbprint($key);
        if ($expectedJkt !== null && $jkt !== $expectedJkt) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof key does not match the token binding', 401);
        }
        if ($allowedJkts !== null && !in_array($jkt, $allowedJkts, true)) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof key is not a key of this connection', 401);
        }
        $nowI = $now ?? time();
        try {
            $claims = Jws::verify($proof, $key, typ: self::TYP_DPOP, now: $nowI, skew: self::SKEW,
                required: ['jti', 'htm', 'htu', 'iat']);
        } catch (ConnectError $e) {
            throw new ConnectError(ConnectError::INVALID_DPOP, $e->safeMessage, 401);
        }
        $iat = $claims['iat'] ?? null;
        if (!is_int($iat) || abs($nowI - $iat) > self::DPOP_MAX_AGE) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof too old or from the future', 401);
        }
        if (($claims['htm'] ?? null) !== strtoupper($method) || ($claims['htu'] ?? null) !== self::normalizeHtu($url)) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof is for another request', 401);
        }
        if ($accessToken !== null && ($claims['ath'] ?? null) !== self::accessTokenHash($accessToken)) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof is for another access token', 401);
        }
        $jti = $claims['jti'] ?? null;
        if (!is_string($jti) || strlen($jti) < 8 || strlen($jti) > 128) {
            throw new ConnectError(ConnectError::INVALID_DPOP, 'proof jti invalid', 401);
        }
        if ($nonceCheck !== null) {
            $nonceCheck($claims['nonce'] ?? null);
        }
        if (!$replay->add('dpop', "{$jkt}:{$jti}", $iat + self::DPOP_MAX_AGE + self::SKEW)) {
            throw new ConnectError(ConnectError::REPLAYED, 'DPoP proof already used', 401);
        }
        return [$jkt, $claims];
    }

    /**
     * Authenticate one API call: `Authorization: DPoP <token>` + `DPoP: <proof>`.
     * $tokenKeysFor(client_id) returns OUR keys that may have signed tokens for that connection, or [] for an
     * unknown/inactive connection. The caller then checks the connection is active, tokens_not_before, and
     * intersects scopes with what is granted now.
     *
     * @return array{0: array, 1: string} [claims, client_id]
     */
    public static function authenticateResourceRequest(string $authorization, string $dpop, string $method, string $url,
                                                       string $issuer, callable $tokenKeysFor, ReplayStore $replay,
                                                       ?int $now = null, ?callable $nonceCheckFor = null): array
    {
        $sp = strpos($authorization, ' ');
        $scheme = $sp === false ? $authorization : substr($authorization, 0, $sp);
        $token = $sp === false ? '' : substr($authorization, $sp + 1);
        if ($scheme !== 'DPoP' || $token === '') {
            if ($scheme === 'Bearer') {
                throw new ConnectError(ConnectError::INVALID_TOKEN, 'bearer tokens are not accepted; use DPoP', 401);
            }
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'missing access token', 401);
        }
        $clientId = self::tokenClientId($token);
        if ($clientId === '') {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'malformed access token', 401);
        }
        $claims = self::verifyAccessToken($token, $tokenKeysFor($clientId) ?: [], $issuer, $now);
        self::verifyDpopProof($dpop, $method, $url, $replay, $now, $token, $claims['cnf']['jkt'],
            null, $nonceCheckFor ? $nonceCheckFor($clientId) : null);
        return [$claims, $clientId];
    }
}
