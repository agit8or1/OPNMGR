<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Compact JWS with EdDSA (Ed25519) only.
 *
 * Producing: header and payload are canonical JSON (byte-exact across SDKs).
 * Verifying: algorithm allow-list (EdDSA only: no `none`, no HMAC/RSA confusion), `crit` refused, `typ` checked,
 * signature, required claims, `iss`, `aud` (one exact string), then times against an injectable clock. The order
 * and error codes are those of the Python SDK (which uses PyJWT), so every SDK refuses a message with the same
 * code.
 */
final class Jws
{
    public const MAX_TOKEN_LENGTH = 8192;
    public const DEFAULT_SKEW = 120;

    public static function sign(PrivateKey $key, array $header, array|\stdClass $payload): string
    {
        if (($header['alg'] ?? null) !== 'EdDSA') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'only EdDSA is produced');
        }
        $h = Bytes::b64url(Json::canonical($header));
        $p = Bytes::b64url(Json::canonical($payload));
        return "{$h}.{$p}." . Bytes::b64url($key->sign("{$h}.{$p}"));
    }

    /** @return string[] */
    private static function parts(mixed $token): array
    {
        if (!is_string($token) || $token === '' || strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'token missing or too long');
        }
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'not a compact JWS');
        }
        return $parts;
    }

    public static function unverifiedHeader(mixed $token): array
    {
        $parts = self::parts($token);
        try {
            $header = Json::members(Json::decode(Bytes::fromB64url($parts[0])));
        } catch (ConnectError) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'malformed JWS header');
        }
        if ($header === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'malformed JWS header');
        }
        if (($header['alg'] ?? null) !== 'EdDSA') {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'unsupported JWS algorithm');
        }
        if (array_key_exists('crit', $header)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'critical JWS header parameters are not supported');
        }
        return $header;
    }

    public static function unverifiedPayload(mixed $token): array
    {
        $parts = self::parts($token);
        try {
            $payload = Json::decode(Bytes::fromB64url($parts[1]));
        } catch (ConnectError) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'malformed JWS payload');
        }
        $m = Json::members($payload);
        if ($m === null) {
            if ($payload instanceof \stdClass) {
                return [];
            }
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'malformed JWS payload');
        }
        return $m;
    }

    /** exp in the future, nbf/iat not in the future (± skew), lifetime cap. */
    public static function checkTimes(array $claims, ?int $now = null, ?int $maxLifetime = null,
                                      int $skew = self::DEFAULT_SKEW, bool $requireIat = true): void
    {
        $now ??= time();
        foreach (['exp', 'iat', 'nbf'] as $name) {
            if (array_key_exists($name, $claims) && $claims[$name] !== null && !is_int($claims[$name])) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "{$name} must be an integer");
            }
        }
        $exp = $claims['exp'] ?? null;
        $iat = $claims['iat'] ?? null;
        $nbf = $claims['nbf'] ?? null;
        if ($exp === null || ($requireIat && $iat === null)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'exp and iat are required');
        }
        if ($now >= $exp + $skew) {
            throw new ConnectError(ConnectError::EXPIRED, 'token expired', 401);
        }
        if ($iat !== null && $iat > $now + $skew) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'token issued in the future', 401);
        }
        if ($nbf !== null && $nbf > $now + $skew) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'token not yet valid', 401);
        }
        if ($maxLifetime !== null && $iat !== null && $exp - $iat > $maxLifetime) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'token lifetime exceeds the maximum', 401);
        }
        if ($iat !== null && $exp <= $iat) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'exp must be after iat', 401);
        }
    }

    /**
     * Verify signature + typ + required claims + iss + aud + times. Returns the claims.
     *
     * @param string[] $required claims that must be present and non-null
     */
    public static function verify(mixed $token, ?PublicKey $key, string $typ, ?string $audience = null,
                                  ?string $issuer = null, ?int $now = null, ?int $maxLifetime = null,
                                  int $skew = self::DEFAULT_SKEW, array $required = ['iat', 'exp']): array
    {
        $header = self::unverifiedHeader($token);
        if (($header['typ'] ?? null) !== $typ) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, "expected a {$typ} token", 401);
        }
        if ($key === null) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'no usable verification key', 401);
        }
        if (array_key_exists('kid', $header) && !is_string($header['kid'])) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'token rejected', 401);
        }
        [$h, $p, $s] = explode('.', $token);
        try {
            $sig = Bytes::fromB64url($s);
        } catch (ConnectError) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'token rejected', 401);
        }
        if (!$key->verify($sig, "{$h}.{$p}")) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'signature does not verify', 401);
        }
        try {
            $decoded = Json::decode(Bytes::fromB64url($p));
        } catch (ConnectError) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'token rejected', 401);
        }
        $claims = Json::members($decoded);
        if ($claims === null) {
            if (!$decoded instanceof \stdClass) {
                throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'token rejected', 401);
            }
            $claims = [];
        }
        foreach ($required as $name) {
            if (!array_key_exists($name, $claims) || $claims[$name] === null) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "missing claim {$name}", 401);
            }
        }
        if ($issuer !== null) {
            if (!array_key_exists('iss', $claims)) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'missing claim iss', 401);
            }
            if ($claims['iss'] !== $issuer) {
                throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'wrong issuer', 401);
            }
        }
        if ($audience !== null) {
            $aud = $claims['aud'] ?? null;
            if ($aud === null || $aud === '' || $aud === []) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'missing claim aud', 401);
            }
            if ($aud !== $audience) {
                throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'wrong audience', 401);
            }
        }
        if (in_array('exp', $required, true)) {
            self::checkTimes($claims, $now, $maxLifetime, $skew, in_array('iat', $required, true));
        }
        return $claims;
    }
}
