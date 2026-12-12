<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Ed25519 keys (libsodium), JWKs, RFC 7638 thumbprints and endorsed JWKS documents (PROTOCOL.md §6.4, §11).
 * Byte-exact with the Python and TypeScript SDKs (test-vectors/keys.json, jwks.json).
 */
final class Keys
{
    public const JWKS_TYP = 'agit8or-jwks+jwt';
    public const MAX_KEYS = 8;
    // PKCS#8 for Ed25519: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING seed } }
    private const PKCS8_PREFIX = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";

    public static function generate(): PrivateKey
    {
        return new PrivateKey(random_bytes(32));
    }

    /** For TEST VECTORS only: a key from a fixed 32-byte seed. */
    public static function fromSeed(string $seed): PrivateKey
    {
        if (strlen($seed) !== 32) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'an Ed25519 seed is 32 bytes');
        }
        return new PrivateKey($seed);
    }

    public static function toPem(PrivateKey $key): string
    {
        $der = self::PKCS8_PREFIX . $key->seed();
        // The PEM label is assembled so secret scanners do not mistake this code for key material.
        $label = 'PRIVATE ' . 'KEY';
        return "-----BEGIN {$label}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$label}-----\n";
    }

    public static function fromPem(string $pem): PrivateKey
    {
        $label = 'PRIVATE ' . 'KEY';
        if (!preg_match('/-----BEGIN ' . $label . '-----\s*([A-Za-z0-9+\/=\s]+?)\s*-----END ' . $label . '-----/', $pem, $m)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'not a PEM private key');
        }
        $der = base64_decode(preg_replace('/\s+/', '', $m[1]), true);
        if ($der === false || strlen($der) !== 48 || substr($der, 0, 16) !== self::PKCS8_PREFIX) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'key is not Ed25519');
        }
        return new PrivateKey(substr($der, 16));
    }

    public static function publicOf(PrivateKey|PublicKey|array $key): PublicKey
    {
        if ($key instanceof PrivateKey) {
            return $key->publicKey();
        }
        if ($key instanceof PublicKey) {
            return $key;
        }
        return self::fromJwk($key);
    }

    /** RFC 7638 thumbprint: SHA-256 (base64url) of the canonical {"crv","kty","x"}. */
    public static function thumbprint(PrivateKey|PublicKey|array $key): string
    {
        $x = Bytes::b64url(self::publicOf($key)->raw());
        return Bytes::sha256B64url(Json::canonical(['crv' => 'Ed25519', 'kty' => 'OKP', 'x' => $x]));
    }

    /** The public JWK. `kid` defaults to (and must equal) the thumbprint. */
    public static function publicJwk(PrivateKey|PublicKey $key, ?string $kid = null): array
    {
        $tp = self::thumbprint($key);
        if ($kid !== null && $kid !== $tp) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'kid must be the key thumbprint');
        }
        return ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => Bytes::b64url(self::publicOf($key)->raw()),
                'kid' => $tp, 'alg' => 'EdDSA', 'use' => 'sig'];
    }

    /**
     * Strict: OKP / Ed25519 / 32-byte x, never a private member, a kid (when present) equal to the thumbprint.
     * Unknown members are ignored.
     */
    public static function fromJwk(mixed $jwk): PublicKey
    {
        $j = Json::members($jwk);
        if ($j === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'JWK must be an object');
        }
        if (($j['kty'] ?? null) !== 'OKP' || ($j['crv'] ?? null) !== 'Ed25519') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'only OKP / Ed25519 keys are accepted');
        }
        if (array_key_exists('d', $j)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'a private key must never be sent');
        }
        if (array_key_exists('alg', $j) && $j['alg'] !== null && $j['alg'] !== 'EdDSA') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'JWK alg must be EdDSA');
        }
        $raw = Bytes::fromB64url(is_string($j['x'] ?? null) ? $j['x'] : '');
        if (strlen($raw) !== 32) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'Ed25519 public key must be 32 bytes');
        }
        $key = new PublicKey($raw);
        if (array_key_exists('kid', $j) && $j['kid'] !== null && $j['kid'] !== self::thumbprint($key)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'JWK kid does not match its thumbprint');
        }
        return $key;
    }

    /** Human-comparable form: the thumbprint grouped in fours. */
    public static function fingerprint(PrivateKey|PublicKey $key): string
    {
        return implode(' ', str_split(self::thumbprint($key), 4));
    }

    /** [kid => PublicKey] from a JWKS (object with keys) or a list of JWKs; invalid entries skipped. */
    public static function keyring(mixed $jwks): array
    {
        $m = Json::members($jwks);
        $entries = $m !== null ? ($m['keys'] ?? []) : (is_array($jwks) ? $jwks : []);
        $out = [];
        foreach (array_slice(is_array($entries) ? $entries : [], 0, self::MAX_KEYS) as $jwk) {
            try {
                $k = self::fromJwk($jwk);
            } catch (ConnectError) {
                continue;
            }
            $out[self::thumbprint($k)] = $k;
        }
        return $out;
    }

    /** SHA-256 hex of the canonical list of public JWKs (sorted by kid). */
    public static function keysDigest(array $jwks): string
    {
        $norm = [];
        foreach ($jwks as $k) {
            $km = Json::members($k) ?? [];
            $norm[] = ['crv' => 'Ed25519', 'kid' => self::thumbprint($km), 'kty' => 'OKP', 'x' => $km['x']];
        }
        usort($norm, static fn($a, $b) => strcmp($a['kid'], $b['kid']));
        return Bytes::sha256Hex(Json::canonical($norm));
    }

    /** A JWKS for one connection, endorsed by $signing (a key the peer already trusts). */
    public static function endorsedJwks(PrivateKey $signing, array $publicKeys, string $issuer, string $connectionId,
                                        ?int $now = null, int $lifetime = 3600): array
    {
        $iat = $now ?? time();
        $keys = array_map(fn($k) => $k instanceof PublicKey || $k instanceof PrivateKey ? self::publicJwk($k) : $k, $publicKeys);
        $endorsement = Jws::sign($signing, ['alg' => 'EdDSA', 'typ' => self::JWKS_TYP, 'kid' => self::thumbprint($signing)],
            ['iss' => $issuer, 'sub' => $connectionId, 'keys_sha256' => self::keysDigest($keys), 'iat' => $iat, 'exp' => $iat + $lifetime]);
        return ['keys' => $keys, 'endorsement' => $endorsement];
    }

    /**
     * The keyring of a fetched JWKS, only if its endorsement verifies with a key in $trusted ([kid => PublicKey]).
     * A JWKS whose endorsement is missing, signed by an unknown key, stale, or for another connection is refused.
     */
    public static function verifyEndorsedJwks(mixed $document, array $trusted, string $issuer, string $connectionId,
                                              ?int $now = null): array
    {
        $d = Json::members($document);
        if ($d === null || !is_array($d['keys'] ?? null) || !array_is_list($d['keys'])) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'JWKS must be an object with a keys array');
        }
        if (count($d['keys']) > self::MAX_KEYS) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'too many keys in JWKS');
        }
        $token = $d['endorsement'] ?? null;
        if (!is_string($token)) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'JWKS is not endorsed');
        }
        $header = Jws::unverifiedHeader($token);
        $key = $trusted[(string)($header['kid'] ?? '')] ?? null;
        if ($key === null) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'JWKS endorsed by a key that is not trusted');
        }
        $claims = Jws::verify($token, $key, typ: self::JWKS_TYP, issuer: $issuer, now: $now, maxLifetime: 86400,
            required: ['iss', 'sub', 'keys_sha256', 'iat', 'exp']);
        if (($claims['sub'] ?? null) !== $connectionId) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'JWKS endorsement is for another connection');
        }
        $ring = self::keyring($d['keys']);
        $digest = self::keysDigest(array_map(fn($k) => self::publicJwk($k), array_values($ring)));
        if (($claims['keys_sha256'] ?? null) !== $digest || count($ring) !== count($d['keys'])) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'JWKS keys do not match the endorsement');
        }
        return $ring;
    }
}
