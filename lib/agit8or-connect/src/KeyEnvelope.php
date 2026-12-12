<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Private-key protection at rest (PROTOCOL.md §2: MUST for production hosts).
 *
 * Format `a8ck1.<master key id>.<base64url nonce>.<base64url AES-256-GCM ciphertext+tag>`; associated data
 * `agit8or-connect key-v1\n<master key id>\n<row aad>`, so a ciphertext copied to another row, column or table, or
 * relabelled with another master key id, fails to decrypt. Same bytes as the Python and TypeScript SDKs
 * (test-vectors/key-envelope.json). Master keys come from the host (file outside the database, environment, KMS):
 * a missing key raises key_unavailable (503), an authentication failure key_corrupt (500).
 */
final class KeyEnvelope
{
    public const KEY_UNAVAILABLE = 'key_unavailable';
    public const KEY_CORRUPT = 'key_corrupt';
    public const PREFIX = 'a8ck1';
    private const AAD_PREFIX = "agit8or-connect key-v1\n";

    /** @param array<string,string> $masterKeys id => 32 raw bytes */
    public function __construct(private readonly array $masterKeys, private readonly string $current)
    {
        if (!isset($masterKeys[$current])) {
            throw new ConnectError(self::KEY_UNAVAILABLE, 'the current master key is not configured', 503);
        }
        foreach ($masterKeys as $kid => $k) {
            if ($kid === '' || str_contains((string)$kid, '.') || strlen((string)$kid) > 64 || strlen($k) !== 32) {
                throw new ConnectError(self::KEY_UNAVAILABLE, 'master key ids must be plain and keys 32 bytes (AES-256)', 503);
            }
        }
    }

    /** JSON {"current": id, "keys": {id: base64url(32 bytes)}}. */
    public static function fromJson(string $json): self
    {
        try {
            $doc = Json::members(Json::decode($json)) ?? [];
            $keys = [];
            foreach (Json::members($doc['keys'] ?? null) ?? [] as $k => $v) {
                $keys[(string)$k] = Bytes::fromB64url((string)$v);
            }
            return new self($keys, (string)($doc['current'] ?? ''));
        } catch (ConnectError $e) {
            if ($e->errorCode === self::KEY_UNAVAILABLE) {
                throw $e;
            }
            throw new ConnectError(self::KEY_UNAVAILABLE, 'master key document malformed', 503);
        }
    }

    /** A key file readable only by its owner (0600/0400) and owned by the current user. */
    public static function fromFile(string $path): self
    {
        $st = @stat($path);
        if ($st === false || is_link($path)) {
            throw new ConnectError(self::KEY_UNAVAILABLE, 'master key file cannot be opened', 503);
        }
        if ((function_exists('posix_geteuid') && $st['uid'] !== posix_geteuid()) || ($st['mode'] & 0o077) !== 0) {
            throw new ConnectError(self::KEY_UNAVAILABLE, 'master key file must be owned by this user and not readable by others (chmod 600)', 503);
        }
        return self::fromJson((string)file_get_contents($path, false, null, 0, 65536));
    }

    public static function generateMasterKey(): string
    {
        return Bytes::b64url(random_bytes(32));
    }

    /** `<table>.<column>#<row id>`: bind a ciphertext to exactly one row and column. */
    public static function rowAad(string $table, string $column, string $rowId): string
    {
        foreach ([$table, $column, $rowId] as $p) {
            if ($p === '' || str_contains($p, "\n") || str_contains($p, '#')) {
                throw new \InvalidArgumentException('table, column and row id must be non-empty and contain no "#" or newline');
            }
        }
        return "{$table}.{$column}#{$rowId}";
    }

    private static function aad(string $keyId, string $rowAad): string
    {
        if ($rowAad === '') {
            throw new \InvalidArgumentException('row-bound associated data is required (see rowAad)');
        }
        return self::AAD_PREFIX . $keyId . "\n" . $rowAad;
    }

    /** $nonce exists only so test vectors are reproducible; never pass it in production. */
    public function encryptBytes(string $plaintext, string $rowAad, ?string $nonce = null): string
    {
        $nonce ??= random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $this->masterKeys[$this->current], OPENSSL_RAW_DATA, $nonce, $tag,
            self::aad($this->current, $rowAad), 16);
        if ($ct === false) {
            throw new ConnectError(self::KEY_UNAVAILABLE, 'encryption failed', 503);
        }
        return self::PREFIX . '.' . $this->current . '.' . Bytes::b64url($nonce) . '.' . Bytes::b64url($ct . $tag);
    }

    public function decryptBytes(mixed $blob, string $rowAad): string
    {
        $parts = is_string($blob) ? explode('.', $blob) : [];
        try {
            if (count($parts) !== 4 || $parts[0] !== self::PREFIX) {
                throw new \UnexpectedValueException();
            }
            $nonce = Bytes::fromB64url($parts[2]);
            $ct = Bytes::fromB64url($parts[3]);
            if (strlen($nonce) !== 12 || strlen($ct) < 17) {
                throw new \UnexpectedValueException();
            }
        } catch (\UnexpectedValueException|ConnectError) {
            throw new ConnectError(self::KEY_CORRUPT, 'encrypted key record malformed', 500);
        }
        $key = $this->masterKeys[$parts[1]] ?? null;
        if ($key === null) {
            throw new ConnectError(self::KEY_UNAVAILABLE, 'master key not available', 503);
        }
        $pt = openssl_decrypt(substr($ct, 0, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, substr($ct, -16),
            self::aad($parts[1], $rowAad));
        if ($pt === false) {
            throw new ConnectError(self::KEY_CORRUPT, 'encrypted key record does not authenticate for this row', 500);
        }
        return $pt;
    }

    public function encryptPrivateKey(PrivateKey $key, string $rowAad): string
    {
        return $this->encryptBytes($key->seed(), $rowAad);
    }

    public function decryptPrivateKey(string $blob, string $rowAad): PrivateKey
    {
        $raw = $this->decryptBytes($blob, $rowAad);
        if (strlen($raw) !== 32) {
            throw new ConnectError(self::KEY_CORRUPT, 'encrypted key record has the wrong length', 500);
        }
        return new PrivateKey($raw);
    }

    public function keyIdOf(string $blob): string
    {
        $p = explode('.', $blob);
        return (count($p) === 4 && $p[0] === self::PREFIX) ? $p[1] : '';
    }

    public function needsRewrap(string $blob): bool
    {
        return $this->keyIdOf($blob) !== $this->current;
    }

    /** Re-encrypt under the current master key (rotation). */
    public function rewrap(string $blob, string $rowAad): string
    {
        return $this->encryptBytes($this->decryptBytes($blob, $rowAad), $rowAad);
    }
}
