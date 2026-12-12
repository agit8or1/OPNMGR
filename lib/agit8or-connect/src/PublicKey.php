<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** An Ed25519 public key (32 raw bytes). */
final class PublicKey
{
    public function __construct(private readonly string $raw)
    {
        if (strlen($raw) !== 32) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'Ed25519 public key must be 32 bytes');
        }
    }

    public function raw(): string
    {
        return $this->raw;
    }

    public function verify(string $signature, string $message): bool
    {
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return false;
        }
        try {
            return sodium_crypto_sign_verify_detached($signature, $message, $this->raw);
        } catch (\SodiumException) {
            return false;
        }
    }
}
