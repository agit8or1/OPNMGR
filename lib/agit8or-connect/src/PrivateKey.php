<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** An Ed25519 private key. The seed never leaves this object except through Keys::toPem (for the host's keystore). */
final class PrivateKey
{
    private string $secret;
    private PublicKey $public;

    public function __construct(string $seed)
    {
        $kp = sodium_crypto_sign_seed_keypair($seed);
        $this->secret = sodium_crypto_sign_secretkey($kp);
        $this->public = new PublicKey(sodium_crypto_sign_publickey($kp));
    }

    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secret);
    }

    public function publicKey(): PublicKey
    {
        return $this->public;
    }

    /** @internal for Keys::toPem */
    public function seed(): string
    {
        return substr($this->secret, 0, 32);
    }

    public function __debugInfo(): array
    {
        return ['kid' => Keys::thumbprint($this)];
    }

    public function __serialize(): array
    {
        throw new \LogicException('private keys are not serializable; use Keys::toPem and encrypt at rest');
    }
}
