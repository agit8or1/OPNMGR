<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * dpop-nonce/1 stateless nonces: base64url(window index (8 bytes BE) || HMAC-SHA256(secret,
 * "dpop-nonce/1\n" + context + "\n" + index)[:16]). Valid in its window and the next one.
 */
final class NonceIssuer
{
    /** @var callable */
    private $clock;

    public function __construct(private readonly string $secret, private readonly int $window = 300, ?callable $clock = null)
    {
        if (strlen($secret) < 32) {
            throw new \InvalidArgumentException('nonce secret must be at least 32 bytes');
        }
        $this->clock = $clock ?? static fn() => time();
    }

    private function mac(string $context, int $index): string
    {
        return substr(hash_hmac('sha256', "dpop-nonce/1\n{$context}\n" . pack('J', $index), $this->secret, true), 0, 16);
    }

    public function issue(string $context): string
    {
        $index = intdiv((int)($this->clock)(), $this->window);
        return Bytes::b64url(pack('J', $index) . $this->mac($context, $index));
    }

    public function valid(mixed $nonce, string $context): bool
    {
        if (!is_string($nonce) || !preg_match('/^[A-Za-z0-9_-]{32,64}$/D', $nonce)) {
            return false;
        }
        try {
            $raw = Bytes::fromB64url($nonce);
        } catch (ConnectError) {
            return false;
        }
        if (strlen($raw) !== 24) {
            return false;
        }
        $index = unpack('J', substr($raw, 0, 8))[1];
        $nowIndex = intdiv((int)($this->clock)(), $this->window);
        if ($index !== $nowIndex && $index !== $nowIndex - 1) {
            return false;
        }
        return hash_equals($this->mac($context, $index), substr($raw, 8));
    }

    /** Throws DpopNonceRequired (use_dpop_nonce, 401) carrying a fresh nonce. */
    public function check(mixed $nonce, string $context): void
    {
        if (!$this->valid($nonce, $context)) {
            throw new DpopNonceRequired($this->issue($context));
        }
    }
}
