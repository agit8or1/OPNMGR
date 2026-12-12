<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** Single process only (tests, development). Production hosts use a database with a unique key. */
final class MemoryReplayStore implements ReplayStore
{
    /** @var array<string,int> */
    private array $seen = [];
    /** @var callable */
    private $clock;

    public function __construct(?callable $clock = null, private readonly int $maxEntries = 100000)
    {
        $this->clock = $clock ?? static fn() => time();
    }

    public function add(string $namespace, string $key, int $expiresAt): bool
    {
        $now = (int)($this->clock)();
        if (count($this->seen) > $this->maxEntries) {
            $this->seen = array_filter($this->seen, static fn($v) => $v > $now);
            if (count($this->seen) > $this->maxEntries) {
                throw new ConnectError('replay_store_unavailable', 'replay store full', 503);
            }
        }
        $k = $namespace . "\0" . $key;
        if (isset($this->seen[$k]) && $this->seen[$k] > $now) {
            return false;
        }
        $this->seen[$k] = $expiresAt;
        return true;
    }
}
