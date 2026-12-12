<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * One-time values (jti, event ids, codes). add() returns true the first time, false while an earlier record has
 * not expired. Hosts implement it on a table with UNIQUE(namespace, key) so two workers cannot both win, record
 * only AFTER verification, and throw (fail closed) when they cannot record.
 * Namespaces: assertion, dpop, event, pairing, poll.
 */
interface ReplayStore
{
    public function add(string $namespace, string $key, int $expiresAt): bool;
}
