<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Approved destination addresses (DESTINATION policy, PROTOCOL.md §4 and SECURITY_ARCHITECTURE.md): which
 * networks an administrator may approve for a peer. Same rules as the Python and TypeScript SDKs
 * (test-vectors/addresses.json `approved_networks`).
 */
final class Destinations
{
    public const INVALID_DESTINATION = 'invalid_destination';
    public const MIN_RANGE_PREFIX = [4 => 24, 6 => 48];

    /**
     * @param array{net: string, private?: bool, not_before?: ?int, not_after?: ?int} $a
     */
    public static function checkAddress(array $a): array
    {
        $bad = static fn(string $m) => new ConnectError(self::INVALID_DESTINATION, $m, 400);
        $text = $a['net'] ?? null;
        $net = Ip::parseNet($text, true);
        if ($net === null) {
            throw $bad('approved address malformed');
        }
        if (Ip::mappedV4([$net[0], $net[1]]) === null && Ip::netText($net) !== $text) {
            throw $bad('approved address is not canonical');
        }
        $max = $net[0] === 4 ? 32 : 128;
        if ($net[2] < $max && $net[2] < self::MIN_RANGE_PREFIX[$net[0]]) {
            throw $bad('approved range too broad (at most /' . self::MIN_RANGE_PREFIX[$net[0]] . ')');
        }
        $cat = Addresses::networkCategory($net);
        $private = (bool)($a['private'] ?? false);
        if (in_array($cat, Addresses::ALWAYS_REFUSED, true)) {
            throw $bad("{$text} is a {$cat} address and can never be a destination");
        }
        if ($cat === Addresses::PRIVATE && !$private) {
            throw $bad("{$text} is private: it must be approved explicitly as a private address");
        }
        if ($cat !== Addresses::PRIVATE && $private) {
            throw $bad("{$text} is not private but is marked private (inconsistent record)");
        }
        foreach (['not_before', 'not_after'] as $t) {
            if (isset($a[$t]) && (!is_int($a[$t]) || $a[$t] < 0)) {
                throw $bad('address validity times must be integers');
            }
        }
        if (isset($a['not_before'], $a['not_after']) && $a['not_after'] <= $a['not_before']) {
            throw $bad('address validity window is empty');
        }
        return $a;
    }
}
