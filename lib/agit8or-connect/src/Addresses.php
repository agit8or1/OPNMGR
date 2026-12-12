<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Address classification shared by the outbound transport, source policy and Quick Connect. Explicit tables
 * (IANA special-purpose registries, cloud metadata endpoints), identical to the Python and TypeScript SDKs and
 * pinned by test-vectors/addresses.json. IPv4-mapped and well-known NAT64 addresses are classified by the IPv4
 * address they carry.
 */
final class Addresses
{
    public const PUBLIC = 'public';
    public const PRIVATE = 'private';
    public const DOCUMENTATION = 'documentation';
    public const LOOPBACK = 'loopback';
    public const LINK_LOCAL = 'link_local';
    public const METADATA = 'metadata';
    public const MULTICAST = 'multicast';
    public const UNSPECIFIED = 'unspecified';
    public const BROADCAST = 'broadcast';
    public const RESERVED = 'reserved';
    public const ALWAYS_REFUSED = [self::LOOPBACK, self::LINK_LOCAL, self::METADATA, self::MULTICAST,
                                   self::UNSPECIFIED, self::BROADCAST, self::RESERVED];

    private const V4 = [
        ['169.254.169.254/32', 'metadata'], ['169.254.170.2/32', 'metadata'], ['169.254.170.23/32', 'metadata'],
        ['100.100.100.200/32', 'metadata'], ['192.0.0.192/32', 'metadata'],
        ['255.255.255.255/32', 'broadcast'], ['0.0.0.0/8', 'unspecified'], ['127.0.0.0/8', 'loopback'],
        ['169.254.0.0/16', 'link_local'], ['224.0.0.0/4', 'multicast'], ['240.0.0.0/4', 'reserved'],
        ['192.0.0.0/24', 'reserved'], ['192.88.99.0/24', 'reserved'], ['198.18.0.0/15', 'reserved'],
        ['192.0.2.0/24', 'documentation'], ['198.51.100.0/24', 'documentation'], ['203.0.113.0/24', 'documentation'],
        ['10.0.0.0/8', 'private'], ['172.16.0.0/12', 'private'], ['192.168.0.0/16', 'private'], ['100.64.0.0/10', 'private'],
    ];
    private const V6 = [
        ['fd00:ec2::254/128', 'metadata'], ['::/128', 'unspecified'], ['::1/128', 'loopback'], ['::/96', 'reserved'],
        ['100::/64', 'reserved'], ['64:ff9b:1::/48', 'private'], ['2001::/32', 'reserved'], ['2001:db8::/32', 'documentation'],
        ['2001::/23', 'reserved'], ['2002::/16', 'reserved'], ['3fff::/20', 'documentation'], ['5f00::/16', 'reserved'],
        ['fc00::/7', 'private'], ['fe80::/10', 'link_local'], ['fec0::/10', 'reserved'], ['ff00::/8', 'multicast'],
    ];

    /** @return array<int, array{0: array, 1: string}> */
    private static function table(int $v): array
    {
        static $cache = [];
        return $cache[$v] ??= array_map(static fn($e) => [Ip::net($e[0]), $e[1]], $v === 4 ? self::V4 : self::V6);
    }

    public static function parse(mixed $value): ?array
    {
        return is_string($value) ? Ip::parse(trim($value, '[]')) : null;
    }

    /** Canonical text; an IPv4-mapped IPv6 address becomes the IPv4 address it carries. */
    public static function normalize(mixed $value): ?string
    {
        $a = self::parse($value);
        if ($a === null) {
            return null;
        }
        return Ip::format(Ip::mappedV4($a) ?? $a);
    }

    /** @return array{address: string, category: string, via: string, refused: bool, private: bool} */
    public static function classify(mixed $value): array
    {
        $a = self::parse($value);
        if ($a === null) {
            return self::info(substr((string)(is_scalar($value) ? $value : ''), 0, 64), self::RESERVED, '');
        }
        $via = '';
        if (($m = Ip::mappedV4($a)) !== null) {
            [$a, $via] = [$m, 'mapped'];
        } elseif ($a[0] === 6 && Ip::contains(Ip::net('64:ff9b::/96'), $a)) {
            [$a, $via] = [[4, substr($a[1], 12)], 'nat64'];
        }
        foreach (self::table($a[0]) as [$net, $cat]) {
            if (Ip::contains($net, $a)) {
                return self::info(Ip::format($a), $cat, $via);
            }
        }
        if ($a[0] === 6 && !Ip::contains(Ip::net('2000::/3'), $a)) {
            return self::info(Ip::format($a), self::RESERVED, $via);
        }
        return self::info(Ip::format($a), self::PUBLIC, $via);
    }

    private static function info(string $address, string $category, string $via): array
    {
        return ['address' => $address, 'category' => $category, 'via' => $via,
                'refused' => in_array($category, self::ALWAYS_REFUSED, true), 'private' => $category === self::PRIVATE];
    }

    /** The most restrictive category any address of the network can have. */
    public static function networkCategory(string|array $net): string
    {
        $n = is_array($net) ? $net : Ip::parseNet($net, false);
        if ($n === null) {
            return self::RESERVED;
        }
        $max = $n[0] === 4 ? 32 : 128;
        if ($n[2] === $max) {
            return self::classify(Ip::format([$n[0], $n[1]]))['category'];
        }
        $hits = [];
        foreach (self::table($n[0]) as [$rng, $cat]) {
            if (Ip::overlaps($rng, $n)) {
                $hits[$cat] = true;
            }
        }
        if ($n[0] === 6) {
            if (Ip::overlaps($n, Ip::net('::ffff:0:0/96')) || Ip::overlaps($n, Ip::net('64:ff9b::/96'))) {
                $hits[self::RESERVED] = true;
            }
            $inTable = false;
            foreach (self::table(6) as [$rng]) {
                if (Ip::subnetOf($n, $rng)) {
                    $inTable = true;
                    break;
                }
            }
            if (!Ip::subnetOf($n, Ip::net('2000::/3')) && !$inTable) {
                $hits[self::RESERVED] = true;
            }
        }
        foreach ([self::METADATA, self::LOOPBACK, self::LINK_LOCAL, self::UNSPECIFIED, self::BROADCAST, self::MULTICAST, self::RESERVED, self::PRIVATE] as $cat) {
            if (isset($hits[$cat])) {
                return $cat;
            }
        }
        foreach (self::table($n[0]) as [$rng, $cat]) {
            if ($cat === self::DOCUMENTATION && Ip::subnetOf($n, $rng)) {
                return self::DOCUMENTATION;
            }
        }
        return self::PUBLIC;
    }

    public static function isRefused(mixed $value): bool
    {
        return self::classify($value)['refused'];
    }
}
