<?php
/**
 * WireGuard primitives for the VPN Manager (3.95.0): keys, address allocation and the client configuration file.
 *
 * Keys are Curve25519 (X25519), as WireGuard uses: 32 random bytes, clamped, base64 encoded; the public key is the
 * scalar multiplication of the private key with the base point (libsodium crypto_scalarmult_base). Checked against
 * the RFC 7748 test vectors in tests/vpn_remote_access_test.php.
 */

if (!function_exists('vpn_wg_keypair')) {
    /** @return array{private:string, public:string} base64 keys */
    function vpn_wg_keypair(): array
    {
        $priv = random_bytes(SODIUM_CRYPTO_SCALARMULT_SCALARBYTES);
        // Clamping, as `wg genkey` does (RFC 7748 section 5).
        $priv[0] = chr(ord($priv[0]) & 248);
        $priv[31] = chr((ord($priv[31]) & 127) | 64);
        $pub = sodium_crypto_scalarmult_base($priv);
        $out = ['private' => base64_encode($priv), 'public' => base64_encode($pub)];
        sodium_memzero($priv);
        return $out;
    }

    /** The public key for a base64 private key, or null when it is not a 32-byte key. */
    function vpn_wg_public_key(string $privateB64): ?string
    {
        $priv = base64_decode($privateB64, true);
        if ($priv === false || strlen($priv) !== SODIUM_CRYPTO_SCALARMULT_SCALARBYTES) {
            return null;
        }
        return base64_encode(sodium_crypto_scalarmult_base($priv));
    }

    /** A preshared key (32 random bytes, base64), as `wg genpsk` makes. */
    function vpn_wg_psk(): string
    {
        return base64_encode(random_bytes(32));
    }

    /** True for a base64 WireGuard key (32 bytes). */
    function vpn_wg_valid_key(string $k): bool
    {
        $raw = base64_decode($k, true);
        return $raw !== false && strlen($raw) === 32 && base64_encode($raw) === $k;
    }

    /** Names the firewall accepts for instances and peers. */
    function vpn_wg_valid_name(string $n): bool
    {
        return (bool)preg_match('/^[0-9A-Za-z._\- ]{1,64}$/', $n) && trim($n) === $n;
    }

    /**
     * Parse an IPv4 pool such as 10.66.0.0/24 (prefix 16..29, private or CGNAT space only).
     * @return array{network:int, prefix:int, first:int, last:int}|null
     */
    function vpn_wg_pool(string $cidr): ?array
    {
        if (!preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$#', $cidr, $m)) {
            return null;
        }
        $ip = ip2long($m[1]);
        $p = (int)$m[2];
        if ($ip === false || $p < 16 || $p > 29) {
            return null;
        }
        $mask = $p === 0 ? 0 : (~0 << (32 - $p)) & 0xFFFFFFFF;
        if (($ip & $mask) !== $ip) {
            return null;   // not network-aligned
        }
        $private = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10]];
        $inPrivate = false;
        foreach ($private as [$n, $np]) {
            $nm = (~0 << (32 - $np)) & 0xFFFFFFFF;
            if (($ip & $nm) === ip2long($n) && $p >= $np) { $inPrivate = true; }
        }
        if (!$inPrivate) {
            return null;
        }
        return ['network' => $ip, 'prefix' => $p, 'first' => $ip + 1, 'last' => ($ip | (~$mask & 0xFFFFFFFF)) - 1];
    }

    /** The server's own address in a pool (first host), e.g. 10.66.0.1. */
    function vpn_wg_server_ip(string $cidr): ?string
    {
        $p = vpn_wg_pool($cidr);
        return $p ? long2ip($p['first']) : null;
    }

    /** The next free client address in a pool, skipping the server's and $used; null when the pool is full. */
    function vpn_wg_next_ip(string $cidr, array $used): ?string
    {
        $p = vpn_wg_pool($cidr);
        if (!$p) {
            return null;
        }
        $taken = array_flip($used);
        for ($i = $p['first'] + 1; $i <= $p['last']; $i++) {
            $ip = long2ip($i);
            if (!isset($taken[$ip])) {
                return $ip;
            }
        }
        return null;
    }

    /** True when two IPv4 CIDRs overlap. */
    function vpn_wg_overlaps(string $a, string $b): bool
    {
        $parse = function (string $c): ?array {
            if (!str_contains($c, '/')) { $c .= '/32'; }
            [$ip, $p] = explode('/', $c, 2);
            $l = ip2long($ip);
            if ($l === false || !ctype_digit($p) || (int)$p > 32) { return null; }
            $mask = (int)$p === 0 ? 0 : (~0 << (32 - (int)$p)) & 0xFFFFFFFF;
            return [$l & $mask, $mask];
        };
        $x = $parse($a);
        $y = $parse($b);
        if (!$x || !$y) {
            return false;
        }
        $m = $x[1] & $y[1];   // the shorter prefix
        return ($x[0] & $m) === ($y[0] & $m);
    }

    /**
     * The client's configuration file (wg-quick format), as the WireGuard apps import it.
     * Contains the client's private key: shown once, never stored or logged.
     */
    function vpn_wg_client_config(array $server, array $peer, string $clientPrivate, string $psk): string
    {
        $allowed = $server['access_mode'] === 'full'
            ? '0.0.0.0/0, ::/0'
            : implode(', ', json_decode((string)$server['allowed_networks'], true) ?: []);
        $lines = [
            '[Interface]',
            '# ' . $peer['name'] . ' (OPNManager)',
            'PrivateKey = ' . $clientPrivate,
            'Address = ' . $peer['tunnel_ip'] . '/32',
        ];
        if (trim((string)$server['peer_dns']) !== '') {
            $lines[] = 'DNS = ' . implode(', ', array_map('trim', explode(',', (string)$server['peer_dns'])));
        }
        $endpointHost = (string)$server['endpoint_host'];
        if (filter_var($endpointHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $endpointHost = '[' . $endpointHost . ']';
        }
        array_push($lines, '', '[Peer]',
            'PublicKey = ' . $server['public_key'],
            'PresharedKey = ' . $psk,
            'Endpoint = ' . $endpointHost . ':' . (int)$server['listen_port'],
            'AllowedIPs = ' . $allowed,
            'PersistentKeepalive = ' . (int)$server['keepalive'],
        );
        return implode("\n", $lines) . "\n";
    }
}
