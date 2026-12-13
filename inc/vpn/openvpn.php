<?php
/**
 * OpenVPN building blocks (VPN Manager, 3.101.0): a small PKI (certificate authority, server and client certificates),
 * tls-crypt static keys, and the client profile (.ovpn).
 *
 * Keys are RSA-2048 with SHA-256 signatures: every OpenVPN client in use accepts them, and OPNsense's certificate
 * manager lists them as a supported key type. The CA's private key stays in OPNManager, encrypted; it is never
 * written to a firewall, which only needs the CA certificate to verify clients.
 */

require_once __DIR__ . '/wireguard.php';   // shared network helpers (vpn_wg_pool, vpn_wg_overlaps, vpn_wg_valid_name)

const VPN_OVPN_SERVER_DAYS = 3650;
const VPN_OVPN_CLIENT_DAYS = 825;
const VPN_OVPN_DATA_CIPHERS = 'AES-256-GCM,CHACHA20-POLY1305';

if (!function_exists('vpn_ovpn_openssl_conf')) {
    /** A temporary openssl configuration with the three certificate profiles; the caller deletes it. */
    function vpn_ovpn_openssl_conf(): string
    {
        $path = tempnam(sys_get_temp_dir(), 'opnmgr-ovpn-');
        chmod($path, 0600);
        file_put_contents($path, <<<CNF
[ req ]
distinguished_name = dn
[ dn ]
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ server_cert ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
[ usr_cert ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer

CNF);
        return $path;
    }

    /** @return array{cert:string,key:string} PEM */
    function vpn_ovpn_new_ca(string $commonName, int $days = VPN_OVPN_SERVER_DAYS): array
    {
        $conf = vpn_ovpn_openssl_conf();
        try {
            $opt = ['config' => $conf, 'digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
            $key = openssl_pkey_new($opt);
            $csr = openssl_csr_new(['commonName' => $commonName, 'organizationName' => 'OPNManager'], $key, $opt);
            $crt = openssl_csr_sign($csr, null, $key, $days, $opt + ['x509_extensions' => 'v3_ca'], random_int(1, PHP_INT_MAX));
            if ($crt === false) {
                throw new RuntimeException('openssl could not create the certificate authority');
            }
            openssl_x509_export($crt, $certPem);
            openssl_pkey_export($key, $keyPem, null, ['config' => $conf]);
            return ['cert' => $certPem, 'key' => $keyPem];
        } finally {
            @unlink($conf);
        }
    }

    /**
     * Issue a certificate signed by the CA. $profile: 'server' (serverAuth) or 'client' (clientAuth).
     * @return array{cert:string,key:string,serial:string} PEM, serial in hex
     */
    function vpn_ovpn_issue(string $caCert, string $caKey, string $commonName, string $profile, int $days): array
    {
        $conf = vpn_ovpn_openssl_conf();
        try {
            $opt = ['config' => $conf, 'digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
            $key = openssl_pkey_new($opt);
            $csr = openssl_csr_new(['commonName' => $commonName], $key, $opt);
            $serial = random_int(1, PHP_INT_MAX);
            $crt = openssl_csr_sign($csr, $caCert, $caKey, max(1, $days),
                                    $opt + ['x509_extensions' => $profile === 'server' ? 'server_cert' : 'usr_cert'], $serial);
            if ($crt === false) {
                throw new RuntimeException('openssl could not sign the certificate');
            }
            openssl_x509_export($crt, $certPem);
            openssl_pkey_export($key, $keyPem, null, ['config' => $conf]);
            return ['cert' => $certPem, 'key' => $keyPem, 'serial' => strtoupper(dechex($serial))];
        } finally {
            @unlink($conf);
        }
    }

    /** Days from now until $until (a date or date-time), at least 1. */
    function vpn_ovpn_days_until(?string $until, int $default = VPN_OVPN_CLIENT_DAYS): int
    {
        if ($until === null || trim($until) === '') {
            return $default;
        }
        $t = strtotime($until . (strlen(trim($until)) === 10 ? ' 23:59:59' : ''));
        return $t === false ? $default : max(1, (int)ceil(($t - time()) / 86400));
    }

    /** An OpenVPN static key (2048 bits), the format `openvpn --genkey` writes; used for tls-crypt. */
    function vpn_ovpn_static_key(): string
    {
        $hex = bin2hex(random_bytes(256));
        return "-----BEGIN OpenVPN Static key V1-----\n" . implode("\n", str_split($hex, 32)) . "\n-----END OpenVPN Static key V1-----\n";
    }

    function vpn_ovpn_valid_static_key(string $k): bool
    {
        return (bool)preg_match('/^-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-f]{32}\n){16}-----END OpenVPN Static key V1-----\n?$/', $k);
    }

    /** OPNsense's refid for a certificate or CA: 13 hex characters (uniqid() length), derived from its UUID. */
    function vpn_ovpn_refid(string $uuid): string
    {
        return substr(sha1('opnmgr-refid:' . $uuid), 0, 13);
    }

    /** The certificate's common name, or null when it cannot be read. */
    function vpn_ovpn_cert_cn(string $pem): ?string
    {
        $p = @openssl_x509_parse($pem);
        return is_array($p) ? ($p['subject']['CN'] ?? null) : null;
    }

    /** Certificate names on the firewall: letters, digits, '.', '_', '-' (no spaces, so they are safe in CSC files). */
    function vpn_ovpn_common_name(string $clientName, int $version): string
    {
        $base = trim(preg_replace('/[-\s]*[^A-Za-z0-9._]+[-\s]*|-{2,}/', '-', $clientName), '-.') ?: 'client';
        return substr($base, 0, 60) . '-v' . $version;
    }

    /**
     * The client profile (.ovpn) with everything inline. Contains the client's private key: returned once, never stored.
     */
    function vpn_ovpn_client_profile(array $srv, string $clientCert, string $clientKey, string $tlsKey): string
    {
        $proto = $srv['protocol'] === 'tcp' ? 'tcp-client' : 'udp';
        $serverCn = vpn_ovpn_cert_cn((string)$srv['server_cert']) ?? '';
        $lines = [
            '# OpenVPN profile for ' . $srv['name'] . ' (OPNManager). Contains a private key: keep it private.',
            'client', 'dev tun', 'proto ' . $proto,
            'remote ' . $srv['endpoint_host'] . ' ' . (int)$srv['listen_port'],
            'resolv-retry infinite', 'nobind', 'persist-key', 'persist-tun',
            'remote-cert-tls server',
            'verify-x509-name "' . $serverCn . '" name',
            'data-ciphers ' . str_replace(',', ':', VPN_OVPN_DATA_CIPHERS),
            'verb 3',
        ];
        if (trim((string)($srv['auth_servers'] ?? '')) !== '') {
            $lines[] = 'auth-user-pass';
            $lines[] = 'auth-nocache';
        }
        $block = fn(string $tag, string $pem) => "<{$tag}>\n" . trim($pem) . "\n</{$tag}>";
        return implode("\n", $lines) . "\n"
            . $block('ca', (string)$srv['ca_cert']) . "\n"
            . $block('cert', $clientCert) . "\n"
            . $block('key', $clientKey) . "\n"
            . $block('tls-crypt', $tlsKey) . "\n";
    }
}
