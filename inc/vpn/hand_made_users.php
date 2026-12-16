<?php
/**
 * VPN Manager (3.127.0): users for OpenVPN and IPsec remote-access servers made by hand on the firewall, from the VPN
 * client setup wizard. The planner side (what is written, what is refused) is inc/policy/render_vpn_users.php.
 *
 * IPsec (EAP-MSCHAPv2): a generated password, stored encrypted for the planner and shown once with the client settings.
 * OpenVPN: when the instance requires a client certificate, one is issued here and signed with the instance's CA key,
 * read from the firewall's newest backup for this signature only (it is not stored, logged or returned); the client's
 * private key is only in the profile, shown once. When it signs users in against the Local Database, a local user with
 * no privileges and no shell is created, with a generated password shown once (its bcrypt hash is stored encrypted for
 * the planner).
 */

require_once __DIR__ . '/hand_made.php';
require_once __DIR__ . '/openvpn.php';
require_once __DIR__ . '/ipsec_remote_access.php';

if (!function_exists('vpn_hmu_servers')) {
    /**
     * Hand-made OpenVPN and IPsec remote-access servers on the firewall (newest backup), without secrets.
     * @return array{ok:bool, error:string, ipsec:array, openvpn:array}
     */
    function vpn_hmu_servers(array $fw): array
    {
        $out = ['ok' => false, 'error' => '', 'ipsec' => [], 'openvpn' => [], 'managed_openvpn_ids' => []];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            $out['error'] = 'Adding users to hand-made VPN servers is available on verified OPNsense firewalls only';
            return $out;
        }
        $root = vpn_hmu_root($fw, $out['error']);
        if ($root === null) {
            return $out;
        }
        $out['ok'] = true;
        $out['ipsec'] = policy_hmu_ipsec_servers($root);
        $out['openvpn'] = array_map(fn($s) => array_diff_key($s, ['ca_key' => 1, 'tls_key' => 1]), policy_hmu_openvpn_servers($root));
        // OPNManager's own OpenVPN instances, by vpnid (the tunnel list names OpenVPN instances by vpnid, not uuid).
        foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/OpenVPN/Instances') ?? $root, 'Instance') as $n) {
            if (policy_wg_is_owned($n->getAttribute('uuid'), [])) { $out['managed_openvpn_ids'][] = (string)policy_dom_text($n, 'vpnid'); }
        }
        return $out;
    }

    function vpn_hmu_root(array $fw, ?string &$error = null): ?DOMElement
    {
        $base = policy_base_config((int)$fw['id']);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $error = 'No usable configuration backup' . ($base['ok'] ? '' : ': ' . $base['error']);
            return null;
        }
        return $doc->documentElement;
    }

    function vpn_hmu_uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    /** Store a secret for the planner; [id, sha256 of the ciphertext]. */
    function vpn_hmu_store_secret(int $firewallId, string $ref, string $secret): array
    {
        $enc = opnmgr_encrypt($secret);
        db()->prepare('INSERT INTO vpn_hand_made_secrets (firewall_id, tunnel_ref, secret_enc, created_by) VALUES (?,?,?,?)')
            ->execute([$firewallId, $ref, $enc, policy_actor()]);
        return [(int)db()->lastInsertId(), hash('sha256', (string)$enc)];
    }

    /**
     * Add a user. $kind 'ipsec' or 'openvpn'; $in: username, endpoint.
     * @return array{ok:bool, errors:string[], deployment_id:int, username:string, password:string, profile:string, settings:array, ca_pem:string}
     */
    function vpn_hmu_add_user(array $fw, string $kind, string $serverRef, array $in): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'deployment_id' => 0, 'username' => '', 'password' => '', 'profile' => '', 'settings' => [], 'ca_pem' => ''];
        if (!in_array($kind, ['ipsec', 'openvpn'], true)) {
            return $fail(['Unknown VPN type']);
        }
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['Adding users to hand-made VPN servers is available on verified OPNsense firewalls only']);
        }
        $err = '';
        $root = vpn_hmu_root($fw, $err);
        if ($root === null) {
            return $fail([$err]);
        }
        $srv = policy_hmu_find($kind === 'ipsec' ? policy_hmu_ipsec_servers($root) : policy_hmu_openvpn_servers($root), $serverRef);
        if ($srv === null || !$srv['ok']) {
            return $fail([$srv ? $srv['reason'] : 'This server is not a hand-made remote-access server in the newest backup of this firewall']);
        }
        $user = trim((string)($in['username'] ?? ''));
        $endpoint = strtolower(trim((string)($in['endpoint'] ?? '')));
        $e = [];
        if (!preg_match(POLICY_VPN_USER_RE, $user)) {
            $e[] = 'User name: letters, digits, ".", "_", "@" and "-", starting with a letter or digit, 32 at most';
        } elseif (policy_hmu_user_taken($root, $kind, $user)) {
            $e[] = $kind === 'ipsec' ? "A key or EAP secret for '{$user}' already exists on this firewall" : "A user named '{$user}' already exists on this firewall";
        }
        if ($endpoint === '' || (!policy_valid_ip($endpoint) && !policy_valid_hostname($endpoint))) {
            $e[] = 'Server address: the address or host name clients connect to';
        }
        if ($e) {
            return $fail($e);
        }
        try {
            $tid = vpn_hm_template($fw);
        } catch (Throwable $ex) {
            error_log('vpn_hmu_add_user: ' . get_class($ex));
            return $fail(['The user could not be saved']);
        }
        $password = '';
        $profile = '';
        $settings = [];
        if ($kind === 'ipsec') {
            $password = vpn_ipsec_ra_password();
            $entry = vpn_hmu_uuid4();
            [$sid, $sha] = vpn_hmu_store_secret((int)$fw['id'], 'eap:' . $entry, $password);
            $component = ['key' => 'ipsec_user_add', 'type' => 'ipsec_eap_user_add', 'firewall_id' => (int)$fw['id'], 'server_ref' => $serverRef,
                          'fingerprint' => $srv['fingerprint'], 'username' => $user, 'entry_uuid' => $entry, 'secret_id' => $sid, 'secret_sha256' => $sha];
            $settings = [
                'Type' => 'IKEv2', 'Server address' => $endpoint, 'Remote ID (server identity)' => $srv['local_id'] !== '' ? $srv['local_id'] : $endpoint,
                'Authentication' => 'User name and password (EAP-MSCHAPv2)', 'User name' => $user,
                'Server certificate' => $srv['ca_pem'] !== '' ? 'Install the CA certificate below as trusted (it signed the firewall\'s certificate)'
                                                              : 'Trust the certificate the firewall presents (its CA is not in the backup)',
            ];
        } else {
            $component = ['key' => 'ovpn_user_add', 'type' => 'openvpn_user_add', 'firewall_id' => (int)$fw['id'], 'server_ref' => $serverRef,
                          'fingerprint' => $srv['fingerprint'], 'username' => $user, 'user_uuid' => '', 'uid' => 0, 'secret_id' => 0, 'secret_sha256' => '',
                          'cert_uuid' => '', 'cert_refid' => '', 'cert_pem' => '', 'ca_ref' => ''];
            $clientCert = '';
            $clientKey = '';
            if ($srv['needs_cert']) {
                try {
                    $issued = vpn_ovpn_issue($srv['ca_pem'], $srv['ca_key'], $user, 'client', VPN_OVPN_CLIENT_DAYS);
                } catch (Throwable $ex) {
                    error_log('vpn_hmu_add_user: certificate: ' . get_class($ex));
                    return $fail(['The client certificate could not be signed with the server\'s certificate authority']);
                }
                $clientCert = $issued['cert'];
                $clientKey = $issued['key'];
                $component['cert_uuid'] = vpn_hmu_uuid4();
                $component['cert_refid'] = substr(bin2hex(random_bytes(7)), 0, 13);
                $component['cert_pem'] = $clientCert;
                $component['ca_ref'] = $srv['ca_ref'];
            }
            if ($srv['local_user']) {
                $password = vpn_ipsec_ra_password();
                $uid = 1999;
                foreach (policy_dom_children(policy_dom_child($root, 'system') ?? $root, 'user') as $u) { $uid = max($uid, (int)policy_dom_text($u, 'uid')); }
                $component['user_uuid'] = vpn_hmu_uuid4();
                $component['uid'] = $uid + 1;
                [$component['secret_id'], $component['secret_sha256']] = vpn_hmu_store_secret((int)$fw['id'], 'ovpn-user:' . $component['user_uuid'],
                                                                                               password_hash($password, PASSWORD_BCRYPT));
            }
            $profile = vpn_hmu_ovpn_profile($srv, $endpoint, $clientCert, $clientKey);
        }
        $r = vpn_hm_publish($fw, $tid, ['variables' => [], 'components' => [$component]],
                            "Hand-made " . ($kind === 'ipsec' ? 'IPsec' : 'OpenVPN') . " server {$srv['name']}: add user {$user}");
        audit_log('vpn.hand_made.user_add', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => ($kind === 'ipsec' ? 'IPsec' : 'OpenVPN') . " user {$user} added to hand-made server {$srv['name']} on {$fw['hostname']}: planned",
            'metadata' => ['server_ref' => $serverRef, 'certificate' => ($component['cert_uuid'] ?? '') !== '' ? 'issued' : 'none',
                           'local_user' => ($component['user_uuid'] ?? '') !== '', 'deployment_id' => $r['deployment_id']]]);
        if (!$r['ok']) {
            return $fail($r['errors']);
        }
        return ['ok' => true, 'errors' => [], 'deployment_id' => $r['deployment_id'], 'username' => $user, 'password' => $password,
                'profile' => $profile, 'settings' => $settings, 'ca_pem' => $kind === 'ipsec' ? $srv['ca_pem'] : ''];
    }

    /** The .ovpn profile for a hand-made instance. Contains the client's private key and the TLS key: shown once. */
    function vpn_hmu_ovpn_profile(array $srv, string $endpoint, string $cert, string $key): string
    {
        $proto = str_starts_with($srv['proto'], 'tcp') ? 'tcp-client' : 'udp';
        $lines = ['# OpenVPN profile for ' . $srv['name'] . ' (OPNManager). Keep it private.', 'client', 'dev ' . ($srv['dev'] === 'tap' ? 'tap' : 'tun'),
                  'proto ' . $proto, 'remote ' . $endpoint . ' ' . (int)$srv['port'], 'resolv-retry infinite', 'nobind', 'persist-key', 'persist-tun'];
        if ($srv['remote_cert_tls']) { $lines[] = 'remote-cert-tls server'; }
        if ($srv['auth'] !== '') { $lines[] = 'auth ' . $srv['auth']; }
        if ($srv['ciphers'] !== '') { $lines[] = 'data-ciphers ' . str_replace(',', ':', $srv['ciphers']); }
        if ($srv['local_user'] || $srv['auth_servers']) { $lines[] = 'auth-user-pass'; $lines[] = 'auth-nocache'; }
        $lines[] = 'verb 3';
        $block = fn(string $tag, string $pem) => "<{$tag}>\n" . trim($pem) . "\n</{$tag}>";
        $out = implode("\n", $lines) . "\n";
        if ($srv['ca_pem'] !== '') { $out .= $block('ca', $srv['ca_pem']) . "\n"; }
        if ($cert !== '') { $out .= $block('cert', $cert) . "\n" . $block('key', $key) . "\n"; }
        if ($srv['tls_key'] !== '') {
            $out .= $srv['tls_mode'] === 'auth' ? "key-direction 1\n" . $block('tls-auth', $srv['tls_key']) . "\n" : $block('tls-crypt', $srv['tls_key']) . "\n";
        }
        return $out;
    }
}
