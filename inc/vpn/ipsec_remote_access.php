<?php
/**
 * VPN Manager: IPsec remote access (road warrior, mobile clients) on one OPNsense firewall, from its VPN tab.
 *
 * Authentication: IKEv2, the firewall proves itself with a certificate (public key), each person signs in with a user
 * name and password (EAP-MSCHAPv2). This is the combination OPNsense's Swanctl model supports directly (remote auth
 * "eap-mschapv2", EAP secrets in OPNsense/IPsec/preSharedKeys with keyType EAP) and the one the IKEv2 clients built into
 * Windows, macOS, iOS and Android (strongSwan) speak without extra software. IKEv2 forbids EAP without the responder
 * authenticating itself first, and the built-in clients do not accept a pre-shared key for that step together with EAP,
 * so "PSK + EAP" is not offered.
 *
 * What is written to the firewall (every change is a revision of the firewall's own template, managed_by =
 * 'vpn_ipsec_ra', planned against the newest backup, approved and applied with rollback):
 *   <ca>, <cert>                  the CA certificate (without its key) and the server certificate and key
 *   OPNsense/Swanctl              a pool, a connection, local (pubkey) and remote (eap-mschapv2) authentication, a child
 *   OPNsense/IPsec/preSharedKeys  one EAP secret per user
 *   aliases and rules             the pool, the reachable networks, enc0 pool -> networks, WAN UDP 500 and 4500
 * The CA's private key stays here, encrypted. Passwords are stored encrypted and shown once, when a user is added.
 */

require_once __DIR__ . '/ipsec.php';      // VPN_IPSEC_PROPOSALS, shared helpers
require_once __DIR__ . '/openvpn.php';    // vpn_ovpn_new_ca(), vpn_ovpn_refid()
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_IPSEC_RA_COMPONENT_KEY = 'ipsec_ra';
const VPN_IPSEC_RA_USER_RE = '/^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/';

if (!function_exists('vpn_ipsec_ra_server')) {
    function vpn_ipsec_ra_server(int $firewallId): ?array
    {
        $q = db()->prepare("SELECT * FROM vpn_ipsec_ra_servers WHERE firewall_id = ? AND status = 'active'");
        $q->execute([$firewallId]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** Active users, without their passwords. */
    function vpn_ipsec_ra_users(int $serverId): array
    {
        $q = db()->prepare("SELECT id, server_id, username, owner, status, created_by, created_at FROM vpn_ipsec_ra_users
                             WHERE server_id = ? AND status = 'active' ORDER BY username");
        $q->execute([$serverId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** A random password: 24 letters and digits (about 140 bits), easy to type and safe in every client. */
    function vpn_ipsec_ra_password(): string
    {
        $abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
        $out = '';
        for ($i = 0; $i < 24; $i++) { $out .= $abc[random_int(0, strlen($abc) - 1)]; }
        return $out;
    }

    /**
     * Server certificate for IKEv2 clients: the endpoint as subject alternative name (macOS, iOS and Windows check it),
     * serverAuth and IKE-intermediate usage, signed by the server's own CA.
     * @return array{cert:string,key:string}
     */
    function vpn_ipsec_ra_server_cert(string $caCert, string $caKey, string $host, int $days = VPN_OVPN_SERVER_DAYS): array
    {
        $san = policy_valid_ip($host) ? 'IP:' . $host : 'DNS:' . $host;
        $path = tempnam(sys_get_temp_dir(), 'opnmgr-ipsec-');
        chmod($path, 0600);
        file_put_contents($path, "[ req ]\ndistinguished_name = dn\n[ dn ]\n[ ike_server ]\nbasicConstraints = critical, CA:FALSE\n"
            . "keyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, 1.3.6.1.5.5.8.2.2\n"
            . "subjectAltName = {$san}\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid, issuer\n");
        try {
            $opt = ['config' => $path, 'digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
            $key = openssl_pkey_new($opt);
            $csr = openssl_csr_new(['commonName' => $host], $key, $opt);
            $crt = openssl_csr_sign($csr, $caCert, $caKey, $days, $opt + ['x509_extensions' => 'ike_server'], random_int(1, PHP_INT_MAX));
            if ($crt === false) {
                throw new RuntimeException('openssl could not sign the server certificate');
            }
            openssl_x509_export($crt, $certPem);
            openssl_pkey_export($key, $keyPem, null, ['config' => $path]);
            return ['cert' => $certPem, 'key' => $keyPem];
        } finally {
            @unlink($path);
        }
    }

    /** Suggested settings from the newest backup: endpoint, a free pool, LAN networks and the LAN address as DNS. */
    function vpn_ipsec_ra_suggest(array $fw): array
    {
        $out = ['name' => 'RemoteAccess-IPsec', 'endpoint_host' => firewall_wan_address($fw), 'wan_interface' => 'wan', 'pool_cidr' => '10.78.0.0/24',
                'peer_dns' => '', 'access_mode' => 'split', 'local_networks' => [], 'proposal' => 'compatible', 'notes' => []];
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok'] || !($doc = policy_dom_load($base['xml']))) {
            $out['notes'][] = 'No usable configuration backup yet, so nothing was checked against the firewall.';
            return $out;
        }
        $x = new DOMXPath($doc);
        $used = [];
        foreach ($x->query('/*/interfaces/*') as $i) {
            $ip = trim((string)$x->evaluate('string(ipaddr)', $i));
            $bits = trim((string)$x->evaluate('string(subnet)', $i));
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !ctype_digit($bits)) { continue; }
            $net = long2ip(ip2long($ip) & ((~0 << (32 - (int)$bits)) & 0xFFFFFFFF)) . '/' . $bits;
            $used[] = $net;
            $dev = (string)$x->evaluate('string(if)', $i);
            if ($i->nodeName !== 'wan' && $x->query('enable', $i)->length && !preg_match('/^(wg|lo|ovpn|enc|ipsec)/', $dev)) {
                $out['local_networks'][] = $net;
                if ($out['peer_dns'] === '') { $out['peer_dns'] = $ip; }
            }
        }
        foreach ($x->query('//OPNsense/Swanctl/Pools/Pool/addrs | //OPNsense/OpenVPN/Instances/Instance/server | //OPNsense/wireguard/server/servers/server/tunneladdress') as $n) {
            foreach (array_filter(array_map('trim', explode(',', $n->textContent))) as $t) {
                if (!str_contains($t, ':')) { $used[] = $t; }
            }
        }
        for ($i = 78; $i < 250; $i++) {
            $cand = "10.{$i}.0.0/24";
            if (!array_filter($used, fn($n) => (policy_valid_cidr($n) || policy_valid_ip($n)) && vpn_wg_overlaps($cand, $n))) { $out['pool_cidr'] = $cand; break; }
        }
        if (!$x->query('//OPNsense/Swanctl[@version]')->length) {
            $out['notes'][] = 'The IPsec connections section (Swanctl) of this configuration is missing (OPNsense older than 23.1?); the plan will be blocked.';
        }
        return $out;
    }

    /** @return array{ok:bool, errors:string[], values:array} */
    function vpn_ipsec_ra_validate(array $in): array
    {
        $split = fn($s) => array_values(array_filter(array_map('trim', is_array($s) ? $s : (preg_split('/[\s,]+/', (string)$s) ?: []))));
        $e = [];
        $v = [
            'name' => trim((string)($in['name'] ?? '')),
            'endpoint_host' => strtolower(trim((string)($in['endpoint_host'] ?? ''))),
            'wan_interface' => trim((string)($in['wan_interface'] ?? 'wan')) ?: 'wan',
            'pool_cidr' => trim((string)($in['pool_cidr'] ?? '')),
            'peer_dns' => implode(',', $split($in['peer_dns'] ?? '')),
            'access_mode' => ($in['access_mode'] ?? 'split') === 'full' ? 'full' : 'split',
            'local_networks' => $split($in['local_networks'] ?? ''),
            'proposal' => (string)($in['proposal'] ?? 'compatible'),
        ];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        if (!policy_valid_ip($v['endpoint_host']) && !policy_valid_hostname($v['endpoint_host'])) {
            $e[] = 'Server address: the public address or DNS name clients connect to (it goes into the server certificate)';
        } elseif (str_contains($v['endpoint_host'], ':')) {
            $e[] = 'Server address: IPv6 addresses are not supported yet; use an IPv4 address or a DNS name';
        }
        if (!policy_valid_iface_key($v['wan_interface'])) { $e[] = 'WAN interface: an interface key such as wan'; }
        if (!vpn_wg_pool($v['pool_cidr'])) { $e[] = 'Client address pool: a private IPv4 network from /16 to /29, e.g. 10.78.0.0/24'; }
        foreach (array_filter(explode(',', $v['peer_dns'])) as $d) {
            if (!filter_var($d, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $e[] = "Client DNS: '{$d}' is not an IPv4 address"; }
        }
        if (!isset(VPN_IPSEC_PROPOSALS[$v['proposal']])) { $e[] = 'Choose an encryption set'; }
        if ($v['access_mode'] === 'split') {
            if (!$v['local_networks']) { $e[] = 'Split tunnel: list at least one network clients may reach (full tunnel is a separate choice)'; }
            foreach ($v['local_networks'] as $n) {
                if (!policy_valid_cidr($n) && !policy_valid_ip($n)) { $e[] = "Network '{$n}' is not a network-aligned CIDR or address"; }
                elseif (str_contains($n, ':')) { $e[] = "Network '{$n}': IPv6 is not supported for IPsec remote access yet"; }
                elseif (vpn_wg_overlaps($n, '0.0.0.0/1') && vpn_wg_overlaps($n, '128.0.0.0/1')) { $e[] = 'A default route is the full tunnel option, not a network'; }
                elseif (vpn_wg_pool($v['pool_cidr']) && vpn_wg_overlaps($n, $v['pool_cidr'])) { $e[] = "Network '{$n}' overlaps the client address pool"; }
            }
        } else {
            $v['local_networks'] = [];
        }
        return ['ok' => !$e, 'errors' => array_values(array_unique($e)), 'values' => $v];
    }

    /** One fingerprint over the active users and their encrypted passwords: a revision is stale once either changes. */
    function vpn_ipsec_ra_users_fingerprint(int $serverId): array
    {
        $q = db()->prepare("SELECT username, password_enc FROM vpn_ipsec_ra_users WHERE server_id = ? AND status = 'active' ORDER BY username");
        $q->execute([$serverId]);
        $names = [];
        $parts = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $u) {
            $names[] = $u['username'];
            $parts[] = $u['username'] . ':' . hash('sha256', (string)$u['password_enc']);
        }
        return [$names, hash('sha256', implode("\n", $parts))];
    }

    /** Revision content: settings, user names and fingerprints; no secrets (read encrypted at plan time). */
    function vpn_ipsec_ra_content(array $srv): array
    {
        [$users, $fp] = vpn_ipsec_ra_users_fingerprint((int)$srv['id']);
        $c = ['key' => VPN_IPSEC_RA_COMPONENT_KEY, 'type' => 'ipsec_remote_access', 'server_id' => (int)$srv['id'], 'name' => $srv['name'],
              'endpoint_host' => $srv['endpoint_host'], 'wan_interface' => $srv['wan_interface'], 'pool_cidr' => $srv['pool_cidr'],
              'peer_dns' => (string)$srv['peer_dns'], 'access_mode' => $srv['access_mode'],
              'local_networks' => json_decode((string)$srv['local_networks'], true) ?: [],
              'ike_proposal' => $srv['ike_proposal'], 'esp_proposal' => $srv['esp_proposal'],
              'server_cert_sha256' => hash('sha256', (string)$srv['server_cert']), 'users' => $users, 'users_fingerprint' => $fp];
        if ($srv['status'] === 'removed') {
            $c['removed'] = true;
            $c['users'] = [];
        }
        return ['variables' => [], 'components' => [$c]];
    }

    function vpn_ipsec_ra_publish(array $srv, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $tid = (int)$srv['template_id'];
        $content = vpn_ipsec_ra_content($srv);
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok']) {
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
            if (!$draft['ok']) { return $fail([$draft['error']]); }
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) { return $fail($pub['errors']); }
        $dep = policy_deployment_create((int)$draft['id'], [(int)$srv['firewall_id']], 'IPsec remote access: ' . $why);
        if (!$dep['ok']) { return $fail([$dep['error']]); }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /** @return array{ok:bool, errors:string[], server_id:int, deployment_id:int} */
    function vpn_ipsec_ra_create(array $fw, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'server_id' => 0, 'deployment_id' => 0];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['IPsec remote access is available on verified OPNsense firewalls only']);
        }
        if (vpn_ipsec_ra_server((int)$fw['id'])) {
            return $fail(['IPsec remote access is already set up on this firewall']);
        }
        $val = vpn_ipsec_ra_validate($input);
        if (!$val['ok']) { return $fail($val['errors']); }
        $v = $val['values'];
        try {
            $ca = vpn_ovpn_new_ca('OPNManager IPsec CA ' . $fw['hostname']);
            $srvCert = vpn_ipsec_ra_server_cert($ca['cert'], $ca['key'], $v['endpoint_host']);
        } catch (Throwable $e) {
            error_log('vpn_ipsec_ra_create: ' . $e->getMessage());
            return $fail(['The certificates could not be created']);
        }
        $prop = VPN_IPSEC_PROPOSALS[$v['proposal']];
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            $tname = 'VPN IPsec remote access: firewall #' . (int)$fw['id'];
            $tq = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_ipsec_ra' AND name = ?");
            $tq->execute([$tname]);
            $tid = (int)$tq->fetchColumn();
            if (!$tid) {
                db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_ipsec_ra')")
                    ->execute([$tname, 'IPsec remote access on ' . $fw['hostname'] . ". Managed from the firewall's VPN tab; not edited here.", $actor]);
                $tid = (int)db()->lastInsertId();
            }
            db()->prepare('INSERT INTO vpn_ipsec_ra_servers (firewall_id, template_id, name, endpoint_host, wan_interface, pool_cidr, peer_dns, access_mode,
                               local_networks, ike_proposal, esp_proposal, ca_cert, ca_key_enc, server_cert, server_key_enc, created_by)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([(int)$fw['id'], $tid, $v['name'], $v['endpoint_host'], $v['wan_interface'], $v['pool_cidr'], $v['peer_dns'] ?: null,
                           $v['access_mode'], json_encode($v['local_networks']), $prop['ike'], $prop['esp'], $ca['cert'], opnmgr_encrypt($ca['key']),
                           $srvCert['cert'], opnmgr_encrypt($srvCert['key']), $actor]);
            $sid = (int)db()->lastInsertId();
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_ipsec_ra_create: ' . $e->getMessage());
            return $fail(['The server could not be saved']);
        }
        $srv = vpn_ipsec_ra_server((int)$fw['id']);
        $r = vpn_ipsec_ra_publish($srv, 'set up ' . $v['name']);
        audit_log('vpn.ipsec_ra.create', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "IPsec remote access set up on {$fw['hostname']}: {$v['name']} at {$v['endpoint_host']}, pool {$v['pool_cidr']}, "
                       . ($v['access_mode'] === 'full' ? 'full tunnel' : 'split tunnel to ' . implode(', ', $v['local_networks'])) . ", {$v['proposal']} encryption",
            'metadata' => ['server_id' => $sid, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'server_id' => $sid, 'deployment_id' => $r['deployment_id']];
    }

    /** What a person needs to set up the built-in IKEv2 client. No secret except the password passed in. */
    function vpn_ipsec_ra_client_settings(array $srv, string $username): array
    {
        $nets = json_decode((string)$srv['local_networks'], true) ?: [];
        return [
            'Type' => 'IKEv2', 'Server address' => $srv['endpoint_host'], 'Remote ID (server identity)' => $srv['endpoint_host'],
            'Local ID' => 'leave empty (or the user name)', 'Authentication' => 'User name and password (EAP-MSCHAPv2)', 'User name' => $username,
            'Server certificate' => 'Install the CA certificate below as trusted (it signed the firewall\'s certificate)',
            'Encryption (IKE / ESP)' => $srv['ike_proposal'] . ' / ' . $srv['esp_proposal'],
            'Routes' => $srv['access_mode'] === 'full' ? 'All traffic (full tunnel)' : implode(', ', $nets) . ' (split tunnel)',
            'DNS' => (string)$srv['peer_dns'] !== '' ? (string)$srv['peer_dns'] : 'not pushed',
        ];
    }

    /** @return array{ok:bool, errors:string[], user_id:int, password:string, deployment_id:int, settings:array} */
    function vpn_ipsec_ra_add_user(array $srv, string $username, string $owner = ''): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'user_id' => 0, 'password' => '', 'deployment_id' => 0, 'settings' => []];
        $username = trim($username);
        if (!preg_match(VPN_IPSEC_RA_USER_RE, $username)) {
            return $fail(['User name: letters, digits, ".", "_", "@" and "-", starting with a letter or digit, 64 at most']);
        }
        foreach (vpn_ipsec_ra_users((int)$srv['id']) as $u) {
            if (strcasecmp($u['username'], $username) === 0) { return $fail(["A user named '{$username}' already exists"]); }
        }
        $password = vpn_ipsec_ra_password();
        db()->prepare('INSERT INTO vpn_ipsec_ra_users (server_id, username, owner, password_enc, created_by) VALUES (?,?,?,?,?)')
            ->execute([(int)$srv['id'], $username, mb_substr(trim($owner), 0, 128) ?: null, opnmgr_encrypt($password), policy_actor()]);
        $uid = (int)db()->lastInsertId();
        $r = vpn_ipsec_ra_publish($srv, "add user {$username}");
        audit_log('vpn.ipsec_ra.user_add', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "IPsec remote access user added: {$username}" . (trim($owner) !== '' ? ' for ' . trim($owner) : ''),
            'metadata' => ['server_id' => (int)$srv['id'], 'user_id' => $uid, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => true, 'errors' => $r['errors'], 'user_id' => $uid, 'password' => $password, 'deployment_id' => $r['deployment_id'],
                'settings' => vpn_ipsec_ra_client_settings($srv, $username)];
    }

    function vpn_ipsec_ra_remove_user(array $srv, int $userId): array
    {
        $q = db()->prepare("SELECT * FROM vpn_ipsec_ra_users WHERE id = ? AND server_id = ? AND status = 'active'");
        $q->execute([$userId, (int)$srv['id']]);
        $u = $q->fetch(PDO::FETCH_ASSOC);
        if (!$u) {
            return ['ok' => false, 'errors' => ['User not found'], 'deployment_id' => 0];
        }
        db()->prepare("UPDATE vpn_ipsec_ra_users SET status = 'removed', removed_at = NOW(), removed_by = ? WHERE id = ?")->execute([policy_actor(), $userId]);
        $r = vpn_ipsec_ra_publish($srv, "remove user {$u['username']}");
        audit_log('vpn.ipsec_ra.user_remove', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "IPsec remote access user removed: {$u['username']}",
            'metadata' => ['server_id' => (int)$srv['id'], 'user_id' => $userId, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ipsec_ra_remove(array $srv): array
    {
        db()->prepare("UPDATE vpn_ipsec_ra_servers SET status = 'removed' WHERE id = ?")->execute([(int)$srv['id']]);
        db()->prepare("UPDATE vpn_ipsec_ra_users SET status = 'removed', removed_at = COALESCE(removed_at, NOW()), removed_by = COALESCE(removed_by, ?)
                        WHERE server_id = ? AND status = 'active'")->execute([policy_actor(), (int)$srv['id']]);
        $srv['status'] = 'removed';
        $r = vpn_ipsec_ra_publish($srv, 'remove ' . $srv['name']);
        audit_log('vpn.ipsec_ra.remove', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "IPsec remote access removed: {$srv['name']}", 'metadata' => ['server_id' => (int)$srv['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ipsec_ra_last_deployment(array $srv): ?array
    {
        $q = db()->prepare('SELECT d.id, d.status, t.status AS target_status, t.blockers
                              FROM policy_deployments d LEFT JOIN policy_deployment_targets t ON t.deployment_id = d.id
                             WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $q->execute([(int)$srv['template_id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
