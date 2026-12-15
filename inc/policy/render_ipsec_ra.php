<?php
/**
 * Policy rendering for IPsec remote access (VPN Manager): one ipsec_remote_access component on its firewall.
 *
 *   <ca>, <cert>                                  the server's CA (no private key) and the server certificate and key
 *   OPNsense/Swanctl/Pools/Pool                   the virtual address pool, with the DNS servers pushed to clients
 *   OPNsense/Swanctl/Connections/Connection       IKEv2 responder: any remote address, MOBIKE, UDP encapsulation, the pool
 *   OPNsense/Swanctl/locals/local                 pubkey: the server certificate, identity = the server address
 *   OPNsense/Swanctl/remotes/remote               eap-mschapv2, EAP identity %any (asked from the client)
 *   OPNsense/Swanctl/children/child               tunnel mode, local traffic selectors = the networks (or 0.0.0.0/0)
 *   OPNsense/IPsec/preSharedKeys/preSharedKey     keyType EAP, one per user (ident = user name)
 * plus aliases of the pool and the networks, a rule on the IPsec interface (enc0) from the pool, and WAN rules for IKE
 * (UDP 500) and NAT-T (UDP 4500), written by the generic planners. OPNsense's automatic IPsec WAN rules cover only legacy
 * tunnels, so the WAN rules are explicit, and UDP encapsulation is forced so ESP (protocol 50) needs no rule.
 *
 * IPsec starts by itself once an enabled Swanctl connection exists (Swanctl::isEnabled()); OPNsense/IPsec/general/enabled
 * is a link to the legacy ipsec/enable and is not written. Field names and values follow OPNsense's Swanctl 1.0.0 and
 * IPsec 1.0.x models, checked against the model definitions, not against a running firewall.
 */

if (!function_exists('policy_ipsec_ra_uuids')) {
    function policy_ipsec_ra_alias(int $serverId, string $what): string
    {
        return 'OPNMGR_IPSEC_RA_' . $serverId . '_' . $what;
    }

    /** UUIDs of everything one server's component creates, for re-planning and removal. */
    function policy_ipsec_ra_uuids(int $tpl, string $key, array $usernames): array
    {
        $u = ['users' => []];
        foreach (['conn' => '', 'local' => '__local', 'remote' => '__remote', 'child' => '__child', 'pool' => '__pool', 'ca' => '__ca', 'cert' => '__cert'] as $k => $sfx) {
            $u[$k] = policy_uuid($tpl, $key . $sfx);
        }
        foreach ($usernames as $n) { $u['users'][$n] = policy_uuid($tpl, $key . '__user:' . $n); }
        return $u;
    }

    function policy_ipsec_ra_objects(array $c, array $s, array $ctx, callable $checkIface, array &$errors, string $where): array
    {
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        if (!function_exists('vpn_ovpn_refid')) {
            require_once __DIR__ . '/../vpn/openvpn.php';
        }
        $sid = (int)($s['server_id'] ?? 0);
        $q = db()->prepare('SELECT * FROM vpn_ipsec_ra_servers WHERE id = ?');
        $q->execute([$sid]);
        $srv = $q->fetch(PDO::FETCH_ASSOC);
        $tpl = (int)($ctx['template_id'] ?? -1);
        if (!$srv || (int)$srv['template_id'] !== $tpl || (int)$srv['firewall_id'] !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this IPsec remote access server does not belong to this template and firewall";
            return [];
        }
        $all = db()->prepare('SELECT DISTINCT username FROM vpn_ipsec_ra_users WHERE server_id = ?');
        $all->execute([$sid]);
        $known = array_map('strval', $all->fetchAll(PDO::FETCH_COLUMN));
        $key = (string)$c['key'];
        if (!empty($s['removed'])) {
            if ($srv['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the server is still active"; return []; }
            return [['kind' => 'ipsec_ra_remove', 'key' => $key . '__remove', 'origin' => $key, 'uuids' => policy_ipsec_ra_uuids($tpl, $key, $known)]];
        }
        if ($srv['status'] !== 'active') {
            $errors[] = "{$where}: the server was removed; this revision is out of date";
            return [];
        }
        if (hash('sha256', (string)$srv['server_cert']) !== (string)($s['server_cert_sha256'] ?? '')) {
            $errors[] = "{$where}: the server certificate changed after this revision was made; create a new revision from the VPN tab";
            return [];
        }
        $uq = db()->prepare("SELECT username, password_enc FROM vpn_ipsec_ra_users WHERE server_id = ? AND status = 'active' ORDER BY username");
        $uq->execute([$sid]);
        $rows = $uq->fetchAll(PDO::FETCH_ASSOC);
        $fp = hash('sha256', implode("\n", array_map(fn($u) => $u['username'] . ':' . hash('sha256', (string)$u['password_enc']), $rows)));
        $names = array_values(array_map('strval', (array)($s['users'] ?? [])));
        if ($fp !== (string)($s['users_fingerprint'] ?? '') || $names !== array_column($rows, 'username')) {
            $errors[] = "{$where}: the users changed after this revision was made; plan the newest revision from the VPN tab";
            return [];
        }
        $srvKey = opnmgr_decrypt($srv['server_key_enc']);
        if (!$srvKey || !openssl_x509_check_private_key((string)$srv['server_cert'], $srvKey)) {
            $errors[] = "{$where}: the server key cannot be read, or does not match its certificate";
            return [];
        }
        $users = [];
        foreach ($rows as $u) {
            $pw = opnmgr_decrypt($u['password_enc']);
            if (!preg_match('/^[A-Za-z0-9._@-]{1,64}$/', $u['username']) || !$pw || strlen($pw) < 16) {
                $errors[] = "{$where}: the password of user '{$u['username']}' cannot be read";
                continue;
            }
            $users[$u['username']] = $pw;
        }
        $name = (string)$s['name'];
        if (!vpn_wg_valid_name($name)) { $errors[] = "{$where}: name '{$name}' may use letters, digits, '.', '_', '-' and spaces"; }
        $host = (string)$s['endpoint_host'];
        if (!policy_valid_ip($host) && !policy_valid_hostname($host)) { $errors[] = "{$where}: server address '{$host}' is not an address or host name"; }
        $pool = (string)$s['pool_cidr'];
        if (!vpn_wg_pool($pool)) { $errors[] = "{$where}: pool '{$pool}' must be a private IPv4 network from /16 to /29"; }
        $dns = array_values(array_filter(array_map('trim', explode(',', (string)$s['peer_dns']))));
        foreach ($dns as $d) { if (!filter_var($d, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $errors[] = "{$where}: client DNS '{$d}' is not an IPv4 address"; } }
        $mode = (string)$s['access_mode'];
        $nets = array_values(array_map('strval', (array)$s['local_networks']));
        if ($mode === 'split') {
            if (!$nets) { $errors[] = "{$where}: a split tunnel needs at least one network"; }
            foreach ($nets as $n) { if (!policy_valid_cidr($n) && !policy_valid_ip($n)) { $errors[] = "{$where}: '{$n}' is not a network"; } }
        } elseif ($mode !== 'full') {
            $errors[] = "{$where}: access mode must be full or split";
        }
        foreach (['ike_proposal', 'esp_proposal'] as $pf) {
            if (!preg_match('/^[a-z0-9]+(-[a-z0-9]+){0,3}$/', (string)$s[$pf])) { $errors[] = "{$where}: {$pf} is invalid"; }
        }
        $wan = (string)$s['wan_interface'];
        $checkIface($wan, $where);
        if ($errors) {
            return [];
        }
        $label = 'IPsec remote access ' . $name;
        $poolAlias = policy_ipsec_ra_alias($sid, 'POOL');
        $objects = [[
            'kind' => 'ipsec_ra', 'key' => $key, 'origin' => $key, 'server_id' => $sid, 'name' => $name, 'host' => $host, 'pool' => $pool,
            'dns' => implode(',', $dns), 'mode' => $mode, 'local_ts' => $mode === 'full' ? ['0.0.0.0/0'] : $nets,
            'ike' => (string)$s['ike_proposal'], 'esp' => (string)$s['esp_proposal'], 'ca_cert' => (string)$srv['ca_cert'],
            'server_cert' => (string)$srv['server_cert'], 'server_key' => $srvKey, 'users' => $users, 'known_users' => $known,
        ], ['kind' => 'alias', 'key' => $key . '__pool_alias', 'origin' => $key, 'name' => $poolAlias, 'alias_type' => 'network',
            'content' => [$pool], 'description' => $label . ': client address pool']];
        $dest = 'any';
        if ($mode === 'split') {
            $dest = policy_ipsec_ra_alias($sid, 'NETS');
            $objects[] = ['kind' => 'alias', 'key' => $key . '__nets', 'origin' => $key, 'name' => $dest, 'alias_type' => 'network',
                          'content' => $nets, 'description' => $label . ': networks clients may reach'];
        }
        $objects[] = ['kind' => 'rule', 'key' => $key . '__tunnel', 'origin' => $key, 'action' => 'pass', 'interfaces' => ['enc0'], 'direction' => 'in',
                      'ipprotocol' => 'inet', 'protocol' => 'any', 'source' => $poolAlias, 'source_port' => '', 'destination' => $dest,
                      'destination_port' => '', 'log' => false, 'floating' => false, 'position' => 'top',
                      'description' => $label . ($mode === 'full' ? ': clients reach everything' : ': clients reach allowed networks')];
        foreach (['500' => 'IKE', '4500' => 'NAT-T'] as $port => $what) {
            $objects[] = ['kind' => 'rule', 'key' => $key . '__wan' . $port, 'origin' => $key, 'action' => 'pass', 'interfaces' => [$wan], 'direction' => 'in',
                          'ipprotocol' => 'inet', 'protocol' => 'udp', 'source' => 'any', 'source_port' => '', 'destination' => 'self',
                          'destination_port' => $port, 'log' => false, 'floating' => false, 'position' => 'top',
                          'description' => $label . ": clients connect ({$what})"];
        }
        return $objects;
    }

    function policy_plan_ipsec_ra(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan): void
    {
        $servers = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ipsec_ra'));
        $removes = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ipsec_ra_remove'));
        if (!$servers && !$removes) {
            return;
        }
        $sw = policy_dom_path($root, 'OPNsense/Swanctl');
        $ips = policy_dom_path($root, 'OPNsense/IPsec');
        $boxes = [];
        foreach (['Connections' => 'Connection', 'locals' => 'local', 'remotes' => 'remote', 'children' => 'child', 'Pools' => 'Pool'] as $b => $t) {
            if ($sw && ($box = policy_dom_child($sw, $b))) { $boxes[] = [$box, $t, 'ipsec_ra_' . strtolower($t)]; }
        }
        if ($ips && ($box = policy_dom_child($ips, 'preSharedKeys'))) { $boxes[] = [$box, 'preSharedKey', 'ipsec_ra_user']; }
        $boxes[] = [$root, 'ca', 'ipsec_ra_ca'];
        $boxes[] = [$root, 'cert', 'ipsec_ra_cert'];

        foreach ($removes as $o) {
            $want = array_merge(array_values(array_diff_key($o['uuids'], ['users' => 1])), array_values($o['uuids']['users']));
            foreach ($boxes as [$box, $tag, $kind]) {
                foreach (policy_dom_children($box, $tag) as $n) {
                    if (in_array($n->getAttribute('uuid'), $want, true)) {
                        $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => 'removed:' . $n->getAttribute('uuid'),
                                              'identity' => (string)(policy_dom_text($n, 'description') ?? policy_dom_text($n, 'descr') ?? policy_dom_text($n, 'name') ?? ''),
                                              'fields' => [], 'object' => []];
                        policy_dom_remove($n);
                    }
                }
            }
        }
        if (!$servers) {
            return;
        }
        if (!$sw || !$sw->getAttribute('version') || !$ips || !$ips->getAttribute('version')) {
            $plan['blockers'][] = 'This configuration has no IPsec connections section (Swanctl), which OPNsense 23.1 and later have. Update the firewall, '
                . 'or open VPN > IPsec > Connections once and save, take a new backup, and plan again.';
            return;
        }
        $legacyClient = policy_dom_path($root, 'ipsec/client');
        if ($legacyClient && policy_dom_child($legacyClient, 'enable') !== null) {
            $plan['blockers'][] = 'Legacy IPsec mobile clients are enabled on this firewall (VPN > IPsec > Mobile Clients); turn them off or migrate them first.';
        }
        $ifNets = [];
        foreach (policy_dom_children(policy_dom_child($root, 'interfaces') ?? $root) as $i) {
            $ip = (string)policy_dom_text($i, 'ipaddr');
            $bits = (string)policy_dom_text($i, 'subnet');
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) { $ifNets[$i->nodeName] = $ip . '/' . $bits; }
        }
        $isNet = fn(string $n) => policy_valid_cidr($n) || policy_valid_ip($n);

        foreach ($servers as $o) {
            $key = $o['key'];
            $u = policy_ipsec_ra_uuids($tpl, $key, array_values(array_unique(array_merge($o['known_users'], array_keys($o['users'])))));
            $mine = array_merge(array_values(array_diff_key($u, ['users' => 1])), array_values($u['users']));
            $poolName = 'opnmgr-ra-' . (int)$o['server_id'];

            // Collisions: another responder with a pool, overlapping pools or networks, a pool name, a user name.
            foreach (policy_dom_children(policy_dom_ensure($sw, 'Connections'), 'Connection') as $n) {
                if (in_array($n->getAttribute('uuid'), $mine, true) || policy_dom_text($n, 'enabled') !== '1') { continue; }
                if (trim((string)policy_dom_text($n, 'pools')) !== '' && trim((string)policy_dom_text($n, 'remote_addrs')) === '') {
                    $plan['blockers'][] = "IPsec connection '" . policy_dom_text($n, 'description') . "' already accepts remote-access clients on this firewall; "
                        . 'two would compete for the same clients. Remove or disable it first.';
                }
            }
            foreach (policy_dom_children(policy_dom_ensure($sw, 'Pools'), 'Pool') as $n) {
                if (in_array($n->getAttribute('uuid'), $mine, true)) { continue; }
                if ((string)policy_dom_text($n, 'name') === $poolName) {
                    $plan['blockers'][] = "An IPsec pool named {$poolName} already exists on this firewall";
                }
                foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'addrs')))) as $a) {
                    if ($isNet($a) && !str_contains($a, ':') && vpn_wg_overlaps($a, $o['pool'])) {
                        $plan['blockers'][] = "The client pool {$o['pool']} overlaps IPsec pool '" . policy_dom_text($n, 'name') . "' ({$a})";
                    }
                }
            }
            foreach ($ifNets as $ifName => $net) {
                if (vpn_wg_overlaps($o['pool'], $net)) {
                    $plan['blockers'][] = "The client pool {$o['pool']} overlaps this firewall's {$ifName} network ({$net})";
                }
            }
            foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/OpenVPN/Instances') ?? $root, 'Instance') as $n) {
                $net = trim((string)policy_dom_text($n, 'server'));
                if (policy_dom_text($n, 'enabled') === '1' && $isNet($net) && vpn_wg_overlaps($net, $o['pool'])) {
                    $plan['blockers'][] = "The client pool {$o['pool']} overlaps OpenVPN instance '" . policy_dom_text($n, 'description') . "' ({$net})";
                }
            }
            $pskBox = policy_dom_ensure($ips, 'preSharedKeys');
            foreach (policy_dom_children($pskBox, 'preSharedKey') as $n) {
                if (in_array($n->getAttribute('uuid'), $mine, true)) { continue; }
                $ident = (string)policy_dom_text($n, 'ident');
                foreach (array_keys($o['users']) as $un) {
                    if (strcasecmp($ident, (string)$un) === 0 && (string)policy_dom_text($n, 'remote_ident') === '') {
                        $plan['blockers'][] = "A key or EAP secret for '{$un}' already exists on this firewall; choose another user name";
                    }
                }
            }
            if ($o['mode'] === 'full') {
                $plan['warnings'][] = "Full tunnel: clients reach the internet only if outbound NAT translates {$o['pool']}. OPNsense's automatic outbound NAT "
                    . 'does not include IPsec pools; add a rule for it (Firewall > NAT > Outbound, hybrid mode).';
            }

            // Certificates (root level, like the certificate manager writes them).
            $caRef = vpn_ovpn_refid($u['ca']);
            $certRef = vpn_ovpn_refid($u['cert']);
            policy_ovpn_upsert_root($doc, $root, 'ca', $u['ca'], [
                'refid' => $caRef, 'descr' => 'OPNManager IPsec CA (' . $o['name'] . ')', 'crt' => base64_encode($o['ca_cert']), 'prv' => '', 'serial' => '0',
            ], 'ipsec_ra_ca', $key . '__ca', 'IPsec CA (' . $o['name'] . ')', $plan);
            policy_ovpn_upsert_root($doc, $root, 'cert', $u['cert'], [
                'refid' => $certRef, 'descr' => 'OPNManager IPsec server (' . $o['name'] . ')', 'caref' => $caRef,
                'crt' => base64_encode($o['server_cert']), 'csr' => '', 'prv' => base64_encode($o['server_key']),
            ], 'ipsec_ra_cert', $key . '__cert', 'IPsec server certificate (' . $o['name'] . ')', $plan);

            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'Pools'), 'Pool', $u['pool'],
                ['enabled' => '1', 'name' => $poolName, 'addrs' => $o['pool'], 'dns' => $o['dns']],
                'ipsec_ra_pool', $key . '__pool', $poolName, ['addresses' => $o['pool'], 'dns' => $o['dns']], $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'Connections'), 'Connection', $u['conn'], [
                'enabled' => '1', 'proposals' => $o['ike'], 'unique' => 'no', 'aggressive' => '0', 'version' => '2', 'mobike' => '1',
                'local_addrs' => '', 'local_port' => '', 'remote_addrs' => '', 'remote_port' => '', 'encap' => '1',
                'reauth_time' => '', 'rekey_time' => '', 'over_time' => '', 'dpd_delay' => '30', 'dpd_timeout' => '', 'pools' => $u['pool'],
                'send_certreq' => '0', 'send_cert' => 'always', 'keyingtries' => '', 'description' => $o['name'], 'local_ts' => '', 'remote_ts' => '',
            ], 'ipsec_ra_connection', $key, $o['name'], ['name' => $o['name'], 'server' => $o['host'], 'pool' => $o['pool'], 'ike' => $o['ike']], $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'locals'), 'local', $u['local'], [
                'enabled' => '1', 'connection' => $u['conn'], 'round' => '0', 'auth' => 'pubkey', 'id' => $o['host'], 'eap_id' => '',
                'certs' => $certRef, 'pubkeys' => '', 'description' => $o['name'] . ' (server)',
            ], 'ipsec_ra_local', $key . '__local', $o['name'] . ' server identity', ['identity' => $o['host'], 'auth' => 'certificate'], $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'remotes'), 'remote', $u['remote'], [
                'enabled' => '1', 'connection' => $u['conn'], 'round' => '0', 'auth' => 'eap-mschapv2', 'id' => '', 'eap_id' => '%any',
                'groups' => '', 'certs' => '', 'cacerts' => '', 'pubkeys' => '', 'description' => $o['name'] . ' (clients)',
            ], 'ipsec_ra_remote', $key . '__remote', $o['name'] . ' client sign-in', ['auth' => 'user name and password (EAP-MSCHAPv2)'], $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'children'), 'child', $u['child'], [
                'enabled' => '1', 'connection' => $u['conn'], 'reqid' => '', 'esp_proposals' => $o['esp'], 'sha256_96' => '0',
                'start_action' => 'none', 'close_action' => 'none', 'dpd_action' => 'clear', 'mode' => 'tunnel', 'policies' => '1',
                'local_ts' => implode(',', $o['local_ts']), 'remote_ts' => '', 'rekey_time' => '3600', 'replay_window' => '', 'description' => $o['name'],
            ], 'ipsec_ra_child', $key . '__child', $o['name'] . ' networks', ['local' => implode(', ', $o['local_ts']), 'remote' => 'client address'], $plan);

            // Users: one EAP secret each; secrets this server made for users who are gone are deleted, others never touched.
            $wanted = [];
            foreach ($o['users'] as $un => $pw) {
                $uu = $u['users'][$un];
                $wanted[$uu] = true;
                policy_ovpn_upsert_item($doc, $pskBox, 'preSharedKey', $uu, [
                    'ident' => (string)$un, 'remote_ident' => '', 'keyType' => 'EAP', 'Key' => $pw, 'description' => 'OPNManager: ' . $o['name'] . ' user ' . $un,
                ], 'ipsec_ra_user', $key . '__user:' . $un, 'user ' . $un, ['user' => (string)$un], $plan);
            }
            $own = array_flip(array_values($u['users']));
            foreach (policy_dom_children($pskBox, 'preSharedKey') as $n) {
                $nu = $n->getAttribute('uuid');
                if (isset($own[$nu]) && !isset($wanted[$nu])) {
                    $plan['changes'][] = ['op' => 'delete', 'kind' => 'ipsec_ra_user', 'key' => 'removed-user:' . $nu,
                                          'identity' => (string)policy_dom_text($n, 'ident'), 'fields' => [], 'object' => []];
                    policy_dom_remove($n);
                }
            }
        }
    }
}
