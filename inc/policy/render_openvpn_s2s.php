<?php
/**
 * Policy rendering for OpenVPN site-to-site links (VPN Manager).
 *
 * One side of an openvpn_site_to_site link on the firewall being planned. Side A (the server) gets:
 *   <ca>                                     the link's CA certificate (never its key)
 *   <cert>                                   the server certificate and key
 *   OPNsense/OpenVPN/StaticKeys/StaticKey    the tls-crypt key
 *   OPNsense/OpenVPN/Instances/Instance      role server, dev tun, topology p2p, the /30 transfer network, routes to
 *                                            side B's networks
 *   OPNsense/OpenVPN/Overwrites/Overwrite    for the client certificate's name: side B's networks as remote networks
 *                                            (OPNsense writes them as iroute, so the server knows which client owns them)
 * Side B (the client) gets the CA certificate, the client certificate and key, the same tls-crypt key and a client
 * instance (remote = side A's endpoint and port, routes to side A's networks). Both sides get aliases of both sites'
 * networks and a pass rule on the OpenVPN interface group; side A also a WAN rule for its UDP port. The generic alias
 * and rule planners write those.
 *
 * Deterministic UUIDs from (template, key) find the same nodes on every plan; removal deletes exactly these. Field names
 * and values follow OPNsense's OpenVPN 1.0.1 and trust models (as render_openvpn.php); they were checked against the
 * model definitions and OPNsense's instance generator, not against a running firewall.
 */

if (!function_exists('policy_ovpns2s_uuids')) {
    function policy_ovpns2s_uuids(int $tpl, string $key): array
    {
        $u = [];
        foreach (['ca' => '__ca', 'tls' => '__tls', 'server_cert' => '__cert_server', 'client_cert' => '__cert_client',
                  'server' => '__server', 'client' => '__client', 'cso' => '__cso'] as $k => $sfx) {
            $u[$k] = policy_uuid($tpl, $key . $sfx);
        }
        return $u;
    }

    function policy_ovpns2s_alias(int $linkId, string $side): string
    {
        return 'OPNMGR_OVPN_S2S_' . $linkId . '_' . $side;
    }

    function policy_ovpns2s_objects(array $c, array $ctx, callable $checkIface, array &$errors, string $where): array
    {
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        if (!function_exists('vpn_ovpn_static_key')) {
            require_once __DIR__ . '/../vpn/openvpn.php';
        }
        $q = db()->prepare('SELECT * FROM vpn_ovpn_links WHERE id = ?');
        $q->execute([(int)($c['link_id'] ?? 0)]);
        $l = $q->fetch(PDO::FETCH_ASSOC);
        $fid = (int)($ctx['firewall_id'] ?? -1);
        $tpl = (int)($ctx['template_id'] ?? -1);
        $sides = array_filter([(int)($l['a_firewall_id'] ?? 0), (int)($l['b_firewall_id'] ?? 0)]);
        if (!$l || (int)$l['template_id'] !== $tpl || !in_array($fid, $sides, true)) {
            $errors[] = "{$where}: this OpenVPN link does not belong to this template and firewall";
            return [];
        }
        $key = (string)$c['key'];
        if (!empty($c['removed'])) {
            if ($l['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the link is still active"; return []; }
            return [['kind' => 'ovpns2s_remove', 'key' => $key . '__remove', 'origin' => $key, 'uuids' => policy_ovpns2s_uuids($tpl, $key)]];
        }
        if ($l['status'] !== 'active') {
            $errors[] = "{$where}: the link was removed; this revision is out of date";
            return [];
        }
        foreach (['ca_cert', 'server_cert', 'client_cert'] as $f) {
            if (hash('sha256', (string)$l[$f]) !== (string)($c["{$f}_sha256"] ?? '')) {
                $errors[] = "{$where}: the link's certificates changed after this revision was made; create a new revision from the VPN tab";
                return [];
            }
        }
        $role = $fid === (int)$l['a_firewall_id'] ? 'server' : 'client';
        $tls = opnmgr_decrypt((string)$l['tls_key_enc']);
        $certPem = $role === 'server' ? (string)$l['server_cert'] : (string)$l['client_cert'];
        $keyPem = opnmgr_decrypt((string)($role === 'server' ? $l['server_key_enc'] : ($l['client_key_enc'] ?? '')));
        if (!$keyPem || !$tls || !vpn_ovpn_valid_static_key($tls) || !openssl_x509_check_private_key($certPem, $keyPem)) {
            $errors[] = "{$where}: the link's {$role} key or tls-crypt key cannot be read, or does not match its certificate";
            return [];
        }
        $me = $role === 'server' ? 'a' : 'b';
        $them = $me === 'a' ? 'b' : 'a';
        $mine = array_values(array_map('strval', (array)$c["{$me}_networks"]));
        $theirs = array_values(array_map('strval', (array)$c["{$them}_networks"]));
        foreach (array_merge($mine, $theirs) as $n) {
            if ((!policy_valid_cidr($n) && !policy_valid_ip($n)) || str_contains($n, ':')) { $errors[] = "{$where}: '{$n}' is not an IPv4 network"; }
        }
        $name = (string)$c['name'];
        if (!vpn_wg_valid_name($name)) { $errors[] = "{$where}: name '{$name}' may use letters, digits, '.', '_', '-' and spaces"; }
        $port = (string)$c['listen_port'];
        if (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535) { $errors[] = "{$where}: port '{$port}' is invalid"; }
        $tunnel = (string)$c['tunnel_cidr'];
        if (!preg_match('#^\d{1,3}(\.\d{1,3}){3}/30$#', $tunnel) || !policy_valid_cidr($tunnel)) { $errors[] = "{$where}: transfer network '{$tunnel}' must be an IPv4 /30"; }
        $endpoint = (string)$c['a_endpoint'];
        if (!policy_valid_ip($endpoint) && !policy_valid_hostname($endpoint)) { $errors[] = "{$where}: endpoint '{$endpoint}' is invalid"; }
        $cn = (string)$c['client_cn'];
        if (!preg_match('/^[A-Za-z0-9._-]{1,80}$/', $cn) || $cn !== vpn_ovpn_cert_cn((string)$l['client_cert'])) { $errors[] = "{$where}: the client certificate name is invalid"; }
        if ($role === 'server') { $checkIface((string)$c['a_wan_interface'], $where); }
        if ($errors) {
            return [];
        }
        $label = 'OpenVPN link ' . $name;
        $local = policy_ovpns2s_alias((int)$l['id'], 'LOCAL');
        $remote = policy_ovpns2s_alias((int)$l['id'], 'REMOTE');
        $objects = [
            ['kind' => 'ovpns2s_instance', 'key' => $key, 'origin' => $key, 'role' => $role, 'name' => $name, 'port' => $port, 'tunnel_cidr' => $tunnel,
             'remote' => (str_contains($endpoint, ':') ? '[' . $endpoint . ']' : $endpoint) . ':' . $port, 'endpoint' => $endpoint,
             'local_nets' => $mine, 'remote_nets' => $theirs, 'client_cn' => $cn, 'ca_cert' => (string)$l['ca_cert'], 'cert' => $certPem,
             'cert_key' => $keyPem, 'tls_key' => $tls, 'ca_name' => 'OPNManager OpenVPN link CA (' . $name . ')'],
            ['kind' => 'alias', 'key' => $key . '__lnets', 'origin' => $key, 'name' => $local, 'alias_type' => 'network',
             'content' => $mine, 'description' => $label . ': networks at this site'],
            ['kind' => 'alias', 'key' => $key . '__rnets', 'origin' => $key, 'name' => $remote, 'alias_type' => 'network',
             'content' => $theirs, 'description' => $label . ': networks at the other site'],
            ['kind' => 'rule', 'key' => $key . '__in', 'origin' => $key, 'action' => 'pass', 'interfaces' => ['openvpn'], 'direction' => 'in',
             'ipprotocol' => 'inet', 'protocol' => 'any', 'source' => $remote, 'source_port' => '', 'destination' => $local,
             'destination_port' => '', 'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': other site to this site'],
        ];
        if ($role === 'server') {
            $objects[] = ['kind' => 'rule', 'key' => $key . '__wan', 'origin' => $key, 'action' => 'pass', 'interfaces' => [(string)$c['a_wan_interface']],
                          'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'udp', 'source' => 'any', 'source_port' => '', 'destination' => 'self',
                          'destination_port' => $port, 'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': the other site connects'];
        }
        return $objects;
    }

    function policy_plan_ovpn_s2s(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan): void
    {
        $insts = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ovpns2s_instance'));
        $removes = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ovpns2s_remove'));
        if (!$insts && !$removes) {
            return;
        }
        $ov = policy_dom_path($root, 'OPNsense/OpenVPN');
        foreach ($removes as $o) {
            $u = $o['uuids'];
            $targets = [[$root, 'ca', [$u['ca']], 'ovpn_ca'], [$root, 'cert', [$u['server_cert'], $u['client_cert']], 'ovpn_cert']];
            if ($ov) {
                foreach ([['StaticKeys', 'StaticKey', [$u['tls']], 'ovpn_tls'], ['Instances', 'Instance', [$u['server'], $u['client']], 'ovpn_instance'],
                          ['Overwrites', 'Overwrite', [$u['cso']], 'ovpn_override']] as [$boxName, $tag, $uuids, $kind]) {
                    if ($box = policy_dom_child($ov, $boxName)) { $targets[] = [$box, $tag, $uuids, $kind]; }
                }
            }
            foreach ($targets as [$box, $tag, $uuids, $kind]) {
                foreach (policy_dom_children($box, $tag) as $n) {
                    if (in_array($n->getAttribute('uuid'), $uuids, true)) {
                        $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => 'removed:' . $n->getAttribute('uuid'),
                                              'identity' => (string)(policy_dom_text($n, 'descr') ?? policy_dom_text($n, 'description') ?? ''), 'fields' => [], 'object' => []];
                        policy_dom_remove($n);
                    }
                }
            }
        }
        if (!$insts) {
            return;
        }
        if (!$ov || !$ov->getAttribute('version')) {
            $plan['blockers'][] = 'This configuration has no OpenVPN (instances) section, which OPNsense 23.7 and later have. Update the firewall, '
                . 'or open VPN > OpenVPN > Instances once and save, take a new backup, and plan again.';
            return;
        }
        $x = new DOMXPath($doc);
        $ifNets = [];
        foreach (policy_dom_children(policy_dom_child($root, 'interfaces') ?? $root) as $i) {
            $ip = (string)policy_dom_text($i, 'ipaddr');
            $bits = (string)policy_dom_text($i, 'subnet');
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) { $ifNets[$i->nodeName] = $ip . '/' . $bits; }
        }
        $legacy = [];
        foreach ($x->query('/*/openvpn/openvpn-server | /*/openvpn/openvpn-client') as $n) {
            $legacy[] = ['vpnid' => (int)policy_dom_text($n, 'vpnid'), 'port' => (string)policy_dom_text($n, 'local_port'), 'server' => $n->nodeName === 'openvpn-server',
                         'proto' => strtolower((string)policy_dom_text($n, 'protocol')), 'net' => (string)policy_dom_text($n, 'tunnel_network'),
                         'remote' => (string)policy_dom_text($n, 'remote_network'), 'host' => (string)policy_dom_text($n, 'server_addr'),
                         'name' => (string)policy_dom_text($n, 'description'), 'enabled' => policy_dom_text($n, 'disable') === null];
        }
        $family = fn(string $p) => str_starts_with(strtolower($p), 'tcp') ? 'tcp' : 'udp';
        $overlapsAny = fn(string $list, string $net) => (bool)array_filter(array_map('trim', explode(',', $list)),
            fn($t) => $t !== '' && !str_contains($t, ':') && (policy_valid_cidr($t) || policy_valid_ip($t)) && vpn_wg_overlaps($t, $net));

        foreach ($insts as $o) {
            $key = $o['key'];
            $u = policy_ovpns2s_uuids($tpl, $key);
            $server = $o['role'] === 'server';
            $instUuid = $server ? $u['server'] : $u['client'];
            $certUuid = $server ? $u['server_cert'] : $u['client_cert'];
            $caRef = vpn_ovpn_refid($u['ca']);
            $certRef = vpn_ovpn_refid($certUuid);

            // Collisions with what already exists on this firewall.
            $instBox = policy_dom_ensure($ov, 'Instances');
            $usedIds = array_column($legacy, 'vpnid');
            $mine = null;
            foreach (policy_dom_children($instBox, 'Instance') as $n) {
                if ($n->getAttribute('uuid') === $instUuid) { $mine = $n; continue; }
                $usedIds[] = (int)policy_dom_text($n, 'vpnid');
                if (policy_dom_text($n, 'enabled') !== '1') { continue; }
                $other = (string)policy_dom_text($n, 'description') ?: 'unnamed';
                if ($server && policy_dom_text($n, 'role') === 'server' && (string)policy_dom_text($n, 'port') === $o['port']
                    && $family((string)policy_dom_text($n, 'proto')) === 'udp') {
                    $plan['blockers'][] = "OpenVPN instance '{$other}' already listens on udp/{$o['port']}; choose another port";
                }
                $net = (string)policy_dom_text($n, 'server');
                if ($net !== '' && $overlapsAny($net, $o['tunnel_cidr'])) {
                    $plan['blockers'][] = "The transfer network {$o['tunnel_cidr']} overlaps OpenVPN instance '{$other}' ({$net})";
                }
                foreach ($o['remote_nets'] as $rn) {
                    if ($overlapsAny((string)policy_dom_text($n, 'route'), $rn)) {
                        $plan['blockers'][] = "{$o['name']}: {$rn} is already routed through OpenVPN instance '{$other}'";
                    }
                }
                if (!$server && policy_dom_text($n, 'role') === 'client' && in_array($o['remote'], array_map('trim', explode(',', (string)policy_dom_text($n, 'remote'))), true)) {
                    $plan['blockers'][] = "OpenVPN instance '{$other}' already connects to {$o['remote']}";
                }
            }
            foreach ($legacy as $lg) {
                if (!$lg['enabled']) { continue; }
                if ($server && $lg['server'] && $lg['port'] === $o['port'] && $family($lg['proto']) === 'udp') {
                    $plan['blockers'][] = "The OpenVPN server '{$lg['name']}' already listens on udp/{$o['port']}; choose another port";
                }
                if ($lg['net'] !== '' && $overlapsAny($lg['net'], $o['tunnel_cidr'])) {
                    $plan['blockers'][] = "The transfer network {$o['tunnel_cidr']} overlaps the OpenVPN " . ($lg['server'] ? 'server' : 'client') . " '{$lg['name']}' ({$lg['net']})";
                }
                foreach ($o['remote_nets'] as $rn) {
                    if ($overlapsAny($lg['remote'], $rn)) { $plan['blockers'][] = "{$o['name']}: {$rn} is already routed through the OpenVPN connection '{$lg['name']}'"; }
                }
            }
            foreach ($ifNets as $ifName => $net) {
                if (vpn_wg_overlaps($o['tunnel_cidr'], $net)) {
                    $plan['blockers'][] = "The transfer network {$o['tunnel_cidr']} overlaps this firewall's {$ifName} network ({$net})";
                }
                foreach ($o['remote_nets'] as $rn) {
                    if (vpn_wg_overlaps($rn, $net)) { $plan['blockers'][] = "{$o['name']}: the other site's network {$rn} overlaps this firewall's {$ifName} network ({$net})"; }
                }
            }
            if (!$server && filter_var($o['endpoint'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                foreach ($o['remote_nets'] as $rn) {
                    if (vpn_wg_overlaps($rn, $o['endpoint'] . '/32')) {
                        $plan['blockers'][] = "{$o['name']}: the other site's network {$rn} contains the server address {$o['endpoint']}; the tunnel would route itself";
                    }
                }
            }

            policy_ovpn_upsert_root($doc, $root, 'ca', $u['ca'], [
                'refid' => $caRef, 'descr' => $o['ca_name'], 'crt' => base64_encode($o['ca_cert']), 'prv' => '', 'serial' => '0',
            ], 'ovpn_ca', $key . '__ca', $o['ca_name'], $plan);
            $certName = 'OPNManager OpenVPN link ' . $o['role'] . ' (' . $o['name'] . ')';
            policy_ovpn_upsert_root($doc, $root, 'cert', $certUuid, [
                'refid' => $certRef, 'descr' => $certName, 'caref' => $caRef, 'crt' => base64_encode($o['cert']), 'csr' => '', 'prv' => base64_encode($o['cert_key']),
            ], 'ovpn_cert', $key . '__cert_' . $o['role'], $certName, $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($ov, 'StaticKeys'), 'StaticKey', $u['tls'],
                ['mode' => 'crypt', 'key' => $o['tls_key'], 'description' => 'OPNManager tls-crypt (OpenVPN link ' . $o['name'] . ')'],
                'ovpn_tls', $key . '__tls', 'tls-crypt key (' . $o['name'] . ')', ['name' => $o['name']], $plan);

            $vpnid = $mine !== null ? (string)policy_dom_text($mine, 'vpnid') : '';
            if ($vpnid === '') {
                $i = 1;
                while (in_array($i, $usedIds, true)) { $i++; }
                $vpnid = (string)$i;
            }
            $fields = [
                'vpnid' => $vpnid, 'enabled' => '1', 'dev_type' => 'tun', 'verb' => '3', 'proto' => 'udp', 'port' => $server ? $o['port'] : '',
                'port-share' => '', 'local' => '', 'topology' => 'p2p', 'remote' => $server ? '' : $o['remote'], 'role' => $o['role'],
                'server' => $server ? $o['tunnel_cidr'] : '', 'server_ipv6' => '', 'nopool' => '0', 'bridge_gateway' => '', 'bridge_pool' => '',
                'route' => implode(',', $o['remote_nets']), 'push_route' => '', 'push_excluded_routes' => '', 'cert' => $certRef, 'crl' => '', 'ca' => $caRef,
                'cert_depth' => '1', 'remote_cert_tls' => '1', 'verify_client_cert' => 'require', 'use_ocsp' => '0', 'auth' => 'SHA256',
                'data-ciphers' => VPN_OVPN_DATA_CIPHERS, 'data-ciphers-fallback' => '', 'tls_key' => $u['tls'], 'authmode' => '',
                'local_group' => '', 'various_flags' => '', 'various_push_flags' => '', 'push_inactive' => '',
                'username_as_common_name' => '0', 'strictusercn' => '0', 'username' => '', 'password' => '', 'maxclients' => $server ? '1' : '',
                'keepalive_interval' => '10', 'keepalive_timeout' => '60', 'reneg-sec' => '', 'auth-gen-token' => '',
                'auth-gen-token-renewal' => '', 'auth-gen-token-secret' => '', 'provision_exclusive' => '0',
                'redirect_gateway' => '', 'route_metric' => '', 'register_dns' => '0', 'dns_domain' => '', 'dns_domain_search' => '', 'dns_servers' => '',
                'ntp_servers' => '', 'tun_mtu' => '', 'fragment' => '', 'mssfix' => '0', 'carp_depend_on' => '', 'description' => $o['name'],
            ];
            $summary = ['name' => $o['name'], 'role' => $o['role'], 'transfer' => $o['tunnel_cidr'],
                        ($server ? 'listen' : 'connects_to') => $server ? 'udp/' . $o['port'] : $o['remote'],
                        'local' => implode(', ', $o['local_nets']), 'remote' => implode(', ', $o['remote_nets'])];
            policy_ovpn_upsert_item($doc, $instBox, 'Instance', $instUuid, $fields, 'ovpn_instance', $key, $o['name'], $summary, $plan);

            if ($server) {
                // The client's networks behind its certificate name: OPNsense turns remote networks into iroute.
                $ovBox = policy_dom_ensure($ov, 'Overwrites');
                foreach (policy_dom_children($ovBox, 'Overwrite') as $n) {
                    if ($n->getAttribute('uuid') !== $u['cso'] && policy_dom_text($n, 'enabled') === '1' && (string)policy_dom_text($n, 'common_name') === $o['client_cn']) {
                        $plan['blockers'][] = "A client-specific override for {$o['client_cn']} already exists on this firewall";
                    }
                }
                policy_ovpn_upsert_item($doc, $ovBox, 'Overwrite', $u['cso'], [
                    'enabled' => '1', 'servers' => $instUuid, 'common_name' => $o['client_cn'], 'block' => '0', 'push_reset' => '0',
                    'tunnel_network' => '', 'tunnel_networkv6' => '', 'local_networks' => '', 'remote_networks' => implode(',', $o['remote_nets']),
                    'route_gateway' => '', 'redirect_gateway' => '', 'register_dns' => '0', 'dns_domain' => '', 'dns_domain_search' => '', 'dns_servers' => '',
                    'ntp_servers' => '', 'wins_servers' => '', 'description' => 'OPNManager: OpenVPN link ' . $o['name'] . ' (client networks)',
                ], 'ovpn_override', $key . '__cso', 'networks of ' . $o['client_cn'], ['certificate' => $o['client_cn'], 'networks' => implode(', ', $o['remote_nets'])], $plan);
            }
        }
    }
}
