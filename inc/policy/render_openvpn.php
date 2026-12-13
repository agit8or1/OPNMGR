<?php
/**
 * Policy rendering for OpenVPN remote access (VPN Manager, 3.101.0).
 *
 * Objects for one openvpn_remote_access component, and the planner that writes them into an OPNsense configuration:
 *   <ca>              the server's CA certificate (no private key: the CA key stays in OPNManager)
 *   <cert>            the server certificate and key
 *   OPNsense/OpenVPN/StaticKeys/StaticKey   the tls-crypt key
 *   OPNsense/OpenVPN/Instances/Instance     the server (role server, tun, subnet topology)
 *   OPNsense/OpenVPN/Overwrites/Overwrite   "block" for every revoked or superseded certificate name
 * plus an alias of the networks clients may reach (split tunnel) and two rules (WAN port, OpenVPN interface group),
 * which the generic alias and rule planners write.
 *
 * Every object has a deterministic UUID from (template, key), so re-planning finds and updates the same nodes, and
 * removal deletes exactly what this server created. Nothing else on the firewall is touched: other CAs, certificates,
 * instances, static keys and overrides are read only to avoid collisions.
 *
 * Field names and values follow OPNsense's models (OpenVPN 1.0.1, Trust 1.0.0, OPNsense 24.7 and later); they were
 * checked against the model definitions, not against a running firewall.
 */

if (!function_exists('policy_ovpn_alias_name')) {
    function policy_ovpn_alias_name(int $serverId): string
    {
        return 'OPNMGR_OVPN_RA_' . $serverId;
    }

    /** UUIDs of everything a server's component creates, for re-planning and removal. */
    function policy_ovpn_uuids(int $tpl, string $key, array $commonNames): array
    {
        $u = ['ca' => policy_uuid($tpl, $key . '__ca'), 'cert' => policy_uuid($tpl, $key . '__cert'),
              'tls' => policy_uuid($tpl, $key . '__tls'), 'instance' => policy_uuid($tpl, $key), 'blocks' => []];
        foreach ($commonNames as $cn) { $u['blocks'][$cn] = policy_uuid($tpl, $key . '__block:' . $cn); }
        return $u;
    }

    function policy_openvpn_objects(array $c, array $s, array $ctx, callable $checkIface, array &$errors, string $where): array
    {
        if (!function_exists('vpn_ovpn_static_key')) {
            require_once __DIR__ . '/../vpn/openvpn.php';
        }
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        $sid = (int)$s['server_id'];
        $q = db()->prepare('SELECT * FROM vpn_ovpn_servers WHERE id = ?');
        $q->execute([$sid]);
        $srv = $q->fetch(PDO::FETCH_ASSOC);
        if (!$srv) {
            $errors[] = "{$where}: the OpenVPN server it names does not exist";
            return [];
        }
        $tpl = (int)($ctx['template_id'] ?? -1);
        if ((int)$srv['template_id'] !== $tpl || (int)$srv['firewall_id'] !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this OpenVPN server belongs to another firewall or template and cannot be deployed here";
            return [];
        }
        $allCn = db()->prepare('SELECT common_name FROM vpn_ovpn_clients WHERE server_id = ?');
        $allCn->execute([$sid]);
        $knownCns = $allCn->fetchAll(PDO::FETCH_COLUMN);
        if (!empty($s['removed'])) {
            if ($srv['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the server is still active"; return []; }
            return [['kind' => 'ovpn_remove', 'key' => $c['key'] . '__remove', 'origin' => $c['key'],
                     'uuids' => policy_ovpn_uuids($tpl, (string)$c['key'], $knownCns)]];
        }
        if ($srv['status'] !== 'active') {
            $errors[] = "{$where}: the OpenVPN server was removed; this revision is out of date";
            return [];
        }
        if (hash('sha256', (string)$srv['server_cert']) !== (string)($s['server_cert_sha256'] ?? '')) {
            $errors[] = "{$where}: the server certificate changed after this revision was made; create a new revision from the VPN tab";
            return [];
        }
        $srvKey = opnmgr_decrypt($srv['server_key_enc']);
        $tls = opnmgr_decrypt($srv['tls_key_enc']);
        if (!$srvKey || !$tls || !vpn_ovpn_valid_static_key($tls) || !openssl_x509_check_private_key((string)$srv['server_cert'], $srvKey)) {
            $errors[] = "{$where}: the server's key or tls-crypt key cannot be read, or does not match its certificate";
            return [];
        }
        $name = (string)$s['name'];
        if (!vpn_wg_valid_name($name)) { $errors[] = "{$where}: name '{$name}' may use letters, digits, '.', '_', '-' and spaces"; }
        $port = (string)$s['listen_port'];
        if (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535) { $errors[] = "{$where}: port '{$port}' is invalid"; }
        $proto = (string)$s['protocol'];
        if (!in_array($proto, ['udp', 'tcp'], true)) { $errors[] = "{$where}: protocol must be udp or tcp"; }
        if (!vpn_wg_pool((string)$s['tunnel_cidr'])) { $errors[] = "{$where}: tunnel network '{$s['tunnel_cidr']}' must be a private IPv4 network from /16 to /29"; }
        $host = (string)$s['endpoint_host'];
        if (!policy_valid_ip($host) && !policy_valid_hostname($host)) { $errors[] = "{$where}: endpoint '{$host}' is not an address or host name"; }
        $dns = array_values(array_filter(array_map('trim', explode(',', (string)$s['peer_dns']))));
        foreach ($dns as $d) { if (!policy_valid_ip($d)) { $errors[] = "{$where}: client DNS '{$d}' is not an IP address"; } }
        $domain = (string)($s['dns_domain'] ?? '');
        if ($domain !== '' && !policy_valid_hostname($domain)) { $errors[] = "{$where}: DNS domain '{$domain}' is invalid"; }
        $mode = (string)$s['access_mode'];
        $allowed = array_values(array_map('strval', (array)$s['allowed_networks']));
        if ($mode === 'split') {
            if (!$allowed) { $errors[] = "{$where}: a split tunnel needs at least one network clients may reach"; }
            foreach ($allowed as $n) { if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $errors[] = "{$where}: '{$n}' is not a network"; } }
        } elseif ($mode !== 'full') {
            $errors[] = "{$where}: access mode must be full or split";
        }
        $auth = array_values(array_filter(array_map('trim', explode(',', (string)($s['auth_servers'] ?? '')))));
        foreach ($auth as $a) { if (!preg_match('/^[A-Za-z0-9 ._-]{1,64}$/', $a)) { $errors[] = "{$where}: authentication server '{$a}' is not a valid name"; } }
        $wan = (string)$s['wan_interface'];
        $checkIface($wan, $where);
        $blocked = array_values(array_map('strval', (array)($s['blocked'] ?? [])));
        foreach ($blocked as $cn) { if (!preg_match('/^[A-Za-z0-9._-]{1,80}$/', $cn)) { $errors[] = "{$where}: certificate name '{$cn}' is invalid"; } }
        if ($errors) {
            return [];
        }

        $key = (string)$c['key'];
        $label = 'OpenVPN remote access ' . $name;
        $objects = [[
            'kind' => 'ovpn_server', 'key' => $key, 'origin' => $key, 'name' => $name, 'protocol' => $proto, 'port' => $port,
            'tunnel_cidr' => (string)$s['tunnel_cidr'], 'peer_dns' => implode(',', $dns), 'dns_domain' => $domain,
            'access_mode' => $mode, 'push_routes' => $mode === 'split' ? $allowed : [], 'auth_servers' => implode(',', $auth),
            'ca_cert' => (string)$srv['ca_cert'], 'server_cert' => (string)$srv['server_cert'], 'server_key' => $srvKey, 'tls_key' => $tls,
            'blocked' => $blocked, 'known_cns' => $knownCns, 'ca_name' => 'OPNManager VPN CA (' . $name . ')',
        ]];
        $dest = 'any';
        if ($mode === 'split') {
            $dest = policy_ovpn_alias_name($sid);
            $objects[] = ['kind' => 'alias', 'key' => $key . '__nets', 'origin' => $key, 'name' => $dest,
                          'alias_type' => 'network', 'content' => $allowed, 'description' => $label . ': networks clients may reach'];
        }
        $objects[] = ['kind' => 'rule', 'key' => $key . '__wan', 'origin' => $key, 'action' => 'pass',
                      'interfaces' => [$wan], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => $proto,
                      'source' => 'any', 'source_port' => '', 'destination' => 'self', 'destination_port' => $port,
                      'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': clients connect'];
        $objects[] = ['kind' => 'rule', 'key' => $key . '__tunnel', 'origin' => $key, 'action' => 'pass',
                      'interfaces' => ['openvpn'], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'any',
                      'source' => (string)$s['tunnel_cidr'], 'source_port' => '', 'destination' => $dest, 'destination_port' => '',
                      'log' => false, 'floating' => false, 'position' => 'top',
                      'description' => $label . ($mode === 'full' ? ': clients reach everything' : ': clients reach allowed networks')];
        return $objects;
    }

    /** Root-level <ca>/<cert> items; an empty placeholder (<ca/>, no uuid, no children) is returned separately. */
    function policy_ovpn_root_items(DOMElement $root, string $tag): array
    {
        $items = [];
        $placeholder = null;
        foreach (policy_dom_children($root, $tag) as $n) {
            if (!$n->hasAttribute('uuid') && !policy_dom_children($n)) { $placeholder = $n; continue; }
            $items[] = $n;
        }
        return [$items, $placeholder];
    }

    /** Create or update a root-level <ca>/<cert> item by uuid, next to the existing ones. */
    function policy_ovpn_upsert_root(DOMDocument $doc, DOMElement $root, string $tag, string $uuid, array $fields,
                                     string $kind, string $key, string $identity, array &$plan): void
    {
        [$items, $placeholder] = policy_ovpn_root_items($root, $tag);
        $node = null;
        foreach ($items as $n) { if ($n->getAttribute('uuid') === $uuid) { $node = $n; } }
        $plan['managed'][] = ['kind' => $kind, 'key' => $key];
        if ($node !== null) {
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => $kind, 'key' => $key, 'identity' => $identity,
                                  'fields' => $diff, 'object' => ['name' => $identity]];
            return;
        }
        [$indent, $unit] = policy_dom_child_indent($root);
        $new = policy_dom_build($doc, $tag, $fields, ['uuid' => $uuid], $indent, $unit);
        if ($placeholder !== null) {
            $root->insertBefore($new, $placeholder);
            $root->removeChild($placeholder);
        } else {
            $ref = null;
            if ($items) {
                for ($s = end($items)->nextSibling; $s !== null; $s = $s->nextSibling) {
                    if ($s instanceof DOMElement) { $ref = $s; break; }
                }
            }
            policy_dom_insert($root, $new, $ref);
        }
        $plan['changes'][] = ['op' => 'create', 'kind' => $kind, 'key' => $key, 'identity' => $identity, 'fields' => [], 'object' => ['name' => $identity]];
    }

    /** Create or update an item of an MVC ArrayField container by uuid. */
    function policy_ovpn_upsert_item(DOMDocument $doc, DOMElement $box, string $tag, string $uuid, array $fields,
                                     string $kind, string $key, string $identity, array $summary, array &$plan): DOMElement
    {
        $node = null;
        foreach (policy_dom_children($box, $tag) as $n) { if ($n->getAttribute('uuid') === $uuid) { $node = $n; } }
        $plan['managed'][] = ['kind' => $kind, 'key' => $key];
        if ($node !== null) {
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => $kind, 'key' => $key, 'identity' => $identity,
                                  'fields' => $diff, 'object' => $summary];
            return $node;
        }
        [$indent, $unit] = policy_dom_child_indent($box);
        $node = policy_dom_build($doc, $tag, $fields, ['uuid' => $uuid], $indent, $unit);
        policy_dom_insert($box, $node);
        $plan['changes'][] = ['op' => 'create', 'kind' => $kind, 'key' => $key, 'identity' => $identity, 'fields' => [], 'object' => $summary];
        return $node;
    }

    function policy_plan_openvpn(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan): void
    {
        $servers = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ovpn_server'));
        $removes = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ovpn_remove'));
        if (!$servers && !$removes) {
            return;
        }
        $ov = policy_dom_path($root, 'OPNsense/OpenVPN');

        // Removal: delete exactly what the server created.
        foreach ($removes as $o) {
            $u = $o['uuids'];
            $targets = [[$root, 'ca', [$u['ca']], 'ovpn_ca'], [$root, 'cert', [$u['cert']], 'ovpn_cert']];
            if ($ov) {
                foreach ([['StaticKeys', 'StaticKey', [$u['tls']], 'ovpn_tls'], ['Instances', 'Instance', [$u['instance']], 'ovpn_instance'],
                          ['Overwrites', 'Overwrite', array_values($u['blocks']), 'ovpn_block']] as [$boxName, $tag, $uuids, $kind]) {
                    if ($box = policy_dom_child($ov, $boxName)) { $targets[] = [$box, $tag, $uuids, $kind]; }
                }
            }
            foreach ($targets as [$box, $tag, $uuids, $kind]) {
                foreach (policy_dom_children($box, $tag) as $n) {
                    if (in_array($n->getAttribute('uuid'), $uuids, true)) {
                        $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => 'removed:' . $n->getAttribute('uuid'),
                                              'identity' => (string)(policy_dom_text($n, 'descr') ?? policy_dom_text($n, 'description') ?? policy_dom_text($n, 'common_name') ?? ''),
                                              'fields' => [], 'object' => []];
                        policy_dom_remove($n);
                    }
                }
            }
        }
        if (!$servers) {
            return;
        }
        if (!$ov || !$ov->getAttribute('version')) {
            $plan['blockers'][] = 'This configuration has no OpenVPN (instances) section, which OPNsense 23.7 and later have. Update the firewall, '
                . 'or open VPN > OpenVPN > Instances once and save, take a new backup, and plan again.';
            return;
        }
        $x = new DOMXPath($doc);

        // What already exists on the firewall, for collisions.
        $ifNets = [];
        foreach (policy_dom_children(policy_dom_child($root, 'interfaces') ?? $root) as $i) {
            $ip = (string)policy_dom_text($i, 'ipaddr');
            $bits = (string)policy_dom_text($i, 'subnet');
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) { $ifNets[$i->nodeName] = $ip . '/' . $bits; }
        }
        $legacy = [];
        foreach ($x->query('/*/openvpn/openvpn-server | /*/openvpn/openvpn-client') as $n) {
            $legacy[] = ['vpnid' => (int)policy_dom_text($n, 'vpnid'), 'port' => (string)policy_dom_text($n, 'local_port'),
                         'proto' => strtolower((string)policy_dom_text($n, 'protocol')), 'net' => (string)policy_dom_text($n, 'tunnel_network'),
                         'name' => (string)policy_dom_text($n, 'description'), 'enabled' => policy_dom_text($n, 'disable') === null];
        }

        foreach ($servers as $o) {
            $key = $o['key'];
            $u = policy_ovpn_uuids($tpl, $key, $o['known_cns']);
            $caRef = vpn_ovpn_refid($u['ca']);
            $certRef = vpn_ovpn_refid($u['cert']);

            policy_ovpn_upsert_root($doc, $root, 'ca', $u['ca'], [
                'refid' => $caRef, 'descr' => $o['ca_name'], 'crt' => base64_encode($o['ca_cert']), 'prv' => '', 'serial' => '0',
            ], 'ovpn_ca', $key . '__ca', $o['ca_name'], $plan);
            policy_ovpn_upsert_root($doc, $root, 'cert', $u['cert'], [
                'refid' => $certRef, 'descr' => 'OPNManager OpenVPN server (' . $o['name'] . ')', 'caref' => $caRef,
                'crt' => base64_encode($o['server_cert']), 'csr' => '', 'prv' => base64_encode($o['server_key']),
            ], 'ovpn_cert', $key . '__cert', 'OpenVPN server certificate (' . $o['name'] . ')', $plan);

            $keys = policy_dom_ensure($ov, 'StaticKeys');
            policy_ovpn_upsert_item($doc, $keys, 'StaticKey', $u['tls'],
                ['mode' => 'crypt', 'key' => $o['tls_key'], 'description' => 'OPNManager tls-crypt (' . $o['name'] . ')'],
                'ovpn_tls', $key . '__tls', 'tls-crypt key (' . $o['name'] . ')', ['name' => $o['name']], $plan);

            // The instance: collisions with other instances and legacy servers, then create or update.
            $instBox = policy_dom_ensure($ov, 'Instances');
            $mine = null;
            $usedIds = array_column($legacy, 'vpnid');
            $family = fn(string $p) => str_starts_with($p, 'tcp') ? 'tcp' : 'udp';
            foreach (policy_dom_children($instBox, 'Instance') as $n) {
                if ($n->getAttribute('uuid') === $u['instance']) { $mine = $n; continue; }
                $usedIds[] = (int)policy_dom_text($n, 'vpnid');
                if (policy_dom_text($n, 'enabled') !== '1') { continue; }
                $other = (string)policy_dom_text($n, 'description') ?: 'unnamed';
                if ((string)policy_dom_text($n, 'port') === $o['port'] && $family((string)policy_dom_text($n, 'proto')) === $o['protocol']) {
                    $plan['blockers'][] = "OpenVPN instance '{$other}' already listens on {$o['protocol']}/{$o['port']}; choose another port";
                }
                $net = (string)policy_dom_text($n, 'server');
                if ($net !== '' && vpn_wg_overlaps($o['tunnel_cidr'], $net)) {
                    $plan['blockers'][] = "The tunnel network {$o['tunnel_cidr']} overlaps OpenVPN instance '{$other}' ({$net})";
                }
            }
            foreach ($legacy as $l) {
                if (!$l['enabled']) { continue; }
                if ($l['port'] === $o['port'] && $family($l['proto']) === $o['protocol']) {
                    $plan['blockers'][] = "The OpenVPN server '{$l['name']}' already listens on {$o['protocol']}/{$o['port']}; choose another port";
                }
                if ($l['net'] !== '' && vpn_wg_overlaps($o['tunnel_cidr'], $l['net'])) {
                    $plan['blockers'][] = "The tunnel network {$o['tunnel_cidr']} overlaps the OpenVPN server '{$l['name']}' ({$l['net']})";
                }
            }
            foreach ($ifNets as $ifName => $net) {
                if (vpn_wg_overlaps($o['tunnel_cidr'], $net)) {
                    $plan['blockers'][] = "The tunnel network {$o['tunnel_cidr']} overlaps this firewall's {$ifName} network ({$net})";
                }
            }
            $vpnid = $mine !== null ? (string)policy_dom_text($mine, 'vpnid') : '';
            if ($vpnid === '') {
                $i = 1;
                while (in_array($i, $usedIds, true)) { $i++; }
                $vpnid = (string)$i;
            }
            $fields = [
                'vpnid' => $vpnid, 'enabled' => '1', 'dev_type' => 'tun', 'verb' => '3', 'proto' => $o['protocol'], 'port' => $o['port'],
                'port-share' => '', 'local' => '', 'topology' => 'subnet', 'remote' => '', 'role' => 'server', 'server' => $o['tunnel_cidr'],
                'server_ipv6' => '', 'nopool' => '0', 'bridge_gateway' => '', 'bridge_pool' => '', 'route' => '',
                'push_route' => implode(',', $o['push_routes']), 'push_excluded_routes' => '', 'cert' => $certRef, 'crl' => '', 'ca' => $caRef,
                'cert_depth' => '1', 'remote_cert_tls' => '1', 'verify_client_cert' => 'require', 'use_ocsp' => '0', 'auth' => 'SHA256',
                'data-ciphers' => VPN_OVPN_DATA_CIPHERS, 'data-ciphers-fallback' => '', 'tls_key' => $u['tls'], 'authmode' => $o['auth_servers'],
                'local_group' => '', 'various_flags' => '', 'various_push_flags' => '', 'push_inactive' => '',
                'username_as_common_name' => '0', 'strictusercn' => '0', 'username' => '', 'password' => '', 'maxclients' => '',
                'keepalive_interval' => '10', 'keepalive_timeout' => '60', 'reneg-sec' => '', 'auth-gen-token' => '',
                'auth-gen-token-renewal' => '', 'auth-gen-token-secret' => '', 'provision_exclusive' => '0',
                'redirect_gateway' => $o['access_mode'] === 'full' ? 'def1' : '', 'route_metric' => '', 'register_dns' => '0',
                'dns_domain' => $o['dns_domain'], 'dns_domain_search' => '', 'dns_servers' => $o['peer_dns'], 'ntp_servers' => '',
                'tun_mtu' => '', 'fragment' => '', 'mssfix' => '0', 'carp_depend_on' => '', 'description' => $o['name'],
            ];
            $summary = ['name' => $o['name'], 'listen' => $o['protocol'] . '/' . $o['port'], 'tunnel' => $o['tunnel_cidr'],
                        'tunnel_mode' => $o['access_mode'], 'user_auth' => $o['auth_servers'] !== '' ? $o['auth_servers'] : 'certificate only'];
            policy_ovpn_upsert_item($doc, $instBox, 'Instance', $u['instance'], $fields, 'ovpn_instance', $key, $o['name'], $summary, $plan);

            // Blocked certificates (revoked or reissued): one override each; overrides this server made that are no
            // longer wanted are deleted, others are never touched.
            $ovBox = policy_dom_ensure($ov, 'Overwrites');
            $wanted = [];
            foreach ($o['blocked'] as $cn) {
                $bu = $u['blocks'][$cn] ?? policy_uuid($tpl, $key . '__block:' . $cn);
                $wanted[$bu] = true;
                policy_ovpn_upsert_item($doc, $ovBox, 'Overwrite', $bu, [
                    'enabled' => '1', 'servers' => $u['instance'], 'common_name' => $cn, 'block' => '1', 'push_reset' => '0',
                    'tunnel_network' => '', 'tunnel_networkv6' => '', 'local_networks' => '', 'remote_networks' => '', 'route_gateway' => '',
                    'redirect_gateway' => '', 'register_dns' => '0', 'dns_domain' => '', 'dns_domain_search' => '', 'dns_servers' => '',
                    'ntp_servers' => '', 'wins_servers' => '', 'description' => 'OPNManager: blocked certificate ' . $cn,
                ], 'ovpn_block', $key . '__block:' . $cn, 'block ' . $cn, ['certificate' => $cn], $plan);
            }
            $own = array_flip(array_values($u['blocks']));
            foreach (policy_dom_children($ovBox, 'Overwrite') as $n) {
                $nu = $n->getAttribute('uuid');
                if (isset($own[$nu]) && !isset($wanted[$nu])) {
                    $plan['changes'][] = ['op' => 'delete', 'kind' => 'ovpn_block', 'key' => 'unblocked:' . $nu,
                                          'identity' => (string)policy_dom_text($n, 'common_name'), 'fields' => [], 'object' => []];
                    policy_dom_remove($n);
                }
            }
        }
    }
}
