<?php
/**
 * Policy rendering for edits of IPsec tunnels and OpenVPN instances that were made by hand on the firewall
 * (VPN Manager, roadmap vpn.hand_made_other). The WireGuard counterpart is render_wg_edit.php.
 *
 * An ipsec_tunnel_edit component names ONE existing IPsec tunnel:
 *   - OPNsense MVC (Swanctl): a Connection by uuid, its children (by uuid) and the pre-shared key entry
 *     (OPNsense/IPsec/preSharedKeys) for the connection's pair of identities;
 *   - legacy: an <ipsec><phase1> by ikeid and its <phase2> entries (by uniqid).
 * It sets: enabled, description, the remote gateway, each child's local and remote networks, and optionally a new
 * pre-shared key. Not written: identities, authentication methods, proposals, certificates, other tunnels, rules.
 *
 * An openvpn_instance_edit component names ONE existing OpenVPN instance:
 *   - OPNsense MVC: OPNsense/OpenVPN/Instances/Instance by uuid;
 *   - legacy: <openvpn><openvpn-server|openvpn-client> by vpnid.
 * It sets: enabled, description, the remote host and port (clients), the tunnel network (where the instance has
 * one), and the remote networks (routes). Not written: the listen port, protocol, certificates, keys, other
 * instances, rules.
 *
 * The planner refuses (plan error) when the tunnel is not in the configuration being planned, when it was created by
 * OPNManager (deterministic version-5 uuid), when it is on another firewall, or when the parts that identify it
 * (identities, authentication, children, role, certificate references) changed after the edit was made. Networks
 * that are added are checked like the WireGuard edit's allowed IPs: no default route, no overlap with this firewall's
 * networks, with networks another tunnel already routes, with the manager's or WAN address, or with the tunnel's own
 * remote endpoint; entries already present are kept. A pre-shared key is never part of the plan's diff or summary.
 */

if (!defined('POLICY_HMO_UUID_RE')) {
    define('POLICY_HMO_UUID_RE', '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i');
}

if (!function_exists('policy_hmo_fingerprint')) {
    function policy_hmo_fingerprint(array $parts): string
    {
        return hash('sha256', json_encode($parts, JSON_UNESCAPED_SLASHES));
    }

    /** Whether a reference has one of the accepted shapes. */
    function policy_hmo_ref_ok(string $protocol, string $ref): bool
    {
        if (preg_match(POLICY_HMO_UUID_RE, $ref)) {
            return true;
        }
        return $protocol === 'ipsec' ? (bool)preg_match('/^ikeid:\d{1,6}$/', $ref) : (bool)preg_match('/^openvpn-(server|client):\d{1,6}$/', $ref);
    }

    /** Comma list of a config field, trimmed, empty entries dropped. */
    function policy_hmo_list(?string $field): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string)$field)), fn($v) => $v !== ''));
    }

    /** A description an edit may set: printable, at most 255 characters, never an OPNManager ownership marker. */
    function policy_hmo_desc_errors(string $d, string $current): array
    {
        if ($d === $current) {
            return [];
        }
        $e = [];
        if (mb_strlen($d) > 255 || preg_match('/[\x00-\x1f\x7f]/', $d)) {
            $e[] = 'Description: at most 255 printable characters';
        }
        if (stripos($d, '[opnmgr:') !== false) {
            $e[] = "Description: '[opnmgr:' is reserved for objects OPNManager manages";
        }
        return $e;
    }

    /** Networks of a list: addresses or network-aligned CIDRs, no duplicates. $family 4/6 restricts the family. */
    function policy_hmo_net_errors(array $nets, string $what, bool $required, int $max = 32, int $family = 0): array
    {
        $e = [];
        if ($required && !$nets) { $e[] = "{$what}: at least one network"; }
        if (count($nets) > $max) { $e[] = "{$what}: at most {$max} entries"; }
        $seen = [];
        foreach ($nets as $n) {
            $n = (string)$n;
            if (!policy_valid_cidr($n) && !policy_valid_ip($n)) {
                $e[] = "{$what}: '{$n}' is not an address or a network-aligned CIDR";
                continue;
            }
            $p = policy_wg_edit_net_parse($n);
            if ($family && $p && $p[2] !== ($family === 4 ? 32 : 128)) {
                $e[] = "{$what}: '{$n}' is not an IPv{$family} network";
            }
            $c = policy_wg_edit_canon($n);
            if (isset($seen[$c])) { $e[] = "{$what}: '{$n}' is listed twice"; }
            $seen[$c] = true;
        }
        return $e;
    }

    function policy_hmo_host_errors(string $host, string $what): array
    {
        return $host === '' || policy_valid_ip($host) || policy_valid_hostname($host) ? [] : ["{$what} '{$host}' is not an IP address or host name"];
    }

    function policy_hmo_same_nets(array $a, array $b): bool
    {
        return array_map('policy_wg_edit_canon', array_values($a)) === array_map('policy_wg_edit_canon', array_values($b));
    }

    /** This firewall's IPv4 interface networks [name => cidr] and its WAN addresses. */
    function policy_hmo_if_nets(DOMElement $root): array
    {
        $own = [];
        $wan = [];
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $ip = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits) && $i->nodeName !== 'lo0') {
                    $own[$i->nodeName] = $ip . '/' . $bits;
                    if ($i->nodeName === 'wan') { $wan[] = $ip; }
                }
            }
        }
        return [$own, $wan];
    }

    /**
     * Networks other VPN tunnels on this firewall already route, as [network, label]. $self names the tunnel being
     * edited ('ipsec:<ref>' or 'openvpn:<ref>') so its own entries are not counted.
     */
    function policy_hmo_other_routes(DOMElement $root, string $self): array
    {
        $out = [];
        if ($box = policy_dom_path($root, 'OPNsense/wireguard/client/clients')) {
            foreach (policy_dom_children($box, 'client') as $n) {
                if (policy_dom_text($n, 'enabled') !== '1') { continue; }
                foreach (policy_wg_edit_list(policy_dom_text($n, 'tunneladdress')) as $a) { $out[] = [$a, "the WireGuard peer '" . policy_dom_text($n, 'name') . "'"]; }
            }
        }
        if ($box = policy_dom_path($root, 'OPNsense/Swanctl/children')) {
            $selfConn = str_starts_with($self, 'ipsec:') ? substr($self, 6) : '';
            foreach (policy_dom_children($box, 'child') as $n) {
                if (policy_dom_text($n, 'enabled') !== '1' || ($selfConn !== '' && (string)policy_dom_text($n, 'connection') === $selfConn)) { continue; }
                foreach (policy_hmo_list(policy_dom_text($n, 'remote_ts')) as $a) { $out[] = [$a, "the IPsec child '" . policy_dom_text($n, 'description') . "'"]; }
            }
        }
        if ($ips = policy_dom_child($root, 'ipsec')) {
            $disabled = [];
            foreach (policy_dom_children($ips, 'phase1') as $p1) {
                if (policy_dom_child($p1, 'disabled') !== null) { $disabled[(string)policy_dom_text($p1, 'ikeid')] = true; }
            }
            foreach (policy_dom_children($ips, 'phase2') as $p2) {
                $ike = (string)policy_dom_text($p2, 'ikeid');
                if (isset($disabled[$ike]) || policy_dom_child($p2, 'disabled') !== null || $self === 'ipsec:ikeid:' . $ike) { continue; }
                $r = policy_hmo_legacy_id($p2, 'remoteid');
                if ($r['net'] !== null) { $out[] = [$r['net'], "the IPsec tunnel '" . policy_dom_text($p2, 'descr') . "'"]; }
            }
        }
        if ($box = policy_dom_path($root, 'OPNsense/OpenVPN/Instances')) {
            foreach (policy_dom_children($box, 'Instance') as $n) {
                if (policy_dom_text($n, 'enabled') !== '1' || $self === 'openvpn:' . $n->getAttribute('uuid')) { continue; }
                foreach (policy_hmo_list(policy_dom_text($n, 'route')) as $a) { $out[] = [$a, "the OpenVPN instance '" . policy_dom_text($n, 'description') . "'"]; }
            }
        }
        if ($ov = policy_dom_child($root, 'openvpn')) {
            foreach (array_merge(policy_dom_children($ov, 'openvpn-server'), policy_dom_children($ov, 'openvpn-client')) as $n) {
                if (policy_dom_child($n, 'disable') !== null || $self === 'openvpn:' . $n->nodeName . ':' . policy_dom_text($n, 'vpnid')) { continue; }
                foreach (policy_hmo_list(policy_dom_text($n, 'remote_network')) as $a) { $out[] = [$a, "the OpenVPN connection '" . policy_dom_text($n, 'description') . "'"]; }
            }
        }
        return array_values(array_filter($out, fn($r) => policy_valid_cidr($r[0]) || policy_valid_ip($r[0])));
    }

    /**
     * Review networks added to a tunnel's remote networks: they must not take over traffic that belongs elsewhere.
     * @return string[] blockers
     */
    function policy_hmo_review_added(DOMElement $root, array $added, string $label, string $self, string $endpoint, array $managerIps): array
    {
        if (!$added) {
            return [];
        }
        $b = [];
        [$own, $wan] = policy_hmo_if_nets($root);
        $others = policy_hmo_other_routes($root, $self);
        foreach ($added as $net) {
            $net = (string)$net;
            $p = policy_wg_edit_net_parse($net);
            if ($p && $p[1] === 0) {
                $b[] = "{$label}: {$net} is a default route; it would send all traffic of this firewall into the tunnel. Only a tunnel that already has one may keep it";
                continue;
            }
            foreach ($own as $ifName => $o) {
                if (policy_wg_edit_overlaps($net, $o)) {
                    $b[] = "{$label}: {$net} overlaps this firewall's {$ifName} network ({$o}); traffic for it would be routed into the tunnel";
                }
            }
            foreach ($others as [$a, $who]) {
                if (policy_wg_edit_overlaps($net, $a)) {
                    $b[] = "{$label}: {$net} overlaps {$a}, which {$who} on this firewall already routes";
                }
            }
            foreach (array_merge($managerIps, $wan) as $addr) {
                if (filter_var($addr, FILTER_VALIDATE_IP) && policy_wg_edit_overlaps($net, $addr)) {
                    $b[] = "{$label}: {$net} contains {$addr} (the manager or this firewall's WAN address); routing it into the tunnel could cut management off";
                }
            }
        }
        return array_values(array_unique($b));
    }

    /** A remote endpoint (IP) inside the tunnel's own remote networks: the tunnel would route itself. */
    function policy_hmo_review_endpoint(array $nets, string $endpoint, string $label, bool $onlyNew, array $current): array
    {
        if (!filter_var($endpoint, FILTER_VALIDATE_IP)) {
            return [];
        }
        $b = [];
        foreach ($nets as $net) {
            if ($onlyNew && in_array(policy_wg_edit_canon((string)$net), $current, true)) { continue; }
            if (policy_wg_edit_overlaps((string)$net, $endpoint)) {
                $b[] = "{$label}: {$net} contains the tunnel's own remote endpoint {$endpoint}; the tunnel would route itself into the tunnel and never come up";
            }
        }
        return $b;
    }

    /** Diff entries of a secret field are replaced, so no key reaches a plan, a page or a log. */
    function policy_hmo_mask_secret(array $diff, array $secretFields): array
    {
        foreach ($secretFields as $f) {
            if (isset($diff[$f])) { $diff[$f] = ['(hidden)', '(new key)']; }
        }
        return $diff;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Legacy phase 2 identities: <localid>/<remoteid> with <type> network|address (editable) or an interface name.
    // -----------------------------------------------------------------------------------------------------------------

    /** @return array{type:string, net:?string, label:string} */
    function policy_hmo_legacy_id(DOMElement $p2, string $which): array
    {
        $id = policy_dom_child($p2, $which);
        if ($id === null) {
            return ['type' => '', 'net' => null, 'label' => '-'];
        }
        $type = (string)policy_dom_text($id, 'type');
        $addr = (string)policy_dom_text($id, 'address');
        $bits = (string)policy_dom_text($id, 'netbits');
        if ($type === 'network' && policy_valid_ip($addr) && ctype_digit($bits)) {
            $net = $addr . '/' . $bits;
            return ['type' => $type, 'net' => $net, 'label' => $net];
        }
        if ($type === 'address' && policy_valid_ip($addr)) {
            return ['type' => $type, 'net' => $addr, 'label' => $addr];
        }
        return ['type' => $type, 'net' => null, 'label' => $type !== '' ? $type . ' subnet' : '-'];
    }

    /** Write one network into a legacy identity; returns the diff entries. */
    function policy_hmo_legacy_id_set(DOMElement $p2, string $which, string $net): array
    {
        $id = policy_dom_child($p2, $which);
        $cur = policy_hmo_legacy_id($p2, $which);
        if ($id === null || $cur['net'] === null || policy_wg_edit_canon($cur['net']) === policy_wg_edit_canon($net)) {
            return [];
        }
        [$ip, $bits] = array_pad(explode('/', $net, 2), 2, null);
        $max = str_contains((string)$ip, ':') ? '128' : '32';
        if ($cur['type'] === 'address' && ($bits === null || $bits === $max)) {
            policy_dom_set($id, 'address', (string)$ip);
        } else {
            policy_dom_set($id, 'type', 'network');
            policy_dom_set($id, 'address', (string)$ip);
            policy_dom_set($id, 'netbits', $bits ?? $max);
        }
        return [$which => [$cur['net'], $net]];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // IPsec
    // -----------------------------------------------------------------------------------------------------------------

    /**
     * The IPsec tunnel a reference names, or null.
     * @return ?array{layout:string, node:DOMElement, children:array<string,DOMElement>, locals:DOMElement[], remotes:DOMElement[]}
     */
    function policy_hmo_ipsec_find(DOMElement $root, string $ref): ?array
    {
        if (preg_match('/^ikeid:(\d+)$/', $ref, $m)) {
            $ips = policy_dom_child($root, 'ipsec');
            foreach ($ips ? policy_dom_children($ips, 'phase1') : [] as $p1) {
                if ((string)policy_dom_text($p1, 'ikeid') !== $m[1]) { continue; }
                $kids = [];
                foreach (policy_dom_children($ips, 'phase2') as $i => $p2) {
                    if ((string)policy_dom_text($p2, 'ikeid') === $m[1]) {
                        $u = (string)policy_dom_text($p2, 'uniqid');
                        $kids[$u !== '' && preg_match('/^[A-Za-z0-9]{1,40}$/', $u) ? $u : 'p2-' . $i] = $p2;
                    }
                }
                return ['layout' => 'legacy', 'node' => $p1, 'children' => $kids, 'locals' => [], 'remotes' => []];
            }
            return null;
        }
        $sw = policy_dom_path($root, 'OPNsense/Swanctl');
        $conns = $sw ? policy_dom_child($sw, 'Connections') : null;
        foreach ($conns ? policy_dom_children($conns, 'Connection') : [] as $c) {
            if ($c->getAttribute('uuid') !== $ref) { continue; }
            $sub = function (string $box, string $tag) use ($sw, $ref) {
                $b = policy_dom_child($sw, $box);
                return array_values(array_filter($b ? policy_dom_children($b, $tag) : [], fn($n) => (string)policy_dom_text($n, 'connection') === $ref));
            };
            $kids = [];
            foreach ($sub('children', 'child') as $k) { $kids[$k->getAttribute('uuid')] = $k; }
            return ['layout' => 'mvc', 'node' => $c, 'children' => $kids, 'locals' => $sub('locals', 'local'), 'remotes' => $sub('remotes', 'remote')];
        }
        return null;
    }

    /** The one pre-shared key entry of an MVC connection's pair of identities, or why there is none. */
    function policy_hmo_ipsec_psk_entry(DOMElement $root, array $f): array
    {
        $no = fn(string $r) => ['rotatable' => false, 'ref' => '', 'reason' => $r];
        if ($f['layout'] === 'legacy') {
            return policy_dom_text($f['node'], 'authentication_method') === 'pre_shared_key'
                ? ['rotatable' => true, 'ref' => 'phase1', 'reason' => '']
                : $no('This tunnel does not authenticate with a pre-shared key');
        }
        $auth = array_unique(array_merge(array_map(fn($n) => (string)policy_dom_text($n, 'auth'), $f['locals']),
                                         array_map(fn($n) => (string)policy_dom_text($n, 'auth'), $f['remotes'])));
        if ($auth !== ['psk']) {
            return $no('This tunnel does not authenticate with a pre-shared key only');
        }
        $lid = (string)policy_dom_text($f['locals'][0], 'id');
        $rid = (string)policy_dom_text($f['remotes'][0], 'id');
        $box = policy_dom_path($root, 'OPNsense/IPsec/preSharedKeys');
        $hits = array_values(array_filter($box ? policy_dom_children($box, 'preSharedKey') : [], fn($n) =>
            (string)policy_dom_text($n, 'ident') === $lid && (string)policy_dom_text($n, 'remote_ident') === $rid
            && in_array((string)policy_dom_text($n, 'keyType'), ['', 'PSK'], true)));
        if (count($hits) !== 1) {
            return $no(count($hits) ? 'More than one pre-shared key matches these identities; change it on the firewall'
                                    : 'No pre-shared key entry matches this tunnel\'s identities');
        }
        return ['rotatable' => true, 'ref' => $hits[0]->getAttribute('uuid'), 'reason' => ''];
    }

    /** What an IPsec tunnel looks like to the edit form, validator and planner. Never contains a key. */
    function policy_hmo_ipsec_describe(DOMElement $root, array $f, string $ref): array
    {
        $n = $f['node'];
        $kids = [];
        if ($f['layout'] === 'legacy') {
            $remote = (string)policy_dom_text($n, 'remote-gateway');
            foreach ($f['children'] as $cref => $p2) {
                $l = policy_hmo_legacy_id($p2, 'localid');
                $r = policy_hmo_legacy_id($p2, 'remoteid');
                $mode = (string)policy_dom_text($p2, 'mode');
                $kids[] = ['ref' => (string)$cref, 'name' => (string)policy_dom_text($p2, 'descr'), 'enabled' => policy_dom_child($p2, 'disabled') === null,
                           'mode' => $mode, 'family' => $mode === 'tunnel6' ? 6 : 4,
                           'editable' => in_array($mode, ['tunnel', 'tunnel6'], true),
                           'local' => $l['net'] !== null ? [$l['net']] : null, 'remote' => $r['net'] !== null ? [$r['net']] : null,
                           'local_label' => $l['label'], 'remote_label' => $r['label']];
            }
            $fp = ['legacy', (string)policy_dom_text($n, 'ikeid'), (string)policy_dom_text($n, 'iketype'), (string)policy_dom_text($n, 'authentication_method'),
                   (string)policy_dom_text($n, 'myid_type'), (string)policy_dom_text($n, 'myid_data'), (string)policy_dom_text($n, 'peerid_type'),
                   (string)policy_dom_text($n, 'peerid_data'), array_keys($f['children'])];
            $out = ['ref' => $ref, 'layout' => 'legacy', 'name' => (string)policy_dom_text($n, 'descr'), 'enabled' => policy_dom_child($n, 'disabled') === null,
                    'remote_host' => $remote, 'remote_editable' => $remote === '' || policy_valid_ip($remote) || policy_valid_hostname($remote),
                    'auth' => (string)policy_dom_text($n, 'authentication_method'), 'local_id' => (string)policy_dom_text($n, 'myid_data'),
                    'remote_id' => (string)policy_dom_text($n, 'peerid_data'), 'version' => (string)policy_dom_text($n, 'iketype')];
        } else {
            $ra = policy_hmo_list(policy_dom_text($n, 'remote_addrs'));
            foreach ($f['children'] as $cref => $c) {
                $kids[] = ['ref' => (string)$cref, 'name' => (string)policy_dom_text($c, 'description'), 'enabled' => policy_dom_text($c, 'enabled') === '1',
                           'mode' => (string)policy_dom_text($c, 'mode'), 'family' => 0, 'editable' => true,
                           'local' => policy_hmo_list(policy_dom_text($c, 'local_ts')), 'remote' => policy_hmo_list(policy_dom_text($c, 'remote_ts')),
                           'local_label' => '', 'remote_label' => ''];
            }
            $ids = fn(array $nodes) => array_map(fn($x) => [$x->getAttribute('uuid'), (string)policy_dom_text($x, 'auth'), (string)policy_dom_text($x, 'id'),
                                                            (string)policy_dom_text($x, 'round')], $nodes);
            $fp = ['mvc', $ids($f['locals']), $ids($f['remotes']), array_keys($f['children'])];
            $out = ['ref' => $ref, 'layout' => 'mvc', 'name' => (string)policy_dom_text($n, 'description'), 'enabled' => policy_dom_text($n, 'enabled') === '1',
                    'remote_host' => $ra[0] ?? '', 'remote_editable' => count($ra) <= 1 && !in_array($ra[0] ?? '', ['%any', '0.0.0.0', '::'], true),
                    'auth' => implode('/', array_unique(array_map(fn($x) => (string)policy_dom_text($x, 'auth'), array_merge($f['locals'], $f['remotes'])))),
                    'local_id' => $f['locals'] ? (string)policy_dom_text($f['locals'][0], 'id') : '',
                    'remote_id' => $f['remotes'] ? (string)policy_dom_text($f['remotes'][0], 'id') : '',
                    'version' => (string)policy_dom_text($n, 'version')];
        }
        $out['children'] = $kids;
        $out['psk'] = policy_hmo_ipsec_psk_entry($root, $f);
        $out['fingerprint'] = policy_hmo_fingerprint($fp);
        return $out;
    }

    /** Shape of the values an IPsec edit asks for. */
    function policy_hmo_ipsec_check_values(array $v, array $t): array
    {
        $e = policy_hmo_desc_errors((string)$v['description'], $t['name']);
        if ($v['remote_host'] !== $t['remote_host']) {
            if (!$t['remote_editable']) {
                $e[] = 'The remote gateway of this tunnel cannot be changed here (it lists several addresses or accepts any)';
            } elseif ($v['remote_host'] === '') {
                $e[] = 'Remote gateway: an IP address or host name';
            } else {
                $e = array_merge($e, policy_hmo_host_errors((string)$v['remote_host'], 'Remote gateway'));
            }
        }
        $kids = [];
        foreach ($t['children'] as $k) { $kids[$k['ref']] = $k; }
        foreach ((array)$v['children'] as $ref => $cv) {
            $k = $kids[$ref] ?? null;
            if ($k === null) {
                $e[] = "Child {$ref} is not part of this tunnel";
                continue;
            }
            $label = 'Networks of ' . ($k['name'] !== '' ? "'{$k['name']}'" : 'the child');
            foreach (['local' => 'local networks', 'remote' => 'remote networks'] as $side => $what) {
                if (!array_key_exists($side, $cv)) { continue; }
                if ($k[$side] === null || !$k['editable']) {
                    if ($k[$side] === null || !policy_hmo_same_nets((array)$cv[$side], (array)$k[$side])) {
                        $e[] = "{$label}: the {$what} are not editable here ({$k[$side . '_label']}, mode {$k['mode']})";
                    }
                    continue;
                }
                $nets = array_values(array_map('strval', (array)$cv[$side]));
                if ($t['layout'] === 'legacy' && count($nets) !== 1) {
                    $e[] = "{$label}: a legacy IPsec phase 2 has exactly one {$side} network";
                    continue;
                }
                $e = array_merge($e, policy_hmo_net_errors($nets, "{$label} ({$what})", true, 32, (int)$k['family']));
            }
        }
        if ($v['psk'] !== null) {
            if (!$t['psk']['rotatable']) {
                $e[] = 'The pre-shared key cannot be changed here: ' . $t['psk']['reason'];
            } elseif (!policy_hmo_psk_ok((string)$v['psk'])) {
                $e[] = 'New pre-shared key: 20 to 128 printable characters, no spaces at the start or end';
            }
        }
        return $e;
    }

    /** A pre-shared key an edit may set. */
    function policy_hmo_psk_ok(string $k): bool
    {
        return strlen($k) >= 20 && strlen($k) <= 128 && (bool)preg_match('/^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/', $k);
    }

    /** Concrete object for an ipsec_tunnel_edit component: only on the firewall the edit was made for. */
    function policy_ipsec_tunnel_edit_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this edit was made for another firewall and cannot be deployed here";
            return [];
        }
        $ref = (string)($s['tunnel_ref'] ?? '');
        if (!policy_hmo_ref_ok('ipsec', $ref) || !in_array((string)($s['layout'] ?? ''), ['mvc', 'legacy'], true)
            || !preg_match('/^[0-9a-f]{64}$/', (string)($s['fingerprint'] ?? ''))) {
            $errors[] = "{$where}: the tunnel reference or its recorded fingerprint is invalid";
            return [];
        }
        $psk = null;
        $sid = (int)($s['psk_secret_id'] ?? 0);
        if ($sid > 0) {
            if (!function_exists('opnmgr_decrypt')) { require_once __DIR__ . '/../crypto.php'; }
            $q = db()->prepare('SELECT secret_enc FROM vpn_hand_made_secrets WHERE id = ? AND firewall_id = ? AND tunnel_ref = ?');
            $q->execute([$sid, (int)$ctx['firewall_id'], $ref]);
            $enc = $q->fetchColumn();
            if ($enc === false || !hash_equals((string)($s['psk_sha256'] ?? ''), hash('sha256', (string)$enc))) {
                $errors[] = "{$where}: the new pre-shared key of this edit is missing or was changed; make the edit again";
                return [];
            }
            $psk = opnmgr_decrypt((string)$enc);
            if (!is_string($psk) || !policy_hmo_psk_ok($psk)) {
                $errors[] = "{$where}: the new pre-shared key cannot be read";
                return [];
            }
        }
        // The children are a list of objects, which variable substitution would flatten; this internal component has
        // no variables, so they are read as stored.
        $s['children'] = (array)($c['children'] ?? []);
        return [policy_hmo_ipsec_object((string)$c['key'], $s, $psk)];
    }

    /** The object both the planner and the form's preview work with. */
    function policy_hmo_ipsec_object(string $key, array $s, ?string $psk): array
    {
        $kids = [];
        foreach ((array)($s['children'] ?? []) as $k) {
            if (!is_array($k) || !isset($k['ref'])) { continue; }
            $row = [];
            foreach (['local', 'remote'] as $side) {
                if (array_key_exists($side, $k) && $k[$side] !== null) { $row[$side] = array_values(array_map('strval', (array)$k[$side])); }
            }
            $kids[(string)$k['ref']] = $row;
        }
        return ['kind' => 'ipsec_edit', 'key' => $key, 'origin' => $key, 'ref' => (string)$s['tunnel_ref'], 'layout' => (string)$s['layout'],
                'fingerprint' => (string)$s['fingerprint'], 'previous_name' => (string)($s['previous_name'] ?? ''),
                'values' => ['enabled' => !empty($s['enabled']), 'description' => (string)($s['description'] ?? ''),
                             'remote_host' => trim((string)($s['remote_host'] ?? '')), 'children' => $kids, 'psk' => $psk],
                'psk_ref' => (string)($s['psk_ref'] ?? '')];
    }

    /** Modify exactly the named IPsec tunnel; refuse (plan error) when it is missing, managed or replaced. */
    function policy_plan_ipsec_tunnel_edit(DOMElement $root, array $objects, array &$plan, array $ctx): void
    {
        foreach ($objects as $o) {
            if ($o['kind'] !== 'ipsec_edit') { continue; }
            $f = policy_hmo_ipsec_find($root, $o['ref']);
            if ($f === null) {
                $plan['errors'][] = "The IPsec tunnel {$o['ref']} is not in this firewall's configuration (it was removed or the backup is older than the edit); nothing was changed";
                continue;
            }
            if ($f['layout'] !== $o['layout']) {
                $plan['errors'][] = "The IPsec tunnel {$o['ref']} has another layout than when the edit was made; open the edit again";
                continue;
            }
            if ($f['layout'] === 'mvc' && policy_wg_is_owned($o['ref'], [])) {
                $plan['errors'][] = 'This IPsec tunnel was created by OPNManager; change it from the IPsec section of the VPN tab instead';
                continue;
            }
            $t = policy_hmo_ipsec_describe($root, $f, $o['ref']);
            if (!hash_equals($o['fingerprint'], $t['fingerprint'])) {
                $plan['errors'][] = "The IPsec tunnel '{$t['name']}' changed on the firewall after the edit was made (identities, authentication or children); open the edit again";
                continue;
            }
            $v = $o['values'];
            $e = policy_hmo_ipsec_check_values($v, $t);
            if ($v['psk'] !== null && $o['psk_ref'] !== $t['psk']['ref']) {
                $e[] = "The pre-shared key entry of the IPsec tunnel '{$t['name']}' changed on the firewall after the edit was made; open the edit again";
            }
            if ($e) {
                $plan['errors'] = array_merge($plan['errors'], $e);
                continue;
            }
            $label = 'IPsec ' . ($t['name'] !== '' ? "'{$t['name']}'" : $o['ref']);
            $self = 'ipsec:' . $o['ref'];
            $managerIps = (array)($ctx['manager_ips'] ?? []);
            $host = $v['remote_host'];
            // Another enabled tunnel already connecting to the new gateway.
            if ($host !== $t['remote_host'] && $host !== '') {
                foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/Swanctl/Connections') ?? $root, 'Connection') as $n) {
                    if ($n->getAttribute('uuid') !== $o['ref'] && policy_dom_text($n, 'enabled') === '1'
                        && in_array($host, policy_hmo_list(policy_dom_text($n, 'remote_addrs')), true)) {
                        $plan['blockers'][] = "{$label}: IPsec connection '" . policy_dom_text($n, 'description') . "' on this firewall already connects to {$host}";
                    }
                }
                foreach (policy_dom_children(policy_dom_child($root, 'ipsec') ?? $root, 'phase1') as $p1) {
                    if ('ikeid:' . policy_dom_text($p1, 'ikeid') !== $o['ref'] && policy_dom_child($p1, 'disabled') === null
                        && (string)policy_dom_text($p1, 'remote-gateway') === $host) {
                        $plan['blockers'][] = "{$label}: the IPsec tunnel '" . policy_dom_text($p1, 'descr') . "' on this firewall already connects to {$host}";
                    }
                }
                if ($t['remote_id'] !== '' && $t['remote_id'] === $t['remote_host']) {
                    $plan['warnings'][] = "{$label}: the other side's identity is still {$t['remote_id']}, the old gateway address. If the other side identifies itself "
                        . 'by its address, change the identity on the firewall as well';
                }
            }
            $kids = [];
            foreach ($t['children'] as $k) { $kids[$k['ref']] = $k; }
            foreach ($v['children'] as $cref => $cv) {
                $k = $kids[$cref];
                if (isset($cv['remote']) && $k['remote'] !== null) {
                    $cur = array_map('policy_wg_edit_canon', $k['remote']);
                    $added = array_values(array_filter($cv['remote'], fn($n) => !in_array(policy_wg_edit_canon($n), $cur, true)));
                    $plan['blockers'] = array_merge($plan['blockers'], policy_hmo_review_added($root, $added, $label, $self, $host, $managerIps));
                    $plan['blockers'] = array_merge($plan['blockers'], policy_hmo_review_endpoint($cv['remote'], $host, $label, $host === $t['remote_host'], $cur));
                } elseif ($k['remote'] !== null && $host !== $t['remote_host']) {
                    $plan['blockers'] = array_merge($plan['blockers'], policy_hmo_review_endpoint($k['remote'], $host, $label, false, []));
                }
            }
            $plan['managed'][] = ['kind' => 'ipsec_edit', 'key' => $o['key']];
            $summary = ['ref' => $o['ref'], 'name' => $v['description']];
            $change = function (string $kind, string $identity, array $diff) use (&$plan, $o, $summary) {
                $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => $kind, 'key' => $o['key'], 'identity' => $identity,
                                      'fields' => $diff, 'object' => $summary];
            };
            $n = $f['node'];
            if ($f['layout'] === 'mvc') {
                $fields = ['enabled' => $v['enabled'] ? '1' : '0', 'description' => $v['description']];
                if ($t['remote_editable']) { $fields['remote_addrs'] = $host; }
                $change('ipsec_connection', $v['description'], policy_apply_fields($n, $fields));
                foreach ($v['children'] as $cref => $cv) {
                    $cf = [];
                    if (isset($cv['local'])) { $cf['local_ts'] = implode(',', $cv['local']); }
                    if (isset($cv['remote'])) { $cf['remote_ts'] = implode(',', $cv['remote']); }
                    $change('ipsec_child', $kids[$cref]['name'] !== '' ? $kids[$cref]['name'] : $cref, policy_apply_fields($f['children'][$cref], $cf));
                }
                if ($v['psk'] !== null) {
                    foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/IPsec/preSharedKeys') ?? $root, 'preSharedKey') as $pk) {
                        if ($pk->getAttribute('uuid') === $o['psk_ref']) {
                            $change('ipsec_psk', 'pre-shared key (' . $t['local_id'] . ' / ' . $t['remote_id'] . ')',
                                    policy_hmo_mask_secret(policy_apply_fields($pk, ['Key' => $v['psk']]), ['Key']));
                        }
                    }
                }
            } else {
                $diff = policy_apply_fields($n, ['descr' => $v['description']] + ($t['remote_editable'] ? ['remote-gateway' => $host] : []), ['disabled' => !$v['enabled']]);
                if ($v['psk'] !== null) {
                    $diff += policy_hmo_mask_secret(policy_apply_fields($n, ['pre-shared-key' => $v['psk']]), ['pre-shared-key']);
                }
                $change('ipsec_phase1', $v['description'], $diff);
                foreach ($v['children'] as $cref => $cv) {
                    $d = [];
                    if (isset($cv['local'])) { $d += policy_hmo_legacy_id_set($f['children'][$cref], 'localid', $cv['local'][0]); }
                    if (isset($cv['remote'])) { $d += policy_hmo_legacy_id_set($f['children'][$cref], 'remoteid', $cv['remote'][0]); }
                    $change('ipsec_phase2', $kids[$cref]['name'] !== '' ? $kids[$cref]['name'] : $cref, $d);
                }
            }
        }
        $plan['blockers'] = array_values(array_unique($plan['blockers']));
    }

    // -----------------------------------------------------------------------------------------------------------------
    // OpenVPN
    // -----------------------------------------------------------------------------------------------------------------

    /** @return ?array{layout:string, node:DOMElement} */
    function policy_hmo_ovpn_find(DOMElement $root, string $ref): ?array
    {
        if (preg_match('/^(openvpn-server|openvpn-client):(\d+)$/', $ref, $m)) {
            $ov = policy_dom_child($root, 'openvpn');
            foreach ($ov ? policy_dom_children($ov, $m[1]) : [] as $n) {
                if ((string)policy_dom_text($n, 'vpnid') === $m[2]) { return ['layout' => 'legacy', 'node' => $n]; }
            }
            return null;
        }
        $box = policy_dom_path($root, 'OPNsense/OpenVPN/Instances');
        foreach ($box ? policy_dom_children($box, 'Instance') : [] as $n) {
            if ($n->getAttribute('uuid') === $ref) { return ['layout' => 'mvc', 'node' => $n]; }
        }
        return null;
    }

    /** "host", "host:port" or "[v6]:port" to [host, port]; null when it is not one of those. */
    function policy_hmo_split_remote(string $r): ?array
    {
        if ($r === '') { return ['', '']; }
        if (preg_match('/^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/', $r, $m)) { return [$m[1], $m[2] ?? '']; }
        if (preg_match('/^([^:\s]+)(?::(\d{1,5}))?$/', $r, $m)) { return [$m[1], $m[2] ?? '']; }
        if (filter_var($r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) { return [$r, '']; }
        return null;
    }

    /** What an OpenVPN instance looks like to the edit form, validator and planner. Never contains a key. */
    function policy_hmo_ovpn_describe(array $f, string $ref): array
    {
        $n = $f['node'];
        if ($f['layout'] === 'legacy') {
            $server = $n->nodeName === 'openvpn-server';
            $tn = (string)policy_dom_text($n, 'tunnel_network');
            $out = ['ref' => $ref, 'layout' => 'legacy', 'role' => $server ? 'server' : 'client', 'name' => (string)policy_dom_text($n, 'description'),
                    'enabled' => policy_dom_child($n, 'disable') === null, 'mode' => (string)policy_dom_text($n, 'mode'),
                    'proto' => strtolower((string)policy_dom_text($n, 'protocol')), 'port' => (string)policy_dom_text($n, 'local_port'),
                    'remote_host' => $server ? '' : (string)policy_dom_text($n, 'server_addr'), 'remote_port' => $server ? '' : (string)policy_dom_text($n, 'server_port'),
                    'remote_editable' => !$server, 'tunnel_network' => $tn, 'tunnel_editable' => $tn === '' || policy_valid_cidr($tn),
                    'remote_networks' => policy_hmo_list(policy_dom_text($n, 'remote_network'))];
            $fp = ['legacy', $n->nodeName, (string)policy_dom_text($n, 'vpnid'), $out['mode'], (string)policy_dom_text($n, 'dev_mode'),
                   (string)policy_dom_text($n, 'caref'), (string)policy_dom_text($n, 'certref')];
        } else {
            $role = (string)policy_dom_text($n, 'role');
            $remotes = policy_hmo_list(policy_dom_text($n, 'remote'));
            $rp = count($remotes) === 1 ? policy_hmo_split_remote($remotes[0]) : ($remotes ? null : ['', '']);
            $tn = (string)policy_dom_text($n, 'server');
            $out = ['ref' => $ref, 'layout' => 'mvc', 'role' => $role === 'server' ? 'server' : 'client', 'name' => (string)policy_dom_text($n, 'description'),
                    'enabled' => policy_dom_text($n, 'enabled') === '1', 'mode' => (string)policy_dom_text($n, 'dev_type'),
                    'proto' => strtolower((string)policy_dom_text($n, 'proto')), 'port' => (string)policy_dom_text($n, 'port'),
                    'remote_host' => $rp[0] ?? implode(',', $remotes), 'remote_port' => $rp[1] ?? '',
                    'remote_editable' => $role !== 'server' && $rp !== null,
                    'tunnel_network' => $tn, 'tunnel_editable' => $role === 'server' && ($tn === '' || policy_valid_cidr($tn)),
                    'remote_networks' => policy_hmo_list(policy_dom_text($n, 'route'))];
            $fp = ['mvc', $role, (string)policy_dom_text($n, 'vpnid'), (string)policy_dom_text($n, 'dev_type'), (string)policy_dom_text($n, 'ca'),
                   (string)policy_dom_text($n, 'cert'), (string)policy_dom_text($n, 'tls_key')];
        }
        $out['fingerprint'] = policy_hmo_fingerprint($fp);
        return $out;
    }

    /** Shape of the values an OpenVPN edit asks for. */
    function policy_hmo_ovpn_check_values(array $v, array $t): array
    {
        $e = policy_hmo_desc_errors((string)$v['description'], $t['name']);
        if ($v['remote_host'] !== $t['remote_host'] || $v['remote_port'] !== $t['remote_port']) {
            if (!$t['remote_editable']) {
                $e[] = $t['role'] === 'server' ? 'A server has no remote host; its listen port is not changed here'
                                                : 'The remote host of this instance cannot be changed here (it lists several servers)';
            } else {
                if ($v['remote_host'] === '') { $e[] = 'Remote host: an IP address or host name'; }
                $e = array_merge($e, policy_hmo_host_errors((string)$v['remote_host'], 'Remote host'));
                $p = (string)$v['remote_port'];
                if ($p !== '' && (!ctype_digit($p) || (int)$p < 1 || (int)$p > 65535)) { $e[] = "Remote port '{$p}' must be 1 to 65535"; }
            }
        }
        if ($v['tunnel_network'] !== $t['tunnel_network']) {
            if (!$t['tunnel_editable']) {
                $e[] = 'The tunnel network of this instance cannot be changed here';
            } elseif ($v['tunnel_network'] === '' && $t['tunnel_network'] !== '') {
                $e[] = 'Tunnel network: an IPv4 network, /16 to /30';
            } elseif ($v['tunnel_network'] !== '') {
                $p = policy_wg_edit_net_parse((string)$v['tunnel_network']);
                if (!policy_valid_cidr((string)$v['tunnel_network']) || !$p || $p[2] !== 32 || $p[1] < 16 || $p[1] > 30) {
                    $e[] = "Tunnel network '{$v['tunnel_network']}' must be a network-aligned IPv4 network, /16 to /30";
                }
            }
        }
        return array_merge($e, policy_hmo_net_errors((array)$v['remote_networks'], 'Remote networks', false, 32));
    }

    function policy_openvpn_instance_edit_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this edit was made for another firewall and cannot be deployed here";
            return [];
        }
        if (!policy_hmo_ref_ok('openvpn', (string)($s['instance_ref'] ?? '')) || !in_array((string)($s['layout'] ?? ''), ['mvc', 'legacy'], true)
            || !preg_match('/^[0-9a-f]{64}$/', (string)($s['fingerprint'] ?? ''))) {
            $errors[] = "{$where}: the instance reference or its recorded fingerprint is invalid";
            return [];
        }
        return [policy_hmo_ovpn_object((string)$c['key'], $s)];
    }

    function policy_hmo_ovpn_object(string $key, array $s): array
    {
        return ['kind' => 'ovpn_edit', 'key' => $key, 'origin' => $key, 'ref' => (string)$s['instance_ref'], 'layout' => (string)$s['layout'],
                'fingerprint' => (string)$s['fingerprint'],
                'values' => ['enabled' => !empty($s['enabled']), 'description' => (string)($s['description'] ?? ''),
                             'remote_host' => trim((string)($s['remote_host'] ?? '')), 'remote_port' => trim((string)($s['remote_port'] ?? '')),
                             'tunnel_network' => trim((string)($s['tunnel_network'] ?? '')),
                             'remote_networks' => array_values(array_map('strval', (array)($s['remote_networks'] ?? [])))]];
    }

    /** Modify exactly the named OpenVPN instance; refuse (plan error) when it is missing, managed or replaced. */
    function policy_plan_openvpn_instance_edit(DOMElement $root, array $objects, array &$plan, array $ctx): void
    {
        foreach ($objects as $o) {
            if ($o['kind'] !== 'ovpn_edit') { continue; }
            $f = policy_hmo_ovpn_find($root, $o['ref']);
            if ($f === null || $f['layout'] !== $o['layout']) {
                $plan['errors'][] = "The OpenVPN instance {$o['ref']} is not in this firewall's configuration (it was removed or the backup is older than the edit); nothing was changed";
                continue;
            }
            if ($f['layout'] === 'mvc' && policy_wg_is_owned($o['ref'], [])) {
                $plan['errors'][] = 'This OpenVPN instance was created by OPNManager; change it from its own section of the VPN tab instead';
                continue;
            }
            $t = policy_hmo_ovpn_describe($f, $o['ref']);
            if (!hash_equals($o['fingerprint'], $t['fingerprint'])) {
                $plan['errors'][] = "The OpenVPN instance '{$t['name']}' changed on the firewall after the edit was made (role, certificates or keys); open the edit again";
                continue;
            }
            $v = $o['values'];
            if ($e = policy_hmo_ovpn_check_values($v, $t)) {
                $plan['errors'] = array_merge($plan['errors'], $e);
                continue;
            }
            $label = 'OpenVPN ' . ($t['name'] !== '' ? "'{$t['name']}'" : $o['ref']);
            $self = 'openvpn:' . $o['ref'];
            $cur = array_map('policy_wg_edit_canon', $t['remote_networks']);
            $added = array_values(array_filter($v['remote_networks'], fn($n) => !in_array(policy_wg_edit_canon($n), $cur, true)));
            $plan['blockers'] = array_merge($plan['blockers'],
                policy_hmo_review_added($root, $added, $label, $self, $v['remote_host'], (array)($ctx['manager_ips'] ?? [])),
                policy_hmo_review_endpoint($v['remote_networks'], $v['remote_host'], $label, $v['remote_host'] === $t['remote_host'], $cur));
            if ($v['tunnel_network'] !== $t['tunnel_network'] && $v['tunnel_network'] !== '') {
                [$own] = policy_hmo_if_nets($root);
                foreach ($own as $ifName => $net) {
                    if (policy_wg_edit_overlaps($v['tunnel_network'], $net)) {
                        $plan['blockers'][] = "{$label}: the tunnel network {$v['tunnel_network']} overlaps this firewall's {$ifName} network ({$net})";
                    }
                }
                $tunnels = [];
                foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/OpenVPN/Instances') ?? $root, 'Instance') as $n) {
                    if ($n->getAttribute('uuid') !== $o['ref'] && policy_dom_text($n, 'enabled') === '1') {
                        $tunnels[] = [(string)policy_dom_text($n, 'server'), (string)policy_dom_text($n, 'description')];
                    }
                }
                foreach (array_merge(policy_dom_children(policy_dom_child($root, 'openvpn') ?? $root, 'openvpn-server'),
                                     policy_dom_children(policy_dom_child($root, 'openvpn') ?? $root, 'openvpn-client')) as $n) {
                    if ($n->nodeName . ':' . policy_dom_text($n, 'vpnid') !== $o['ref'] && policy_dom_child($n, 'disable') === null) {
                        $tunnels[] = [(string)policy_dom_text($n, 'tunnel_network'), (string)policy_dom_text($n, 'description')];
                    }
                }
                foreach ($tunnels as [$tn, $who]) {
                    foreach (policy_hmo_list($tn) as $x) {
                        if ((policy_valid_cidr($x) || policy_valid_ip($x)) && policy_wg_edit_overlaps($v['tunnel_network'], $x)) {
                            $plan['blockers'][] = "{$label}: the tunnel network {$v['tunnel_network']} overlaps the tunnel network of OpenVPN '{$who}' ({$x})";
                        }
                    }
                }
            }
            $n = $f['node'];
            if ($f['layout'] === 'mvc') {
                $fields = ['enabled' => $v['enabled'] ? '1' : '0', 'description' => $v['description'], 'route' => implode(',', $v['remote_networks'])];
                if ($t['remote_editable']) {
                    $h = str_contains($v['remote_host'], ':') ? '[' . $v['remote_host'] . ']' : $v['remote_host'];
                    $fields['remote'] = $v['remote_host'] === '' ? '' : $h . ($v['remote_port'] !== '' ? ':' . $v['remote_port'] : '');
                }
                if ($t['tunnel_editable']) { $fields['server'] = $v['tunnel_network']; }
                $diff = policy_apply_fields($n, $fields);
            } else {
                $fields = ['description' => $v['description'], 'remote_network' => implode(',', $v['remote_networks'])];
                if ($t['remote_editable']) { $fields['server_addr'] = $v['remote_host']; $fields['server_port'] = $v['remote_port']; }
                if ($t['tunnel_editable']) { $fields['tunnel_network'] = $v['tunnel_network']; }
                $diff = policy_apply_fields($n, $fields, ['disable' => !$v['enabled']]);
            }
            $plan['managed'][] = ['kind' => 'ovpn_edit', 'key' => $o['key']];
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => $f['layout'] === 'mvc' ? 'ovpn_instance' : 'ovpn_legacy_' . $t['role'],
                                  'key' => $o['key'], 'identity' => $v['description'], 'fields' => $diff,
                                  'object' => ['ref' => $o['ref'], 'name' => $v['description'], 'role' => $t['role']]];
        }
        $plan['blockers'] = array_values(array_unique($plan['blockers']));
    }
}
