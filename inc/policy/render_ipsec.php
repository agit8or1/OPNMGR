<?php
/**
 * Policy rendering for IPsec site-to-site links (VPN Manager, 3.102.0).
 *
 * One side of an ipsec_site_to_site link on the firewall being planned:
 *   OPNsense/Swanctl/Connections/Connection   IKEv2, remote address = the other endpoint, DPD
 *   OPNsense/Swanctl/locals/local             PSK, identity = this side's endpoint
 *   OPNsense/Swanctl/remotes/remote           PSK, identity = the other side's endpoint
 *   OPNsense/Swanctl/children/child           tunnel mode, this site's networks <-> the other site's networks
 *   OPNsense/IPsec/preSharedKeys/preSharedKey the key for that pair of identities
 *   OPNsense/IPsec/general/enabled            switched on if it is off
 * plus aliases of both sites' networks and a rule on the IPsec interface (enc0), written by the generic planners.
 *
 * Deterministic UUIDs from (template, key) find the same nodes on every plan; removal deletes exactly these. Field
 * names and values follow OPNsense's Swanctl 1.0.0 and IPsec models (23.1 and later), checked against the model
 * definitions, not against a running firewall.
 */

if (!function_exists('policy_ipsec_uuids')) {
    function policy_ipsec_uuids(int $tpl, string $key): array
    {
        $u = [];
        foreach (['conn' => '', 'local' => '__local', 'remote' => '__remote', 'child' => '__child', 'psk' => '__psk'] as $k => $sfx) {
            $u[$k] = policy_uuid($tpl, $key . $sfx);
        }
        return $u;
    }

    function policy_ipsec_objects(array $c, array $ctx, callable $checkIface, array &$errors, string $where): array
    {
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        if (!function_exists('vpn_wg_overlaps')) {
            require_once __DIR__ . '/../vpn/wireguard.php';
        }
        $q = db()->prepare('SELECT * FROM vpn_ipsec_links WHERE id = ?');
        $q->execute([(int)($c['link_id'] ?? 0)]);
        $l = $q->fetch(PDO::FETCH_ASSOC);
        $fid = (int)($ctx['firewall_id'] ?? -1);
        $tpl = (int)($ctx['template_id'] ?? -1);
        $sides = array_filter([(int)($l['a_firewall_id'] ?? 0), (int)($l['b_firewall_id'] ?? 0)]);
        if (!$l || (int)$l['template_id'] !== $tpl || !in_array($fid, $sides, true)) {
            $errors[] = "{$where}: this IPsec link does not belong to this template and firewall";
            return [];
        }
        $key = (string)$c['key'];
        if (!empty($c['removed'])) {
            if ($l['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the link is still active"; return []; }
            return [['kind' => 'ipsec_remove', 'key' => $key . '__remove', 'origin' => $key, 'uuids' => policy_ipsec_uuids($tpl, $key)]];
        }
        if ($l['status'] !== 'active') {
            $errors[] = "{$where}: the link was removed; this revision is out of date";
            return [];
        }
        if (hash('sha256', (string)$l['psk_enc']) !== (string)($c['psk_sha256'] ?? '')) {
            $errors[] = "{$where}: the key changed after this revision was made; create a new revision from the VPN tab";
            return [];
        }
        $psk = opnmgr_decrypt($l['psk_enc']);
        if (!$psk || strlen($psk) < 32) {
            $errors[] = "{$where}: the pre-shared key cannot be read";
            return [];
        }
        $me = $fid === (int)$l['a_firewall_id'] ? 'a' : 'b';
        $them = $me === 'a' ? 'b' : 'a';
        $mine = array_values(array_map('strval', (array)$c["{$me}_networks"]));
        $theirs = array_values(array_map('strval', (array)$c["{$them}_networks"]));
        foreach (array_merge($mine, $theirs) as $n) {
            if (!policy_valid_cidr($n) && !policy_valid_ip($n)) { $errors[] = "{$where}: '{$n}' is not a network"; }
        }
        foreach ([$c['a_endpoint'], $c['b_endpoint']] as $ep) {
            if (!policy_valid_ip((string)$ep) && !policy_valid_hostname((string)$ep)) { $errors[] = "{$where}: endpoint '{$ep}' is invalid"; }
        }
        foreach (['ike_proposal', 'esp_proposal'] as $pf) {
            if (!preg_match('/^[a-z0-9]+(-[a-z0-9]+){0,3}$/', (string)$c[$pf])) { $errors[] = "{$where}: {$pf} is invalid"; }
        }
        $wan = (string)$c["{$me}_wan_interface"];
        $checkIface($wan, $where);
        if ($errors) {
            return [];
        }
        $name = (string)$c['name'];
        $label = 'IPsec link ' . $name;
        $local = 'OPNMGR_IPSEC_' . (int)$l['id'] . '_LOCAL';
        $remote = 'OPNMGR_IPSEC_' . (int)$l['id'] . '_REMOTE';
        // 3.116.0: OPNsense's automatic IPsec WAN rules cover legacy tunnels only, not Swanctl connections, so the link
        // opens IKE (UDP 500) and NAT-T (UDP 4500) itself - from the other endpoint when that is an address - and the
        // connection forces UDP encapsulation, so ESP (protocol 50, which the rule model does not offer) is never needed.
        $peer = (string)$c["{$them}_endpoint"];
        $wanRules = [];
        foreach (['500' => 'IKE', '4500' => 'NAT-T'] as $port => $what) {
            $wanRules[] = ['kind' => 'rule', 'key' => $key . '__wan' . $port, 'origin' => $key, 'action' => 'pass', 'interfaces' => [$wan], 'direction' => 'in',
                           'ipprotocol' => 'inet', 'protocol' => 'udp', 'source' => policy_valid_ip($peer) ? $peer : 'any', 'source_port' => '',
                           'destination' => 'self', 'destination_port' => $port, 'log' => false, 'floating' => false, 'position' => 'top',
                           'description' => $label . ": other site connects ({$what})"];
        }
        return array_merge($wanRules, [
            ['kind' => 'ipsec_conn', 'key' => $key, 'origin' => $key, 'name' => $name, 'local_id' => (string)$c["{$me}_endpoint"],
             'remote_id' => (string)$c["{$them}_endpoint"], 'remote_addr' => (string)$c["{$them}_endpoint"], 'local_nets' => $mine, 'remote_nets' => $theirs,
             'ike' => (string)$c['ike_proposal'], 'esp' => (string)$c['esp_proposal'], 'psk' => $psk,
             'start' => $c['mode'] === 'external' || $me === 'a' ? 'start' : 'trap'],
            ['kind' => 'alias', 'key' => $key . '__lnets', 'origin' => $key, 'name' => $local, 'alias_type' => 'network',
             'content' => $mine, 'description' => $label . ': networks at this site'],
            ['kind' => 'alias', 'key' => $key . '__rnets', 'origin' => $key, 'name' => $remote, 'alias_type' => 'network',
             'content' => $theirs, 'description' => $label . ': networks at the other site'],
            ['kind' => 'rule', 'key' => $key . '__in', 'origin' => $key, 'action' => 'pass', 'interfaces' => ['enc0'], 'direction' => 'in',
             'ipprotocol' => 'inet', 'protocol' => 'any', 'source' => $remote, 'source_port' => '', 'destination' => $local,
             'destination_port' => '', 'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': other site to this site'],
        ]);
    }

    function policy_plan_ipsec(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan): void
    {
        $conns = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ipsec_conn'));
        $removes = array_values(array_filter($objects, fn($o) => $o['kind'] === 'ipsec_remove'));
        if (!$conns && !$removes) {
            return;
        }
        $sw = policy_dom_path($root, 'OPNsense/Swanctl');
        $ips = policy_dom_path($root, 'OPNsense/IPsec');
        $boxes = fn() => [
            'Connection' => $sw ? policy_dom_child($sw, 'Connections') : null, 'local' => $sw ? policy_dom_child($sw, 'locals') : null,
            'remote' => $sw ? policy_dom_child($sw, 'remotes') : null, 'child' => $sw ? policy_dom_child($sw, 'children') : null,
            'preSharedKey' => $ips ? policy_dom_child($ips, 'preSharedKeys') : null,
        ];
        foreach ($removes as $o) {
            $want = array_values($o['uuids']);
            foreach ($boxes() as $tag => $box) {
                foreach ($box ? policy_dom_children($box, $tag) : [] as $n) {
                    if (in_array($n->getAttribute('uuid'), $want, true)) {
                        $plan['changes'][] = ['op' => 'delete', 'kind' => 'ipsec_' . strtolower($tag), 'key' => 'removed:' . $n->getAttribute('uuid'),
                                              'identity' => (string)(policy_dom_text($n, 'description') ?? policy_dom_text($n, 'ident') ?? ''), 'fields' => [], 'object' => []];
                        policy_dom_remove($n);
                    }
                }
            }
        }
        if (!$conns) {
            return;
        }
        if (!$sw || !$sw->getAttribute('version') || !$ips || !$ips->getAttribute('version')) {
            $plan['blockers'][] = 'This configuration has no IPsec connections section (Swanctl), which OPNsense 23.1 and later have. Update the firewall, '
                . 'or open VPN > IPsec > Connections once and save, take a new backup, and plan again.';
            return;
        }
        if (policy_dom_text(policy_dom_child($ips, 'general') ?? $ips, 'disablevpnrules') === '1') {
            $plan['blockers'][] = "OPNsense's automatic IPsec rules are disabled on this firewall (VPN > IPsec > Advanced settings), so IKE (UDP 500/4500) and ESP "
                . 'would be blocked on the WAN. Enable them, or add those WAN rules, take a new backup and plan again.';
        }
        if (policy_dom_child($root, 'ipsec') && policy_dom_children(policy_dom_child($root, 'ipsec'), 'phase1')) {
            foreach (policy_dom_children(policy_dom_child($root, 'ipsec'), 'phase1') as $p1) {
                foreach ($conns as $o) {
                    if ((string)policy_dom_text($p1, 'remote-gateway') === $o['remote_addr'] && policy_dom_text($p1, 'disabled') === null) {
                        $plan['blockers'][] = "A legacy IPsec tunnel on this firewall already connects to {$o['remote_addr']} ('" . policy_dom_text($p1, 'descr') . "'); remove or migrate it first";
                    }
                }
            }
        }
        $ifNets = [];
        foreach (policy_dom_children(policy_dom_child($root, 'interfaces') ?? $root) as $i) {
            $ip = (string)policy_dom_text($i, 'ipaddr');
            $bits = (string)policy_dom_text($i, 'subnet');
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) { $ifNets[$i->nodeName] = $ip . '/' . $bits; }
        }
        foreach ($conns as $o) {
            $u = policy_ipsec_uuids($tpl, $o['key']);
            $cBox = policy_dom_ensure($sw, 'Connections');
            // Collisions: another connection to the same peer; their networks overlapping ours; ours routed elsewhere.
            foreach (policy_dom_children($cBox, 'Connection') as $n) {
                if ($n->getAttribute('uuid') === $u['conn'] || policy_dom_text($n, 'enabled') !== '1') { continue; }
                $ra = array_map('trim', explode(',', (string)policy_dom_text($n, 'remote_addrs')));
                if (in_array($o['remote_addr'], $ra, true)) {
                    $plan['blockers'][] = "IPsec connection '" . policy_dom_text($n, 'description') . "' on this firewall already connects to {$o['remote_addr']}";
                }
            }
            foreach ($o['remote_nets'] as $net) {
                foreach ($ifNets as $ifName => $ifNet) {
                    if (vpn_wg_overlaps($net, $ifNet)) {
                        $plan['blockers'][] = "{$o['name']}: the other site's network {$net} overlaps this firewall's {$ifName} network ({$ifNet})";
                    }
                }
                if (filter_var($o['remote_addr'], FILTER_VALIDATE_IP) && vpn_wg_overlaps($net, $o['remote_addr'] . '/32')) {
                    $plan['blockers'][] = "{$o['name']}: the other site's network {$net} contains its own endpoint {$o['remote_addr']}; the tunnel would route itself";
                }
            }
            $cBoxChildren = policy_dom_ensure($sw, 'children');
            foreach (policy_dom_children($cBoxChildren, 'child') as $n) {
                if (in_array($n->getAttribute('uuid'), array_values($u), true) || policy_dom_text($n, 'enabled') !== '1') { continue; }
                foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'remote_ts')))) as $ts) {
                    foreach ($o['remote_nets'] as $net) {
                        if ((policy_valid_cidr($ts) || policy_valid_ip($ts)) && vpn_wg_overlaps($ts, $net)) {
                            $plan['blockers'][] = "{$o['name']}: {$net} is already a remote network of IPsec child '" . policy_dom_text($n, 'description') . "'";
                        }
                    }
                }
            }
            $sum = ['name' => $o['name'], 'peer' => $o['remote_addr'], 'local' => implode(', ', $o['local_nets']), 'remote' => implode(', ', $o['remote_nets']),
                    'ike' => $o['ike'], 'esp' => $o['esp']];
            policy_ovpn_upsert_item($doc, $cBox, 'Connection', $u['conn'], [
                'enabled' => '1', 'proposals' => $o['ike'], 'unique' => 'replace', 'aggressive' => '0', 'version' => '2', 'mobike' => '0',
                'local_addrs' => '', 'local_port' => '', 'remote_addrs' => $o['remote_addr'], 'remote_port' => '', 'encap' => '1',
                'reauth_time' => '', 'rekey_time' => '', 'over_time' => '', 'dpd_delay' => '30', 'dpd_timeout' => '', 'pools' => '',
                'send_certreq' => '1', 'send_cert' => '', 'keyingtries' => '', 'description' => $o['name'], 'local_ts' => '', 'remote_ts' => '',
            ], 'ipsec_connection', $o['key'], $o['name'], $sum, $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'locals'), 'local', $u['local'], [
                'enabled' => '1', 'connection' => $u['conn'], 'round' => '0', 'auth' => 'psk', 'id' => $o['local_id'], 'eap_id' => '',
                'certs' => '', 'pubkeys' => '', 'description' => $o['name'] . ' (local)',
            ], 'ipsec_local', $o['key'] . '__local', $o['name'] . ' local', ['identity' => $o['local_id']], $plan);
            policy_ovpn_upsert_item($doc, policy_dom_ensure($sw, 'remotes'), 'remote', $u['remote'], [
                'enabled' => '1', 'connection' => $u['conn'], 'round' => '0', 'auth' => 'psk', 'id' => $o['remote_id'], 'eap_id' => '',
                'groups' => '', 'certs' => '', 'cacerts' => '', 'pubkeys' => '', 'description' => $o['name'] . ' (remote)',
            ], 'ipsec_remote', $o['key'] . '__remote', $o['name'] . ' remote', ['identity' => $o['remote_id']], $plan);
            policy_ovpn_upsert_item($doc, $cBoxChildren, 'child', $u['child'], [
                'enabled' => '1', 'connection' => $u['conn'], 'reqid' => '', 'esp_proposals' => $o['esp'], 'sha256_96' => '0',
                'start_action' => $o['start'], 'close_action' => 'none', 'dpd_action' => $o['start'] === 'start' ? 'start' : 'trap', 'mode' => 'tunnel',
                'policies' => '1', 'local_ts' => implode(',', $o['local_nets']), 'remote_ts' => implode(',', $o['remote_nets']),
                'rekey_time' => '3600', 'replay_window' => '', 'description' => $o['name'],
            ], 'ipsec_child', $o['key'] . '__child', $o['name'] . ' networks', ['local' => implode(', ', $o['local_nets']), 'remote' => implode(', ', $o['remote_nets'])], $plan);
            $pskBox = policy_dom_ensure($ips, 'preSharedKeys');
            foreach (policy_dom_children($pskBox, 'preSharedKey') as $n) {
                if ($n->getAttribute('uuid') !== $u['psk'] && (string)policy_dom_text($n, 'ident') === $o['local_id']
                    && (string)policy_dom_text($n, 'remote_ident') === $o['remote_id']) {
                    $plan['blockers'][] = "A pre-shared key for {$o['local_id']} and {$o['remote_id']} already exists on this firewall; another tunnel uses these identities";
                }
            }
            policy_ovpn_upsert_item($doc, $pskBox, 'preSharedKey', $u['psk'], [
                'ident' => $o['local_id'], 'remote_ident' => $o['remote_id'], 'keyType' => 'PSK', 'Key' => $o['psk'], 'description' => 'OPNManager: ' . $o['name'],
            ], 'ipsec_psk', $o['key'] . '__psk', 'pre-shared key (' . $o['name'] . ')', ['identities' => $o['local_id'] . ' / ' . $o['remote_id']], $plan);
        }
        $gen = policy_dom_ensure($ips, 'general');
        if (policy_dom_text($gen, 'enabled') !== '1') {
            $before = policy_dom_text($gen, 'enabled');
            policy_dom_set($gen, 'enabled', '1');
            $plan['changes'][] = ['op' => 'modify', 'kind' => 'ipsec_general', 'key' => 'ipsec_general', 'identity' => 'IPsec',
                                  'fields' => ['enabled' => [$before, '1']], 'object' => []];
        }
    }
}
