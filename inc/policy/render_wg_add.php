<?php
/**
 * Policy rendering for a new client on a WireGuard instance that was made by hand on the firewall (VPN Manager,
 * 3.127.0; the VPN client setup wizard).
 *
 * A wireguard_peer_add component names ONE existing instance (OPNsense/wireguard/server/servers/server) by its uuid
 * and the SHA-256 of its public key, and adds ONE peer to it: a client node with the given name, public key, tunnel
 * address (one /32) and a pre-shared key, and the peer's uuid appended to the instance's peers list. Nothing else is
 * written: not the instance's other fields, not other peers, no aliases, rules or NAT (a hand-made instance already
 * has its own). The pre-shared key is not in the revision: it is read, encrypted, from vpn_hand_made_secrets at plan
 * time, like the IPsec key of a hand-made tunnel edit.
 *
 * The peer gets a random version-4 uuid, as if it had been made on the firewall: once applied it is an ordinary
 * hand-made peer that the hand-made peer editor can disable, rename or change.
 *
 * Refused (plan error) when the instance is gone, belongs to OPNManager, or has another key; when the peer uuid is
 * already used by a peer with another key. Blocked when the address is taken by another peer, is one of the
 * instance's own addresses, or overlaps this firewall's interface networks or the manager's address; or when another
 * peer already has the public key.
 */

if (!function_exists('policy_wg_add_find_instance')) {
    /** The instance node with this uuid, or null. */
    function policy_wg_add_find_instance(DOMElement $root, string $uuid): ?DOMElement
    {
        $box = policy_dom_path($root, 'OPNsense/wireguard/server/servers');
        foreach ($box ? policy_dom_children($box, 'server') : [] as $n) {
            if ($n->getAttribute('uuid') === $uuid) {
                return $n;
            }
        }
        return null;
    }

    /** IPv4 host address only (the client's tunnel address). */
    function policy_wg_add_valid_host(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    /**
     * Why an address cannot be a new client's tunnel address on this configuration (empty: it can).
     * Shared by the form (inc/vpn/hand_made.php) and the planner, so both say the same thing.
     *
     * @return string[]
     */
    function policy_wg_add_address_problems(DOMElement $root, DOMElement $instance, string $ip, array $managerIps, string $skipPeerUuid = ''): array
    {
        $out = [];
        $net = $ip . '/32';
        foreach (policy_wg_edit_list(policy_dom_text($instance, 'tunneladdress')) as $a) {
            if (policy_wg_edit_overlaps($net, strtok($a, '/') . '/32')) {
                $out[] = "{$ip} is the instance's own address";
            }
        }
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            if ($skipPeerUuid !== '' && $n->getAttribute('uuid') === $skipPeerUuid) {
                continue;
            }
            foreach (policy_wg_edit_list(policy_dom_text($n, 'tunneladdress')) as $a) {
                $p = policy_wg_edit_net_parse($a);
                if ($p && $p[1] > 0 && policy_wg_edit_overlaps($net, $a)) {
                    $out[] = "{$ip} is already routed to the WireGuard peer '" . policy_dom_text($n, 'name') . "' ({$a})";
                }
            }
        }
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $addr = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if ($i->nodeName !== 'lo0' && filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)
                    && policy_wg_edit_overlaps($net, "{$addr}/{$bits}")) {
                    $out[] = "{$ip} is in this firewall's {$i->nodeName} network ({$addr}/{$bits})";
                }
            }
        }
        foreach ($managerIps as $m) {
            if (filter_var($m, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $m === $ip) {
                $out[] = "{$ip} is the manager's address";
            }
        }
        return array_values(array_unique($out));
    }

    /** Concrete object for a wireguard_peer_add component: only on the firewall it was made for, with its key readable. */
    function policy_wg_peer_add_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this client was made for another firewall and cannot be deployed here";
            return [];
        }
        $uuidRe = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';
        $inst = (string)($s['instance_uuid'] ?? '');
        $peer = (string)($s['peer_uuid'] ?? '');
        if (!preg_match($uuidRe, $inst) || !preg_match($uuidRe, $peer)) {
            $errors[] = "{$where}: the instance or peer uuid is invalid";
            return [];
        }
        if (!preg_match('/^[0-9a-f]{64}$/', (string)($s['instance_pubkey_sha256'] ?? ''))) {
            $errors[] = "{$where}: the recorded instance key fingerprint is missing";
            return [];
        }
        $name = (string)($s['name'] ?? '');
        $pub = (string)($s['pubkey'] ?? '');
        $ip = (string)($s['address'] ?? '');
        if (!policy_wg_edit_valid_name($name)) {
            $errors[] = "{$where}: name '{$name}': letters, digits, '.', '_' and '-', 64 at most (no spaces)";
        }
        if (!function_exists('vpn_wg_valid_key')) { require_once __DIR__ . '/../vpn/wireguard.php'; }
        if (!vpn_wg_valid_key($pub)) {
            $errors[] = "{$where}: the client's public key is not a WireGuard key";
        }
        if (!policy_wg_add_valid_host($ip)) {
            $errors[] = "{$where}: '{$ip}' is not an IPv4 address";
        }
        if ($errors) {
            return [];
        }
        if (!function_exists('opnmgr_decrypt')) { require_once __DIR__ . '/../crypto.php'; }
        $q = db()->prepare('SELECT secret_enc FROM vpn_hand_made_secrets WHERE id = ? AND firewall_id = ? AND tunnel_ref = ?');
        $q->execute([(int)($s['psk_secret_id'] ?? 0), (int)$ctx['firewall_id'], 'wg:' . $peer]);
        $enc = $q->fetchColumn();
        if ($enc === false || !hash_equals((string)($s['psk_sha256'] ?? ''), hash('sha256', (string)$enc))) {
            $errors[] = "{$where}: the client's pre-shared key is missing or was changed; add the client again";
            return [];
        }
        $psk = opnmgr_decrypt((string)$enc);
        if (!is_string($psk) || !vpn_wg_valid_key($psk)) {
            $errors[] = "{$where}: the client's pre-shared key cannot be read";
            return [];
        }
        return [['kind' => 'wg_peer_add', 'key' => (string)$c['key'], 'origin' => (string)$c['key'], 'instance_uuid' => $inst,
                 'instance_pubkey_sha256' => (string)$s['instance_pubkey_sha256'], 'peer_uuid' => $peer, 'name' => $name,
                 'pubkey' => $pub, 'psk' => $psk, 'address' => $ip]];
    }

    /** Add the peer and attach it to the instance; refuse or block as the header describes. */
    function policy_plan_wg_peer_add(DOMDocument $doc, DOMElement $root, array $objects, array &$plan, array $ctx): void
    {
        $adds = array_values(array_filter($objects, fn($o) => $o['kind'] === 'wg_peer_add'));
        if (!$adds) {
            return;
        }
        $owned = policy_wg_owned_uuids((int)($ctx['firewall_id'] ?? 0));
        $managerIps = (array)($ctx['manager_ips'] ?? []);
        foreach ($adds as $o) {
            $inst = policy_wg_add_find_instance($root, $o['instance_uuid']);
            if ($inst === null) {
                $plan['errors'][] = "The WireGuard instance {$o['instance_uuid']} is not in this firewall's configuration (it was removed or the backup is older); nothing was changed";
                continue;
            }
            if (policy_wg_is_owned($o['instance_uuid'], $owned)) {
                $plan['errors'][] = 'This WireGuard instance was created by OPNManager; add clients from its remote-access section instead';
                continue;
            }
            if (!hash_equals($o['instance_pubkey_sha256'], hash('sha256', (string)policy_dom_text($inst, 'pubkey')))) {
                $plan['errors'][] = 'The public key of this WireGuard instance changed on the firewall after the client was made; the client\'s configuration would not connect. Add the client again';
                continue;
            }
            $instName = (string)policy_dom_text($inst, 'name');
            $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
            if ($box === null) {
                $plan['errors'][] = 'This configuration has no WireGuard peer section';
                continue;
            }
            $existing = policy_wg_edit_find($root, $o['peer_uuid']);
            if ($existing !== null && policy_dom_text($existing, 'pubkey') !== $o['pubkey']) {
                $plan['errors'][] = "Another WireGuard peer on this firewall already has the uuid {$o['peer_uuid']}; add the client again";
                continue;
            }
            foreach (policy_dom_children($box, 'client') as $n) {
                if ($n->getAttribute('uuid') !== $o['peer_uuid'] && policy_dom_text($n, 'pubkey') === $o['pubkey']) {
                    $plan['blockers'][] = "{$o['name']}: the WireGuard peer '" . policy_dom_text($n, 'name') . "' already has this client's public key";
                }
            }
            foreach (policy_wg_add_address_problems($root, $inst, $o['address'], $managerIps, $o['peer_uuid']) as $p) {
                $plan['blockers'][] = "{$o['name']}: {$p}";
            }
            $fields = ['enabled' => '1', 'name' => $o['name'], 'pubkey' => $o['pubkey'], 'psk' => $o['psk'],
                       'tunneladdress' => $o['address'] . '/32', 'serveraddress' => '', 'serverport' => '', 'keepalive' => ''];
            $summary = ['name' => $o['name'], 'address' => $o['address'] . '/32', 'instance' => $instName];
            $plan['managed'][] = ['kind' => 'wg_peer_add', 'key' => $o['key']];
            if ($existing !== null) {
                // Already there (read-back, or a second plan): only the fields this client was made with are compared.
                $diff = policy_apply_fields($existing, ['name' => $o['name'], 'psk' => $o['psk'], 'tunneladdress' => $o['address'] . '/32']);
                $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'wg_peer', 'key' => $o['key'],
                                      'identity' => $o['name'], 'fields' => array_diff_key($diff, ['psk' => 1]), 'object' => $summary];
            } else {
                [$indent, $unit] = policy_dom_child_indent($box);
                policy_dom_insert($box, policy_dom_build($doc, 'client', $fields, ['uuid' => $o['peer_uuid']], $indent, $unit));
                $plan['changes'][] = ['op' => 'create', 'kind' => 'wg_peer', 'key' => $o['key'], 'identity' => $o['name'],
                                      'fields' => [], 'object' => $summary];
            }
            $peers = policy_wg_edit_list(policy_dom_text($inst, 'peers'));
            if (!in_array($o['peer_uuid'], $peers, true)) {
                $before = implode(',', $peers);
                $peers[] = $o['peer_uuid'];
                policy_dom_set($inst, 'peers', implode(',', $peers));
                $plan['changes'][] = ['op' => 'modify', 'kind' => 'wg_server', 'key' => $o['key'] . '__instance', 'identity' => $instName,
                                      'fields' => ['peers' => [count(array_filter(explode(',', $before))) . ' peers', count($peers) . ' peers']],
                                      'object' => ['name' => $instName]];
            }
        }
        $plan['blockers'] = array_values(array_unique($plan['blockers']));
    }
}
