<?php
/**
 * Policy rendering for edits of hand-made WireGuard peers (VPN Manager).
 *
 * A wireguard_peer_edit component names ONE existing peer (OPNsense/wireguard/client/clients/client) by its uuid and
 * sets six of its fields: enabled, name, tunneladdress (allowed IPs), serveraddress, serverport and keepalive. Nothing
 * else is written: not the keys (pubkey, psk), not the instances, not other peers, no aliases or rules. The planner
 * refuses when the uuid is not in the configuration being planned, when the peer belongs to OPNManager (it is changed
 * from its own feature), or when the peer's public key differs from the one recorded when the edit was made (the
 * object behind the uuid was replaced on the firewall).
 *
 * Networks added to the allowed IPs are checked against the configuration: no default route, no overlap with this
 * firewall's interface networks, with another enabled peer's allowed IPs, with the manager's or the WAN address, or
 * with the peer's own endpoint. Entries already present are kept as they are ("unless it was already so").
 */

if (!function_exists('policy_wg_edit_net_parse')) {
    /** [binary network, prefix, family bits] for an address or CIDR (v4 or v6), or null. */
    function policy_wg_edit_net_parse(string $net): ?array
    {
        [$ip, $bits] = array_pad(explode('/', trim($net), 2), 2, null);
        $bin = @inet_pton((string)$ip);
        if ($bin === false) {
            return null;
        }
        $max = strlen($bin) * 8;
        $p = $bits === null ? $max : (ctype_digit($bits) ? (int)$bits : -1);
        if ($p < 0 || $p > $max) {
            return null;
        }
        return [$bin, $p, $max];
    }

    /** True when two networks (v4 or v6) overlap; networks of different families never do. */
    function policy_wg_edit_overlaps(string $a, string $b): bool
    {
        $x = policy_wg_edit_net_parse($a);
        $y = policy_wg_edit_net_parse($b);
        if (!$x || !$y || $x[2] !== $y[2]) {
            return false;
        }
        $p = min($x[1], $y[1]);
        for ($i = 0; $i < $p; $i++) {
            $bx = (ord($x[0][intdiv($i, 8)]) >> (7 - $i % 8)) & 1;
            $by = (ord($y[0][intdiv($i, 8)]) >> (7 - $i % 8)) & 1;
            if ($bx !== $by) {
                return false;
            }
        }
        return true;
    }

    /** Canonical text of a network, so "10.0.0.0/24" and "10.0.0.0/24 " compare equal and hosts get their /32 or /128. */
    function policy_wg_edit_canon(string $net): string
    {
        $x = policy_wg_edit_net_parse($net);
        return $x ? inet_ntop($x[0]) . '/' . $x[1] : strtolower(trim($net));
    }

    /** The allowed-IPs list of a tunneladdress field. */
    function policy_wg_edit_list(?string $field): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string)$field)), fn($v) => $v !== ''));
    }

    /**
     * Whether a uuid was made by OPNManager: every object the policy pipeline creates has a deterministic version-5
     * uuid (policy_uuid()), and the uuids of this firewall's remote-access servers and clients and site-to-site links
     * are recomputed from the database. OPNsense itself creates version-4 uuids.
     */
    function policy_wg_owned_uuids(int $firewallId): array
    {
        $own = [];
        try {
            $q = db()->prepare('SELECT id, template_id FROM vpn_wg_servers WHERE firewall_id = ?');
            $q->execute([$firewallId]);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $s) {
                $tpl = (int)$s['template_id'];
                $own[policy_uuid($tpl, 'wg_ra')] = true;
                $p = db()->prepare('SELECT id FROM vpn_wg_peers WHERE server_id = ?');
                $p->execute([(int)$s['id']]);
                foreach ($p->fetchAll(PDO::FETCH_COLUMN) as $pid) { $own[policy_uuid($tpl, 'wg_ra__peer' . (int)$pid)] = true; }
            }
        } catch (Throwable $e) {
            // Remote access tables missing (old schema): nothing of that kind can exist.
        }
        try {
            $q = db()->prepare('SELECT id, template_id FROM vpn_wg_links WHERE a_firewall_id = ? OR b_firewall_id = ?');
            $q->execute([$firewallId, $firewallId]);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $l) {
                $key = 'wg_s2s_' . (int)$l['id'];
                $own[policy_uuid((int)$l['template_id'], $key)] = true;
                $own[policy_uuid((int)$l['template_id'], $key . '__peer')] = true;
            }
        } catch (Throwable $e) {
        }
        return $own;
    }

    function policy_wg_is_owned(string $uuid, array $owned): bool
    {
        return isset($owned[$uuid]) || (bool)preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $uuid);
    }

    /** The peer node with this uuid, or null. */
    function policy_wg_edit_find(DOMElement $root, string $uuid): ?DOMElement
    {
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            if ($n->getAttribute('uuid') === $uuid) {
                return $n;
            }
        }
        return null;
    }

    /** OPNsense's mask for WireGuard object names. */
    function policy_wg_edit_valid_name(string $n): bool
    {
        return (bool)preg_match('/^[0-9A-Za-z._\-]{1,64}$/', $n);
    }

    /**
     * Shape of the editable values (no configuration needed).
     * @param array $v enabled(bool) name tunneladdress(list) serveraddress serverport keepalive(int)
     * @return string[] errors
     */
    function policy_wg_edit_check_values(array $v, string $currentName = ''): array
    {
        $e = [];
        $name = (string)($v['name'] ?? '');
        if ($name !== $currentName && !policy_wg_edit_valid_name($name)) {
            $e[] = "Name '{$name}': letters, digits, '.', '_' and '-', 64 at most (no spaces)";
        }
        $nets = (array)($v['tunneladdress'] ?? []);
        if (!$nets) { $e[] = 'Allowed IPs: at least one address or network'; }
        if (count($nets) > 64) { $e[] = 'Allowed IPs: at most 64 entries'; }
        $seen = [];
        foreach ($nets as $n) {
            $n = (string)$n;
            if (!policy_valid_cidr($n) && !policy_valid_ip($n)) {
                $e[] = "Allowed IPs: '{$n}' is not an address or a network-aligned CIDR";
            } elseif (isset($seen[policy_wg_edit_canon($n)])) {
                $e[] = "Allowed IPs: '{$n}' is listed twice";
            }
            $seen[policy_wg_edit_canon($n)] = true;
        }
        $host = (string)($v['serveraddress'] ?? '');
        $port = (string)($v['serverport'] ?? '');
        if ($host !== '' && !policy_valid_ip($host) && !policy_valid_hostname($host)) { $e[] = "Endpoint address '{$host}' is not an IP address or host name"; }
        if ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) { $e[] = "Endpoint port '{$port}' must be 1 to 65535"; }
        if ($port !== '' && $host === '') { $e[] = 'An endpoint port needs an endpoint address'; }
        $ka = $v['keepalive'] ?? 0;
        if (!is_int($ka) || $ka < 0 || $ka > 86400) { $e[] = 'Keepalive must be 0 (off) to 86400 seconds'; }
        return $e;
    }

    /**
     * Check a proposed edit against a configuration: the peer exists, is hand-made, still has the recorded key, and
     * newly added allowed IPs do not take over traffic that belongs elsewhere.
     *
     * @return array{errors:string[], blockers:string[], node:?DOMElement}
     */
    function policy_wg_edit_review(DOMElement $root, string $uuid, string $pubkeySha256, array $v, array $owned, array $managerIps): array
    {
        $out = ['errors' => [], 'blockers' => [], 'node' => null];
        $node = policy_wg_edit_find($root, $uuid);
        if ($node === null) {
            $out['errors'][] = "The WireGuard peer {$uuid} is not in this firewall's configuration (it was removed or the backup is older than the edit); nothing was changed";
            return $out;
        }
        if (policy_wg_is_owned($uuid, $owned)) {
            $out['errors'][] = 'This WireGuard peer was created by OPNManager; change it from the remote-access or site-to-site section instead';
            return $out;
        }
        if (!hash_equals($pubkeySha256, hash('sha256', (string)policy_dom_text($node, 'pubkey')))) {
            $out['errors'][] = 'The public key of this peer changed on the firewall after the edit was made; open the edit again';
            return $out;
        }
        $out['node'] = $node;
        $label = (string)policy_dom_text($node, 'name');
        $current = array_map('policy_wg_edit_canon', policy_wg_edit_list(policy_dom_text($node, 'tunneladdress')));
        $currentHost = (string)policy_dom_text($node, 'serveraddress');
        $added = array_values(array_filter((array)$v['tunneladdress'], fn($n) => !in_array(policy_wg_edit_canon((string)$n), $current, true)));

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
        $others = [];
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            if ($n->getAttribute('uuid') === $uuid || policy_dom_text($n, 'enabled') !== '1') { continue; }
            foreach (policy_wg_edit_list(policy_dom_text($n, 'tunneladdress')) as $a) { $others[] = [$a, (string)policy_dom_text($n, 'name')]; }
        }
        foreach ($added as $net) {
            $p = policy_wg_edit_net_parse((string)$net);
            if ($p && $p[1] === 0) {
                $out['blockers'][] = "{$label}: {$net} is a default route; it would send all traffic of this firewall into the tunnel. Only a peer that already has one may keep it";
                continue;
            }
            foreach ($own as $ifName => $o) {
                if (policy_wg_edit_overlaps((string)$net, $o)) {
                    $out['blockers'][] = "{$label}: {$net} overlaps this firewall's {$ifName} network ({$o}); traffic for it would be routed into the tunnel";
                }
            }
            foreach ($others as [$a, $who]) {
                if (policy_wg_edit_overlaps((string)$net, $a)) {
                    $out['blockers'][] = "{$label}: {$net} overlaps {$a}, which the WireGuard peer '{$who}' on this firewall already routes";
                }
            }
            foreach (array_merge($managerIps, $wan) as $addr) {
                if (filter_var($addr, FILTER_VALIDATE_IP) && policy_wg_edit_overlaps((string)$net, $addr)) {
                    $out['blockers'][] = "{$label}: {$net} contains {$addr} (the manager or this firewall's WAN address); routing it into the tunnel could cut management off";
                }
            }
        }
        $host = (string)$v['serveraddress'];
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            foreach ((array)$v['tunneladdress'] as $net) {
                $isNew = !in_array(policy_wg_edit_canon((string)$net), $current, true) || $host !== $currentHost;
                if ($isNew && policy_wg_edit_overlaps((string)$net, $host)) {
                    $out['blockers'][] = "{$label}: {$net} contains the peer's own endpoint {$host}; the tunnel would route itself into the tunnel and never come up";
                }
            }
        }
        $out['blockers'] = array_values(array_unique($out['blockers']));
        return $out;
    }

    /** The values a component asks for, normalised as policy_wg_edit_check_values() expects. */
    function policy_wg_edit_values(array $s): array
    {
        return [
            'enabled'       => !empty($s['enabled']),
            'name'          => (string)($s['name'] ?? ''),
            'tunneladdress' => array_values(array_map('strval', (array)($s['tunneladdress'] ?? []))),
            'serveraddress' => strtolower((string)($s['serveraddress'] ?? '')),
            'serverport'    => (string)($s['serverport'] ?? ''),
            'keepalive'     => (int)($s['keepalive'] ?? 0),
        ];
    }

    /** The six fields as OPNsense stores them. */
    function policy_wg_edit_fields(array $v): array
    {
        return [
            'enabled'       => $v['enabled'] ? '1' : '0',
            'name'          => $v['name'],
            'tunneladdress' => implode(',', $v['tunneladdress']),
            'serveraddress' => $v['serveraddress'],
            'serverport'    => $v['serverport'],
            'keepalive'     => $v['keepalive'] > 0 ? (string)$v['keepalive'] : '',
        ];
    }

    /** Concrete object for a wireguard_peer_edit component: only on the firewall the edit was made for. */
    function policy_wg_peer_edit_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this edit was made for another firewall and cannot be deployed here";
            return [];
        }
        $uuid = (string)($s['peer_uuid'] ?? '');
        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $uuid)) {
            $errors[] = "{$where}: '{$uuid}' is not a peer uuid";
            return [];
        }
        $sha = (string)($s['pubkey_sha256'] ?? '');
        if (!preg_match('/^[0-9a-f]{64}$/', $sha)) {
            $errors[] = "{$where}: the recorded public key fingerprint is missing";
            return [];
        }
        $v = policy_wg_edit_values($s);
        foreach (policy_wg_edit_check_values($v, (string)($s['previous_name'] ?? '')) as $e) {
            $errors[] = "{$where}: {$e}";
        }
        if ($errors) {
            return [];
        }
        return [['kind' => 'wg_peer_edit', 'key' => (string)$c['key'], 'origin' => (string)$c['key'], 'uuid' => $uuid,
                 'pubkey_sha256' => $sha, 'values' => $v]];
    }

    /** Modify exactly the named peer; refuse (plan error) when it is missing, managed or replaced. */
    function policy_plan_wg_peer_edit(DOMElement $root, array $objects, array &$plan, array $ctx): void
    {
        $edits = array_values(array_filter($objects, fn($o) => $o['kind'] === 'wg_peer_edit'));
        if (!$edits) {
            return;
        }
        $owned = policy_wg_owned_uuids((int)($ctx['firewall_id'] ?? 0));
        foreach ($edits as $o) {
            $r = policy_wg_edit_review($root, $o['uuid'], $o['pubkey_sha256'], $o['values'], $owned, (array)($ctx['manager_ips'] ?? []));
            $plan['errors'] = array_merge($plan['errors'], $r['errors']);
            $plan['blockers'] = array_merge($plan['blockers'], $r['blockers']);
            if ($r['node'] === null) {
                continue;
            }
            $diff = policy_apply_fields($r['node'], policy_wg_edit_fields($o['values']));
            $plan['managed'][] = ['kind' => 'wg_peer_edit', 'key' => $o['key']];
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'wg_peer', 'key' => $o['key'],
                                  'identity' => $o['values']['name'], 'fields' => $diff,
                                  'object' => ['uuid' => $o['uuid'], 'name' => $o['values']['name'], 'allowed_ips' => implode(',', $o['values']['tunneladdress'])]];
        }
    }
}
