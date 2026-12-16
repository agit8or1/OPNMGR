<?php
/**
 * VPN Manager: edit WireGuard peers that were made by hand on the firewall (not by OPNManager).
 *
 * Peers are read from the firewall's newest configuration backup (OPNsense/wireguard/client/clients/client). Peers
 * OPNManager created (remote-access clients, site-to-site peers: deterministic version-5 uuids, recomputed from the
 * database too) are not listed; they change from their own sections.
 *
 * Editable: enabled, name, allowed IPs (tunneladdress), endpoint address and port, keepalive. Not editable: the keys
 * (public key, preshared key), the instance the peer is attached to, and the instances themselves. Changing an
 * instance's listen port or tunnel address is deliberately not offered: a hand-made instance usually has a hand-made
 * WAN rule for its port, which OPNManager would not move with it, so the tunnel would stop.
 *
 * Every edit is a new revision of the firewall's own template (managed_by = 'vpn_hand_made') with ONE
 * wireguard_peer_edit component, and a deployment planned for that firewall only. It then follows the policy pipeline:
 * plan against the newest backup (refused if the peer is gone or its key changed), approval, apply with a pre-change
 * backup, automatic rollback and read-back verification. Nothing here writes to a firewall directly.
 */

require_once __DIR__ . '/wireguard.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';
require_once __DIR__ . '/../crypto.php';

const VPN_HM_COMPONENT_KEY = 'wg_peer_edit';

if (!function_exists('vpn_hm_peers')) {
    /**
     * Hand-made WireGuard peers in the newest backup.
     * @return array{ok:bool, error:string, peers:array, backup_time:?string}
     */
    function vpn_hm_peers(array $fw): array
    {
        $out = ['ok' => false, 'error' => '', 'peers' => [], 'backup_time' => null];
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $out['error'] = 'No usable configuration backup: ' . $base['error'];
            return $out;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $out['error'] = 'The newest backup is not an OPNsense configuration';
            return $out;
        }
        $out['ok'] = true;
        $out['backup_time'] = $base['backup']['uploaded_at'] ?? ($base['backup']['created_at'] ?? null);
        $root = $doc->documentElement;
        $owned = policy_wg_owned_uuids((int)$fw['id']);
        // Which instance each peer is attached to (instance.peers is a comma list of client uuids).
        $instances = [];
        if ($srv = policy_dom_path($root, 'OPNsense/wireguard/server/servers')) {
            foreach (policy_dom_children($srv, 'server') as $s) {
                foreach (policy_wg_edit_list(policy_dom_text($s, 'peers')) as $u) {
                    $instances[$u][] = (string)policy_dom_text($s, 'name');
                }
            }
        }
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            $uuid = $n->getAttribute('uuid');
            if ($uuid === '' || policy_wg_is_owned($uuid, $owned)) {
                continue;
            }
            $out['peers'][] = [
                'uuid'          => $uuid,
                'name'          => (string)policy_dom_text($n, 'name'),
                'enabled'       => policy_dom_text($n, 'enabled') === '1',
                'tunneladdress' => policy_wg_edit_list(policy_dom_text($n, 'tunneladdress')),
                'serveraddress' => (string)policy_dom_text($n, 'serveraddress'),
                'serverport'    => (string)policy_dom_text($n, 'serverport'),
                'keepalive'     => (string)policy_dom_text($n, 'keepalive'),
                'instances'     => $instances[$uuid] ?? [],
                'pubkey_sha256' => hash('sha256', (string)policy_dom_text($n, 'pubkey')),
            ];
        }
        return $out;
    }

    /** One hand-made peer by uuid, or null. */
    function vpn_hm_peer(array $fw, string $uuid): ?array
    {
        foreach (vpn_hm_peers($fw)['peers'] as $p) {
            if ($p['uuid'] === $uuid) {
                return $p;
            }
        }
        return null;
    }

    /** Form input to values. */
    function vpn_hm_input(array $in): array
    {
        $nets = is_array($in['tunneladdress'] ?? null) ? $in['tunneladdress'] : (preg_split('/[\s,]+/', (string)($in['tunneladdress'] ?? '')) ?: []);
        $ka = trim((string)($in['keepalive'] ?? ''));
        return [
            'enabled'       => !empty($in['enabled']),
            'name'          => trim((string)($in['name'] ?? '')),
            'tunneladdress' => array_values(array_filter(array_map('trim', array_map('strval', $nets)), fn($v) => $v !== '')),
            'serveraddress' => strtolower(trim((string)($in['serveraddress'] ?? ''))),
            'serverport'    => trim((string)($in['serverport'] ?? '')),
            'keepalive'     => $ka === '' ? 0 : (ctype_digit($ka) ? (int)$ka : -1),
        ];
    }

    /**
     * Validate an edit against the newest backup: shape, then the same review the planner runs.
     * @return array{ok:bool, errors:string[], values:array, peer:?array}
     */
    function vpn_hm_validate(array $fw, string $uuid, array $in): array
    {
        $v = vpn_hm_input($in);
        $fail = fn(array $e, ?array $p = null) => ['ok' => false, 'errors' => $e, 'values' => $v, 'peer' => $p];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['Editing hand-made WireGuard peers is available on verified OPNsense firewalls only']);
        }
        $peer = vpn_hm_peer($fw, $uuid);
        if (!$peer) {
            return $fail(['This WireGuard peer is not a hand-made peer in the newest backup of this firewall']);
        }
        $e = policy_wg_edit_check_values($v, $peer['name']);
        if ($e) {
            return $fail($e, $peer);
        }
        $base = policy_base_config((int)$fw['id']);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc) {
            return $fail(['No usable configuration backup'], $peer);
        }
        $r = policy_wg_edit_review($doc->documentElement, $uuid, $peer['pubkey_sha256'], $v, policy_wg_owned_uuids((int)$fw['id']), policy_manager_ips());
        $e = array_merge($r['errors'], $r['blockers']);
        $same = $v['enabled'] === $peer['enabled'] && $v['name'] === $peer['name'] && $v['serveraddress'] === $peer['serveraddress']
            && $v['serverport'] === $peer['serverport'] && (string)($v['keepalive'] ?: '') === $peer['keepalive']
            && array_map('policy_wg_edit_canon', $v['tunneladdress']) === array_map('policy_wg_edit_canon', $peer['tunneladdress']);
        if (!$e && $same) {
            $e[] = 'Nothing was changed';
        }
        return ['ok' => !$e, 'errors' => $e, 'values' => $v, 'peer' => $peer];
    }

    /** The firewall's own template for hand-made edits, created on first use. */
    function vpn_hm_template(array $fw): int
    {
        $name = 'VPN hand-made edits: firewall #' . (int)$fw['id'];
        $q = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_hand_made' AND name = ?");
        $q->execute([$name]);
        $tid = (int)$q->fetchColumn();
        if (!$tid) {
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_hand_made')")
                ->execute([$name, 'Edits of hand-made VPN tunnels (WireGuard peers, IPsec, OpenVPN) on ' . $fw['hostname'] . '. Made from the firewall\'s VPN tab; not edited here.', policy_actor()]);
            $tid = (int)db()->lastInsertId();
        }
        return $tid;
    }

    /**
     * Plan an edit of one hand-made peer.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function vpn_hm_edit(array $fw, string $uuid, array $in): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $val = vpn_hm_validate($fw, $uuid, $in);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $v = $val['values'];
        $p = $val['peer'];
        $content = ['variables' => [], 'components' => [[
            'key' => VPN_HM_COMPONENT_KEY, 'type' => 'wireguard_peer_edit', 'firewall_id' => (int)$fw['id'], 'peer_uuid' => $uuid,
            'pubkey_sha256' => $p['pubkey_sha256'], 'previous_name' => $p['name'], 'enabled' => $v['enabled'], 'name' => $v['name'],
            'tunneladdress' => $v['tunneladdress'], 'serveraddress' => $v['serveraddress'], 'serverport' => $v['serverport'],
            'keepalive' => $v['keepalive'],
        ]]];
        try {
            $tid = vpn_hm_template($fw);
        } catch (Throwable $e) {
            error_log('vpn_hm_edit: ' . $e->getMessage());
            return $fail(['The edit could not be saved']);
        }
        $r = vpn_hm_publish($fw, $tid, $content, "Hand-made WireGuard peer: edit {$p['name']}");
        $before = ['enabled' => $p['enabled'], 'name' => $p['name'], 'allowed_ips' => $p['tunneladdress'],
                   'endpoint' => $p['serveraddress'] . ($p['serverport'] !== '' ? ':' . $p['serverport'] : ''), 'keepalive' => $p['keepalive']];
        $after = ['enabled' => $v['enabled'], 'name' => $v['name'], 'allowed_ips' => $v['tunneladdress'],
                  'endpoint' => $v['serveraddress'] . ($v['serverport'] !== '' ? ':' . $v['serverport'] : ''), 'keepalive' => $v['keepalive'] ? (string)$v['keepalive'] : ''];
        $changed = array_keys(array_filter($after, fn($x, $k) => $x !== $before[$k], ARRAY_FILTER_USE_BOTH));
        audit_log('vpn.hand_made.edit', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "Hand-made WireGuard peer {$p['name']} on {$fw['hostname']}: edit planned (" . implode(', ', $changed) . ')',
            'metadata' => ['peer_uuid' => $uuid, 'before' => $before, 'after' => $after, 'deployment_id' => $r['deployment_id']]]);
        return $r;
    }

    /**
     * Publish a one-component revision of the firewall's hand-made template and plan its deployment on that firewall.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function vpn_hm_publish(array $fw, int $tid, array $content, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok'] && !empty($draft['id'])) {
            // A stale draft (an interrupted earlier edit) is replaced: drafts of this template are never edited by hand.
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
        }
        if (!$draft['ok']) {
            return $fail([$draft['error'] ?? 'The revision could not be created']);
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) {
            return $fail($pub['errors']);
        }
        $dep = policy_deployment_create((int)$draft['id'], [(int)$fw['id']], $why);
        return $dep['ok'] ? ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']]
                          : $fail([$dep['error']]);
    }

    /**
     * WireGuard instances made by hand on the firewall that a client can be added to (newest backup), each with the
     * address the next client would get. An instance whose peers all have an endpoint is a site-to-site link, not a
     * remote-access server, and is left out (site_to_site_skipped counts them).
     *
     * Every other instance is listed in 'others' with why no client can be added to it here: 'managed' (OPNManager's
     * own), 'site_to_site', 'disabled' or 'no_key'.
     *
     * @return array{ok:bool, error:string, instances:array, others:array, site_to_site_skipped:int, lan_networks:string[], backup_time:?string}
     */
    function vpn_hm_instances(array $fw): array
    {
        $out = ['ok' => false, 'error' => '', 'instances' => [], 'others' => [], 'site_to_site_skipped' => 0, 'lan_networks' => [], 'backup_time' => null];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            $out['error'] = 'Adding clients to hand-made WireGuard instances is available on verified OPNsense firewalls only';
            return $out;
        }
        $base = policy_base_config((int)$fw['id']);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $out['error'] = 'No usable configuration backup' . ($base['ok'] ? '' : ': ' . $base['error']);
            return $out;
        }
        $root = $doc->documentElement;
        $out['ok'] = true;
        $out['backup_time'] = $base['backup']['uploaded_at'] ?? ($base['backup']['created_at'] ?? null);
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $ip = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if ($i->nodeName !== 'wan' && $i->nodeName !== 'lo0' && policy_dom_text($i, 'enable') === '1'
                    && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits) && (int)$bits >= 8 && (int)$bits <= 30) {
                    $out['lan_networks'][] = long2ip(ip2long($ip) & ((~0 << (32 - (int)$bits)) & 0xFFFFFFFF)) . '/' . $bits;
                }
            }
        }
        $out['lan_networks'] = array_values(array_unique($out['lan_networks']));
        $owned = policy_wg_owned_uuids((int)$fw['id']);
        $clients = [];
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            $clients[$n->getAttribute('uuid')] = $n;
        }
        $srv = policy_dom_path($root, 'OPNsense/wireguard/server/servers');
        foreach ($srv ? policy_dom_children($srv, 'server') : [] as $s) {
            $uuid = $s->getAttribute('uuid');
            $pub = (string)policy_dom_text($s, 'pubkey');
            $peers = array_values(array_filter(policy_wg_edit_list(policy_dom_text($s, 'peers')), fn($u) => isset($clients[$u])));
            $withEndpoint = count(array_filter($peers, fn($u) => trim((string)policy_dom_text($clients[$u], 'serveraddress')) !== ''));
            $other = fn(string $why) => ['uuid' => $uuid, 'name' => (string)policy_dom_text($s, 'name'), 'port' => (int)policy_dom_text($s, 'port'),
                                         'peer_count' => count($peers), 'reason' => $why];
            if ($uuid === '') {
                continue;
            }
            if (policy_wg_is_owned($uuid, $owned)) {
                $out['others'][] = $other('managed');
                continue;
            }
            if (policy_dom_text($s, 'enabled') !== '1') {
                $out['others'][] = $other('disabled');
                continue;
            }
            if (!vpn_wg_valid_key($pub)) {
                $out['others'][] = $other('no_key');
                continue;
            }
            if ($peers && $withEndpoint === count($peers)) {
                $out['site_to_site_skipped']++;
                $out['others'][] = $other('site_to_site');
                continue;
            }
            $addrs = policy_wg_edit_list(policy_dom_text($s, 'tunneladdress'));
            $pool = vpn_hm_pool($addrs);
            $out['instances'][] = [
                'uuid' => $uuid, 'name' => (string)policy_dom_text($s, 'name'), 'port' => (int)policy_dom_text($s, 'port'),
                'addresses' => $addrs, 'pool' => $pool, 'pubkey' => $pub, 'pubkey_sha256' => hash('sha256', $pub),
                'peer_count' => count($peers), 'peer_dns' => trim((string)policy_dom_text($s, 'peer_dns')),
                'next_address' => $pool ? vpn_hm_next_address($root, $s, $pool) : null,
            ];
        }
        return $out;
    }

    /** One hand-made instance a client can be added to, or null. */
    function vpn_hm_instance(array $fw, string $uuid): ?array
    {
        foreach (vpn_hm_instances($fw)['instances'] as $i) {
            if ($i['uuid'] === $uuid) {
                return $i;
            }
        }
        return null;
    }

    /**
     * The client network of an instance: its first IPv4 tunnel address's network, or the /24 around it when the
     * address has no prefix or a host prefix (OPNsense accepts "10.10.50.1" on its own). Null without IPv4.
     */
    function vpn_hm_pool(array $addresses): ?string
    {
        foreach ($addresses as $a) {
            [$ip, $bits] = array_pad(explode('/', $a, 2), 2, null);
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                continue;
            }
            $p = ($bits === null || !ctype_digit($bits) || (int)$bits > 30 || (int)$bits < 16) ? 24 : (int)$bits;
            $mask = (~0 << (32 - $p)) & 0xFFFFFFFF;
            return long2ip(ip2long($ip) & $mask) . '/' . $p;
        }
        return null;
    }

    /** The first address of the pool that no peer, interface or instance address uses; null when none is left. */
    function vpn_hm_next_address(DOMElement $root, DOMElement $instance, string $pool): ?string
    {
        [$net, $p] = explode('/', $pool);
        $first = ip2long($net) + 1;
        $last = (ip2long($net) | (~((~0 << (32 - (int)$p)) & 0xFFFFFFFF) & 0xFFFFFFFF)) - 1;
        $mgr = policy_manager_ips();
        for ($i = $first; $i <= $last && $i - $first < 4096; $i++) {
            $ip = long2ip($i);
            if (!policy_wg_add_address_problems($root, $instance, $ip, $mgr)) {
                return $ip;
            }
        }
        return null;
    }

    /** Form input for a new client. */
    function vpn_hm_add_input(array $in): array
    {
        $dns = preg_split('/[\s,]+/', trim((string)($in['dns'] ?? ''))) ?: [];
        return [
            'name'     => trim((string)($in['name'] ?? '')),
            'address'  => trim((string)($in['address'] ?? '')),
            'endpoint' => strtolower(trim((string)($in['endpoint'] ?? ''))),
            'access'   => ($in['access'] ?? 'full') === 'split' ? 'split' : 'full',
            'dns'      => array_values(array_filter($dns, fn($v) => $v !== '')),
        ];
    }

    /**
     * Add a client to a hand-made WireGuard instance: new keys, a revision of the firewall's hand-made template with one
     * wireguard_peer_add component, and a deployment. The client's configuration (with its private key) is returned
     * once and never stored; the pre-shared key is stored encrypted for the planner.
     *
     * @return array{ok:bool, errors:string[], config:string, address:string, deployment_id:int}
     */
    function vpn_hm_add_client(array $fw, string $instanceUuid, array $in): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'config' => '', 'address' => '', 'deployment_id' => 0];
        $v = vpn_hm_add_input($in);
        $list = vpn_hm_instances($fw);
        $inst = null;
        foreach ($list['instances'] as $i) {
            if ($i['uuid'] === $instanceUuid) { $inst = $i; }
        }
        if (!$inst) {
            return $fail(['This WireGuard instance is not a hand-made instance a client can be added to (newest backup of this firewall)']);
        }
        $e = [];
        if (!policy_wg_edit_valid_name($v['name'])) {
            $e[] = "Client name: letters, digits, '.', '_' and '-', 64 at most (no spaces)";
        }
        if ($v['address'] === '') {
            $v['address'] = (string)$inst['next_address'];
        }
        if (!policy_wg_add_valid_host($v['address'])) {
            $e[] = $v['address'] === '' ? 'No free address is left in ' . ($inst['pool'] ?? "the instance's network") . '; enter one'
                                        : "Tunnel address '{$v['address']}' is not an IPv4 address";
        }
        if ($v['endpoint'] === '' || (!policy_valid_ip($v['endpoint']) && !policy_valid_hostname($v['endpoint']))) {
            $e[] = 'Endpoint: the address or host name clients connect to';
        }
        if (count($v['dns']) > 3) {
            $e[] = 'DNS: at most three servers';
        }
        foreach ($v['dns'] as $d) {
            if (!filter_var($d, FILTER_VALIDATE_IP)) { $e[] = "DNS server '{$d}' is not an IP address"; }
        }
        $base = policy_base_config((int)$fw['id']);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc) {
            $e[] = 'No usable configuration backup';
        }
        if ($e) {
            return $fail($e);
        }
        $root = $doc->documentElement;
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            if (strcasecmp((string)policy_dom_text($n, 'name'), $v['name']) === 0) {
                $e[] = "A WireGuard peer named '{$v['name']}' already exists on this firewall";
            }
        }
        $e = array_merge($e, policy_wg_add_address_problems($root, policy_wg_add_find_instance($root, $instanceUuid), $v['address'], policy_manager_ips()));
        if ($e) {
            return $fail($e);
        }
        $keys = vpn_wg_keypair();
        $psk = vpn_wg_psk();
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $peerUuid = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
        try {
            $enc = opnmgr_encrypt($psk);
            db()->prepare('INSERT INTO vpn_hand_made_secrets (firewall_id, tunnel_ref, secret_enc, created_by) VALUES (?,?,?,?)')
                ->execute([(int)$fw['id'], 'wg:' . $peerUuid, $enc, policy_actor()]);
            $sid = (int)db()->lastInsertId();
            $tid = vpn_hm_template($fw);
        } catch (Throwable $ex) {
            error_log('vpn_hm_add_client: ' . get_class($ex));
            return $fail(['The client could not be saved']);
        }
        $content = ['variables' => [], 'components' => [[
            'key' => 'wg_peer_add', 'type' => 'wireguard_peer_add', 'firewall_id' => (int)$fw['id'], 'instance_uuid' => $instanceUuid,
            'instance_pubkey_sha256' => $inst['pubkey_sha256'], 'peer_uuid' => $peerUuid, 'name' => $v['name'], 'pubkey' => $keys['public'],
            'address' => $v['address'], 'psk_secret_id' => $sid, 'psk_sha256' => hash('sha256', (string)$enc),
        ]]];
        $r = vpn_hm_publish($fw, $tid, $content, "Hand-made WireGuard instance {$inst['name']}: add client {$v['name']}");
        $allowed = $v['access'] === 'full' ? ['0.0.0.0/0', '::/0'] : array_values(array_unique(array_merge($inst['pool'] ? [$inst['pool']] : [], $list['lan_networks'])));
        $config = $r['ok'] ? vpn_hm_client_config($inst, $v, $keys['private'], $psk, $allowed) : '';
        audit_log('vpn.hand_made.client_add', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "WireGuard client {$v['name']} ({$v['address']}) added to hand-made instance {$inst['name']} on {$fw['hostname']}: planned",
            'metadata' => ['instance_uuid' => $instanceUuid, 'peer_uuid' => $peerUuid, 'public_key' => $keys['public'], 'access' => $v['access'],
                           'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'config' => $config, 'address' => $v['address'], 'deployment_id' => $r['deployment_id']];
    }

    /** wg-quick configuration for a client of a hand-made instance. Contains the private key: shown once. */
    function vpn_hm_client_config(array $inst, array $v, string $private, string $psk, array $allowed): string
    {
        $host = filter_var($v['endpoint'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '[' . $v['endpoint'] . ']' : $v['endpoint'];
        $lines = ['[Interface]', '# ' . $v['name'] . ' (OPNManager)', 'PrivateKey = ' . $private, 'Address = ' . $v['address'] . '/32'];
        if ($v['dns']) {
            $lines[] = 'DNS = ' . implode(', ', $v['dns']);
        }
        array_push($lines, '', '[Peer]', 'PublicKey = ' . $inst['pubkey'], 'PresharedKey = ' . $psk,
                   'Endpoint = ' . $host . ':' . (int)$inst['port'], 'AllowedIPs = ' . implode(', ', $allowed), 'PersistentKeepalive = 25');
        return implode("\n", $lines) . "\n";
    }

    /** The newest deployment of the firewall's hand-made template, or null. */
    function vpn_hm_last_deployment(array $fw): ?array
    {
        $q = db()->prepare("SELECT d.id, d.status FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id
                             WHERE t.managed_by = 'vpn_hand_made' AND t.name = ? ORDER BY d.id DESC LIMIT 1");
        $q->execute(['VPN hand-made edits: firewall #' . (int)$fw['id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
