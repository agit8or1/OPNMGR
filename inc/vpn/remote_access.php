<?php
/**
 * VPN Manager, increment 1 (3.95.0): WireGuard remote access, configured from each firewall's VPN tab.
 *
 * Every change (set up, add a client, revoke, rotate, remove) is a new published revision of the firewall's own
 * policy template (managed_by = 'vpn_remote_access') plus a deployment planned for that firewall only. The change
 * then follows the policy pipeline: plan against the newest backup, approval (template.approve), apply
 * (template.apply) with a pre-change backup, automatic rollback and read-back verification. Nothing here writes to
 * a firewall directly.
 *
 * Secrets: the server's private key and the preshared keys are stored encrypted; a client's private key exists only
 * in the configuration returned once by vpn_ra_add_client() / vpn_ra_rotate_client() and is never stored or logged.
 */

require_once __DIR__ . '/wireguard.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_RA_COMPONENT_KEY = 'wg_ra';

if (!function_exists('vpn_ra_server')) {
    function vpn_ra_server(int $firewallId): ?array
    {
        $q = db()->prepare("SELECT * FROM vpn_wg_servers WHERE firewall_id = ? AND status = 'active'");
        $q->execute([$firewallId]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function vpn_ra_clients(int $serverId, bool $withRevoked = false): array
    {
        $q = db()->prepare('SELECT id, server_id, name, owner, tunnel_ip, public_key, status, key_version, created_by, created_at,
                                   rotated_at, revoked_at, revoked_by
                              FROM vpn_wg_peers WHERE server_id = ?' . ($withRevoked ? '' : " AND status = 'active'") . '
                             ORDER BY status, name');
        $q->execute([$serverId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Suggested settings for a new server, from the firewall's newest configuration backup: a free port, a tunnel
     * network that overlaps no interface or WireGuard instance, the WAN address, and the LAN networks.
     */
    function vpn_ra_suggest(array $fw): array
    {
        $out = ['name' => 'RemoteAccess', 'listen_port' => 51820, 'tunnel_cidr' => '10.66.0.0/24', 'endpoint_host' => '',
                'peer_dns' => '', 'access_mode' => 'split', 'allowed_networks' => [], 'wan_interface' => 'wan', 'notes' => []];
        $out['endpoint_host'] = firewall_wan_address($fw);
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $out['notes'][] = 'No usable configuration backup yet, so nothing was checked against the firewall: ' . ($base['error'] ?? '');
            return $out;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc) {
            return $out;
        }
        $root = $doc->documentElement;
        $usedNets = [];
        $usedPorts = [];
        $lans = [];
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $ip = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) {
                    $mask = (~0 << (32 - (int)$bits)) & 0xFFFFFFFF;
                    $net = long2ip(ip2long($ip) & $mask) . '/' . $bits;
                    $usedNets[] = $net;
                    $dev = (string)policy_dom_text($i, 'if');
                    if ($i->nodeName !== 'wan' && policy_dom_text($i, 'enable') !== null && !str_starts_with($dev, 'wg')
                        && !str_starts_with($dev, 'lo') && !str_starts_with($ip, '127.')) {
                        $lans[] = $net;
                        if ($out['peer_dns'] === '') { $out['peer_dns'] = $ip; }
                    }
                }
            }
        }
        if ($wgServers = policy_dom_path($root, 'OPNsense/wireguard/server/servers')) {
            foreach (policy_dom_children($wgServers, 'server') as $n) {
                $usedPorts[] = (int)policy_dom_text($n, 'port');
                foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'tunneladdress')))) as $t) {
                    if (!str_contains($t, ':')) { $usedNets[] = $t; }
                }
            }
        }
        while (in_array($out['listen_port'], $usedPorts, true)) {
            $out['listen_port']++;
        }
        for ($i = 66; $i < 250; $i++) {
            $cand = "10.{$i}.0.0/24";
            if (!array_filter($usedNets, fn($n) => vpn_wg_overlaps($cand, $n))) {
                $out['tunnel_cidr'] = $cand;
                break;
            }
        }
        $out['allowed_networks'] = $lans;
        if (!policy_dom_path($root, 'OPNsense/wireguard/server')) {
            $out['notes'][] = 'WireGuard has never been configured on this firewall. Open VPN > WireGuard on it once and save, '
                . 'then take a new backup: the plan is blocked until then.';
        }
        return $out;
    }

    /** Validate server settings from a form. @return array{ok:bool, errors:string[], values:array} */
    function vpn_ra_validate_server(array $in): array
    {
        $e = [];
        $v = [
            'name' => trim((string)($in['name'] ?? '')),
            'listen_port' => (int)($in['listen_port'] ?? 0),
            'tunnel_cidr' => trim((string)($in['tunnel_cidr'] ?? '')),
            'endpoint_host' => strtolower(trim((string)($in['endpoint_host'] ?? ''))),
            'peer_dns' => implode(',', array_filter(array_map('trim', preg_split('/[\s,]+/', (string)($in['peer_dns'] ?? '')) ?: []))),
            'access_mode' => ($in['access_mode'] ?? 'split') === 'full' ? 'full' : 'split',
            'allowed_networks' => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', (string)($in['allowed_networks'] ?? '')) ?: []))),
            'wan_interface' => trim((string)($in['wan_interface'] ?? 'wan')) ?: 'wan',
            'keepalive' => (int)($in['keepalive'] ?? 25),
        ];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        if ($v['listen_port'] < 1024 || $v['listen_port'] > 65535) { $e[] = 'Listen port: 1024 to 65535'; }
        if (!vpn_wg_pool($v['tunnel_cidr'])) { $e[] = 'Tunnel network: a private IPv4 network from /16 to /29, e.g. 10.66.0.0/24'; }
        if (!policy_valid_ip($v['endpoint_host']) && !policy_valid_hostname($v['endpoint_host'])) {
            $e[] = 'Endpoint: the address or DNS name clients connect to';
        }
        foreach (array_filter(explode(',', $v['peer_dns'])) as $d) {
            if (!policy_valid_ip($d)) { $e[] = "Client DNS: '{$d}' is not an IP address"; }
        }
        if ($v['access_mode'] === 'split') {
            if (!$v['allowed_networks']) { $e[] = 'Split tunnel: list at least one network clients may reach'; }
            foreach ($v['allowed_networks'] as $n) {
                if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $e[] = "Allowed network '{$n}' is not a network-aligned CIDR or address"; }
            }
        } else {
            $v['allowed_networks'] = [];
        }
        if (!policy_valid_iface_key($v['wan_interface'])) { $e[] = 'WAN interface: an interface key such as wan'; }
        if ($v['keepalive'] < 0 || $v['keepalive'] > 600) { $e[] = 'Keepalive: 0 to 600 seconds'; }
        return ['ok' => !$e, 'errors' => $e, 'values' => $v];
    }

    /** Revision content for the server as it is in the database now (active clients only, no secrets). */
    function vpn_ra_content(array $srv): array
    {
        $peers = array_map(fn($p) => ['id' => (int)$p['id'], 'name' => $p['name'], 'tunnel_ip' => $p['tunnel_ip'],
                                      'public_key' => $p['public_key'], 'key_version' => (int)$p['key_version']],
                           vpn_ra_clients((int)$srv['id']));
        return ['variables' => [], 'components' => [[
            'key' => VPN_RA_COMPONENT_KEY, 'type' => 'wireguard_remote_access',
            'server_id' => (int)$srv['id'], 'name' => $srv['name'], 'listen_port' => (string)$srv['listen_port'],
            'tunnel_cidr' => $srv['tunnel_cidr'], 'endpoint_host' => $srv['endpoint_host'], 'peer_dns' => (string)$srv['peer_dns'],
            'access_mode' => $srv['access_mode'], 'allowed_networks' => json_decode((string)$srv['allowed_networks'], true) ?: [],
            'wan_interface' => $srv['wan_interface'], 'keepalive' => (int)$srv['keepalive'],
            'server_public_key' => $srv['public_key'], 'peers' => $peers,
        ]]];
    }

    /**
     * Publish a revision of the firewall's remote-access template from the current database state and plan a
     * deployment to that firewall. Removal publishes a revision flagged removed, which renders nothing.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function vpn_ra_publish(array $srv, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $tid = (int)$srv['template_id'];
        $content = vpn_ra_content($srv);
        if ($srv['status'] === 'removed') {
            // Renders nothing: the planner deletes the server and clients it issued, and the rules and alias go as
            // orphans of the template.
            $content['components'][0]['removed'] = true;
            $content['components'][0]['peers'] = [];
        }
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok']) {
            // A stale draft (an interrupted earlier change) is replaced: drafts of this template are never edited by hand.
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
            if (!$draft['ok']) {
                return $fail([$draft['error']]);
            }
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) {
            return $fail($pub['errors']);
        }
        $dep = policy_deployment_create((int)$draft['id'], [(int)$srv['firewall_id']], 'VPN remote access: ' . $why);
        if (!$dep['ok']) {
            return $fail([$dep['error']]);
        }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /** Set up remote access on a firewall. @return array{ok:bool, errors:string[], server_id:int, deployment_id:int} */
    function vpn_ra_create_server(array $fw, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'server_id' => 0, 'deployment_id' => 0];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['WireGuard remote access is available on OPNsense firewalls only']);
        }
        if (vpn_ra_server((int)$fw['id'])) {
            return $fail(['Remote access is already set up on this firewall']);
        }
        $val = vpn_ra_validate_server($input);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $v = $val['values'];
        $keys = vpn_wg_keypair();
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            // Reuse the firewall's template if remote access was set up and removed before.
            $tq = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_remote_access' AND name = ?");
            $tname = 'VPN remote access: firewall #' . (int)$fw['id'];
            $tq->execute([$tname]);
            $tid = (int)$tq->fetchColumn();
            if (!$tid) {
                db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_remote_access')")
                    ->execute([$tname, 'WireGuard remote access on ' . $fw['hostname'] . '. Managed from the firewall\'s VPN tab; not edited here.', $actor]);
                $tid = (int)db()->lastInsertId();
            }
            db()->prepare("DELETE FROM vpn_wg_servers WHERE firewall_id = ? AND status = 'removed'")->execute([(int)$fw['id']]);
            db()->prepare('INSERT INTO vpn_wg_servers (firewall_id, template_id, name, listen_port, tunnel_cidr, endpoint_host, peer_dns,
                               access_mode, allowed_networks, wan_interface, keepalive, public_key, private_key_enc, created_by)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([(int)$fw['id'], $tid, $v['name'], $v['listen_port'], $v['tunnel_cidr'], $v['endpoint_host'], $v['peer_dns'] ?: null,
                           $v['access_mode'], json_encode($v['allowed_networks']), $v['wan_interface'], $v['keepalive'],
                           $keys['public'], opnmgr_encrypt($keys['private']), $actor]);
            $sid = (int)db()->lastInsertId();
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_ra_create_server: ' . $e->getMessage());
            return $fail(['The server could not be saved']);
        }
        $srv = vpn_ra_server((int)$fw['id']);
        $r = vpn_ra_publish($srv, 'set up ' . $v['name']);
        audit_log('vpn.remote_access.create', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "WireGuard remote access set up on {$fw['hostname']}: {$v['name']}, port {$v['listen_port']}, {$v['tunnel_cidr']}, {$v['access_mode']} tunnel",
            'metadata' => ['server_id' => $sid, 'deployment_id' => $r['deployment_id'], 'public_key' => $keys['public']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'server_id' => $sid, 'deployment_id' => $r['deployment_id']];
    }

    /**
     * Add a client. Returns its configuration once; the private key in it is not stored anywhere.
     * @return array{ok:bool, errors:string[], client_id:int, config:string, deployment_id:int}
     */
    function vpn_ra_add_client(array $srv, string $name, string $owner = ''): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'client_id' => 0, 'config' => '', 'deployment_id' => 0];
        $name = trim($name);
        if (!vpn_wg_valid_name($name)) {
            return $fail(['Client name: letters, digits, ".", "_", "-" and spaces, 64 at most']);
        }
        $active = vpn_ra_clients((int)$srv['id']);
        foreach ($active as $c) {
            if (strcasecmp($c['name'], $name) === 0) { return $fail(["A client named '{$name}' already exists"]); }
        }
        $ip = vpn_wg_next_ip($srv['tunnel_cidr'], array_column($active, 'tunnel_ip'));
        if ($ip === null) {
            return $fail(["The tunnel network {$srv['tunnel_cidr']} has no free address left"]);
        }
        $keys = vpn_wg_keypair();
        $psk = vpn_wg_psk();
        db()->prepare('INSERT INTO vpn_wg_peers (server_id, name, owner, tunnel_ip, public_key, psk_enc, created_by) VALUES (?,?,?,?,?,?,?)')
            ->execute([(int)$srv['id'], $name, mb_substr(trim($owner), 0, 128) ?: null, $ip, $keys['public'], opnmgr_encrypt($psk), policy_actor()]);
        $cid = (int)db()->lastInsertId();
        $peer = ['name' => $name, 'tunnel_ip' => $ip];
        $config = vpn_wg_client_config($srv, $peer, $keys['private'], $psk);
        $r = vpn_ra_publish($srv, "add client {$name}");
        audit_log('vpn.remote_access.client_add', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "WireGuard client added: {$name} ({$ip})" . ($owner !== '' ? " for {$owner}" : ''),
            'metadata' => ['client_id' => $cid, 'public_key' => $keys['public'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'client_id' => $cid, 'config' => $config, 'deployment_id' => $r['deployment_id']];
    }

    /** New keys for a client (lost device, suspected compromise). The old key stops working once deployed. */
    function vpn_ra_rotate_client(array $srv, int $clientId): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'client_id' => $clientId, 'config' => '', 'deployment_id' => 0];
        $q = db()->prepare("SELECT * FROM vpn_wg_peers WHERE id = ? AND server_id = ? AND status = 'active'");
        $q->execute([$clientId, (int)$srv['id']]);
        $p = $q->fetch(PDO::FETCH_ASSOC);
        if (!$p) {
            return $fail(['Client not found']);
        }
        $keys = vpn_wg_keypair();
        $psk = vpn_wg_psk();
        db()->prepare('UPDATE vpn_wg_peers SET public_key = ?, psk_enc = ?, key_version = key_version + 1, rotated_at = NOW() WHERE id = ?')
            ->execute([$keys['public'], opnmgr_encrypt($psk), $clientId]);
        $config = vpn_wg_client_config($srv, $p, $keys['private'], $psk);
        $r = vpn_ra_publish($srv, "rotate keys of {$p['name']}");
        audit_log('vpn.remote_access.client_rotate', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "WireGuard client keys rotated: {$p['name']}",
            'metadata' => ['client_id' => $clientId, 'old_public_key' => $p['public_key'], 'public_key' => $keys['public'],
                           'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'client_id' => $clientId, 'config' => $config, 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ra_revoke_client(array $srv, int $clientId): array
    {
        $q = db()->prepare("SELECT * FROM vpn_wg_peers WHERE id = ? AND server_id = ? AND status = 'active'");
        $q->execute([$clientId, (int)$srv['id']]);
        $p = $q->fetch(PDO::FETCH_ASSOC);
        if (!$p) {
            return ['ok' => false, 'errors' => ['Client not found'], 'deployment_id' => 0];
        }
        db()->prepare("UPDATE vpn_wg_peers SET status = 'revoked', revoked_at = NOW(), revoked_by = ? WHERE id = ?")
            ->execute([policy_actor(), $clientId]);
        $r = vpn_ra_publish($srv, "revoke {$p['name']}");
        audit_log('vpn.remote_access.client_revoke', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "WireGuard client revoked: {$p['name']} ({$p['tunnel_ip']})",
            'metadata' => ['client_id' => $clientId, 'public_key' => $p['public_key'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    /** Remove remote access from the firewall: the server, every client and both rules. */
    function vpn_ra_remove_server(array $srv): array
    {
        db()->prepare("UPDATE vpn_wg_servers SET status = 'removed' WHERE id = ?")->execute([(int)$srv['id']]);
        db()->prepare("UPDATE vpn_wg_peers SET status = 'revoked', revoked_at = COALESCE(revoked_at, NOW()), revoked_by = COALESCE(revoked_by, ?)
                        WHERE server_id = ? AND status = 'active'")->execute([policy_actor(), (int)$srv['id']]);
        $srv['status'] = 'removed';
        $r = vpn_ra_publish($srv, 'remove ' . $srv['name']);
        audit_log('vpn.remote_access.remove', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "WireGuard remote access removed: {$srv['name']}", 'metadata' => ['server_id' => (int)$srv['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    /** The newest deployment of the firewall's remote-access template, for the status line on the VPN tab. */
    function vpn_ra_last_deployment(array $srv): ?array
    {
        $q = db()->prepare('SELECT d.id, d.status, d.created_at, t.status AS target_status, t.blockers
                              FROM policy_deployments d LEFT JOIN policy_deployment_targets t ON t.deployment_id = d.id
                             WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $q->execute([(int)$srv['template_id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
