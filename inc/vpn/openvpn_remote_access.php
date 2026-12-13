<?php
/**
 * VPN Manager (3.101.0): OpenVPN remote access, configured from each firewall's VPN tab beside WireGuard.
 *
 * Same model as WireGuard remote access: every change publishes a revision of the firewall's own template
 * (managed_by = 'vpn_openvpn') and plans a deployment for that firewall only, which then follows the policy pipeline
 * (plan against the newest backup, approval, apply with a pre-change backup, read-back verification, rollback).
 *
 * What is written to the firewall: the server's CA certificate (without its key), the server certificate and key, a
 * tls-crypt key, one OpenVPN instance, client-specific overrides that block revoked or superseded certificates, an
 * alias of the networks clients may reach, and two rules. What stays here: the CA's private key (encrypted). A
 * client's private key exists only in the profile returned once by vpn_ovpn_add_client() / vpn_ovpn_reissue_client().
 */

require_once __DIR__ . '/openvpn.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_OVPN_COMPONENT_KEY = 'ovpn_ra';

if (!function_exists('vpn_ovpn_server')) {
    function vpn_ovpn_server(int $firewallId): ?array
    {
        $q = db()->prepare("SELECT * FROM vpn_ovpn_servers WHERE firewall_id = ? AND status = 'active'");
        $q->execute([$firewallId]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function vpn_ovpn_clients(int $serverId, bool $withInactive = false): array
    {
        $q = db()->prepare('SELECT id, server_id, name, owner, common_name, cert_serial, expires_at, status, key_version, created_by, created_at,
                                   revoked_at, revoked_by
                              FROM vpn_ovpn_clients WHERE server_id = ?' . ($withInactive ? " AND status <> 'superseded'" : " AND status = 'active'") . '
                             ORDER BY status, name');
        $q->execute([$serverId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** Authentication servers configured on the firewall (from its newest backup), for the optional user/password step. */
    function vpn_ovpn_auth_servers(array $fw): array
    {
        $out = ['Local Database'];
        $base = policy_base_config((int)$fw['id']);
        if ($base['ok'] && ($doc = policy_dom_load($base['xml']))) {
            foreach ((new DOMXPath($doc))->query('/*/system/authserver/name') as $n) {
                $out[] = trim($n->textContent);
            }
        }
        return array_values(array_unique(array_filter($out)));
    }

    /**
     * Suggested settings for a new server, from the firewall's newest backup: a port and tunnel network no OpenVPN
     * instance, legacy server or interface uses, the WAN address, and the LAN networks.
     */
    function vpn_ovpn_suggest(array $fw): array
    {
        $out = ['name' => 'RemoteAccess-OVPN', 'protocol' => 'udp', 'listen_port' => 1194, 'tunnel_cidr' => '10.77.0.0/24',
                'endpoint_host' => firewall_wan_address($fw), 'peer_dns' => '', 'dns_domain' => '', 'access_mode' => 'split',
                'allowed_networks' => [], 'wan_interface' => 'wan', 'auth_servers' => '', 'notes' => []];
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok'] || !($doc = policy_dom_load($base['xml']))) {
            $out['notes'][] = 'No usable configuration backup yet, so nothing was checked against the firewall.';
            return $out;
        }
        $x = new DOMXPath($doc);
        $usedNets = [];
        $usedPorts = [];
        foreach ($x->query('/*/interfaces/*') as $i) {
            $ip = trim((string)$x->evaluate('string(ipaddr)', $i));
            $bits = trim((string)$x->evaluate('string(subnet)', $i));
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) {
                $net = long2ip(ip2long($ip) & ((~0 << (32 - (int)$bits)) & 0xFFFFFFFF)) . '/' . $bits;
                $usedNets[] = $net;
                $dev = (string)$x->evaluate('string(if)', $i);
                if ($i->nodeName !== 'wan' && $x->query('enable', $i)->length && !preg_match('/^(wg|lo|ovpn|enc)/', $dev)) {
                    $out['allowed_networks'][] = $net;
                    if ($out['peer_dns'] === '') { $out['peer_dns'] = $ip; }
                }
            }
        }
        foreach ($x->query('//OPNsense/OpenVPN/Instances/Instance | /*/openvpn/openvpn-server') as $n) {
            $usedPorts[] = (int)$x->evaluate('string(port|local_port)', $n);
            foreach (['server', 'tunnel_network'] as $f) {
                $t = trim((string)$x->evaluate("string({$f})", $n));
                if ($t !== '') { $usedNets[] = $t; }
            }
        }
        while (in_array($out['listen_port'], $usedPorts, true)) { $out['listen_port']++; }
        for ($i = 77; $i < 250; $i++) {
            $cand = "10.{$i}.0.0/24";
            if (!array_filter($usedNets, fn($n) => vpn_wg_overlaps($cand, $n))) { $out['tunnel_cidr'] = $cand; break; }
        }
        $domain = trim((string)$x->evaluate('string(/*/system/domain)'));
        if ($domain !== '') { $out['dns_domain'] = $domain; }
        if (!$x->query('//OPNsense/OpenVPN[@version]')->length) {
            $out['notes'][] = 'The OpenVPN section of this configuration is missing (OPNsense older than 23.7?); the plan will be blocked.';
        }
        return $out;
    }

    /** @return array{ok:bool, errors:string[], values:array} */
    function vpn_ovpn_validate_server(array $in, array $authServersOnFirewall = []): array
    {
        $e = [];
        $split = fn($s) => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', (string)$s) ?: [])));
        $v = [
            'name' => trim((string)($in['name'] ?? '')),
            'protocol' => ($in['protocol'] ?? 'udp') === 'tcp' ? 'tcp' : 'udp',
            'listen_port' => (int)($in['listen_port'] ?? 0),
            'tunnel_cidr' => trim((string)($in['tunnel_cidr'] ?? '')),
            'endpoint_host' => strtolower(trim((string)($in['endpoint_host'] ?? ''))),
            'peer_dns' => implode(',', $split($in['peer_dns'] ?? '')),
            'dns_domain' => strtolower(trim((string)($in['dns_domain'] ?? ''))),
            'access_mode' => ($in['access_mode'] ?? 'split') === 'full' ? 'full' : 'split',
            'allowed_networks' => $split($in['allowed_networks'] ?? ''),
            'wan_interface' => trim((string)($in['wan_interface'] ?? 'wan')) ?: 'wan',
            'auth_servers' => implode(',', array_map('trim', (array)($in['auth_servers'] ?? []))),
        ];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        if ($v['listen_port'] < 1 || $v['listen_port'] > 65535) { $e[] = 'Port: 1 to 65535'; }
        if (!vpn_wg_pool($v['tunnel_cidr'])) { $e[] = 'Tunnel network: a private IPv4 network from /16 to /29, e.g. 10.77.0.0/24'; }
        if (!policy_valid_ip($v['endpoint_host']) && !policy_valid_hostname($v['endpoint_host'])) {
            $e[] = 'Endpoint: the address or DNS name clients connect to';
        }
        foreach (array_filter(explode(',', $v['peer_dns'])) as $d) {
            if (!policy_valid_ip($d)) { $e[] = "Client DNS: '{$d}' is not an IP address"; }
        }
        if ($v['dns_domain'] !== '' && !policy_valid_hostname($v['dns_domain'])) { $e[] = 'DNS domain: a domain name such as corp.example'; }
        if ($v['access_mode'] === 'split') {
            if (!$v['allowed_networks']) { $e[] = 'Split tunnel: list at least one network clients may reach (least privilege; full tunnel is a separate choice)'; }
            foreach ($v['allowed_networks'] as $n) {
                if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $e[] = "Allowed network '{$n}' is not a network-aligned CIDR or address"; }
            }
        } else {
            $v['allowed_networks'] = [];
        }
        if (!policy_valid_iface_key($v['wan_interface'])) { $e[] = 'WAN interface: an interface key such as wan'; }
        foreach (array_filter(explode(',', $v['auth_servers'])) as $a) {
            if (!preg_match('/^[A-Za-z0-9 ._-]{1,64}$/', $a)) { $e[] = "Authentication server '{$a}' is not a valid name"; }
            elseif ($authServersOnFirewall && !in_array($a, $authServersOnFirewall, true)) { $e[] = "Authentication server '{$a}' is not configured on this firewall"; }
        }
        return ['ok' => !$e, 'errors' => $e, 'values' => $v];
    }

    /** Revision content: settings, certificate serials and client names; no keys (read encrypted at plan time). */
    function vpn_ovpn_content(array $srv): array
    {
        $q = db()->prepare("SELECT id, common_name, cert_serial, status FROM vpn_ovpn_clients WHERE server_id = ? ORDER BY id");
        $q->execute([(int)$srv['id']]);
        $all = $q->fetchAll(PDO::FETCH_ASSOC);
        return ['variables' => [], 'components' => [[
            'key' => VPN_OVPN_COMPONENT_KEY, 'type' => 'openvpn_remote_access',
            'server_id' => (int)$srv['id'], 'name' => $srv['name'], 'protocol' => $srv['protocol'], 'listen_port' => (string)$srv['listen_port'],
            'tunnel_cidr' => $srv['tunnel_cidr'], 'endpoint_host' => $srv['endpoint_host'], 'peer_dns' => (string)$srv['peer_dns'],
            'dns_domain' => (string)$srv['dns_domain'], 'access_mode' => $srv['access_mode'],
            'allowed_networks' => json_decode((string)$srv['allowed_networks'], true) ?: [],
            'wan_interface' => $srv['wan_interface'], 'auth_servers' => (string)$srv['auth_servers'],
            'server_cert_sha256' => hash('sha256', (string)$srv['server_cert']),
            // Certificates the server must refuse: revoked and superseded (reissued) ones, by name.
            'blocked' => array_values(array_map(fn($c) => $c['common_name'], array_filter($all, fn($c) => $c['status'] !== 'active'))),
            'active_serials' => array_values(array_map(fn($c) => $c['cert_serial'], array_filter($all, fn($c) => $c['status'] === 'active'))),
        ]]];
    }

    function vpn_ovpn_publish(array $srv, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $tid = (int)$srv['template_id'];
        $content = vpn_ovpn_content($srv);
        if ($srv['status'] === 'removed') {
            $content['components'][0]['removed'] = true;
            $content['components'][0]['blocked'] = [];
        }
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok']) {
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
        $dep = policy_deployment_create((int)$draft['id'], [(int)$srv['firewall_id']], 'OpenVPN remote access: ' . $why);
        if (!$dep['ok']) {
            return $fail([$dep['error']]);
        }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /** @return array{ok:bool, errors:string[], server_id:int, deployment_id:int} */
    function vpn_ovpn_create_server(array $fw, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'server_id' => 0, 'deployment_id' => 0];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['OpenVPN remote access is available on OPNsense firewalls only']);
        }
        if (vpn_ovpn_server((int)$fw['id'])) {
            return $fail(['OpenVPN remote access is already set up on this firewall']);
        }
        $val = vpn_ovpn_validate_server($input, vpn_ovpn_auth_servers($fw));
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $v = $val['values'];
        try {
            $ca = vpn_ovpn_new_ca('OPNManager VPN CA ' . $fw['hostname']);
            $srvCert = vpn_ovpn_issue($ca['cert'], $ca['key'], 'opnmgr-ovpn-' . (int)$fw['id'], 'server', VPN_OVPN_SERVER_DAYS);
        } catch (Throwable $e) {
            error_log('vpn_ovpn_create_server: ' . $e->getMessage());
            return $fail(['The certificates could not be created']);
        }
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            $tname = 'VPN OpenVPN: firewall #' . (int)$fw['id'];
            $tq = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_openvpn' AND name = ?");
            $tq->execute([$tname]);
            $tid = (int)$tq->fetchColumn();
            if (!$tid) {
                db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_openvpn')")
                    ->execute([$tname, 'OpenVPN remote access on ' . $fw['hostname'] . '. Managed from the firewall\'s VPN tab; not edited here.', $actor]);
                $tid = (int)db()->lastInsertId();
            }
            db()->prepare("DELETE FROM vpn_ovpn_servers WHERE firewall_id = ? AND status = 'removed'")->execute([(int)$fw['id']]);
            db()->prepare('INSERT INTO vpn_ovpn_servers (firewall_id, template_id, name, protocol, listen_port, tunnel_cidr, endpoint_host, peer_dns,
                               dns_domain, access_mode, allowed_networks, wan_interface, auth_servers, ca_cert, ca_key_enc, server_cert,
                               server_key_enc, tls_key_enc, created_by)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([(int)$fw['id'], $tid, $v['name'], $v['protocol'], $v['listen_port'], $v['tunnel_cidr'], $v['endpoint_host'],
                           $v['peer_dns'] ?: null, $v['dns_domain'] ?: null, $v['access_mode'], json_encode($v['allowed_networks']),
                           $v['wan_interface'], $v['auth_servers'] ?: null, $ca['cert'], opnmgr_encrypt($ca['key']), $srvCert['cert'],
                           opnmgr_encrypt($srvCert['key']), opnmgr_encrypt(vpn_ovpn_static_key()), $actor]);
            $sid = (int)db()->lastInsertId();
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_ovpn_create_server: ' . $e->getMessage());
            return $fail(['The server could not be saved']);
        }
        $srv = vpn_ovpn_server((int)$fw['id']);
        $r = vpn_ovpn_publish($srv, 'set up ' . $v['name']);
        audit_log('vpn.openvpn.create', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "OpenVPN remote access set up on {$fw['hostname']}: {$v['name']}, {$v['protocol']}/{$v['listen_port']}, {$v['tunnel_cidr']}, {$v['access_mode']} tunnel"
                       . ($v['auth_servers'] ? ", plus user name and password ({$v['auth_servers']})" : ', certificate only'),
            'metadata' => ['server_id' => $sid, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'server_id' => $sid, 'deployment_id' => $r['deployment_id']];
    }

    /** Issue a client certificate and profile. The profile holds the private key and is returned once. */
    function vpn_ovpn_issue_client(array $srv, string $name, int $version, ?string $expires): array
    {
        $caKey = opnmgr_decrypt($srv['ca_key_enc']);
        $tls = opnmgr_decrypt($srv['tls_key_enc']);
        if (!$caKey || !$tls) {
            throw new RuntimeException('server secrets cannot be read');
        }
        $cn = vpn_ovpn_common_name($name, $version);
        $c = vpn_ovpn_issue($srv['ca_cert'], $caKey, $cn, 'client', vpn_ovpn_days_until($expires));
        return ['cn' => $cn, 'cert' => $c['cert'], 'serial' => $c['serial'], 'profile' => vpn_ovpn_client_profile($srv, $c['cert'], $c['key'], $tls)];
    }

    /** @return array{ok:bool, errors:string[], client_id:int, config:string, deployment_id:int} */
    function vpn_ovpn_add_client(array $srv, string $name, string $owner = '', ?string $expires = null): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'client_id' => 0, 'config' => '', 'deployment_id' => 0];
        $name = trim($name);
        if (!vpn_wg_valid_name($name)) {
            return $fail(['Client name: letters, digits, ".", "_", "-" and spaces, 64 at most']);
        }
        $expires = ($expires !== null && trim($expires) !== '') ? trim($expires) : null;
        if ($expires !== null && (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $expires) || strtotime($expires) < strtotime('today'))) {
            return $fail(['Expiry: a date from today on (YYYY-MM-DD), or empty']);
        }
        foreach (vpn_ovpn_clients((int)$srv['id']) as $c) {
            if (strcasecmp($c['name'], $name) === 0) { return $fail(["A client named '{$name}' already exists"]); }
        }
        $dup = db()->prepare('SELECT COUNT(*) FROM vpn_ovpn_clients WHERE server_id = ? AND common_name = ?');
        $dup->execute([(int)$srv['id'], vpn_ovpn_common_name($name, 1)]);
        $version = 1 + (int)$dup->fetchColumn() * 100;   // a re-added name never reuses a blocked certificate name
        try {
            $iss = vpn_ovpn_issue_client($srv, $name, $version, $expires);
        } catch (Throwable $e) {
            error_log('vpn_ovpn_add_client: ' . $e->getMessage());
            return $fail(['The client certificate could not be issued']);
        }
        db()->prepare('INSERT INTO vpn_ovpn_clients (server_id, name, owner, common_name, cert_serial, cert_pem, expires_at, key_version, created_by)
                       VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([(int)$srv['id'], $name, mb_substr(trim($owner), 0, 128) ?: null, $iss['cn'], $iss['serial'], $iss['cert'],
                       $expires ? $expires . ' 23:59:59' : null, $version, policy_actor()]);
        $cid = (int)db()->lastInsertId();
        $r = vpn_ovpn_publish($srv, "add client {$name}");
        audit_log('vpn.openvpn.client_add', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "OpenVPN client added: {$name} (certificate {$iss['cn']}, serial {$iss['serial']}" . ($expires ? ", expires {$expires}" : '') . ')'
                       . ($owner !== '' ? " for {$owner}" : ''),
            'metadata' => ['client_id' => $cid, 'deployment_id' => $r['deployment_id']]]);
        // A client added to an existing server needs no firewall change (the CA already trusts it); the deployment is
        // still planned so the revision stays current, and it is a no-op plan when nothing differs.
        return ['ok' => true, 'errors' => $r['errors'], 'client_id' => $cid, 'config' => $iss['profile'], 'deployment_id' => $r['deployment_id']];
    }

    /** New certificate for a client (lost device, suspected compromise). The old certificate is blocked once deployed. */
    function vpn_ovpn_reissue_client(array $srv, int $clientId): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'client_id' => $clientId, 'config' => '', 'deployment_id' => 0];
        $q = db()->prepare("SELECT * FROM vpn_ovpn_clients WHERE id = ? AND server_id = ? AND status = 'active'");
        $q->execute([$clientId, (int)$srv['id']]);
        $old = $q->fetch(PDO::FETCH_ASSOC);
        if (!$old) {
            return $fail(['Client not found']);
        }
        $version = (int)$old['key_version'] + 1;
        $expires = $old['expires_at'] ? substr((string)$old['expires_at'], 0, 10) : null;
        if ($expires !== null && strtotime($expires) < strtotime('today')) {
            return $fail(['This client has expired; add it again with a new expiry date']);
        }
        try {
            $iss = vpn_ovpn_issue_client($srv, $old['name'], $version, $expires);
        } catch (Throwable $e) {
            error_log('vpn_ovpn_reissue_client: ' . $e->getMessage());
            return $fail(['The client certificate could not be issued']);
        }
        db()->beginTransaction();
        db()->prepare("UPDATE vpn_ovpn_clients SET status = 'superseded', revoked_at = NOW(), revoked_by = ? WHERE id = ?")->execute([policy_actor(), $clientId]);
        db()->prepare('INSERT INTO vpn_ovpn_clients (server_id, name, owner, common_name, cert_serial, cert_pem, expires_at, key_version, created_by)
                       VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([(int)$srv['id'], $old['name'], $old['owner'], $iss['cn'], $iss['serial'], $iss['cert'], $old['expires_at'], $version, policy_actor()]);
        $cid = (int)db()->lastInsertId();
        db()->commit();
        $r = vpn_ovpn_publish($srv, "reissue {$old['name']}");
        audit_log('vpn.openvpn.client_reissue', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "OpenVPN client reissued: {$old['name']} ({$old['common_name']} blocked, {$iss['cn']} issued)",
            'metadata' => ['old_client_id' => $clientId, 'client_id' => $cid, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'client_id' => $cid, 'config' => $iss['profile'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ovpn_revoke_client(array $srv, int $clientId): array
    {
        $q = db()->prepare("SELECT * FROM vpn_ovpn_clients WHERE id = ? AND server_id = ? AND status = 'active'");
        $q->execute([$clientId, (int)$srv['id']]);
        $c = $q->fetch(PDO::FETCH_ASSOC);
        if (!$c) {
            return ['ok' => false, 'errors' => ['Client not found'], 'deployment_id' => 0];
        }
        db()->prepare("UPDATE vpn_ovpn_clients SET status = 'revoked', revoked_at = NOW(), revoked_by = ? WHERE id = ?")->execute([policy_actor(), $clientId]);
        $r = vpn_ovpn_publish($srv, "revoke {$c['name']}");
        audit_log('vpn.openvpn.client_revoke', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "OpenVPN client revoked: {$c['name']} (certificate {$c['common_name']} blocked)",
            'metadata' => ['client_id' => $clientId, 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ovpn_remove_server(array $srv): array
    {
        db()->prepare("UPDATE vpn_ovpn_servers SET status = 'removed' WHERE id = ?")->execute([(int)$srv['id']]);
        db()->prepare("UPDATE vpn_ovpn_clients SET status = 'revoked', revoked_at = COALESCE(revoked_at, NOW()), revoked_by = COALESCE(revoked_by, ?)
                        WHERE server_id = ? AND status = 'active'")->execute([policy_actor(), (int)$srv['id']]);
        $srv['status'] = 'removed';
        $r = vpn_ovpn_publish($srv, 'remove ' . $srv['name']);
        audit_log('vpn.openvpn.remove', ['object_type' => 'firewall', 'object_id' => (string)$srv['firewall_id'], 'success' => $r['ok'],
            'message' => "OpenVPN remote access removed: {$srv['name']}", 'metadata' => ['server_id' => (int)$srv['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ovpn_last_deployment(array $srv): ?array
    {
        $q = db()->prepare('SELECT d.id, d.status, d.created_at, t.status AS target_status, t.blockers
                              FROM policy_deployments d LEFT JOIN policy_deployment_targets t ON t.deployment_id = d.id
                             WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $q->execute([(int)$srv['template_id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
