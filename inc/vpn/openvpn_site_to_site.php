<?php
/**
 * VPN Manager: OpenVPN site-to-site links, from a firewall's VPN tab, beside the WireGuard and IPsec links.
 *
 *   managed    two managed OPNsense firewalls: side A runs an OpenVPN server instance, side B a client instance; one
 *              template deployed to both, all or nothing (both apply, both are verified, both agents must report the
 *              connection up, or both roll back)
 *   external   side A is managed (the server); the other side is a device outside OPNManager (a client), whose
 *              profile, with its private key, is shown once
 *
 * Authentication is TLS with a certificate authority made for this link alone (its private key stays here,
 * encrypted), a server and a client certificate issued by it, and a tls-crypt key. Because the CA signs nothing else,
 * the server accepts exactly one client certificate and the client accepts exactly one server.
 *
 * Tunnel: dev tun, topology p2p, a /30 transfer network. OPNsense's MVC instances accept a network smaller than /29 only
 * with topology p2p: they then write "mode server", "tls-server", "ifconfig <first> <second>" and a one-address pool, and
 * push the topology to the client (the plain "server" directive needs /29 or larger). Subnet topology would need a /29.
 *
 * Routing: the server routes side B's networks into the tunnel (instance "route") and a client-specific override for
 * the client certificate's name gives OpenVPN the matching iroute (OPNsense writes "remote networks" of an override as
 * iroute); the client routes side A's networks (instance "route"). Each side gets aliases of both sites' networks and
 * a pass rule on the OpenVPN interface group; the server side also a WAN rule for its UDP port.
 */

require_once __DIR__ . '/openvpn.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_OVPNS2S_PORT = 1195;

if (!function_exists('vpn_ovpns2s_links_for')) {
    function vpn_ovpns2s_links_for(int $firewallId): array
    {
        $q = db()->prepare("SELECT l.*, fa.hostname AS a_hostname, fb.hostname AS b_hostname
                              FROM vpn_ovpn_links l JOIN firewalls fa ON fa.id = l.a_firewall_id LEFT JOIN firewalls fb ON fb.id = l.b_firewall_id
                             WHERE l.status = 'active' AND (l.a_firewall_id = ? OR l.b_firewall_id = ?) ORDER BY l.name");
        $q->execute([$firewallId, $firewallId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    function vpn_ovpns2s_link(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM vpn_ovpn_links WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** A private IPv4 /30, network-aligned: the transfer network. */
    function vpn_ovpns2s_valid_transfer(string $cidr): bool
    {
        if (!preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})/30$#', $cidr, $m) || !policy_valid_cidr($cidr)) {
            return false;
        }
        foreach (['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'] as $private) {
            if (vpn_wg_overlaps($cidr, $private)) {
                return true;
            }
        }
        return false;
    }

    /** @return array{ok:bool, errors:string[], values:array} */
    function vpn_ovpns2s_validate(array $in, string $mode): array
    {
        $list = fn($v) => array_values(array_unique(array_filter(array_map('trim', is_array($v) ? $v : (preg_split('/[\s,]+/', (string)$v) ?: [])))));
        $e = [];
        $v = ['name' => trim((string)($in['name'] ?? '')), 'b_label' => trim((string)($in['b_label'] ?? '')),
              'a_endpoint' => strtolower(trim((string)($in['a_endpoint'] ?? ''))),
              'a_wan_interface' => trim((string)($in['a_wan_interface'] ?? 'wan')) ?: 'wan',
              'a_networks' => $list($in['a_networks'] ?? ''), 'b_networks' => $list($in['b_networks'] ?? ''),
              'listen_port' => (int)($in['listen_port'] ?? 0), 'tunnel_cidr' => trim((string)($in['tunnel_cidr'] ?? ''))];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        if (!policy_valid_ip($v['a_endpoint']) && !policy_valid_hostname($v['a_endpoint'])) { $e[] = 'This site: the public address or DNS name the other side connects to'; }
        if (!policy_valid_iface_key($v['a_wan_interface'])) { $e[] = 'This site: WAN interface key'; }
        if ($v['listen_port'] < 1 || $v['listen_port'] > 65535) { $e[] = 'Port: 1 to 65535'; }
        if (!vpn_ovpns2s_valid_transfer($v['tunnel_cidr'])) { $e[] = 'Transfer network: a private IPv4 /30, e.g. 10.254.0.0/30'; }
        foreach (['a' => 'This site', 'b' => $mode === 'external' ? 'The other device' : 'Other site'] as $s => $label) {
            if (!$v["{$s}_networks"]) { $e[] = "{$label}: at least one network"; }
            foreach ($v["{$s}_networks"] as $n) {
                if (!policy_valid_cidr($n) && !policy_valid_ip($n)) { $e[] = "{$label}: '{$n}' is not a network-aligned CIDR"; }
                elseif (str_contains($n, ':')) { $e[] = "{$label}: IPv6 networks are not supported for OpenVPN links yet"; }
                elseif (vpn_wg_overlaps($n, '0.0.0.0/1') && vpn_wg_overlaps($n, '128.0.0.0/1')) { $e[] = "{$label}: a default route cannot be a site network"; }
                elseif (vpn_ovpns2s_valid_transfer($v['tunnel_cidr']) && vpn_wg_overlaps($n, $v['tunnel_cidr'])) { $e[] = "{$label}: '{$n}' overlaps the transfer network"; }
            }
        }
        foreach ($v['a_networks'] as $x) {
            foreach ($v['b_networks'] as $y) {
                if ((policy_valid_cidr($x) || policy_valid_ip($x)) && (policy_valid_cidr($y) || policy_valid_ip($y)) && !str_contains($x . $y, ':') && vpn_wg_overlaps($x, $y)) {
                    $e[] = "{$x} and {$y} overlap; the two sites need distinct networks";
                }
            }
        }
        if ($mode === 'external' && ($v['b_label'] === '' || mb_strlen($v['b_label']) > 128)) { $e[] = 'Name the other device (e.g. "Branch router")'; }
        return ['ok' => !$e, 'errors' => array_values(array_unique($e)), 'values' => $v];
    }

    /**
     * Suggested settings from the newest backups: A's public address and LAN networks, B's LAN networks, a UDP port no
     * OpenVPN instance or legacy server on A uses, and a /30 no interface, OpenVPN instance or other link uses.
     */
    function vpn_ovpns2s_suggest(array $a, ?array $b): array
    {
        require_once __DIR__ . '/site_to_site.php';
        $short = fn(array $f) => substr(preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', (string)$f['hostname'])[0]), 0, 24);
        $ia = vpn_s2s_inventory((int)$a['id']);
        $out = ['name' => substr('OVPN-' . $short($a) . ($b ? '-' . $short($b) : ''), 0, 64), 'a_endpoint' => firewall_wan_address($a),
                'a_networks' => $ia['lans'], 'b_networks' => [], 'listen_port' => VPN_OVPNS2S_PORT, 'tunnel_cidr' => '10.254.0.0/30', 'notes' => []];
        $used = array_merge($ia['nets'], $ia['tunnels']);
        if ($b) {
            $ib = vpn_s2s_inventory((int)$b['id']);
            $out['b_networks'] = $ib['lans'];
            $used = array_merge($used, $ib['nets'], $ib['tunnels']);
        }
        $ports = [];
        foreach (array_filter([$a, $b]) as $f) {
            $base = policy_base_config((int)$f['id']);
            if (!$base['ok'] || !($doc = policy_dom_load($base['xml']))) {
                $out['notes'][] = "{$f['hostname']}: no usable configuration backup yet, so nothing was checked against it.";
                continue;
            }
            $x = new DOMXPath($doc);
            foreach ($x->query('//OPNsense/OpenVPN/Instances/Instance | /*/openvpn/openvpn-server | /*/openvpn/openvpn-client') as $n) {
                if ((int)$f['id'] === (int)$a['id']) { $ports[] = (int)$x->evaluate('string(port|local_port)', $n); }
                foreach (['server', 'tunnel_network'] as $fld) {
                    $t = trim((string)$x->evaluate("string({$fld})", $n));
                    if ($t !== '') { $used[] = $t; }
                }
            }
            if (!$x->query('//OPNsense/OpenVPN[@version]')->length) {
                $out['notes'][] = "{$f['hostname']}: the OpenVPN section of its configuration is missing (OPNsense older than 23.7?); the plan will be blocked.";
            }
        }
        foreach (db()->query("SELECT tunnel_cidr, listen_port, a_firewall_id FROM vpn_ovpn_links WHERE status = 'active'")->fetchAll(PDO::FETCH_ASSOC) as $l) {
            $used[] = (string)$l['tunnel_cidr'];
            if ((int)$l['a_firewall_id'] === (int)$a['id']) { $ports[] = (int)$l['listen_port']; }
        }
        while (in_array($out['listen_port'], $ports, true)) { $out['listen_port']++; }
        $out['tunnel_cidr'] = '';
        for ($x = 254; $x > 0 && $out['tunnel_cidr'] === ''; $x--) {
            for ($y = 0; $y < 256; $y += 4) {
                $cand = "10.{$x}.255.{$y}/30";
                if (!array_filter($used, fn($n) => vpn_wg_overlaps($cand, (string)$n))) { $out['tunnel_cidr'] = $cand; break; }
            }
        }
        return $out;
    }

    function vpn_ovpns2s_content(array $l): array
    {
        $c = ['key' => 'ovpns2s_' . (int)$l['id'], 'type' => 'openvpn_site_to_site', 'link_id' => (int)$l['id'], 'name' => $l['name'], 'mode' => $l['mode'],
              'listen_port' => (string)$l['listen_port'], 'tunnel_cidr' => $l['tunnel_cidr'], 'client_cn' => $l['client_cn'],
              'ca_cert_sha256' => hash('sha256', (string)$l['ca_cert']), 'server_cert_sha256' => hash('sha256', (string)$l['server_cert']),
              'client_cert_sha256' => hash('sha256', (string)$l['client_cert']),
              'a_firewall_id' => (int)$l['a_firewall_id'], 'a_endpoint' => $l['a_endpoint'], 'a_wan_interface' => (string)$l['a_wan_interface'],
              'a_networks' => json_decode((string)$l['a_networks'], true) ?: [],
              'b_firewall_id' => $l['b_firewall_id'] !== null ? (int)$l['b_firewall_id'] : 0,
              'b_networks' => json_decode((string)$l['b_networks'], true) ?: []];
        if ($l['status'] === 'removed') { $c['removed'] = true; }
        return ['variables' => [], 'components' => [$c]];
    }

    function vpn_ovpns2s_publish(array $l, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $draft = policy_revision_create_draft((int)$l['template_id'], vpn_ovpns2s_content($l));
        if (!$draft['ok']) {
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft((int)$l['template_id'], vpn_ovpns2s_content($l));
            if (!$draft['ok']) { return $fail([$draft['error']]); }
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) { return $fail($pub['errors']); }
        if ($l['mode'] === 'managed') {
            $checks = $l['status'] === 'active'
                ? [['firewall_id' => (int)$l['a_firewall_id'], 'vpn_type' => 'openvpn', 'name' => $l['name']],
                   ['firewall_id' => (int)$l['b_firewall_id'], 'vpn_type' => 'openvpn', 'name' => $l['name']]] : [];
            $dep = policy_deployment_create((int)$draft['id'], [(int)$l['a_firewall_id'], (int)$l['b_firewall_id']], 'OpenVPN link: ' . $why,
                                            ['coordination' => 'all_or_nothing', 'link_check' => $checks]);
        } else {
            $dep = policy_deployment_create((int)$draft['id'], [(int)$l['a_firewall_id']], 'OpenVPN link: ' . $why);
        }
        if (!$dep['ok']) { return $fail([$dep['error']]); }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /** The profile (.ovpn) for an outside client device, everything inline. Contains its private key: returned once. */
    function vpn_ovpns2s_profile(array $l, string $clientKey, string $tlsKey): string
    {
        $serverCn = vpn_ovpn_cert_cn((string)$l['server_cert']) ?? '';
        $lines = ['# OpenVPN site-to-site link ' . $l['name'] . ' (OPNManager). Contains a private key: keep it private.',
                  'client', 'dev tun', 'proto udp', 'remote ' . $l['a_endpoint'] . ' ' . (int)$l['listen_port'],
                  'resolv-retry infinite', 'nobind', 'persist-key', 'persist-tun', 'remote-cert-tls server',
                  'verify-x509-name "' . $serverCn . '" name', 'data-ciphers ' . str_replace(',', ':', VPN_OVPN_DATA_CIPHERS),
                  'keepalive 10 60'];
        foreach (json_decode((string)$l['a_networks'], true) ?: [] as $n) {
            [$ip, $bits] = array_pad(explode('/', (string)$n, 2), 2, '32');
            $lines[] = 'route ' . $ip . ' ' . long2ip((int)((~0 << (32 - (int)$bits)) & 0xFFFFFFFF));
        }
        $lines[] = 'verb 3';
        $block = fn(string $tag, string $pem) => "<{$tag}>\n" . trim($pem) . "\n</{$tag}>";
        return implode("\n", $lines) . "\n" . $block('ca', (string)$l['ca_cert']) . "\n" . $block('cert', (string)$l['client_cert']) . "\n"
            . $block('key', $clientKey) . "\n" . $block('tls-crypt', $tlsKey) . "\n";
    }

    /**
     * Create a link. $a is the server side; $b the client side (another managed firewall) or null for an outside device.
     * @return array{ok:bool, errors:string[], link_id:int, deployment_id:int, profile:string, peer_settings:array}
     */
    function vpn_ovpns2s_create(array $a, ?array $b, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'link_id' => 0, 'deployment_id' => 0, 'profile' => '', 'peer_settings' => []];
        $mode = $b ? 'managed' : 'external';
        if ($b && (int)$a['id'] === (int)$b['id']) { return $fail(['Choose two different firewalls']); }
        foreach (array_filter([$a, $b]) as $f) {
            if (platform_adapter($f)->family() !== 'opnsense') {
                return $fail(["{$f['hostname']}: OpenVPN links are available on verified OPNsense firewalls only"]);
            }
        }
        $val = vpn_ovpns2s_validate($input, $mode);
        if (!$val['ok']) { return $fail($val['errors']); }
        $v = $val['values'];
        if ($b) {
            $dup = db()->prepare("SELECT COUNT(*) FROM vpn_ovpn_links WHERE status = 'active'
                                    AND ((a_firewall_id = ? AND b_firewall_id = ?) OR (a_firewall_id = ? AND b_firewall_id = ?))");
            $dup->execute([(int)$a['id'], (int)$b['id'], (int)$b['id'], (int)$a['id']]);
            if ((int)$dup->fetchColumn()) { return $fail(['These two firewalls already have an OpenVPN link']); }
        }
        $port = db()->prepare("SELECT name FROM vpn_ovpn_links WHERE status = 'active' AND a_firewall_id = ? AND listen_port = ?");
        $port->execute([(int)$a['id'], $v['listen_port']]);
        if ($other = $port->fetchColumn()) { return $fail(["The OpenVPN link '{$other}' already uses UDP port {$v['listen_port']} on {$a['hostname']}"]); }
        $ra = db()->prepare("SELECT listen_port FROM vpn_ovpn_servers WHERE status = 'active' AND firewall_id = ? AND protocol = 'udp'");
        $ra->execute([(int)$a['id']]);
        if ((int)$ra->fetchColumn() === $v['listen_port']) { return $fail(["OpenVPN remote access already uses UDP port {$v['listen_port']} on {$a['hostname']}"]); }
        $nets = db()->prepare("SELECT name, tunnel_cidr FROM vpn_ovpn_links WHERE status = 'active' AND (a_firewall_id IN (?, ?) OR b_firewall_id IN (?, ?))");
        $bid = $b ? (int)$b['id'] : 0;
        $nets->execute([(int)$a['id'], $bid, (int)$a['id'], $bid]);
        foreach ($nets->fetchAll(PDO::FETCH_ASSOC) as $o) {
            if (vpn_wg_overlaps($v['tunnel_cidr'], (string)$o['tunnel_cidr'])) { return $fail(["The transfer network overlaps the OpenVPN link '{$o['name']}' ({$o['tunnel_cidr']})"]); }
        }

        $token = bin2hex(random_bytes(4));
        try {
            $ca = vpn_ovpn_new_ca('OPNManager OpenVPN link CA ' . $token);
            $srv = vpn_ovpn_issue($ca['cert'], $ca['key'], 'opnmgr-ovpn-link-' . $token . '-server', 'server', VPN_OVPN_SERVER_DAYS);
            $cli = vpn_ovpn_issue($ca['cert'], $ca['key'], 'opnmgr-ovpn-link-' . $token . '-client', 'client', VPN_OVPN_SERVER_DAYS);
        } catch (Throwable $e) {
            error_log('vpn_ovpns2s_create: ' . $e->getMessage());
            return $fail(['The certificates could not be created']);
        }
        $tls = vpn_ovpn_static_key();
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            db()->prepare('INSERT INTO vpn_ovpn_links (name, mode, a_firewall_id, a_endpoint, a_wan_interface, a_networks, b_firewall_id, b_networks, b_label,
                               listen_port, tunnel_cidr, ca_cert, ca_key_enc, server_cert, server_key_enc, client_cn, client_cert, client_key_enc, tls_key_enc, created_by)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$v['name'], $mode, (int)$a['id'], $v['a_endpoint'], $v['a_wan_interface'], json_encode($v['a_networks']), $b ? (int)$b['id'] : null,
                           json_encode($v['b_networks']), $b ? null : $v['b_label'], $v['listen_port'], $v['tunnel_cidr'], $ca['cert'], opnmgr_encrypt($ca['key']),
                           $srv['cert'], opnmgr_encrypt($srv['key']), vpn_ovpn_cert_cn($cli['cert']), $cli['cert'], $b ? opnmgr_encrypt($cli['key']) : null,
                           opnmgr_encrypt($tls), $actor]);
            $lid = (int)db()->lastInsertId();
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_openvpn_s2s')")
                ->execute(["OpenVPN link #{$lid}", "OpenVPN link {$v['name']} between {$a['hostname']} (server) and " . ($b['hostname'] ?? $v['b_label'])
                           . ' (client). Managed from the VPN tab.', $actor]);
            db()->prepare('UPDATE vpn_ovpn_links SET template_id = ? WHERE id = ?')->execute([(int)db()->lastInsertId(), $lid]);
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_ovpns2s_create: ' . $e->getMessage());
            return $fail(['The link could not be saved']);
        }
        $link = vpn_ovpns2s_link($lid);
        $r = vpn_ovpns2s_publish($link, 'connect ' . $a['hostname'] . ' and ' . ($b['hostname'] ?? $v['b_label']));
        audit_log('vpn.openvpn_s2s.create', ['object_type' => 'firewall', 'object_id' => (string)$a['id'], 'success' => $r['ok'],
            'message' => "OpenVPN link {$v['name']} planned: server {$a['hostname']} (" . implode(', ', $v['a_networks']) . ") on UDP {$v['listen_port']}, client "
                       . ($b['hostname'] ?? $v['b_label']) . ' (' . implode(', ', $v['b_networks']) . "), transfer network {$v['tunnel_cidr']}",
            'metadata' => ['link_id' => $lid, 'deployment_id' => $r['deployment_id'], 'mode' => $mode, 'client_cn' => $link['client_cn'],
                           'server_serial' => $srv['serial'], 'client_serial' => $cli['serial']]]);
        if ($b) {
            return ['ok' => $r['ok'], 'errors' => $r['errors'], 'link_id' => $lid, 'deployment_id' => $r['deployment_id'], 'profile' => '', 'peer_settings' => []];
        }
        // For an outside device: its profile (with its private key, never stored) and the settings in words, shown once.
        $peer = ['Role' => 'OpenVPN client (TLS)', 'Server (this firewall)' => $v['a_endpoint'] . ' UDP ' . $v['listen_port'], 'Device' => 'tun',
                 'Topology' => 'p2p (pushed by the server)', 'Transfer network' => $v['tunnel_cidr'] . ' (address assigned by the server)',
                 'Server certificate name' => (string)vpn_ovpn_cert_cn($srv['cert']), 'Client certificate name' => (string)$link['client_cn'],
                 'Data ciphers' => VPN_OVPN_DATA_CIPHERS, 'Control channel' => 'tls-crypt (key in the profile)',
                 'Networks behind this firewall (route into the tunnel)' => implode(', ', $v['a_networks']),
                 'Networks behind the device' => implode(', ', $v['b_networks'])];
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'link_id' => $lid, 'deployment_id' => $r['deployment_id'],
                'profile' => vpn_ovpns2s_profile($link, $cli['key'], $tls), 'peer_settings' => $peer];
    }

    function vpn_ovpns2s_remove(array $l): array
    {
        db()->prepare("UPDATE vpn_ovpn_links SET status = 'removed' WHERE id = ?")->execute([(int)$l['id']]);
        $l['status'] = 'removed';
        $r = vpn_ovpns2s_publish($l, 'remove ' . $l['name']);
        audit_log('vpn.openvpn_s2s.remove', ['object_type' => 'firewall', 'object_id' => (string)$l['a_firewall_id'], 'success' => $r['ok'],
            'message' => "OpenVPN link {$l['name']} removed", 'metadata' => ['link_id' => (int)$l['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ovpns2s_last_deployment(array $l): ?array
    {
        $q = db()->prepare('SELECT d.id, d.status FROM policy_deployments d WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $q->execute([(int)$l['template_id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
