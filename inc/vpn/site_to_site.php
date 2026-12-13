<?php
/**
 * VPN Manager, increment 2 (3.96.0): WireGuard site-to-site links between two managed OPNsense firewalls
 * ("Connect two locations"), started from either firewall's VPN tab.
 *
 * A link is one policy template (managed_by = 'vpn_site_to_site') whose single component renders each firewall's
 * side. Every change publishes a revision and plans ONE deployment to both firewalls with coordination
 * 'all_or_nothing': both apply together, both are verified by read-back, both agents must report a fresh handshake
 * with the other side, and only then are both confirmed. A failure on either side, or no handshake before the
 * recovery deadline, rolls both back (policy_coordinated_step()).
 */

require_once __DIR__ . '/wireguard.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

if (!function_exists('vpn_s2s_links_for')) {
    /** Active links that involve a firewall, with the other side's hostname. */
    function vpn_s2s_links_for(int $firewallId): array
    {
        $q = db()->prepare("SELECT l.*, fa.hostname AS a_hostname, fb.hostname AS b_hostname
                              FROM vpn_wg_links l JOIN firewalls fa ON fa.id = l.a_firewall_id JOIN firewalls fb ON fb.id = l.b_firewall_id
                             WHERE l.status = 'active' AND (l.a_firewall_id = ? OR l.b_firewall_id = ?) ORDER BY l.name");
        $q->execute([$firewallId, $firewallId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    function vpn_s2s_link(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM vpn_wg_links WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** What a firewall's newest backup says: interface networks, LAN networks, WireGuard ports and tunnel networks. */
    function vpn_s2s_inventory(int $firewallId): array
    {
        $out = ['ok' => false, 'nets' => [], 'lans' => [], 'ports' => [], 'tunnels' => [], 'has_wireguard' => false];
        $base = policy_base_config($firewallId);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc) {
            return $out;
        }
        $root = $doc->documentElement;
        $out['ok'] = true;
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $ip = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !ctype_digit($bits)) {
                    continue;
                }
                $net = long2ip(ip2long($ip) & ((~0 << (32 - (int)$bits)) & 0xFFFFFFFF)) . '/' . $bits;
                $out['nets'][] = $net;
                $dev = (string)policy_dom_text($i, 'if');
                if ($i->nodeName !== 'wan' && policy_dom_text($i, 'enable') !== null && !str_starts_with($dev, 'wg') && !str_starts_with($dev, 'lo')
                    && !str_starts_with($ip, '127.')) {
                    $out['lans'][] = $net;
                }
            }
        }
        $out['has_wireguard'] = policy_dom_path($root, 'OPNsense/wireguard/server') !== null;
        if ($srv = policy_dom_path($root, 'OPNsense/wireguard/server/servers')) {
            foreach (policy_dom_children($srv, 'server') as $n) {
                $out['ports'][] = (int)policy_dom_text($n, 'port');
                foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'tunneladdress')))) as $t) {
                    if (!str_contains($t, ':')) { $out['tunnels'][] = $t; }
                }
            }
        }
        return $out;
    }

    /** Suggested link settings for two firewalls. */
    function vpn_s2s_suggest(array $a, array $b): array
    {
        $ia = vpn_s2s_inventory((int)$a['id']);
        $ib = vpn_s2s_inventory((int)$b['id']);
        $short = fn(array $f) => substr(preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', (string)$f['hostname'])[0]), 0, 24) ?: ('fw' . $f['id']);
        $used = array_merge($ia['nets'], $ib['nets'], $ia['tunnels'], $ib['tunnels'], $ia['lans'], $ib['lans']);
        foreach (db()->query("SELECT tunnel_cidr FROM vpn_wg_links WHERE status = 'active' UNION SELECT tunnel_cidr FROM vpn_wg_servers WHERE status = 'active'")
                     ->fetchAll(PDO::FETCH_COLUMN) as $t) { $used[] = $t; }
        $transfer = null;
        for ($x = 0; $x < 256 && $transfer === null; $x++) {
            for ($y = 0; $y < 256; $y += 4) {
                $cand = "10.255.{$x}.{$y}/30";
                if (!array_filter($used, fn($n) => vpn_wg_overlaps($cand, $n))) { $transfer = $cand; break; }
            }
        }
        $port = 51900;
        while (in_array($port, $ia['ports'], true) || in_array($port, $ib['ports'], true)) { $port++; }
        $notes = [];
        foreach ([[$a, $ia], [$b, $ib]] as [$f, $inv]) {
            if (!$inv['ok']) { $notes[] = "{$f['hostname']}: no usable configuration backup yet, so nothing was checked against it."; }
            elseif (!$inv['has_wireguard']) { $notes[] = "{$f['hostname']}: WireGuard has never been configured; open VPN > WireGuard on it once and save, then take a new backup."; }
        }
        return ['name' => substr('Link-' . $short($a) . '-' . $short($b), 0, 64), 'tunnel_cidr' => $transfer ?? '10.255.0.0/30',
                'a_port' => $port, 'b_port' => $port, 'a_endpoint' => firewall_wan_address($a), 'b_endpoint' => firewall_wan_address($b),
                'a_networks' => $ia['lans'], 'b_networks' => $ib['lans'], 'notes' => $notes];
    }

    /** Validate link settings from a form. */
    function vpn_s2s_validate(array $in): array
    {
        $list = fn($v) => array_values(array_filter(array_map('trim', is_array($v) ? $v : (preg_split('/[\s,]+/', (string)$v) ?: []))));
        $v = ['name' => trim((string)($in['name'] ?? '')), 'tunnel_cidr' => trim((string)($in['tunnel_cidr'] ?? '')), 'keepalive' => (int)($in['keepalive'] ?? 25)];
        $e = [];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        [$net, $bits] = array_pad(explode('/', $v['tunnel_cidr'], 2), 2, '');
        $l = ip2long($net);
        if ($l === false || $bits !== '30' || ($l & 3) !== 0 || !vpn_wg_overlaps('10.0.0.0/8', $v['tunnel_cidr']) && !vpn_wg_overlaps('172.16.0.0/12', $v['tunnel_cidr'])
            && !vpn_wg_overlaps('192.168.0.0/16', $v['tunnel_cidr']) && !vpn_wg_overlaps('100.64.0.0/10', $v['tunnel_cidr'])) {
            $e[] = 'Transfer network: an aligned private /30, e.g. 10.255.0.0/30';
        }
        if ($v['keepalive'] < 0 || $v['keepalive'] > 600) { $e[] = 'Keepalive: 0 to 600 seconds'; }
        foreach (['a' => 'This site', 'b' => 'Other site'] as $s => $label) {
            $v["{$s}_port"] = (int)($in["{$s}_port"] ?? 0);
            $v["{$s}_endpoint"] = strtolower(trim((string)($in["{$s}_endpoint"] ?? '')));
            $v["{$s}_wan_interface"] = trim((string)($in["{$s}_wan_interface"] ?? 'wan')) ?: 'wan';
            $v["{$s}_networks"] = $list($in["{$s}_networks"] ?? '');
            if ($v["{$s}_port"] < 1024 || $v["{$s}_port"] > 65535) { $e[] = "{$label}: UDP port 1024 to 65535"; }
            if (!policy_valid_ip($v["{$s}_endpoint"]) && !policy_valid_hostname($v["{$s}_endpoint"])) { $e[] = "{$label}: the public address or DNS name of its WAN"; }
            if (!policy_valid_iface_key($v["{$s}_wan_interface"])) { $e[] = "{$label}: WAN interface key"; }
            if (!$v["{$s}_networks"]) { $e[] = "{$label}: at least one network the other site reaches"; }
            foreach ($v["{$s}_networks"] as $n) {
                if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $e[] = "{$label}: '{$n}' is not a network-aligned CIDR"; }
                elseif (vpn_wg_overlaps($n, '0.0.0.0/1') && vpn_wg_overlaps($n, '128.0.0.0/1')) { $e[] = "{$label}: a default route cannot be a site network"; }
            }
        }
        foreach ($v['a_networks'] as $x) {
            foreach ($v['b_networks'] as $y) {
                if (policy_valid_cidr($x) && policy_valid_cidr($y) && vpn_wg_overlaps($x, $y)) { $e[] = "{$x} and {$y} overlap; the two sites need distinct networks"; }
            }
        }
        return ['ok' => !$e, 'errors' => array_values(array_unique($e)), 'values' => $v];
    }

    /** Content for the link's template (no secrets). */
    function vpn_s2s_content(array $link): array
    {
        $c = ['key' => 'wg_s2s_' . (int)$link['id'], 'type' => 'wireguard_site_to_site', 'link_id' => (int)$link['id'], 'name' => $link['name'],
              'tunnel_cidr' => $link['tunnel_cidr'], 'keepalive' => (int)$link['keepalive']];
        foreach (['a', 'b'] as $s) {
            $c["{$s}_firewall_id"] = (int)$link["{$s}_firewall_id"];
            $c["{$s}_port"] = (string)$link["{$s}_port"];
            $c["{$s}_endpoint"] = $link["{$s}_endpoint"];
            $c["{$s}_wan_interface"] = $link["{$s}_wan_interface"];
            $c["{$s}_networks"] = json_decode((string)$link["{$s}_networks"], true) ?: [];
            $c["{$s}_public_key"] = $link["{$s}_public_key"];
        }
        if ($link['status'] === 'removed') {
            $c['removed'] = true;
        }
        return ['variables' => [], 'components' => [$c]];
    }

    /** Publish a revision and plan one coordinated deployment to both firewalls. */
    function vpn_s2s_publish(array $link, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $tid = (int)$link['template_id'];
        $content = vpn_s2s_content($link);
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
        $checks = $link['status'] === 'active'
            ? [['firewall_id' => (int)$link['a_firewall_id'], 'peer_public_key' => $link['b_public_key']],
               ['firewall_id' => (int)$link['b_firewall_id'], 'peer_public_key' => $link['a_public_key']]]
            : [];
        $dep = policy_deployment_create((int)$draft['id'], [(int)$link['a_firewall_id'], (int)$link['b_firewall_id']], 'VPN link: ' . $why,
                                        ['coordination' => 'all_or_nothing', 'link_check' => $checks]);
        if (!$dep['ok']) {
            return $fail([$dep['error']]);
        }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /** Connect two firewalls. @return array{ok:bool, errors:string[], link_id:int, deployment_id:int} */
    function vpn_s2s_create(array $a, array $b, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'link_id' => 0, 'deployment_id' => 0];
        if ((int)$a['id'] === (int)$b['id']) {
            return $fail(['Choose two different firewalls']);
        }
        foreach ([$a, $b] as $f) {
            if (platform_adapter($f)->family() !== 'opnsense') {
                return $fail(["{$f['hostname']}: site-to-site links are available between verified OPNsense firewalls only"]);
            }
        }
        $dup = db()->prepare("SELECT COUNT(*) FROM vpn_wg_links WHERE status = 'active'
                                AND ((a_firewall_id = ? AND b_firewall_id = ?) OR (a_firewall_id = ? AND b_firewall_id = ?))");
        $dup->execute([(int)$a['id'], (int)$b['id'], (int)$b['id'], (int)$a['id']]);
        if ((int)$dup->fetchColumn() > 0) {
            return $fail(['These two firewalls are already linked']);
        }
        $val = vpn_s2s_validate($input);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $v = $val['values'];
        $ka = vpn_wg_keypair();
        $kb = vpn_wg_keypair();
        $psk = vpn_wg_psk();
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            db()->prepare('INSERT INTO vpn_wg_links (name, tunnel_cidr, keepalive, a_firewall_id, a_port, a_endpoint, a_wan_interface, a_networks,
                               a_public_key, a_private_key_enc, b_firewall_id, b_port, b_endpoint, b_wan_interface, b_networks, b_public_key,
                               b_private_key_enc, psk_enc, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$v['name'], $v['tunnel_cidr'], $v['keepalive'], (int)$a['id'], $v['a_port'], $v['a_endpoint'], $v['a_wan_interface'],
                           json_encode($v['a_networks']), $ka['public'], opnmgr_encrypt($ka['private']), (int)$b['id'], $v['b_port'], $v['b_endpoint'],
                           $v['b_wan_interface'], json_encode($v['b_networks']), $kb['public'], opnmgr_encrypt($kb['private']), opnmgr_encrypt($psk), $actor]);
            $lid = (int)db()->lastInsertId();
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_site_to_site')")
                ->execute(["VPN link #{$lid}", "WireGuard link {$v['name']} between {$a['hostname']} and {$b['hostname']}. Managed from the VPN tab.", $actor]);
            db()->prepare('UPDATE vpn_wg_links SET template_id = ? WHERE id = ?')->execute([(int)db()->lastInsertId(), $lid]);
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_s2s_create: ' . $e->getMessage());
            return $fail(['The link could not be saved']);
        }
        $link = vpn_s2s_link($lid);
        $r = vpn_s2s_publish($link, "connect {$a['hostname']} and {$b['hostname']}");
        audit_log('vpn.site_to_site.create', ['object_type' => 'firewall', 'object_id' => (string)$a['id'], 'success' => $r['ok'],
            'message' => "WireGuard link {$v['name']} planned between {$a['hostname']} (" . implode(', ', $v['a_networks']) . ") and {$b['hostname']} ("
                         . implode(', ', $v['b_networks']) . ")",
            'metadata' => ['link_id' => $lid, 'deployment_id' => $r['deployment_id'], 'a_public_key' => $ka['public'], 'b_public_key' => $kb['public']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'link_id' => $lid, 'deployment_id' => $r['deployment_id']];
    }

    /** Remove a link from both firewalls. */
    function vpn_s2s_remove(array $link): array
    {
        db()->prepare("UPDATE vpn_wg_links SET status = 'removed' WHERE id = ?")->execute([(int)$link['id']]);
        $link['status'] = 'removed';
        $r = vpn_s2s_publish($link, 'remove ' . $link['name']);
        audit_log('vpn.site_to_site.remove', ['object_type' => 'firewall', 'object_id' => (string)$link['a_firewall_id'], 'success' => $r['ok'],
            'message' => "WireGuard link {$link['name']} removed", 'metadata' => ['link_id' => (int)$link['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    /** The link's newest deployment and its two targets, for the VPN tab. */
    function vpn_s2s_last_deployment(array $link): ?array
    {
        $q = db()->prepare('SELECT id, status FROM policy_deployments WHERE template_id = ? ORDER BY id DESC LIMIT 1');
        $q->execute([(int)$link['template_id']]);
        $d = $q->fetch(PDO::FETCH_ASSOC);
        if (!$d) {
            return null;
        }
        $t = db()->prepare('SELECT firewall_id, status, blockers, detail FROM policy_deployment_targets WHERE deployment_id = ?');
        $t->execute([(int)$d['id']]);
        $d['targets'] = $t->fetchAll(PDO::FETCH_ASSOC);
        return $d;
    }
}
