<?php
/**
 * VPN Manager (3.102.0): IPsec site-to-site links, IKEv2 with a pre-shared key, from a firewall's VPN tab.
 *
 *   managed    two managed OPNsense firewalls: one template deployed to both, all or nothing (both apply, both are
 *              verified, both agents must report the connection up, or both roll back)
 *   external   one managed firewall and a device outside OPNManager (cloud gateway, partner router): only the managed
 *              side is written; the other side's settings and the key are shown once to configure that device
 *
 * Each side gets a Swanctl connection, local and remote authentication (PSK, identities = the endpoints), one child
 * (tunnel mode, the two sites' networks as traffic selectors), the key in OPNsense/IPsec/preSharedKeys, aliases of both
 * sites' networks, a rule on the IPsec interface (enc0) and WAN rules for IKE and NAT-T (3.116.0: OPNsense's automatic
 * IPsec WAN rules do not cover Swanctl connections; UDP encapsulation is forced so ESP needs no rule).
 */

require_once __DIR__ . '/wireguard.php';   // shared network helpers
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_IPSEC_PROPOSALS = [
    'modern'     => ['label' => 'Modern (AES-256-GCM, Curve25519)', 'ike' => 'aes256gcm16-sha256-x25519', 'esp' => 'aes256gcm16-x25519'],
    'compatible' => ['label' => 'Compatible (AES-256, SHA-256, DH group 14)', 'ike' => 'aes256-sha256-modp2048', 'esp' => 'aes256-sha256-modp2048'],
];

if (!function_exists('vpn_ipsec_links_for')) {
    function vpn_ipsec_links_for(int $firewallId): array
    {
        $q = db()->prepare("SELECT l.*, fa.hostname AS a_hostname, fb.hostname AS b_hostname
                              FROM vpn_ipsec_links l JOIN firewalls fa ON fa.id = l.a_firewall_id LEFT JOIN firewalls fb ON fb.id = l.b_firewall_id
                             WHERE l.status = 'active' AND (l.a_firewall_id = ? OR l.b_firewall_id = ?) ORDER BY l.name");
        $q->execute([$firewallId, $firewallId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    function vpn_ipsec_link(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM vpn_ipsec_links WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** A random pre-shared key: 32 bytes, base64 without padding (safe in every IPsec implementation's input). */
    function vpn_ipsec_psk(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /** @return array{ok:bool, errors:string[], values:array} */
    function vpn_ipsec_validate(array $in, string $mode): array
    {
        $list = fn($v) => array_values(array_filter(array_map('trim', is_array($v) ? $v : (preg_split('/[\s,]+/', (string)$v) ?: []))));
        $e = [];
        $v = ['name' => trim((string)($in['name'] ?? '')), 'proposal' => (string)($in['proposal'] ?? 'modern'), 'b_label' => trim((string)($in['b_label'] ?? ''))];
        if (!vpn_wg_valid_name($v['name'])) { $e[] = 'Name: letters, digits, ".", "_", "-" and spaces, 64 at most'; }
        if (!isset(VPN_IPSEC_PROPOSALS[$v['proposal']])) { $e[] = 'Choose an encryption set'; }
        foreach (['a' => 'This site', 'b' => $mode === 'external' ? 'The other device' : 'Other site'] as $s => $label) {
            $v["{$s}_endpoint"] = strtolower(trim((string)($in["{$s}_endpoint"] ?? '')));
            $v["{$s}_networks"] = $list($in["{$s}_networks"] ?? '');
            $v["{$s}_wan_interface"] = trim((string)($in["{$s}_wan_interface"] ?? 'wan')) ?: 'wan';
            if (!policy_valid_ip($v["{$s}_endpoint"]) && !policy_valid_hostname($v["{$s}_endpoint"])) { $e[] = "{$label}: the public address or DNS name"; }
            if (!$v["{$s}_networks"]) { $e[] = "{$label}: at least one network"; }
            foreach ($v["{$s}_networks"] as $n) {
                if (!policy_valid_cidr($n) && !policy_valid_ip($n)) { $e[] = "{$label}: '{$n}' is not a network-aligned CIDR"; }
                elseif (str_contains($n, ':')) { $e[] = "{$label}: IPv6 networks are not supported for IPsec links yet"; }
                elseif (vpn_wg_overlaps($n, '0.0.0.0/1') && vpn_wg_overlaps($n, '128.0.0.0/1')) { $e[] = "{$label}: a default route cannot be a site network"; }
            }
            if (!policy_valid_iface_key($v["{$s}_wan_interface"])) { $e[] = "{$label}: WAN interface key"; }
        }
        if ($v['a_endpoint'] !== '' && $v['a_endpoint'] === $v['b_endpoint']) { $e[] = 'The two endpoints must differ'; }
        foreach ($v['a_networks'] as $x) {
            foreach ($v['b_networks'] as $y) {
                if ((policy_valid_cidr($x) || policy_valid_ip($x)) && (policy_valid_cidr($y) || policy_valid_ip($y)) && vpn_wg_overlaps($x, $y)) {
                    $e[] = "{$x} and {$y} overlap; the two sites need distinct networks";
                }
            }
        }
        if ($mode === 'external' && ($v['b_label'] === '' || mb_strlen($v['b_label']) > 128)) { $e[] = 'Name the other device (e.g. "Azure VPN gateway")'; }
        return ['ok' => !$e, 'errors' => array_values(array_unique($e)), 'values' => $v];
    }

    /** Suggested settings: endpoints and LAN networks from the newest backups. */
    function vpn_ipsec_suggest(array $a, ?array $b): array
    {
        require_once __DIR__ . '/site_to_site.php';
        $ia = vpn_s2s_inventory((int)$a['id']);
        $out = ['name' => 'IPsec-' . substr(preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', (string)$a['hostname'])[0]), 0, 24),
                'a_endpoint' => firewall_wan_address($a), 'a_networks' => $ia['lans'], 'b_endpoint' => '', 'b_networks' => [], 'notes' => []];
        if ($b) {
            $ib = vpn_s2s_inventory((int)$b['id']);
            $out['name'] .= '-' . substr(preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', (string)$b['hostname'])[0]), 0, 24);
            $out['b_endpoint'] = firewall_wan_address($b);
            $out['b_networks'] = $ib['lans'];
        }
        $out['name'] = substr($out['name'], 0, 64);
        return $out;
    }

    function vpn_ipsec_content(array $l): array
    {
        $c = ['key' => 'ipsec_' . (int)$l['id'], 'type' => 'ipsec_site_to_site', 'link_id' => (int)$l['id'], 'name' => $l['name'], 'mode' => $l['mode'],
              'ike_proposal' => $l['ike_proposal'], 'esp_proposal' => $l['esp_proposal'], 'psk_sha256' => hash('sha256', (string)$l['psk_enc'])];
        foreach (['a', 'b'] as $s) {
            $c["{$s}_firewall_id"] = $l["{$s}_firewall_id"] !== null ? (int)$l["{$s}_firewall_id"] : 0;
            $c["{$s}_endpoint"] = $l["{$s}_endpoint"];
            $c["{$s}_wan_interface"] = (string)($l["{$s}_wan_interface"] ?? 'wan');
            $c["{$s}_networks"] = json_decode((string)$l["{$s}_networks"], true) ?: [];
        }
        if ($l['status'] === 'removed') { $c['removed'] = true; }
        return ['variables' => [], 'components' => [$c]];
    }

    function vpn_ipsec_publish(array $l, string $why): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $draft = policy_revision_create_draft((int)$l['template_id'], vpn_ipsec_content($l));
        if (!$draft['ok']) {
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft((int)$l['template_id'], vpn_ipsec_content($l));
            if (!$draft['ok']) { return $fail([$draft['error']]); }
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) { return $fail($pub['errors']); }
        if ($l['mode'] === 'managed') {
            $checks = $l['status'] === 'active'
                ? [['firewall_id' => (int)$l['a_firewall_id'], 'vpn_type' => 'ipsec', 'name' => $l['name']],
                   ['firewall_id' => (int)$l['b_firewall_id'], 'vpn_type' => 'ipsec', 'name' => $l['name']]] : [];
            $dep = policy_deployment_create((int)$draft['id'], [(int)$l['a_firewall_id'], (int)$l['b_firewall_id']], 'IPsec link: ' . $why,
                                            ['coordination' => 'all_or_nothing', 'link_check' => $checks]);
        } else {
            $dep = policy_deployment_create((int)$draft['id'], [(int)$l['a_firewall_id']], 'IPsec link: ' . $why);
        }
        if (!$dep['ok']) { return $fail([$dep['error']]); }
        return ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']];
    }

    /**
     * Create a link. $b is the other managed firewall, or null for a device outside OPNManager.
     * @return array{ok:bool, errors:string[], link_id:int, deployment_id:int, psk:string, peer_settings:array}
     */
    function vpn_ipsec_create(array $a, ?array $b, array $input): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'link_id' => 0, 'deployment_id' => 0, 'psk' => '', 'peer_settings' => []];
        $mode = $b ? 'managed' : 'external';
        if ($b && (int)$a['id'] === (int)$b['id']) { return $fail(['Choose two different firewalls']); }
        foreach (array_filter([$a, $b]) as $f) {
            if (platform_adapter($f)->family() !== 'opnsense') {
                return $fail(["{$f['hostname']}: IPsec links are available on verified OPNsense firewalls only"]);
            }
        }
        $val = vpn_ipsec_validate($input, $mode);
        if (!$val['ok']) { return $fail($val['errors']); }
        $v = $val['values'];
        if ($b) {
            $dup = db()->prepare("SELECT COUNT(*) FROM vpn_ipsec_links WHERE status = 'active'
                                    AND ((a_firewall_id = ? AND b_firewall_id = ?) OR (a_firewall_id = ? AND b_firewall_id = ?))");
            $dup->execute([(int)$a['id'], (int)$b['id'], (int)$b['id'], (int)$a['id']]);
            if ((int)$dup->fetchColumn()) { return $fail(['These two firewalls already have an IPsec link']); }
        }
        $prop = VPN_IPSEC_PROPOSALS[$v['proposal']];
        $psk = vpn_ipsec_psk();
        $actor = policy_actor();
        db()->beginTransaction();
        try {
            db()->prepare('INSERT INTO vpn_ipsec_links (name, mode, a_firewall_id, a_endpoint, a_wan_interface, a_networks, b_firewall_id, b_endpoint,
                               b_wan_interface, b_networks, b_label, ike_proposal, esp_proposal, psk_enc, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$v['name'], $mode, (int)$a['id'], $v['a_endpoint'], $v['a_wan_interface'], json_encode($v['a_networks']), $b ? (int)$b['id'] : null,
                           $v['b_endpoint'], $b ? $v['b_wan_interface'] : null, json_encode($v['b_networks']), $b ? null : $v['b_label'],
                           $prop['ike'], $prop['esp'], opnmgr_encrypt($psk), $actor]);
            $lid = (int)db()->lastInsertId();
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_ipsec')")
                ->execute(["IPsec link #{$lid}", "IPsec link {$v['name']} between {$a['hostname']} and " . ($b['hostname'] ?? $v['b_label']) . '. Managed from the VPN tab.', $actor]);
            db()->prepare('UPDATE vpn_ipsec_links SET template_id = ? WHERE id = ?')->execute([(int)db()->lastInsertId(), $lid]);
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            error_log('vpn_ipsec_create: ' . $e->getMessage());
            return $fail(['The link could not be saved']);
        }
        $link = vpn_ipsec_link($lid);
        $r = vpn_ipsec_publish($link, 'connect ' . $a['hostname'] . ' and ' . ($b['hostname'] ?? $v['b_label']));
        audit_log('vpn.ipsec.create', ['object_type' => 'firewall', 'object_id' => (string)$a['id'], 'success' => $r['ok'],
            'message' => "IPsec link {$v['name']} planned between {$a['hostname']} (" . implode(', ', $v['a_networks']) . ') and '
                       . ($b['hostname'] ?? "{$v['b_label']} at {$v['b_endpoint']}") . ' (' . implode(', ', $v['b_networks']) . "), {$v['proposal']} encryption",
            'metadata' => ['link_id' => $lid, 'deployment_id' => $r['deployment_id'], 'mode' => $mode]]);
        // For an outside device: everything its administrator needs, shown once (the key is not shown again).
        $peer = $b ? [] : ['IKE version' => 'IKEv2', 'Remote gateway (this firewall)' => $v['a_endpoint'], 'Local identity' => $v['b_endpoint'],
                           'Remote identity' => $v['a_endpoint'], 'Authentication' => 'Pre-shared key',
                           'Phase 1 (IKE)' => $prop['ike'], 'Phase 2 (ESP)' => $prop['esp'], 'Local networks' => implode(', ', $v['b_networks']),
                           'Remote networks' => implode(', ', $v['a_networks']), 'Mode' => 'Tunnel, policy-based', 'Dead peer detection' => '30 seconds'];
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'link_id' => $lid, 'deployment_id' => $r['deployment_id'],
                'psk' => $b ? '' : $psk, 'peer_settings' => $peer];
    }

    function vpn_ipsec_remove(array $l): array
    {
        db()->prepare("UPDATE vpn_ipsec_links SET status = 'removed' WHERE id = ?")->execute([(int)$l['id']]);
        $l['status'] = 'removed';
        $r = vpn_ipsec_publish($l, 'remove ' . $l['name']);
        audit_log('vpn.ipsec.remove', ['object_type' => 'firewall', 'object_id' => (string)$l['a_firewall_id'], 'success' => $r['ok'],
            'message' => "IPsec link {$l['name']} removed", 'metadata' => ['link_id' => (int)$l['id'], 'deployment_id' => $r['deployment_id']]]);
        return ['ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id']];
    }

    function vpn_ipsec_last_deployment(array $l): ?array
    {
        $q = db()->prepare('SELECT d.id, d.status FROM policy_deployments d WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $q->execute([(int)$l['template_id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
