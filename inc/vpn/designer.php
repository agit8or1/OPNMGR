<?php
/**
 * VPN designer (3.100.0): plan a set of WireGuard site-to-site links in one go, from a reusable topology design.
 *
 *   point_to_point   two firewalls
 *   hub_spoke        one hub, each spoke linked to it
 *   full_mesh        every pair of the chosen firewalls
 *   partial_mesh     the pairs the user chose
 *   primary_backup   two hubs, each spoke linked to both (traffic follows the first link that is up)
 *
 * The preview allocates distinct transfer networks and, per firewall, distinct ports across the whole design, and
 * looks for conflicts the single-link wizard cannot see: two spokes with overlapping networks behind one hub, a
 * network another WireGuard peer on a firewall already routes, a network that overlaps a firewall's own interfaces,
 * offline sites, WireGuard never configured. Creating the design calls the normal site-to-site service once per link,
 * so each link gets the same validation, permissions, plan, approval and all-or-nothing rollback as the wizard.
 *
 * Spoke-to-spoke traffic is not routed through the hub in this version: spokes reach the hub's networks only.
 */

require_once __DIR__ . '/site_to_site.php';

const VPN_DESIGN_MAX_LINKS = 20;

if (!function_exists('vpn_design_types')) {
    function vpn_design_types(): array
    {
        return ['point_to_point' => 'Point to point', 'hub_spoke' => 'Hub and spoke', 'full_mesh' => 'Full mesh',
                'partial_mesh' => 'Partial mesh', 'primary_backup' => 'Primary and backup hubs'];
    }

    /**
     * The pairs a design produces. $in: type, nodes[] (firewall ids), hub, hub_backup, pairs[] ("a-b").
     * @return array{ok:bool, errors:string[], pairs:array<int,array{0:int,1:int,role:string}>}
     */
    function vpn_design_pairs(array $in): array
    {
        $type = (string)($in['type'] ?? '');
        $nodes = array_values(array_unique(array_filter(array_map('intval', (array)($in['nodes'] ?? [])))));
        $hub = (int)($in['hub'] ?? 0);
        $hub2 = (int)($in['hub_backup'] ?? 0);
        $e = [];
        $pairs = [];
        switch ($type) {
            case 'point_to_point':
                if (count($nodes) !== 2) { $e[] = 'Choose exactly two firewalls'; break; }
                $pairs[] = [$nodes[0], $nodes[1], 'role' => 'link'];
                break;
            case 'hub_spoke':
                if (!$hub) { $e[] = 'Choose the hub'; break; }
                foreach ($nodes as $n) { if ($n !== $hub) { $pairs[] = [$hub, $n, 'role' => 'spoke']; } }
                if (!$pairs) { $e[] = 'Choose at least one spoke besides the hub'; }
                break;
            case 'full_mesh':
                if (count($nodes) < 3) { $e[] = 'A mesh needs at least three firewalls'; break; }
                for ($i = 0; $i < count($nodes); $i++) {
                    for ($j = $i + 1; $j < count($nodes); $j++) { $pairs[] = [$nodes[$i], $nodes[$j], 'role' => 'mesh']; }
                }
                break;
            case 'partial_mesh':
                foreach ((array)($in['pairs'] ?? []) as $p) {
                    if (preg_match('/^(\d+)-(\d+)$/', (string)$p, $m) && $m[1] !== $m[2]) { $pairs[] = [(int)$m[1], (int)$m[2], 'role' => 'mesh']; }
                }
                if (!$pairs) { $e[] = 'Choose the pairs to connect'; }
                break;
            case 'primary_backup':
                if (!$hub || !$hub2 || $hub === $hub2) { $e[] = 'Choose a primary and a different backup hub'; break; }
                foreach ($nodes as $n) {
                    if ($n === $hub || $n === $hub2) { continue; }
                    $pairs[] = [$hub, $n, 'role' => 'primary'];
                    $pairs[] = [$hub2, $n, 'role' => 'backup'];
                }
                if (!$pairs) { $e[] = 'Choose at least one site besides the hubs'; }
                break;
            default:
                $e[] = 'Choose a design';
        }
        $seen = [];
        $pairs = array_values(array_filter($pairs, function ($p) use (&$seen) {
            $k = min($p[0], $p[1]) . '-' . max($p[0], $p[1]);
            if (isset($seen[$k])) { return false; }
            return $seen[$k] = true;
        }));
        if (count($pairs) > VPN_DESIGN_MAX_LINKS) {
            $e[] = 'A design makes at most ' . VPN_DESIGN_MAX_LINKS . ' links at a time (this one makes ' . count($pairs) . ')';
        }
        return ['ok' => !$e, 'errors' => $e, 'pairs' => $pairs];
    }

    /** What the designer needs to know about a firewall: identity, state, networks, routes other peers carry. */
    function vpn_design_node(int $id): array
    {
        $fw = platform_firewall($id);
        if (!$fw || !scope_can_firewall($id)) {
            return ['id' => $id, 'ok' => false, 'reason' => 'Not found or outside your scope'];
        }
        $inv = vpn_s2s_inventory($id);
        $routed = [];
        $base = policy_base_config($id);
        if ($base['ok'] && ($doc = policy_dom_load($base['xml']))) {
            $x = new DOMXPath($doc);
            foreach ($x->query('//OPNsense/wireguard/client/clients/client[enabled="1"]') as $c) {
                foreach (array_filter(array_map('trim', explode(',', (string)$x->query('tunneladdress', $c)->item(0)?->textContent))) as $a) {
                    if (!str_contains($a, ':')) { $routed[] = [$a, (string)$x->query('name', $c)->item(0)?->textContent]; }
                }
            }
        }
        $online = $fw['last_checkin'] && strtotime((string)$fw['last_checkin']) > time() - 600;
        $opn = platform_adapter($fw)->family() === 'opnsense' && !empty($fw['platform_verified_at']);
        return ['id' => $id, 'ok' => true, 'hostname' => $fw['hostname'], 'customer_id' => $fw['customer_id'], 'online' => $online,
                'opnsense' => $opn, 'wireguard' => $inv['has_wireguard'], 'backup' => $inv['ok'], 'lans' => $inv['lans'],
                'nets' => $inv['nets'], 'ports' => $inv['ports'], 'tunnels' => $inv['tunnels'], 'routed' => $routed,
                'endpoint' => firewall_wan_address($fw)];
    }

    /**
     * Preview a design: per link the allocated settings, blockers (the link cannot be created) and warnings.
     * @return array{ok:bool, errors:string[], nodes:array, links:array, creatable:int}
     */
    function vpn_design_preview(array $in): array
    {
        $p = vpn_design_pairs($in);
        if (!$p['ok']) {
            return ['ok' => false, 'errors' => $p['errors'], 'nodes' => [], 'links' => [], 'creatable' => 0];
        }
        $nodes = [];
        foreach ($p['pairs'] as $pr) {
            foreach ([$pr[0], $pr[1]] as $id) { $nodes[$id] ??= vpn_design_node($id); }
        }
        // Allocation across the design: transfer /30s, and per firewall one port per link.
        $used = [];
        foreach ($nodes as $n) { if ($n['ok']) { $used = array_merge($used, $n['nets'], $n['tunnels']); } }
        foreach (db()->query("SELECT tunnel_cidr FROM vpn_wg_links WHERE status = 'active' UNION SELECT tunnel_cidr FROM vpn_wg_servers WHERE status = 'active'")
                     ->fetchAll(PDO::FETCH_COLUMN) as $t) { $used[] = $t; }
        $nextPort = [];
        foreach ($nodes as $id => $n) { $nextPort[$id] = 51900; }
        $takePort = function (int $id) use (&$nextPort, $nodes): int {
            $port = $nextPort[$id];
            while (in_array($port, $nodes[$id]['ports'] ?? [], true)) { $port++; }
            $nextPort[$id] = $port + 1;
            return $port;
        };
        $takeTransfer = function () use (&$used): ?string {
            for ($x = 0; $x < 256; $x++) {
                for ($y = 0; $y < 256; $y += 4) {
                    $c = "10.255.{$x}.{$y}/30";
                    if (!array_filter($used, fn($n) => vpn_wg_overlaps($c, $n))) { $used[] = $c; return $c; }
                }
            }
            return null;
        };
        // Networks each node will reach through the design (to find two remote sites with overlapping networks).
        $reach = [];
        foreach ($p['pairs'] as $pr) {
            $reach[$pr[0]][] = $pr[1];
            $reach[$pr[1]][] = $pr[0];
        }
        // 3.114.0: spoke-to-spoke through the hub (hub and spoke, primary and backup). The hub's side of each spoke link
        // also lists the other spokes' networks, so a spoke routes them through the hub (AllowedIPs) and the hub's
        // per-link rule (other site -> this side's networks) lets the traffic on to the next spoke. Spokes then reach each
        // other's networks, so overlaps between spokes become conflicts.
        $viaHub = !empty($in['spoke_to_spoke']) && in_array((string)($in['type'] ?? ''), ['hub_spoke', 'primary_backup'], true);
        $spokeOf = [];   // hub id => spoke ids
        foreach ($p['pairs'] as $pr) {
            if (in_array($pr['role'], ['spoke', 'primary', 'backup'], true)) { $spokeOf[$pr[0]][] = $pr[1]; }
        }
        $links = [];
        $creatable = 0;
        foreach ($p['pairs'] as $pr) {
            [$a, $b] = [$nodes[$pr[0]], $nodes[$pr[1]]];
            $extraHub = [];
            if ($viaHub && isset($spokeOf[$pr[0]]) && in_array($pr['role'], ['spoke', 'primary', 'backup'], true)) {
                foreach ($spokeOf[$pr[0]] as $other) {
                    if ($other !== $pr[1] && !empty($nodes[$other]['ok'])) { $extraHub = array_merge($extraHub, $nodes[$other]['lans']); }
                }
                $extraHub = array_values(array_unique($extraHub));
            }
            $block = [];
            $warn = [];
            foreach ([$a, $b] as $n) {
                if (!$n['ok']) { $block[] = "#{$n['id']}: {$n['reason']}"; continue; }
                if (!$n['opnsense']) { $block[] = "{$n['hostname']}: not a verified OPNsense firewall"; }
                if (!$n['backup']) { $block[] = "{$n['hostname']}: no usable configuration backup"; }
                elseif (!$n['wireguard']) { $block[] = "{$n['hostname']}: WireGuard has never been configured (open VPN > WireGuard once and save)"; }
                if (!$n['online']) { $warn[] = "{$n['hostname']} is offline: it cannot apply the change until it checks in, and the link rolls back if it does not in time"; }
                if (!$n['lans']) { $warn[] = "{$n['hostname']}: no LAN networks found; set them when creating the link"; }
            }
            $link = ['a' => $pr[0], 'b' => $pr[1], 'role' => $pr['role']];
            if (!$block) {
                $dup = db()->prepare("SELECT COUNT(*) FROM vpn_wg_links WHERE status = 'active' AND ((a_firewall_id = ? AND b_firewall_id = ?) OR (a_firewall_id = ? AND b_firewall_id = ?))");
                $dup->execute([$pr[0], $pr[1], $pr[1], $pr[0]]);
                if ((int)$dup->fetchColumn()) {
                    $block[] = 'These two firewalls are already linked';
                    $link['existing'] = vpn_design_existing($pr[0], $pr[1]);   // 3.114.0: its live state instead of only a conflict
                }
            }
            if (!$block) {
                foreach ([[$a, $b], [$b, $a]] as [$side, $other]) {
                    foreach ($other['lans'] as $net) {
                        foreach ($side['nets'] as $own) {
                            if (vpn_wg_overlaps($net, $own)) { $block[] = "{$other['hostname']}'s network {$net} overlaps {$side['hostname']}'s own network {$own}"; }
                        }
                        foreach ($side['routed'] as [$r, $who]) {
                            if (vpn_wg_overlaps($net, $r)) { $block[] = "{$side['hostname']} already routes {$r} to the WireGuard peer '{$who}'; {$other['hostname']}'s {$net} would need a second tunnel"; }
                        }
                        // Another remote site reached by the same firewall through this design with an overlapping network.
                        foreach ($reach[$side['id']] ?? [] as $rid) {
                            if ($rid === $other['id'] || empty($nodes[$rid]['ok'])) { continue; }
                            foreach ($nodes[$rid]['lans'] as $rn) {
                                if (vpn_wg_overlaps($net, $rn)) {
                                    $block[] = "{$side['hostname']} would reach {$net} at {$other['hostname']} and {$rn} at {$nodes[$rid]['hostname']}: the networks overlap";
                                }
                            }
                        }
                    }
                }
                if ($pr['role'] === 'backup') {
                    $warn[] = 'Backup link: both hubs route the spoke\'s networks; the spoke uses whichever tunnel answers. Failover is WireGuard\'s, not policy routing.';
                }
                foreach ($extraHub as $xn) {
                    foreach ($b['lans'] as $own) {
                        if (vpn_wg_overlaps($xn, $own)) { $block[] = "Spoke-to-spoke: {$b['hostname']}'s network {$own} overlaps another spoke's {$xn}"; }
                    }
                }
                if ($extraHub) {
                    $warn[] = 'Spoke-to-spoke: ' . $b['hostname'] . ' also reaches ' . implode(', ', $extraHub) . ' through the hub.';
                }
            }
            $block = array_values(array_unique($block));
            if (!$block) {
                $t = $takeTransfer();
                if ($t === null) { $block[] = 'No free transfer network left'; }
                else {
                    $link['settings'] = ['name' => substr('Link-' . preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', $a['hostname'])[0]) . '-'
                                                          . preg_replace('/[^0-9A-Za-z-]+/', '', explode('.', $b['hostname'])[0]), 0, 64),
                                         'tunnel_cidr' => $t, 'keepalive' => 25,
                                         'a_port' => $takePort($pr[0]), 'b_port' => $takePort($pr[1]),
                                         'a_endpoint' => $a['endpoint'], 'b_endpoint' => $b['endpoint'], 'a_wan_interface' => 'wan', 'b_wan_interface' => 'wan',
                                         'a_networks' => implode(', ', array_values(array_unique(array_merge($a['lans'], $extraHub)))), 'b_networks' => implode(', ', $b['lans'])];
                    $creatable++;
                }
            }
            $links[] = $link + ['blockers' => $block, 'warnings' => array_values(array_unique($warn))];
        }
        return ['ok' => true, 'errors' => [], 'nodes' => $nodes, 'links' => $links, 'creatable' => $creatable];
    }

    /** Create every creatable link of a previewed design through the normal site-to-site service. */
    function vpn_design_create(array $in): array
    {
        $pv = vpn_design_preview($in);
        if (!$pv['ok']) {
            return ['ok' => false, 'errors' => $pv['errors'], 'results' => []];
        }
        $results = [];
        foreach ($pv['links'] as $l) {
            if ($l['blockers'] || empty($l['settings'])) {
                $results[] = ['a' => $l['a'], 'b' => $l['b'], 'ok' => false, 'errors' => $l['blockers'] ?: ['Not creatable'], 'deployment_id' => 0];
                continue;
            }
            $r = vpn_s2s_create(platform_firewall($l['a']), platform_firewall($l['b']), $l['settings']);
            $results[] = ['a' => $l['a'], 'b' => $l['b'], 'ok' => $r['ok'], 'errors' => $r['errors'], 'deployment_id' => $r['deployment_id'], 'link_id' => $r['link_id']];
        }
        audit_log('vpn.designer.create', ['object_type' => 'vpn_design', 'object_id' => (string)($in['type'] ?? ''),
            'message' => sprintf('VPN design %s: %d of %d link(s) planned', (string)($in['type'] ?? ''), count(array_filter($results, fn($r) => $r['ok'])), count($results)),
            'metadata' => ['links' => array_map(fn($r) => [$r['a'], $r['b'], $r['ok']], $results)]]);
        return ['ok' => true, 'errors' => [], 'results' => $results];
    }

    /**
     * The active link between two firewalls with what each side last reported about it (3.114.0): status, latest
     * handshake, traffic counters and when the report arrived. Null when they are not linked.
     */
    function vpn_design_existing(int $a, int $b): ?array
    {
        $q = db()->prepare("SELECT * FROM vpn_wg_links WHERE status = 'active' AND ((a_firewall_id = ? AND b_firewall_id = ?) OR (a_firewall_id = ? AND b_firewall_id = ?)) LIMIT 1");
        $q->execute([$a, $b, $b, $a]);
        $l = $q->fetch(PDO::FETCH_ASSOC);
        if (!$l) { return null; }
        $side = function (int $fw, string $peerKey): ?array {
            $t = db()->prepare("SELECT status, latest_handshake, rx_bytes, tx_bytes, updated_at FROM firewall_vpn_tunnels WHERE firewall_id = ? AND vpn_type = 'wireguard' AND peer = ? LIMIT 1");
            $t->execute([$fw, $peerKey]);
            return $t->fetch(PDO::FETCH_ASSOC) ?: null;
        };
        return ['link_id' => (int)$l['id'], 'name' => (string)$l['name'], 'tunnel_cidr' => (string)$l['tunnel_cidr'],
                'sides' => [(int)$l['a_firewall_id'] => $side((int)$l['a_firewall_id'], (string)$l['b_public_key']),
                            (int)$l['b_firewall_id'] => $side((int)$l['b_firewall_id'], (string)$l['a_public_key'])]];
    }

    // --- saved designs (3.114.0, migration 0058) -------------------------------------------------------------------

    /** The design inputs worth keeping, normalised. */
    function vpn_design_input(array $in): array
    {
        return ['type' => array_key_exists((string)($in['type'] ?? ''), vpn_design_types()) ? (string)$in['type'] : 'hub_spoke',
                'nodes' => array_values(array_unique(array_filter(array_map('intval', (array)($in['nodes'] ?? []))))),
                'hub' => (int)($in['hub'] ?? 0), 'hub_backup' => (int)($in['hub_backup'] ?? 0),
                'pairs' => array_values(array_filter(array_map('strval', (array)($in['pairs'] ?? [])), fn($x) => preg_match('/^\d+-\d+$/', $x) === 1)),
                'spoke_to_spoke' => !empty($in['spoke_to_spoke'])];
    }

    /** Save (or overwrite by name) a design and its diagram layout ({"<firewall id>": [x, y]}). */
    function vpn_design_save(string $name, array $in, ?string $layoutJson, string $actor): array
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 100 || preg_match('/[\x00-\x1f<>]/', $name)) {
            return ['ok' => false, 'error' => 'Give the design a name (up to 100 characters)'];
        }
        $layout = [];
        foreach ((array)json_decode((string)$layoutJson, true) as $id => $xy) {
            if (ctype_digit((string)$id) && is_array($xy) && count($xy) === 2 && is_numeric($xy[0]) && is_numeric($xy[1])) {
                $layout[(int)$id] = [max(0, min(720, round((float)$xy[0], 1))), max(0, min(440, round((float)$xy[1], 1)))];
            }
        }
        $design = vpn_design_input($in);
        db()->prepare('INSERT INTO vpn_designs (name, design, layout, created_by) VALUES (?, ?, ?, ?)
                       ON DUPLICATE KEY UPDATE design = VALUES(design), layout = VALUES(layout)')
            ->execute([$name, json_encode($design), $layout ? json_encode($layout) : null, $actor]);
        audit_log('vpn.designer.save', ['object_type' => 'vpn_design', 'object_id' => $name, 'message' => "VPN design saved: {$name}",
            'metadata' => ['type' => $design['type'], 'firewalls' => $design['nodes']]]);
        return ['ok' => true, 'error' => ''];
    }

    /** Saved designs, newest first; firewalls outside the viewer's scope are left out of each. */
    function vpn_design_list(): array
    {
        $out = [];
        foreach (db()->query('SELECT id, name, design, layout, created_by, updated_at FROM vpn_designs ORDER BY updated_at DESC, id DESC')->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $d = vpn_design_input((array)json_decode((string)$r['design'], true));
            $d['nodes'] = array_values(array_filter($d['nodes'], 'scope_can_firewall'));
            foreach (['hub', 'hub_backup'] as $k) { if ($d[$k] && !scope_can_firewall($d[$k])) { $d[$k] = 0; } }
            $d['pairs'] = array_values(array_filter($d['pairs'], function ($pk) { [$x, $y] = array_map('intval', explode('-', $pk)); return scope_can_firewall($x) && scope_can_firewall($y); }));
            $out[] = ['id' => (int)$r['id'], 'name' => $r['name'], 'design' => $d, 'layout' => json_decode((string)$r['layout'], true) ?: [],
                      'created_by' => $r['created_by'], 'updated_at' => $r['updated_at']];
        }
        return $out;
    }

    function vpn_design_delete(int $id): array
    {
        $q = db()->prepare('SELECT name FROM vpn_designs WHERE id = ?');
        $q->execute([$id]);
        $name = $q->fetchColumn();
        if ($name === false) { return ['ok' => false, 'error' => 'Design not found']; }
        db()->prepare('DELETE FROM vpn_designs WHERE id = ?')->execute([$id]);
        audit_log('vpn.designer.delete', ['object_type' => 'vpn_design', 'object_id' => (string)$name, 'message' => "VPN design deleted: {$name}"]);
        return ['ok' => true, 'error' => ''];
    }
}
