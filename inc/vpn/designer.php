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
// 3.119.0: hub and spoke with the maximum number of spokes is the largest legitimate design (hub + 20 spokes).
const VPN_DESIGN_MAX_NODES = VPN_DESIGN_MAX_LINKS + 1;
const VPN_DESIGN_MAX_LAYOUT_BYTES = 8192;
const VPN_DESIGN_VISIBILITY = ['private' => 'Only me (and administrators)', 'customer_read' => 'Shared with the customer\'s team: view',
                               'customer_edit' => 'Shared with the customer\'s team: view and edit'];

if (!function_exists('vpn_design_types')) {
    function vpn_design_types(): array
    {
        return ['point_to_point' => 'Point to point', 'hub_spoke' => 'Hub and spoke', 'full_mesh' => 'Full mesh',
                'partial_mesh' => 'Partial mesh', 'primary_backup' => 'Primary and backup hubs'];
    }

    /**
     * The pairs a design produces. $in: type, nodes[] (firewall ids), hub, hub_backup, pairs[] ("a-b").
     *
     * 3.119.0 (security audit): sizes are checked before anything is generated. The raw lists are bounded, duplicates
     * are refused rather than silently merged, and the number of links a full mesh or a primary/backup design would
     * make is computed arithmetically first, so an oversized request costs O(input) and never O(n²).
     * @return array{ok:bool, errors:string[], pairs:array<int,array{0:int,1:int,role:string}>}
     */
    function vpn_design_pairs(array $in): array
    {
        $type = (string)($in['type'] ?? '');
        $chk = vpn_design_check_input($in);
        if (!$chk['ok']) {
            return ['ok' => false, 'errors' => $chk['errors'], 'pairs' => []];
        }
        $nodes = $chk['nodes'];
        $hub = $chk['hub'];
        $hub2 = $chk['hub_backup'];
        $n = count($nodes);
        $e = [];
        $pairs = [];
        $tooMany = fn(int $k) => 'A design makes at most ' . VPN_DESIGN_MAX_LINKS . " links at a time (this one would make {$k})";
        switch ($type) {
            case 'point_to_point':
                if ($n !== 2) { $e[] = 'Choose exactly two firewalls'; break; }
                $pairs[] = [$nodes[0], $nodes[1], 'role' => 'link'];
                break;
            case 'hub_spoke':
                if (!$hub) { $e[] = 'Choose the hub'; break; }
                $spokes = array_values(array_filter($nodes, fn($x) => $x !== $hub));
                if (count($spokes) > VPN_DESIGN_MAX_LINKS) { $e[] = $tooMany(count($spokes)); break; }
                foreach ($spokes as $s) { $pairs[] = [$hub, $s, 'role' => 'spoke']; }
                if (!$pairs) { $e[] = 'Choose at least one spoke besides the hub'; }
                break;
            case 'full_mesh':
                if ($n < 3) { $e[] = 'A mesh needs at least three firewalls'; break; }
                $links = intdiv($n * ($n - 1), 2);
                if ($links > VPN_DESIGN_MAX_LINKS) { $e[] = $tooMany($links); break; }
                for ($i = 0; $i < $n; $i++) {
                    for ($j = $i + 1; $j < $n; $j++) { $pairs[] = [$nodes[$i], $nodes[$j], 'role' => 'mesh']; }
                }
                break;
            case 'partial_mesh':
                foreach ($chk['pairs'] as [$a, $b]) { $pairs[] = [$a, $b, 'role' => 'mesh']; }
                if (!$pairs) { $e[] = 'Choose the pairs to connect'; }
                break;
            case 'primary_backup':
                if (!$hub || !$hub2 || $hub === $hub2) { $e[] = 'Choose a primary and a different backup hub'; break; }
                $sites = array_values(array_filter($nodes, fn($x) => $x !== $hub && $x !== $hub2));
                if (2 * count($sites) > VPN_DESIGN_MAX_LINKS) { $e[] = $tooMany(2 * count($sites)); break; }
                foreach ($sites as $s) {
                    $pairs[] = [$hub, $s, 'role' => 'primary'];
                    $pairs[] = [$hub2, $s, 'role' => 'backup'];
                }
                if (!$pairs) { $e[] = 'Choose at least one site besides the hubs'; }
                break;
            default:
                $e[] = 'Choose a design';
        }
        if (!$e && count($pairs) > VPN_DESIGN_MAX_LINKS) {
            $e[] = $tooMany(count($pairs));
        }
        return ['ok' => !$e, 'errors' => $e, 'pairs' => $e ? [] : $pairs];
    }

    /**
     * Structural validation of raw designer input (3.119.0), done before any topology work: bounded list sizes,
     * well-formed ids, no duplicate firewalls, no duplicate or self pairs. Nothing here touches the database.
     * @return array{ok:bool, errors:string[], nodes:int[], hub:int, hub_backup:int, pairs:array<int,array{0:int,1:int}>}
     */
    function vpn_design_check_input(array $in): array
    {
        $e = [];
        $id = function ($v): ?int {
            if (is_int($v)) { return $v > 0 && $v <= 2147483647 ? $v : null; }
            $s = is_scalar($v) ? trim((string)$v) : '';
            return preg_match('/^[1-9]\d{0,9}$/', $s) && (int)$s <= 2147483647 ? (int)$s : null;
        };
        $rawNodes = $in['nodes'] ?? [];
        $rawPairs = $in['pairs'] ?? [];
        if (!is_array($rawNodes) || !is_array($rawPairs)) {
            return ['ok' => false, 'errors' => ['Malformed design request'], 'nodes' => [], 'hub' => 0, 'hub_backup' => 0, 'pairs' => []];
        }
        if (count($rawNodes) > VPN_DESIGN_MAX_NODES) {
            $e[] = 'A design can include at most ' . VPN_DESIGN_MAX_NODES . ' firewalls (this request lists ' . count($rawNodes) . ')';
        }
        if (count($rawPairs) > VPN_DESIGN_MAX_LINKS) {
            $e[] = 'A partial mesh can list at most ' . VPN_DESIGN_MAX_LINKS . ' pairs (this request lists ' . count($rawPairs) . ')';
        }
        if ($e) {
            return ['ok' => false, 'errors' => $e, 'nodes' => [], 'hub' => 0, 'hub_backup' => 0, 'pairs' => []];
        }
        $nodes = [];
        foreach ($rawNodes as $v) {
            if (in_array($v, [0, '0', ''], true)) { continue; }   // an empty <select> value
            $n = $id($v);
            if ($n === null) { $e[] = 'Invalid firewall id in the design'; break; }
            if (isset($nodes[$n])) { $e[] = "Firewall #{$n} is listed twice"; break; }
            $nodes[$n] = true;
        }
        $hub = $hub2 = 0;
        foreach (['hub' => &$hub, 'hub_backup' => &$hub2] as $k => &$ref) {
            $v = $in[$k] ?? 0;
            if (in_array($v, [0, '0', '', null], true)) { continue; }
            $ref = $id($v) ?? -1;
            if ($ref < 0) { $e[] = 'Invalid hub id in the design'; $ref = 0; }
        }
        unset($ref);
        $pairs = [];
        $seen = [];
        foreach ($rawPairs as $p) {
            if (!is_string($p) || strlen($p) > 21 || !preg_match('/^([1-9]\d{0,9})-([1-9]\d{0,9})$/', $p, $m)) {
                $e[] = 'Invalid pair in the design (expected "<firewall id>-<firewall id>")';
                break;
            }
            [$a, $b] = [(int)$m[1], (int)$m[2]];
            if ($a > 2147483647 || $b > 2147483647) { $e[] = 'Invalid pair in the design'; break; }
            if ($a === $b) { $e[] = "A firewall cannot be paired with itself (#{$a})"; break; }
            $k = min($a, $b) . '-' . max($a, $b);
            if (isset($seen[$k])) { $e[] = "The pair {$k} is listed twice"; break; }
            $seen[$k] = true;
            $pairs[] = [$a, $b];
        }
        return ['ok' => !$e, 'errors' => $e, 'nodes' => array_keys($nodes), 'hub' => $hub, 'hub_backup' => $hub2, 'pairs' => $pairs];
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

    // --- saved designs (3.114.0, migration 0058; ownership and authorisation 3.119.0, migration 0064) ---------------
    //
    // A saved design belongs to the set of customers whose firewalls it references (scope_key: their sorted ids, "u"
    // when it references a firewall with no customer) and to the user who created it (owner_user_id). Visibility:
    //   private        the owner, and administrators
    //   customer_read  also everyone whose customer scope covers ALL of the design's customers (read and duplicate)
    //   customer_edit  as customer_read, and they may also overwrite and delete it (needs vpn.configure)
    // A design is readable only when every firewall it references (nodes, hubs, pairs, layout) exists and is inside the
    // reader's scope, so a design can never reveal another customer's firewall ids, names or diagram positions. A
    // design spanning several customers is reachable only by users whose scope covers all of them (multi-customer
    // administrators); one referencing a firewall with no customer only by unrestricted users. Names are unique per
    // customer set, not globally. Missing and forbidden designs get the same answer.

    /** The design inputs worth keeping, normalised (lenient: used for stored designs; new input is validated first). */
    function vpn_design_input(array $in): array
    {
        $ids = fn($a) => array_values(array_unique(array_filter(array_map('intval', array_slice(is_array($a) ? $a : [], 0, VPN_DESIGN_MAX_NODES)), fn($x) => $x > 0)));
        return ['type' => array_key_exists((string)($in['type'] ?? ''), vpn_design_types()) ? (string)$in['type'] : 'hub_spoke',
                'nodes' => $ids($in['nodes'] ?? []),
                'hub' => max(0, (int)($in['hub'] ?? 0)), 'hub_backup' => max(0, (int)($in['hub_backup'] ?? 0)),
                'pairs' => array_values(array_filter(array_map(fn($x) => is_scalar($x) ? (string)$x : '', array_slice(is_array($in['pairs'] ?? null) ? $in['pairs'] : [], 0, VPN_DESIGN_MAX_LINKS)),
                                                     fn($x) => preg_match('/^[1-9]\d{0,9}-[1-9]\d{0,9}$/', $x) === 1)),
                'spoke_to_spoke' => !empty($in['spoke_to_spoke'])];
    }

    /** Every firewall id a design refers to: nodes, hubs and both ends of each pair. */
    function vpn_design_refs(array $d): array
    {
        $ids = $d['nodes'];
        foreach (['hub', 'hub_backup'] as $k) { if ($d[$k] > 0) { $ids[] = $d[$k]; } }
        foreach ($d['pairs'] as $pk) { foreach (explode('-', $pk) as $x) { $ids[] = (int)$x; } }
        return array_values(array_unique(array_map('intval', $ids)));
    }

    /**
     * The customer set of a list of firewalls, checked against the current user's scope.
     * @return array{ok:bool, scope_key:string, customer_id:?int, customers:int[]}
     *   ok=false when any firewall is missing or outside the user's scope (callers report it without saying which).
     */
    function vpn_design_scope_of(array $fwIds): array
    {
        $fail = ['ok' => false, 'scope_key' => '', 'customer_id' => null, 'customers' => []];
        if (!$fwIds) { return $fail; }
        $fwIds = array_values(array_unique(array_map('intval', $fwIds)));
        $q = db()->prepare('SELECT id, customer_id FROM firewalls WHERE id IN (' . implode(',', array_fill(0, count($fwIds), '?')) . ')');
        $q->execute($fwIds);
        $rows = $q->fetchAll(PDO::FETCH_KEY_PAIR);
        if (count($rows) !== count($fwIds)) { return $fail; }
        $cust = [];
        $unassigned = false;
        foreach ($fwIds as $fw) {
            if (!scope_can_firewall($fw)) { return $fail; }
            if ($rows[$fw] === null) { $unassigned = true; } else { $cust[(int)$rows[$fw]] = true; }
        }
        $cust = array_keys($cust);
        sort($cust);
        $key = implode(',', $cust) . ($unassigned ? ($cust ? ',u' : 'u') : '');
        return ['ok' => true, 'scope_key' => $key, 'customer_id' => (count($cust) === 1 && !$unassigned) ? $cust[0] : null, 'customers' => $cust];
    }

    /** Does the current user's scope cover a stored scope_key ("3,7", "u", "3,u")? */
    function vpn_design_scope_key_covered(string $key): bool
    {
        if ($key === '') { return false; }
        $all = scope_customer_ids() === null;
        foreach (explode(',', $key) as $part) {
            if ($part === 'u') { if (!$all) { return false; } continue; }
            if (!ctype_digit($part) || !scope_can_customer((int)$part)) { return false; }
        }
        return true;
    }

    function vpn_design_is_admin(): bool
    {
        return ($_SESSION['role'] ?? '') === 'admin';
    }

    /** May the current user see this stored row? Every reference is re-checked: firewalls move between customers. */
    function vpn_design_can_read(array $row): bool
    {
        // Administrators are unrestricted and explicitly allowed every design, including one whose firewalls have since
        // been deleted or moved to another customer (so it can still be opened, fixed or deleted).
        if (vpn_design_is_admin()) { return true; }
        if (!vpn_design_scope_key_covered((string)$row['scope_key'])) { return false; }
        $d = vpn_design_input((array)json_decode((string)$row['design'], true));
        $layoutIds = array_map('intval', array_keys((array)json_decode((string)$row['layout'], true)));
        $s = vpn_design_scope_of(array_merge(vpn_design_refs($d), $layoutIds));
        if (!$s['ok'] || $s['scope_key'] !== (string)$row['scope_key']) { return false; }
        $uid = (int)($_SESSION['user_id'] ?? 0);
        return ($uid > 0 && (int)$row['owner_user_id'] === $uid) || in_array($row['visibility'], ['customer_read', 'customer_edit'], true);
    }

    /** May the current user overwrite or delete it? */
    function vpn_design_can_write(array $row): bool
    {
        if (!can('vpn.configure') || !vpn_design_can_read($row)) { return false; }
        $uid = (int)($_SESSION['user_id'] ?? 0);
        return vpn_design_is_admin() || ($uid > 0 && (int)$row['owner_user_id'] === $uid) || $row['visibility'] === 'customer_edit';
    }

    function vpn_design_row(int $id): ?array
    {
        if ($id <= 0) { return null; }
        $q = db()->prepare('SELECT * FROM vpn_designs WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** One design the current user may read, as the page uses it; null when missing or forbidden (same answer). */
    function vpn_design_get(int $id): ?array
    {
        $r = vpn_design_row($id);
        if (!$r || !vpn_design_can_read($r)) { return null; }
        return vpn_design_present($r);
    }

    function vpn_design_present(array $r): array
    {
        return ['id' => (int)$r['id'], 'name' => $r['name'], 'design' => vpn_design_input((array)json_decode((string)$r['design'], true)),
                'layout' => json_decode((string)$r['layout'], true) ?: [], 'created_by' => $r['created_by'], 'updated_at' => $r['updated_at'],
                'visibility' => $r['visibility'], 'owner_user_id' => (int)$r['owner_user_id'], 'customer_id' => $r['customer_id'] !== null ? (int)$r['customer_id'] : null,
                'can_write' => vpn_design_can_write($r)];
    }

    /**
     * Validate a layout ({"<firewall id>": [x, y]}) against the design: bounded size, numeric coordinates clamped to
     * the canvas, and only firewalls the design references.
     * @return array{ok:bool, error:string, layout:array}
     */
    function vpn_design_layout(?string $layoutJson, array $refs): array
    {
        $layoutJson = (string)$layoutJson;
        if ($layoutJson === '' || $layoutJson === '{}' || $layoutJson === '[]') { return ['ok' => true, 'error' => '', 'layout' => []]; }
        if (strlen($layoutJson) > VPN_DESIGN_MAX_LAYOUT_BYTES) {
            return ['ok' => false, 'error' => 'The diagram layout is too large (at most ' . VPN_DESIGN_MAX_LAYOUT_BYTES . ' bytes)', 'layout' => []];
        }
        $raw = json_decode($layoutJson, true, 4);
        if (!is_array($raw) || count($raw) > VPN_DESIGN_MAX_NODES) {
            return ['ok' => false, 'error' => 'The diagram layout is not valid', 'layout' => []];
        }
        $refs = array_flip($refs);
        $layout = [];
        foreach ($raw as $id => $xy) {
            if (!preg_match('/^[1-9]\d{0,9}$/', (string)$id) || !is_array($xy) || count($xy) !== 2 || !is_numeric($xy[0] ?? null) || !is_numeric($xy[1] ?? null)) {
                return ['ok' => false, 'error' => 'The diagram layout is not valid', 'layout' => []];
            }
            if (!isset($refs[(int)$id])) {
                return ['ok' => false, 'error' => 'The diagram layout places a firewall that is not in the design', 'layout' => []];
            }
            $layout[(int)$id] = [max(0, min(720, round((float)$xy[0], 1))), max(0, min(440, round((float)$xy[1], 1)))];
        }
        return ['ok' => true, 'error' => '', 'layout' => $layout];
    }

    /**
     * Save a design (3.119.0 semantics):
     *   $opts['design_id']  update that design (must be writable by the user)
     *   $opts['overwrite']  replace an existing design of the same name for the same customers (must be writable)
     *   $opts['visibility'] private | customer_read | customer_edit (default private)
     * Without either, a name already used for the same customers is refused. Every referenced firewall must exist and
     * be in the user's scope.
     */
    function vpn_design_save(string $name, array $in, ?string $layoutJson, string $actor, array $opts = []): array
    {
        if (!can('vpn.configure')) { return ['ok' => false, 'error' => 'Your role does not permit saving VPN designs', 'id' => 0]; }
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 100 || preg_match('/[\x00-\x1f\x7f<>]/u', $name)) {
            return ['ok' => false, 'error' => 'Give the design a name (up to 100 characters)', 'id' => 0];
        }
        $chk = vpn_design_check_input($in);
        if (!$chk['ok']) { return ['ok' => false, 'error' => implode(' ', $chk['errors']), 'id' => 0]; }
        $design = vpn_design_input(['type' => $in['type'] ?? '', 'nodes' => $chk['nodes'], 'hub' => $chk['hub'], 'hub_backup' => $chk['hub_backup'],
                                    'pairs' => array_map(fn($p) => $p[0] . '-' . $p[1], $chk['pairs']), 'spoke_to_spoke' => $in['spoke_to_spoke'] ?? false]);
        $refs = vpn_design_refs($design);
        if (!$refs) { return ['ok' => false, 'error' => 'Choose the firewalls before saving', 'id' => 0]; }
        $scope = vpn_design_scope_of($refs);
        if (!$scope['ok']) { return ['ok' => false, 'error' => 'The design refers to a firewall that does not exist or is outside your scope', 'id' => 0]; }
        $lay = vpn_design_layout($layoutJson, $refs);
        if (!$lay['ok']) { return ['ok' => false, 'error' => $lay['error'], 'id' => 0]; }
        $vis = (string)($opts['visibility'] ?? 'private');
        if (!array_key_exists($vis, VPN_DESIGN_VISIBILITY)) { return ['ok' => false, 'error' => 'Choose who can see the design', 'id' => 0]; }
        $uid = (int)($_SESSION['user_id'] ?? 0);
        $designJson = json_encode($design);
        $layoutOut = $lay['layout'] ? json_encode($lay['layout']) : null;

        $target = null;
        if (!empty($opts['design_id'])) {
            $target = vpn_design_row((int)$opts['design_id']);
            if (!$target || !vpn_design_can_read($target)) { return ['ok' => false, 'error' => 'Design not found', 'id' => 0]; }
            if (!vpn_design_can_write($target)) { return ['ok' => false, 'error' => 'You may not change this design; save a copy under another name', 'id' => 0]; }
        }
        $dup = db()->prepare('SELECT * FROM vpn_designs WHERE scope_key = ? AND name = ?');
        $dup->execute([$scope['scope_key'], $name]);
        $same = $dup->fetch(PDO::FETCH_ASSOC) ?: null;
        if ($same && (!$target || (int)$same['id'] !== (int)$target['id'])) {
            if (empty($opts['overwrite']) || $target) {
                return ['ok' => false, 'error' => 'A design with this name already exists for these customers; choose another name' . ($target ? '' : ' or overwrite it'), 'id' => 0];
            }
            if (!vpn_design_can_write($same)) {
                return ['ok' => false, 'error' => 'A design with this name already exists for these customers and you may not overwrite it; choose another name', 'id' => 0];
            }
            $target = $same;
        }
        // Only the owner or an administrator changes who can see a design.
        if ($target && $vis !== $target['visibility'] && !vpn_design_is_admin() && (int)$target['owner_user_id'] !== $uid) {
            $vis = (string)$target['visibility'];
        }
        if ($target) {
            db()->prepare('UPDATE vpn_designs SET name = ?, design = ?, layout = ?, scope_key = ?, customer_id = ?, visibility = ? WHERE id = ?')
                ->execute([$name, $designJson, $layoutOut, $scope['scope_key'], $scope['customer_id'], $vis, (int)$target['id']]);
            $id = (int)$target['id'];
            $event = 'vpn.designer.update';
        } else {
            db()->prepare('INSERT INTO vpn_designs (name, design, layout, created_by, owner_user_id, scope_key, customer_id, visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$name, $designJson, $layoutOut, $actor, $uid ?: null, $scope['scope_key'], $scope['customer_id'], $vis]);
            $id = (int)db()->lastInsertId();
            $event = 'vpn.designer.save';
        }
        audit_log($event, ['object_type' => 'vpn_design', 'object_id' => (string)$id, 'message' => "VPN design saved: {$name}",
            'metadata' => ['type' => $design['type'], 'firewalls' => $refs, 'visibility' => $vis, 'customers' => $scope['customers'],
                           'overwrote' => $target ? (int)$target['id'] : null]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    /** Copy a design the user can read under a new name; the copy is the user's own and private. */
    function vpn_design_duplicate(int $id, string $name, string $actor): array
    {
        $src = vpn_design_row($id);
        if (!$src || !vpn_design_can_read($src)) { return ['ok' => false, 'error' => 'Design not found', 'id' => 0]; }
        $d = vpn_design_input((array)json_decode((string)$src['design'], true));
        $r = vpn_design_save($name, $d, (string)$src['layout'], $actor, ['visibility' => 'private']);
        if ($r['ok']) {
            audit_log('vpn.designer.duplicate', ['object_type' => 'vpn_design', 'object_id' => (string)$r['id'], 'message' => "VPN design #{$id} copied as {$name}"]);
        }
        return $r;
    }

    /** Saved designs the current user may read, newest first. Others are not counted or named. */
    function vpn_design_list(): array
    {
        // Pre-filter in SQL to designs whose customers could be in scope; vpn_design_can_read() decides each one.
        $ids = scope_customer_ids();
        $sql = 'SELECT * FROM vpn_designs';
        $params = [];
        if ($ids !== null) {
            if (!$ids) { return []; }
            $sql .= ' WHERE customer_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ") OR (customer_id IS NULL AND scope_key NOT LIKE '%u%')";
            $params = $ids;
        }
        $q = db()->prepare($sql . ' ORDER BY updated_at DESC, id DESC LIMIT 500');
        $q->execute($params);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            if (vpn_design_can_read($r)) { $out[] = vpn_design_present($r); }
        }
        return $out;
    }

    function vpn_design_delete(int $id): array
    {
        $r = vpn_design_row($id);
        if (!$r || !vpn_design_can_read($r)) { return ['ok' => false, 'error' => 'Design not found']; }
        if (!vpn_design_can_write($r)) { return ['ok' => false, 'error' => 'You may not delete this design']; }
        db()->prepare('DELETE FROM vpn_designs WHERE id = ?')->execute([$id]);
        audit_log('vpn.designer.delete', ['object_type' => 'vpn_design', 'object_id' => (string)$id, 'message' => "VPN design deleted: {$r['name']}"]);
        return ['ok' => true, 'error' => ''];
    }
}
