<?php
/**
 * Link the two members of a CARP (HA) pair when both are managed here.
 *
 * firewalls.ha_peer_firewall_id is what keeps OPNManager from updating or
 * rebooting both members at once (inc/fleet_updates.php, inc/window_updates.php),
 * what the customer checks and the CARP split-brain alert compare, and what the
 * policy deployer uses for HA targets. Until 3.147.1 the resolver had no caller
 * (since 3.14.0) and no page set the link, so a pair was only ever linked by
 * hand in the database.
 *
 * Evidence, strongest first; a firewall is linked only to a single, unambiguous
 * CARP-enabled peer:
 *   1. the sync peer it reports (config.xml hasync/synchronizetoip, "peer_host")
 *      equals the peer's hostname, WAN, LAN or management address;
 *   2. it equals an interface address in the peer's newest configuration backup
 *      (the sync link usually has its own interface, which nothing else stores);
 *   3. no peer_host match at all: the two have the identical, non-empty set of
 *      CARP virtual IPs (VHID and address) and the same customer.
 * Only the master usually has synchronizetoip set, so a link is written on both
 * members. Conflicting or ambiguous evidence links nothing (returned, and counted in the
 * dispatcher's log line, not logged on every run). A link
 * is removed only when neither member reports CARP any more, or the peer is gone.
 *
 * Runs from cron/fleet_update_dispatch.php every five minutes, before updates
 * are dispatched. Covered by tests/ha_pairs_test.php.
 *
 * @since 3.147.1
 */

declare(strict_types=1);

require_once __DIR__ . '/audit.php';

if (!function_exists('ha_pair_backup_addresses')) {
    /**
     * Static interface addresses in a firewall's newest readable configuration
     * backup (IPv4 and IPv6; dhcp, track6 and the like are skipped).
     *
     * @return string[]
     */
    function ha_pair_backup_addresses(int $firewallId): array {
        static $cache = [];
        if (array_key_exists($firewallId, $cache)) {
            return $cache[$firewallId];
        }
        $out = [];
        try {
            require_once __DIR__ . '/config_drift.php';
            $row = drift_latest_backup($firewallId, 50);
            $loaded = $row ? drift_load_backup_xml((int)$row['id']) : ['ok' => false];
            if (!empty($loaded['ok'])) {
                $prev = libxml_use_internal_errors(true);
                $xml = simplexml_load_string((string)$loaded['xml'], 'SimpleXMLElement', LIBXML_NONET);
                libxml_clear_errors();
                libxml_use_internal_errors($prev);
                if ($xml !== false) {
                    foreach ($xml->xpath('/*/interfaces/*/ipaddr | /*/interfaces/*/ipaddrv6') ?: [] as $node) {
                        $ip = trim((string)$node);
                        if (filter_var($ip, FILTER_VALIDATE_IP)) {
                            $out[] = $ip;
                        }
                    }
                }
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: ha_pair_backup_addresses(' . $firewallId . ') failed: ' . $e->getMessage());
        }
        return $cache[$firewallId] = array_values(array_unique($out));
    }
}

if (!function_exists('ha_pair_candidates')) {
    /**
     * Peer candidates for one CARP firewall, from the strongest evidence that
     * yields any.
     *
     * @param array<int,array<string,mixed>> $carp  CARP-enabled firewalls by id
     * @param array<int,string>              $vips  canonical VIP set by id ('' = none)
     * @param callable(int):string[]         $backupAddresses
     * @return array{ids:int[], evidence:string}
     */
    function ha_pair_candidates(int $id, array $carp, array $vips, callable $backupAddresses): array {
        $self = $carp[$id];
        $peerHost = strtolower(trim((string)($self['carp_peer_host'] ?? '')));
        if ($peerHost !== '') {
            $ids = [];
            foreach ($carp as $oid => $o) {
                if ($oid === $id) {
                    continue;
                }
                foreach (['hostname', 'wan_ip', 'lan_ip', 'ip_address'] as $f) {
                    if ($peerHost === strtolower(trim((string)($o[$f] ?? '')))) {
                        $ids[] = $oid;
                        break;
                    }
                }
            }
            if ($ids) {
                return ['ids' => $ids, 'evidence' => 'sync peer ' . $peerHost . ' is its address'];
            }
            foreach ($carp as $oid => $o) {
                if ($oid !== $id && in_array($peerHost, array_map('strtolower', $backupAddresses($oid)), true)) {
                    $ids[] = $oid;
                }
            }
            if ($ids) {
                return ['ids' => $ids, 'evidence' => 'sync peer ' . $peerHost . ' is an interface address in its configuration'];
            }
        }
        $ids = [];
        if (($vips[$id] ?? '') !== '') {
            foreach ($carp as $oid => $o) {
                if ($oid !== $id && ($vips[$oid] ?? '') === $vips[$id]
                    && ($o['customer_id'] ?? null) === ($self['customer_id'] ?? null)) {
                    $ids[] = $oid;
                }
            }
        }
        return ['ids' => $ids, 'evidence' => 'identical CARP virtual IPs (' . $vips[$id] . ')'];
    }
}

if (!function_exists('ha_pair_proposals')) {
    /**
     * Decide the pairs. Pure: no I/O apart from $backupAddresses.
     *
     * @param array<int,array<string,mixed>> $carp
     * @param array<int,string>              $vips
     * @return array{pairs: array<int,array{0:int,1:int,2:string}>, ambiguous: string[]}
     */
    function ha_pair_proposals(array $carp, array $vips, callable $backupAddresses): array {
        $want = [];       // id => [peer, evidence]
        $ambiguous = [];
        foreach (array_keys($carp) as $id) {
            $c = ha_pair_candidates($id, $carp, $vips, $backupAddresses);
            if (count($c['ids']) === 1) {
                $want[$id] = [$c['ids'][0], $c['evidence']];
            } elseif (count($c['ids']) > 1) {
                $ambiguous[] = "firewall {$id}: " . count($c['ids']) . ' candidates (' . $c['evidence'] . ')';
            }
        }
        $pairs = [];
        $taken = [];
        foreach ($want as $a => [$b, $why]) {
            if (isset($want[$b]) && $want[$b][0] !== $a) {
                $ambiguous[] = "firewall {$a} points at {$b}, which points at {$want[$b][0]}";
                continue;
            }
            $key = min($a, $b) . '-' . max($a, $b);
            if (isset($pairs[$key])) {
                continue;
            }
            if (isset($taken[$a]) || isset($taken[$b])) {
                $ambiguous[] = "firewall {$a} or {$b} is already paired with another firewall";
                continue;
            }
            $pairs[$key] = [min($a, $b), max($a, $b), $why];
            $taken[$a] = $taken[$b] = true;
        }
        return ['pairs' => array_values($pairs), 'ambiguous' => $ambiguous];
    }
}

if (!function_exists('health_resolve_ha_pairs')) {
    /**
     * Link (and, when CARP is gone on both, unlink) HA pairs.
     *
     * @return array{linked:int, unlinked:int, ambiguous:string[]}
     */
    function health_resolve_ha_pairs(?callable $backupAddresses = null): array {
        $stats = ['linked' => 0, 'unlinked' => 0, 'ambiguous' => []];
        $backupAddresses ??= 'ha_pair_backup_addresses';
        try {
            $all = [];
            foreach (db()->query('SELECT id, hostname, wan_ip, lan_ip, ip_address, customer_id, carp_enabled, carp_peer_host, ha_peer_firewall_id
                                    FROM firewalls')->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $r['customer_id'] = $r['customer_id'] === null ? null : (int)$r['customer_id'];
                $all[(int)$r['id']] = $r;
            }
            $carp = array_filter($all, fn($r) => (int)$r['carp_enabled'] === 1);
            $vips = [];
            foreach (db()->query('SELECT firewall_id, vhid, address FROM firewall_carp ORDER BY firewall_id, vhid, address')
                         ->fetchAll(PDO::FETCH_ASSOC) as $v) {
                if (($v['address'] ?? '') !== '') {
                    $vips[(int)$v['firewall_id']][] = (int)$v['vhid'] . '@' . strtolower((string)$v['address']);
                }
            }
            $vips = array_map(fn($l) => implode(',', $l), $vips);

            $p = ha_pair_proposals($carp, $vips, $backupAddresses);
            $stats['ambiguous'] = $p['ambiguous'];
            foreach ($p['pairs'] as [$a, $b, $why]) {
                foreach ([[$a, $b], [$b, $a]] as [$x, $y]) {
                    if ((int)($all[$x]['ha_peer_firewall_id'] ?? 0) === $y) {
                        continue;
                    }
                    db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$y, $x]);
                    $stats['linked']++;
                    audit_log('firewall.ha_pair_linked', ['actor_type' => 'system', 'firewall_id' => $x, 'object_type' => 'firewall',
                        'object_id' => $x, 'message' => "HA partner set to firewall {$y}: {$why}"]);
                }
            }
            foreach ($all as $id => $r) {
                $peer = (int)($r['ha_peer_firewall_id'] ?? 0);
                if ($peer === 0) {
                    continue;
                }
                $gone = !isset($all[$peer]);
                $noCarp = (int)$r['carp_enabled'] !== 1 && ($gone || (int)$all[$peer]['carp_enabled'] !== 1);
                if ($gone || $noCarp) {
                    db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = NULL WHERE id = ?')->execute([$id]);
                    $stats['unlinked']++;
                    audit_log('firewall.ha_pair_unlinked', ['actor_type' => 'system', 'firewall_id' => $id, 'object_type' => 'firewall',
                        'object_id' => $id, 'message' => $gone ? "HA partner {$peer} no longer exists"
                                                               : "HA link to firewall {$peer} removed: neither reports CARP any more"]);
                }
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: health_resolve_ha_pairs failed: ' . $e->getMessage());
        }
        return $stats;
    }
}
