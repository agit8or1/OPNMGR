<?php
/**
 * "Tunnel down" alerts per tunnel (3.101.1).
 *
 * Every tunnel has its own on/off switch for vpn.down. Without a choice for the tunnel itself (or a firewall-wide
 * setting), the default follows what the tunnel is:
 *   site-to-site (including links to third parties)   on: a link between offices going down is an outage
 *   remote access (clients)                            off: phones and laptops disconnect all the time
 *   not known                                          off, like a client (3.101.4), until switched on or classified
 *
 * The role comes from the VPN model (an operator's classification first, then what the configuration shows) and is
 * matched to the telemetry row the alert is raised for (object key "<vpn_type>/<name>").
 */

require_once __DIR__ . '/vpn.php';
require_once __DIR__ . '/../alert_policy.php';

if (!function_exists('vpn_alert_roles')) {
    /** objectKey ("wireguard/wg0:abc") => site_to_site | remote_access | unknown, for one firewall. Cached per request. */
    function vpn_alert_roles(int $firewallId, bool $reset = false): array
    {
        $cache = &$GLOBALS['__vpn_alert_roles'];
        if ($reset || !is_array($cache)) { $cache = []; }
        if (isset($cache[$firewallId])) {
            return $cache[$firewallId];
        }
        $out = [];
        try {
            $fw = platform_firewall($firewallId);
            if ($fw) {
                $out = vpn_alert_roles_from_device(vpn_collect_device($fw), vpn_alert_classify());
            }
        } catch (Throwable $e) {
            error_log('vpn_alert_roles: ' . $e->getMessage());
        }
        return $cache[$firewallId] = $out;
    }

    /** Operator classifications from the pairings table, loaded once per request. */
    function vpn_alert_classify(): array
    {
        if (!isset($GLOBALS['__vpn_alert_classify'])) {
            $GLOBALS['__vpn_alert_classify'] = [];
            try { $GLOBALS['__vpn_alert_classify'] = vpn_pairings_index(vpn_pairings_load())['classify'] ?? []; } catch (Throwable $e) {}
        }
        return $GLOBALS['__vpn_alert_classify'];
    }

    /** objectKey => role for one collected device (see vpn_collect_device()). */
    function vpn_alert_roles_from_device(array $device, array $classify): array
    {
        $out = [];
        foreach (vpn_build_endpoints($device) as $ep) {
            if (empty($ep['runtime'])) { continue; }
            $role = (string)($classify[$ep['key']] ?? $ep['role'] ?? 'unknown');
            if ($role === 'external') { $role = 'site_to_site'; }   // a link to a third party is still a site link
            if (!in_array($role, ['site_to_site', 'remote_access'], true)) { $role = 'unknown'; }
            $out[$ep['runtime']['vpn_type'] . '/' . $ep['runtime']['name']] = $role;
        }
        return $out;
    }

    /**
     * Fill the role cache for many firewalls with a fixed number of statements (dashboard, health summary): one query
     * per table instead of one device collection per firewall. Uses the cached configuration slice as stored; a
     * firewall without one falls back to vpn_alert_roles() (which parses and caches it).
     */
    function vpn_alert_roles_prefetch(array $firewallIds): void
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $firewallIds))));
        $cache = &$GLOBALS['__vpn_alert_roles'];
        if (!is_array($cache)) { $cache = []; }
        $ids = array_values(array_filter($ids, fn($id) => !isset($cache[$id])));
        if (!$ids) { return; }
        try {
            $in = implode(',', array_fill(0, count($ids), '?'));
            $q = function (string $sql) use ($ids): array { $st = db()->prepare($sql); $st->execute($ids); return $st->fetchAll(PDO::FETCH_ASSOC); };
            $fws = [];
            foreach ($q("SELECT id, hostname, wan_ip FROM firewalls WHERE id IN ($in)") as $f) {
                $fws[(int)$f['id']] = ['id' => (int)$f['id'], 'hostname' => (string)$f['hostname'], 'wan_ip' => $f['wan_ip'],
                                       'config' => null, 'runtime' => [], 'activity' => []];
            }
            // Keep only the parts vpn_build_endpoints() reads (interfaces, vpn). The whole slice also carries rules, NAT
            // and routes; holding every decoded slice at once took 66 MB at 1,000 firewalls (23 MB this way), on every
            // dashboard view. A slice that decodes to nothing stays NULL, as before.
            $st = db()->prepare("SELECT firewall_id, slice FROM vpn_config_cache WHERE firewall_id IN ($in)");
            $st->execute($ids);
            while ($c = $st->fetch(PDO::FETCH_ASSOC)) {
                if (!isset($fws[(int)$c['firewall_id']])) { continue; }
                $cfg = json_decode((string)$c['slice'], true) ?: null;
                $fws[(int)$c['firewall_id']]['config'] = is_array($cfg) ? ['interfaces' => $cfg['interfaces'] ?? null, 'vpn' => $cfg['vpn'] ?? null] : $cfg;
            }
            $st->closeCursor();
            foreach ($q("SELECT * FROM firewall_vpn_tunnels WHERE firewall_id IN ($in) ORDER BY firewall_id, vpn_type, name") as $t) {
                if (isset($fws[(int)$t['firewall_id']])) { $fws[(int)$t['firewall_id']]['runtime'][] = $t; }
            }
            try {
                foreach ($q("SELECT * FROM vpn_activity WHERE firewall_id IN ($in)") as $a) {
                    if (isset($fws[(int)$a['firewall_id']])) { $fws[(int)$a['firewall_id']]['activity'][$a['vpn_type'] . '|' . $a['name']] = $a; }
                }
            } catch (Throwable $e) {}
            // A firewall with no backup has no configuration to read: its roles come from telemetry alone, exactly as
            // vpn_collect_device() would give. One with backups but no cached slice yet is left to vpn_alert_roles(),
            // which parses and caches it, so the next request is batched too.
            $hasBackup = [];
            foreach ($q("SELECT DISTINCT firewall_id FROM backups WHERE firewall_id IN ($in)") as $b) {
                $hasBackup[(int)$b['firewall_id']] = true;
            }
            $classify = vpn_alert_classify();
            foreach ($fws as $id => $device) {
                if ($device['config'] === null && isset($hasBackup[$id])) { continue; }
                $cache[$id] = vpn_alert_roles_from_device($device, $classify);
            }
        } catch (Throwable $e) {
            error_log('vpn_alert_roles_prefetch: ' . $e->getMessage());
        }
    }

    /** The default for a role: true (alert), false (no alert) or null (no opinion: use the global setting). */
    function vpn_alert_role_default(string $role): ?bool
    {
        // 3.101.4 (owner: "we are primarily worried about site to site"): a tunnel whose kind cannot be told is treated
        // like a client (off) until someone switches it on or classifies it as site-to-site.
        return match ($role) { 'site_to_site' => true, default => false };
    }

    /**
     * Whether a "tunnel down" alert is raised for this tunnel, and why.
     * @return array{enabled:bool, source:string, role:string}  source: tunnel | firewall | role | global | none
     */
    function vpn_alert_state(int $firewallId, string $objectKey): array
    {
        $rows = alert_policy_rows();
        $role = vpn_alert_roles($firewallId)[$objectKey] ?? 'unknown';
        if (isset($rows["vpn.down|{$firewallId}|{$objectKey}"])) {
            return ['enabled' => (int)$rows["vpn.down|{$firewallId}|{$objectKey}"]['enabled'] === 1, 'source' => 'tunnel', 'role' => $role];
        }
        if (isset($rows["vpn.down|{$firewallId}|"])) {
            return ['enabled' => (int)$rows["vpn.down|{$firewallId}|"]['enabled'] === 1, 'source' => 'firewall', 'role' => $role];
        }
        $d = vpn_alert_role_default($role);
        if ($d !== null) {
            return ['enabled' => $d, 'source' => 'role', 'role' => $role];
        }
        if (isset($rows['vpn.down|0|'])) {
            return ['enabled' => (int)$rows['vpn.down|0|']['enabled'] === 1, 'source' => 'global', 'role' => $role];
        }
        return ['enabled' => true, 'source' => 'none', 'role' => $role];
    }

    /**
     * Set one tunnel's switch: 'on', 'off', or 'default' (remove the tunnel's own choice).
     * @return array{ok:bool, error:string, state:array}
     */
    function vpn_alert_set(int $firewallId, string $objectKey, string $choice): array
    {
        if (!preg_match('/^(wireguard|openvpn|ipsec)\/[^\x00-\x1f]{1,200}$/', $objectKey)) {
            return ['ok' => false, 'error' => 'Unknown tunnel', 'state' => []];
        }
        $q = db()->prepare("SELECT COUNT(*) FROM firewall_vpn_tunnels WHERE firewall_id = ? AND CONCAT(vpn_type, '/', name) = ?");
        $q->execute([$firewallId, $objectKey]);
        if (!(int)$q->fetchColumn()) {
            return ['ok' => false, 'error' => 'That tunnel is not reported by this firewall', 'state' => []];
        }
        if ($choice === 'default') {
            alert_policy_clear('vpn.down', $firewallId, $objectKey);
        } elseif (in_array($choice, ['on', 'off'], true)) {
            alert_policy_set('vpn.down', $firewallId, $objectKey, $choice === 'on', null, 'set on the VPN tab');
        } else {
            return ['ok' => false, 'error' => 'Choose on, off or default', 'state' => []];
        }
        $state = vpn_alert_state($firewallId, $objectKey);
        audit_log('alert.policy.vpn_tunnel', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => "Tunnel-down alert for {$objectKey}: {$choice}" . ($choice === 'default' ? ' (' . ($state['enabled'] ? 'on' : 'off') . " for a {$state['role']} tunnel)" : '')]);
        return ['ok' => true, 'error' => '', 'state' => $state];
    }

    /**
     * Down tunnels that are monitored (their "alert if down" is on), per firewall: what dashboards and health counts show
     * as "VPN down" (3.101.4; client tunnels going down is normal and was counted).
     * @param int[]|null $firewallIds  restrict to these firewalls
     * @return array<int,int>  firewall id => monitored down tunnels
     */
    function vpn_monitored_down(?array $firewallIds = null): array
    {
        $sql = "SELECT firewall_id, vpn_type, name FROM firewall_vpn_tunnels WHERE enabled = 1 AND LOWER(status) NOT IN ('up','connected','idle')";
        if ($firewallIds !== null) {
            if (!$firewallIds) { return []; }
            $sql .= ' AND firewall_id IN (' . implode(',', array_map('intval', $firewallIds)) . ')';
        }
        $out = [];
        $down = db()->query($sql)->fetchAll(PDO::FETCH_ASSOC);
        vpn_alert_roles_prefetch(array_column($down, 'firewall_id'));
        foreach ($down as $t) {
            if (vpn_alert_state((int)$t['firewall_id'], $t['vpn_type'] . '/' . $t['name'])['enabled']) {
                $out[(int)$t['firewall_id']] = ($out[(int)$t['firewall_id']] ?? 0) + 1;
            }
        }
        return $out;
    }
}

