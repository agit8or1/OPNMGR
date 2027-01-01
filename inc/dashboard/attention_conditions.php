<?php
/**
 * Needs attention: the conditions OPNManager measures directly (offline, stale, gateway or VPN down, failed backup,
 * drift, reboot, updates), one row per kind, with the affected firewalls as children when there are several.
 * Moved out of dashboard_provider_attention() in 3.148.0, when drift rows got their own link and Dismiss.
 *
 * Covered by tests/dashboard_test.php.
 */

if (!function_exists('dashboard_attention_conditions')) {
    /**
     * @param array<int,array<string,mixed>> $fleet  the viewer's fleet rows (DashCtx::fleet)
     * @param callable(int):string           $fwLink a firewall's overview link
     * @return array<int,array<string,mixed>> attention rows
     */
    function dashboard_attention_conditions(array $fleet, callable $fwLink): array
    {
        $rows = [];
        $groups = [
            ['offline', 'critical', 'Availability', 'firewall(s) offline', fn($r) => $r['live'] === 'offline', fn($r) => 'Last check-in ' . ($r['seen'] ?: 'never'), '/firewalls.php?status=offline'],
            ['never', 'warning', 'Availability', 'firewall(s) never checked in', fn($r) => $r['live'] === 'unknown', fn($r) => 'No check-in recorded', '/firewalls.php'],
            ['stale', 'warning', 'Availability', 'agent(s) stale (no check-in for 5 minutes to 24 hours)', fn($r) => $r['live'] === 'stale', fn($r) => 'Last check-in ' . $r['seen'], '/firewalls.php'],
            ['gateway', 'high', 'Gateway', 'firewall(s) with a gateway down', fn($r) => $r['gw_down'] > 0, fn($r) => $r['gw_down'] . ' of ' . $r['gw_total'] . ' gateways down', '/firewall_health.php'],
            ['vpn', 'high', 'VPN', 'firewall(s) with a monitored VPN tunnel down', fn($r) => $r['vpn_monitored_down'] > 0, fn($r) => $r['vpn_monitored_down'] . ' monitored tunnel(s) down', '/vpn_topology.php'],
            ['backup', 'warning', 'Backup', 'firewall(s) whose last backup failed', fn($r) => $r['last_backup_status'] === 'failed', fn($r) => mb_substr((string)($r['last_backup_error'] ?: 'Backup failed'), 0, 120), '/firewalls.php'],
            // 3.148.0: a drift row opens that firewall's comparison (where it can be acknowledged), not its overview,
            // and can be dismissed (acknowledged) from here.
            ['drift', 'warning', 'Drift', 'firewall(s) with unacknowledged configuration drift', fn($r) => $r['drift'], fn($r) => 'Changed from its baseline', '/config_drift.php',
             fn($id) => dash_href('/config_drift.php', ['firewall' => $id]), 'drift'],
            ['reboot', 'warning', 'Maintenance', 'firewall(s) need a reboot', fn($r) => (int)$r['reboot_required'] === 1, fn($r) => 'Reboot needed to finish an update', '/fleet_updates.php'],
            ['updates', 'info', 'Updates', 'firewall(s) with updates available', fn($r) => (int)$r['updates_available'] === 1, fn($r) => trim(($r['current_version'] ?: '') . ' → ' . ($r['available_version'] ?: 'newer')), '/fleet_updates.php'],
        ];
        foreach ($groups as $g) {
            [$key, $sev, $cat, $text, $test, $detail, $href] = $g;
            $link = $g[7] ?? $fwLink;
            $dismiss = $g[8] ?? null;
            $hit = array_values(array_filter($fleet, $test));
            if (!$hit) { continue; }
            $children = array_map(fn($r) => ['text' => $detail($r), 'firewall' => $r['hostname'], 'firewall_id' => $r['id'], 'customer' => $r['customer_name'] ?: '',
                                             'when' => dash_ts($r['seen']), 'href' => $link($r['id']), 'dismiss' => $dismiss], array_slice($hit, 0, 25));
            $rows[] = ['key' => "cond:{$key}", 'severity' => $sev, 'category' => $cat, 'count' => count($hit),
                       'text' => count($hit) === 1 ? $children[0]['text'] : count($hit) . ' ' . $text,
                       'firewall' => count($hit) === 1 ? $hit[0]['hostname'] : '', 'firewall_id' => count($hit) === 1 ? $hit[0]['id'] : null,
                       'customer' => count($hit) === 1 ? ($hit[0]['customer_name'] ?: '') : '', 'when' => null,
                       'href' => count($hit) === 1 ? $link($hit[0]['id']) : $href, 'children' => count($hit) > 1 ? $children : [],
                       'dismiss' => count($hit) === 1 ? $dismiss : null];
        }
        return $rows;
    }
}
