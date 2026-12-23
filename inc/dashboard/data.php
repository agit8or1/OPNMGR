<?php
/**
 * Dashboard data service (3.103.0).
 *
 * One request returns the data for every visible widget and the summary cards. Rules:
 *   - every query is limited to the user's customer scope (scope_sql) and the dashboard filters, which are validated
 *     against that scope first (inc/dashboard/layouts.php); a filter can only narrow, never widen;
 *   - the fleet is read once per request (DashCtx) and enriched with a fixed number of batched queries, so the number
 *     of statements does not grow with the number of firewalls (tests/performance_test.php);
 *   - only requested widgets are computed, and a widget the user may not see is refused;
 *   - nothing is invented: telemetry that does not exist is returned as unavailable with the reason, never as zero;
 *   - strings are plain text (the browser escapes them) and links are site-relative paths built here.
 * Providers are named dashboard_provider_<widget id>.
 */

require_once __DIR__ . '/registry.php';
require_once __DIR__ . '/layouts.php';
require_once __DIR__ . '/../firewall_policy.php';
require_once __DIR__ . '/../firewall_health.php';
require_once __DIR__ . '/../alerting.php';
require_once __DIR__ . '/../health.php';
require_once __DIR__ . '/../agent_rollout.php';

if (!class_exists('DashCtx')) {
    final class DashCtx
    {
        public array $filters;
        public int $uid;
        public bool $presentation;
        private array $memo = [];

        public function __construct(array $filters, int $uid, bool $presentation = false)
        {
            $this->filters = $filters;
            $this->uid = $uid;
            $this->presentation = $presentation;
        }

        public function memo(string $k, callable $fn)
        {
            if (!array_key_exists($k, $this->memo)) {
                $this->memo[$k] = $fn();
            }
            return $this->memo[$k];
        }

        /** WHERE fragment and params for firewalls f: scope, then the dashboard filters. */
        public function where(?array $filters = null): array
        {
            $f = $filters ?? $this->filters;
            [$w, $p] = scope_sql('f.customer_id');
            $sql = [$w];
            foreach (['customer_id' => 'f.customer_id', 'site_id' => 'f.site_id', 'firewall_id' => 'f.id', 'platform' => 'f.platform_family'] as $k => $col) {
                if (!empty($f[$k])) { $sql[] = "{$col} = ?"; $p[] = $f[$k]; }
            }
            if (!empty($f['tag_id'])) { $sql[] = 'EXISTS (SELECT 1 FROM firewall_tags ft WHERE ft.firewall_id = f.id AND ft.tag_id = ?)'; $p[] = (int)$f['tag_id']; }
            if (!empty($f['group_id'])) { [$gw, $gp] = fg_firewall_filter_sql((int)$f['group_id'], 'f'); $sql[] = $gw; $p = array_merge($p, $gp); }
            if (!empty($f['favorites'])) { $sql[] = 'EXISTS (SELECT 1 FROM dashboard_favorites df WHERE df.firewall_id = f.id AND df.user_id = ?)'; $p[] = $this->uid; }
            return [implode(' AND ', $sql), $p];
        }

        /** The fleet in view, enriched. Keyed by firewall id. */
        public function fleet(?array $filters = null): array
        {
            $key = 'fleet:' . json_encode($filters ?? $this->filters);
            return $this->memo($key, function () use ($filters) {
                [$w, $p] = $this->where($filters);
                $rows = [];
                try {
                    $q = db()->prepare("SELECT f.id, f.hostname, f.customer_id, COALESCE(c.name, f.customer_name) AS customer_name, f.site_id, s.name AS site_name,
                               f.status, f.wan_ip, f.wan_interface_stats, f.lan_ip, f.version, f.current_version, f.available_version, f.opnsense_version,
                               f.platform_family, f.platform_os_version, f.updates_available, f.last_update_check, f.reboot_required, f.last_checkin, f.agent_version, f.uptime,
                               f.latitude, f.longitude, f.location_label, f.last_backup_at, f.last_backup_status, f.last_backup_error,
                               f.cpu_percent, f.cpu_at,
                               fa.last_checkin AS agent_last_checkin,
                               r.overall_grade AS scan_grade, r.security_score AS scan_score, r.risk_level AS scan_risk, r.created_at AS scan_at, r.id AS scan_report_id
                          FROM firewalls f
                          LEFT JOIN customers c ON c.id = f.customer_id
                          LEFT JOIN sites s ON s.id = f.site_id
                          LEFT JOIN firewall_agents fa ON fa.firewall_id = f.id AND fa.agent_type = 'primary'
                          LEFT JOIN (SELECT s1.firewall_id, s1.id, s1.overall_grade, s1.security_score, s1.risk_level, s1.created_at
                                       FROM ai_scan_reports s1 JOIN (SELECT firewall_id, MAX(id) AS id FROM ai_scan_reports GROUP BY firewall_id) s2 ON s2.id = s1.id) r
                                 ON r.firewall_id = f.id
                         WHERE {$w} ORDER BY f.hostname");
                    $q->execute($p);
                    $rows = $q->fetchAll(PDO::FETCH_ASSOC);
                } catch (Throwable $e) {
                    error_log('dashboard fleet: ' . $e->getMessage());
                    throw $e;
                }
                $latest = healthLatestOpnsenseVersion($rows);
                $out = [];
                foreach ($rows as $r) {
                    $r['id'] = (int)$r['id'];
                    $report = calculateHealthReport($r, $latest);
                    $r['health'] = (int)$report['score'];
                    $r['health_grade'] = (string)($report['grade'] ?? '');
                    $r['health_tip'] = function_exists('buildHealthTooltip') ? (string)buildHealthTooltip($report) : '';
                    $seen = $r['agent_last_checkin'] ?: ($r['status'] === 'online' ? $r['last_checkin'] : null) ?: $r['last_checkin'];
                    $r['seen'] = $seen ?: null;
                    $r['live'] = 'unknown';
                    if ($seen) {
                        $mins = (time() - strtotime($seen)) / 60;
                        $r['live'] = $mins <= 5 ? 'online' : ($mins <= 1440 ? 'stale' : 'offline');
                    }
                    $r['wan'] = firewall_wan_address($r);
                    $out[$r['id']] = $r;
                }
                if ($out) {
                    $this->enrich($out);
                }
                if (!empty(($filters ?? $this->filters)['problems'])) {
                    $out = array_filter($out, fn($r) => $r['problem']);
                }
                return $out;
            });
        }

        /** Gateways, VPNs, incidents, system stats and drift for many firewalls: one query each. */
        private function enrich(array &$fleet): void
        {
            $ids = array_keys($fleet);
            $in = implode(',', array_fill(0, count($ids), '?'));
            foreach ($fleet as &$r) {
                $r += ['gw_total' => 0, 'gw_down' => 0, 'vpn_total' => 0, 'vpn_down' => 0, 'vpn_monitored_down' => 0, 'incidents' => 0, 'critical' => 0,
                       'memory' => null, 'disk' => null, 'drift' => false];
            }
            unset($r);
            $run = function (string $sql) use ($ids) { $q = db()->prepare($sql); $q->execute($ids); return $q->fetchAll(PDO::FETCH_ASSOC); };
            try {
                foreach ($run("SELECT firewall_id, COUNT(*) AS n, SUM(LOWER(status) IN ('down','force_down')) AS down FROM firewall_gateways WHERE firewall_id IN ({$in}) GROUP BY firewall_id") as $g) {
                    $fleet[(int)$g['firewall_id']]['gw_total'] = (int)$g['n'];
                    $fleet[(int)$g['firewall_id']]['gw_down'] = (int)$g['down'];
                }
            } catch (Throwable $e) {}
            try {
                foreach ($run("SELECT firewall_id, COUNT(*) AS n, SUM(enabled = 1 AND LOWER(status) NOT IN ('up','connected','idle')) AS down FROM firewall_vpn_tunnels WHERE firewall_id IN ({$in}) GROUP BY firewall_id") as $g) {
                    $fleet[(int)$g['firewall_id']]['vpn_total'] = (int)$g['n'];
                    $fleet[(int)$g['firewall_id']]['vpn_down'] = (int)$g['down'];
                }
                require_once __DIR__ . '/../vpn/alerts.php';
                foreach (vpn_monitored_down($ids) as $fid => $n) {
                    if (isset($fleet[$fid])) { $fleet[$fid]['vpn_monitored_down'] = (int)$n; }
                }
            } catch (Throwable $e) {}
            try {
                foreach ($run("SELECT firewall_id, COUNT(*) AS n, SUM(severity = 'critical' AND status = 'open') AS crit FROM alert_incidents WHERE status IN ('open','acknowledged') AND firewall_id IN ({$in}) GROUP BY firewall_id") as $g) {
                    $fleet[(int)$g['firewall_id']]['incidents'] = (int)$g['n'];
                    $fleet[(int)$g['firewall_id']]['critical'] = (int)$g['crit'];
                }
            } catch (Throwable $e) {}
            try {
                // The newest sample per firewall (by time, then id: the definition health_ingest_cpu() uses). One index
                // dive per firewall on (firewall_id, recorded_at); MAX(id) ... GROUP BY read every sample of every
                // firewall (0.8 s at 1,000 firewalls with one day kept, and linear in the retention).
                foreach ($run("SELECT s.firewall_id, s.memory_percent, s.disk_percent FROM firewalls f
                                 JOIN firewall_system_stats s ON s.id = (SELECT x.id FROM firewall_system_stats x WHERE x.firewall_id = f.id
                                                                          ORDER BY x.recorded_at DESC, x.id DESC LIMIT 1)
                                WHERE f.id IN ({$in})") as $g) {
                    $fleet[(int)$g['firewall_id']]['memory'] = $g['memory_percent'] !== null ? (float)$g['memory_percent'] : null;
                    $fleet[(int)$g['firewall_id']]['disk'] = $g['disk_percent'] !== null ? (float)$g['disk_percent'] : null;
                }
            } catch (Throwable $e) {}
            try {
                foreach ($run("SELECT DISTINCT firewall_id FROM config_drift WHERE status = 'drifted' AND acknowledged_at IS NULL AND firewall_id IN ({$in})") as $g) {
                    $fleet[(int)$g['firewall_id']]['drift'] = true;
                }
            } catch (Throwable $e) {}
            foreach ($fleet as &$r) {
                $r['problem'] = $r['live'] !== 'online' || $r['gw_down'] > 0 || $r['vpn_monitored_down'] > 0 || $r['critical'] > 0
                    || $r['last_backup_status'] === 'failed' || $r['health'] < 60;
            }
            unset($r);
        }

        /** Firewall ids in view (for joins on other tables). */
        public function ids(?array $filters = null): array
        {
            return array_keys($this->fleet($filters));
        }

        /** IN (...) fragment and params for a column, or a false condition when the view is empty. */
        public function inIds(string $col, ?array $filters = null): array
        {
            $ids = $this->ids($filters);
            if (!$ids) { return ['1=0', []]; }
            return ["{$col} IN (" . implode(',', array_fill(0, count($ids), '?')) . ')', $ids];
        }
    }
}

if (!function_exists('dashboard_data')) {
    /** Links are built here and always site-relative. */
    function dash_href(string $path, array $q = []): string
    {
        return $path . ($q ? '?' . http_build_query($q) : '');
    }

    function dash_ts(?string $ts): ?string
    {
        if (!$ts) { return null; }
        $t = strtotime($ts);
        return $t ? date('c', $t) : null;
    }

    /** The filters a widget uses: its own (validated) when it opts out of the dashboard's, else the dashboard's. */
    function dashboard_widget_filters(array $def, array $config, DashCtx $ctx): array
    {
        if (!$def['filterable']) { return []; }
        if (!empty($config['own_filter'])) {
            return array_filter(['customer_id' => (int)($config['customer_id'] ?? 0), 'site_id' => (int)($config['site_id'] ?? 0)]);
        }
        return $ctx->filters;
    }

    /**
     * @param array $requests [{id, type, config, params}]
     * @return array{generated_at:string, kpis:array, widgets:array}
     */
    function dashboard_data(array $requests, array $filters, bool $withKpis = true, bool $presentation = false): array
    {
        $ctx = new DashCtx($filters, dashboard_user_id(), $presentation);
        $allowed = dashboard_registry_for_user();
        $out = ['generated_at' => date('c'), 'kpis' => null, 'widgets' => []];
        if ($withKpis) {
            try {
                $out['kpis'] = dashboard_kpis($ctx);
            } catch (Throwable $e) {
                error_log('dashboard kpis: ' . $e->getMessage());
                $out['kpis'] = ['error' => 'Summary unavailable'];
            }
        }
        foreach (array_slice($requests, 0, DASHBOARD_MAX_WIDGETS) as $req) {
            $id = (string)($req['id'] ?? '');
            $type = (string)($req['type'] ?? '');
            if (!preg_match('/^[a-z0-9_-]{1,40}$/', $id)) { continue; }
            if (!isset($allowed[$type])) { $out['widgets'][$id] = ['error' => 'Not available to you']; continue; }
            $def = $allowed[$type];
            if (!$def['available']) { $out['widgets'][$id] = ['unavailable' => true, 'needs' => $def['needs']]; continue; }
            $cfgErrors = [];
            $config = dashboard_validate_config($def, $req['config'] ?? [], $cfgErrors, $type);
            $params = is_array($req['params'] ?? null) ? $req['params'] : [];
            $fn = 'dashboard_provider_' . $type;
            try {
                $data = function_exists($fn) ? $fn($ctx, $config, $params, dashboard_widget_filters($def, $config, $ctx)) : ['unavailable' => true, 'needs' => 'No data source'];
                if (!empty($config['own_filter'])) { $data['own_filter'] = true; }
                $out['widgets'][$id] = $data;
            } catch (Throwable $e) {
                error_log("dashboard widget {$type}: " . $e->getMessage());
                $out['widgets'][$id] = ['error' => 'Could not load this widget'];
            }
        }
        return $out;
    }

    // --- summary cards -------------------------------------------------------------------------------------------

    function dashboard_kpis(DashCtx $ctx): array
    {
        $fleet = $ctx->fleet();
        $n = count($fleet);
        $c = array_count_values(array_column($fleet, 'live'));
        [$on, $st, $off, $unk] = [$c['online'] ?? 0, $c['stale'] ?? 0, $c['offline'] ?? 0, $c['unknown'] ?? 0];
        $inc = dashboard_incident_counts($ctx);
        $avg = $n ? (int)round(array_sum(array_column($fleet, 'health')) / $n) : 0;
        $gw = array_sum(array_column($fleet, 'gw_down'));
        $vpn = array_sum(array_column($fleet, 'vpn_monitored_down'));
        $upd = count(array_filter($fleet, fn($r) => (int)$r['updates_available'] === 1));
        $reb = count(array_filter($fleet, fn($r) => (int)$r['reboot_required'] === 1));
        $drift = count(array_filter($fleet, fn($r) => $r['drift']));
        $bfail = count(array_filter($fleet, fn($r) => $r['last_backup_status'] === 'failed'));
        $k = [];
        $k['online'] = ['label' => 'Firewalls online', 'value' => "{$on} / {$n}", 'tone' => $off ? 'danger' : ($st || $unk ? 'warning' : ($n ? 'success' : '')),
            'meta' => trim(($off ? "{$off} offline" : '') . ($st ? ($off ? ', ' : '') . "{$st} stale" : '') . ($unk ? (($off || $st) ? ', ' : '') . "{$unk} never seen" : '')) ?: ($n ? 'All checking in' : 'No firewalls'),
            'href' => '/firewalls.php', 'tip' => 'Online: checked in within 5 minutes. Stale: within 24 hours. Offline: longer.'];
        $k['incidents'] = ['label' => 'Open incidents', 'value' => (string)$inc['open'], 'tone' => $inc['critical'] ? 'danger' : ($inc['open'] ? 'warning' : ''),
            'meta' => "{$inc['critical']} critical, {$inc['acknowledged']} acknowledged", 'href' => can('alert.view') ? '/incidents.php' : null,
            'tip' => 'Open and acknowledged incidents for the firewalls in view.'];
        $k['health'] = ['label' => 'Fleet health', 'value' => $n ? "{$avg}%" : 'No firewalls', 'tone' => $n ? ($avg >= 80 ? 'success' : ($avg >= 50 ? 'warning' : 'danger')) : '',
            'meta' => 'Average health score', 'href' => can('health.view') ? '/firewall_health.php' : null,
            'tip' => 'Average of each firewall\'s health score: connectivity, versions, updates, backups and resources.'];
        $k['down'] = ['label' => 'Gateways, VPNs down', 'value' => (string)($gw + $vpn), 'tone' => ($gw + $vpn) ? 'danger' : '',
            'meta' => "{$gw} gateway, {$vpn} VPN", 'href' => can('health.view') ? '/firewall_health.php' : null,
            'tip' => 'Gateways reported down, and monitored VPN tunnels not up (site-to-site by default; client tunnels only when switched on).'];
        $k['updates'] = ['label' => 'Updates available', 'value' => (string)$upd, 'tone' => $upd ? 'warning' : '',
            'meta' => $reb ? "{$reb} need a reboot" : 'Firmware and packages', 'href' => '/fleet_updates.php', 'tip' => 'Firewalls reporting a firmware or package update.'];
        $k['drift'] = ['label' => 'Drift and backups', 'value' => (string)($drift + $bfail), 'tone' => ($drift + $bfail) ? 'warning' : '',
            'meta' => "{$drift} drift, {$bfail} failed backup" . ($bfail === 1 ? '' : 's'), 'href' => can('drift.view') ? '/config_drift.php' : null,
            'tip' => 'Firewalls with unacknowledged configuration drift, plus firewalls whose last backup failed.'];
        $certs = dashboard_certs_due($ctx);
        $k['certs'] = ['label' => 'Certificates due', 'value' => (string)$certs, 'tone' => $certs ? 'warning' : '', 'meta' => 'Expired or expiring, in use',
            'href' => can('health.view') ? '/firewall_health.php' : null, 'tip' => 'Certificates in use that are expired or inside the warning threshold.'];
        $k['reboots'] = ['label' => 'Pending reboots', 'value' => (string)$reb, 'tone' => $reb ? 'warning' : '', 'meta' => 'To finish an update', 'href' => '/fleet_updates.php',
            'tip' => 'Firewalls that report a reboot is required.'];
        $exp = null;
        if (can('security.view')) {
            try {
                $exp = count(array_filter(dash_latest_exposure($ctx, $ctx->filters), fn($a) => in_array(strtolower((string)$a['band']), ['high', 'critical'], true)));
            } catch (Throwable $e) {}
        }
        $k['exposure'] = $exp === null ? ['label' => 'High exposure risk', 'value' => '-', 'unavailable' => true, 'meta' => 'Needs Security Center access', 'tone' => '', 'href' => null, 'tip' => '']
            : ['label' => 'High exposure risk', 'value' => (string)$exp, 'tone' => $exp ? 'danger' : '', 'meta' => 'High or critical band', 'href' => '/security_center.php',
               'tip' => 'Firewalls whose latest exposure assessment is high or critical.'];
        require_once __DIR__ . '/../maintenance.php';
        $mw = count(array_intersect(maintenance_firewalls_in_window(), array_keys($fleet)));
        $k['maintenance'] = ['label' => 'In maintenance', 'value' => (string)$mw, 'tone' => $mw ? 'info' : '', 'meta' => 'Alerts suppressed', 'href' => '/maintenance.php',
            'tip' => 'Firewalls inside an active maintenance window.'];
        $agentsOld = count(array_filter($fleet, fn($r) => $r['agent_version'] && $r['agent_version'] !== AGENT_VERSION));
        $k['agents'] = ['label' => 'Agents to update', 'value' => (string)$agentsOld, 'tone' => $agentsOld ? 'info' : '', 'meta' => 'Published v' . AGENT_VERSION,
            'href' => '/settings.php#agent_auto_promote', 'tip' => 'Firewalls running an agent older than the published one.'];
        $feeds = dashboard_feed_rows();
        $bad = $feeds === null ? null : count(array_filter($feeds, fn($f) => $f['bad']));
        $k['feeds'] = $bad === null ? ['label' => 'Threat feeds with problems', 'value' => '-', 'unavailable' => true, 'meta' => 'Needs Security Center access', 'tone' => '', 'href' => null, 'tip' => '']
            : ['label' => 'Threat feeds with problems', 'value' => (string)$bad, 'tone' => $bad ? 'warning' : '', 'meta' => count($feeds) . ' enabled', 'href' => '/security_tools.php',
               'tip' => 'Enabled feeds that are failing, stale or held.'];
        return ['cards' => $k, 'firewalls' => $n, 'critical' => $inc['critical'] + $off];
    }

    function dashboard_incident_counts(DashCtx $ctx): array
    {
        return $ctx->memo('incident_counts', function () use ($ctx) {
            $out = ['open' => 0, 'critical' => 0, 'acknowledged' => 0];
            if (!can('alert.view')) { return $out; }
            [$aw, $ap] = alert_scope_sql();
            [$fw, $fp] = dashboard_incident_filter($ctx);
            try {
                $q = db()->prepare("SELECT COUNT(*) AS n, SUM(i.severity = 'critical' AND i.status = 'open') AS crit, SUM(i.status = 'acknowledged') AS ack
                                      FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id WHERE i.status IN ('open','acknowledged') AND {$aw} AND {$fw}");
                $q->execute(array_merge($ap, $fp));
                $r = $q->fetch(PDO::FETCH_ASSOC);
                $out = ['open' => (int)$r['n'], 'critical' => (int)$r['crit'], 'acknowledged' => (int)$r['ack']];
            } catch (Throwable $e) {}
            return $out;
        });
    }

    /** Incidents follow the firewall filters; fleet-wide incidents (no firewall) only show without a narrowing filter. */
    function dashboard_incident_filter(DashCtx $ctx, ?array $filters = null): array
    {
        $f = $filters ?? $ctx->filters;
        $narrow = array_intersect_key(array_filter($f), array_flip(['customer_id', 'site_id', 'firewall_id', 'platform', 'tag_id', 'group_id', 'favorites', 'problems']));
        if (!$narrow) { return ['1=1', []]; }
        return $ctx->inIds('i.firewall_id', $f);
    }

    function dashboard_certs_due(DashCtx $ctx, ?array $filters = null): int
    {
        if (!can('health.view')) { return 0; }
        return $ctx->memo('certs_due:' . json_encode($filters ?? $ctx->filters), fn() => dashboard_certs_due_query($ctx, $filters));
    }

    function dashboard_certs_due_query(DashCtx $ctx, ?array $filters): int
    {
        [$w, $p] = $ctx->inIds('c.firewall_id', $filters);
        $t = health_thresholds();
        try {
            $q = db()->prepare("SELECT COUNT(*) FROM firewall_certificates c WHERE c.days_remaining IS NOT NULL AND c.days_remaining <= ? AND " . health_cert_in_use_sql('c') . " AND {$w}");
            $q->execute(array_merge([$t['cert_medium']], $p));
            return (int)$q->fetchColumn();
        } catch (Throwable $e) {
            return 0;
        }
    }

    /** Enabled threat feeds with health, or null without security.view. */
    function dashboard_feed_rows(): ?array
    {
        static $cache = null;
        if (!can('security.view')) { return null; }
        if ($cache !== null) { return $cache; }
        $cache = [];
        try {
            require_once __DIR__ . '/../security/feeds.php';
            $rows = db()->query('SELECT p.*, v.entry_count, v.activated_at, (SELECT COUNT(*) FROM security_feed_versions h WHERE h.provider_id = p.id AND h.status = "held") AS held
                                   FROM security_feed_providers p LEFT JOIN security_feed_versions v ON v.provider_id = p.id AND v.status = "active"
                                  WHERE p.enabled = 1 ORDER BY p.name')->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as $p) {
                if ($p['entry_count'] === null && ($geo = security_feed_geo_version($p)) !== null && $geo['active']) {
                    $p['entry_count'] = $geo['active']['entry_count'];   // the country dataset: number of ranges
                    $p['activated_at'] = $geo['active']['activated_at'];
                }
                $h = security_feed_health($p, $p['entry_count'] !== null ? ['entry_count' => $p['entry_count'], 'activated_at' => $p['activated_at']] : null, (int)$p['held'] > 0);
                $cache[] = ['id' => (int)$p['id'], 'name' => $p['name'], 'state' => $h['state'], 'label' => $h['label'] ?? ucfirst($h['state']),
                            'bad' => in_array($h['state'], ['failing', 'stale', 'failed', 'held'], true), 'last' => $p['last_success_at'],
                            'entries' => $p['entry_count'] !== null ? (int)$p['entry_count'] : null, 'geo' => str_contains((string)$p['data_types'], 'geo')];
            }
        } catch (Throwable $e) {
            error_log('dashboard feeds: ' . $e->getMessage());
        }
        return $cache;
    }

    /**
     * Firewalls with an active, current deployment of a security component (ip_reputation or geo_restriction), in
     * two queries regardless of fleet size. Monitor-only components and lists not fetched recently do not count.
     */
    function dashboard_protected_ids(string $type): array
    {
        static $cache = [];
        if (isset($cache[$type])) { return $cache[$type]; }
        $cache[$type] = [];
        try {
            $rows = db()->query('SELECT t.firewall_id, r.template_id, r.content FROM policy_deployment_targets t
                                   JOIN policy_deployments d ON d.id = t.deployment_id
                                   JOIN policy_template_revisions r ON r.id = d.revision_id
                                  WHERE t.status IN ("applying","verifying","confirming","succeeded") AND r.content LIKE ' . db()->quote('%"' . $type . '"%') . '
                                  ORDER BY t.id DESC')->fetchAll(PDO::FETCH_ASSOC);
            $fetch = [];
            foreach (db()->query('SELECT firewall_id, template_id, component_key, fetched_at FROM security_rep_fetches')->fetchAll(PDO::FETCH_ASSOC) as $f) {
                $fetch["{$f['firewall_id']}|{$f['template_id']}|{$f['component_key']}"] = $f['fetched_at'];
            }
            $seen = [];
            foreach ($rows as $r) {
                $pair = $r['firewall_id'] . '|' . $r['template_id'];
                if (isset($seen[$pair])) { continue; }
                $seen[$pair] = true;
                foreach ((array)(json_decode((string)$r['content'], true)['components'] ?? []) as $c) {
                    if (($c['type'] ?? '') !== $type || ($c['mode'] ?? 'block') === 'monitor') { continue; }
                    $at = $fetch["{$r['firewall_id']}|{$r['template_id']}|" . ($c['key'] ?? '')] ?? null;
                    if ($at && strtotime($at) > time() - (2 * (int)($c['update_hours'] ?? 6) * 3600 + 3600)) {
                        $cache[$type][(int)$r['firewall_id']] = true;
                    }
                }
            }
        } catch (Throwable $e) {
            error_log('dashboard protected: ' . $e->getMessage());
        }
        return $cache[$type];
    }

    // --- default widgets -----------------------------------------------------------------------------------------

    function dashboard_provider_attention(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $rows = [];
        $rank = ['critical' => 0, 'high' => 1, 'warning' => 2, 'info' => 3];
        $fwLink = fn($id) => dash_href('/firewall_details.php', ['id' => $id]);
        // Incidents, grouped by type when several firewalls share one.
        if (can('alert.view')) {
            [$aw, $ap] = alert_scope_sql();
            [$fw, $fp] = dashboard_incident_filter($ctx, $filters);
            try {
                $q = db()->prepare("SELECT i.id, i.alert_type, i.severity, i.status, i.title, i.first_seen_at, i.acknowledged_by, i.firewall_id, f.hostname,
                                           COALESCE(c.name, f.customer_name) AS customer_name
                                      FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id LEFT JOIN customers c ON c.id = f.customer_id
                                     WHERE i.status IN ('open','acknowledged') AND {$aw} AND {$fw}
                                     ORDER BY FIELD(i.severity, 'critical', 'warning', 'info'), i.status = 'acknowledged', i.first_seen_at DESC LIMIT 300");
                $q->execute(array_merge($ap, $fp));
                $byType = [];
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $i) { $byType[$i['alert_type']][] = $i; }
                foreach ($byType as $type => $list) {
                    $sev = $list[0]['severity'] === 'critical' ? 'critical' : ($list[0]['severity'] === 'warning' ? 'warning' : 'info');
                    $cat = ucfirst(str_replace(['.', '_'], ' ', explode('.', $type)[0]));
                    $mk = fn($i) => ['text' => $i['title'], 'firewall' => $i['hostname'] ?: '', 'firewall_id' => $i['firewall_id'] ? (int)$i['firewall_id'] : null,
                                     'customer' => $i['customer_name'] ?: '', 'when' => dash_ts($i['first_seen_at']), 'href' => dash_href('/incidents.php', ['id' => (int)$i['id']]),
                                     'incident_id' => (int)$i['id'], 'acknowledged' => $i['status'] === 'acknowledged', 'acknowledged_by' => $i['acknowledged_by'] ?: ''];
                    if (count($list) >= 3) {
                        $open = count(array_filter($list, fn($i) => $i['status'] === 'open'));
                        $rows[] = ['key' => "inc:{$type}", 'severity' => $sev, 'category' => $cat, 'count' => count($list),
                                   'text' => count($list) . ' × ' . preg_replace('/ on \S+$/', '', $list[0]['title']), 'firewall' => '', 'customer' => '',
                                   'when' => dash_ts(min(array_column($list, 'first_seen_at'))), 'href' => dash_href('/incidents.php', ['type' => $type]),
                                   'acknowledged' => $open === 0, 'children' => array_map($mk, array_slice($list, 0, 25))];
                    } else {
                        foreach ($list as $i) { $rows[] = ['key' => "inc:{$i['id']}", 'severity' => $sev, 'category' => $cat, 'count' => 1] + $mk($i); }
                    }
                }
            } catch (Throwable $e) {
                error_log('dashboard attention: ' . $e->getMessage());
            }
        }
        // Conditions OPNManager measures directly, grouped by kind.
        $groups = [
            ['offline', 'critical', 'Availability', 'firewall(s) offline', fn($r) => $r['live'] === 'offline', fn($r) => 'Last check-in ' . ($r['seen'] ?: 'never'), '/firewalls.php?status=offline'],
            ['never', 'warning', 'Availability', 'firewall(s) never checked in', fn($r) => $r['live'] === 'unknown', fn($r) => 'No check-in recorded', '/firewalls.php'],
            ['stale', 'warning', 'Availability', 'agent(s) stale (no check-in for 5 minutes to 24 hours)', fn($r) => $r['live'] === 'stale', fn($r) => 'Last check-in ' . $r['seen'], '/firewalls.php'],
            ['gateway', 'high', 'Gateway', 'firewall(s) with a gateway down', fn($r) => $r['gw_down'] > 0, fn($r) => $r['gw_down'] . ' of ' . $r['gw_total'] . ' gateways down', '/firewall_health.php'],
            ['vpn', 'high', 'VPN', 'firewall(s) with a monitored VPN tunnel down', fn($r) => $r['vpn_monitored_down'] > 0, fn($r) => $r['vpn_monitored_down'] . ' monitored tunnel(s) down', '/vpn_topology.php'],
            ['backup', 'warning', 'Backup', 'firewall(s) whose last backup failed', fn($r) => $r['last_backup_status'] === 'failed', fn($r) => mb_substr((string)($r['last_backup_error'] ?: 'Backup failed'), 0, 120), '/firewalls.php'],
            ['drift', 'warning', 'Drift', 'firewall(s) with unacknowledged configuration drift', fn($r) => $r['drift'], fn($r) => 'Changed from its baseline', '/config_drift.php'],
            ['reboot', 'info', 'Maintenance', 'firewall(s) need a reboot', fn($r) => (int)$r['reboot_required'] === 1, fn($r) => 'Reboot to finish an update', '/fleet_updates.php'],
            ['updates', 'info', 'Updates', 'firewall(s) with updates available', fn($r) => (int)$r['updates_available'] === 1, fn($r) => trim(($r['current_version'] ?: '') . ' → ' . ($r['available_version'] ?: 'newer')), '/fleet_updates.php'],
        ];
        foreach ($groups as [$key, $sev, $cat, $text, $test, $detail, $href]) {
            $hit = array_values(array_filter($fleet, $test));
            if (!$hit) { continue; }
            $children = array_map(fn($r) => ['text' => $detail($r), 'firewall' => $r['hostname'], 'firewall_id' => $r['id'], 'customer' => $r['customer_name'] ?: '',
                                             'when' => dash_ts($r['seen']), 'href' => $fwLink($r['id'])], array_slice($hit, 0, 25));
            $rows[] = ['key' => "cond:{$key}", 'severity' => $sev, 'category' => $cat, 'count' => count($hit),
                       'text' => count($hit) === 1 ? $children[0]['text'] : count($hit) . ' ' . $text,
                       'firewall' => count($hit) === 1 ? $hit[0]['hostname'] : '', 'firewall_id' => count($hit) === 1 ? $hit[0]['id'] : null,
                       'customer' => count($hit) === 1 ? ($hit[0]['customer_name'] ?: '') : '', 'when' => null,
                       'href' => count($hit) === 1 ? $fwLink($hit[0]['id']) : $href, 'children' => count($hit) > 1 ? $children : []];
        }
        $certs = dashboard_cert_rows($ctx, $filters, 30);
        if ($certs) {
            $expired = array_filter($certs, fn($c) => $c['days'] < 0);
            $rows[] = ['key' => 'cond:certs', 'severity' => $expired ? 'high' : 'warning', 'category' => 'Certificates', 'count' => count($certs),
                       'text' => count($certs) . ' certificate(s) in use ' . ($expired ? 'expired or expiring' : 'expiring') . ' within 30 days',
                       'firewall' => '', 'customer' => '', 'when' => null, 'href' => '/firewall_health.php',
                       'children' => array_map(fn($c) => ['text' => $c['name'] . ($c['days'] < 0 ? ' expired ' . abs($c['days']) . ' days ago' : ' expires in ' . $c['days'] . ' days'),
                                                          'firewall' => $c['hostname'], 'firewall_id' => $c['firewall_id'], 'customer' => '', 'when' => null,
                                                          'href' => dash_href('/firewall_health.php', ['firewall' => $c['firewall_id']])], array_slice($certs, 0, 25))];
        }
        // 3.141.0: the manager's own PHP (scripts/php_security_check.php, stored daily), for administrators.
        $rows = array_merge($rows, array_filter([dashboard_php_security_row()]));
        if (can('template.view')) {
            [$w, $p] = $ctx->inIds('t.firewall_id', $filters);
            try {
                $q = db()->prepare("SELECT d.id, d.status, d.finished_at, f.hostname, t.firewall_id FROM policy_deployments d JOIN policy_deployment_targets t ON t.deployment_id = d.id
                                      JOIN firewalls f ON f.id = t.firewall_id WHERE d.status IN ('failed','rolled_back') AND d.finished_at > DATE_SUB(NOW(), INTERVAL 7 DAY) AND {$w}
                                     ORDER BY d.id DESC LIMIT 25");
                $q->execute($p);
                $dep = $q->fetchAll(PDO::FETCH_ASSOC);
                if ($dep) {
                    $rows[] = ['key' => 'cond:deploy', 'severity' => 'warning', 'category' => 'Deployment', 'count' => count($dep),
                               'text' => count($dep) . ' deployment(s) failed or rolled back in the last 7 days', 'firewall' => '', 'customer' => '', 'when' => dash_ts($dep[0]['finished_at']),
                               'href' => '/policy_deploy.php', 'children' => array_map(fn($d) => ['text' => 'Deployment #' . $d['id'] . ' ' . str_replace('_', ' ', $d['status']),
                               'firewall' => $d['hostname'], 'firewall_id' => (int)$d['firewall_id'], 'customer' => '', 'when' => dash_ts($d['finished_at']),
                               'href' => dash_href('/policy_deploy.php', ['id' => (int)$d['id']])], $dep)];
                }
            } catch (Throwable $e) {}
        }
        if (can('security.view')) {
            try {
                $ex = array_values(array_filter(dash_latest_exposure($ctx, $filters), fn($a) => in_array(strtolower((string)$a['band']), ['high', 'critical'], true)));
                usort($ex, fn($a, $b) => (int)$b['score'] <=> (int)$a['score']);
                foreach ($ex as &$e) { $e['hostname'] = $fleet[(int)$e['firewall_id']]['hostname'] ?? ''; }
                unset($e);
                if ($ex) {
                    $crit = array_filter($ex, fn($e) => strtolower($e['band']) === 'critical');
                    $rows[] = ['key' => 'cond:exposure', 'severity' => $crit ? 'high' : 'warning', 'category' => 'Security', 'count' => count($ex),
                               'text' => count($ex) . ' firewall(s) at ' . ($crit ? 'critical or high' : 'high') . ' exposure risk', 'firewall' => '', 'customer' => '', 'when' => null,
                               'href' => '/security_center.php', 'children' => array_map(fn($e) => ['text' => ucfirst(strtolower($e['band'])) . ' risk, score ' . (int)$e['score'],
                               'firewall' => $e['hostname'], 'firewall_id' => (int)$e['firewall_id'], 'customer' => '', 'when' => null,
                               'href' => dash_href('/security_exposure.php', ['firewall' => (int)$e['firewall_id']])], $ex)];
                }
            } catch (Throwable $e) {}
            $feeds = dashboard_feed_rows() ?? [];
            $bad = array_values(array_filter($feeds, fn($f) => $f['bad']));
            if ($bad) {
                $rows[] = ['key' => 'cond:feeds', 'severity' => 'warning', 'category' => 'Threat feeds', 'count' => count($bad),
                           'text' => count($bad) . ' threat feed(s) ' . implode(', ', array_unique(array_column($bad, 'state'))), 'firewall' => '', 'customer' => '', 'when' => null,
                           'href' => '/security_tools.php', 'children' => array_map(fn($f) => ['text' => $f['name'] . ': ' . $f['label'], 'firewall' => '', 'firewall_id' => null,
                           'customer' => '', 'when' => dash_ts($f['last']), 'href' => '/security_reputation.php'], $bad)];
            }
        }
        if (can('integration.view')) {
            try {
                $n = (int)db()->query("SELECT COUNT(*) FROM integration_deliveries WHERE status IN ('dead','needs_reconciliation') AND created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR) AND is_test = 0")->fetchColumn();
                if ($n) {
                    $rows[] = ['key' => 'cond:sync', 'severity' => 'warning', 'category' => 'Integrations', 'count' => $n, 'text' => "{$n} integration deliveries failed in the last 24 hours",
                               'firewall' => '', 'customer' => '', 'when' => null, 'href' => '/integrations.php', 'children' => []];
                }
            } catch (Throwable $e) {}
        }
        usort($rows, fn($a, $b) => [$rank[$a['severity']], !empty($a['acknowledged']), -(int)$a['count'], $b['when'] ?? ''] <=> [$rank[$b['severity']], !empty($b['acknowledged']), -(int)$b['count'], $a['when'] ?? '']);
        $limit = (int)($cfg['rows'] ?? 25);
        return ['rows' => array_slice($rows, 0, $limit), 'total' => count($rows), 'can_ack' => can('alert.acknowledge'),
                'critical' => count(array_filter($rows, fn($r) => $r['severity'] === 'critical' && empty($r['acknowledged']))), 'all_href' => can('alert.view') ? '/incidents.php' : null];
    }

    function dashboard_cert_rows(DashCtx $ctx, array $filters, int $days): array
    {
        if (!can('health.view')) { return []; }
        [$w, $p] = $ctx->inIds('c.firewall_id', $filters);
        try {
            $q = db()->prepare("SELECT c.name, c.refid, c.days_remaining, c.not_after, c.firewall_id, f.hostname FROM firewall_certificates c JOIN firewalls f ON f.id = c.firewall_id
                                 WHERE c.days_remaining IS NOT NULL AND c.days_remaining <= ? AND " . health_cert_in_use_sql('c') . " AND {$w} ORDER BY c.days_remaining LIMIT 200");
            $q->execute(array_merge([$days], $p));
            return array_map(fn($c) => ['name' => $c['name'] ?: $c['refid'], 'days' => (int)$c['days_remaining'], 'not_after' => $c['not_after'],
                                        'firewall_id' => (int)$c['firewall_id'], 'hostname' => $c['hostname']], $q->fetchAll(PDO::FETCH_ASSOC));
        } catch (Throwable $e) {
            return [];
        }
    }

    /** Inventory: server-side search, filters, sort and paging, so the browser never holds the whole fleet. */
    /**
     * The security profile that applies to each firewall on the page, with its compliance (3.133.0). A fixed number of
     * queries for the page; null for a firewall without a profile.
     * @return array<int, ?array{id:int, name:string, state:string, label:string, tone:string}>
     */
    function dashboard_inventory_profiles(array $rows): array
    {
        $out = array_fill_keys(array_map(fn($r) => (int)$r['id'], $rows), null);   // every firewall on the page has an entry
        if (!$rows) { return $out; }
        try {
            require_once __DIR__ . '/../security/profiles.php';
            $fws = array_map(fn($r) => ['id' => (int)$r['id'], 'customer_id' => $r['customer_id'] ?? null, 'site_id' => $r['site_id'] ?? null], $rows);
            $map = security_profiles_for_firewalls($fws);
            $ids = array_keys(array_filter($map));
            $state = [];
            if ($ids) {
                $q = db()->prepare('SELECT firewall_id, template_id, compliance FROM policy_firewall_state WHERE firewall_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
                $q->execute($ids);
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $s) { $state[(int)$s['firewall_id']][(int)$s['template_id']] = $s['compliance']; }
            }
            require_once __DIR__ . '/../security/compliance_label.php';
            $labels = array_combine($complianceStates = ['compliant', 'exception', 'drifted', 'pending', 'conflict', 'invalid', 'unknown'], array_map('security_compliance_label', $complianceStates));
            foreach ($map as $fid => $p) {
                if (!$p) { $out[$fid] = null; continue; }
                $st = $state[$fid][(int)$p['template_id']] ?? 'unknown';
                [$label, $tone] = $labels[$st] ?? ['Not evaluated yet', 'neutral'];
                $out[$fid] = ['id' => (int)$p['id'], 'name' => (string)$p['name'], 'state' => $st, 'label' => $label, 'tone' => $tone] + ($push ??= security_profile_dashboard_push($map, $state))[$fid];   // 3.144.0: Push
            }
        } catch (Throwable $e) {
            error_log('dashboard inventory profiles: ' . $e->getMessage());
        }
        return $out;
    }

    function dashboard_provider_inventory(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = array_values($ctx->fleet($filters));
        $facets = ['customers' => [], 'sites' => [], 'platforms' => []];
        foreach ($fleet as $r) {
            if ($r['customer_id']) { $facets['customers'][(int)$r['customer_id']] = $r['customer_name'] ?: ('#' . $r['customer_id']); }
            if ($r['site_id']) { $facets['sites'][(int)$r['site_id']] = $r['site_name'] ?: ('#' . $r['site_id']); }
            if ($r['platform_family']) { $facets['platforms'][$r['platform_family']] = ucfirst($r['platform_family']) === 'Opnsense' ? 'OPNsense' : ($r['platform_family'] === 'pfsense' ? 'pfSense' : $r['platform_family']); }
        }
        foreach ($facets as &$fc) { asort($fc); $fc = array_map(fn($k, $v) => ['id' => $k, 'name' => $v], array_keys($fc), $fc); }
        unset($fc);
        $favs = array_flip(dashboard_favorites($ctx->uid));
        $q = mb_strtolower(trim((string)($params['q'] ?? '')));
        $status = in_array($params['status'] ?? 'all', ['all', 'online', 'stale', 'offline', 'unknown'], true) ? ($params['status'] ?? 'all') : 'all';
        $cust = (int)($params['customer_id'] ?? 0);
        $site = (int)($params['site_id'] ?? 0);
        $plat = (string)($params['platform'] ?? '');
        $fleet = array_filter($fleet, function ($r) use ($q, $status, $cust, $site, $plat, $params, $favs) {
            if ($q !== '' && !str_contains(mb_strtolower($r['hostname'] . ' ' . $r['customer_name'] . ' ' . $r['site_name'] . ' ' . $r['wan']), $q)) { return false; }
            if ($status !== 'all' && $r['live'] !== $status) { return false; }
            if ($cust && (int)$r['customer_id'] !== $cust) { return false; }
            if ($site && (int)$r['site_id'] !== $site) { return false; }
            if ($plat !== '' && $r['platform_family'] !== $plat) { return false; }
            if (!empty($params['problems']) && !$r['problem']) { return false; }
            if (!empty($params['favorites']) && !isset($favs[$r['id']])) { return false; }
            return true;
        });
        $sorts = ['firewall' => 'hostname', 'customer' => 'customer_name', 'site' => 'site_name', 'health' => 'health', 'seen' => 'seen', 'status' => 'live',
                  'memory' => 'memory', 'disk' => 'disk', 'cpu' => 'cpu_percent', 'alerts' => 'incidents', 'version' => 'current_version', 'platform' => 'platform_family'];
        $sort = isset($sorts[$params['sort'] ?? '']) ? $params['sort'] : 'attention';
        $dir = ($params['dir'] ?? 'asc') === 'desc' ? -1 : 1;
        $statusRank = ['offline' => 0, 'unknown' => 1, 'stale' => 2, 'online' => 3];
        usort($fleet, function ($a, $b) use ($sort, $sorts, $dir, $statusRank) {
            if ($sort === 'attention') {
                return [$statusRank[$a['live']], -$a['critical'], -($a['gw_down'] + $a['vpn_monitored_down']), $a['health'], $a['hostname']]
                   <=> [$statusRank[$b['live']], -$b['critical'], -($b['gw_down'] + $b['vpn_monitored_down']), $b['health'], $b['hostname']];
            }
            $k = $sorts[$sort];
            $va = $k === 'live' ? $statusRank[$a['live']] : $a[$k];
            $vb = $k === 'live' ? $statusRank[$b['live']] : $b[$k];
            return $dir * ([$va === null, $va, $a['hostname']] <=> [$vb === null, $vb, $b['hostname']]);
        });
        $total = count($fleet);
        $size = in_array((int)($cfg['page_size'] ?? 25), [10, 25, 50, 100], true) ? (int)($cfg['page_size'] ?? 25) : 25;
        $pages = max(1, (int)ceil($total / $size));
        $page = min($pages, max(1, (int)($params['page'] ?? 1)));
        $rollout = agent_rollout_state();
        $canLaunch = !$ctx->presentation && function_exists('isAdmin') && isAdmin();
        // 3.128.0: the Updates cell queues the update (api/update_firewall.php) for users who may install updates.
        $canUpdate = !$ctx->presentation && function_exists('can') && can('update.install');
        $rows = [];
        $slice = array_slice($fleet, ($page - 1) * $size, $size);
        $profiles = dashboard_inventory_profiles($slice);   // 3.133.0: the security profile next to each firewall
        foreach ($slice as $r) {
            $grade = $r['scan_grade'] ? strtoupper($r['scan_grade']) : null;
            $rows[] = [
                'id' => $r['id'], 'firewall' => $r['hostname'] ?: 'Unnamed', 'customer' => $r['customer_name'] ?: '', 'site' => $r['site_name'] ?: '',
                'status' => $r['live'], 'platform' => $r['platform_family'] === 'pfsense' ? 'pfSense' : ($r['platform_family'] ? 'OPNsense' : ''),
                'version' => $r['platform_os_version'] ?: ($r['opnsense_version'] ?: ($r['current_version'] ?: '')),
                'wan' => $ctx->presentation ? '' : $r['wan'], 'health' => $r['health'], 'health_grade' => $r['health_grade'], 'health_tip' => $r['health_tip'],
                'scan' => $grade ? ['grade' => $grade, 'old' => (time() - strtotime($r['scan_at'])) / 86400 > 30, 'score' => (int)$r['scan_score'],
                                    'risk' => (string)$r['scan_risk'], 'at' => substr((string)$r['scan_at'], 0, 10), 'report_id' => (int)$r['scan_report_id']] : null,
                'memory' => $r['memory'], 'disk' => $r['disk'],
                // 3.111.0: utilisation from agent 1.9.3 when it is recent; null ("n/a") otherwise.
                'cpu' => isset($r['cpu_percent'], $r['cpu_at']) && $r['cpu_percent'] !== null && strtotime((string)$r['cpu_at']) > time() - 900 ? (float)$r['cpu_percent'] : null,
                'gateway' => ['total' => $r['gw_total'], 'down' => $r['gw_down']], 'vpn' => ['total' => $r['vpn_total'], 'down' => $r['vpn_down'], 'monitored_down' => $r['vpn_monitored_down']],
                'updates' => (int)$r['updates_available'] === 1, 'reboot' => (int)$r['reboot_required'] === 1, 'available_version' => $r['available_version'] ?: '', 'update_checked' => dash_ts($r['last_update_check']),
                'can_update' => $canUpdate && (int)$r['updates_available'] === 1,
                'backup' => ['status' => $r['last_backup_status'] ?: '', 'at' => dash_ts($r['last_backup_at'])], 'drift' => $r['drift'],
                'seen' => dash_ts($r['seen']), 'alerts' => $r['incidents'], 'critical' => $r['critical'], 'agent' => $r['agent_version'] ?: '',
                'favorite' => isset($favs[$r['id']]),
                'profile' => $profiles[(int)$r['id']],
                // 3.108.2: a Launch button opens the remote session; the session page is administrators-only. 3.139.0: shown
                // where the platform allows the remote tunnel (pfSense: validated, or a designated lab firewall).
                'launch' => $canLaunch && dash_tunnel_allowed($r),
            ];
        }
        return ['rows' => $rows, 'total' => $total, 'page' => $page, 'pages' => $pages, 'page_size' => $size, 'sort' => $sort, 'dir' => $dir === 1 ? 'asc' : 'desc',
                'facets' => $facets, 'agent_published' => AGENT_VERSION, 'rollout_stage' => (string)($rollout['stage'] ?? ''),
                'fleet_total' => count($ctx->fleet($filters)), 'presentation' => $ctx->presentation];
    }

    function dashboard_provider_map(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        require_once __DIR__ . '/../firewall_location.php';
        $points = [];
        $unlocated = 0;
        foreach ($ctx->fleet($filters) as $r) {
            $lat = (float)$r['latitude'];
            $lng = (float)$r['longitude'];
            if ($lat == 0 && $lng == 0) { $unlocated++; continue; }
            $tone = match (true) {
                $r['live'] === 'offline' || $r['critical'] > 0 => 'critical',
                $r['live'] === 'unknown' => 'unknown',
                $r['live'] === 'stale' => 'unknown',
                $r['gw_down'] > 0 || $r['vpn_monitored_down'] > 0 || $r['health'] < 60 => 'degraded',
                $r['incidents'] > 0 || $r['health'] < 80 => 'warning',
                default => 'healthy',
            };
            $points[] = ['id' => $r['id'], 'name' => $r['hostname'], 'customer' => $r['customer_name'] ?: '', 'site' => $r['site_name'] ?: '',
                         'platform' => $r['platform_family'] === 'pfsense' ? 'pfSense' : 'OPNsense', 'status' => $r['live'], 'tone' => $tone, 'health' => $r['health'],
                         'seen' => dash_ts($r['seen']), 'alerts' => $r['incidents'], 'lat' => round($lat, 5), 'lng' => round($lng, 5),
                         'place' => $ctx->presentation ? '' : (string)($r['location_label'] ?? '')];
        }
        $server = null;
        $loc = null;
        if (!isset($cfg['show_server']) || $cfg['show_server']) {
            try {
                $loc = server_location_get();
                if ($loc) {
                    $server = ['lat' => (float)$loc['latitude'], 'lng' => (float)$loc['longitude'], 'label' => (string)($loc['label'] ?? 'Management server')];
                } else {
                    // As before 3.103.0: without a configured location, the server's own (cached) GeoIP position.
                    require_once __DIR__ . '/../geoip.php';
                    $g = geoip_server_location_cached();
                    if ($g) { $server = ['lat' => (float)$g['latitude'], 'lng' => (float)$g['longitude'], 'label' => trim(($g['city'] ?? '') . ', ' . ($g['country'] ?? ''), ', ') . ' (from its public address)']; }
                }
            } catch (Throwable $e) {}
        }
        require_once __DIR__ . '/map_tiles.php';
        $tiles = dashboard_map_tiles();
        return ['points' => $points, 'server' => $server, 'unlocated' => $unlocated, 'server_configured' => $server !== null && !empty($loc),
                // Mode, URL and referrer policy of the provider; the default OpenStreetMap attribution is static text in
                // map.js, a custom provider's attribution is plain text the browser escapes.
                'tiles' => ['mode' => $tiles['mode'], 'url' => $tiles['url'], 'attribution' => $tiles['custom'] ? $tiles['attribution'] : '',
                            'referrer_policy' => $tiles['referrer_policy']],
                'settings_href' => can('settings.manage') ? '/settings.php#map_tiles' : null,
                'can_set_server' => function_exists('isAdmin') && isAdmin()];
    }

    function dashboard_provider_security(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $n = count($fleet);
        $ids = array_keys($fleet);
        $rows = [];
        $scanned = count(array_filter($fleet, fn($r) => !empty($r['scan_grade'])));
        $good = count(array_filter($fleet, fn($r) => !empty($r['scan_grade']) && in_array(strtoupper($r['scan_grade'])[0], ['A', 'B'], true)));
        $rows[] = ['key' => 'scans', 'label' => 'Configuration scans', 'value' => $scanned, 'total' => $n, 'tone' => $scanned < $n ? 'warning' : 'success',
                   'meta' => $scanned ? "{$good} graded A or B" : 'None scanned', 'href' => '/ai_reports.php', 'tip' => 'Firewalls with at least one AI configuration scan.'];
        $assessed = 0;
        $hi = 0;
        $crit = 0;
        try {
            foreach (dash_latest_exposure($ctx, $filters) as $a) {
                $assessed++;
                $b = strtolower((string)$a['band']);
                $hi += $b === 'high' ? 1 : 0;
                $crit += $b === 'critical' ? 1 : 0;
            }
        } catch (Throwable $e) {}
        $rows[] = ['key' => 'exposure', 'label' => 'Exposure assessed', 'value' => $assessed, 'total' => $n, 'tone' => $assessed < $n ? 'warning' : 'success',
                   'meta' => ($hi + $crit) ? ($hi + $crit) . ' high or critical' : 'None high', 'href' => '/security_exposure.php', 'tip' => 'Firewalls with an exposure assessment (every 6 hours).'];
        $rep = count(array_intersect_key(dashboard_protected_ids('ip_reputation'), array_flip($ids)));
        $rows[] = ['key' => 'reputation', 'label' => 'IP reputation enabled', 'value' => $rep, 'total' => $n, 'tone' => $rep < $n ? 'warning' : 'success', 'meta' => '',
                   'href' => '/security_reputation.php', 'tip' => 'Firewalls blocking with an IP reputation list fetched recently (monitor-only does not count).'];
        $geo = count(array_intersect_key(dashboard_protected_ids('geo_restriction'), array_flip($ids)));
        $rows[] = ['key' => 'geo', 'label' => 'Geo-IP enabled', 'value' => $geo, 'total' => $n, 'tone' => $geo ? 'success' : 'neutral', 'meta' => '',
                   'href' => '/security_geo.php', 'tip' => 'Firewalls enforcing a geographic restriction from a security profile.'];
        $feeds = dashboard_feed_rows() ?? [];
        $okFeeds = count(array_filter($feeds, fn($f) => !$f['bad']));
        $newest = null;
        foreach ($feeds as $f) { if ($f['last'] && (!$newest || $f['last'] > $newest)) { $newest = $f['last']; } }
        $rows[] = ['key' => 'feeds', 'label' => 'Threat feeds healthy', 'value' => $okFeeds, 'total' => count($feeds), 'tone' => $okFeeds < count($feeds) ? 'warning' : 'success',
                   'meta' => $newest ? 'Updated ' . strip_tags(timeAgo($newest)) : ($feeds ? 'Never updated' : 'None enabled'), 'href' => '/security_tools.php',
                   'tip' => 'Enabled threat feeds that are current (not failing, stale or held).'];
        $upd = count(array_filter($fleet, fn($r) => (int)$r['updates_available'] === 1));
        $rows[] = ['key' => 'updates', 'label' => 'Security updates waiting', 'value' => $upd, 'total' => null, 'tone' => $upd ? 'warning' : 'success', 'meta' => 'Firmware or packages',
                   'href' => '/fleet_updates.php', 'tip' => 'Firewalls reporting an update. OPNsense does not mark which updates are security fixes, so all are counted.'];
        $rows[] = ['key' => 'critical', 'label' => 'Critical exposure', 'value' => $crit, 'total' => null, 'tone' => $crit ? 'danger' : 'success', 'meta' => '',
                   'href' => '/security_exposure.php', 'tip' => 'Firewalls whose latest exposure assessment is in the critical band.'];
        $certs = dashboard_certs_due($ctx, $filters);
        $rows[] = ['key' => 'certs', 'label' => 'Certificate problems', 'value' => $certs, 'total' => null, 'tone' => $certs ? 'warning' : 'success', 'meta' => 'In use',
                   'href' => '/firewall_health.php', 'tip' => 'Certificates in use that are expired or inside the warning threshold.'];
        require_once __DIR__ . '/../security/telemetry.php';
        $bt = security_block_dashboard($ids, 1);
        $rows[] = $bt['reporting']
            ? ['key' => 'blocked', 'label' => 'Blocked today', 'value' => number_format($bt['packets']), 'total' => null, 'tone' => 'neutral',
               'meta' => $bt['reporting'] < $n ? "{$bt['reporting']} of {$n} firewalls report" : 'Packets on managed block rules', 'href' => '/security_center.php',
               'tip' => 'Packets blocked today by the block rules OPNManager manages (IP reputation, geographic restrictions, emergency blocks), from agent 1.9.0 or later.']
            : ['key' => 'blocked', 'label' => 'Blocked connections', 'unavailable' => true, 'tip' => 'Not measured: needs agent 1.9.0 or later on the firewalls.'];
        return ['rows' => $rows, 'total' => $n];
    }

    function dashboard_provider_fleet(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $c = array_count_values(array_column($fleet, 'live'));
        require_once __DIR__ . '/../maintenance.php';
        return ['online' => $c['online'] ?? 0, 'stale' => $c['stale'] ?? 0, 'offline' => $c['offline'] ?? 0, 'unknown' => $c['unknown'] ?? 0, 'total' => count($fleet),
                'maintenance' => count(array_intersect(maintenance_firewalls_in_window(), array_keys($fleet)))];
    }

    function dashboard_provider_activity(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $limit = (int)($cfg['rows'] ?? 10);
        $cat = (string)($cfg['category'] ?? 'all');
        $minSev = ['info' => 0, 'warning' => 1, 'critical' => 2][$cfg['severity'] ?? 'info'] ?? 0;
        $range = ['24h' => 1, '7d' => 7, '30d' => 30][$filters['range'] ?? '7d'] ?? 7;
        $fleet = $ctx->fleet($filters);
        $name = fn($id) => $fleet[(int)$id]['hostname'] ?? '';
        $cust = fn($id) => $fleet[(int)$id]['customer_name'] ?? '';
        [$w, $p] = $ctx->inIds('x.firewall_id', $filters);
        $since = date('Y-m-d H:i:s', time() - $range * 86400);
        $ev = [];
        $add = function (string $category, string $sev, string $icon, $fid, string $text, ?string $at, string $href) use (&$ev, $name, $cust) {
            $ev[] = ['category' => $category, 'severity' => $sev, 'icon' => $icon, 'firewall' => $fid ? $name($fid) : '', 'firewall_id' => $fid ? (int)$fid : null,
                     'customer' => $fid ? $cust($fid) : '', 'text' => $text, 'at' => dash_ts($at), 'href' => $href];
        };
        $want = fn(string $c) => $cat === 'all' || $cat === $c;
        $q = function (string $sql, array $extra = []) use ($p, $since) {
            $s = db()->prepare($sql);
            $s->execute(array_merge([$since], $extra, $p));
            return $s->fetchAll(PDO::FETCH_ASSOC);
        };
        try {
            if ($want('incident') && can('alert.view')) {
                foreach ($q("SELECT e.event, e.occurred_at, i.id, i.title, i.severity, i.firewall_id FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id
                              JOIN firewalls x ON x.id = i.firewall_id WHERE e.occurred_at > ? AND e.event IN ('opened','resolved','reopened') AND " . str_replace('x.firewall_id', 'i.firewall_id', $w) . "
                              ORDER BY e.id DESC LIMIT 40") as $r) {
                    $res = $r['event'] === 'resolved';
                    $add('incident', $res ? 'info' : ($r['severity'] === 'critical' ? 'critical' : 'warning'), $res ? 'circle-check' : 'triangle-exclamation', $r['firewall_id'],
                         ($res ? 'Resolved: ' : ($r['event'] === 'reopened' ? 'Reopened: ' : 'New: ')) . $r['title'], $r['occurred_at'], dash_href('/incidents.php', ['id' => (int)$r['id']]));
                }
            }
            if ($want('network') && can('health.view')) {
                foreach ($q("SELECT x.firewall_id, x.gateway_name, x.from_status, x.to_status, x.occurred_at FROM firewall_gateway_events x WHERE x.occurred_at > ? AND {$w} ORDER BY x.id DESC LIMIT 40") as $r) {
                    $down = in_array(strtolower((string)$r['to_status']), ['down', 'force_down'], true);
                    $add('network', $down ? 'warning' : 'info', 'route', $r['firewall_id'], "Gateway {$r['gateway_name']} " . ($down ? 'went down' : 'is ' . strtolower((string)$r['to_status'])),
                         $r['occurred_at'], dash_href('/firewall_health.php', ['firewall' => (int)$r['firewall_id']]));
                }
            }
            if ($want('vpn') && can('vpn.view')) {
                foreach ($q("SELECT x.firewall_id, x.vpn_type, x.name, x.to_status, x.occurred_at FROM firewall_vpn_events x WHERE x.occurred_at > ? AND {$w} ORDER BY x.id DESC LIMIT 40") as $r) {
                    $up = in_array(strtolower((string)$r['to_status']), ['up', 'connected'], true);
                    $add('vpn', $up ? 'info' : 'warning', $up ? 'link' : 'link-slash', $r['firewall_id'],
                         dash_vpn_type((string)$r['vpn_type']) . " tunnel {$r['name']} " . ($up ? 'recovered' : 'is ' . strtolower((string)$r['to_status'])),
                         $r['occurred_at'], dash_href('/firewall_details.php', ['id' => (int)$r['firewall_id'], 'tab' => 'vpn']));
                }
            }
            if ($want('backup') && can('backup.view')) {
                foreach ($q("SELECT x.firewall_id, x.created_at, x.backup_type FROM backups x WHERE x.created_at > ? AND {$w} ORDER BY x.id DESC LIMIT 20") as $r) {
                    $add('backup', 'info', 'box-archive', $r['firewall_id'], 'Backup completed' . ($r['backup_type'] ? " ({$r['backup_type']})" : ''), $r['created_at'],
                         dash_href('/firewall_details.php', ['id' => (int)$r['firewall_id']]));
                }
                foreach ($fleet as $r) {
                    if ($r['last_backup_status'] === 'failed') {
                        $add('backup', 'warning', 'circle-xmark', $r['id'], 'Last backup failed', null, dash_href('/firewall_details.php', ['id' => $r['id']]));
                    }
                }
            }
            if ($want('update')) {
                [$wf, $pf] = $ctx->inIds('f.id', $filters);
                $s = db()->prepare("SELECT f.id, f.update_completed_at, f.last_update_result, f.last_update_error FROM firewalls f WHERE f.update_completed_at > ? AND {$wf}");
                $s->execute(array_merge([$since], $pf));
                foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $ok = !in_array(strtolower((string)$r['last_update_result']), ['failed', 'error'], true);
                    $add('update', $ok ? 'info' : 'warning', $ok ? 'download' : 'circle-xmark', $r['id'], $ok ? 'Firmware update completed' : 'Firmware update failed', $r['update_completed_at'], '/fleet_updates.php');
                }
            }
            if ($want('change') && can('drift.view')) {
                foreach ($q("SELECT x.firewall_id, x.first_detected_at, x.change_count FROM config_drift x WHERE x.first_detected_at > ? AND {$w} ORDER BY x.id DESC LIMIT 20") as $r) {
                    $add('change', 'info', 'code-compare', $r['firewall_id'], 'Configuration changed' . ($r['change_count'] ? " ({$r['change_count']} changes)" : ''), $r['first_detected_at'], '/config_drift.php');
                }
            }
            if ($want('deployment') && can('template.view')) {
                foreach ($q("SELECT d.id, d.status, d.finished_at, x.firewall_id FROM policy_deployments d JOIN policy_deployment_targets x ON x.deployment_id = d.id
                              WHERE d.finished_at > ? AND {$w} ORDER BY d.id DESC LIMIT 20") as $r) {
                    $ok = $r['status'] === 'succeeded';
                    $add('deployment', $ok ? 'info' : 'warning', $ok ? 'rocket' : 'rotate-left', $r['firewall_id'], 'Deployment #' . $r['id'] . ' ' . str_replace('_', ' ', $r['status']),
                         $r['finished_at'], dash_href('/policy_deploy.php', ['id' => (int)$r['id']]));
                }
            }
            if ($want('security') && can('security.view')) {
                $s = db()->prepare("SELECT e.at, e.kind, p.name FROM security_feed_events e JOIN security_feed_providers p ON p.id = e.provider_id
                                     WHERE e.at > ? AND e.kind IN ('activated','failed','held','stale') ORDER BY e.id DESC LIMIT 10");
                $s->execute([$since]);
                foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $bad = $r['kind'] !== 'activated';
                    $add('security', $bad ? 'warning' : 'info', 'rss', null, "Threat feed {$r['name']}: " . ($bad ? $r['kind'] : 'updated'), $r['at'], '/security_reputation.php');
                }
            }
            if ($want('availability')) {
                foreach ($fleet as $r) {
                    if ($r['live'] === 'offline' && $r['seen'] && strtotime($r['seen']) > time() - $range * 86400) {
                        $add('availability', 'critical', 'plug-circle-xmark', $r['id'], 'Stopped checking in', $r['seen'], dash_href('/firewall_details.php', ['id' => $r['id']]));
                    }
                }
            }
        } catch (Throwable $e) {
            error_log('dashboard activity: ' . $e->getMessage());
        }
        $sevRank = ['info' => 0, 'warning' => 1, 'critical' => 2];
        $ev = array_values(array_filter($ev, fn($e) => $sevRank[$e['severity']] >= $minSev));
        usort($ev, fn($a, $b) => strcmp((string)$b['at'], (string)$a['at']));
        return ['rows' => array_slice($ev, 0, $limit), 'total' => count($ev), 'all_href' => can('audit.view') ? '/audit_log.php' : null];
    }

    // --- optional widgets (generic shapes: list, bars, table, stat, kv, timeline) ---------------------------------

    function dash_cell($text, ?string $tone = null, ?string $href = null): array
    {
        return array_filter(['text' => (string)$text, 'tone' => $tone, 'href' => $href], fn($v) => $v !== null);
    }

    function dash_fw_cell(array $r): array
    {
        return dash_cell($r['hostname'], null, dash_href('/firewall_details.php', ['id' => $r['id']]));
    }

    function dashboard_provider_gateways(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('g.firewall_id', $filters);
        $q = db()->prepare("SELECT g.* FROM firewall_gateways g WHERE {$w} ORDER BY LOWER(g.status) IN ('down','force_down') DESC, g.loss_percent DESC, g.latency_ms DESC LIMIT " . (int)($cfg['rows'] ?? 10));
        $q->execute($p);
        $rows = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $g) {
            $down = in_array(strtolower((string)$g['status']), ['down', 'force_down'], true);
            $rows[] = ['cells' => ['fw' => dash_fw_cell($fleet[(int)$g['firewall_id']]), 'gw' => dash_cell($g['name']),
                       'status' => dash_cell($down ? 'Down' : ucfirst((string)$g['status'] ?: 'unknown'), $down ? 'danger' : 'success'),
                       'lat' => dash_cell($g['latency_ms'] !== null ? round((float)$g['latency_ms'], 1) . ' ms' : '-'), 'loss' => dash_cell($g['loss_percent'] !== null ? round((float)$g['loss_percent'], 1) . '%' : '-',
                       (float)$g['loss_percent'] >= 5 ? 'warning' : null)]];
        }
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'gw', 'label' => 'Gateway'], ['key' => 'status', 'label' => 'State'],
                              ['key' => 'lat', 'label' => 'Latency', 'align' => 'end'], ['key' => 'loss', 'label' => 'Loss', 'align' => 'end']],
                'rows' => $rows, 'empty' => 'No gateways reported.'];
    }

    function dash_gateway_bars(DashCtx $ctx, array $cfg, array $filters, string $col, string $unit): array
    {
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('g.firewall_id', $filters);
        $q = db()->prepare("SELECT g.firewall_id, g.name, g.{$col} AS v FROM firewall_gateways g WHERE g.{$col} IS NOT NULL AND {$w} ORDER BY g.{$col} DESC LIMIT " . (int)($cfg['rows'] ?? 10));
        $q->execute($p);
        $rows = $q->fetchAll(PDO::FETCH_ASSOC);
        $max = $col === 'loss_percent' ? 100 : max(1, (float)($rows[0]['v'] ?? 1));
        return ['rows' => array_map(fn($g) => ['label' => ($fleet[(int)$g['firewall_id']]['hostname'] ?? '?') . ' · ' . $g['name'], 'value' => (float)$g['v'], 'max' => $max,
                                               'display' => round((float)$g['v'], 1) . $unit, 'tone' => $col === 'loss_percent' ? ((float)$g['v'] >= 5 ? 'danger' : ((float)$g['v'] > 0 ? 'warning' : 'success'))
                                               : ((float)$g['v'] >= 150 ? 'danger' : ((float)$g['v'] >= 60 ? 'warning' : 'success')),
                                               'href' => dash_href('/firewall_health.php', ['firewall' => (int)$g['firewall_id']])], $rows),
                'empty' => 'No gateway measurements reported.'];
    }

    function dashboard_provider_wan_latency(DashCtx $ctx, array $cfg, array $params, array $filters): array { return dash_gateway_bars($ctx, $cfg, $filters, 'latency_ms', ' ms'); }
    function dashboard_provider_packet_loss(DashCtx $ctx, array $cfg, array $params, array $filters): array { return dash_gateway_bars($ctx, $cfg, $filters, 'loss_percent', '%'); }

    function dashboard_provider_bandwidth(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('t.firewall_id', $filters);
        // The last two samples per firewall within the hour: throughput = byte delta / time delta.
        $q = db()->prepare("SELECT firewall_id, recorded_at, bytes_in, bytes_out FROM (
                                SELECT t.firewall_id, t.recorded_at, t.bytes_in, t.bytes_out, ROW_NUMBER() OVER (PARTITION BY t.firewall_id ORDER BY t.recorded_at DESC) AS rn
                                  FROM firewall_traffic_stats t WHERE t.recorded_at > DATE_SUB(NOW(), INTERVAL 1 HOUR) AND {$w}) x WHERE rn <= 2 ORDER BY firewall_id, recorded_at DESC");
        $q->execute($p);
        $by = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $by[(int)$r['firewall_id']][] = $r; }
        $rows = [];
        foreach ($by as $fid => $s) {
            if (count($s) < 2) { continue; }
            $dt = strtotime($s[0]['recorded_at']) - strtotime($s[1]['recorded_at']);
            $db = ((float)$s[0]['bytes_in'] - (float)$s[1]['bytes_in']) + ((float)$s[0]['bytes_out'] - (float)$s[1]['bytes_out']);
            if ($dt <= 0 || $db < 0) { continue; }   // counter reset
            $rows[] = ['fid' => $fid, 'bps' => $db * 8 / $dt];
        }
        usort($rows, fn($a, $b) => $b['bps'] <=> $a['bps']);
        $rows = array_slice($rows, 0, (int)($cfg['rows'] ?? 10));
        $max = max(1, $rows[0]['bps'] ?? 1);
        $fmt = fn($b) => $b >= 1e9 ? round($b / 1e9, 2) . ' Gbit/s' : ($b >= 1e6 ? round($b / 1e6, 1) . ' Mbit/s' : round($b / 1e3) . ' kbit/s');
        return ['rows' => array_map(fn($r) => ['label' => $fleet[$r['fid']]['hostname'] ?? '?', 'value' => $r['bps'], 'max' => $max, 'display' => $fmt($r['bps']), 'tone' => 'info',
                                               'href' => dash_href('/firewall_details.php', ['id' => $r['fid']])], $rows),
                'empty' => 'No traffic samples in the last hour.'];
    }

    function dashboard_provider_interfaces(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('i.firewall_id', $filters);
        $q = db()->prepare("SELECT i.* FROM firewall_wan_interfaces i WHERE {$w} ORDER BY LOWER(i.status) <> 'up' DESC, (i.rx_errors + i.tx_errors) DESC LIMIT " . (int)($cfg['rows'] ?? 10));
        $q->execute($p);
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'if', 'label' => 'Interface'], ['key' => 'status', 'label' => 'State'], ['key' => 'err', 'label' => 'Errors', 'align' => 'end']],
                'rows' => array_map(fn($i) => ['cells' => ['fw' => dash_fw_cell($fleet[(int)$i['firewall_id']]), 'if' => dash_cell($i['interface_name']),
                    'status' => dash_cell(ucfirst((string)$i['status'] ?: 'unknown'), strtolower((string)$i['status']) === 'up' ? 'success' : 'danger'),
                    'err' => dash_cell(number_format((int)$i['rx_errors'] + (int)$i['tx_errors']), ((int)$i['rx_errors'] + (int)$i['tx_errors']) ? 'warning' : null)]], $q->fetchAll(PDO::FETCH_ASSOC)),
                'empty' => 'No WAN interfaces reported.'];
    }

    function dash_event_days(DashCtx $ctx, array $cfg, array $filters, string $table, string $downSql): array
    {
        $days = in_array((int)($cfg['days'] ?? 14), [7, 14, 30], true) ? (int)($cfg['days'] ?? 14) : 14;
        [$w, $p] = $ctx->inIds('x.firewall_id', $filters);
        $q = db()->prepare("SELECT DATE(x.occurred_at) AS d, COUNT(*) AS n FROM {$table} x WHERE x.occurred_at > DATE_SUB(CURDATE(), INTERVAL ? DAY) AND {$downSql} AND {$w} GROUP BY DATE(x.occurred_at)");
        $q->execute(array_merge([$days - 1], $p));
        $by = array_column($q->fetchAll(PDO::FETCH_ASSOC), 'n', 'd');
        $out = [];
        for ($i = $days - 1; $i >= 0; $i--) {
            $d = date('Y-m-d', strtotime("-{$i} days"));
            $out[] = ['date' => $d, 'value' => (int)($by[$d] ?? 0)];
        }
        return ['days' => $out, 'label' => 'per day', 'total' => array_sum(array_column($out, 'value'))];
    }

    function dashboard_provider_net_history(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        return dash_event_days($ctx, $cfg, $filters, 'firewall_gateway_events', "LOWER(x.to_status) IN ('down','force_down')") + ['unit' => 'gateway outages'];
    }

    function dashboard_provider_vpn_history(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        return dash_event_days($ctx, $cfg, $filters, 'firewall_vpn_events', "LOWER(x.to_status) NOT IN ('up','connected','idle')") + ['unit' => 'tunnel disconnects'];
    }

    function dash_tunnels(DashCtx $ctx, array $filters): array
    {
        return $ctx->memo('tunnels:' . json_encode($filters), function () use ($ctx, $filters) {
            [$w, $p] = $ctx->inIds('t.firewall_id', $filters);
            $q = db()->prepare("SELECT t.* FROM firewall_vpn_tunnels t WHERE t.enabled = 1 AND {$w} ORDER BY t.firewall_id, t.vpn_type, t.name");
            $q->execute($p);
            $rows = $q->fetchAll(PDO::FETCH_ASSOC);
            require_once __DIR__ . '/../vpn/alerts.php';
            vpn_alert_roles_prefetch(array_unique(array_column($rows, 'firewall_id')));
            foreach ($rows as &$t) {
                $st = vpn_alert_state((int)$t['firewall_id'], $t['vpn_type'] . '/' . $t['name']);
                $t['role'] = $st['role'];
                $t['monitored'] = $st['enabled'];
                $t['up'] = in_array(strtolower((string)$t['status']), ['up', 'connected', 'idle'], true);
            }
            unset($t);
            return $rows;
        });
    }

    function dash_vpn_type(string $t): string
    {
        return ['wireguard' => 'WireGuard', 'openvpn' => 'OpenVPN', 'ipsec' => 'IPsec'][$t] ?? $t;
    }

    function dashboard_provider_vpn_summary(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $by = [];
        foreach (dash_tunnels($ctx, $filters) as $t) {
            $k = dash_vpn_type($t['vpn_type']);
            $by[$k] = ($by[$k] ?? ['up' => 0, 'down' => 0]);
            $by[$k][$t['up'] ? 'up' : 'down']++;
        }
        ksort($by);
        $rows = [];
        foreach ($by as $k => $c) {
            $rows[] = ['label' => $k, 'value' => "{$c['up']} up" . ($c['down'] ? ", {$c['down']} not up" : ''), 'tone' => $c['down'] ? 'warning' : 'success', 'href' => '/vpn_topology.php'];
        }
        return ['rows' => $rows, 'empty' => 'No VPN tunnels reported.'];
    }

    function dash_tunnel_table(DashCtx $ctx, array $filters, array $tunnels, int $limit, string $empty): array
    {
        $fleet = $ctx->fleet($filters);
        $roles = ['site_to_site' => 'Site to site', 'remote_access' => 'Client', 'unknown' => 'Unknown'];
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'tunnel', 'label' => 'Tunnel'], ['key' => 'role', 'label' => 'Kind'],
                              ['key' => 'status', 'label' => 'State'], ['key' => 'mon', 'label' => 'Alerts']],
                'rows' => array_map(fn($t) => ['cells' => ['fw' => dash_fw_cell($fleet[(int)$t['firewall_id']]), 'tunnel' => dash_cell(dash_vpn_type($t['vpn_type']) . ' ' . $t['name']),
                    'role' => dash_cell($roles[$t['role']] ?? 'Unknown'), 'status' => dash_cell($t['up'] ? 'Up' : ucfirst((string)$t['status'] ?: 'down'), $t['up'] ? 'success' : ($t['monitored'] ? 'danger' : 'neutral')),
                    'mon' => dash_cell($t['monitored'] ? 'On' : 'Off', $t['monitored'] ? null : 'neutral')]], array_slice($tunnels, 0, $limit)),
                'empty' => $empty, 'total' => count($tunnels)];
    }

    function dashboard_provider_vpn_down(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $t = array_values(array_filter(dash_tunnels($ctx, $filters), fn($t) => !$t['up'] && (empty($cfg['monitored_only']) || $t['monitored'])));
        usort($t, fn($a, $b) => [$b['monitored'], $a['firewall_id']] <=> [$a['monitored'], $b['firewall_id']]);
        return dash_tunnel_table($ctx, $filters, $t, (int)($cfg['rows'] ?? 10), 'Every tunnel is up.');
    }

    function dashboard_provider_vpn_s2s(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $t = array_values(array_filter(dash_tunnels($ctx, $filters), fn($t) => $t['role'] === 'site_to_site'));
        usort($t, fn($a, $b) => [$a['up'], $a['firewall_id']] <=> [$b['up'], $b['firewall_id']]);
        return dash_tunnel_table($ctx, $filters, $t, (int)($cfg['rows'] ?? 10), 'No site-to-site tunnels.');
    }

    function dashboard_provider_vpn_clients(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $by = [];
        foreach (dash_tunnels($ctx, $filters) as $t) {
            if ($t['role'] === 'remote_access' && $t['up'] && strtolower((string)$t['status']) !== 'idle') { $by[(int)$t['firewall_id']] = ($by[(int)$t['firewall_id']] ?? 0) + 1; }
        }
        arsort($by);
        $max = max(1, $by ? max($by) : 1);
        return ['rows' => array_map(fn($fid, $n) => ['label' => $fleet[$fid]['hostname'] ?? '?', 'value' => $n, 'max' => $max, 'display' => "{$n} connected", 'tone' => 'info',
                                                     'href' => dash_href('/firewall_details.php', ['id' => $fid, 'tab' => 'vpn'])], array_keys(array_slice($by, 0, (int)($cfg['rows'] ?? 10), true)), array_slice($by, 0, (int)($cfg['rows'] ?? 10), true)),
                'empty' => 'No remote access clients connected.'];
    }

    function dash_latest_exposure(DashCtx $ctx, array $filters): array
    {
        return $ctx->memo('exposure:' . json_encode($filters), function () use ($ctx, $filters) {
            [$w, $p] = $ctx->inIds('a.firewall_id', $filters);
            $q = db()->prepare("SELECT a.firewall_id, a.score, a.band, a.findings FROM exposure_assessments a WHERE a.id IN (SELECT MAX(id) FROM exposure_assessments GROUP BY firewall_id) AND {$w}");
            $q->execute($p);
            return $q->fetchAll(PDO::FETCH_ASSOC);
        });
    }

    function dashboard_provider_sec_findings(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $all = [];
        foreach (dash_latest_exposure($ctx, $filters) as $a) {
            foreach ((array)(json_decode((string)$a['findings'], true)['findings'] ?? []) as $f) {
                $all[] = ['points' => (int)($f['points'] ?? 0), 'title' => (string)($f['title'] ?? ''), 'fid' => (int)$a['firewall_id']];
            }
        }
        usort($all, fn($a, $b) => $b['points'] <=> $a['points']);
        return ['rows' => array_map(fn($f) => ['tone' => $f['points'] >= 20 ? 'danger' : ($f['points'] >= 10 ? 'warning' : 'info'), 'label' => $f['points'] . ' pts', 'text' => $f['title'],
                                               'meta' => $fleet[$f['fid']]['hostname'] ?? '', 'href' => dash_href('/security_exposure.php', ['firewall' => $f['fid']])],
                                     array_slice($all, 0, (int)($cfg['rows'] ?? 10))), 'empty' => 'No exposure findings.'];
    }

    function dashboard_provider_sec_scores(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $bands = ['critical' => 0, 'high' => 0, 'elevated' => 0, 'guarded' => 0, 'low' => 0];
        $ex = dash_latest_exposure($ctx, $filters);
        foreach ($ex as $a) { $b = strtolower((string)$a['band']); if (isset($bands[$b])) { $bands[$b]++; } }
        $n = count($ctx->fleet($filters));
        $tones = ['critical' => 'danger', 'high' => 'danger', 'elevated' => 'warning', 'guarded' => 'info', 'low' => 'success'];
        $rows = array_map(fn($b, $c) => ['label' => ucfirst($b), 'value' => $c, 'max' => max(1, $n), 'display' => (string)$c, 'tone' => $tones[$b], 'href' => '/security_center.php'], array_keys($bands), $bands);
        $rows[] = ['label' => 'Not assessed', 'value' => $n - count($ex), 'max' => max(1, $n), 'display' => (string)($n - count($ex)), 'tone' => 'neutral', 'href' => '/security_exposure.php'];
        return ['rows' => $rows, 'empty' => 'No firewalls.'];
    }

    function dash_coverage(DashCtx $ctx, array $filters, string $type, string $label, string $href): array
    {
        $ids = $ctx->ids($filters);
        $n = count(array_intersect_key(dashboard_protected_ids($type), array_flip($ids)));
        return ['value' => $n, 'total' => count($ids), 'display' => $n . ' / ' . count($ids), 'label' => $label, 'meta' => count($ids) ? round(100 * $n / count($ids)) . '% of firewalls' : 'No firewalls',
                'tone' => $n === count($ids) && $n ? 'success' : ($n ? 'warning' : 'neutral'), 'href' => $href];
    }

    function dashboard_provider_sec_reputation(DashCtx $ctx, array $cfg, array $params, array $filters): array { return dash_coverage($ctx, $filters, 'ip_reputation', 'Blocking with IP reputation', '/security_reputation.php'); }
    function dashboard_provider_sec_geo(DashCtx $ctx, array $cfg, array $params, array $filters): array { return dash_coverage($ctx, $filters, 'geo_restriction', 'Enforcing Geo-IP restrictions', '/security_geo.php'); }

    function dashboard_provider_sec_feeds(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $feeds = dashboard_feed_rows() ?? [];
        return ['columns' => [['key' => 'name', 'label' => 'Feed'], ['key' => 'state', 'label' => 'State'], ['key' => 'last', 'label' => 'Updated'], ['key' => 'n', 'label' => 'Entries', 'align' => 'end']],
                'rows' => array_map(fn($f) => ['cells' => ['name' => dash_cell($f['name'], null, '/security_reputation.php'), 'state' => dash_cell($f['label'], $f['bad'] ? 'warning' : 'success'),
                    'last' => dash_cell($f['last'] ? strip_tags(timeAgo($f['last'])) : 'Never'), 'n' => dash_cell($f['entries'] !== null ? number_format($f['entries']) : '-')]], $feeds),
                'empty' => 'No threat feeds enabled.'];
    }

    function dashboard_provider_sec_blocked_countries(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        return dash_blocked_top($ctx, $cfg, $filters, 'countries');
    }

    function dashboard_provider_sec_blocked_services(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        return dash_blocked_top($ctx, $cfg, $filters, 'ports');
    }

    /** Top blocked countries or ports over the last 7 days (agent 1.9.0 telemetry). */
    function dash_blocked_top(DashCtx $ctx, array $cfg, array $filters, string $what): array
    {
        require_once __DIR__ . '/../security/telemetry.php';
        $d = security_block_dashboard($ctx->ids($filters), 7, $what, (int)($cfg['rows'] ?? 8));
        if (!$d['reporting']) {
            return ['rows' => [], 'empty' => 'Not measured: no firewall in view runs agent 1.9.0 or later yet.'];
        }
        $max = $d['top'] ? max(array_column($d['top'], 'hits')) : 0;
        $rows = array_map(function ($r) use ($what, $max) {
            $label = $r['key'];
            if ($what === 'ports') { $svc = security_block_service((int)explode('/', $r['key'])[1]); $label .= $svc !== '' ? " ({$svc})" : ''; }
            return ['label' => $label, 'value' => $r['hits'], 'max' => $max, 'display' => number_format($r['hits']), 'tone' => 'danger'];
        }, $d['top']);
        return ['rows' => $rows, 'empty' => $what === 'countries' ? 'No countries yet (needs the DB-IP dataset under Geographic restrictions, and logged blocks).' : 'No blocked ports logged in the last 7 days.',
                'note' => 'Last 7 days, logged blocks on OPNManager-managed rules.'];
    }

    function dashboard_provider_sec_blocks(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        // Same scoped read as the emergency blocking page: a block shows only through a target on a firewall in view
        // (which is already limited to the user's customer scope), and nothing about its other targets is used.
        require_once __DIR__ . '/../security/emergency.php';
        $rows = [];
        foreach (emergency_block_list(false, max(1, (int)($cfg['rows'] ?? 10)), $ctx->ids($filters)) as $b) {
            $active = $b['status'] === 'active' && (!$b['expires_at'] || strtotime($b['expires_at']) > time());
            $state = $active ? 'Active' : ($b['status'] === 'active' ? 'Expired' : ucfirst((string)$b['status']));
            $tone = $active ? 'danger' : ($b['status'] === 'removing' ? 'warning' : 'neutral');
            $rows[] = ['cells' => ['value' => dash_cell($b['value'], null, '/security_emergency.php'), 'state' => dash_cell($state, $tone),
                       'when' => dash_cell(strip_tags(timeAgo($b['created_at']))), 'by' => dash_cell((string)$b['created_by'])]];
        }
        return ['columns' => [['key' => 'value', 'label' => 'Address'], ['key' => 'state', 'label' => 'State'], ['key' => 'when', 'label' => 'Blocked'], ['key' => 'by', 'label' => 'By']],
                'rows' => $rows, 'empty' => 'No emergency blocks.'];
    }

    function dashboard_provider_cert_timeline(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $certs = array_slice(dashboard_cert_rows($ctx, $filters, (int)($cfg['days'] ?? 90)), 0, (int)($cfg['rows'] ?? 10));
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'cert', 'label' => 'Certificate'], ['key' => 'days', 'label' => 'Expires', 'align' => 'end']],
                'rows' => array_map(fn($c) => ['cells' => ['fw' => dash_cell($c['hostname'], null, dash_href('/firewall_health.php', ['firewall' => $c['firewall_id']])), 'cert' => dash_cell($c['name']),
                    'days' => dash_cell($c['days'] < 0 ? 'expired ' . abs($c['days']) . 'd ago' : 'in ' . $c['days'] . 'd', $c['days'] < 0 ? 'danger' : ($c['days'] <= 14 ? 'warning' : null))]], $certs),
                'empty' => 'No certificates in use expire in this period.'];
    }

    function dashboard_provider_internet_facing(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $rows = [];
        foreach (dash_latest_exposure($ctx, $filters) as $a) {
            foreach ((array)(json_decode((string)$a['findings'], true)['findings'] ?? []) as $f) {
                if (!preg_match('/forward|published|reachable|exposed|open/i', (string)($f['title'] ?? ''))) { continue; }
                $rows[] = ['cells' => ['fw' => dash_cell($fleet[(int)$a['firewall_id']]['hostname'] ?? '?', null, dash_href('/security_exposure.php', ['firewall' => (int)$a['firewall_id']])),
                           'finding' => dash_cell((string)$f['title']), 'pts' => dash_cell((int)($f['points'] ?? 0) . ' pts', (int)($f['points'] ?? 0) >= 20 ? 'danger' : 'warning')], 'p' => (int)($f['points'] ?? 0)];
            }
        }
        usort($rows, fn($a, $b) => $b['p'] <=> $a['p']);
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'finding', 'label' => 'Finding'], ['key' => 'pts', 'label' => 'Weight', 'align' => 'end']],
                'rows' => array_slice($rows, 0, (int)($cfg['rows'] ?? 10)), 'empty' => 'Nothing published to the internet was found.'];
    }

    /** Whether the remote tunnel (Launch) is allowed: always on OPNsense; on pfSense by the capability gate (cached). */
    function dash_tunnel_allowed(array $r): bool
    {
        if (($r['platform_family'] ?? '') !== 'pfsense') {
            return true;
        }
        $firewallId = (int)$r['id'];
        static $memo = [];
        if (!isset($memo[$firewallId])) {
            require_once __DIR__ . '/../platform/platform.php';
            $fw = platform_firewall($firewallId);
            $memo[$firewallId] = $fw !== null && platform_capability_allows($fw, 'remote.tunnel')['allowed'];
        }
        return $memo[$firewallId];
    }

    function dashboard_provider_update_compliance(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $f = $ctx->fleet($filters);
        $n = max(1, count($f));
        $waiting = count(array_filter($f, fn($r) => (int)$r['updates_available'] === 1));
        $silent = count(array_filter($f, fn($r) => $r['live'] !== 'online' && (int)$r['updates_available'] !== 1));
        // Never checked successfully (3.138.2: a pfSense without internet access was counted as up to date).
        $unchecked = count(array_filter($f, fn($r) => $r['live'] === 'online' && (int)$r['updates_available'] !== 1 && empty($r['last_update_check'])));
        $ok = count($f) - $waiting - $silent - $unchecked;
        return ['rows' => [['label' => 'Up to date', 'value' => $ok, 'max' => $n, 'display' => (string)$ok, 'tone' => 'success', 'href' => '/fleet_updates.php'],
                           ['label' => 'Update waiting', 'value' => $waiting, 'max' => $n, 'display' => (string)$waiting, 'tone' => 'warning', 'href' => '/fleet_updates.php'],
                           ['label' => 'Not checked yet', 'value' => $unchecked, 'max' => $n, 'display' => (string)$unchecked, 'tone' => 'neutral', 'href' => '/fleet_updates.php'],
                           ['label' => 'Not reporting now', 'value' => $silent, 'max' => $n, 'display' => (string)$silent, 'tone' => 'neutral', 'href' => '/firewalls.php']], 'empty' => 'No firewalls.'];
    }

    function dash_fleet_table(array $rows, array $columns, int $limit, string $empty): array
    {
        return ['columns' => $columns, 'rows' => array_slice($rows, 0, $limit), 'empty' => $empty, 'total' => count($rows)];
    }

    function dashboard_provider_updates(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = array_map(fn($r) => ['cells' => ['fw' => dash_fw_cell($r), 'cur' => dash_cell($r['current_version'] ?: ($r['platform_os_version'] ?: '-')),
                                                 'new' => dash_cell($r['available_version'] ?: 'newer', 'warning'), 'reboot' => dash_cell((int)$r['reboot_required'] ? 'Yes' : '', (int)$r['reboot_required'] ? 'warning' : null)]],
                         array_values(array_filter($ctx->fleet($filters), fn($r) => (int)$r['updates_available'] === 1)));
        return dash_fleet_table($rows, [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'cur', 'label' => 'Running'], ['key' => 'new', 'label' => 'Available'], ['key' => 'reboot', 'label' => 'Reboot']],
                                (int)($cfg['rows'] ?? 10), 'Every firewall is up to date.');
    }

    // --- 3.111.0 (agent 1.9.3 telemetry, roadmap ui.dashboard_telemetry) ----------------------------------------------

    function dashboard_provider_dns_health(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $ids = array_map(fn($r) => (int)$r['id'], $fleet);
        $dns = [];
        if ($ids) {
            $q = db()->query('SELECT firewall_id, ok, response_ms, failing_since, checked_at FROM firewall_dns_health WHERE firewall_id IN (' . implode(',', $ids) . ')');
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $d) { $dns[(int)$d['firewall_id']] = $d; }
        }
        $rows = [];
        foreach ($fleet as $r) {
            $d = $dns[(int)$r['id']] ?? null;
            if (!$d) {
                $rows[] = ['sort' => 2, 'cells' => ['fw' => dash_fw_cell($r), 'state' => dash_cell('Not reported', null), 'ms' => dash_cell('-'), 'at' => dash_cell('Agent 1.9.3 or later')]];
                continue;
            }
            $stale = strtotime($d['checked_at']) < time() - 1800;
            $rows[] = ['sort' => (int)$d['ok'] ? 1 : 0, 'cells' => [
                'fw' => dash_fw_cell($r),
                'state' => (int)$d['ok'] ? dash_cell($stale ? 'Answering (stale)' : 'Answering', $stale ? 'warning' : 'success')
                                        : dash_cell('Failing' . ($d['failing_since'] ? ' since ' . substr((string)$d['failing_since'], 0, 16) : ''), 'danger'),
                'ms' => dash_cell($d['response_ms'] !== null ? $d['response_ms'] . ' ms' : '-', $d['response_ms'] !== null && (int)$d['response_ms'] > 500 ? 'warning' : null),
                'at' => dash_cell(substr((string)$d['checked_at'], 0, 16)),
            ]];
        }
        usort($rows, fn($a, $b) => $a['sort'] <=> $b['sort']);
        return dash_fleet_table(array_map(fn($r) => ['cells' => $r['cells']], $rows),
            [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'state', 'label' => 'Resolver'], ['key' => 'ms', 'label' => 'Response'], ['key' => 'at', 'label' => 'Checked']],
            (int)($cfg['rows'] ?? 10), 'No firewalls.');
    }

    function dashboard_provider_package_updates(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $ids = array_map(fn($r) => (int)$r['id'], $fleet);
        $pk = []; $checked = [];
        if ($ids) {
            foreach (db()->query('SELECT firewall_id, name, current_version, new_version FROM firewall_package_updates WHERE firewall_id IN (' . implode(',', $ids) . ') ORDER BY name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
                $pk[(int)$p['firewall_id']][] = $p;
            }
            foreach (db()->query('SELECT id, packages_checked_at FROM firewalls WHERE id IN (' . implode(',', $ids) . ')')->fetchAll(PDO::FETCH_KEY_PAIR) as $id => $at) {
                $checked[(int)$id] = $at;
            }
        }
        $rows = [];
        foreach ($fleet as $r) {
            $list = $pk[(int)$r['id']] ?? [];
            if (!$list) { continue; }
            $names = implode(', ', array_map(fn($p) => $p['name'] . ' ' . $p['new_version'], array_slice($list, 0, 4))) . (count($list) > 4 ? ' +' . (count($list) - 4) . ' more' : '');
            $rows[] = ['cells' => ['fw' => dash_fw_cell($r), 'n' => dash_cell((string)count($list), 'warning'), 'pk' => dash_cell($names),
                                   'at' => dash_cell(substr((string)($checked[(int)$r['id']] ?? ''), 0, 16))]];
        }
        $reported = count(array_filter($checked));
        $empty = $reported === 0 ? 'No firewall reports package updates yet (agent 1.9.3 or later).'
               : 'No package updates on the ' . $reported . ' firewall' . ($reported === 1 ? '' : 's') . ' that report them.';
        return dash_fleet_table($rows, [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'n', 'label' => 'Updates'], ['key' => 'pk', 'label' => 'Packages'], ['key' => 'at', 'label' => 'Checked']],
                                (int)($cfg['rows'] ?? 10), $empty);
    }

    function dashboard_provider_sec_vulnerable_packages(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        // secmon.firewall_cve: from the agent's pkg audit (1.9.4+). Vulnerable first, then firewalls that do not report,
        // then the ones whose audit found nothing.
        require_once __DIR__ . '/../firewall_vulns.php';
        $fleet = $ctx->fleet($filters);
        $sum = vulns_summary(array_map(fn($r) => (int)$r['id'], $fleet));
        $rows = [];
        foreach ($fleet as $r) {
            $v = $sum[(int)$r['id']];
            $href = dash_href('/firewall_details.php', ['id' => $r['id']]) . '#vulnerable-packages';
            if (!$v['reported']) {
                $rows[] = ['sort' => [2, 0, 0, $r['hostname']], 'cells' => ['fw' => dash_fw_cell($r), 'state' => dash_cell(vulns_not_reported_text($r)),
                           'pk' => dash_cell('-'), 'at' => dash_cell('-')]];
                continue;
            }
            $at = substr((string)$v['checked_at'], 0, 16) . ($v['stale'] ? ' (stale)' : '');
            if ($v['packages'] === 0) {
                $rows[] = ['sort' => [3, 0, 0, $r['hostname']], 'cells' => ['fw' => dash_fw_cell($r), 'state' => dash_cell('None known', 'success'),
                           'pk' => dash_cell('-'), 'at' => dash_cell($at, $v['stale'] ? 'warning' : null)]];
                continue;
            }
            $names = implode(', ', array_slice($v['names'], 0, 4)) . ($v['packages'] > 4 ? ' +' . ($v['packages'] - 4) . ' more' : '');
            $rows[] = ['sort' => [1, -$v['kev'], -$v['packages'], $r['hostname']], 'cells' => [
                'fw' => dash_fw_cell($r),
                'state' => dash_cell($v['packages'] . ' vulnerable' . ($v['cves'] ? ' · ' . $v['cves'] . ' CVE' . ($v['cves'] === 1 ? '' : 's') : '')   // 3.144.0: fixable or not
                                     . ($v['kev'] ? ' · ' . $v['kev'] . ' known exploited' : '') . vulns_fix_suffix($v), ($v['fixable'] || $v['kev']) ? 'danger' : 'warning', $href),
                'pk' => dash_cell($names), 'at' => dash_cell($at, $v['stale'] ? 'warning' : null)]];
        }
        usort($rows, fn($a, $b) => $a['sort'] <=> $b['sort']);
        return dash_fleet_table(array_map(fn($r) => ['cells' => $r['cells']], $rows),
            [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'state', 'label' => 'Packages'], ['key' => 'pk', 'label' => 'Affected'], ['key' => 'at', 'label' => 'Audited']],
            (int)($cfg['rows'] ?? 10), 'No firewalls.');
    }

    function dashboard_provider_reboots(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = array_map(fn($r) => ['cells' => ['fw' => dash_fw_cell($r), 'cust' => dash_cell($r['customer_name'] ?: '-'), 'up' => dash_cell($r['uptime'] ?: '-')]],
                         array_values(array_filter($ctx->fleet($filters), fn($r) => (int)$r['reboot_required'] === 1)));
        return dash_fleet_table($rows, [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'cust', 'label' => 'Customer'], ['key' => 'up', 'label' => 'Uptime']], (int)($cfg['rows'] ?? 10), 'No reboots pending.');
    }

    function dashboard_provider_backup_compliance(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $b = ['Within 24 hours' => 0, 'Within 7 days' => 0, 'Older' => 0, 'Never' => 0];
        foreach ($ctx->fleet($filters) as $r) {
            $age = $r['last_backup_at'] ? time() - strtotime($r['last_backup_at']) : null;
            $b[$age === null ? 'Never' : ($age <= 86400 ? 'Within 24 hours' : ($age <= 7 * 86400 ? 'Within 7 days' : 'Older'))]++;
        }
        $n = max(1, array_sum($b));
        $tones = ['Within 24 hours' => 'success', 'Within 7 days' => 'warning', 'Older' => 'danger', 'Never' => 'danger'];
        return ['rows' => array_map(fn($k, $v) => ['label' => $k, 'value' => $v, 'max' => $n, 'display' => (string)$v, 'tone' => $tones[$k], 'href' => '/firewalls.php'], array_keys($b), $b), 'empty' => 'No firewalls.'];
    }

    function dashboard_provider_backup_failures(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = array_map(fn($r) => ['cells' => ['fw' => dash_fw_cell($r), 'err' => dash_cell(mb_substr((string)($r['last_backup_error'] ?: 'Failed'), 0, 140), 'danger'),
                                                 'last' => dash_cell($r['last_backup_at'] ? strip_tags(timeAgo($r['last_backup_at'])) : 'Never')]],
                         array_values(array_filter($ctx->fleet($filters), fn($r) => $r['last_backup_status'] === 'failed')));
        return dash_fleet_table($rows, [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'err', 'label' => 'Error'], ['key' => 'last', 'label' => 'Last good']], (int)($cfg['rows'] ?? 10), 'No failed backups.');
    }

    function dashboard_provider_drift(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('d.firewall_id', $filters);
        $q = db()->prepare("SELECT d.* FROM config_drift d WHERE d.status = 'drifted' AND d.acknowledged_at IS NULL AND {$w} ORDER BY d.first_detected_at DESC LIMIT " . (int)($cfg['rows'] ?? 10));
        $q->execute($p);
        return ['columns' => [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'n', 'label' => 'Changes', 'align' => 'end'], ['key' => 'since', 'label' => 'Since']],
                'rows' => array_map(fn($d) => ['cells' => ['fw' => dash_cell($fleet[(int)$d['firewall_id']]['hostname'] ?? '?', null, '/config_drift.php'), 'n' => dash_cell((string)(int)$d['change_count']),
                    'since' => dash_cell(strip_tags(timeAgo($d['first_detected_at'])))]], $q->fetchAll(PDO::FETCH_ASSOC)), 'empty' => 'No unacknowledged drift.'];
    }

    function dashboard_provider_maintenance(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fleet = $ctx->fleet($filters);
        $q = db()->query("SELECT * FROM maintenance_windows WHERE ends_at > NOW() AND status IN ('scheduled','active') ORDER BY starts_at LIMIT 100");
        $rows = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $m) {
            $target = match ($m['scope']) {
                'firewall' => isset($fleet[(int)$m['scope_id']]) ? $fleet[(int)$m['scope_id']]['hostname'] : null,
                'customer' => array_values(array_filter($fleet, fn($r) => (int)$r['customer_id'] === (int)$m['scope_id']))[0]['customer_name'] ?? null,
                'site' => array_values(array_filter($fleet, fn($r) => (int)$r['site_id'] === (int)$m['scope_id']))[0]['site_name'] ?? null,
                default => scope_customer_ids() === null ? 'All firewalls' : null,
            };
            if ($target === null) { continue; }
            $now = strtotime($m['starts_at']) <= time();
            $rows[] = ['cells' => ['what' => dash_cell($target, null, '/maintenance.php'), 'when' => dash_cell(date('M j H:i', strtotime($m['starts_at'])) . ' – ' . date('H:i', strtotime($m['ends_at'])), $now ? 'info' : null),
                       'why' => dash_cell((string)$m['reason'])]];
        }
        return dash_fleet_table($rows, [['key' => 'what', 'label' => 'Scope'], ['key' => 'when', 'label' => 'When'], ['key' => 'why', 'label' => 'Reason']], (int)($cfg['rows'] ?? 10), 'No maintenance scheduled.');
    }

    function dashboard_provider_deployments(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        [$w, $p] = $ctx->inIds('t.firewall_id', $filters);
        $q = db()->prepare("SELECT d.id, d.status, d.created_at, d.finished_at, tp.name, COUNT(t.id) AS n FROM policy_deployments d JOIN policy_deployment_targets t ON t.deployment_id = d.id
                              LEFT JOIN policy_templates tp ON tp.id = d.template_id WHERE {$w} GROUP BY d.id ORDER BY d.id DESC LIMIT " . (int)($cfg['rows'] ?? 10));
        $q->execute($p);
        $tone = ['succeeded' => 'success', 'failed' => 'danger', 'rolled_back' => 'warning'];
        return ['columns' => [['key' => 'what', 'label' => 'Change'], ['key' => 'status', 'label' => 'State'], ['key' => 'n', 'label' => 'Firewalls', 'align' => 'end'], ['key' => 'when', 'label' => 'When']],
                'rows' => array_map(fn($d) => ['cells' => ['what' => dash_cell('#' . $d['id'] . ' ' . ($d['name'] ?: ''), null, dash_href('/policy_deploy.php', ['id' => (int)$d['id']])),
                    'status' => dash_cell(ucfirst(str_replace('_', ' ', (string)$d['status'])), $tone[$d['status']] ?? 'info'), 'n' => dash_cell((string)(int)$d['n']),
                    'when' => dash_cell(strip_tags(timeAgo($d['finished_at'] ?: $d['created_at'])))]], $q->fetchAll(PDO::FETCH_ASSOC)), 'empty' => 'No deployments yet.'];
    }

    function dashboard_provider_failed_tasks(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = [];
        if (can('settings.manage')) {
            foreach (db()->query("SELECT task_name, last_run, last_message FROM scheduled_tasks WHERE enabled = 1 AND last_status IN ('failed','error') ORDER BY last_run DESC LIMIT 20")->fetchAll(PDO::FETCH_ASSOC) as $t) {
                $rows[] = ['cells' => ['what' => dash_cell('Job ' . $t['task_name']), 'where' => dash_cell('Server'), 'err' => dash_cell(mb_substr((string)$t['last_message'], 0, 120), 'danger'),
                           'when' => dash_cell($t['last_run'] ? strip_tags(timeAgo($t['last_run'])) : '-')], 't' => (string)$t['last_run']];
            }
        }
        $fleet = $ctx->fleet($filters);
        [$w, $p] = $ctx->inIds('c.firewall_id', $filters);
        $q = db()->prepare("SELECT c.firewall_id, c.description, c.command_type, c.result, c.completed_at, c.created_at FROM firewall_commands c
                             WHERE c.status IN ('failed','error','timeout') AND c.created_at > DATE_SUB(NOW(), INTERVAL 7 DAY) AND {$w} ORDER BY c.id DESC LIMIT 30");
        $q->execute($p);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $c) {
            $rows[] = ['cells' => ['what' => dash_cell($c['description'] ?: ($c['command_type'] ?: 'Command')), 'where' => dash_fw_cell($fleet[(int)$c['firewall_id']]),
                       'err' => dash_cell(mb_substr(trim((string)$c['result']) ?: 'Failed', 0, 120), 'danger'), 'when' => dash_cell(strip_tags(timeAgo($c['completed_at'] ?: $c['created_at'])))],
                       't' => (string)($c['completed_at'] ?: $c['created_at'])];
        }
        usort($rows, fn($a, $b) => strcmp($b['t'], $a['t']));
        return dash_fleet_table($rows, [['key' => 'what', 'label' => 'Task'], ['key' => 'where', 'label' => 'Where'], ['key' => 'err', 'label' => 'Result'], ['key' => 'when', 'label' => 'When']],
                                (int)($cfg['rows'] ?? 10), 'Nothing failed in the last 7 days.');
    }

    function dashboard_provider_server_health(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = [];
        $load = function_exists('sys_getloadavg') ? sys_getloadavg() : false;
        $cpus = (int)@shell_exec('nproc 2>/dev/null') ?: 1;
        $rows[] = $load ? ['label' => 'Load (1, 5, 15 min)', 'value' => implode(' · ', array_map(fn($v) => number_format($v, 2), $load)), 'tone' => $load[1] > $cpus ? 'warning' : 'success',
                           'tip' => "{$cpus} CPU(s)"] : ['label' => 'Load', 'value' => 'Unavailable', 'unavailable' => true, 'tip' => 'The server does not report load averages.'];
        $root = dirname(__DIR__, 2);
        $free = @disk_free_space($root);
        $tot = @disk_total_space($root);
        $rows[] = ($free && $tot) ? ['label' => 'Disk free', 'value' => round($free / 1073741824, 1) . ' GB of ' . round($tot / 1073741824) . ' GB', 'tone' => $free / $tot < 0.1 ? 'danger' : ($free / $tot < 0.2 ? 'warning' : 'success')]
                                  : ['label' => 'Disk free', 'value' => 'Unavailable', 'unavailable' => true, 'tip' => 'Disk space could not be read.'];
        $t0 = microtime(true);
        try { db()->query('SELECT 1')->fetchColumn(); $rows[] = ['label' => 'Database', 'value' => 'Responding (' . round((microtime(true) - $t0) * 1000, 1) . ' ms)', 'tone' => 'success']; }
        catch (Throwable $e) { $rows[] = ['label' => 'Database', 'value' => 'Not responding', 'tone' => 'danger']; }
        $rows[] = ['label' => 'PHP', 'value' => PHP_VERSION];
        $rows[] = ['label' => 'OPNManager', 'value' => defined('APP_VERSION') ? 'v' . APP_VERSION : '-'];
        return ['rows' => $rows];
    }

    function dash_count_bars(array $counts, int $n, callable $tone, string $href): array
    {
        return array_map(fn($k, $v) => ['label' => (string)$k, 'value' => $v, 'max' => max(1, $n), 'display' => (string)$v, 'tone' => $tone($k), 'href' => $href], array_keys($counts), $counts);
    }

    function dashboard_provider_agent_versions(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $f = $ctx->fleet($filters);
        $c = [];
        foreach ($f as $r) { $k = $r['agent_version'] ? 'v' . $r['agent_version'] : 'Unknown'; $c[$k] = ($c[$k] ?? 0) + 1; }
        uksort($c, fn($a, $b) => version_compare(ltrim($b, 'v'), ltrim($a, 'v')));
        return ['rows' => dash_count_bars($c, count($f), fn($k) => $k === 'v' . AGENT_VERSION ? 'success' : ($k === 'Unknown' ? 'neutral' : 'warning'), '/settings.php#agent_auto_promote'),
                'empty' => 'No firewalls.', 'note' => 'Published: v' . AGENT_VERSION];
    }

    function dashboard_provider_agent_connectivity(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $b = ['Within 5 minutes' => 0, 'Within 1 hour' => 0, 'Within 24 hours' => 0, 'Longer' => 0, 'Never' => 0];
        $f = $ctx->fleet($filters);
        foreach ($f as $r) {
            $age = $r['seen'] ? time() - strtotime($r['seen']) : null;
            $b[$age === null ? 'Never' : ($age <= 300 ? 'Within 5 minutes' : ($age <= 3600 ? 'Within 1 hour' : ($age <= 86400 ? 'Within 24 hours' : 'Longer')))]++;
        }
        $tones = ['Within 5 minutes' => 'success', 'Within 1 hour' => 'warning', 'Within 24 hours' => 'warning', 'Longer' => 'danger', 'Never' => 'neutral'];
        return ['rows' => dash_count_bars($b, count($f), fn($k) => $tones[$k], '/firewalls.php'), 'empty' => 'No firewalls.'];
    }

    function dashboard_provider_job_queue(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        [$w, $p] = $ctx->inIds('c.firewall_id', $filters);
        $q = db()->prepare("SELECT c.status, COUNT(*) AS n FROM firewall_commands c WHERE c.created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR) AND {$w} GROUP BY c.status");
        $q->execute($p);
        $c = array_column($q->fetchAll(PDO::FETCH_ASSOC), 'n', 'status');
        $waiting = (int)($c['pending'] ?? 0) + (int)($c['queued'] ?? 0);
        $sent = (int)($c['sent'] ?? 0) + (int)($c['running'] ?? 0);
        $failed = (int)($c['failed'] ?? 0) + (int)($c['error'] ?? 0) + (int)($c['timeout'] ?? 0);
        return ['rows' => [['label' => 'Waiting for check-in', 'value' => (string)$waiting, 'tone' => $waiting ? 'info' : null],
                           ['label' => 'Sent, not finished', 'value' => (string)$sent, 'tone' => $sent ? 'info' : null],
                           ['label' => 'Completed (24 h)', 'value' => (string)(int)($c['completed'] ?? 0), 'tone' => 'success'],
                           ['label' => 'Failed (24 h)', 'value' => (string)$failed, 'tone' => $failed ? 'danger' : null]]];
    }

    function dashboard_provider_storage(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = [];
        $root = dirname(__DIR__, 2);
        $free = @disk_free_space($root);
        $tot = @disk_total_space($root);
        if ($free && $tot) {
            $used = 100 * (1 - $free / $tot);
            $rows[] = ['label' => 'Management server', 'value' => $used, 'max' => 100, 'display' => round($used) . '% used', 'tone' => $used > 90 ? 'danger' : ($used > 80 ? 'warning' : 'success')];
        }
        $f = array_filter($ctx->fleet($filters), fn($r) => $r['disk'] !== null);
        usort($f, fn($a, $b) => $b['disk'] <=> $a['disk']);
        foreach (array_slice($f, 0, 6) as $r) {
            $rows[] = ['label' => $r['hostname'], 'value' => $r['disk'], 'max' => 100, 'display' => round($r['disk']) . '% used', 'tone' => $r['disk'] > 90 ? 'danger' : ($r['disk'] > 80 ? 'warning' : 'success'),
                       'href' => dash_href('/firewall_details.php', ['id' => $r['id']])];
        }
        return ['rows' => $rows, 'empty' => 'No disk usage reported.'];
    }

    function dashboard_provider_polling(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $rows = [];
        foreach (db()->query('SELECT task_name, last_run, last_status, expected_interval_minutes FROM scheduled_tasks WHERE enabled = 1')->fetchAll(PDO::FETCH_ASSOC) as $t) {
            $late = $t['expected_interval_minutes'] && (!$t['last_run'] || time() - strtotime($t['last_run']) > 2 * 60 * (int)$t['expected_interval_minutes']);
            $bad = in_array($t['last_status'], ['failed', 'error'], true);
            $rows[] = ['cells' => ['job' => dash_cell($t['task_name']), 'last' => dash_cell($t['last_run'] ? strip_tags(timeAgo($t['last_run'])) : 'Never', $late ? 'warning' : null),
                       'status' => dash_cell($bad ? 'Failed' : ($late ? 'Late' : ucfirst((string)($t['last_status'] ?: 'ok'))), $bad ? 'danger' : ($late ? 'warning' : 'success'))], 'k' => [!$bad, !$late, $t['task_name']]];
        }
        usort($rows, fn($a, $b) => $a['k'] <=> $b['k']);
        return dash_fleet_table($rows, [['key' => 'job', 'label' => 'Job'], ['key' => 'last', 'label' => 'Last run'], ['key' => 'status', 'label' => 'Result']], (int)($cfg['rows'] ?? 10), 'No scheduled jobs.');
    }

    function dashboard_provider_integrations(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $c = array_column(db()->query("SELECT status, COUNT(*) AS n FROM integration_deliveries WHERE created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR) AND is_test = 0 GROUP BY status")->fetchAll(PDO::FETCH_ASSOC), 'n', 'status');
        $dest = (int)db()->query('SELECT COUNT(*) FROM integration_destinations')->fetchColumn();
        $failed = (int)($c['dead'] ?? 0) + (int)($c['needs_reconciliation'] ?? 0);
        return ['rows' => [['label' => 'Destinations', 'value' => (string)$dest, 'href' => '/integrations.php'],
                           ['label' => 'Delivered (24 h)', 'value' => (string)(int)($c['succeeded'] ?? 0), 'tone' => 'success'],
                           ['label' => 'Waiting or retrying', 'value' => (string)((int)($c['pending'] ?? 0) + (int)($c['retry'] ?? 0) + (int)($c['leased'] ?? 0)), 'tone' => null],
                           ['label' => 'Failed (24 h)', 'value' => (string)$failed, 'tone' => $failed ? 'danger' : null, 'href' => '/integrations.php']]];
    }

    function dash_customers(DashCtx $ctx, array $filters): array
    {
        $by = [];
        foreach ($ctx->fleet($filters) as $r) {
            $k = (int)$r['customer_id'];
            $by[$k] = $by[$k] ?? ['id' => $k, 'name' => $r['customer_name'] ?: 'Unassigned', 'n' => 0, 'offline' => 0, 'incidents' => 0, 'critical' => 0, 'health' => 0];
            $by[$k]['n']++;
            $by[$k]['offline'] += $r['live'] === 'offline' ? 1 : 0;
            $by[$k]['incidents'] += $r['incidents'];
            $by[$k]['critical'] += $r['critical'];
            $by[$k]['health'] += $r['health'];
        }
        foreach ($by as &$c) { $c['health'] = (int)round($c['health'] / max(1, $c['n'])); }
        unset($c);
        return $by;
    }

    function dashboard_provider_customer_health(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $c = dash_customers($ctx, $filters);
        usort($c, fn($a, $b) => [-$a['critical'], -$a['offline'], $a['health']] <=> [-$b['critical'], -$b['offline'], $b['health']]);
        $rows = array_map(fn($c) => ['cells' => ['cust' => dash_cell($c['name'], null, $c['id'] ? dash_href('/customers.php', ['id' => $c['id']]) : null), 'n' => dash_cell((string)$c['n']),
                                                 'off' => dash_cell((string)$c['offline'], $c['offline'] ? 'danger' : null), 'inc' => dash_cell((string)$c['incidents'], $c['critical'] ? 'danger' : ($c['incidents'] ? 'warning' : null)),
                                                 'health' => dash_cell($c['health'] . '%', $c['health'] >= 80 ? 'success' : ($c['health'] >= 50 ? 'warning' : 'danger'))]], $c);
        return dash_fleet_table($rows, [['key' => 'cust', 'label' => 'Customer'], ['key' => 'n', 'label' => 'Firewalls', 'align' => 'end'], ['key' => 'off', 'label' => 'Offline', 'align' => 'end'],
                                        ['key' => 'inc', 'label' => 'Incidents', 'align' => 'end'], ['key' => 'health', 'label' => 'Health', 'align' => 'end']], (int)($cfg['rows'] ?? 10), 'No customers.');
    }

    function dashboard_provider_customers_attention(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $c = array_filter(dash_customers($ctx, $filters), fn($c) => $c['offline'] || $c['critical']);
        usort($c, fn($a, $b) => [-$a['critical'], -$a['offline']] <=> [-$b['critical'], -$b['offline']]);
        return ['rows' => array_map(fn($c) => ['tone' => $c['critical'] || $c['offline'] ? 'danger' : 'warning', 'label' => $c['critical'] ? 'Critical' : 'Offline', 'text' => $c['name'],
                                               'meta' => trim(($c['offline'] ? "{$c['offline']} offline" : '') . ($c['critical'] ? ($c['offline'] ? ', ' : '') . "{$c['critical']} critical incident(s)" : '')),
                                               'href' => $c['id'] ? dash_href('/customers.php', ['id' => $c['id']]) : '/firewalls.php'], array_slice($c, 0, (int)($cfg['rows'] ?? 10))),
                'empty' => 'No customer has an offline firewall or a critical incident.'];
    }

    function dashboard_provider_worst_firewalls(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $f = array_values($ctx->fleet($filters));
        usort($f, fn($a, $b) => $a['health'] <=> $b['health']);
        return ['rows' => array_map(fn($r) => ['label' => $r['hostname'], 'value' => $r['health'], 'max' => 100, 'display' => $r['health'] . '%',
                                               'tone' => $r['health'] >= 80 ? 'success' : ($r['health'] >= 50 ? 'warning' : 'danger'), 'href' => dash_href('/firewall_health.php', ['firewall' => $r['id']])],
                                     array_slice($f, 0, (int)($cfg['rows'] ?? 10))), 'empty' => 'No firewalls.'];
    }

    function dashboard_provider_customer_incidents(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $c = array_filter(dash_customers($ctx, $filters), fn($c) => $c['incidents'] > 0);
        usort($c, fn($a, $b) => $b['incidents'] <=> $a['incidents']);
        $max = max(1, $c ? max(array_column($c, 'incidents')) : 1);
        return ['rows' => array_map(fn($c) => ['label' => $c['name'], 'value' => $c['incidents'], 'max' => $max, 'display' => (string)$c['incidents'], 'tone' => $c['critical'] ? 'danger' : 'warning',
                                               'href' => '/incidents.php'], array_slice($c, 0, (int)($cfg['rows'] ?? 10))), 'empty' => 'No open incidents.'];
    }

    function dashboard_provider_site_availability(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $by = [];
        foreach ($ctx->fleet($filters) as $r) {
            $k = (int)$r['site_id'];
            $by[$k] = $by[$k] ?? ['name' => $r['site_name'] ?: 'No site', 'cust' => $r['customer_name'] ?: '', 'n' => 0, 'on' => 0];
            $by[$k]['n']++;
            $by[$k]['on'] += $r['live'] === 'online' ? 1 : 0;
        }
        usort($by, fn($a, $b) => [$a['on'] / max(1, $a['n']), $a['name']] <=> [$b['on'] / max(1, $b['n']), $b['name']]);
        $rows = array_map(fn($s) => ['cells' => ['site' => dash_cell($s['name'], null, '/sites.php'), 'cust' => dash_cell($s['cust'] ?: '-'),
                                                 'on' => dash_cell("{$s['on']} / {$s['n']}", $s['on'] === $s['n'] ? 'success' : ($s['on'] ? 'warning' : 'danger'))]], $by);
        return dash_fleet_table($rows, [['key' => 'site', 'label' => 'Site'], ['key' => 'cust', 'label' => 'Customer'], ['key' => 'on', 'label' => 'Online', 'align' => 'end']], (int)($cfg['rows'] ?? 10), 'No sites.');
    }

    function dashboard_provider_favorites(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $fav = array_flip(dashboard_favorites($ctx->uid));
        $words = ['online' => ['Online', 'success'], 'stale' => ['Stale', 'warning'], 'offline' => ['Offline', 'danger'], 'unknown' => ['Never seen', 'neutral']];
        $rows = array_map(fn($r) => ['cells' => ['fw' => dash_fw_cell($r), 'st' => dash_cell($words[$r['live']][0], $words[$r['live']][1]),
                                                 'h' => dash_cell($r['health'] . '%', $r['health'] >= 80 ? 'success' : ($r['health'] >= 50 ? 'warning' : 'danger')),
                                                 'inc' => dash_cell((string)$r['incidents'], $r['critical'] ? 'danger' : ($r['incidents'] ? 'warning' : null))]],
                         array_values(array_filter($ctx->fleet($filters), fn($r) => isset($fav[$r['id']]))));
        return dash_fleet_table($rows, [['key' => 'fw', 'label' => 'Firewall'], ['key' => 'st', 'label' => 'State'], ['key' => 'h', 'label' => 'Health', 'align' => 'end'], ['key' => 'inc', 'label' => 'Incidents', 'align' => 'end']],
                                (int)($cfg['rows'] ?? 10), 'No favourites yet: star firewalls in the inventory.');
    }

    function dashboard_provider_customer_overview(DashCtx $ctx, array $cfg, array $params, array $filters): array
    {
        $cid = (int)($cfg['customer_id'] ?? 0);
        if (!$cid) { return ['rows' => [], 'empty' => 'Choose a customer in this widget\'s settings.']; }
        if (!scope_can_customer($cid)) { return ['error' => 'Not available to you']; }
        $f = $ctx->fleet(['customer_id' => $cid]);
        $n = count($f);
        $off = count(array_filter($f, fn($r) => $r['live'] === 'offline'));
        $inc = array_sum(array_column($f, 'incidents'));
        $crit = array_sum(array_column($f, 'critical'));
        $avg = $n ? (int)round(array_sum(array_column($f, 'health')) / $n) : 0;
        $bf = count(array_filter($f, fn($r) => $r['last_backup_status'] === 'failed'));
        $name = $n ? (reset($f)['customer_name'] ?: 'Customer') : 'Customer';
        return ['title' => $name, 'rows' => [
            ['label' => 'Firewalls', 'value' => "{$n}" . ($off ? " ({$off} offline)" : ''), 'tone' => $off ? 'danger' : 'success', 'href' => dash_href('/customers.php', ['id' => $cid])],
            ['label' => 'Open incidents', 'value' => (string)$inc . ($crit ? " ({$crit} critical)" : ''), 'tone' => $crit ? 'danger' : ($inc ? 'warning' : null), 'href' => '/incidents.php'],
            ['label' => 'Average health', 'value' => $n ? "{$avg}%" : '-', 'tone' => $n ? ($avg >= 80 ? 'success' : ($avg >= 50 ? 'warning' : 'danger')) : null],
            ['label' => 'Failed backups', 'value' => (string)$bf, 'tone' => $bf ? 'warning' : null]]];
    }
}

if (!function_exists('dashboard_php_security_row')) {
    /** The attention row for the manager's PHP when it is red or yellow (administrators only), or null. */
    function dashboard_php_security_row(): ?array
    {
        if (!function_exists('isAdmin') || !isAdmin()) {
            return null;
        }
        try {
            require_once __DIR__ . '/../php_security/store.php';
            $ps = phpsec_last_result();
        } catch (Throwable $e) {
            error_log('dashboard attention php security: ' . get_class($e));
            return null;
        }
        if (!$ps || !in_array($ps['status'], ['red', 'yellow'], true)) {
            return null;
        }
        return ['key' => 'cond:php_security', 'severity' => $ps['status'] === 'red' ? 'critical' : 'warning', 'category' => 'Server', 'count' => 1,
                'text' => 'OPNManager server PHP: ' . $ps['summary'], 'firewall' => '', 'customer' => '',
                'when' => dash_ts(date('Y-m-d H:i:s', (int)$ps['checked_at'])), 'href' => '/system_update.php#php-security', 'children' => []];
    }
}
