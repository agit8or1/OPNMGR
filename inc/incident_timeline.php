<?php
/**
 * Incident timeline: one chronological view of everything recorded around an incident
 * (docs/INCIDENT_TIMELINE_AND_CHANGE_OWNERSHIP.md).
 *
 * Sources, all already stored: configuration backups (revisions), policy deployments, audit events, certificate
 * expiry, VPN and gateway state changes, HA (CARP) incidents, monitoring gaps (no heartbeats), customer probe results,
 * linked tickets and the incident's own history.
 *
 * Time. Every event is normalised to UTC (at_utc) and keeps the time as stored (source_time, in the manager's zone)
 * and which clock produced it (source_clock). clock_uncertainty_s says how far the real moment may be from at_utc:
 * a state change reported by an agent happened at some point during the check-in interval before the manager
 * received it; a manager action (audit, deployment) is exact to the manager clock; a certificate's expiry is its own
 * absolute time. The firewall's last measured clock offset (firewalls.agent_clock_skew_seconds) is shown alongside.
 *
 * Cause. "confirmed" only for a direct link: a policy deployment applied to the same firewall, with the degradation
 * beginning inside that deployment's confirmation (recovery) window. Everything else that precedes the degradation
 * is "correlated". A technician is named only from the audit actor of a manager-made change; a configuration change
 * that did not come through OPNManager is never attributed to anyone.
 *
 * Grouping. One upstream outage (same staff-entered provider label, or the same upstream gateway address) affecting
 * several sites of ONE customer within a few minutes is shown as one group with its downstream symptoms (incidents
 * on the affected firewalls, VPN tunnels whose far end is an affected firewall). Grouping is display-only: no incident
 * is suppressed, merged or re-notified; unrelated incidents stay on their own; customers are never grouped together.
 *
 * Monitoring gaps. A silence of every reporting firewall at once is a manager-side telemetry gap (as in the
 * availability reports, inc/reports/metrics.php) and is labelled as such, not as an outage. Other firewalls are used
 * only as witnesses for that conclusion; nothing about them is shown.
 *
 * @since 3.150.0
 */

require_once __DIR__ . '/alerting.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/config_drift.php';
require_once __DIR__ . '/change_ownership.php';
require_once __DIR__ . '/reports/collect.php';

if (!defined('ITL_UPSTREAM_TYPES')) {
    /** Incident types that can be the upstream (WAN / provider) part of an outage. */
    define('ITL_UPSTREAM_TYPES', ['gateway.down', 'gateway.degraded', 'gateway.flapping', 'firewall.offline', 'latency.high']);
    /** Upstream incidents of one customer that start within this many seconds of each other may be one outage. */
    define('ITL_GROUP_WINDOW', 900);
    define('ITL_ROW_LIMIT', 500);
}

if (!function_exists('itl_utc')) {
    function itl_utc(?int $ts): ?string {
        return $ts === null ? null : gmdate('Y-m-d\TH:i:s\Z', $ts);
    }

    /**
     * One normalised timeline event.
     *
     * @param array<string, mixed> $extra kind-specific fields (ref, actor, evidence, firewall_id, state)
     * @return array<string, mixed>
     */
    function itl_event(string $kind, int $ts, string $sourceTime, string $clock, int $uncertainty, string $title, array $extra = []): array {
        return ['kind' => $kind, 'ts' => $ts, 'at_utc' => itl_utc($ts), 'source_time' => $sourceTime,
                'source_tz' => date_default_timezone_get(), 'source_clock' => $clock, 'clock_uncertainty_s' => max(0, $uncertainty),
                'title' => $title] + $extra + ['actor' => null, 'firewall_id' => null, 'state' => null, 'ref' => null];
    }

    /** Rows of a query, each with UNIX timestamps already computed by MySQL (session time zone = PHP's). */
    function itl_rows(string $sql, array $params): array {
        $s = db()->prepare($sql);
        $s->execute($params);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }

    function itl_interval(array $fw): int {
        return max(60, (int)($fw['checkin_interval'] ?? 0) ?: 180);
    }
}

if (!function_exists('itl_incident')) {
    /** The incident with its firewall, in the signed-in user's scope; null otherwise. */
    function itl_incident(int $incidentId): ?array {
        if (!alert_incident_in_scope($incidentId)) {
            return null;
        }
        $r = itl_rows('SELECT i.*, UNIX_TIMESTAMP(i.first_seen_at) AS fs, UNIX_TIMESTAMP(i.last_seen_at) AS ls, UNIX_TIMESTAMP(i.resolved_at) AS rs,
                              f.hostname, f.checkin_interval, f.agent_clock_skew_seconds, f.wan_ip, f.wan_gateway, f.upstream_provider,
                              COALESCE(i.customer_id, f.customer_id) AS cust_id, COALESCE(i.site_id, f.site_id) AS st_id, c.name AS customer_name
                         FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id
                         LEFT JOIN customers c ON c.id = COALESCE(i.customer_id, f.customer_id) WHERE i.id = ?', [$incidentId]);
        return $r[0] ?? null;
    }
}

if (!function_exists('itl_heartbeat_gaps')) {
    /**
     * Monitoring gaps for one firewall in [$from, $to): silences longer than three check-in intervals, each labelled
     * as a manager-side gap (no firewall reported), a gap of this firewall only, or unknown (too few witnesses).
     *
     * @return array{gaps:array<int, array{from:int, to:int, origin:string}>, manager_gaps:array, trusted:bool, beats:int[], threshold:int}
     */
    function itl_heartbeat_gaps(array $fw, int $from, int $to): array {
        $fid = (int)$fw['id'];
        $hb = report_collect_heartbeats($from - 6 * 3600, $to, [$fid]);
        $interval = itl_interval($fw);
        $tMgr = max(300, min(3600, (int)round($interval * 2.5)));
        $mg = report_manager_gaps($hb['fleet'], $from, $to, $tMgr, count($hb['witness_ids']));
        $own = $hb['per'][$fid] ?? [];
        $threshold = max(300, $interval * 3);
        $gaps = [];
        $prev = null;
        foreach ($own as $t) {
            if ($t <= $from) {
                $prev = $t;
                continue;
            }
            if ($t > $to) {
                break;
            }
            if ($prev !== null && $t - $prev > $threshold) {
                $gaps[] = [$prev, $t];
            }
            $prev = $t;
        }
        if ($prev !== null && min($to, time()) - $prev > $threshold) {
            $gaps[] = [$prev, min($to, time())];
        }
        $out = [];
        foreach ($gaps as [$a, $b]) {
            $origin = 'firewall';
            if (!$mg['trusted']) {
                $origin = 'unknown';
            } else {
                foreach ($mg['gaps'] as [$ma, $mb]) {
                    // Mostly covered by a fleet-wide silence: the manager was not receiving anything.
                    $overlap = max(0, min($b, $mb) - max($a, $ma));
                    if ($overlap >= 0.5 * ($b - $a)) {
                        $origin = 'manager';
                    }
                }
            }
            $out[] = ['from' => $a, 'to' => $b, 'origin' => $origin];
        }
        return ['gaps' => $out, 'manager_gaps' => $mg['gaps'], 'trusted' => $mg['trusted'], 'beats' => $own, 'threshold' => $threshold];
    }
}

if (!function_exists('itl_upstream_key')) {
    /** What identifies the upstream path of an incident's firewall: the provider label, else the gateway address. */
    function itl_upstream_key(array $i): ?string {
        $p = strtolower(trim((string)($i['upstream_provider'] ?? '')));
        if ($p !== '') {
            return 'provider:' . preg_replace('/\s+/', ' ', $p);
        }
        $g = trim((string)($i['wan_gateway'] ?? ''));
        return $g !== '' ? 'gateway:' . $g : null;
    }
}

if (!function_exists('itl_group_incidents')) {
    /**
     * Group incidents of ONE customer into upstream outages with their downstream symptoms. Pure: reads nothing,
     * writes nothing. Every incident appears in exactly one group; an incident that is not part of an outage is a
     * group of its own.
     *
     * @param array<int, array<string, mixed>> $incidents rows with id, customer_id (cust_id), site (st_id), firewall_id,
     *        alert_type, fs, rs, upstream_provider, wan_gateway, wan_ip, vpn_endpoint (for vpn.down)
     * @return array<int, array{kind:string, key:?string, customer_id:?int, members:array<int, array{id:int, role:string, why:string}>, sites:int, firewalls:int[]}>
     */
    function itl_group_incidents(array $incidents): array {
        usort($incidents, fn($a, $b) => [(int)$a['fs'], (int)$a['id']] <=> [(int)$b['fs'], (int)$b['id']]);
        $groups = [];
        $taken = [];
        foreach (itl_upstream_clusters($incidents) as $c) {
            $g = itl_upstream_group($c, $incidents, $taken);
            if ($g !== null) {
                $groups[] = $g;
            }
        }
        foreach ($incidents as $i) {
            if (!isset($taken[(int)$i['id']])) {
                $groups[] = ['kind' => 'single', 'key' => null, 'customer_id' => $i['cust_id'] ? (int)$i['cust_id'] : null,
                             'members' => [['id' => (int)$i['id'], 'role' => 'own', 'why' => 'Not linked to another incident']],
                             'sites' => 1, 'firewalls' => [(int)$i['firewall_id']], 'start' => (int)$i['fs'], 'end' => (int)($i['rs'] ?: time()),
                             'title' => (string)$i['title']];
            }
        }
        return $groups;
    }

    /** Upstream incidents (sorted by start) clustered by customer and upstream key within ITL_GROUP_WINDOW. */
    function itl_upstream_clusters(array $incidents): array {
        $clusters = [];
        foreach ($incidents as $i) {
            if (!in_array($i['alert_type'], ITL_UPSTREAM_TYPES, true) || empty($i['cust_id']) || ($k = itl_upstream_key($i)) === null) {
                continue;
            }
            $ck = (int)$i['cust_id'] . '|' . $k;
            $placed = false;
            foreach ($clusters as &$c) {
                if ($c['ck'] === $ck && (int)$i['fs'] - $c['start'] <= ITL_GROUP_WINDOW) {
                    $c['members'][] = $i;
                    $c['end'] = max($c['end'], (int)($i['rs'] ?: time()));
                    $placed = true;
                    break;
                }
            }
            unset($c);
            if (!$placed) {
                $clusters[] = ['ck' => $ck, 'key' => $k, 'customer_id' => (int)$i['cust_id'], 'start' => (int)$i['fs'],
                               'end' => (int)($i['rs'] ?: time()), 'members' => [$i]];
            }
        }
        return $clusters;
    }

    /**
     * One cluster as an upstream group with its downstream symptoms, or null when it spans fewer than two sites
     * (an ordinary incident, not a shared upstream outage). Marks every member in $taken.
     */
    function itl_upstream_group(array $c, array $incidents, array &$taken): ?array {
        $sites = [];
        $fws = [];
        $wanIps = [];
        foreach ($c['members'] as $m) {
            $sites[$m['st_id'] ? 's' . $m['st_id'] : 'f' . $m['firewall_id']] = true;
            $fws[(int)$m['firewall_id']] = true;
            if (!empty($m['wan_ip'])) {
                $wanIps[(string)$m['wan_ip']] = (int)$m['firewall_id'];
            }
        }
        if (count($sites) < 2) {
            return null;
        }
        $label = str_starts_with($c['key'], 'provider:') ? 'provider "' . substr($c['key'], 9) . '"' : 'upstream gateway ' . substr($c['key'], 8);
        $g = ['kind' => 'upstream', 'key' => $c['key'], 'customer_id' => $c['customer_id'], 'members' => [], 'sites' => count($sites),
              'firewalls' => array_keys($fws), 'start' => $c['start'], 'end' => $c['end'],
              'title' => sprintf('Upstream outage: %s at %d sites', $label, count($sites))];
        foreach ($c['members'] as $m) {
            $g['members'][] = ['id' => (int)$m['id'], 'role' => 'upstream', 'why' => 'Same ' . $label . ', started within ' . (ITL_GROUP_WINDOW / 60) . ' minutes'];
            $taken[(int)$m['id']] = true;
        }
        foreach ($incidents as $i) {
            if (isset($taken[(int)$i['id']]) || (int)($i['cust_id'] ?? 0) !== $c['customer_id']
                || (int)$i['fs'] < $c['start'] - 120 || (int)$i['fs'] > $c['end']) {
                continue;
            }
            $why = itl_downstream_why($i, $fws, $wanIps);
            if ($why !== null) {
                $g['members'][] = ['id' => (int)$i['id'], 'role' => 'downstream', 'why' => $why];
                $taken[(int)$i['id']] = true;
            }
        }
        return $g;
    }

    /** Why an incident in the outage's time span is a downstream symptom of it, or null when it is not. */
    function itl_downstream_why(array $i, array $fws, array $wanIps): ?string {
        if (isset($fws[(int)$i['firewall_id']])) {
            return 'On a firewall affected by the outage';
        }
        if ($i['alert_type'] === 'vpn.down' && !empty($i['vpn_endpoint'])) {
            $host = preg_replace('/:\d+$/', '', (string)$i['vpn_endpoint']);
            if (isset($wanIps[$host])) {
                return 'VPN tunnel whose far end (' . $host . ') is an affected firewall';
            }
        }
        return null;
    }
}

if (!function_exists('itl_customer_incidents')) {
    /**
     * Incidents of one customer around [$from, $to), with what grouping needs (provider, gateway, WAN address, the
     * VPN tunnel's far end). The caller has already checked the user may see this customer.
     */
    function itl_customer_incidents(int $customerId, int $from, int $to): array {
        $rows = itl_rows('SELECT i.id, i.alert_type, i.object_key, i.title, i.severity, i.status, i.firewall_id, i.suppressed, i.notify_count,
                                 UNIX_TIMESTAMP(i.first_seen_at) AS fs, UNIX_TIMESTAMP(i.resolved_at) AS rs,
                                 COALESCE(i.customer_id, f.customer_id) AS cust_id, COALESCE(i.site_id, f.site_id) AS st_id,
                                 f.hostname, f.upstream_provider, f.wan_gateway, f.wan_ip,
                                 (SELECT t.endpoint FROM firewall_vpn_tunnels t WHERE t.firewall_id = i.firewall_id AND t.name = i.object_key
                                   ORDER BY t.id DESC LIMIT 1) AS vpn_endpoint
                            FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id
                           WHERE COALESCE(i.customer_id, f.customer_id) = ?
                             AND i.first_seen_at < FROM_UNIXTIME(?) AND (i.resolved_at IS NULL OR i.resolved_at >= FROM_UNIXTIME(?))
                           ORDER BY i.first_seen_at LIMIT ' . ITL_ROW_LIMIT, [$customerId, $to, $from]);
        return $rows;
    }

    /** The group an incident belongs to (customer scope already checked), or null without a customer. */
    function itl_group_for(array $inc): ?array {
        if (empty($inc['cust_id'])) {
            return null;
        }
        $fs = (int)$inc['fs'];
        $all = itl_customer_incidents((int)$inc['cust_id'], $fs - 3600, max($fs + 3600, (int)($inc['rs'] ?: time())));
        foreach (itl_group_incidents($all) as $g) {
            foreach ($g['members'] as $m) {
                if ($m['id'] === (int)$inc['id']) {
                    $byId = [];
                    foreach ($all as $r) {
                        $byId[(int)$r['id']] = $r;
                    }
                    $g['rows'] = array_map(fn($mm) => $mm + ['row' => $byId[$mm['id']] ?? []], $g['members']);
                    return $g;
                }
            }
        }
        return null;
    }
}

if (!function_exists('itl_build')) {
    /** degraded / healthy / null for a reported status. */
    function itl_state(string $status, array $bad, array $good): ?string {
        $s = strtolower($status);
        return in_array($s, $bad, true) ? 'degraded' : (in_array($s, $good, true) ? 'healthy' : null);
    }

    /** The incident's own history. */
    function itl_ev_incident(int $incidentId, int $interval): array {
        $events = [];
        foreach (itl_rows('SELECT e.*, UNIX_TIMESTAMP(e.occurred_at) AS t FROM alert_incident_events e WHERE e.incident_id = ? ORDER BY e.id LIMIT ' . ITL_ROW_LIMIT, [$incidentId]) as $e) {
            $events[] = itl_event('incident', (int)$e['t'], (string)$e['occurred_at'], 'manager', $e['event'] === 'opened' ? $interval : 0,
                'Incident ' . $e['event'] . ($e['detail'] ? ': ' . $e['detail'] : ''),
                ['actor' => $e['actor'] ?: null, 'state' => in_array($e['event'], ['opened', 'reopened'], true) ? 'degraded' : ($e['event'] === 'resolved' ? 'recovered' : null)]);
        }
        return $events;
    }

    /** Configuration revisions (backups as the manager received them). */
    function itl_ev_config(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        $backups = itl_rows('SELECT id, description, validated, UNIX_TIMESTAMP(COALESCE(uploaded_at, created_at)) AS t, COALESCE(uploaded_at, created_at) AS st
                               FROM backups WHERE firewall_id = ? AND storage_path IS NOT NULL
                                AND COALESCE(uploaded_at, created_at) BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) ORDER BY t LIMIT ' . ITL_ROW_LIMIT, $p);
        $prevHash = null;
        foreach ($backups as $b) {
            $h = own_backup_hash((int)$b['id']);
            $changed = $prevHash !== null && $h !== null && $h !== $prevHash;
            $events[] = itl_event('config', (int)$b['t'], (string)$b['st'], 'manager receive', $interval,
                'Configuration backup #' . $b['id'] . ($changed ? ' (configuration changed)' : ($prevHash === null ? '' : ' (unchanged)')),
                ['firewall_id' => $fid, 'ref' => '/config_drift.php?firewall=' . $fid, 'changed' => $changed, 'backup_id' => (int)$b['id']]);
            $prevHash = $h ?? $prevHash;
        }
        return $events;
    }

    /** Policy deployments applied to this firewall. */
    function itl_ev_deployments(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        foreach (itl_rows('SELECT t.*, UNIX_TIMESTAMP(t.applied_at) AS a_ts, UNIX_TIMESTAMP(t.finished_at) AS f_ts, UNIX_TIMESTAMP(t.recovery_deadline) AS r_ts
                             FROM policy_deployment_targets t WHERE t.firewall_id = ? AND t.applied_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?)
                            ORDER BY t.applied_at LIMIT ' . ITL_ROW_LIMIT, $p) as $t) {
            $events[] = itl_event('deployment', (int)$t['a_ts'], (string)$t['applied_at'], 'manager', 0,
                sprintf('Deployment #%d applied (target %s)', $t['deployment_id'], $t['status']),
                ['firewall_id' => $fid, 'ref' => '/policy_deploy.php?id=' . (int)$t['deployment_id'], 'deployment_id' => (int)$t['deployment_id'],
                 'window_end' => $t['r_ts'] ? (int)$t['r_ts'] : (int)$t['a_ts'] + 900, 'actor' => itl_manager_actor((int)$t['id'], (int)$t['deployment_id']),
                 'target_status' => $t['status']]);
            if ($t['f_ts']) {
                $events[] = itl_event('deployment', (int)$t['f_ts'], (string)$t['finished_at'], 'manager', 0,
                    sprintf('Deployment #%d finished: %s', $t['deployment_id'], $t['status']), ['firewall_id' => $fid, 'deployment_id' => (int)$t['deployment_id']]);
            }
        }
        return $events;
    }

    /** Audit events about this firewall (manager-made actions; actor as recorded). */
    function itl_ev_audit(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        foreach (itl_rows('SELECT id, action, username, actor_type, success, message, UNIX_TIMESTAMP(occurred_at) AS t, occurred_at
                             FROM audit_log WHERE firewall_id = ? AND occurred_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?)
                            ORDER BY occurred_at LIMIT ' . ITL_ROW_LIMIT, $p) as $a) {
            $events[] = itl_event('audit', (int)$a['t'], (string)$a['occurred_at'], 'manager', 0,
                $a['action'] . ((int)$a['success'] === 1 ? '' : ' (refused)') . ($a['message'] ? ': ' . $a['message'] : ''),
                ['firewall_id' => $fid, 'actor' => $a['actor_type'] === 'user' ? $a['username'] : null, 'audit_action' => $a['action']]);
        }
        return $events;
    }

    /** VPN state changes (the manager's receive time; the change happened within one interval before). */
    function itl_ev_vpn(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        foreach (itl_rows('SELECT vpn_type, name, from_status, to_status, UNIX_TIMESTAMP(occurred_at) AS t, occurred_at FROM firewall_vpn_events
                            WHERE firewall_id = ? AND occurred_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) ORDER BY occurred_at LIMIT ' . ITL_ROW_LIMIT, $p) as $v) {
            $events[] = itl_event('vpn', (int)$v['t'], (string)$v['occurred_at'], 'manager receive', $interval,
                sprintf('%s %s: %s -> %s', strtoupper((string)$v['vpn_type']), $v['name'], $v['from_status'] ?: '?', $v['to_status'] ?: '?'),
                ['firewall_id' => $fid, 'state' => itl_state((string)$v['to_status'], ['down', 'disconnected', 'stale'], ['up'])]);
        }
        return $events;
    }

    /** Gateway state changes (the manager's receive time). */
    function itl_ev_gateway(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        foreach (itl_rows('SELECT gateway_name, from_status, to_status, latency_ms, loss_percent, UNIX_TIMESTAMP(occurred_at) AS t, occurred_at FROM firewall_gateway_events
                            WHERE firewall_id = ? AND occurred_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) ORDER BY occurred_at LIMIT ' . ITL_ROW_LIMIT, $p) as $g) {
            $events[] = itl_event('gateway', (int)$g['t'], (string)$g['occurred_at'], 'manager receive', $interval,
                sprintf('Gateway %s: %s -> %s', $g['gateway_name'], $g['from_status'] ?: '?', $g['to_status'] ?: '?'),
                ['firewall_id' => $fid, 'state' => itl_state((string)$g['to_status'], ['down', 'loss', 'delay', 'force_down'], ['none', 'online', 'up'])]);
        }
        return $events;
    }

    /** HA: CARP incidents on this firewall (the state table holds only the current state). */
    function itl_ev_ha(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $incidentId = (int)$c['incident_id'];
        $events = [];
        foreach (itl_rows("SELECT id, title, UNIX_TIMESTAMP(first_seen_at) AS t, first_seen_at, UNIX_TIMESTAMP(resolved_at) AS r, resolved_at FROM alert_incidents
                            WHERE firewall_id = ? AND alert_type = 'carp.fault' AND id <> ? AND first_seen_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) LIMIT 100",
                          [$fid, $incidentId, $from, $to]) as $c) {
            $events[] = itl_event('ha', (int)$c['t'], (string)$c['first_seen_at'], 'manager receive', $interval, 'HA/CARP: ' . $c['title'],
                ['firewall_id' => $fid, 'ref' => '/incidents.php?incident=' . (int)$c['id'], 'state' => 'degraded']);
            if ($c['r']) {
                $events[] = itl_event('ha', (int)$c['r'], (string)$c['resolved_at'], 'manager receive', $interval, 'HA/CARP cleared: ' . $c['title'],
                    ['firewall_id' => $fid, 'state' => 'healthy']);
            }
        }
        return $events;
    }

    /** Certificates expiring before the end of the window (their own absolute time). */
    function itl_ev_certificates(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $fs = (int)$c['fs'];
        $events = [];
        foreach (itl_rows('SELECT name, subject, not_after, UNIX_TIMESTAMP(not_after) AS t FROM firewall_certificates
                            WHERE firewall_id = ? AND not_after IS NOT NULL AND not_after <= FROM_UNIXTIME(?) AND not_after >= FROM_UNIXTIME(?) LIMIT 100',
                          [$fid, $to, $from - 30 * 86400]) as $c) {
            $events[] = itl_event('certificate', (int)$c['t'], (string)$c['not_after'], 'certificate', 0,
                'Certificate ' . ($c['name'] ?: $c['subject']) . ' expires' . ((int)$c['t'] <= $fs ? ' (expired before the incident)' : ''),
                ['firewall_id' => $fid, 'state' => (int)$c['t'] <= $to ? 'degraded' : null]);
        }
        return $events;
    }

    /** Customer probes behind this firewall: failures and recoveries (the manager's receive time). */
    function itl_ev_probes(array $c): array {
        ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval] = $c;
        $p = [$fid, $from, $to];
        $events = [];
        $prev = [];
        foreach (itl_rows('SELECT r.check_id, r.ok, r.detail, k.label, p.interval_seconds, UNIX_TIMESTAMP(r.observed_at) AS t, r.observed_at
                             FROM customer_probe_results r JOIN customer_probes p ON p.id = r.probe_id JOIN customer_probe_checks k ON k.id = r.check_id
                            WHERE p.firewall_id = ? AND r.observed_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) ORDER BY r.observed_at LIMIT ' . ITL_ROW_LIMIT, $p) as $r) {
            $k = (int)$r['check_id'];
            if (!array_key_exists($k, $prev) || $prev[$k] !== (int)$r['ok']) {
                $events[] = itl_event('probe', (int)$r['t'], (string)$r['observed_at'], 'manager receive', (int)$r['interval_seconds'],
                    'Probe ' . $r['label'] . ((int)$r['ok'] === 1 ? ' passing' : ' failing') . ($r['detail'] ? ': ' . $r['detail'] : ''),
                    ['firewall_id' => $fid, 'state' => (int)$r['ok'] === 1 ? 'healthy' : 'degraded']);
            }
            $prev[$k] = (int)$r['ok'];
        }
        return $events;
    }

    /** Linked tickets (workflow only). */
    function itl_ev_tickets(int $incidentId): array {
        $events = [];
        foreach (itl_rows('SELECT external_id, ticket_state, UNIX_TIMESTAMP(created_at) AS t, created_at FROM integration_ticket_links WHERE incident_id = ? LIMIT 50', [$incidentId]) as $tk) {
            $events[] = itl_event('ticket', (int)$tk['t'], (string)$tk['created_at'], 'manager', 0,
                'Ticket ' . ($tk['external_id'] ?: '(being created)') . ' linked, state ' . $tk['ticket_state']);
        }
        return $events;
    }

    /** Monitoring gaps as timeline entries. */
    function itl_ev_gaps(array $c, array $gaps): array {
        ['fid' => $fid, 'interval' => $interval] = $c;
        $events = [];
        foreach ($gaps['gaps'] as $g) {
            $label = match ($g['origin']) {
                'manager' => 'Manager telemetry gap: no firewall reported (not evidence of an outage at this site)',
                'firewall' => 'Monitoring gap: this firewall did not report',
                default => 'Monitoring gap (too few reporting firewalls to tell whether the manager or the firewall was silent)',
            };
            $events[] = itl_event('gap', $g['from'], date('Y-m-d H:i:s', $g['from']), 'manager', $interval,
                $label . ', ' . round(($g['to'] - $g['from']) / 60) . ' minutes',
                ['firewall_id' => $fid, 'gap_origin' => $g['origin'], 'gap_to' => $g['to'], 'gap_to_utc' => itl_utc($g['to']),
                 'state' => $g['origin'] === 'firewall' ? 'degraded' : null]);
        }
        return $events;
    }

    /** First observed degraded state: the incident's start, or an earlier degraded signal within 30 minutes before it. */
    function itl_first_degraded(array $events, int $fs): int {
        $degraded = $fs;
        foreach ($events as $e) {
            if ($e['state'] === 'degraded' && $e['kind'] !== 'certificate' && $e['ts'] < $degraded && $e['ts'] >= $fs - 1800) {
                $degraded = $e['ts'];
            }
        }
        return $degraded;
    }

    /**
     * Last known healthy: the last heartbeat before the degradation (a firewall-originated gap that began then counts
     * as that heartbeat), or the last explicitly healthy signal.
     *
     * @return array{0:?int, 1:string}
     */
    function itl_last_healthy(array $events, array $beats, int $degraded): array {
        $healthy = null;
        $healthyWhy = '';
        foreach ($beats as $t) {
            if ($t < $degraded) {
                $healthy = $t;
                $healthyWhy = 'last heartbeat received before the degradation';
            }
        }
        foreach ($events as $e) {
            if ($e['state'] === 'healthy' && $e['ts'] < $degraded && ($healthy === null || $e['ts'] > $healthy)) {
                $healthy = $e['ts'];
                $healthyWhy = $e['title'];
            }
        }
        return [$healthy, $healthyWhy];
    }

    /**
     * Every timeline entry for the window, in order, and the heartbeat analysis.
     *
     * @return array{0:array, 1:array}
     */
    function itl_collect(int $incidentId, ?array $fw, array $c): array {
        $events = itl_ev_incident($incidentId, $c['interval']);
        if ($c['fid']) {
            foreach (['itl_ev_config', 'itl_ev_deployments', 'itl_ev_audit', 'itl_ev_vpn', 'itl_ev_gateway', 'itl_ev_ha', 'itl_ev_certificates', 'itl_ev_probes'] as $src) {
                $events = array_merge($events, $src($c));
            }
        }
        $events = array_merge($events, itl_ev_tickets($incidentId));
        $gaps = ['gaps' => [], 'manager_gaps' => [], 'trusted' => false, 'beats' => []];
        if ($fw) {
            $gaps = itl_heartbeat_gaps($fw, $c['from'], $c['to']);
            $events = array_merge($events, itl_ev_gaps($c, $gaps));
        }
        usort($events, fn($a, $b) => [$a['ts'], $a['kind']] <=> [$b['ts'], $b['kind']]);
        return [$events, $gaps];
    }

    /**
     * The whole timeline for one incident. Returns null when the incident is outside the user's scope.
     *
     * @return array<string, mixed>|null
     */
    function itl_build(int $incidentId, int $lookbackHours = 6): ?array {
        $inc = itl_incident($incidentId);
        if ($inc === null) {
            return null;
        }
        $lookback = max(1, min(72, $lookbackHours)) * 3600;
        $fs = (int)$inc['fs'];
        $end = (int)($inc['rs'] ?: (int)$inc['ls']);
        $from = $fs - $lookback;
        $to = min(time(), max($end, $fs) + 3600);
        $fid = (int)($inc['firewall_id'] ?? 0);
        $fw = $fid ? (itl_rows('SELECT * FROM firewalls WHERE id = ?', [$fid])[0] ?? null) : null;
        $interval = $fw ? itl_interval($fw) : 180;
        $c = ['fid' => $fid, 'from' => $from, 'to' => $to, 'interval' => $interval, 'fs' => $fs, 'incident_id' => $incidentId];
        [$events, $gaps] = itl_collect($incidentId, $fw, $c);

        $degraded = itl_first_degraded($events, $fs);
        [$healthy, $healthyWhy] = itl_last_healthy($events, $gaps['beats'] ?? [], $degraded);
        $diff = $fid ? itl_config_between($fid, $healthy ?? $from, $degraded) : null;
        $causes = itl_causes($events, $degraded, $diff);
        $recovery = array_values(array_filter($events, fn($e) => ($e['ts'] >= $degraded && $e['state'] === 'healthy') || ($e['kind'] === 'incident' && $e['state'] === 'recovered')));

        return ['incident' => $inc, 'from' => $from, 'to' => $to, 'events' => $events,
                'healthy' => $healthy === null ? null : ['ts' => $healthy, 'at_utc' => itl_utc($healthy), 'why' => $healthyWhy],
                'degraded' => ['ts' => $degraded, 'at_utc' => itl_utc($degraded), 'why' => $degraded === $fs ? 'incident opened' : 'earlier degraded signal'],
                'config_diff' => $diff, 'causes' => $causes, 'recovery' => $recovery,
                'clock' => ['manager_tz' => date_default_timezone_get(), 'firewall_skew_s' => $fw['agent_clock_skew_seconds'] ?? null,
                            'interval_s' => $interval],
                'gaps' => $gaps, 'group' => itl_group_for($inc)];
    }
}

if (!function_exists('itl_manager_actor')) {
    /** Who made a manager change: the audit actor of the apply, else of the approval. Never inferred. */
    function itl_manager_actor(int $targetId, int $deploymentId): ?string {
        $r = itl_rows("SELECT username FROM audit_log WHERE actor_type = 'user' AND username IS NOT NULL AND
                              ((action = 'policy.target.apply' AND object_id = ?) OR (action = 'policy.deployment.approve' AND object_id = ?))
                        ORDER BY action = 'policy.target.apply' DESC, id DESC LIMIT 1", [(string)$targetId, (string)$deploymentId]);
        return $r[0]['username'] ?? null;
    }
}

if (!function_exists('itl_config_between')) {
    /**
     * The configuration diff between the last backup received at or before the healthy moment and the newest one
     * received up to 30 minutes after the degradation began (backups arrive after the change they record).
     *
     * @return array{from_backup:?int, to_backup:?int, entries:array, error:string, truncated:bool}
     */
    function itl_config_between(int $firewallId, int $healthyTs, int $degradedTs): array {
        $out = ['from_backup' => null, 'to_backup' => null, 'entries' => [], 'error' => '', 'truncated' => false];
        $a = itl_rows('SELECT id FROM backups WHERE firewall_id = ? AND storage_path IS NOT NULL AND COALESCE(uploaded_at, created_at) <= FROM_UNIXTIME(?)
                        ORDER BY COALESCE(uploaded_at, created_at) DESC, id DESC LIMIT 1', [$firewallId, $healthyTs]);
        $b = itl_rows('SELECT id FROM backups WHERE firewall_id = ? AND storage_path IS NOT NULL AND COALESCE(uploaded_at, created_at) <= FROM_UNIXTIME(?)
                        ORDER BY COALESCE(uploaded_at, created_at) DESC, id DESC LIMIT 1', [$firewallId, $degradedTs + 1800]);
        if (!$a || !$b) {
            $out['error'] = 'No configuration backup ' . (!$a ? 'from before the healthy moment' : 'around the degradation');
            return $out;
        }
        $out['from_backup'] = (int)$a[0]['id'];
        $out['to_backup'] = (int)$b[0]['id'];
        if ($out['from_backup'] === $out['to_backup']) {
            return $out;
        }
        $x = drift_load_backup_xml($out['from_backup']);
        $y = drift_load_backup_xml($out['to_backup']);
        if (!$x['ok'] || !$y['ok']) {
            $out['error'] = $x['ok'] ? $y['error'] : $x['error'];
            return $out;
        }
        $d = own_diff($x['xml'], $y['xml'], 200);
        $out['entries'] = $d['entries'];
        $out['truncated'] = $d['truncated'];
        $out['error'] = $d['error'];
        return $out;
    }
}

if (!function_exists('itl_causes')) {
    /**
     * Candidate causes, strongest first. "confirmed" needs a direct link: a deployment applied to this firewall whose
     * confirmation window contains the start of the degradation. Everything else is "correlated".
     *
     * @return array<int, array{level:string, title:string, evidence:string, actor:?string, ts:int}>
     */
    function itl_causes(array $events, int $degraded, ?array $diff): array {
        $out = [];
        $deployments = [];
        foreach ($events as $e) {
            if ($e['kind'] !== 'deployment' || empty($e['window_end']) || $e['ts'] > $degraded) {
                continue;
            }
            $deployments[(int)$e['deployment_id']] = true;
            if ($degraded >= $e['ts'] && $degraded <= (int)$e['window_end']) {
                $out[] = ['level' => 'confirmed', 'ts' => $e['ts'], 'actor' => $e['actor'],
                          'title' => 'Deployment #' . $e['deployment_id'] . ' to this firewall',
                          'evidence' => sprintf('Applied %s; degradation began %d s later, inside its confirmation window (until %s)',
                                                $e['at_utc'], $degraded - $e['ts'], itl_utc((int)$e['window_end']))];
            } elseif ($degraded - $e['ts'] <= 24 * 3600) {
                $out[] = ['level' => 'correlated', 'ts' => $e['ts'], 'actor' => $e['actor'],
                          'title' => 'Deployment #' . $e['deployment_id'] . ' to this firewall',
                          'evidence' => sprintf('Applied %s, %d minutes before; outside its confirmation window', $e['at_utc'], round(($degraded - $e['ts']) / 60))];
            }
        }
        if ($diff && $diff['from_backup'] && $diff['to_backup'] && $diff['from_backup'] !== $diff['to_backup'] && $diff['entries']) {
            $out[] = ['level' => 'correlated', 'ts' => $degraded, 'actor' => null,
                      'title' => count($diff['entries']) . ' configuration difference(s) between backup #' . $diff['from_backup'] . ' and #' . $diff['to_backup'],
                      'evidence' => $deployments ? 'Compare with the deployment above: differences it did not make came from elsewhere'
                                                 : 'No OPNManager deployment made them; changed on the firewall or by another path. No technician is inferred'];
        }
        foreach ($events as $e) {
            if ($e['kind'] === 'audit' && $e['actor'] !== null && $e['ts'] <= $degraded && $e['ts'] >= $degraded - 7200
                && !str_starts_with((string)$e['audit_action'], 'policy.')) {
                $out[] = ['level' => 'correlated', 'ts' => $e['ts'], 'actor' => $e['actor'], 'title' => 'Manager action: ' . $e['audit_action'],
                          'evidence' => sprintf('Recorded %s, %d minutes before the degradation', $e['at_utc'], round(($degraded - $e['ts']) / 60))];
            }
        }
        usort($out, fn($a, $b) => [$a['level'] === 'confirmed' ? 0 : 1, -$a['ts']] <=> [$b['level'] === 'confirmed' ? 0 : 1, -$b['ts']]);
        return $out;
    }
}
