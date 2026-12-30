<?php
/**
 * Circuit snapshot: reads data the manager ALREADY collects (check-in heartbeats, gateway transitions with latency and
 * loss, agent latency samples, speed tests, maintenance windows, incidents) plus public WAN address changes seen at
 * check-in (firewall_wan_ip_events, from 3.150.0). Never writes. The dashboard and the dispute report render only this
 * snapshot, so a kept report can be explained without re-querying data that retention may since have removed.
 *
 * Every query is bounded by the circuit's own links, and links only name firewalls of the circuit's customer
 * (circuit_links()), so nothing of another customer enters a snapshot. The fleet-wide heartbeat union is used only to
 * detect manager gaps and is reduced to gap intervals: no other firewall's identity or data is kept.
 */

require_once __DIR__ . '/metrics.php';
require_once __DIR__ . '/circuits.php';
require_once __DIR__ . '/../reports/collect.php';

if (!function_exists('circuit_maintenance_for')) {
    /** Non-cancelled maintenance windows covering any linked firewall, its site or its customer. @return array{iv:array, rows:array} */
    function circuit_maintenance_for(array $links, int $start, int $end): array {
        $mw = db()->prepare("SELECT id, scope, scope_id, UNIX_TIMESTAMP(starts_at) s, UNIX_TIMESTAMP(ends_at) e, reason
                               FROM maintenance_windows WHERE status <> 'cancelled' AND starts_at < FROM_UNIXTIME(?) AND ends_at > FROM_UNIXTIME(?)");
        $mw->execute([$end, $start]);
        $iv = []; $rows = [];
        foreach ($mw->fetchAll(PDO::FETCH_ASSOC) as $w) {
            foreach ($links as $l) {
                if (($w['scope'] === 'firewall' && (int)$w['scope_id'] === (int)$l['firewall_id'])
                 || ($w['scope'] === 'site' && $l['fw_site_id'] && (int)$w['scope_id'] === (int)$l['fw_site_id'])
                 || ($w['scope'] === 'customer' && (int)$w['scope_id'] === (int)$l['fw_customer_id'])) {
                    $iv[] = [(int)$w['s'], (int)$w['e']];
                    $rows[] = ['id' => (int)$w['id'], 'scope' => $w['scope'], 'start' => (int)$w['s'], 'end' => (int)$w['e'],
                               'reason' => mb_substr((string)$w['reason'], 0, 200)];
                    break;
                }
            }
        }
        return ['iv' => report_iv_merge($iv), 'rows' => $rows];
    }
}

if (!function_exists('circuit_gateway_log')) {
    /** Transitions of one gateway in the window plus the state before it. Rows keep their ids as raw sample references. */
    function circuit_gateway_log(int $fwId, string $gw, int $start, int $we): array {
        $st = db()->prepare('SELECT id, from_status, to_status, latency_ms, loss_percent, UNIX_TIMESTAMP(occurred_at) t FROM firewall_gateway_events
                              WHERE firewall_id = ? AND gateway_name = ? AND occurred_at >= FROM_UNIXTIME(?) AND occurred_at < FROM_UNIXTIME(?)
                              ORDER BY occurred_at, id LIMIT 5000');
        $st->execute([$fwId, $gw, $start, $we]);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
        $pre = db()->prepare('SELECT to_status FROM firewall_gateway_events WHERE firewall_id = ? AND gateway_name = ? AND occurred_at < FROM_UNIXTIME(?)
                               ORDER BY occurred_at DESC, id DESC LIMIT 1');
        $pre->execute([$fwId, $gw, $start]);
        $before = $pre->fetchColumn();
        $events = array_map(fn($r) => [(int)$r['t'], report_gateway_state($r['to_status'])], $rows);
        return ['rows' => $rows, 'intervals' => circuit_gateway_intervals($events, $before === false ? null : report_gateway_state($before), $start, $we)];
    }
}

if (!function_exists('circuit_series')) {
    /** Chart series for the linked firewalls, bucketed so a page never carries more than ~400 points per series. */
    function circuit_series(array $links, int $start, int $we): array {
        $ids = array_map(fn($l) => (int)$l['firewall_id'], $links);
        $out = ['latency' => [], 'speed' => [], 'gateway' => [], 'wan_ip' => []];
        if (!$ids) { return $out; }
        [$ph, $p] = report_in_list($ids);
        $bucket = max(300, (int)ceil(($we - $start) / 400));
        $s = db()->prepare("SELECT FLOOR(UNIX_TIMESTAMP(measured_at) / ?) * ? AS b, AVG(latency_ms) a, MAX(latency_ms) m, COUNT(*) n
                              FROM firewall_latency WHERE firewall_id IN ($ph) AND measured_at >= FROM_UNIXTIME(?) AND measured_at < FROM_UNIXTIME(?)
                             GROUP BY b ORDER BY b");
        $s->execute([$bucket, $bucket, ...$p, $start, $we]);
        foreach ($s->fetchAll(PDO::FETCH_NUM) as $r) { $out['latency'][] = ['t' => (int)$r[0], 'avg' => round((float)$r[1], 2), 'max' => round((float)$r[2], 2), 'n' => (int)$r[3]]; }
        $s = db()->prepare("SELECT id, firewall_id, UNIX_TIMESTAMP(tested_at) t, download_speed, upload_speed, latency, jitter_ms, packet_loss, test_duration, engine
                              FROM bandwidth_tests WHERE firewall_id IN ($ph) AND test_status = 'completed' AND tested_at >= FROM_UNIXTIME(?) AND tested_at < FROM_UNIXTIME(?)
                             ORDER BY tested_at LIMIT 2000");
        $s->execute([...$p, $start, $we]);
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out['speed'][] = ['id' => (int)$r['id'], 'firewall_id' => (int)$r['firewall_id'], 't' => (int)$r['t'],
                'down' => $r['download_speed'] === null ? null : (float)$r['download_speed'], 'up' => $r['upload_speed'] === null ? null : (float)$r['upload_speed'],
                'ping' => $r['latency'] === null ? null : (float)$r['latency'], 'jitter' => $r['jitter_ms'] === null ? null : (float)$r['jitter_ms'],
                'loss' => $r['packet_loss'] === null ? null : (float)$r['packet_loss'], 'engine' => $r['engine']];
        }
        try {
            $s = db()->prepare("SELECT id, firewall_id, old_ip, new_ip, UNIX_TIMESTAMP(observed_at) t FROM firewall_wan_ip_events
                                 WHERE firewall_id IN ($ph) AND observed_at >= FROM_UNIXTIME(?) AND observed_at < FROM_UNIXTIME(?) ORDER BY observed_at LIMIT 500");
            $s->execute([...$p, $start, $we]);
            $out['wan_ip'] = array_map(fn($r) => ['id' => (int)$r['id'], 'firewall_id' => (int)$r['firewall_id'], 't' => (int)$r['t'],
                'old' => $r['old_ip'], 'new' => $r['new_ip']], $s->fetchAll(PDO::FETCH_ASSOC));
        } catch (Throwable $e) {
            $out['wan_ip'] = [];   // before migration 0098
        }
        return $out;
    }
}

if (!function_exists('circuit_episode_evidence')) {
    /** Raw sample references for one carrier episode: gateway events and heartbeats proving the firewall kept reporting. */
    function circuit_episode_evidence(array $ep, array $gwRows, array $links): array {
        $ev = ['gateway_event_ids' => [], 'heartbeats' => []];
        foreach ($gwRows as $fid => $rows) {
            foreach ($rows as $r) {
                if ((int)$r['t'] >= $ep[0] - 1 && (int)$r['t'] <= $ep[1] + 1) {
                    $ev['gateway_event_ids'][] = ['firewall_id' => $fid, 'id' => (int)$r['id'], 'at' => (int)$r['t'], 'to' => $r['to_status'],
                        'loss' => $r['loss_percent'], 'latency' => $r['latency_ms']];
                }
            }
        }
        foreach ($links as $l) {
            $s = db()->prepare('SELECT MIN(id), MAX(id), COUNT(*) FROM firewall_system_stats WHERE firewall_id = ? AND recorded_at >= FROM_UNIXTIME(?) AND recorded_at < FROM_UNIXTIME(?)');
            $s->execute([(int)$l['firewall_id'], $ep[0], $ep[1]]);
            [$a, $b, $n] = $s->fetch(PDO::FETCH_NUM);
            if ((int)$n > 0) { $ev['heartbeats'][] = ['firewall_id' => (int)$l['firewall_id'], 'table' => 'firewall_system_stats', 'first_id' => (int)$a, 'last_id' => (int)$b, 'count' => (int)$n]; }
        }
        $ev['gateway_event_ids'] = array_slice($ev['gateway_event_ids'], 0, 20);
        return $ev;
    }
}

if (!function_exists('circuit_collect')) {
    /**
     * Snapshot of one circuit for [start, end) frozen at $now.
     *
     * @param array $circuit a row from circuit_get_scoped() (already scope-checked by the caller)
     */
    function circuit_collect(array $circuit, int $start, int $end, int $now): array {
        $we = max($start, min($end, $now));
        $links = circuit_links($circuit);
        $ids = array_map(fn($l) => (int)$l['firewall_id'], $links);
        $hb = report_collect_heartbeats($start - 6 * 3600, $we, $ids);
        $maxI = 180;
        if ($hb['witness_ids']) {
            [$ph, $p] = report_in_list($hb['witness_ids']);
            $st = db()->prepare("SELECT MAX(COALESCE(NULLIF(checkin_interval,0),180)) FROM firewalls WHERE id IN ($ph)");
            $st->execute($p);
            $maxI = (int)($st->fetchColumn() ?: 180);
        }
        $tMgr = max(300, min(3600, (int)round($maxI * 2.5)));
        $mg = report_manager_gaps($hb['fleet'], $start, $we, $tMgr, count($hb['witness_ids']));
        $maint = circuit_maintenance_for($links, $start, $end);

        $incs = [];
        if ($ids) {
            [$ph, $p] = report_in_list($ids);
            $st = db()->prepare("SELECT firewall_id, UNIX_TIMESTAMP(first_seen_at) fs, UNIX_TIMESTAMP(resolved_at) rs FROM alert_incidents
                                  WHERE alert_type = 'firewall.offline' AND firewall_id IN ($ph) AND first_seen_at < FROM_UNIXTIME(?)
                                    AND (resolved_at IS NULL OR resolved_at >= FROM_UNIXTIME(?))");
            $st->execute([...$p, $end, $start]);
            $incs = $st->fetchAll(PDO::FETCH_ASSOC);
        }

        $linkIn = []; $gwRows = []; $linkOut = [];
        foreach ($links as $l) {
            $fid = (int)$l['firewall_id'];
            $th = report_thresholds((int)($l['checkin_interval'] ?? 180), (int)($l['offline_alert_threshold'] ?? 300));
            $fi = [];
            foreach ($incs as $i) { if ((int)$i['firewall_id'] === $fid) { $fi[] = [(int)$i['fs'], $i['rs'] ? (int)$i['rs'] : $now]; } }
            $avail = report_availability(['start' => $start, 'end' => $end, 'now' => $now,
                'enrolled_at' => $l['enrolled_ts'] ? (int)$l['enrolled_ts'] : null, 'horizon' => $hb['horizon'],
                'hb' => $hb['per'][$fid] ?? [], 'fleet' => $hb['fleet'], 't_miss' => $th['t_miss'], 't_out' => $th['t_out'],
                'mgr_gaps' => $mg['gaps'], 'mgr_trusted' => $mg['trusted'], 'maintenance' => $maint['iv'], 'incidents' => $fi]);
            $gw = null;
            if ((string)$l['gateway_name'] !== '') {
                $log = circuit_gateway_log($fid, (string)$l['gateway_name'], $start, $we);
                $gw = $log['intervals'];
                $gwRows[$fid] = $log['rows'];
            }
            $linkIn[] = ['avail' => $avail, 'gateway' => $gw];
            $linkOut[] = ['firewall_id' => $fid, 'hostname' => $l['hostname'], 'interface' => $l['wan_interface'], 'gateway' => $l['gateway_name'],
                'role' => $l['role'], 'thresholds' => $th, 'heartbeats' => count(array_filter($hb['per'][$fid] ?? [], fn($t) => $t >= $start)),
                'gateway_transitions' => count($gwRows[$fid] ?? []), 'gateway_observed' => $gw !== null && $gw['observed']];
        }
        $cls = circuit_classify(['start' => $start, 'end' => $end, 'now' => $now, 'links' => $linkIn, 'maintenance' => $maint['iv'],
            'min_outage' => 60 * (int)$circuit['sla_min_outage_minutes']]);
        $sla = circuit_sla($cls, $circuit['sla_availability_pct'] !== null ? (float)$circuit['sla_availability_pct'] : null);
        $episodes = [];
        foreach (array_slice($cls['episodes'], 0, 200) as $ep) {
            $episodes[] = ['start' => $ep[0], 'end' => $ep[1], 'seconds' => $ep[1] - $ep[0], 'evidence' => circuit_episode_evidence($ep, $gwRows, $links)];
        }
        $timeline = [];
        foreach ($cls['classes'] as $k => $ivs) {
            if ($k === 'up') { continue; }
            foreach ($ivs as $iv) { $timeline[] = ['class' => $k, 'start' => $iv[0], 'end' => $iv[1]]; }
        }
        usort($timeline, fn($a, $b) => $a['start'] <=> $b['start']);

        return [
            'schema' => 'opnmgr.circuit_snapshot/1', 'generated_at' => $now,
            'circuit' => array_intersect_key($circuit, array_flip(['id', 'name', 'provider', 'account_ref', 'customer_id', 'customer_name', 'site_id', 'site_name',
                'plan_down_mbps', 'plan_up_mbps', 'monthly_cost', 'currency', 'contract_start', 'contract_end', 'sla_availability_pct', 'sla_window',
                'sla_min_outage_minutes', 'sla_exclusions', 'contact_name', 'contact_phone', 'contact_email'])),
            'period' => ['start' => $start, 'end' => $end, 'observed_end' => $we, 'timezone' => $circuit['timezone']],
            'links' => $linkOut, 'gateway_observed' => $cls['gateway_observed'],
            'seconds' => $cls['seconds'], 'sla' => $sla, 'episodes' => $episodes,
            'short_excluded' => array_map(fn($iv) => ['start' => $iv[0], 'end' => $iv[1]], array_slice($cls['short_excluded'], 0, 200)),
            'timeline' => array_slice($timeline, 0, 500), 'failovers' => count($cls['episodes']) + count($cls['short_excluded']),
            'maintenance' => $maint['rows'], 'manager_gap_threshold' => $tMgr, 'manager_gap_trusted' => $mg['trusted'],
            'series' => circuit_series($links, $start, $we),
            'incidents' => circuit_incidents_for((int)$circuit['id'], $start, $end),
            'sources' => array_merge($hb['sources'], ['firewall_gateway_events', 'firewall_latency', 'bandwidth_tests', 'firewall_wan_ip_events', 'maintenance_windows', 'alert_incidents']),
        ];
    }
}

if (!function_exists('circuit_incidents_for')) {
    /** circuit.outage incidents of this circuit overlapping the window, with the linked ticket's synced state. */
    function circuit_incidents_for(int $circuitId, int $start, int $end): array {
        $s = db()->prepare("SELECT i.id, i.status, i.title, i.occurrence_count, UNIX_TIMESTAMP(i.first_seen_at) fs, UNIX_TIMESTAMP(i.resolved_at) rs,
                                   (SELECT t.ticket_state FROM integration_ticket_links t WHERE t.incident_id = i.id ORDER BY t.id DESC LIMIT 1) AS ticket_state,
                                   (SELECT t.external_id FROM integration_ticket_links t WHERE t.incident_id = i.id ORDER BY t.id DESC LIMIT 1) AS ticket_ref
                              FROM alert_incidents i WHERE i.alert_type = 'circuit.outage' AND i.object_key = ?
                               AND i.first_seen_at < FROM_UNIXTIME(?) AND (i.resolved_at IS NULL OR i.resolved_at >= FROM_UNIXTIME(?))
                             ORDER BY i.first_seen_at LIMIT 200");
        $s->execute(['circuit:' . $circuitId, $end, $start]);
        return array_map(fn($r) => ['id' => (int)$r['id'], 'status' => $r['status'], 'title' => $r['title'], 'occurrences' => (int)$r['occurrence_count'],
            'first_seen' => (int)$r['fs'], 'resolved_at' => $r['rs'] ? (int)$r['rs'] : null, 'ticket_state' => $r['ticket_state'], 'ticket_ref' => $r['ticket_ref']],
            $s->fetchAll(PDO::FETCH_ASSOC));
    }
}

if (!function_exists('circuit_correlation_view')) {
    /**
     * Provider correlation for the dashboard. With a customer id: that customer's circuits only (scope-checked). With
     * null and an unrestricted caller: anonymised counts across all customers. A restricted caller asking for null gets
     * an empty list, never another customer's data.
     */
    function circuit_correlation_view(?int $customerId, int $start, int $end, int $now, ?string $provider = null): array {
        $all = $customerId === null;
        if ($all && scope_customer_ids() !== null) { return []; }
        if (!$all && !scope_can_customer($customerId)) { return []; }
        $sql = 'SELECT id, provider FROM circuits WHERE is_active = 1' . ($all ? '' : ' AND customer_id = ?') . ' ORDER BY id LIMIT 500';
        $s = db()->prepare($sql);
        $s->execute($all ? [] : [$customerId]);
        $rows = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            if ($provider !== null && circuit_provider_key((string)$r['provider']) !== circuit_provider_key($provider)) { continue; }
            $c = circuit_get_scoped((int)$r['id']);
            if (!$c) { continue; }
            $snap = circuit_collect($c, $start, $end, $now);
            $rows[] = ['id' => (int)$c['id'], 'customer_id' => (int)$c['customer_id'], 'provider' => $c['provider'],
                       'episodes' => array_map(fn($e) => [$e['start'], $e['end']], $snap['episodes'])];
        }
        return circuit_correlate($rows, $all);
    }
}
