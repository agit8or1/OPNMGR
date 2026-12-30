<?php
/**
 * One incident per outage (roadmap circuits.inventory, docs/CIRCUITS.md "Incidents and tickets").
 *
 * A probable carrier failure raises circuit.outage on the circuit's primary firewall with object key circuit:<id>
 * through the ordinary incident engine (alert_raise), so it is deduplicated, suppressed during maintenance and routed to
 * ClientSt0r by the existing integration path (incident.opened / .resolved events, integration_ticket_links with ticket
 * status sync). Nothing here talks to an integration directly.
 *
 * Reconnects do not duplicate: when the gateway comes back the incident stays open for a hold-down
 * (circuit_flap_hold_seconds, default 600). Losing it again inside the hold-down counts a flap on the same incident;
 * only a recovery that lasts the whole hold-down resolves it. Every evaluation while down is a sighting
 * (alert_incidents.occurrence_count). Opt-in: nothing is raised without an alert policy row for circuit.outage with a
 * threshold in minutes (how long the failure must last first; 0 = at once).
 */

require_once __DIR__ . '/circuits.php';
require_once __DIR__ . '/../reports/collect.php';   // report_gateway_state(), report_thresholds()
require_once __DIR__ . '/../alerting.php';
require_once __DIR__ . '/../alert_policy.php';

if (!function_exists('circuit_current_state')) {
    /**
     * The circuit's state now from current gateway status and check-in freshness.
     * @return array{state:string, evidence:array, primary_fw:?int}  state: down | up | silent | unobserved | unlinked
     */
    function circuit_current_state(array $circuit, int $now): array {
        $links = circuit_links($circuit);
        if (!$links) { return ['state' => 'unlinked', 'evidence' => [], 'primary_fw' => null]; }
        $fresh = 0; $mapped = 0; $down = 0; $ev = [];
        foreach ($links as $l) {
            $th = report_thresholds((int)($l['checkin_interval'] ?? 180), (int)($l['offline_alert_threshold'] ?? 300));
            $isFresh = $l['last_checkin_ts'] && ($now - (int)$l['last_checkin_ts']) < $th['t_out'];
            $gwState = null;
            if ($isFresh && (string)$l['gateway_name'] !== '') {
                $s = db()->prepare('SELECT status, loss_percent FROM firewall_gateways WHERE firewall_id = ? AND name = ?');
                $s->execute([(int)$l['firewall_id'], $l['gateway_name']]);
                $g = $s->fetch(PDO::FETCH_ASSOC);
                $gwState = $g ? report_gateway_state($g['status']) : null;
                if ($gwState !== null) { $mapped++; if ($gwState === 'down') { $down++; } }
            }
            $fresh += $isFresh ? 1 : 0;
            $ev[] = ['firewall_id' => (int)$l['firewall_id'], 'checking_in' => (bool)$isFresh, 'gateway' => $l['gateway_name'], 'gateway_state' => $gwState];
        }
        $state = $fresh === 0 ? 'silent' : ($mapped === 0 ? 'unobserved' : ($down === $mapped ? 'down' : 'up'));
        return ['state' => $state, 'evidence' => $ev, 'primary_fw' => (int)$links[0]['firewall_id']];
    }
}

if (!function_exists('circuit_incident_sync')) {
    /**
     * Advance the outage state machine for one circuit and raise / resolve its incident.
     *
     * @param ?callable $raise   fn(string $type, array $opts): mixed   (default alert_raise; the evaluator passes its own)
     * @param ?callable $resolve fn(string $type, int $fw, string $key, string $reason): mixed (default alert_resolve)
     * @return string action: off | none | pending | raised | flap | recovering | resolved | hold
     */
    function circuit_incident_sync(array $circuit, int $now, ?callable $raise = null, ?callable $resolve = null): string {
        $raise ??= fn(string $t, array $o) => alert_raise($t, $o);
        $resolve ??= fn(string $t, int $f, string $k, string $r) => alert_resolve($t, $f, $k, $r);
        $cur = circuit_current_state($circuit, $now);
        $key = 'circuit:' . (int)$circuit['id'];
        $fw = $cur['primary_fw'];
        if ($fw === null) { return 'none'; }
        $threshold = alert_policy_opt_in_threshold('circuit.outage', $fw, $key);
        $row = db()->prepare('SELECT UNIX_TIMESTAMP(outage_down_since) d, UNIX_TIMESTAMP(outage_clear_since) c, outage_flaps f FROM circuits WHERE id = ?');
        $row->execute([(int)$circuit['id']]);
        [$downSince, $clearSince, $flaps] = $row->fetch(PDO::FETCH_NUM) ?: [null, null, 0];
        $set = function (?int $d, ?int $c, int $f) use ($circuit) {
            db()->prepare('UPDATE circuits SET outage_down_since = IF(? IS NULL, NULL, FROM_UNIXTIME(?)), outage_clear_since = IF(? IS NULL, NULL, FROM_UNIXTIME(?)), outage_flaps = ? WHERE id = ?')
                ->execute([$d, $d, $c, $c, $f, (int)$circuit['id']]);
        };
        if ($threshold === null) {
            if ($downSince !== null) { $set(null, null, 0); }
            $resolve('circuit.outage', $fw, $key, 'circuit outage alerting is off');
            return 'off';
        }
        if ($cur['state'] === 'down') {
            $action = 'pending';
            if ($downSince === null) { $downSince = $now; $flaps = 0; }
            elseif ($clearSince !== null) { $flaps++; $action = 'flap'; }
            $set((int)$downSince, null, (int)$flaps);
            if ($now - (int)$downSince >= (int)round($threshold * 60)) {
                $raise('circuit.outage', ['firewall_id' => $fw, 'object_key' => $key,
                    'title' => mb_substr('Probable carrier failure: ' . $circuit['provider'] . ' / ' . $circuit['name'], 0, 255),
                    'detail' => 'Mapped gateway down on every linked firewall that is still checking in (probable, not proven: the gateway monitor address may be at fault). Reconnects inside the hold-down: ' . (int)$flaps . '.',
                    'metadata' => ['circuit_id' => (int)$circuit['id'], 'provider' => $circuit['provider'], 'down_since' => (int)$downSince,
                                   'reconnects' => (int)$flaps, 'evidence' => $cur['evidence']]]);
                return $action === 'flap' ? 'flap' : 'raised';
            }
            return $action;
        }
        if ($cur['state'] !== 'up' || $downSince === null) {
            return $downSince === null ? 'none' : 'hold';   // silent / unobserved: neither proof of recovery nor of failure
        }
        $hold = max(0, (int)alert_setting('circuit_flap_hold_seconds', 600));
        if ($clearSince === null) { $clearSince = $now; $set((int)$downSince, $now, (int)$flaps); }
        if ($now - (int)$clearSince >= $hold) {
            $set(null, null, 0);
            $resolve('circuit.outage', $fw, $key, 'gateway up for ' . ($now - (int)$clearSince) . ' s after ' . (int)$flaps . ' reconnect(s)');
            return 'resolved';
        }
        return 'recovering';
    }
}

if (!function_exists('circuit_incidents_evaluate')) {
    /** Evaluate every active, linked circuit (cron/evaluate_alerts.php). @return array<string,int> action counts */
    function circuit_incidents_evaluate(int $now, ?callable $raise = null, ?callable $resolve = null): array {
        $counts = [];
        try {
            $ids = db()->query('SELECT DISTINCT c.id FROM circuits c JOIN circuit_links l ON l.circuit_id = c.id WHERE c.is_active = 1 ORDER BY c.id')->fetchAll(PDO::FETCH_COLUMN);
        } catch (Throwable $e) {
            return ['error' => 1];   // before migration 0098
        }
        foreach ($ids as $id) {
            $c = circuit_get_scoped((int)$id, null);
            if (!$c) { continue; }
            $a = circuit_incident_sync($c, $now, $raise, $resolve);
            $counts[$a] = ($counts[$a] ?? 0) + 1;
        }
        return $counts;
    }
}
