<?php
/**
 * Circuit metric engine (roadmap circuits.inventory / circuits.sla_reports). Pure functions: no database, no clock, so
 * every rule can be tested with synthetic timelines (tests/circuits_test.php).
 *
 * A circuit's time is split into exactly one class per second, in this order of precedence:
 *
 *   1. manager_gap          the manager collected nothing from ANY firewall (report_manager_gaps(), needs two or more
 *                           reporting firewalls); never blamed on the carrier or the customer.
 *   2. planned_maintenance  unhealthy time inside a maintenance window for a linked firewall, its site or customer.
 *   3. device_outage        every linked firewall was silent for at least T_out while the manager was demonstrably
 *                           alive (report_availability() "confirmed outage"). With a single WAN path a carrier failure
 *                           looks exactly like this, so it is excluded from the carrier figure and named in the
 *                           uncertainty statement (with a worst-case availability that counts it).
 *   4. probable_carrier     the mapped gateway was down on every linked firewall that was still checking in (so the
 *                           firewall reached the manager over another path). "Probable": the gateway monitor pings a
 *                           monitor address, so a dead monitor IP or an upstream fault beyond the carrier look the same.
 *   5. degraded             gateway loss or delay while checking in (counted as available, shown separately).
 *   6. up                   checking in, gateway not down.
 *   7. unknown              everything else: no data, before enrolment, missed check-ins with no gateway evidence.
 *
 * SLA math (circuit_sla()):
 *   excluded      = manager_gap + planned_maintenance + device_outage + unknown + carrier episodes shorter than the
 *                   contract minimum
 *   measurable    = period - excluded           (= up + degraded + counted carrier downtime)
 *   availability  = (measurable - downtime) / measurable,   null when measurable = 0
 *   allowed       = (1 - SLA%) x measurable;    breach when availability < SLA%
 */

require_once __DIR__ . '/../reports/metrics.php';
require_once __DIR__ . '/../reports/period.php';

if (!function_exists('circuit_classes')) {
    /** Class key => label, in precedence order. */
    function circuit_classes(): array {
        return [
            'manager_gap' => 'Manager / probe gap', 'planned_maintenance' => 'Planned maintenance',
            'device_outage' => 'Device outage', 'probable_carrier' => 'Probable carrier failure',
            'degraded' => 'Degraded (loss or delay)', 'up' => 'Up', 'unknown' => 'Unknown / not observed',
        ];
    }
}

if (!function_exists('circuit_gateway_intervals')) {
    /**
     * Down and degraded intervals of one gateway from its transition log.
     *
     * @param array $events [[ts, to_state], ...] sorted, states 'up'|'down'|'degraded'|null (report_gateway_state())
     * @param ?string $before state from the last event before the window, if any
     * @return array{observed:bool, down:array, degraded:array}
     */
    function circuit_gateway_intervals(array $events, ?string $before, int $ws, int $we): array {
        $state = $before;
        $out = ['observed' => $before !== null || $events !== [], 'down' => [], 'degraded' => []];
        $t = $ws;
        foreach ($events as [$ts, $to]) {
            if ($ts < $ws) { $state = $to; continue; }
            if ($ts >= $we) { break; }
            if ($state === 'down' || $state === 'degraded') { $out[$state][] = [$t, $ts]; }
            $state = $to; $t = $ts;
        }
        if ($state === 'down' || $state === 'degraded') { $out[$state][] = [$t, $we]; }
        $out['down'] = report_iv_merge($out['down']);
        $out['degraded'] = report_iv_merge($out['degraded']);
        return $out;
    }
}

if (!function_exists('circuit_link_liveness')) {
    /**
     * From one firewall's report_availability() result: when it was alive (up or a short missed check-in) and when
     * it was confirmed silent.
     * @return array{alive:array, silent:array, mgr:array, window:array{0:int,1:int}}
     */
    function circuit_link_liveness(array $avail, int $start, int $we): array {
        $ws = $start + (int)$avail['not_enrolled'];
        $notAlive = []; $silent = []; $mgr = [];
        foreach ($avail['events'] as $e) {
            $iv = [(int)$e['start'], (int)$e['end']];
            if ($e['class'] !== 'missed_checkin') { $notAlive[] = $iv; }
            if ($e['class'] === 'confirmed_outage') { $silent[] = $iv; }
            if ($e['class'] === 'monitoring_gap') { $mgr[] = $iv; }
        }
        $win = $we > $ws ? [[$ws, $we]] : [];
        return ['alive' => report_iv_subtract($win, $notAlive), 'silent' => report_iv_merge($silent),
                'mgr' => report_iv_merge($mgr), 'window' => [$ws, max($ws, $we)]];
    }
}

if (!function_exists('circuit_intersect_all')) {
    function circuit_intersect_all(array $sets): array {
        if (!$sets) { return []; }
        $acc = report_iv_merge(array_shift($sets));
        foreach ($sets as $s) { $acc = report_iv_intersect($acc, $s); }
        return $acc;
    }
}

if (!function_exists('circuit_classify')) {
    /**
     * Classify a circuit's window.
     *
     * @param array $in start, end, now, links: [[avail => report_availability() result, gateway => ?circuit_gateway_intervals()]],
     *                  maintenance: [[s,e]...] union of applicable windows, min_outage: seconds (contract exclusion)
     * @return array{classes:array<string,array>, seconds:array<string,int>, episodes:array, short_excluded:array, gateway_observed:bool, window:array}
     */
    function circuit_classify(array $in): array {
        $start = (int)$in['start']; $end = (int)$in['end'];
        $we = max($start, min($end, (int)($in['now'] ?? $end)));
        $W = $we > $start ? [[$start, $we]] : [];
        $aliveAll = []; $silentSets = []; $mgr = []; $aliveMapped = []; $healthyMapped = []; $degMapped = [];
        $mappedLinks = 0;
        foreach ($in['links'] as $l) {
            $lv = circuit_link_liveness($l['avail'], $start, $we);
            $aliveAll = array_merge($aliveAll, $lv['alive']);
            $silentSets[] = $lv['silent'];
            $mgr = array_merge($mgr, $lv['mgr']);
            $g = $l['gateway'] ?? null;
            if ($g !== null && $g['observed']) {
                $mappedLinks++;
                $aliveMapped = array_merge($aliveMapped, $lv['alive']);
                $healthyMapped = array_merge($healthyMapped, report_iv_subtract($lv['alive'], $g['down']));
                $degMapped = array_merge($degMapped, report_iv_intersect($lv['alive'], $g['degraded']));
            }
        }
        $alive = report_iv_merge($aliveAll);
        $mgr = report_iv_merge($mgr);
        $device = report_iv_subtract(circuit_intersect_all($silentSets), $mgr);
        $carrier = report_iv_subtract(report_iv_merge($aliveMapped), $healthyMapped);
        $degraded = report_iv_subtract(report_iv_merge($degMapped), $carrier);
        $maint = report_iv_clip(report_iv_merge($in['maintenance'] ?? []), $start, $we);

        $c = [];
        $c['manager_gap'] = report_iv_clip($mgr, $start, $we);
        $healthy = report_iv_subtract(report_iv_subtract($alive, $carrier), $degraded);
        $c['planned_maintenance'] = report_iv_subtract(report_iv_intersect($maint, report_iv_subtract($W, $healthy)), $c['manager_gap']);
        $taken = array_merge($c['manager_gap'], $c['planned_maintenance']);
        $c['device_outage'] = report_iv_subtract($device, $taken);
        $taken = array_merge($taken, $c['device_outage']);
        $c['probable_carrier'] = report_iv_subtract($carrier, $taken);
        $taken = array_merge($taken, $c['probable_carrier']);
        $c['degraded'] = report_iv_subtract($degraded, $taken);
        $taken = array_merge($taken, $c['degraded']);
        $c['up'] = report_iv_subtract($healthy, $taken);
        $taken = array_merge($taken, $c['up']);
        $c['unknown'] = report_iv_subtract($W, $taken);

        // Contract exclusion: carrier episodes shorter than the minimum are not counted.
        $min = max(0, (int)($in['min_outage'] ?? 0));
        $episodes = []; $short = [];
        foreach ($c['probable_carrier'] as $iv) {
            if ($min > 0 && ($iv[1] - $iv[0]) < $min) { $short[] = $iv; } else { $episodes[] = $iv; }
        }
        $sec = [];
        foreach ($c as $k => $iv) { $sec[$k] = report_iv_sum($iv); }
        $sec['short_excluded'] = report_iv_sum($short);
        $sec['future'] = $end - $we;
        $sec['period'] = $we - $start;
        return ['classes' => $c, 'seconds' => $sec, 'episodes' => $episodes, 'short_excluded' => $short,
                'gateway_observed' => $mappedLinks > 0, 'window' => [$start, $we, $end]];
    }
}

if (!function_exists('circuit_sla')) {
    /**
     * Downtime math for one classified window. Every step is returned so the report can print it.
     *
     * @param ?float $slaPct contracted availability in percent (e.g. 99.9), null when no SLA is recorded
     */
    function circuit_sla(array $cls, ?float $slaPct): array {
        $s = $cls['seconds'];
        $downtime = $s['probable_carrier'] - $s['short_excluded'];
        $excluded = $s['manager_gap'] + $s['planned_maintenance'] + $s['device_outage'] + $s['unknown'] + $s['short_excluded'];
        $measurable = $s['period'] - $excluded;
        $avail = $measurable > 0 ? ($measurable - $downtime) / $measurable : null;
        // Worst case: every device outage was really the carrier (single WAN path).
        $wcMeas = $measurable + $s['device_outage'];
        $worst = $wcMeas > 0 ? ($wcMeas - $downtime - $s['device_outage']) / $wcMeas : null;
        $out = [
            'period' => $s['period'], 'excluded' => $excluded, 'measurable' => $measurable, 'downtime' => $downtime,
            'excluded_parts' => ['manager_gap' => $s['manager_gap'], 'planned_maintenance' => $s['planned_maintenance'],
                                 'device_outage' => $s['device_outage'], 'unknown' => $s['unknown'], 'short_outages' => $s['short_excluded']],
            'availability' => $avail, 'availability_worst_case' => $worst,
            'sla_pct' => $slaPct, 'allowed_downtime' => null, 'breach' => null, 'shortfall' => null,
            'coverage' => $s['period'] > 0 ? 1 - ($s['manager_gap'] + $s['unknown']) / $s['period'] : null,
        ];
        if ($slaPct !== null && $measurable > 0) {
            // Integer arithmetic in parts per million (the SLA has at most four decimals), so 99.9% of 2,592,000 s allows
            // exactly 2,592 s and not 2,591 through floating-point rounding.
            $ppm = (int)round((100 - $slaPct) * 10000);
            $out['allowed_downtime'] = intdiv($measurable * $ppm, 1000000);
            $out['breach'] = $downtime * 1000000 > $measurable * $ppm;
            $out['shortfall'] = max(0, $downtime - $out['allowed_downtime']);
        }
        $out['formula'] = sprintf(
            'measurable = %d - (%d manager gap + %d maintenance + %d device outage + %d unknown + %d short outages) = %d s; '
            . 'availability = (%d - %d) / %d = %s',
            $s['period'], $s['manager_gap'], $s['planned_maintenance'], $s['device_outage'], $s['unknown'], $s['short_excluded'],
            $measurable, $measurable, $downtime, max(1, $measurable), $avail === null ? 'n/a' : number_format($avail * 100, 4, '.', '') . '%');
        return $out;
    }
}

if (!function_exists('circuit_sla_window')) {
    /** The SLA measurement window (month / quarter / year) containing $now, in the circuit's local time zone. */
    function circuit_sla_window(string $window, string $tz, int $now): array {
        $z = report_tz($tz);
        $d = (new DateTimeImmutable('@' . $now))->setTimezone($z);
        $y = (int)$d->format('Y'); $m = (int)$d->format('n');
        switch ($window) {
            case 'year': $s = $d->setDate($y, 1, 1)->setTime(0, 0); $e = $s->modify('+1 year'); break;
            case 'quarter': $s = $d->setDate($y, intdiv($m - 1, 3) * 3 + 1, 1)->setTime(0, 0); $e = $s->modify('+3 months'); break;
            default: $s = $d->setDate($y, $m, 1)->setTime(0, 0); $e = $s->modify('+1 month');
        }
        return ['start' => $s->getTimestamp(), 'end' => $e->getTimestamp(), 'timezone' => $z->getName(),
                'label' => $s->format('Y-m-d') . ' to ' . $e->modify('-1 day')->format('Y-m-d')];
    }
}

if (!function_exists('circuit_fmt_local')) {
    /** "2026-03-08 03:00:00 EDT (-04:00)": local wall time with its abbreviation and offset, DST-correct per instant. */
    function circuit_fmt_local(int $ts, string $tz): string {
        return (new DateTimeImmutable('@' . $ts))->setTimezone(report_tz($tz))->format('Y-m-d H:i:s T (P)');
    }
    function circuit_fmt_utc(int $ts): string {
        return gmdate('Y-m-d H:i:s', $ts) . ' UTC';
    }
}

if (!function_exists('circuit_provider_key')) {
    /** Provider names compared case- and punctuation-insensitively ("Acme Fiber, Inc." = "acme fiber inc"). */
    function circuit_provider_key(string $p): string {
        return trim((string)preg_replace('/[^a-z0-9]+/', ' ', strtolower($p)));
    }
}

if (!function_exists('circuit_correlate')) {
    /**
     * Times when two or more circuits of the same provider had a probable carrier failure at once.
     *
     * @param array $circuits [[id, customer_id, provider, episodes => [[s,e]...]], ...] already limited to what the
     *                        caller may see
     * @param bool  $anonymous aggregate across customers: provider, window count and the NUMBER of customers and
     *                         circuits only, never an id or name (staff with all-customer scope)
     */
    function circuit_correlate(array $circuits, bool $anonymous = false): array {
        $byProv = [];
        foreach ($circuits as $c) {
            $byProv[circuit_provider_key((string)$c['provider'])][] = $c;
        }
        $out = [];
        foreach ($byProv as $pk => $list) {
            if (count($list) < 2 || $pk === '') { continue; }
            $points = [];
            foreach ($list as $c) {
                foreach (report_iv_merge($c['episodes']) as [$s, $e]) {
                    $points[] = [$s, 1, $c]; $points[] = [$e, -1, $c];
                }
            }
            usort($points, fn($a, $b) => $a[0] <=> $b[0] ?: $a[1] <=> $b[1]);
            $active = []; $windows = []; $open = null;
            foreach ($points as [$t, $d, $c]) {
                $k = (int)$c['id'];
                if ($d > 0) { $active[$k] = $c; } else { unset($active[$k]); }
                if (count($active) >= 2 && $open === null) { $open = ['start' => $t, 'members' => $active]; }
                elseif (count($active) >= 2) { $open['members'] += $active; }
                elseif ($open !== null) { $open['end'] = $t; $windows[] = $open; $open = null; }
            }
            if (!$windows) { continue; }
            $row = ['provider' => (string)$list[0]['provider'], 'windows' => count($windows)];
            if ($anonymous) {
                $cust = []; $circ = [];
                foreach ($windows as $w) { foreach ($w['members'] as $m) { $cust[(int)$m['customer_id']] = 1; $circ[(int)$m['id']] = 1; } }
                $row += ['customers' => count($cust), 'circuits' => count($circ),
                         'seconds' => array_sum(array_map(fn($w) => $w['end'] - $w['start'], $windows))];
            } else {
                $row['detail'] = array_map(fn($w) => ['start' => $w['start'], 'end' => $w['end'],
                    'circuit_ids' => array_values(array_map('intval', array_keys($w['members'])))], $windows);
            }
            $out[] = $row;
        }
        return $out;
    }
}
