<?php
/**
 * Capacity forecasts from telemetry the manager already stores (roadmap lifecycle.capacity,
 * docs/LIFECYCLE_CAPACITY.md). Deliberately simple and honest:
 *
 *   - one value per local day (the day's peak), over a trailing window (default 90 days);
 *   - an ordinary least-squares line through those daily peaks;
 *   - never a forecast from fewer than CAPACITY_MIN_POINTS days with data (default 14): the answer is then
 *     "insufficient data", with how many days there are and how many are needed;
 *   - confidence from the fit (R squared) and the number of days: high (R2 >= 0.7 and >= 28 days), medium (R2 >= 0.4),
 *     else low. A low-confidence line is shown as such, not hidden and not promoted;
 *   - no forecast without a limit: CPU, memory and disk are percentages (limit 100); WAN throughput needs the circuit's
 *     plan speed (or the firewall's provisioned link speed); state table and VPN tunnels need a limit entered on the
 *     lifecycle page. The state table is not collected by the agent at all, so it always reads "not collected".
 */

require_once __DIR__ . '/reports/period.php';

if (!defined('CAPACITY_MIN_POINTS')) { define('CAPACITY_MIN_POINTS', 14); }

if (!function_exists('capacity_linear_fit')) {
    /** Least squares through [[x, y], ...]. @return array{slope:float, intercept:float, r2:?float} */
    function capacity_linear_fit(array $pts): array {
        $n = count($pts);
        $sx = $sy = $sxx = $sxy = 0.0;
        foreach ($pts as [$x, $y]) { $sx += $x; $sy += $y; $sxx += $x * $x; $sxy += $x * $y; }
        $den = $n * $sxx - $sx * $sx;
        if ($n < 2 || abs($den) < 1e-12) { return ['slope' => 0.0, 'intercept' => $n ? $sy / $n : 0.0, 'r2' => null]; }
        $slope = ($n * $sxy - $sx * $sy) / $den;
        $icpt = ($sy - $slope * $sx) / $n;
        $mean = $sy / $n; $ssTot = $ssRes = 0.0;
        foreach ($pts as [$x, $y]) { $ssTot += ($y - $mean) ** 2; $ssRes += ($y - ($icpt + $slope * $x)) ** 2; }
        return ['slope' => $slope, 'intercept' => $icpt, 'r2' => $ssTot > 0 ? max(0.0, 1 - $ssRes / $ssTot) : null];
    }
}

if (!function_exists('capacity_daily_peaks')) {
    /** One peak per local calendar day. @param array $samples [[ts, value], ...] @return array [[day_start_ts, peak], ...] */
    function capacity_daily_peaks(array $samples, string $tz): array {
        $z = report_tz($tz); $days = [];
        foreach ($samples as [$t, $v]) {
            if ($v === null) { continue; }
            $d = (new DateTimeImmutable('@' . (int)$t))->setTimezone($z)->setTime(0, 0)->getTimestamp();
            $days[$d] = max($days[$d] ?? -INF, (float)$v);
        }
        ksort($days);
        $out = [];
        foreach ($days as $d => $v) { $out[] = [$d, $v]; }
        return $out;
    }
}

if (!function_exists('capacity_forecast')) {
    /**
     * Trend and time-to-limit from daily peaks.
     *
     * @param array  $daily [[day_ts, value], ...]
     * @param ?float $limit the value that means "full" (100 for percentages); null = no forecast possible
     * @return array status: insufficient_data | no_limit | no_growth | at_limit | forecast | not_collected
     */
    function capacity_forecast(array $daily, ?float $limit, int $now, array $opt = []): array {
        $min = max(2, (int)($opt['min_points'] ?? CAPACITY_MIN_POINTS));
        $window = max(7, (int)($opt['window_days'] ?? 90));
        $warnPct = (float)($opt['warn_fraction'] ?? 0.8);
        $pts = array_values(array_filter($daily, fn($p) => $p[0] >= $now - $window * 86400 && $p[0] <= $now));
        $n = count($pts);
        $base = ['points' => $n, 'min_points' => $min, 'window_days' => $window, 'limit' => $limit, 'current' => $n ? end($pts)[1] : null];
        if (!empty($opt['not_collected'])) {
            return $base + ['status' => 'not_collected', 'message' => 'Not collected: the agent does not report this metric.'];
        }
        if ($n < $min) {
            return $base + ['status' => 'insufficient_data', 'message' => "Insufficient data: {$n} day(s) with data, at least {$min} needed. No forecast is made."];
        }
        $x0 = $pts[0][0];
        $fit = capacity_linear_fit(array_map(fn($p) => [($p[0] - $x0) / 86400, $p[1]], $pts));
        $daysNow = ($now - $x0) / 86400;
        $predNow = $fit['intercept'] + $fit['slope'] * $daysNow;
        $r2 = $fit['r2'];
        $conf = ($r2 !== null && $r2 >= 0.7 && $n >= 28) ? 'high' : (($r2 !== null && $r2 >= 0.4) ? 'medium' : 'low');
        $res = $base + ['slope_per_day' => round($fit['slope'], 6), 'r2' => $r2 === null ? null : round($r2, 4), 'confidence' => $conf,
                        'predicted_now' => round($predNow, 3), 'in_30_days' => round($predNow + 30 * $fit['slope'], 3)];
        if ($limit === null || $limit <= 0) {
            return $res + ['status' => 'no_limit', 'message' => 'Trend only: no capacity limit is known for this metric.'];
        }
        if (max($predNow, (float)$base['current']) >= $limit) {
            return $res + ['status' => 'at_limit', 'days_to_limit' => 0, 'message' => 'At or above the limit now.'];
        }
        if ($fit['slope'] <= 1e-9) {
            return $res + ['status' => 'no_growth', 'message' => 'No upward trend in the window.'];
        }
        $toLimit = ($limit - $predNow) / $fit['slope'];
        $toWarn = ($warnPct * $limit - $predNow) / $fit['slope'];
        return $res + ['status' => 'forecast', 'days_to_limit' => (int)ceil($toLimit), 'limit_date' => gmdate('Y-m-d', $now + (int)ceil($toLimit) * 86400),
                       'days_to_warn' => $toWarn <= 0 ? 0 : (int)ceil($toWarn),
                       'message' => sprintf('Linear trend reaches the limit in about %d day(s) (%s confidence, R2 %s, %d days).', (int)ceil($toLimit), $conf, $r2 === null ? 'n/a' : number_format($r2, 2), $n)];
    }
}

if (!function_exists('capacity_counter_rates')) {
    /**
     * Mbps from cumulative byte counters [[ts, bytes], ...]. A counter that goes backwards (reboot, wrap) or a gap over
     * an hour starts again rather than producing a spike.
     */
    function capacity_counter_rates(array $samples): array {
        $out = []; $prev = null;
        foreach ($samples as [$t, $b]) {
            if ($prev !== null) {
                $dt = $t - $prev[0]; $db = $b - $prev[1];
                if ($dt > 0 && $dt <= 3600 && $db >= 0) { $out[] = [$t, $db * 8 / $dt / 1e6]; }
            }
            $prev = [$t, $b];
        }
        return $out;
    }
}

if (!function_exists('capacity_vpn_daily')) {
    /** Daily peak of tunnels up, reconstructed from transitions [[ts, tunnel_key, to_state], ...] sorted by time. */
    function capacity_vpn_daily(array $events, string $tz): array {
        $state = []; $samples = [];
        foreach ($events as [$t, $k, $to]) {
            $state[$k] = $to === 'up';
            $samples[] = [$t, count(array_filter($state))];
        }
        return capacity_daily_peaks($samples, $tz);
    }
}

if (!function_exists('capacity_collect')) {
    /**
     * Forecasts for one firewall (scope already checked by the caller).
     * @param array $fw id, hostname, customer_id, wan_link_down_mbps, wan_link_up_mbps; $limits state_table_max, vpn_tunnel_max
     */
    function capacity_collect(array $fw, array $limits, int $now, string $tz, int $windowDays = 90): array {
        $id = (int)$fw['id']; $from = $now - $windowDays * 86400;
        $q = function (string $sql, array $p) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchAll(PDO::FETCH_NUM); };
        $sys = $q('SELECT UNIX_TIMESTAMP(recorded_at), cpu_percent, memory_percent, disk_percent FROM firewall_system_stats
                    WHERE firewall_id = ? AND recorded_at >= FROM_UNIXTIME(?) ORDER BY recorded_at', [$id, $from]);
        $col = fn(int $i) => array_map(fn($r) => [(int)$r[0], $r[$i] === null ? null : (float)$r[$i]], $sys);
        $opt = ['window_days' => $windowDays];
        $out = [
            'cpu' => ['label' => 'CPU', 'unit' => '%'] + capacity_forecast(capacity_daily_peaks($col(1), $tz), 100.0, $now, $opt),
            'memory' => ['label' => 'Memory', 'unit' => '%'] + capacity_forecast(capacity_daily_peaks($col(2), $tz), 100.0, $now, $opt),
            'disk' => ['label' => 'Disk', 'unit' => '%'] + capacity_forecast(capacity_daily_peaks($col(3), $tz), 100.0, $now, $opt),
        ];
        // WAN: per interface counters; the circuit plan speed wins over the firewall's provisioned link speed.
        $plan = $q('SELECT MAX(c.plan_down_mbps), MAX(c.plan_up_mbps) FROM circuit_links l JOIN circuits c ON c.id = l.circuit_id
                     WHERE l.firewall_id = ? AND c.is_active = 1 AND c.customer_id = ?', [$id, (int)$fw['customer_id']])[0] ?? [null, null];
        $down = $plan[0] ?: ($fw['wan_link_down_mbps'] ?? null); $up = $plan[1] ?: ($fw['wan_link_up_mbps'] ?? null);
        $tr = $q('SELECT UNIX_TIMESTAMP(recorded_at), wan_interface, bytes_in, bytes_out FROM firewall_traffic_stats
                   WHERE firewall_id = ? AND recorded_at >= FROM_UNIXTIME(?) ORDER BY wan_interface, recorded_at', [$id, $from]);
        $in = []; $outB = [];
        foreach ($tr as [$t, $if, $bi, $bo]) { $in[$if][] = [(int)$t, (float)$bi]; $outB[$if][] = [(int)$t, (float)$bo]; }
        $rin = []; $rout = [];
        foreach ($in as $if => $s) { $rin = array_merge($rin, capacity_counter_rates($s)); $rout = array_merge($rout, capacity_counter_rates($outB[$if])); }
        $out['wan_in'] = ['label' => 'WAN download', 'unit' => 'Mbps'] + capacity_forecast(capacity_daily_peaks($rin, $tz), $down ? (float)$down : null, $now, $opt);
        $out['wan_out'] = ['label' => 'WAN upload', 'unit' => 'Mbps'] + capacity_forecast(capacity_daily_peaks($rout, $tz), $up ? (float)$up : null, $now, $opt);
        $out['state_table'] = ['label' => 'State table', 'unit' => 'states']
            + capacity_forecast([], isset($limits['state_table_max']) ? (float)$limits['state_table_max'] : null, $now, $opt + ['not_collected' => true]);
        $ev = $q('SELECT UNIX_TIMESTAMP(occurred_at), CONCAT(vpn_type, "|", name), to_status FROM firewall_vpn_events
                   WHERE firewall_id = ? AND occurred_at >= FROM_UNIXTIME(?) ORDER BY occurred_at, id', [$id, $from]);
        $out['vpn'] = ['label' => 'VPN tunnels up', 'unit' => 'tunnels']
            + capacity_forecast(capacity_vpn_daily(array_map(fn($r) => [(int)$r[0], $r[1], $r[2]], $ev), $tz),
                                isset($limits['vpn_tunnel_max']) && $limits['vpn_tunnel_max'] ? (float)$limits['vpn_tunnel_max'] : null, $now, $opt);
        return $out;
    }
}
