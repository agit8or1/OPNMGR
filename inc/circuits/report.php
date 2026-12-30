<?php
/**
 * ISP dispute report (roadmap circuits.sla_reports, docs/CIRCUITS.md "Dispute reports"): HTML and CSV built only from a
 * circuit snapshot (inc/circuits/collect.php). Every time is printed in UTC and in the circuit's local time zone with
 * its offset (correct across DST); every outage carries its raw sample references (gateway event ids, heartbeat row id
 * ranges); the downtime math, the exclusions, SLA breaches and an uncertainty statement are always included.
 *
 * Kept reports use the customer-report file store (report_store_file(): exclusive create, read-only, SHA-256 checked
 * on every download) and a circuit_reports row; the snapshot hash covers the numbers the files were made from.
 */

require_once __DIR__ . '/collect.php';
require_once __DIR__ . '/../reports/render.php';
require_once __DIR__ . '/../reports/store.php';

if (!function_exists('circuit_report_uncertainty')) {
    /** Plain statements of what the figures cannot prove, built from the snapshot. */
    function circuit_report_uncertainty(array $s): array {
        $sec = $s['seconds']; $sla = $s['sla'];
        $tMiss = max(array_map(fn($l) => (int)$l['thresholds']['t_miss'], $s['links'] ?: [['thresholds' => ['t_miss' => 450]]]));
        $u = [];
        $u[] = 'Carrier failures are probable, not proven: they are inferred from the firewall gateway monitor (pings to a monitor address) while the firewall kept reporting over another path. A dead monitor address or a fault beyond the provider looks the same.';
        $u[] = "Start and end times are accurate to the check-in and gateway sampling interval (about {$tMiss} s at worst).";
        if ($sec['device_outage'] > 0) {
            $u[] = sprintf('The firewall(s) were silent for %s while the manager was working. With a single WAN path this may also have been the carrier; it is excluded from the carrier figure. Counting it as carrier downtime gives a worst-case availability of %s.',
                report_fmt_duration($sec['device_outage']), report_fmt_pct($sla['availability_worst_case'], 4));
        }
        if ($sec['manager_gap'] > 0) { $u[] = 'The manager itself collected nothing for ' . report_fmt_duration($sec['manager_gap']) . '; that time is excluded and says nothing about the circuit.'; }
        if (!$s['manager_gap_trusted']) { $u[] = 'Fewer than two firewalls reported in the period, so a manager outage cannot be told apart from a firewall outage; such time is unknown.'; }
        if ($sec['unknown'] > 0) { $u[] = report_fmt_duration($sec['unknown']) . ' could not be classified (no data, before enrolment, or no gateway evidence) and is excluded.'; }
        if (!$s['gateway_observed']) { $u[] = 'No gateway is mapped or no gateway status was ever recorded for this circuit: carrier failures cannot be detected and none are reported.'; }
        $u[] = 'Telemetry older than the retention period (telemetry_retention_days, default 90) is pruned; periods before it are unknown, not up.';
        return $u;
    }
}

if (!function_exists('circuit_report_html')) {
    function circuit_report_html(array $s, string $snapshotSha): string {
        $h = 'report_h';
        $c = $s['circuit']; $tz = $s['period']['timezone']; $sla = $s['sla']; $sec = $s['seconds'];
        $both = fn(int $t) => $h(circuit_fmt_utc($t)) . '<br><span class="muted">' . $h(circuit_fmt_local($t, $tz)) . '</span>';
        $dur = fn($x) => $h(report_fmt_duration((int)$x)) . ' <span class="muted">(' . (int)$x . ' s)</span>';
        $title = 'ISP dispute report: ' . $c['provider'] . ' / ' . $c['name'];
        $o = report_html_head($title);
        $o .= '<h1>' . $h($title) . '</h1><div class="muted">' . $h($c['customer_name'] ?? '') . ($c['site_name'] ? ' / ' . $h($c['site_name']) : '')
            . ' &middot; account ' . $h($c['account_ref'] ?: 'n/a') . '</div>';
        $o .= '<p>Period: ' . $both($s['period']['start']) . ' to ' . $both($s['period']['end']) . ' (site time zone ' . $h($tz) . ')'
            . ($s['period']['observed_end'] < $s['period']['end'] ? '<br><span class="na">The period has not ended; figures cover the time up to generation only.</span>' : '') . '</p>';

        $o .= '<h2>Contract and SLA terms</h2><table><tbody>';
        $rows = ['Plan' => ($c['plan_down_mbps'] ?? '?') . ' / ' . ($c['plan_up_mbps'] ?? '?') . ' Mbps (down / up)',
                 'Recurring cost' => $c['monthly_cost'] !== null ? number_format((float)$c['monthly_cost'], 2) . ' ' . $c['currency'] . ' per month' : 'not recorded',
                 'Contract' => ($c['contract_start'] ?: '?') . ' to ' . ($c['contract_end'] ?: '?'),
                 'SLA availability' => $c['sla_availability_pct'] !== null ? rtrim(rtrim((string)$c['sla_availability_pct'], '0'), '.') . '% per ' . $c['sla_window'] : 'no SLA recorded',
                 'Contract minimum outage' => (int)$c['sla_min_outage_minutes'] . ' minute(s); shorter outages are excluded',
                 'Contract exclusions' => $c['sla_exclusions'] ?: 'none recorded'];
        foreach ($rows as $k => $v) { $o .= '<tr><th>' . $h($k) . '</th><td>' . nl2br($h($v)) . '</td></tr>'; }
        $o .= '</tbody></table>';

        $verdict = $sla['breach'] === null ? 'Not assessed (no SLA recorded or nothing measurable)' : ($sla['breach'] ? 'SLA BREACHED' : 'SLA met');
        $o .= '<h2>Result</h2><table><tbody>'
            . '<tr><th>Observed availability</th><td>' . $h(report_fmt_pct($sla['availability'], 4)) . '</td></tr>'
            . '<tr><th>Verdict</th><td>' . $h($verdict) . '</td></tr>'
            . '<tr><th>Counted carrier downtime</th><td>' . $dur($sla['downtime']) . ' in ' . count($s['episodes']) . ' outage(s)</td></tr>'
            . '<tr><th>Allowed downtime</th><td>' . ($sla['allowed_downtime'] === null ? 'n/a' : $dur($sla['allowed_downtime'])) . '</td></tr>'
            . '<tr><th>Shortfall</th><td>' . ($sla['shortfall'] === null ? 'n/a' : $dur($sla['shortfall'])) . '</td></tr>'
            . '<tr><th>Worst case (device outages counted as carrier)</th><td>' . $h(report_fmt_pct($sla['availability_worst_case'], 4)) . '</td></tr>'
            . '<tr><th>Monitoring coverage</th><td>' . $h(report_fmt_pct($sla['coverage'], 2)) . '</td></tr>'
            . '<tr><th>Failovers (gateway down while the firewall kept reporting)</th><td>' . (int)$s['failovers'] . '</td></tr></tbody></table>';

        $o .= '<h2>Downtime math</h2><table><thead><tr><th>Item</th><th class="num">Seconds</th><th>Duration</th></tr></thead><tbody>';
        $math = ['Period observed' => $sla['period'], '- manager / probe gap' => $sec['manager_gap'], '- planned maintenance' => $sec['planned_maintenance'],
                 '- device outage (not attributed)' => $sec['device_outage'], '- unknown / not observed' => $sec['unknown'],
                 '- carrier outages shorter than the contract minimum' => $sec['short_excluded'], '= measurable' => $sla['measurable'],
                 'counted carrier downtime' => $sla['downtime'], 'degraded (loss or delay, counted as available)' => $sec['degraded']];
        foreach ($math as $k => $v) { $o .= '<tr><td>' . $h($k) . '</td><td class="num">' . (int)$v . '</td><td>' . $h(report_fmt_duration((int)$v)) . '</td></tr>'; }
        $o .= '</tbody></table><div class="note">' . $h($sla['formula']) . '</div>';

        $o .= '<h2>Outages counted against the provider</h2>';
        $o .= circuit_report_episode_table($s['episodes'], $both, $dur);
        if ($s['short_excluded']) {
            $o .= '<h3>Excluded: shorter than the contract minimum</h3><table><thead><tr><th>Start</th><th>End</th><th>Duration</th></tr></thead><tbody>';
            foreach ($s['short_excluded'] as $e) { $o .= '<tr><td>' . $both($e['start']) . '</td><td>' . $both($e['end']) . '</td><td>' . $dur($e['end'] - $e['start']) . '</td></tr>'; }
            $o .= '</tbody></table>';
        }
        $o .= '<h2>Other classified time</h2>';
        $labels = circuit_classes();
        $other = array_values(array_filter($s['timeline'], fn($t) => $t['class'] !== 'probable_carrier'));
        if (!$other) { $o .= '<p class="muted">None.</p>'; }
        else {
            $o .= '<table><thead><tr><th>Class</th><th>Start</th><th>End</th><th>Duration</th></tr></thead><tbody>';
            foreach ($other as $t) { $o .= '<tr><td>' . $h($labels[$t['class']] ?? $t['class']) . '</td><td>' . $both($t['start']) . '</td><td>' . $both($t['end']) . '</td><td>' . $dur($t['end'] - $t['start']) . '</td></tr>'; }
            $o .= '</tbody></table>';
        }
        if ($s['maintenance']) {
            $o .= '<h3>Maintenance windows</h3><table><thead><tr><th>Window</th><th>Start</th><th>End</th><th>Reason</th></tr></thead><tbody>';
            foreach ($s['maintenance'] as $m) { $o .= '<tr><td>#' . (int)$m['id'] . ' (' . $h($m['scope']) . ')</td><td>' . $both($m['start']) . '</td><td>' . $both($m['end']) . '</td><td>' . $h($m['reason']) . '</td></tr>'; }
            $o .= '</tbody></table>';
        }
        $o .= circuit_report_measurements_html($s, $both);
        $o .= '<h2>Uncertainty</h2><ul>';
        foreach (circuit_report_uncertainty($s) as $u) { $o .= '<li>' . $h($u) . '</li>'; }
        $o .= '</ul><h2>Method and provenance</h2><p class="muted">Classes in precedence order: ' . $h(implode(', ', array_values($labels))) . '. Sources: '
            . $h(implode(', ', $s['sources'])) . '. Snapshot SHA-256: <code>' . $h($snapshotSha) . '</code>. Generated ' . $h(circuit_fmt_utc((int)$s['generated_at'])) . '.</p>';
        return $o . '</body></html>';
    }
}

if (!function_exists('circuit_report_episode_table')) {
    function circuit_report_episode_table(array $episodes, callable $both, callable $dur): string {
        $h = 'report_h';
        if (!$episodes) { return '<p>No probable carrier failure was observed in the period.</p>'; }
        $o = '<table><thead><tr><th>#</th><th>Start</th><th>End</th><th>Duration</th><th>Raw samples</th></tr></thead><tbody>';
        foreach ($episodes as $i => $e) {
            $refs = [];
            foreach ($e['evidence']['gateway_event_ids'] as $g) {
                $refs[] = 'firewall_gateway_events #' . (int)$g['id'] . ' (fw ' . (int)$g['firewall_id'] . ', ' . $g['to'] . ($g['loss'] !== null ? ', loss ' . $g['loss'] . '%' : '') . ')';
            }
            foreach ($e['evidence']['heartbeats'] as $hb) {
                $refs[] = $hb['table'] . ' #' . $hb['first_id'] . '-#' . $hb['last_id'] . ' (' . $hb['count'] . ' check-ins from fw ' . $hb['firewall_id'] . ')';
            }
            $o .= '<tr><td>' . ($i + 1) . '</td><td>' . $both($e['start']) . '</td><td>' . $both($e['end']) . '</td><td>' . $dur($e['seconds']) . '</td><td>'
                . ($refs ? implode('<br>', array_map($h, $refs)) : '<span class="na">none kept</span>') . '</td></tr>';
        }
        return $o . '</tbody></table>';
    }
}

if (!function_exists('circuit_report_measurements_html')) {
    function circuit_report_measurements_html(array $s, callable $both): string {
        $h = 'report_h';
        $sp = $s['series']['speed']; $c = $s['circuit'];
        $o = '<h2>Speed tests against the plan</h2>';
        if (!$sp) { $o .= '<p class="muted">No completed speed test in the period.</p>'; }
        else {
            $d = report_stats(array_values(array_filter(array_column($sp, 'down'), fn($v) => $v !== null)));
            $u = report_stats(array_values(array_filter(array_column($sp, 'up'), fn($v) => $v !== null)));
            $pct = fn($v, $p) => ($v === null || !$p) ? 'n/a' : number_format($v / $p * 100, 1) . '% of plan';
            $o .= '<p>' . count($sp) . ' test(s). Download median ' . $h(number_format((float)$d['p50'], 1)) . ' Mbps (' . $h($pct($d['p50'], $c['plan_down_mbps'])) . '), upload median '
                . $h(number_format((float)$u['p50'], 1)) . ' Mbps (' . $h($pct($u['p50'], $c['plan_up_mbps'])) . ').</p>';
            $o .= '<table><thead><tr><th>Sample</th><th>Time</th><th class="num">Down</th><th class="num">Up</th><th class="num">Ping</th><th class="num">Jitter</th><th class="num">Loss</th></tr></thead><tbody>';
            foreach (array_slice($sp, 0, 100) as $r) {
                $o .= '<tr><td>bandwidth_tests #' . (int)$r['id'] . '</td><td>' . $both($r['t']) . '</td><td class="num">' . $h($r['down']) . '</td><td class="num">' . $h($r['up'])
                    . '</td><td class="num">' . $h($r['ping']) . '</td><td class="num">' . $h($r['jitter']) . '</td><td class="num">' . $h($r['loss']) . '</td></tr>';
            }
            $o .= '</tbody></table>';
        }
        $o .= '<h2>Public IP address changes</h2>';
        if (!$s['series']['wan_ip']) { $o .= '<p class="muted">None recorded (changes are recorded from version 3.151.0 on).</p>'; }
        else {
            $o .= '<table><thead><tr><th>Sample</th><th>Time</th><th>From</th><th>To</th></tr></thead><tbody>';
            foreach ($s['series']['wan_ip'] as $r) { $o .= '<tr><td>firewall_wan_ip_events #' . (int)$r['id'] . '</td><td>' . $both($r['t']) . '</td><td>' . $h($r['old']) . '</td><td>' . $h($r['new']) . '</td></tr>'; }
            $o .= '</tbody></table>';
        }
        $o .= '<h2>Incidents and tickets</h2>';
        if (!$s['incidents']) { $o .= '<p class="muted">No circuit incident in the period (circuit outage alerting is opt-in).</p>'; }
        else {
            $o .= '<table><thead><tr><th>Incident</th><th>Opened</th><th>Resolved</th><th>Sightings</th><th>Ticket</th></tr></thead><tbody>';
            foreach ($s['incidents'] as $i) {
                $o .= '<tr><td>#' . (int)$i['id'] . ' ' . $h($i['title']) . '</td><td>' . $both($i['first_seen']) . '</td><td>' . ($i['resolved_at'] ? $both($i['resolved_at']) : 'open')
                    . '</td><td>' . (int)$i['occurrences'] . '</td><td>' . $h($i['ticket_ref'] ? $i['ticket_ref'] . ' (' . $i['ticket_state'] . ')' : 'none') . '</td></tr>';
            }
            $o .= '</tbody></table>';
        }
        return $o;
    }
}

if (!function_exists('circuit_report_csv')) {
    /** Long-format CSV: section, item, start_utc, end_utc, start_local, end_local, seconds, value, reference. */
    function circuit_report_csv(array $s, string $snapshotSha): string {
        $fh = fopen('php://temp', 'w+');
        $tz = $s['period']['timezone'];
        $put = function (array $r) use ($fh) { fputcsv($fh, array_map('report_csv_cell', $r), ',', '"', '\\'); };
        $loc = fn(?int $t) => $t === null ? '' : circuit_fmt_local($t, $tz);
        $utc = fn(?int $t) => $t === null ? '' : circuit_fmt_utc($t);
        $put(['section', 'item', 'start_utc', 'end_utc', 'start_local', 'end_local', 'seconds', 'value', 'reference']);
        $p = $s['period'];
        $put(['period', 'report period', $utc($p['start']), $utc($p['end']), $loc($p['start']), $loc($p['end']), $p['end'] - $p['start'], $tz, '']);
        foreach ($s['sla'] as $k => $v) {
            if (is_array($v)) { foreach ($v as $k2 => $v2) { $put(['downtime_math', "excluded.{$k2}", '', '', '', '', $v2, '', '']); } continue; }
            $isSeconds = in_array($k, ['period', 'excluded', 'measurable', 'downtime', 'allowed_downtime', 'shortfall'], true);
            $value = is_bool($v) ? ($v ? 'yes' : 'no') : ($v ?? 'n/a');
            $put(['downtime_math', $k, '', '', '', '', $isSeconds ? $value : '', $isSeconds ? '' : $value, '']);
        }
        foreach ($s['episodes'] as $e) {
            $refs = array_merge(array_map(fn($g) => 'firewall_gateway_events#' . $g['id'], $e['evidence']['gateway_event_ids']),
                                array_map(fn($b) => $b['table'] . '#' . $b['first_id'] . '-' . $b['last_id'], $e['evidence']['heartbeats']));
            $put(['outage', 'probable_carrier', $utc($e['start']), $utc($e['end']), $loc($e['start']), $loc($e['end']), $e['seconds'], 'counted', implode(' ', $refs)]);
        }
        foreach ($s['short_excluded'] as $e) { $put(['outage', 'probable_carrier', $utc($e['start']), $utc($e['end']), $loc($e['start']), $loc($e['end']), $e['end'] - $e['start'], 'excluded: shorter than contract minimum', '']); }
        foreach ($s['timeline'] as $t) {
            if ($t['class'] === 'probable_carrier') { continue; }
            $put(['classified', $t['class'], $utc($t['start']), $utc($t['end']), $loc($t['start']), $loc($t['end']), $t['end'] - $t['start'], 'excluded', '']);
        }
        foreach ($s['series']['speed'] as $r) { $put(['speed_test', 'down/up Mbps', $utc($r['t']), '', $loc($r['t']), '', '', $r['down'] . '/' . $r['up'], 'bandwidth_tests#' . $r['id']]); }
        foreach ($s['series']['wan_ip'] as $r) { $put(['wan_ip', 'change', $utc($r['t']), '', $loc($r['t']), '', '', $r['old'] . ' -> ' . $r['new'], 'firewall_wan_ip_events#' . $r['id']]); }
        foreach (circuit_report_uncertainty($s) as $u) { $put(['uncertainty', 'statement', '', '', '', '', '', $u, '']); }
        $put(['provenance', 'snapshot_sha256', '', '', '', '', '', $snapshotSha, '']);
        rewind($fh);
        $csv = (string)stream_get_contents($fh);
        fclose($fh);
        return $csv;
    }
}

if (!function_exists('circuit_report_build')) {
    /** @return array{snapshot:array, sha:string, html:string, csv:string} */
    function circuit_report_build(array $circuit, int $start, int $end, int $now): array {
        $snap = circuit_collect($circuit, $start, $end, $now);
        $json = json_encode($snap, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR);
        $sha = hash('sha256', (string)$json);
        return ['snapshot' => $snap, 'sha' => $sha, 'html' => circuit_report_html($snap, $sha), 'csv' => circuit_report_csv($snap, $sha)];
    }
}

if (!function_exists('circuit_report_keep')) {
    /** Store a built report as evidence. @return int circuit_reports id */
    function circuit_report_keep(array $circuit, array $built, string $actor): int {
        $files = [];
        try {
            $files['html'] = report_store_file('html', $built['html']);
            $files['csv'] = report_store_file('csv', $built['csv']);
            $p = $built['snapshot']['period'];
            db()->prepare('INSERT INTO circuit_reports (circuit_id, customer_id, timezone, period_start, period_end, html_path, html_sha256, csv_path, csv_sha256, snapshot_sha256, breach, generated_by)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([(int)$circuit['id'], (int)$circuit['customer_id'], $p['timezone'], $p['start'], $p['end'], $files['html'][0], $files['html'][1],
                           $files['csv'][0], $files['csv'][1], $built['sha'], $built['snapshot']['sla']['breach'] === null ? null : (int)$built['snapshot']['sla']['breach'], $actor]);
        } catch (Throwable $e) {
            foreach ($files as $f) { report_delete_files(['html_path' => $f[0]]); }
            throw $e;
        }
        $id = (int)db()->lastInsertId();
        audit_log('circuit.report', ['object_type' => 'circuit', 'object_id' => (string)$circuit['id'], 'customer_id' => (int)$circuit['customer_id'],
            'message' => "ISP dispute report #{$id} kept by {$actor}", 'metadata' => ['snapshot_sha256' => $built['sha']]]);
        return $id;
    }
}

if (!function_exists('circuit_reports_for')) {
    function circuit_reports_for(int $circuitId): array {
        $s = db()->prepare('SELECT id, timezone, period_start, period_end, breach, generated_by, generated_at, snapshot_sha256 FROM circuit_reports WHERE circuit_id = ? ORDER BY id DESC LIMIT 50');
        $s->execute([$circuitId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}
