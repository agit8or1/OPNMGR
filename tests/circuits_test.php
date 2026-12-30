<?php
/**
 * Circuit inventory, ISP dashboard data, SLA math, dispute reports, incident dedup and the bandwidth-test policy
 * (roadmap circuits.inventory, circuits.sla_reports; docs/CIRCUITS.md).
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/circuits_test.php
 *
 * Synthetic series only: heartbeats every 180 s, gateway transitions at chosen instants, periods in the past so other
 * suites' NOW()-stamped rows cannot fall inside them. Two customers use the same provider so scope isolation and the
 * correlation views can be checked against a real leak.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/circuits/report.php';
require_once TEST_ROOT . '/inc/circuits/incidents.php';
require_once TEST_ROOT . '/inc/circuits/test_gate.php';
require_once TEST_ROOT . '/inc/speedtest.php';
require_once TEST_ROOT . '/inc/connect/outbound.php';

register_shutdown_function('api_fx_cleanup');
$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
$fwSub = 'SELECT id FROM firewalls WHERE hostname LIKE ?';
api_fx_on_cleanup("DELETE FROM circuit_test_log WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM circuit_reports WHERE circuit_id IN (SELECT id FROM circuits WHERE name LIKE ?)", [$like]);
api_fx_on_cleanup("DELETE FROM circuit_links WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup('DELETE FROM circuits WHERE name LIKE ?', [$like]);
api_fx_on_cleanup("DELETE FROM firewall_gateway_events WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_gateways WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_wan_ip_events WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM bandwidth_tests WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_system_stats WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM integration_events WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM alert_incidents WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM alert_policies WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup('DELETE FROM maintenance_windows WHERE reason LIKE ?', [$like]);
api_fx_on_cleanup("DELETE FROM audit_log WHERE firewall_id IN ($fwSub) OR message LIKE ?", [$like, '%' . $T . '%']);

$val = function (string $sql, array $p = []) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchColumn(); };
$hbs = function (int $from, int $to, array $holes = [], int $step = 180): array {
    $out = [];
    for ($t = $from; $t <= $to; $t += $step) {
        foreach ($holes as [$a, $b]) { if ($t > $a && $t < $b) { continue 2; } }
        $out[] = $t;
    }
    return $out;
};
/** report_availability() for one firewall against a fleet with a second, always-reporting witness. */
$avail = function (int $start, int $end, array $own, array $witness, array $maint = []) {
    $fleet = array_values(array_unique(array_merge($own, $witness)));
    sort($fleet);
    $mg = report_manager_gaps($fleet, $start, $end, 450, 2);
    return report_availability(['start' => $start, 'end' => $end, 'now' => $end, 'enrolled_at' => null, 'horizon' => $start - 86400,
        'hb' => $own, 'fleet' => $fleet, 't_miss' => 450, 't_out' => 900, 'mgr_gaps' => $mg['gaps'], 'mgr_trusted' => $mg['trusted'],
        'maintenance' => $maint, 'incidents' => []]);
};

// ---------------------------------------------------------------------------------------------------------------
T::group('SLA: known example with exact downtime math');
$s0 = gmmktime(0, 0, 0, 4, 1, 2026); $e0 = gmmktime(0, 0, 0, 5, 1, 2026);   // 30 days = 2,592,000 s
$down0 = gmmktime(10, 0, 0, 4, 10, 2026);
$hb0 = $hbs($s0 - 3600, $e0);
$cls = circuit_classify(['start' => $s0, 'end' => $e0, 'now' => $e0 + 1, 'min_outage' => 0, 'maintenance' => [],
    'links' => [['avail' => $avail($s0, $e0, $hb0, $hb0), 'gateway' => circuit_gateway_intervals([[$down0, 'down'], [$down0 + 5400, 'up']], 'up', $s0, $e0)]]]);
$sla = circuit_sla($cls, 99.9);
T::eq(2592000, $sla['period'], 'period is 30 x 86,400 s');
T::eq(5400, $sla['downtime'], 'one 90-minute carrier outage = 5,400 s of downtime');
T::eq(2592000, $sla['measurable'], 'nothing excluded: measurable = period');
T::ok(abs($sla['availability'] - (2592000 - 5400) / 2592000) < 1e-12, 'availability = (2,592,000 - 5,400) / 2,592,000 = 99.7917%');
T::eq(2592, $sla['allowed_downtime'], 'allowed downtime at 99.9% = floor(0.001 x 2,592,000) = 2,592 s');
T::ok($sla['breach'] === true, 'breach: 99.7917% < 99.9%');
T::eq(2808, $sla['shortfall'], 'shortfall = 5,400 - 2,592 = 2,808 s');
T::ok(str_contains($sla['formula'], 'availability = (2592000 - 5400) / 2592000 = 99.7917%'), 'the formula prints every number: ' . $sla['formula']);
$cls2 = circuit_classify(['start' => $s0, 'end' => $e0, 'now' => $e0 + 1, 'min_outage' => 6000, 'maintenance' => [],
    'links' => [['avail' => $avail($s0, $e0, $hb0, $hb0), 'gateway' => circuit_gateway_intervals([[$down0, 'down'], [$down0 + 5400, 'up']], 'up', $s0, $e0)]]]);
$sla2 = circuit_sla($cls2, 99.9);
T::ok($sla2['downtime'] === 0 && $sla2['excluded_parts']['short_outages'] === 5400 && $sla2['measurable'] === 2592000 - 5400 && $sla2['breach'] === false,
    'contract minimum of 100 min: the 90-min outage is excluded, not counted (measurable 2,586,600, met)');
T::ok(circuit_sla($cls, null)['breach'] === null && circuit_sla($cls, null)['allowed_downtime'] === null, 'no SLA recorded: no verdict, no allowed downtime');

// ---------------------------------------------------------------------------------------------------------------
T::group('Classification: manager gap vs device outage vs carrier vs maintenance');
$d = gmmktime(0, 0, 0, 4, 20, 2026); $de = $d + 86400;
$at = fn(int $h, int $m = 0) => $d + $h * 3600 + $m * 60;
$mgr = [$at(2), $at(3)]; $dev = [$at(5), $at(6)];
$own = $hbs($d - 3600, $de, [$mgr, $dev]);
$wit = $hbs($d - 3600, $de, [$mgr]);
$maint = [[$at(12), $at(13)]];
$gw = circuit_gateway_intervals([[$at(8), 'down'], [$at(8, 30), 'up'], [$at(12, 10), 'down'], [$at(12, 40), 'up'], [$at(18), 'degraded'], [$at(18, 20), 'up']], 'up', $d, $de);
$c3 = circuit_classify(['start' => $d, 'end' => $de, 'now' => $de, 'maintenance' => $maint, 'min_outage' => 0,
    'links' => [['avail' => $avail($d, $de, $own, $wit, $maint), 'gateway' => $gw]]]);
$sx = $c3['seconds'];
T::eq(3600, $sx['manager_gap'], 'no check-ins from ANY firewall 02:00-03:00: manager / probe gap, 3,600 s');
T::eq(3600, $sx['device_outage'], 'this firewall silent 05:00-06:00 while the other reports: device outage, 3,600 s');
T::eq(1800, $sx['probable_carrier'], 'gateway down 08:00-08:30 while the firewall kept reporting: probable carrier failure, 1,800 s');
T::eq(1800, $sx['planned_maintenance'], 'gateway down 12:10-12:40 inside the 12:00-13:00 window: planned maintenance, 1,800 s');
T::eq(1200, $sx['degraded'], 'gateway loss 18:00-18:20: degraded, 1,200 s (counted as available)');
T::eq(86400 - 3600 - 3600 - 1800 - 1800 - 1200, $sx['up'], 'the rest is up (healthy time in the maintenance window stays up)');
T::eq(0, $sx['unknown'], 'nothing unknown');
T::eq(86400, array_sum(array_intersect_key($sx, circuit_classes())), 'every second is in exactly one class');
T::eq([[$at(8), $at(8, 30)]], $c3['episodes'], 'one carrier episode with exact bounds');
$sl3 = circuit_sla($c3, 99.0);
T::eq(86400 - 3600 - 1800 - 3600, $sl3['measurable'], 'measurable = day - manager gap - maintenance - device outage');
T::ok($sl3['availability_worst_case'] < $sl3['availability'], 'worst case (device outage counted as carrier) is lower and reported');
// Single reporting firewall: a fleet-wide silence cannot be blamed on the manager.
$solo = report_availability(['start' => $d, 'end' => $de, 'now' => $de, 'horizon' => $d - 86400, 'hb' => $own, 'fleet' => $own, 't_miss' => 450, 't_out' => 900,
    'mgr_gaps' => report_manager_gaps($own, $d, $de, 450, 1)['gaps'], 'mgr_trusted' => false, 'maintenance' => [], 'incidents' => []]);
$c4 = circuit_classify(['start' => $d, 'end' => $de, 'now' => $de, 'maintenance' => [], 'links' => [['avail' => $solo, 'gateway' => $gw]]]);
T::ok($c4['seconds']['manager_gap'] === 0 && $c4['seconds']['unknown'] === 7200, 'one reporting firewall: its silences are unknown, never a manager gap or a proven outage');
// HA pair: carrier only when every reporting member sees the gateway down.
$gwUp = circuit_gateway_intervals([], 'up', $d, $de);
$c5 = circuit_classify(['start' => $d, 'end' => $de, 'now' => $de, 'maintenance' => [], 'links' => [
    ['avail' => $avail($d, $de, $wit, $wit), 'gateway' => $gw], ['avail' => $avail($d, $de, $wit, $wit), 'gateway' => $gwUp]]]);
T::eq(0, $c5['seconds']['probable_carrier'], 'HA pair: one member still has the gateway up, so no carrier failure');
$c6 = circuit_classify(['start' => $d, 'end' => $de, 'now' => $de, 'maintenance' => [], 'links' => [['avail' => $avail($d, $de, $wit, $wit), 'gateway' => null]]]);
T::ok($c6['gateway_observed'] === false && $c6['seconds']['probable_carrier'] === 0, 'no gateway mapped: no carrier claim, flagged as not observable');

// ---------------------------------------------------------------------------------------------------------------
T::group('DST in the site time zone');
$tz = 'America/New_York';
$mar = report_period_resolve(['preset' => 'custom', 'from' => '2026-03-01', 'to' => '2026-03-31'], $tz);
T::eq(743.0, $mar['hours'], 'March 2026 in New York has 743 hours (clocks go forward on 8 March)');
$win = circuit_sla_window('month', $tz, gmmktime(12, 0, 0, 3, 15, 2026));
T::ok($win['start'] === gmmktime(5, 0, 0, 3, 1, 2026) && $win['end'] === gmmktime(4, 0, 0, 4, 1, 2026), 'SLA month window: 1 March 05:00 UTC (EST) to 1 April 04:00 UTC (EDT)');
$hbM = $hbs($mar['start'] - 3600, $mar['end']);
$cm = circuit_classify(['start' => $mar['start'], 'end' => $mar['end'], 'now' => $mar['end'], 'maintenance' => [],
    'links' => [['avail' => $avail($mar['start'], $mar['end'], $hbM, $hbM), 'gateway' => circuit_gateway_intervals([], 'up', $mar['start'], $mar['end'])]]]);
$sm = circuit_sla($cm, 99.9);
T::ok($sm['period'] === 743 * 3600 && $sm['allowed_downtime'] === 2674, 'period 2,674,800 s; allowed downtime at 99.9% = 2,674 s (not 2,678 for 744 h)');
T::eq('2026-03-08 01:30:00 EST (-05:00)', circuit_fmt_local(gmmktime(6, 30, 0, 3, 8, 2026), $tz), 'local time before the change carries EST');
T::eq('2026-03-08 03:30:00 EDT (-04:00)', circuit_fmt_local(gmmktime(7, 30, 0, 3, 8, 2026), $tz), 'one UTC hour later the wall clock jumps to 03:30 EDT');
T::ok(circuit_test_in_window('22:00:00', '02:00:00', '6', $tz, gmmktime(5, 30, 0, 3, 8, 2026)),
    'test window 22:00-02:00 on Saturdays: Sunday 00:30 local still belongs to Saturday\'s window');
T::ok(!circuit_test_in_window('22:00:00', '02:00:00', '0', $tz, gmmktime(5, 30, 0, 3, 8, 2026)), 'the same instant is outside a Sunday-only window');

// ---------------------------------------------------------------------------------------------------------------
T::group('Provider correlation (pure)');
$ep = [[1000, 2000]];
$rows = [['id' => 1, 'customer_id' => 10, 'provider' => 'Acme Fiber, Inc.', 'episodes' => $ep],
         ['id' => 2, 'customer_id' => 10, 'provider' => 'acme fiber inc', 'episodes' => [[1500, 2500]]],
         ['id' => 3, 'customer_id' => 11, 'provider' => 'Other Net', 'episodes' => $ep]];
$cor = circuit_correlate($rows);
T::ok(count($cor) === 1 && $cor[0]['detail'][0]['start'] === 1500 && $cor[0]['detail'][0]['end'] === 2000 && $cor[0]['detail'][0]['circuit_ids'] === [1, 2],
    'same provider (spelling normalised) overlapping 1500-2000: one window naming circuits 1 and 2; Other Net is not correlated');
$anonRows = [['id' => 1, 'customer_id' => 10, 'provider' => 'Acme', 'episodes' => $ep], ['id' => 7, 'customer_id' => 20, 'provider' => 'Acme', 'episodes' => $ep]];
$an = circuit_correlate($anonRows, true);
T::ok(count($an) === 1 && $an[0]['customers'] === 2 && $an[0]['circuits'] === 2 && !isset($an[0]['detail'])
      && !preg_match('/"(id|customer_id|circuit_ids)"/', (string)json_encode($an)), 'anonymised mode: counts only, no circuit or customer id');

// ---------------------------------------------------------------------------------------------------------------
T::group('Inventory, scope isolation and the snapshot');
$cx = api_fx_customer('Harbor Dental'); $cy = api_fx_customer('Harbor Dental Group');
$fx = api_fx_firewall('hx', $cx, ['checkin_interval' => 180, 'enrolled_at' => '2026-01-01 00:00:00']);
$fy = api_fx_firewall('hy', $cy, ['checkin_interval' => 180, 'enrolled_at' => '2026-01-01 00:00:00']);
$_SESSION = api_fx_user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$_SESSION['user_id'], $cx]);
scope_cache_forget();
$base = ['provider' => 'Acme Fiber', 'plan_down_mbps' => '1000', 'plan_up_mbps' => '1000', 'sla_availability_pct' => '99.9', 'sla_window' => 'month'];
$r = circuit_save($base + ['name' => "{$T} X main", 'customer_id' => $cx], null, 'tester');
T::ok($r['ok'], 'a scoped technician creates a circuit for their own customer ' . $r['error']);
$cidX = $r['id'];
$r = circuit_save($base + ['name' => "{$T} Y main", 'customer_id' => $cy], null, 'tester');
T::ok(!$r['ok'] && $r['error'] === 'Customer not found', 'a circuit for another customer is refused as "not found"');
$_SESSION = []; scope_cache_forget();
$r = circuit_save($base + ['name' => "{$T} Y main", 'customer_id' => $cy], null, 'system');
$cidY = $r['id'];
$r2 = circuit_save($base + ['name' => "{$T} X backup", 'customer_id' => $cx, 'provider' => 'ACME fiber'], null, 'system');
$cidX2 = $r2['id'];
T::ok(!circuit_save(array_merge($base, ['name' => "{$T} bad", 'customer_id' => $cx, 'currency' => 'EURO', 'monthly_cost' => '10']), null, 's')['ok']
      && !circuit_save(array_merge($base, ['name' => "{$T} bad", 'customer_id' => $cx, 'contract_start' => '2026-05-01', 'contract_end' => '2026-04-01']), null, 's')['ok']
      && !circuit_save(array_merge($base, ['name' => "{$T} bad", 'customer_id' => $cx, 'sla_availability_pct' => '101']), null, 's')['ok'], 'bad currency, contract dates and SLA % are refused');
$circX = circuit_get_scoped($cidX); $circY = circuit_get_scoped($cidY); $circX2 = circuit_get_scoped($cidX2);
T::ok(!circuit_link_save($circX, $fy['id'], 'igc0', 'WAN_GW', 'primary', 't')['ok'], 'a circuit cannot link another customer\'s firewall');
T::ok(circuit_link_save($circX, $fx['id'], 'igc0', 'WAN_GW', 'primary', 't')['ok'] && circuit_link_save($circY, $fy['id'], 'igc0', 'WAN_GW', 'primary', 't')['ok']
      && circuit_link_save($circX2, $fx['id'], 'igc1', 'WAN2_GW', 'backup', 't')['ok'], 'links within each customer are accepted');
T::ok(!circuit_link_save($circX, $fx['id'], 'igc0;reboot', '', 'primary', 't')['ok'], 'interface names are validated');

// Seed: April 20 2026. Both firewalls report every 180 s. fx: gateway down 08:00-08:30 (carrier). fy: down 08:10-08:40.
// The second circuit of X (WAN2) is down 08:15-08:25, so X's two Acme circuits overlap.
$ins = db()->prepare('INSERT INTO firewall_system_stats (firewall_id, recorded_at, cpu_percent) VALUES (?, FROM_UNIXTIME(?), 5)');
foreach ($hbs($d - 3600, $de) as $t) { $ins->execute([$fx['id'], $t]); $ins->execute([$fy['id'], $t]); }
$gev = db()->prepare('INSERT INTO firewall_gateway_events (firewall_id, gateway_name, from_status, to_status, loss_percent, occurred_at) VALUES (?,?,?,?,?,FROM_UNIXTIME(?))');
$gev->execute([$fx['id'], 'WAN_GW', 'online', 'online', 0, $d - 7200]);
$gev->execute([$fx['id'], 'WAN_GW', 'online', 'down', 100, $at(8)]); $xDownId = (int)db()->lastInsertId();
$gev->execute([$fx['id'], 'WAN_GW', 'down', 'online', 0, $at(8, 30)]);
$gev->execute([$fx['id'], 'WAN2_GW', 'online', 'online', 0, $d - 7200]);
$gev->execute([$fx['id'], 'WAN2_GW', 'online', 'down', 100, $at(8, 15)]);
$gev->execute([$fx['id'], 'WAN2_GW', 'down', 'online', 0, $at(8, 25)]);
$gev->execute([$fy['id'], 'WAN_GW', 'online', 'online', 0, $d - 7200]);
$gev->execute([$fy['id'], 'WAN_GW', 'online', 'down', 100, $at(8, 10)]); $yDownId = (int)db()->lastInsertId();
$gev->execute([$fy['id'], 'WAN_GW', 'down', 'online', 0, $at(8, 40)]);
db()->prepare('INSERT INTO bandwidth_tests (firewall_id, test_type, test_status, download_speed, upload_speed, jitter_ms, packet_loss, tested_at) VALUES (?, "scheduled", "completed", 912.5, 640.1, 1.2, 0, FROM_UNIXTIME(?))')
    ->execute([$fx['id'], $at(9)]);
db()->prepare('INSERT INTO firewall_wan_ip_events (firewall_id, old_ip, new_ip, observed_at) VALUES (?, "198.51.100.20", "198.51.100.21", FROM_UNIXTIME(?))')->execute([$fx['id'], $at(8, 31)]);

$_SESSION = api_fx_user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$_SESSION['user_id'], $cx]);
scope_cache_forget();
T::ok(circuit_get_scoped($cidY) === null && circuit_get_scoped($cidX) !== null, 'scoped technician: other customer\'s circuit is null (the pages answer 404), own circuit loads');
$ids = array_map(fn($r) => (int)$r['id'], circuit_list());
T::ok(in_array($cidX, $ids, true) && !in_array($cidY, $ids, true), 'the inventory lists only circuits of customers in scope');
$snap = circuit_collect(circuit_get_scoped($cidX), $d, $de, $de + 60);
T::eq(1800, $snap['seconds']['probable_carrier'], 'snapshot from stored rows: 30 minutes of probable carrier failure');
T::ok(in_array($xDownId, array_column($snap['episodes'][0]['evidence']['gateway_event_ids'], 'id'), true)
      && ($snap['episodes'][0]['evidence']['heartbeats'][0]['count'] ?? 0) === 10, 'the episode cites the gateway event id and the 10 check-ins proving the firewall kept reporting');
$json = (string)json_encode($snap);
$fwIds = [];
array_walk_recursive($snap, function ($v, $k) use (&$fwIds) { if ($k === 'firewall_id') { $fwIds[(int)$v] = true; } });
T::ok(!str_contains($json, $fy['hostname']) && array_keys($fwIds) === [$fx['id']], 'every firewall id in the snapshot is the circuit\'s own; nothing of the other customer\'s firewall');
T::ok(count($snap['series']['speed']) === 1 && count($snap['series']['wan_ip']) === 1, 'speed test and public IP change are in the series');
$corrX = circuit_correlation_view($cx, $d, $de, $de + 60, 'Acme Fiber');
T::ok(count($corrX) === 1 && $corrX[0]['detail'][0]['circuit_ids'] === [$cidX, $cidX2] && $corrX[0]['detail'][0]['start'] === $at(8, 15),
    'within the customer: its two Acme circuits overlap 08:15-08:25; the other customer\'s overlapping Acme outage is not included');
T::ok(circuit_correlation_view($cy, $d, $de, $de + 60) === [] && circuit_correlation_view(null, $d, $de, $de + 60) === [],
    'a scoped user gets nothing for another customer and no cross-customer aggregate');
$_SESSION = api_fx_user('admin'); scope_cache_forget();
$all = circuit_correlation_view(null, $d, $de, $de + 60);
$acme = array_values(array_filter($all, fn($r) => circuit_provider_key($r['provider']) === 'acme fiber'));
T::ok(count($acme) === 1 && $acme[0]['customers'] >= 2 && !isset($acme[0]['detail']), 'unrestricted staff: anonymised cross-customer counts for the provider, no ids');

// ---------------------------------------------------------------------------------------------------------------
T::group('Dispute report: HTML, CSV, kept evidence');
$circX = circuit_get_scoped($cidX);
$b = circuit_report_build($circX, $d, $de, $de + 60);
T::ok(str_contains($b['html'], '2026-04-20 08:00:00 UTC') && str_contains($b['html'], circuit_fmt_local($at(8), 'UTC')), 'times in UTC and site local time');
T::ok(str_contains($b['html'], 'firewall_gateway_events #' . $xDownId) && str_contains($b['html'], 'Downtime math') && str_contains($b['html'], 'Uncertainty')
      && str_contains($b['html'], 'probable, not proven'), 'raw sample references, the downtime math and the uncertainty statement are in the HTML');
T::ok(str_contains($b['csv'], 'firewall_gateway_events#' . $xDownId) && str_contains($b['csv'], 'downtime_math,downtime') && str_contains($b['csv'], $b['sha']), 'CSV carries the outage reference, the math and the snapshot hash');
T::ok(!str_contains($b['html'], '<script') && !str_contains($b['html'], $fy['hostname']), 'no script and nothing of the other customer in the report');
$dir = api_fx_tmpdir('reports');
api_fx_setting('report_storage_path', $dir);
$rid = circuit_report_keep($circX, $b, 'tester');
$row = db()->prepare('SELECT * FROM circuit_reports WHERE id = ?'); $row->execute([$rid]); $row = $row->fetch(PDO::FETCH_ASSOC);
T::ok(report_read_verified($row, 'html') === $b['html'] && $row['snapshot_sha256'] === $b['sha'] && (int)$row['breach'] === 1, 'kept report reads back hash-verified; 30 min in one day breaches 99.9%');
@chmod($dir . '/' . $row['csv_path'], 0640); file_put_contents($dir . '/' . $row['csv_path'], 'tampered');
try { report_read_verified($row, 'csv'); $tamper = false; } catch (RuntimeException $e) { $tamper = $e->getCode() === 500; }
T::ok($tamper, 'a tampered kept file fails its integrity check');
api_fx_on_cleanup('DELETE FROM circuit_reports WHERE id = ?', [$rid]);

// ---------------------------------------------------------------------------------------------------------------
T::group('Pages with populated data: permissions, CSRF, 404 for other customers');
$techS = api_fx_user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$techS['user_id'], $cx]);
$roS = api_fx_user('readonly');
$html = ['Accept' => 'text/html'];
$r = api_req('circuit.php', $techS, ['method' => 'GET', 'get' => ['id' => $cidX, 'range' => '90'], 'headers' => $html]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Acme Fiber / ' . "{$T} X main") && substr_count($r['body'], '<h1') === 1
      && str_contains($r['body'], 'id="circuit-data"') && str_contains($r['body'], '/assets/js/circuits.js') && !str_contains($r['body'], 'Warning:'),
    'dashboard renders with real rows (one h1, chart data as JSON, no PHP warning): ' . $r['status'] . ' ' . substr(strip_tags((string)$r['stderr']), 0, 200));
$r = api_req('circuit.php', $techS, ['method' => 'GET', 'get' => ['id' => $cidY], 'headers' => $html]);
T::ok($r['status'] === 404 && !str_contains($r['body'], "{$T} Y main"), 'another customer\'s circuit: 404, its name never appears');
$r = api_req('circuit_report.php', $techS, ['method' => 'GET', 'get' => ['id' => $cidY, 'fmt' => 'csv']]);
T::eq(404, $r['status'], 'another customer\'s dispute report: 404');
$r = api_req('circuit_report.php', $techS, ['method' => 'GET', 'get' => ['id' => $cidX, 'preset' => 'custom', 'from' => '2026-04-20', 'to' => '2026-04-20', 'fmt' => 'csv']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'firewall_gateway_events#' . $xDownId), 'own dispute report CSV for a custom day');
$r = api_req('circuit.php', $roS, ['post' => ['action' => 'retire'], 'get' => ['id' => $cidX], 'headers' => $html]);
T::ok(in_array($r['status'], [302, 403], true) && (int)$val('SELECT is_active FROM circuits WHERE id = ?', [$cidX]) === 1, 'read-only user cannot change a circuit (denied: ' . $r['status'] . ')');
$r = api_req('circuit.php', $techS, ['post' => ['action' => 'retire'], 'get' => ['id' => $cidX], 'csrf' => str_repeat('0', 64), 'headers' => $html]);
T::ok($r['status'] === 400 && (int)$val('SELECT is_active FROM circuits WHERE id = ?', [$cidX]) === 1, 'a bad CSRF token changes nothing (400)');
$r = api_req('circuits.php', $techS, ['post' => ['customer_id' => $cy, 'name' => "{$T} sneaky", 'provider' => 'Acme'], 'headers' => $html]);
T::ok((int)$val('SELECT COUNT(*) FROM circuits WHERE name = ?', ["{$T} sneaky"]) === 0, 'creating a circuit for another customer through the page is refused');
$r = api_req('circuits.php', $roS, ['method' => 'GET', 'headers' => $html]);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'Add a circuit'), 'read-only user sees the inventory without the add form');
$r = api_req('lifecycle.php', $techS, ['method' => 'GET', 'get' => ['firewall' => $fx['id']], 'headers' => $html]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Capacity forecasts') && substr_count($r['body'], '<h1') === 1, 'lifecycle page of an own firewall renders');
$r = api_req('lifecycle.php', $techS, ['method' => 'GET', 'get' => ['firewall' => $fy['id']], 'headers' => $html]);
T::ok($r['status'] === 404 && !str_contains($r['body'], $fy['hostname']), 'lifecycle page of another customer\'s firewall: 404');

// ---------------------------------------------------------------------------------------------------------------
T::group('One incident per outage: reconnects and retries do not duplicate');
$_SESSION = []; scope_cache_forget();
$gwRow = db()->prepare('INSERT INTO firewall_gateways (firewall_id, name, interface, status) VALUES (?, ?, "igc0", ?) ON DUPLICATE KEY UPDATE status = VALUES(status)');
$setGw = function (string $st) use ($gwRow, $fx) { $gwRow->execute([$fx['id'], 'WAN_GW', $st]); $gwRow->execute([$fx['id'], 'WAN2_GW', 'online']); };
$tick = function (int $now, string $gwStatus) use ($setGw, $fx, $cidX) {
    $setGw($gwStatus);
    db()->prepare('UPDATE firewalls SET last_checkin = FROM_UNIXTIME(?) WHERE id = ?')->execute([$now, $fx['id']]);
    return circuit_incident_sync(circuit_get_scoped($cidX), $now);
};
$t0 = time();
T::eq('off', $tick($t0, 'down'), 'off by default: no alert policy, no incident');
T::eq(0, (int)$val("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = 'circuit.outage' AND firewall_id = ?", [$fx['id']]), 'nothing raised while off');
alert_policy_set('circuit.outage', $fx['id'], 'circuit:' . $cidX, true, '0', 'test');
alert_policy_flush_cache();
api_fx_setting('circuit_flap_hold_seconds', '600');
T::eq('raised', $tick($t0, 'down'), 'opted in (threshold 0 min): gateway down while checking in raises');
T::eq('raised', $tick($t0 + 60, 'down'), 'next evaluation, still down: same incident updated');
T::eq('recovering', $tick($t0 + 120, 'online'), 'gateway back: recovering, not resolved (hold-down)');
T::eq('flap', $tick($t0 + 180, 'down'), 'lost again inside the hold-down: a reconnect on the same incident');
T::eq('recovering', $tick($t0 + 240, 'online'), 'back again');
T::eq('recovering', $tick($t0 + 600, 'online'), 'still inside the 600 s hold-down');
$inc = db()->prepare("SELECT id, occurrence_count, status, metadata FROM alert_incidents WHERE alert_type = 'circuit.outage' AND firewall_id = ?");
$inc->execute([$fx['id']]); $incs = $inc->fetchAll(PDO::FETCH_ASSOC);
T::ok(count($incs) === 1 && (int)$incs[0]['occurrence_count'] === 3, 'one incident; retries counted: 3 sightings (raise, update, reconnect)');
T::eq(1, (int)(json_decode((string)$incs[0]['metadata'], true)['reconnects'] ?? -1), 'reconnect counter = 1 on the incident');
T::eq(1, (int)$val("SELECT COUNT(*) FROM integration_events WHERE event_type IN ('incident.opened','incident.reopened') AND incident_id = ?", [$incs[0]['id']]),
    'exactly one opened event went to the integration outbox (ClientSt0r ticket path), none for the reconnect');
T::eq('resolved', $tick($t0 + 840, 'online'), 'up for the whole hold-down: resolved');
T::eq('resolved', (string)$val('SELECT status FROM alert_incidents WHERE id = ?', [$incs[0]['id']]), 'the incident is resolved (its resolved event closes a linked ticket)');
T::eq('raised', $tick($t0 + 2000, 'down'), 'a later, separate outage');
T::eq(2, (int)$val("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = 'circuit.outage' AND firewall_id = ?", [$fx['id']]), 'opens a second incident: one per outage');
T::eq('hold', (function () use ($fx, $cidX, $t0, $setGw) { $setGw('online'); db()->prepare('UPDATE firewalls SET last_checkin = FROM_UNIXTIME(?) WHERE id = ?')->execute([$t0, $fx['id']]);
    return circuit_incident_sync(circuit_get_scoped($cidX), $t0 + 5000); })(), 'firewall silent: no proof of recovery, the incident is held, not resolved');
T::eq(['connectivity', 'isp_outage'], connect_profile_type('circuit.outage'), 'ClientSt0r profile maps circuit.outage to a connectivity ISP outage');

// ---------------------------------------------------------------------------------------------------------------
T::group('Bandwidth tests: consent, window, concurrency and budget');
db()->prepare('UPDATE firewalls SET last_checkin = NOW(), agent_version = "1.9.9" WHERE id = ?')->execute([$fx['id']]);
db()->prepare("UPDATE circuits SET is_active = 0 WHERE id = ?")->execute([$cidX2]);   // one circuit on the firewall for these checks
$gate = fn() => circuit_test_gate($fx['id']);
$q = speedtest_queue($fx['id'], 'test');
T::ok(!$q['ok'] && str_contains($q['error'], 'No consent'), 'no consent recorded: speedtest_queue refuses (' . $q['error'] . ')');
T::eq(0, (int)$val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND command_type = 'speedtest'", [$fx['id']]), 'nothing was queued');
T::eq('refused', (string)$val('SELECT verdict FROM circuit_test_log WHERE firewall_id = ? ORDER BY id DESC LIMIT 1', [$fx['id']]), 'the refusal is logged with its reason');
db()->prepare('UPDATE circuits SET test_consent = 1, test_budget_mb = 0 WHERE id = ?')->execute([$cidX]);
T::ok(str_contains($gate()['reason'], 'no monthly test budget'), 'consent but no budget: refused');
$away = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify('+12 hours');
db()->prepare('UPDATE circuits SET test_budget_mb = 3000, test_window_start = ?, test_window_end = ? WHERE id = ?')
    ->execute([$away->format('H:00:00'), $away->modify('+1 hour')->format('H:00:00'), $cidX]);
T::ok(str_contains($gate()['reason'], 'Outside the test window'), 'outside the local test window: refused');
db()->prepare('UPDATE circuits SET test_window_start = NULL, test_window_end = NULL WHERE id = ?')->execute([$cidX]);
db()->prepare('INSERT INTO bandwidth_tests (firewall_id, test_type, test_status, download_speed, upload_speed, test_duration, tested_at) VALUES (?, "manual", "completed", 500, 500, 20, NOW())')->execute([$fx['id']]);
$g = $gate();
T::ok(!$g['allowed'] && str_contains($g['reason'], '1250 MB used + 2500 MB estimated > 3000 MB'), 'budget: 1,250 MB used + 2,500 MB estimate (1000+1000 Mbps x 10 s / 8) > 3,000 MB: refused');
db()->prepare('UPDATE circuits SET test_budget_mb = 10000 WHERE id = ?')->execute([$cidX]);
$q = speedtest_queue($fx['id'], 'test');
T::ok($q['ok'] && $q['command_id'] > 0, 'within consent, window and budget: queued through the shared queue');
$g = $gate();
T::ok(!$g['allowed'] && str_contains($g['reason'], 'Concurrency limit reached'), 'a second test while one is in flight: concurrency limit refuses it');
$counts = db()->prepare('SELECT verdict, COUNT(*) FROM circuit_test_log WHERE circuit_id = ? GROUP BY verdict'); $counts->execute([$cidX]);
$cv = $counts->fetchAll(PDO::FETCH_KEY_PAIR);
T::ok((int)($cv['refused'] ?? 0) >= 5 && (int)($cv['allowed'] ?? 0) === 1, 'decision log: ' . json_encode($cv));
$fz = api_fx_firewall('hz', $cx);
T::ok(circuit_test_gate($fz['id'])['allowed'] === true && circuit_test_gate($fz['id'])['circuits'] === 0, 'a firewall no circuit links keeps its previous behaviour');
T::ok(circuit_test_decide(['name' => 'n', 'test_consent' => 1, 'test_window_start' => null, 'test_window_end' => null, 'test_max_concurrent' => 1, 'test_budget_mb' => 100],
    ['now' => time(), 'in_flight' => 0, 'used_mb' => 0, 'estimate_mb' => null])['allowed'] === false, 'no plan speed and no history: the volume cannot be estimated, refused');

exit(T::summary());
