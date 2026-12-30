<?php
/**
 * Firewall lifecycle (sources, overrides, catalog, renewal alerts) and capacity forecasts (linear trend, confidence,
 * insufficient data) - roadmap lifecycle.capacity, docs/LIFECYCLE_CAPACITY.md.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/lifecycle_capacity_test.php
 *
 * Synthetic series only. No vendor date is real: every catalog entry here is invented for the test and removed.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/lifecycle.php';
require_once TEST_ROOT . '/inc/capacity.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/alert_policy.php';

register_shutdown_function('api_fx_cleanup');
$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
$fwSub = 'SELECT id FROM firewalls WHERE hostname LIKE ?';
api_fx_on_cleanup("DELETE FROM lifecycle_dates WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_lifecycle WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup('DELETE FROM lifecycle_catalog WHERE source_ref LIKE ?', [$like]);
api_fx_on_cleanup("DELETE FROM firewall_system_stats WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_traffic_stats WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM firewall_vpn_events WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM integration_events WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM alert_incidents WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM alert_policies WHERE firewall_id IN ($fwSub)", [$like]);
api_fx_on_cleanup("DELETE FROM audit_log WHERE firewall_id IN ($fwSub) OR message LIKE ?", [$like, '%' . $T . '%']);
$val = function (string $sql, array $p = []) { $s = db()->prepare($sql); $s->execute($p); return $s->fetchColumn(); };
$now = gmmktime(12, 0, 0, 6, 15, 2026);

// ---------------------------------------------------------------------------------------------------------------
T::group('Lifecycle: version series, sources and precedence (pure)');
T::ok(lifecycle_version_matches('25.1.3', '25.1') && lifecycle_version_matches('25.1', '25.1') && lifecycle_version_matches('v25.1_2', '25.1'), '25.1 matches 25.1, 25.1.3, v25.1_2');
T::ok(!lifecycle_version_matches('25.10.1', '25.1') && !lifecycle_version_matches('', '25.1'), '25.1 does not match 25.10.1 or an unknown version');
$fw = ['platform_family' => 'opnsense', 'version' => '25.1.3', 'model' => 'DEC750'];
$cat = [['kind' => 'firmware_eol', 'platform_family' => 'opnsense', 'version_prefix' => '25', 'model' => null, 'ends_on' => '2026-12-31', 'source_ref' => 'doc A', 'source_date' => '2026-01-02'],
        ['kind' => 'firmware_eol', 'platform_family' => 'opnsense', 'version_prefix' => '25.1', 'model' => null, 'ends_on' => '2026-07-31', 'source_ref' => 'doc B', 'source_date' => '2026-01-02'],
        ['kind' => 'firmware_eol', 'platform_family' => 'pfsense', 'version_prefix' => '25.1', 'model' => null, 'ends_on' => '2026-01-01', 'source_ref' => 'doc C', 'source_date' => '2026-01-02'],
        ['kind' => 'hardware_eol', 'platform_family' => null, 'version_prefix' => null, 'model' => 'dec750', 'ends_on' => '2029-01-01', 'source_ref' => 'doc D', 'source_date' => '2026-01-02']];
$man = [['kind' => 'support', 'ends_on' => '2026-06-25', 'source_ref' => 'contract 1', 'source_date' => '2026-01-05', 'is_override' => 0],
        ['kind' => 'hardware_eol', 'ends_on' => '2027-01-01', 'source_ref' => 'reseller mail', 'source_date' => '2026-02-01', 'is_override' => 0]];
$e = lifecycle_resolve($man, $cat, $fw, $now);
T::ok($e['firmware_eol']['ends_on'] === '2026-07-31' && $e['firmware_eol']['source_ref'] === 'doc B' && $e['firmware_eol']['origin'] === 'catalog',
    'the most specific catalog series (25.1 over 25) applies; the pfSense entry does not');
T::ok($e['hardware_eol']['origin'] === 'catalog' && $e['hardware_eol']['ends_on'] === '2029-01-01', 'a catalog model match wins over a plain manual entry');
T::ok($e['support']['origin'] === 'manual' && $e['support']['days_left'] === 10 && $e['support']['source_date'] === '2026-01-05', 'manual date keeps its source and check date; 10 days left');
$man[1]['is_override'] = 1;
$e = lifecycle_resolve($man, $cat, $fw, $now);
T::ok($e['hardware_eol']['origin'] === 'manual override' && $e['hardware_eol']['ends_on'] === '2027-01-01', 'a manual override wins over the catalog');
T::ok(!isset($e['license']) && !isset($e['warranty']), 'kinds with no entry are absent, never invented');

// ---------------------------------------------------------------------------------------------------------------
T::group('Lifecycle: storage, validation and scope');
$ca = api_fx_customer('Pine Clinic'); $cb = api_fx_customer('Pine Clinic Group');
$fa = api_fx_firewall('la', $ca); $fb = api_fx_firewall('lb', $cb);
T::ok(!lifecycle_save_date($fa['id'], ['kind' => 'support', 'ends_on' => '2026-13-01', 'source_ref' => 'x contract', 'source_date' => '2026-01-01'], 't')['ok']
      && !lifecycle_save_date($fa['id'], ['kind' => 'support', 'ends_on' => '2026-12-01', 'source_ref' => '', 'source_date' => '2026-01-01'], 't')['ok']
      && !lifecycle_save_date($fa['id'], ['kind' => 'eol', 'ends_on' => '2026-12-01', 'source_ref' => 'abc', 'source_date' => '2026-01-01'], 't')['ok'],
    'a bad date, a missing source or an unknown kind is refused');
$soon = gmdate('Y-m-d', time() + 10 * 86400);
T::ok(lifecycle_save_date($fa['id'], ['kind' => 'license', 'ends_on' => $soon, 'source_ref' => "{$T} invoice 77", 'source_date' => '2026-06-01'], 't')['ok'], 'licence date with its source saved');
T::ok(!lifecycle_catalog_add(['kind' => 'firmware_eol', 'platform_family' => 'opnsense', 'version_prefix' => '25.1;x', 'ends_on' => '2026-01-01', 'source_ref' => "{$T} doc", 'source_date' => '2026-01-01'], 't')['ok']
      && !lifecycle_catalog_add(['kind' => 'support', 'ends_on' => '2026-01-01', 'source_ref' => "{$T} doc", 'source_date' => '2026-01-01'], 't')['ok'],
    'catalog: a bad series or a non end-of-life kind is refused');
T::ok(lifecycle_catalog_add(['kind' => 'hardware_eol', 'model' => "{$T}-box", 'ends_on' => '2030-01-01', 'source_ref' => "{$T} vendor notice", 'source_date' => '2026-06-01'], 't')['ok'], 'catalog entry with source and date added');
T::ok(lifecycle_save_profile($fa['id'], ['model' => "{$T}-box", 'vpn_tunnel_max' => '50'], 't')['ok'] && !lifecycle_save_profile($fa['id'], ['state_table_max' => '-5'], 't')['ok'], 'profile saved; a negative limit refused');
$la = lifecycle_firewall($fa['id'], time());
T::ok($la['effective']['hardware_eol']['origin'] === 'catalog' && $la['effective']['license']['days_left'] === 10, 'stored entries and the catalog combine');
$_SESSION = api_fx_user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$_SESSION['user_id'], $ca]);
scope_cache_forget();
T::ok(lifecycle_firewall($fb['id'], time()) === null && lifecycle_firewall($fa['id'], time()) !== null, 'scoped technician: another customer\'s firewall is not found (404)');
$fleetIds = array_map(fn($l) => (int)$l['firewall']['id'], lifecycle_fleet(time()));
T::ok(in_array($fa['id'], $fleetIds, true) && !in_array($fb['id'], $fleetIds, true), 'the fleet list holds only firewalls in scope');
T::ok(can('lifecycle.manage') && !can('lifecycle.catalog'), 'technicians manage a firewall\'s entries; the installation-wide catalog is administrators only');
$_SESSION = []; scope_cache_forget();

// ---------------------------------------------------------------------------------------------------------------
T::group('Renewal alerts through the incident engine (off by default)');
$raise = fn(string $t, array $o) => alert_raise($t, $o);
$resolve = fn(string $t, int $f, string $k, string $r) => alert_resolve($t, $f, $k, $r);
$count = fn() => (int)$val("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = 'lifecycle.expiring' AND firewall_id = ? AND status <> 'resolved'", [$fa['id']]);
lifecycle_renewals_evaluate(time(), $raise, $resolve);
T::eq(0, $count(), 'no alert policy: nothing is raised for a licence ending in 10 days');
alert_policy_set('lifecycle.expiring', $fa['id'], 'license', true, '30', 'test');
alert_policy_flush_cache();
lifecycle_renewals_evaluate(time(), $raise, $resolve);
lifecycle_renewals_evaluate(time(), $raise, $resolve);
T::eq(1, $count(), 'opted in at 30 days: one incident, not one per evaluation');
T::ok(str_contains((string)$val("SELECT detail FROM alert_incidents WHERE alert_type = 'lifecycle.expiring' AND firewall_id = ? AND status = 'open'", [$fa['id']]), "{$T} invoice 77"), 'the incident names the source of the date');
T::eq(0, (int)$val("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = 'lifecycle.expiring' AND firewall_id = ? AND object_key = 'hardware_eol'", [$fa['id']]), 'kinds without a policy stay silent');
lifecycle_save_date($fa['id'], ['kind' => 'license', 'ends_on' => gmdate('Y-m-d', time() + 400 * 86400), 'source_ref' => "{$T} renewed", 'source_date' => gmdate('Y-m-d')], 't');
lifecycle_renewals_evaluate(time(), $raise, $resolve);
T::eq(0, $count(), 'renewed (date moved out of the window): the incident resolves');

// ---------------------------------------------------------------------------------------------------------------
T::group('Forecasts: linear trend, confidence and insufficient data (pure)');
$day0 = gmmktime(0, 0, 0, 5, 1, 2026);
$series = fn(int $n, callable $f) => array_map(fn($i) => [$day0 + $i * 86400, $f($i)], range(0, $n - 1));
$fit = capacity_linear_fit([[0, 1], [1, 3], [2, 5]]);
T::ok(abs($fit['slope'] - 2) < 1e-12 && abs($fit['intercept'] - 1) < 1e-12 && abs($fit['r2'] - 1) < 1e-12, 'least squares: y = 1 + 2x exactly, R2 = 1');
$at = $day0 + 29 * 86400;
$f13 = capacity_forecast($series(13, fn($i) => 50 + $i), 100.0, $day0 + 12 * 86400);
T::ok($f13['status'] === 'insufficient_data' && !isset($f13['days_to_limit']) && !isset($f13['slope_per_day']) && str_contains($f13['message'], '13 day(s) with data, at least 14 needed'),
    '13 days of data: "insufficient data", no trend and no date');
$f30 = capacity_forecast($series(30, fn($i) => 50 + $i), 100.0, $at);
T::ok($f30['status'] === 'forecast' && $f30['days_to_limit'] === 21 && $f30['confidence'] === 'high' && $f30['days_to_warn'] === 1,
    '30 days rising 1 point/day from 50: at 79 now, limit 100 in 21 days, 80% warning in 1 day, high confidence');
T::eq(gmdate('Y-m-d', $at + 21 * 86400), $f30['limit_date'], 'the limit date is now + 21 days');
T::eq('no_limit', capacity_forecast($series(30, fn($i) => 50 + $i), null, $at)['status'], 'no limit known: trend only, no date');
T::eq('no_growth', capacity_forecast($series(30, fn($i) => 40.0), 100.0, $at)['status'], 'flat series: no upward trend');
T::eq('at_limit', capacity_forecast($series(30, fn($i) => 100.0), 100.0, $at)['status'], 'at the limit now');
$noisy = capacity_forecast($series(20, fn($i) => 50 + ($i % 2 ? 30 : 0) + $i * 0.1), 100.0, $day0 + 19 * 86400);
T::ok(in_array($noisy['confidence'], ['low', 'medium'], true) && $noisy['confidence'] === 'low', 'a noisy series with a weak trend is reported with low confidence');
$old = capacity_forecast($series(30, fn($i) => 50 + $i), 100.0, $at + 200 * 86400);
T::eq('insufficient_data', $old['status'], 'points older than the 90-day window do not count');
T::eq('not_collected', capacity_forecast([], 1000.0, $at, ['not_collected' => true])['status'], 'a metric the agent does not report says so');
$rates = capacity_counter_rates([[0, 0], [60, 7500000], [120, 15000000], [180, 1000], [300, 1000 + 15000000], [5000, 9e9]]);
T::ok(count($rates) === 3 && abs($rates[0][1] - 1.0) < 1e-9 && abs($rates[2][1] - 1.0) < 1e-9, 'byte counters to Mbps: 7.5 MB per minute = 1 Mbps; a counter reset and a gap over an hour are skipped');
$vpn = capacity_vpn_daily([[$day0 + 3600, 'a', 'up'], [$day0 + 7200, 'b', 'up'], [$day0 + 9000, 'a', 'down'], [$day0 + 86400 + 60, 'c', 'up']], 'UTC');
T::ok($vpn === [[$day0, 2.0], [$day0 + 86400, 2.0]], 'VPN tunnels up reconstructed from transitions: daily peaks 2 and 2');
$ny = capacity_daily_peaks([[gmmktime(3, 0, 0, 3, 8, 2026), 5], [gmmktime(5, 30, 0, 3, 8, 2026), 7]], 'America/New_York');
T::ok(count($ny) === 2 && $ny[0][1] === 5.0 && $ny[1][1] === 7.0, 'daily peaks follow local days (22:00 on 7 March and 00:30 on 8 March are different days in New York)');

// ---------------------------------------------------------------------------------------------------------------
T::group('Forecasts from stored telemetry');
$ins = db()->prepare('INSERT INTO firewall_system_stats (firewall_id, recorded_at, cpu_percent, memory_percent, disk_percent) VALUES (?, FROM_UNIXTIME(?), ?, ?, ?)');
$base = time() - 20 * 86400;
for ($i = 0; $i < 20; $i++) {
    foreach ([0, 3600, 7200] as $off) { $ins->execute([$fa['id'], $base + $i * 86400 + $off, 20 + $i * 2 + ($off ? 0 : 1), 40, 10]); }
}
$tr = db()->prepare('INSERT INTO firewall_traffic_stats (firewall_id, recorded_at, wan_interface, bytes_in, bytes_out) VALUES (?, FROM_UNIXTIME(?), "igc0", ?, ?)');
$tr->execute([$fa['id'], time() - 3 * 86400, 0, 0]); $tr->execute([$fa['id'], time() - 3 * 86400 + 60, 7500000, 0]);
$cap = capacity_collect(['id' => $fa['id'], 'customer_id' => $ca, 'wan_link_down_mbps' => 100, 'wan_link_up_mbps' => null],
                        ['state_table_max' => null, 'vpn_tunnel_max' => 50], time(), 'UTC');
T::ok($cap['cpu']['status'] === 'forecast' && $cap['cpu']['points'] >= 20 && abs($cap['cpu']['slope_per_day'] - 2) < 0.2, 'CPU: 20 daily peaks rising 2 points/day give a forecast');
T::eq('no_growth', $cap['memory']['status'], 'memory flat at 40%: no growth');
T::ok($cap['wan_in']['status'] === 'insufficient_data' && $cap['wan_in']['limit'] === 100.0, 'WAN: one day of counters is not enough; the limit is the provisioned 100 Mbps');
T::ok($cap['wan_out']['limit'] === null, 'no upload speed known: no limit');
T::eq('not_collected', $cap['state_table']['status'], 'state table: not collected by the agent');
T::eq('insufficient_data', $cap['vpn']['status'], 'VPN: no transitions, insufficient data even with a capacity of 50');

exit(T::summary());
