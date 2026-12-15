<?php
/**
 * Traffic, CPU, memory, disk and latency charts (roadmap health.charts).
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/health_charts_test.php
 *
 * The firewall page draws its charts from api/get_traffic_stats.php,
 * api/get_system_stats.php and api/get_latency_stats.php. Until this suite no
 * test exercised them. Rows are seeded relative to the database's NOW(), the
 * endpoints run through tests/runner.php, and the JSON is checked value by
 * value: rates from counters, counter resets, the Gb/s switch, aggregation,
 * empty ranges, bad ids, clamped ranges, logged-out callers and (fixed in this
 * change) customer scope. Before it a technician limited to one customer could
 * read any firewall's charts by changing firewall_id.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';

$made = ['users' => [], 'customers' => [], 'firewalls' => []];
register_shutdown_function(function () use (&$made) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['firewall_traffic_stats', 'firewall_system_stats', 'firewall_latency'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
});

function hc_user(string $role): array {
    global $made;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__charts_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)];
}
function hc_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function hc_firewall(int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family)
                   VALUES (?, "198.51.100.70", ?, "online", ?, "opnsense")')
        ->execute(['charts-' . bin2hex(random_bytes(3)) . '.example.test', md5(random_bytes(8)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
/** Rows are placed $secondsAgo before the start of the database's current minute, so minute buckets are deterministic. */
function hc_traffic(int $fw, int $secondsAgo, int $in, int $out): void {
    db()->prepare("INSERT INTO firewall_traffic_stats (firewall_id, recorded_at, wan_interface, bytes_in, bytes_out)
                   VALUES (?, TIMESTAMP(DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:00')) - INTERVAL ? SECOND, 'wan0', ?, ?)")->execute([$fw, $secondsAgo, $in, $out]);
}
function hc_system(int $fw, int $secondsAgo, float $l1, float $l5, float $l15, float $mem, float $disk): void {
    db()->prepare("INSERT INTO firewall_system_stats (firewall_id, recorded_at, cpu_load_1min, cpu_load_5min, cpu_load_15min,
                       memory_total_mb, memory_used_mb, memory_percent, disk_total_gb, disk_used_gb, disk_percent)
                   VALUES (?, TIMESTAMP(DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:00')) - INTERVAL ? SECOND, ?, ?, ?, 8192, 4096, ?, 100, 50, ?)")
        ->execute([$fw, $secondsAgo, $l1, $l5, $l15, $mem, $disk]);
}
function hc_latency(int $fw, int $secondsAgo, float $ms): void {
    db()->prepare("INSERT INTO firewall_latency (firewall_id, latency_ms, measured_at) VALUES (?, ?, TIMESTAMP(DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:00')) - INTERVAL ? SECOND)")
        ->execute([$fw, $ms, $secondsAgo]);
}
function hc_get(string $script, ?array $session, array $q, array $extra = []): array {
    return call_endpoint($script, array_merge(['method' => 'GET', 'session' => $session, 'get' => $q,
        'server' => ['REQUEST_URI' => '/' . $script . '?' . http_build_query($q)]], $extra));
}

$acme  = hc_customer('__charts_Acme__');
$birch = hc_customer('__charts_Birch__');
$fwA   = hc_firewall($acme);
$fwB   = hc_firewall($birch);
$fwEmpty = hc_firewall($acme);
$admin = hc_user('admin');
$tech  = hc_user('technician');
scope_set_customers($tech['user_id'], [$acme]);
$ro    = hc_user('readonly');   // no scope rows: unrestricted, as before 3.79

// ---------------------------------------------------------------------------
// Seed. Offsets count back from the start of the current minute: 540 is mm:00 of one minute and 530 is mm:10 of the
// same minute, while 600 and 540 are exactly 60 s apart in neighbouring minutes.
// Traffic on firewall A: 750,000,000 bytes in a minute is 100 Mb/s; 375,000,000 out is 50 Mb/s.
hc_traffic($fwA, 900, 1_000_000_000, 2_000_000_000);
hc_traffic($fwA, 840, 1_750_000_000, 2_375_000_000);   // +100 in / +50 out Mb/s
hc_traffic($fwA, 780, 2_500_000_000, 2_750_000_000);   // +100 / +50
hc_traffic($fwA, 720, 100_000_000,   100_000_000);     // counter reset (reboot): rate 0, not negative or huge
hc_traffic($fwA, 660, 850_000_000,   475_000_000);     // +100 / +50 again from the reset
// Firewall B: a multi-gigabit link, 15,000,000,000 bytes a minute = 2000 Mb/s, shown as 2 Gb/s.
hc_traffic($fwB, 600, 0, 0);
hc_traffic($fwB, 540, 15_000_000_000, 7_500_000_000);  // 2000 / 1000 Mb/s
// Outside every range: 40 days old.
hc_traffic($fwA, 40 * 86400, 1, 1);

hc_system($fwA, 600, 1.00, 0.50, 0.25, 40.0, 70.0);
hc_system($fwA, 540, 3.00, 1.50, 0.75, 60.0, 72.0);
hc_system($fwA, 530, 2.00, 1.00, 0.50, 50.0, 71.0);   // same minute as 540: averaged into one point
hc_system($fwA, 3 * 86400, 9.00, 9.00, 9.00, 99.0, 99.0); // only inside a week-long range

hc_latency($fwA, 600, 10.0);
hc_latency($fwA, 540, 20.0);
hc_latency($fwA, 530, 30.0);   // same minute as 540
hc_latency($fwB, 600, 99.0);

$TS = 'api/get_traffic_stats.php';
$SS = 'api/get_system_stats.php';
$LS = 'api/get_latency_stats.php';

// ===========================================================================
T::group('Traffic: rates from counters');

$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'hours' => 1]);
T::eq(200, $r['status'], 'admin gets 200');
$j = $r['json'] ?? [];
T::eq(true, $j['success'] ?? null, 'success flag');
foreach (['labels', 'inbound', 'outbound', 'unit', 'p95'] as $k) {
    T::ok(array_key_exists($k, $j), "response has {$k}");
}
T::eq(4, count($j['labels'] ?? []), 'four intervals from five samples (the first has no predecessor)');
T::eq([100.0, 100.0, 0.0, 100.0], array_map('floatval', $j['inbound'] ?? []),
      'inbound is 100 Mb/s per minute, and the counter reset is 0, not a spike');
T::eq([50.0, 50.0, 0.0, 50.0], array_map('floatval', $j['outbound'] ?? []), 'outbound is 50 Mb/s, reset is 0');
T::eq('Mb/s', $j['unit'] ?? null, 'below 1000 Mb/s the unit is Mb/s');
T::ok(count(array_unique($j['labels'] ?? [])) === count($j['labels'] ?? []) && ($j['labels'] ?? []) === array_values(array_unique($j['labels'] ?? [])),
      'labels are unique');
$sorted = $j['labels'] ?? []; sort($sorted);
T::eq($sorted, $j['labels'] ?? null, 'labels are in time order');
T::ok((bool)preg_match('/^\d{4}-\d\d-\d\d \d\d:\d\d$/', $j['labels'][0] ?? ''), 'per-minute labels for a short range: ' . ($j['labels'][0] ?? ''));
T::eq(100.0, (float)($j['p95'] ?? -1), 'p95 ignores zero intervals');

$r = hc_get($TS, $admin, ['firewall_id' => $fwB, 'hours' => 1]);
$j = $r['json'] ?? [];
T::eq('Gb/s', $j['unit'] ?? null, 'a 2000 Mb/s link switches to Gb/s');
T::eq([2.0], array_map('floatval', $j['inbound'] ?? []), 'and the values are scaled (2 Gb/s)');
T::eq([1.0], array_map('floatval', $j['outbound'] ?? []), 'outbound scaled with it (1 Gb/s)');

// ===========================================================================
T::group('Traffic: ranges and edge cases');

$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'hours' => 24]);
$j = $r['json'] ?? [];
T::ok(($j['success'] ?? false) && count($j['labels'] ?? []) >= 1 && count($j['labels']) <= 2,
      '24 h groups into 10-minute buckets (' . count($j['labels'] ?? []) . ' bucket(s) for four intervals over 4 minutes)');
T::ok(!array_filter($j['labels'] ?? [], fn($l) => !preg_match('/[0-5]0$/', $l)), 'every 24 h label is on a 10-minute boundary');

$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'days' => 30]);
$j = $r['json'] ?? [];
T::ok(($j['success'] ?? false) && !array_filter($j['labels'] ?? [], fn($l) => !str_ends_with($l, ':00')), 'legacy days=30 groups hourly');
T::ok(count($j['labels'] ?? []) >= 1, 'and still returns data');

$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'hours' => 99999]);
T::eq(true, $r['json']['success'] ?? null, 'an oversized range is clamped, not an error');
$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'hours' => -5]);
T::eq(true, $r['json']['success'] ?? null, 'a negative range is clamped to 1 h');
T::eq(4, count($r['json']['labels'] ?? []), 'and covers the last hour');
$r = hc_get($TS, $admin, ['firewall_id' => $fwA, 'hours' => "1' OR 1=1 --"]);
T::eq(4, count($r['json']['labels'] ?? []), 'a non-numeric range is cast to an integer, never interpolated');

$r = hc_get($TS, $admin, ['firewall_id' => $fwEmpty, 'hours' => 24]);
$j = $r['json'] ?? [];
T::ok(($j['success'] ?? false) && $j['labels'] === [] && $j['inbound'] === [] && $j['outbound'] === [], 'no data: empty series, not an error');
T::eq(0, (int)($j['p95'] ?? -1), 'no data: p95 is 0');

$r = hc_get($TS, $admin, []);
T::eq(400, $r['status'], 'missing firewall_id is 400');
T::eq(false, $r['json']['success'] ?? null, 'with success=false, which the page checks');
$r = hc_get($TS, $admin, ['firewall_id' => 'abc']);
T::eq(400, $r['status'], 'a non-numeric firewall_id is 400');
$r = hc_get($TS, $admin, ['firewall_id' => -3]);
T::eq(400, $r['status'], 'a negative firewall_id is 400');

// ===========================================================================
T::group('System: CPU, memory and disk');

$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 1, 'metric' => 'cpu']);
$j = $r['json'] ?? [];
T::eq(200, $r['status'], 'cpu: 200');
T::eq(true, $j['success'] ?? null, 'cpu: success');
foreach (['labels', 'load_1min', 'load_5min', 'load_15min', 'unit', 'p95'] as $k) {
    T::ok(array_key_exists($k, $j), "cpu has {$k}");
}
T::eq(2, count($j['labels'] ?? []), 'cpu: two minutes, the two samples in one minute averaged');
T::eq([1.0, 2.5], array_map('floatval', $j['load_1min'] ?? []), 'cpu: 1-minute load averaged per bucket');
T::eq([0.5, 1.25], array_map('floatval', $j['load_5min'] ?? []), 'cpu: 5-minute load');
T::eq([0.25, 0.63], array_map('floatval', $j['load_15min'] ?? []), 'cpu: 15-minute load (rounded to 2 places)');
T::eq('load average', $j['unit'] ?? null, 'cpu: unit');
T::eq(2.5, (float)($j['p95'] ?? 0), 'cpu: p95');

$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 1, 'metric' => 'memory']);
$j = $r['json'] ?? [];
T::eq([40.0, 55.0], array_map('floatval', $j['usage'] ?? []), 'memory: percent averaged per bucket');
T::eq('%', $j['unit'] ?? null, 'memory: unit %');
T::eq(2, count($j['labels'] ?? []), 'memory: labels match values');

$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 1, 'metric' => 'disk']);
$j = $r['json'] ?? [];
T::eq([70.0, 71.5], array_map('floatval', $j['usage'] ?? []), 'disk: percent averaged per bucket');
T::eq('%', $j['unit'] ?? null, 'disk: unit %');

$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 168, 'metric' => 'memory']);
$j = $r['json'] ?? [];
T::ok(in_array(99.0, array_map('floatval', $j['usage'] ?? []), true), 'a week includes the 3-day-old sample');
T::ok(!array_filter($j['labels'] ?? [], fn($l) => !str_ends_with($l, ':00')), 'a week groups hourly');
$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 24, 'metric' => 'memory']);
T::ok(!in_array(99.0, array_map('floatval', $r['json']['usage'] ?? []), true), '24 h excludes it');

$r = hc_get($SS, $admin, ['firewall_id' => $fwA, 'hours' => 1, 'metric' => 'bogus; DROP TABLE users']);
T::ok(array_key_exists('load_1min', $r['json'] ?? []), 'an unknown metric falls back to cpu');
$r = hc_get($SS, $admin, ['firewall_id' => $fwEmpty, 'hours' => 24, 'metric' => 'cpu']);
T::ok(($r['json']['success'] ?? false) && $r['json']['labels'] === [] && (float)$r['json']['p95'] === 0.0, 'no data: empty cpu series, p95 0');
$r = hc_get($SS, $admin, ['firewall_id' => $fwEmpty, 'hours' => 24, 'metric' => 'disk']);
T::ok(($r['json']['success'] ?? false) && $r['json']['usage'] === [], 'no data: empty disk series');
$r = hc_get($SS, $admin, ['metric' => 'cpu']);
T::eq(400, $r['status'], 'missing firewall_id is 400');
T::eq(false, $r['json']['success'] ?? null, 'with success=false');

// ===========================================================================
T::group('Latency');

$r = hc_get($LS, $admin, ['firewall_id' => $fwA, 'hours' => 1]);
$j = $r['json'] ?? [];
T::eq(200, $r['status'], 'latency: 200');
foreach (['labels', 'latency', 'count', 'p95'] as $k) {
    T::ok(array_key_exists($k, $j), "latency has {$k}");
}
T::eq([10.0, 25.0], array_map('floatval', $j['latency'] ?? []), 'latency: averaged per minute');
T::eq(2, $j['count'] ?? null, 'latency: count is the number of points');
T::eq(25.0, (float)($j['p95'] ?? 0), 'latency: p95');
$r = hc_get($LS, $admin, ['firewall_id' => $fwEmpty, 'hours' => 1]);
T::ok(($r['json']['success'] ?? false) && $r['json']['latency'] === [] && $r['json']['count'] === 0, 'no data: empty, count 0');
$r = hc_get($LS, $admin, ['firewall_id' => 0]);
T::eq(400, $r['status'], 'firewall_id 0 is 400');
$r = hc_get($LS, $admin, ['firewall_id' => $fwA, 'hours' => 720]);
T::ok(!array_filter($r['json']['labels'] ?? [], fn($l) => !str_ends_with($l, ':00')), '30 days groups into 2-hour buckets');

// ===========================================================================
T::group('Authentication and customer scope');

foreach ([$TS, $SS, $LS, 'api/get_latency_data.php', 'api/get_latency.php'] as $ep) {
    $r = hc_get($ep, null, ['firewall_id' => $fwA, 'hours' => 1]);
    T::ok($r['status'] === 401 && !str_contains($r['body'], 'labels') && !str_contains($r['body'], '"data"'),
          "{$ep}: logged out is 401 with no data ({$r['status']})");
}
$r = hc_get('api/bandwidth_graph.php', null, ['id' => $fwA]);
T::eq(401, $r['status'], 'api/bandwidth_graph.php: logged out is 401');

// Scoped technician: Acme only.
foreach ([$TS, $SS, $LS] as $ep) {
    $r = hc_get($ep, $tech, ['firewall_id' => $fwA, 'hours' => 1]);
    T::ok($r['status'] === 200 && ($r['json']['success'] ?? false), "{$ep}: a technician scoped to the customer reads it");
    $r = hc_get($ep, $tech, ['firewall_id' => $fwB, 'hours' => 1]);
    T::ok($r['status'] === 404 && ($r['json']['success'] ?? null) === false && !array_key_exists('labels', $r['json'] ?? []),
          "{$ep}: another customer's firewall is refused (404, no series) ({$r['status']})");
}
$r = hc_get($SS, $tech, ['firewall_id' => $fwB, 'hours' => 1, 'metric' => 'memory']);
T::ok($r['status'] === 404 && !str_contains($r['body'], 'usage'), 'system stats memory: refused for another customer too');
foreach (['api/get_latency_data.php' => 'firewall_id', 'api/get_latency.php' => 'firewall_id', 'api/bandwidth_graph.php' => 'id'] as $ep => $param) {
    $r = hc_get($ep, $tech, [$param => $fwB]);
    T::eq(404, $r['status'], "{$ep}: another customer's firewall is refused");
    $r = hc_get($ep, $tech, [$param => $fwA]);
    T::eq(200, $r['status'], "{$ep}: own customer's firewall is allowed");
}
$r = hc_get($TS, $tech, ['firewall_id' => 987654321, 'hours' => 1]);
T::eq(404, $r['status'], 'a scoped user asking for a firewall that does not exist gets 404');
$n = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'authz.scope_denied'");
$n->execute([$tech['user_id']]);
T::ok((int)$n->fetchColumn() >= 3, 'refusals are audited as authz.scope_denied');

// Unrestricted read-only user and admin see both customers.
$r = hc_get($TS, $ro, ['firewall_id' => $fwB, 'hours' => 1]);
T::ok($r['status'] === 200 && ($r['json']['unit'] ?? '') === 'Gb/s', 'an unrestricted read-only user reads any firewall');
$r = hc_get($LS, $admin, ['firewall_id' => $fwB, 'hours' => 1]);
T::eq([99.0], array_map('floatval', $r['json']['latency'] ?? []), 'admin reads any firewall, and only that firewall\'s rows');

// A session that has timed out is logged out.
$stale = $tech; $stale['last_activity'] = time() - 86400 * 2; $stale['login_time'] = time() - 86400 * 2;
$r = hc_get($TS, $stale, ['firewall_id' => $fwA, 'hours' => 1]);
T::eq(401, $r['status'], 'an expired session is 401');

exit(T::summary());
