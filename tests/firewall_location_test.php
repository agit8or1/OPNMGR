<?php
/**
 * Sites and firewall map locations (3.90.1).
 *
 * Reported: "firewall sites don't work; the client address doesn't change the firewall location". Before 3.90.1
 * nothing read customer or site addresses (the map used WAN-IP geolocation only, stored once and never revisited),
 * sites could not be edited (no address at all), the firewall details form wrote free-text customer names that
 * bypassed customer_id / site_id, and neither the firewall list nor the details page showed the site.
 *
 * Covers: geocoding with cache and the off switch, precedence (manual > site > customer > WAN IP), the hooks on
 * customer save, site save and assignment, the map endpoint not overwriting address locations, the manual/automatic
 * endpoint, and the pages (site edit, firewall edit location, firewall details assignment, site shown).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/firewall_location_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/customers.php';
require_once TEST_ROOT . '/inc/firewall_location.php';

$made = ['fw' => [], 'cust' => [], 'users' => []];
register_shutdown_function(function () use (&$made) {
    foreach ($made['fw'] as $f) { db()->exec("DELETE FROM firewalls WHERE id = {$f}"); }
    foreach ($made['cust'] as $c) { db()->exec("DELETE FROM sites WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    foreach ($made['users'] as $u) { db()->exec("DELETE FROM users WHERE id = {$u}"); }
    db()->exec("DELETE FROM geocode_cache");
    db()->exec("UPDATE settings SET value = '1' WHERE name = 'address_geocoding_enabled'");
});
db()->exec('DELETE FROM geocode_cache');

$book = [
    '4905 Belfort Road, Jacksonville, FL 32256' => [30.2565, -81.5869, 'Belfort Road, Jacksonville'],
    '1970 Forest Boulevard, Jacksonville, FL 32246' => [30.3086, -81.5442, 'Forest Boulevard, Jacksonville'],
    '1 Infinite Loop, Cupertino, CA' => [37.3318, -122.0312, 'Infinite Loop, Cupertino'],
];
$calls = [];
$GLOBALS['OPNMGR_GEOCODER'] = function (string $a) use ($book, &$calls) {
    $calls[] = $a;
    return isset($book[$a]) ? ['lat' => $book[$a][0], 'lon' => $book[$a][1], 'label' => $book[$a][2]] : null;
};

// ---------------------------------------------------------------------------------------------------
T::group('Geocoding');
$g = location_geocode('4905  Belfort Road,   Jacksonville, FL 32256');
T::ok($g && abs($g['lat'] - 30.2565) < 1e-6, 'an address is located (whitespace normalised)');
location_geocode('4905 Belfort Road, Jacksonville, FL 32256');
T::eq(1, count($calls), 'the second lookup is served from the cache');
T::eq(null, location_geocode('nowhere at all'), 'an unknown address gives no location');
location_geocode('nowhere at all');
T::eq(2, count($calls), 'a not-found result is cached too (the suite-less retry does not apply: nothing to strip)');
T::eq(null, location_geocode('   '), 'an empty address is not looked up');
$g = location_geocode('4905 Belfort Road, Suite 145, Jacksonville, FL 32256');
T::ok($g && abs($g['lat'] - 30.2565) < 1e-6 && end($calls) === '4905 Belfort Road, Jacksonville, FL 32256', 'an address with a suite is retried without it (Nominatim cannot place suites)');
T::eq('100 Main St, Springfield', location_strip_unit('100 Main St, Ste. 4B, Springfield'), 'unit stripping: Ste. 4B');
T::eq('100 Main St, Springfield', location_strip_unit('100 Main St #200, Springfield'), 'unit stripping: #200');
T::eq('1 Plaza, Springfield', location_strip_unit('1 Plaza, Floor 3, Springfield'), 'unit stripping: Floor 3');
T::eq('1 Flower Road, Springfield', location_strip_unit('1 Flower Road, Springfield'), 'words that merely start like a unit are kept');
T::eq('4905 Belfort Road, Jacksonville, FL 32256', location_strip_unit('4905 Belfort Road, Suite 145, Jacksonville, FL 32256'), 'the state code FL is not mistaken for a floor');
$calls = array_slice($calls, 0, 2);
db()->exec("UPDATE settings SET value = '0' WHERE name = 'address_geocoding_enabled'");
T::eq(null, location_geocode('1 Infinite Loop, Cupertino, CA'), 'lookups off: nothing is sent');
T::eq(2, count($calls), 'lookups off: the geocoder was not called');
db()->exec("UPDATE settings SET value = '1' WHERE name = 'address_geocoding_enabled'");

// ---------------------------------------------------------------------------------------------------
T::group('Precedence and hooks');
$c = customer_save(['name' => '__loc AGIT8OR', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1]);
$cid = $c['id'];
$made['cust'][] = $cid;
db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, latitude, longitude, location_source) VALUES (?, ?, ?, "online", 30.2884, -81.6361, "geoip")')
    ->execute(['__loc_fw__', '198.51.100.90', md5(random_bytes(6))]);
$fw = (int)db()->lastInsertId();
$made['fw'][] = $fw;
$row = fn() => db()->query("SELECT latitude, longitude, location_source, location_label, customer_id, site_id, customer_name FROM firewalls WHERE id = {$fw}")->fetch(PDO::FETCH_ASSOC);
save_firewall_assignment($fw, $cid, null);
$r = $row();
T::ok($r['location_source'] === 'customer' && abs($r['latitude'] - 30.2565) < 1e-6, 'assigning a customer moves the firewall to the customer address (was the WAN-IP location)');
customer_save(['name' => '__loc AGIT8OR', 'address' => '1970 Forest Boulevard, Jacksonville, FL 32246', 'is_active' => 1], $cid);
T::ok(abs($row()['latitude'] - 30.3086) < 1e-6, "changing the customer's address moves its firewalls (the reported bug)");
$s = site_save(['customer_id' => $cid, 'name' => 'West coast', 'address' => '1 Infinite Loop, Cupertino, CA', 'is_active' => 1]);
T::ok($s['ok'], 'site with an address saved');
save_firewall_assignment($fw, $cid, $s['id']);
$r = $row();
T::ok($r['location_source'] === 'site' && abs($r['latitude'] - 37.3318) < 1e-6 && $r['site_id'] == $s['id'], "the site's address takes precedence over the customer's");
site_save(['customer_id' => $cid, 'name' => 'West coast', 'address' => '', 'is_active' => 1], $s['id']);
T::eq('customer', $row()['location_source'], "clearing the site's address falls back to the customer address");
location_set_manual($fw, 51.5, -0.12);
customer_save(['name' => '__loc AGIT8OR', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1], $cid);
$r = $row();
T::ok($r['location_source'] === 'manual' && abs($r['latitude'] - 51.5) < 1e-6, 'a manual location is never overwritten by an address change');
location_set_manual($fw, null, null);
T::ok($row()['location_source'] === 'customer' && abs($row()['latitude'] - 30.2565) < 1e-6, 'back to automatic: the address applies again');
T::ok(!location_set_manual($fw, 95.0, 0.0)['ok'], 'invalid coordinates refused');
customer_save(['name' => '__loc AGIT8OR', 'address' => 'nowhere at all', 'is_active' => 1], $cid);
$r = $row();
T::ok($r['location_source'] === null && $r['latitude'] === null, 'an address that cannot be located clears the address location (the map falls back to the WAN IP)');
T::eq('the address could not be located', location_refresh_firewall($fw)['reason'], 'and says why');
customer_save(['name' => '__loc AGIT8OR', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1], $cid);
save_firewall_assignment($fw, null, null);
T::ok($row()['location_source'] === null && $row()['customer_id'] === null, 'unassigning removes the address location');
save_firewall_assignment($fw, $cid, null);

// ---------------------------------------------------------------------------------------------------
T::group('Pages and endpoints');
$csrf = str_repeat('a', 64);
$users = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__loc_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $made['users'][] = $uid;
    $users[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
$adm = $users['admin'];
$r = call_endpoint('customers.php', ['method' => 'GET', 'session' => $adm]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'id="editSiteModal"') && str_contains($r['body'], 'data-edit-site="1"') && str_contains($r['body'], 'function editSite(btn)'), 'customers page offers site editing');
$r = call_endpoint('customers.php', ['session' => $adm, 'post' => ['csrf' => $csrf, 'edit_site' => '', 'site_id' => $s['id'], 'customer_id' => $cid, 'name' => 'West coast',
    'address' => '1 Infinite Loop, Cupertino, CA', 'is_active' => 1]]);
T::ok(str_contains($r['body'], 'Site updated.') && str_contains($r['body'], 'now follow this address'), 'editing a site address reports that map locations follow it');
$r = call_endpoint('customers.php', ['session' => $adm, 'post' => ['csrf' => $csrf, 'edit_customer' => '', 'customer_id' => $cid, 'name' => '__loc AGIT8OR',
    'address' => 'nowhere at all', 'is_active' => 1]]);
T::ok(str_contains($r['body'], 'could not be found on the map'), 'an address that cannot be located is reported, not silently ignored');
customer_save(['name' => '__loc AGIT8OR', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1], $cid);

// 3.128.0 regression: the raw id was echoed into the Cancel link; MySQL matched '<id>"><b ...' as that firewall.
$x = call_endpoint('firewall_edit.php', ['method' => 'GET', 'session' => $adm, 'get' => ['id' => $fw . '"><b id="locxss">']]);
T::ok(!str_contains($x['body'], 'locxss') && str_contains($x['body'], 'firewall_details.php?id=' . $fw . '"'), 'firewall_edit.php prints the id as a number, never the raw parameter');
$r = call_endpoint('firewall_edit.php', ['method' => 'GET', 'session' => $adm, 'get' => ['id' => $fw]]);
T::ok(str_contains($r['body'], 'Map location') && str_contains($r['body'], 'From the customer address'), 'firewall edit shows the location and where it came from');
$r = call_endpoint('firewall_edit.php', ['session' => $adm, 'get' => ['id' => $fw], 'post' => ['csrf' => $csrf, 'hostname' => '__loc_fw__', 'customer_id' => $cid,
    'site_id' => $s['id'], 'location_mode' => 'manual', 'latitude' => '40.7128', 'longitude' => '-74.006']]);
T::ok($row()['location_source'] === 'manual' && abs($row()['latitude'] - 40.7128) < 1e-6, 'firewall edit sets a manual location');
call_endpoint('firewall_edit.php', ['session' => $adm, 'get' => ['id' => $fw], 'post' => ['csrf' => $csrf, 'hostname' => '__loc_fw__', 'customer_id' => $cid,
    'site_id' => $s['id'], 'location_mode' => 'auto']]);
T::ok($row()['location_source'] === 'site' && abs($row()['latitude'] - 37.3318) < 1e-6, 'and back to automatic (site address)');

$r = call_endpoint('api/set_firewall_location.php', ['session' => $adm, 'post' => ['csrf_token' => $csrf, 'firewall_id' => $fw, 'latitude' => '10', 'longitude' => '20']]);
T::ok(($r['json']['success'] ?? false) && $row()['location_source'] === 'manual', 'API: manual location');
$r = call_endpoint('api/set_firewall_location.php', ['session' => $adm, 'post' => ['csrf_token' => $csrf, 'firewall_id' => $fw, 'automatic' => 1]]);
T::ok(($r['json']['source'] ?? '') === 'site' && $row()['location_source'] === 'site', 'API: back to automatic');
$r = call_endpoint('api/set_firewall_location.php', ['session' => $users['readonly'], 'post' => ['csrf_token' => $csrf, 'firewall_id' => $fw, 'latitude' => '1', 'longitude' => '1']]);
T::ok($row()['location_source'] === 'site', 'API: read-only users cannot change the location');

$r = call_endpoint('api/get_map_locations.php', ['method' => 'GET', 'session' => $adm]);
$mine = array_values(array_filter($r['json']['firewalls'] ?? [], fn($f) => $f['id'] === $fw));
T::ok($mine && abs($mine[0]['latitude'] - 37.3318) < 1e-6 && $mine[0]['location_source'] === 'site', 'the map shows the address location (never replaced by WAN-IP geolocation)');

// firewall details: real assignment, site shown
$s2 = site_save(['customer_id' => $cid, 'name' => 'HQ', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1]);
$r = call_endpoint('firewall_details.php', ['session' => $adm, 'get' => ['id' => $fw], 'post' => ['csrf' => $csrf, 'update_config' => '1', 'checkin_interval' => 180,
    'speedtest_interval_hours' => 4, 'customer_id' => $cid, 'site_id' => $s2['id'], 'allowed_webgui_ips' => '']]);
$rr = $row();
T::ok((int)$rr['site_id'] === $s2['id'] && $rr['customer_name'] === '__loc AGIT8OR' && $rr['location_source'] === 'site' && abs($rr['latitude'] - 30.2565) < 1e-6,
    'firewall details assigns customer and site through the service (name, ids and location stay in step)');
$other = customer_save(['name' => '__loc Other', 'is_active' => 1]);
$made['cust'][] = $other['id'];
$r = call_endpoint('firewall_details.php', ['session' => $adm, 'get' => ['id' => $fw], 'post' => ['csrf' => $csrf, 'update_config' => '1', 'checkin_interval' => 180,
    'speedtest_interval_hours' => 4, 'customer_id' => $other['id'], 'site_id' => $s2['id'], 'allowed_webgui_ips' => '']]);
T::ok(str_contains($r['body'], 'belongs to a different customer') && (int)$row()['customer_id'] === $cid, "a site of another customer is refused with the reason");
$r = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $adm, 'get' => ['id' => $fw]]);
T::ok(str_contains($r['body'], '__loc AGIT8OR / HQ') && str_contains($r['body'], 'id="d_site_id"'), 'details page shows the site and offers the site selector');
$r = call_endpoint('firewalls.php', ['method' => 'GET', 'session' => $adm]);
T::ok(str_contains($r['body'], '__loc AGIT8OR / HQ'), 'the firewall list shows customer / site');


// ---------------------------------------------------------------------------------------------------
T::group('Map endpoint: customer scope and cached geolocation (3.94.0)');
require_once TEST_ROOT . '/inc/geoip.php';
db()->exec('DELETE FROM geocode_cache');
// Seed the server location so the endpoint makes no remote call in this test.
db()->prepare("INSERT INTO geocode_cache (address_hash, latitude, longitude, display_name, status, looked_up_at) VALUES (?, 30.3, -81.6, '{\"city\":\"Jacksonville\",\"country\":\"US\",\"ip\":\"\"}', 'ok', NOW())")
    ->execute([hash('sha256', 'geoip:server')]);
$scA = customer_save(['name' => '__loc MapA', 'is_active' => 1]); $made['cust'][] = $scA['id'];
$scB = customer_save(['name' => '__loc MapB', 'is_active' => 1]); $made['cust'][] = $scB['id'];
foreach ([[$scA['id'], '__map_a__'], [$scB['id'], '__map_b__']] as [$cid, $host]) {
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, latitude, longitude, location_source) VALUES (?, "198.51.100.90", ?, "online", ?, 10, 10, "manual")')
        ->execute([$host, md5(random_bytes(4)), $cid]);
    $made['fw'][] = (int)db()->lastInsertId();
}
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "technician", 1, "JBSWY3DPEHPK3PXP")')
    ->execute(['__loc_tech' . bin2hex(random_bytes(3))]);
$techId = (int)db()->lastInsertId(); $made['users'][] = $techId;
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$techId, $scA['id']]);
register_shutdown_function(fn() => db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$techId]));
$tech = ['user_id' => $techId, 'username' => 'tech', 'role' => 'technician', 'session_version' => 0, 'twofa_verified' => true,
         'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
$names = fn(array $r) => array_column($r['json']['firewalls'] ?? [], 'hostname');
$r = call_endpoint('api/get_map_locations.php', ['method' => 'GET', 'session' => $tech]);
T::ok(in_array('__map_a__', $names($r), true) && !in_array('__map_b__', $names($r), true),
    "a technician scoped to one customer does not get another customer's firewall (hostname, WAN address) from the map");
$r = call_endpoint('api/get_map_locations.php', ['method' => 'GET', 'session' => $adm]);
T::ok(in_array('__map_a__', $names($r), true) && in_array('__map_b__', $names($r), true), 'an unscoped administrator gets every firewall');

$fetches = [];
// Remote lookups are off unless chosen (geoip_lookup_mode); the seam replaces the remote call itself.
db()->exec("INSERT INTO settings (name, value) VALUES ('geoip_lookup_mode', 'http') ON DUPLICATE KEY UPDATE value = 'http'");
register_shutdown_function(fn() => db()->exec("DELETE FROM settings WHERE name = 'geoip_lookup_mode'"));
$GLOBALS['OPNMGR_GEOIP_FETCH'] = function (string $ip) use (&$fetches) {
    $fetches[] = $ip;
    return $ip === '9.9.9.9' ? false : json_encode(['status' => 'success', 'lat' => 51.5, 'lon' => -0.1, 'city' => 'London', 'country' => 'UK', 'isp' => 'x']);
};
$budget = 5;
$a = geoip_lookup_cached('8.8.4.4', $budget);
$b = geoip_lookup_cached('8.8.4.4', $budget);
T::ok($a && $b && $b['city'] === 'London' && count($fetches) === 1, 'a found location is fetched once and then served from the cache');
geoip_lookup_cached('9.9.9.9', $budget);
geoip_lookup_cached('9.9.9.9', $budget);
T::eq(2, count($fetches), 'a failed lookup is cached too (not retried on every page load)');
$zero = 0;
T::ok(geoip_lookup_cached('1.0.0.1', $zero) === false && count($fetches) === 2, 'with the budget spent, an uncached address costs no remote call');
$budget = 5;
T::ok(geoip_lookup_cached('10.1.2.3', $budget) === false && geoip_lookup_cached('192.0.2.5', $budget) === false && count($fetches) === 2 && $budget === 5,
    'private and reserved addresses are never looked up');
$serverCalls = 0;
db()->prepare('DELETE FROM geocode_cache WHERE address_hash = ?')->execute([hash('sha256', 'geoip:server')]);
$GLOBALS['OPNMGR_SERVER_LOCATION'] = function () use (&$serverCalls) { $serverCalls++; return ['latitude' => 1.0, 'longitude' => 2.0, 'city' => 'C', 'country' => 'D', 'ip' => '']; };
geoip_server_location_cached(); geoip_server_location_cached();
T::eq(1, $serverCalls, 'the management server location is looked up once, then cached');
unset($GLOBALS['OPNMGR_GEOIP_FETCH'], $GLOBALS['OPNMGR_SERVER_LOCATION']);

// 3.100.2: the management server's location can be set on Settings (a site, an address or coordinates).
T::group('Management server location');
db()->exec("DELETE FROM settings WHERE name LIKE 'server\\_location\\_%'");
T::eq(null, server_location_get(), 'nothing set: the map falls back to GeoIP');
T::ok(!server_location_save('coordinates', 0, '', '95', '10')['ok'], 'coordinates out of range are refused');
T::ok(server_location_save('coordinates', 0, '', '39.0997', '-94.5786')['ok'] && abs(server_location_get()['latitude'] - 39.0997) < 1e-6, 'coordinates are saved');
$addr = '1 Test Street, Kansas City, MO';
db()->prepare('INSERT INTO geocode_cache (address_hash, latitude, longitude, display_name, status, looked_up_at) VALUES (?, 38.5, -94.25, ?, "ok", NOW())
               ON DUPLICATE KEY UPDATE latitude = 38.5, longitude = -94.25, status = "ok", looked_up_at = NOW()')
    ->execute([hash('sha256', mb_strtolower(location_normalize_address($addr))), 'Test Street']);
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__sl_cust_' . bin2hex(random_bytes(3))]);
$slCust = (int)db()->lastInsertId();
db()->prepare('INSERT INTO sites (customer_id, name, address) VALUES (?, ?, ?)')->execute([$slCust, 'HQ', $addr]);
$slSite = (int)db()->lastInsertId();
db()->prepare('INSERT INTO sites (customer_id, name, address) VALUES (?, ?, NULL)')->execute([$slCust, 'No address']);
$slBare = (int)db()->lastInsertId();
$r = server_location_save('site', $slBare);
T::ok(!$r['ok'] && str_contains($r['error'], 'no address'), 'a site without an address is refused with what to do');
$r = server_location_save('site', $slSite);
$g = server_location_get();
T::ok($r['ok'] && $g['mode'] === 'site' && $g['site_id'] === $slSite && abs($g['latitude'] - 38.5) < 1e-6 && str_ends_with($g['label'], '/ HQ'), 'a site is located from its address');
$api = call_endpoint('api/get_map_locations.php', ['method' => 'GET', 'session' => $adm]);
$j = json_decode($api['body'], true);
T::ok(isset($j['server']) && abs((float)$j['server']['latitude'] - 38.5) < 1e-6, 'the map shows the server at the configured location');
T::ok(server_location_save('auto')['ok'] && server_location_get() === null, 'automatic clears the setting');
db()->prepare('DELETE FROM sites WHERE customer_id = ?')->execute([$slCust]);
db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$slCust]);

exit(T::summary());
