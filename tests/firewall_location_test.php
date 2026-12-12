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
T::ok($r['status'] === 200 && str_contains($r['body'], 'id="editSiteModal"') && str_contains($r['body'], 'onclick="editSite(this)"'), 'customers page offers site editing');
$r = call_endpoint('customers.php', ['session' => $adm, 'post' => ['csrf' => $csrf, 'edit_site' => '', 'site_id' => $s['id'], 'customer_id' => $cid, 'name' => 'West coast',
    'address' => '1 Infinite Loop, Cupertino, CA', 'is_active' => 1]]);
T::ok(str_contains($r['body'], 'Site updated.') && str_contains($r['body'], 'now follow this address'), 'editing a site address reports that map locations follow it');
$r = call_endpoint('customers.php', ['session' => $adm, 'post' => ['csrf' => $csrf, 'edit_customer' => '', 'customer_id' => $cid, 'name' => '__loc AGIT8OR',
    'address' => 'nowhere at all', 'is_active' => 1]]);
T::ok(str_contains($r['body'], 'could not be found on the map'), 'an address that cannot be located is reported, not silently ignored');
customer_save(['name' => '__loc AGIT8OR', 'address' => '4905 Belfort Road, Jacksonville, FL 32256', 'is_active' => 1], $cid);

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

exit(T::summary());
