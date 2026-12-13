<?php
require_once __DIR__ . '/../inc/firewall_policy.php';
require_once __DIR__ . '/../inc/bootstrap.php';

requireLogin();

/**
 * Get Map Locations API
 * Returns server and firewall locations for map display
 * Uses GeoIP lookups for automatic location detection
 */
require_once __DIR__ . '/../inc/geoip.php';

header('Content-Type: application/json');

try {
    // A location set on Settings wins (3.100.2); otherwise GeoIP of the server's public address, cached (3.94.0).
    require_once __DIR__ . '/../inc/firewall_location.php';
    $configured = server_location_get();
    $server_geoip = $configured
        ? ['latitude' => $configured['latitude'], 'longitude' => $configured['longitude'], 'city' => $configured['label'], 'country' => '', 'ip' => '']
        : geoip_server_location_cached();

    $server_location = [
        'type' => 'server',
        'name' => 'Management Server',
        'hostname' => opnmgr_server_host() ?: 'Management Server',
        'latitude' => $server_geoip ? $server_geoip['latitude'] : 39.0997,
        'longitude' => $server_geoip ? $server_geoip['longitude'] : -94.5786,
        'city' => $server_geoip['city'] ?? '',
        'country' => $server_geoip['country'] ?? '',
        'ip' => $server_geoip['ip'] ?? '',
        'status' => 'online'
    ];

    // Firewalls with a WAN IP or a stored location, within the user's customer scope (3.94.0: this endpoint returned
    // every firewall's hostname and WAN address to any signed-in user).
    [$scopeWhere, $scopeParams] = scope_sql('customer_id');
    $stmt = db()->prepare("
        SELECT
            id,
            hostname,
            customer_name,
            status,
            latitude,
            longitude,
            location_source,
            location_label,
            wan_ip,
            wan_interface_stats,
            last_checkin
        FROM firewalls
        WHERE ((wan_ip IS NOT NULL AND wan_ip != '')
           OR (latitude IS NOT NULL AND latitude != 0)
           OR (longitude IS NOT NULL AND longitude != 0))
          AND {$scopeWhere}
        ORDER BY hostname ASC
    ");
    $stmt->execute($scopeParams);

    $firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);

    // Format firewall data with GeoIP fallback
    $firewall_locations = [];
    $lookupBudget = 3;   // remote lookups per request; the rest are cached or picked up on later loads
    foreach ($firewalls as $fw) {
        // The reported wan_ip can be the LAN address; geolocating that yields
        // nothing, so the marker silently never appears.
        $fw['wan_ip'] = firewall_wan_address($fw);
        $lat = (float)$fw['latitude'];
        $lon = (float)$fw['longitude'];

        $city = '';
        $country = '';

        $source = $fw['location_source'] ?: null;
        if (in_array($source, ['manual', 'site', 'customer'], true) && ($lat != 0 || $lon != 0)) {
            $city = (string)($fw['location_label'] ?? '');   // address or manual: never replaced by IP geolocation
        } elseif (($lat == 0 && $lon == 0) && !empty($fw['wan_ip'])) {
            $geoip = geoip_lookup_cached((string)$fw['wan_ip'], $lookupBudget);   // fallback: geolocate the (derived) WAN address
            if ($geoip) {
                $lat = $geoip['latitude'];
                $lon = $geoip['longitude'];
                $city = $geoip['city'];
                $country = $geoip['country'];
                $source = 'geoip';
                db()->prepare("UPDATE firewalls SET latitude = ?, longitude = ?, location_source = 'geoip', location_label = ? WHERE id = ?")
                    ->execute([$lat, $lon, mb_substr(trim("{$city}, {$country}", ', ') . ' (from WAN IP)', 0, 255), $fw['id']]);
            }
        } elseif ($lat != 0 || $lon != 0) {
            $city = (string)($fw['location_label'] ?? '');
        }

        // Only include if we have valid coordinates
        if ($lat != 0 || $lon != 0) {
            $firewall_locations[] = [
                'type' => 'firewall',
                'id' => (int)$fw['id'],
                'name' => $fw['customer_name'] ?: $fw['hostname'],
                'hostname' => $fw['hostname'],
                'latitude' => $lat,
                'longitude' => $lon,
                'city' => $city,
                'country' => $country,
                'location_source' => $source,
                'status' => $fw['status'],
                'wan_ip' => $fw['wan_ip'],
                'last_checkin' => $fw['last_checkin']
            ];
        }
    }

    echo json_encode([
        'success' => true,
        'server' => $server_location,
        'firewalls' => $firewall_locations,
        'total_locations' => count($firewall_locations) + 1
    ]);

} catch (Exception $e) {
    error_log("get_map_locations.php error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'error' => 'Failed to load map locations'
    ]);
}
?>
