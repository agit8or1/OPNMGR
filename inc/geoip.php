<?php
/**
 * GeoIP Lookup Helper
 * Uses free ip-api.com service for IP geolocation
 * Rate limit: 45 requests per minute
 */

/** True for an address worth geolocating: public and globally routable (not private, reserved, documentation, ...). */
function geoip_is_public(string $ip): bool
{
    $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    if (defined('FILTER_FLAG_GLOBAL_RANGE')) {   // PHP 8.2+: also excludes documentation, benchmark and shared ranges
        $flags |= FILTER_FLAG_GLOBAL_RANGE;
    }
    return $ip !== '' && filter_var($ip, FILTER_VALIDATE_IP, $flags) !== false;
}

/**
 * Lookup location for an IP address
 *
 * @param string $ip_address IP address to lookup
 * @return array|false Array with lat, lon, city, country or false on failure
 */
function geoip_lookup($ip_address) {
    // Skip private/local IPs
    if (!geoip_is_public((string)$ip_address)) {
        return false;
    }

    // Use ip-api.com free service
    $url = "http://ip-api.com/json/{$ip_address}?fields=status,message,country,city,lat,lon,isp";

    $context = stream_context_create([
        'http' => [
            'timeout' => 3,
            'user_agent' => 'OPNManager'
        ]
    ]);

    // Tests (and offline installations) can replace the remote call.
    $response = isset($GLOBALS['OPNMGR_GEOIP_FETCH']) && is_callable($GLOBALS['OPNMGR_GEOIP_FETCH'])
        ? ($GLOBALS['OPNMGR_GEOIP_FETCH'])($ip_address)
        : @file_get_contents($url, false, $context);

    if ($response === false) {
        error_log("GeoIP: Failed to fetch location for IP: {$ip_address}");
        return false;
    }

    $data = json_decode($response, true);

    if (!$data || $data['status'] !== 'success') {
        error_log("GeoIP: Lookup failed for IP {$ip_address}: " . ($data['message'] ?? 'Unknown error'));
        return false;
    }

    return [
        'latitude' => (float)$data['lat'],
        'longitude' => (float)$data['lon'],
        'city' => $data['city'] ?? '',
        'country' => $data['country'] ?? '',
        'isp' => $data['isp'] ?? ''
    ];
}

/**
 * Update firewall location from WAN IP
 *
 * @param PDO $db Database connection
 * @param int $firewall_id Firewall ID
 * @return bool Success
 */
function geoip_update_firewall_location($db, $firewall_id) {
    try {
        // Get firewall WAN IP
        $stmt = $db->prepare("SELECT wan_ip, hostname FROM firewalls WHERE id = ?");
        $stmt->execute([$firewall_id]);
        $firewall = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$firewall || empty($firewall['wan_ip'])) {
            return false;
        }

        $location = geoip_lookup($firewall['wan_ip']);

        if (!$location) {
            return false;
        }

        // Update firewall location
        $stmt = $db->prepare("
            UPDATE firewalls
            SET latitude = ?,
                longitude = ?,
                notes = CONCAT(COALESCE(notes, ''), '\nGeoIP: ', ?, ', ', ?, ' (', ?, ')')
            WHERE id = ?
        ");

        $stmt->execute([
            $location['latitude'],
            $location['longitude'],
            $location['city'],
            $location['country'],
            $location['isp'],
            $firewall_id
        ]);

        error_log("GeoIP: Updated location for firewall {$firewall_id} ({$firewall['hostname']}): {$location['city']}, {$location['country']} ({$location['latitude']}, {$location['longitude']})");

        return true;
    } catch (Exception $e) {
        error_log("GeoIP: Error updating firewall {$firewall_id}: " . $e->getMessage());
        return false;
    }
}

/**
 * Update all firewall locations from their WAN IPs
 *
 * @param PDO $db Database connection
 * @return array Stats about updates
 */
function geoip_update_all_firewalls($db) {
    $stats = ['success' => 0, 'failed' => 0, 'skipped' => 0];

    try {
        $stmt = $db->query("SELECT id, wan_ip FROM firewalls WHERE wan_ip IS NOT NULL AND wan_ip != ''");
        $firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);

        foreach ($firewalls as $fw) {
            // Rate limiting: sleep 1.5 seconds between requests (max 40/min to stay under 45/min limit)
            if ($stats['success'] > 0) {
                usleep(1500000); // 1.5 seconds
            }

            if (geoip_update_firewall_location($db, $fw['id'])) {
                $stats['success']++;
            } else {
                $stats['failed']++;
            }
        }
    } catch (Exception $e) {
        error_log("GeoIP: Error in batch update: " . $e->getMessage());
    }

    return $stats;
}

/**
 * Get server's public IP and location
 *
 * @return array|false Location data or false
 */
function geoip_get_server_location() {
    // Get server's public IP
    $public_ip = @file_get_contents('https://api.ipify.org');

    if (!$public_ip) {
        error_log("GeoIP: Failed to get server public IP");
        return false;
    }

    $location = geoip_lookup($public_ip);

    if ($location) {
        $location['ip'] = $public_ip;
    }

    return $location;
}


/**
 * Cached IP geolocation (3.94.0). Results go in geocode_cache under sha256("geoip:<ip>"): a found location is kept for
 * 30 days, a failed or empty lookup for 6 hours, so a page that needs many locations does not repeat remote calls on
 * every load. $budget is the number of remote lookups the caller may still make; when it is spent, uncached addresses
 * return false at once and are looked up on a later request. One slow or failing address therefore costs at most one
 * timeout per request, never one per firewall.
 *
 * @return array|false like geoip_lookup()
 */
function geoip_lookup_cached(string $ip, int &$budget)
{
    if (!geoip_is_public($ip)) {
        return false;   // private, reserved, documentation or invalid: never looked up, never logged
    }
    $hash = hash('sha256', 'geoip:' . $ip);
    $row = null;
    try {
        $c = db()->prepare('SELECT * FROM geocode_cache WHERE address_hash = ?');
        $c->execute([$hash]);
        $row = $c->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (Throwable $e) {
        error_log('GeoIP: cache read failed: ' . $e->getMessage());
    }
    if ($row) {
        $age = time() - strtotime((string)$row['looked_up_at']);
        if ($row['status'] === 'ok' && $age < 30 * 86400) {
            $meta = json_decode((string)$row['display_name'], true) ?: [];
            return ['latitude' => (float)$row['latitude'], 'longitude' => (float)$row['longitude'],
                    'city' => (string)($meta['city'] ?? ''), 'country' => (string)($meta['country'] ?? ''), 'isp' => (string)($meta['isp'] ?? '')];
        }
        if ($row['status'] !== 'ok' && $age < 6 * 3600) {
            return false;
        }
    }
    if ($budget <= 0) {
        return false;
    }
    $budget--;
    $loc = geoip_lookup($ip);
    try {
        db()->prepare('INSERT INTO geocode_cache (address_hash, latitude, longitude, display_name, status, looked_up_at) VALUES (?, ?, ?, ?, ?, NOW())
                       ON DUPLICATE KEY UPDATE latitude = VALUES(latitude), longitude = VALUES(longitude), display_name = VALUES(display_name),
                           status = VALUES(status), looked_up_at = NOW()')
            ->execute([$hash, $loc['latitude'] ?? null, $loc['longitude'] ?? null,
                       $loc ? mb_substr(json_encode(['city' => $loc['city'], 'country' => $loc['country'], 'isp' => $loc['isp']]), 0, 255) : null,
                       $loc ? 'ok' : 'error']);
    } catch (Throwable $e) {
        error_log('GeoIP: cache write failed: ' . $e->getMessage());
    }
    return $loc;
}

/**
 * The management server's location, cached for 24 hours (an hour after a failure). It used to be looked up on every
 * map load: one request to api.ipify.org and one to ip-api.com per dashboard view.
 *
 * @return array|false like geoip_get_server_location()
 */
function geoip_server_location_cached()
{
    $hash = hash('sha256', 'geoip:server');
    try {
        $c = db()->prepare('SELECT * FROM geocode_cache WHERE address_hash = ?');
        $c->execute([$hash]);
        $row = $c->fetch(PDO::FETCH_ASSOC) ?: null;
        if ($row) {
            $age = time() - strtotime((string)$row['looked_up_at']);
            if ($row['status'] === 'ok' && $age < 86400) {
                $meta = json_decode((string)$row['display_name'], true) ?: [];
                return ['latitude' => (float)$row['latitude'], 'longitude' => (float)$row['longitude'],
                        'city' => (string)($meta['city'] ?? ''), 'country' => (string)($meta['country'] ?? ''), 'ip' => (string)($meta['ip'] ?? '')];
            }
            if ($row['status'] !== 'ok' && $age < 3600) {
                return false;
            }
        }
    } catch (Throwable $e) {
        error_log('GeoIP: cache read failed: ' . $e->getMessage());
    }
    $loc = isset($GLOBALS['OPNMGR_SERVER_LOCATION']) && is_callable($GLOBALS['OPNMGR_SERVER_LOCATION'])
        ? ($GLOBALS['OPNMGR_SERVER_LOCATION'])()
        : geoip_get_server_location();
    try {
        db()->prepare('INSERT INTO geocode_cache (address_hash, latitude, longitude, display_name, status, looked_up_at) VALUES (?, ?, ?, ?, ?, NOW())
                       ON DUPLICATE KEY UPDATE latitude = VALUES(latitude), longitude = VALUES(longitude), display_name = VALUES(display_name),
                           status = VALUES(status), looked_up_at = NOW()')
            ->execute([$hash, $loc['latitude'] ?? null, $loc['longitude'] ?? null,
                       $loc ? mb_substr(json_encode(['city' => $loc['city'], 'country' => $loc['country'], 'ip' => $loc['ip'] ?? '']), 0, 255) : null,
                       $loc ? 'ok' : 'error']);
    } catch (Throwable $e) {
        error_log('GeoIP: cache write failed: ' . $e->getMessage());
    }
    return $loc;
}

