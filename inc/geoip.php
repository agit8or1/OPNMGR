<?php
/**
 * GeoIP Lookup Helper (ip-api.com).
 *
 * ip-api.com serves HTTPS only on its paid endpoint (pro.ip-api.com, with a key); the free endpoint is plain HTTP
 * (rate limit 45 requests per minute). A plain-HTTP answer can be read and changed on the way, and the request
 * discloses the firewall's address to anyone on the path, so the provider is chosen by the setting
 * geoip_lookup_mode (Settings > Management server location):
 *
 *   off    (default) no remote lookup; firewalls are placed by their manual, site or customer location only
 *   https  https://pro.ip-api.com with the key in the credential setting geoip_ipapi_key (encrypted)
 *   http   the free http://ip-api.com endpoint, an explicit opt-in to an unauthenticated lookup
 *
 * Test seam: $GLOBALS['OPNMGR_GEOIP_FETCH'] = fn(string $ip, string $url): string|false replaces the remote call.
 */

require_once __DIR__ . '/secrets.php';

const GEOIP_FIELDS = 'status,message,country,city,lat,lon,isp';

/** The configured lookup mode: 'off', 'https' or 'http' (unknown values are off). */
function geoip_lookup_mode(): string
{
    try {
        $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
        $s->execute(['geoip_lookup_mode']);
        $v = (string)$s->fetchColumn();
    } catch (Throwable $e) {
        return 'off';
    }
    return in_array($v, ['https', 'http'], true) ? $v : 'off';
}

/** The URL to query for an address, or null when lookups are off (or https is chosen without a key). */
function geoip_lookup_url(string $ip): ?string
{
    $mode = geoip_lookup_mode();
    if ($mode === 'https') {
        $key = get_secret_setting('geoip_ipapi_key');
        return $key === '' ? null
            : 'https://pro.ip-api.com/json/' . rawurlencode($ip) . '?fields=' . GEOIP_FIELDS . '&key=' . rawurlencode($key);
    }
    if ($mode === 'http') {
        return 'http://ip-api.com/json/' . rawurlencode($ip) . '?fields=' . GEOIP_FIELDS;
    }
    return null;
}

/**
 * Save the lookup mode and, when given, the ip-api.com key (encrypted). An empty key keeps the stored one.
 *
 * @return array{ok: bool, error: string}
 */
function geoip_settings_save(string $mode, string $key): array
{
    $key = trim($key);
    if (!in_array($mode, ['off', 'https', 'http'], true)) {
        return ['ok' => false, 'error' => 'unknown mode.'];
    }
    if ($key !== '' && !preg_match('/^[A-Za-z0-9]{4,64}$/', $key)) {
        return ['ok' => false, 'error' => 'the key must be letters and digits.'];
    }
    if ($mode === 'https' && $key === '' && get_secret_setting('geoip_ipapi_key') === '') {
        return ['ok' => false, 'error' => 'HTTPS lookups need an ip-api.com key.'];
    }
    if ($key !== '') {
        save_secret_setting('geoip_ipapi_key', $key);
    }
    save_setting('geoip_lookup_mode', $mode);
    return ['ok' => true, 'error' => ''];
}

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

    $url = geoip_lookup_url((string)$ip_address);
    if ($url === null) {
        return false;   // lookups are off (geoip_lookup_mode), or https was chosen without a key
    }

    $context = stream_context_create([
        'http' => [
            'timeout' => 3,
            'user_agent' => 'OPNManager',
            'follow_location' => 0,
        ],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);

    // Tests (and offline installations) can replace the remote call.
    $response = isset($GLOBALS['OPNMGR_GEOIP_FETCH']) && is_callable($GLOBALS['OPNMGR_GEOIP_FETCH'])
        ? ($GLOBALS['OPNMGR_GEOIP_FETCH'])((string)$ip_address, $url)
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
    if (geoip_lookup_url('192.0.2.1') === null) {
        return false;   // lookups are off: do not ask for the public address either
    }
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
    if ($budget <= 0 || geoip_lookup_url($ip) === null) {
        return false;   // budget spent, or lookups off: nothing is cached, so turning them on takes effect at once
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

