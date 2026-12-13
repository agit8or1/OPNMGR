<?php
/**
 * Firewall map location (3.90.1).
 *
 * Precedence, recorded in firewalls.location_source:
 *   manual   - coordinates an operator set on the firewall (never overwritten automatically)
 *   site     - the geocoded address of the firewall's site
 *   customer - the geocoded address of the firewall's customer
 *   geoip    - the WAN address's IP geolocation (the map's fallback, api/get_map_locations.php)
 * Saving a customer or site address, or assigning a firewall, re-locates the affected firewalls.
 *
 * Addresses are geocoded with OpenStreetMap Nominatim (https://nominatim.org): only the address text is sent, at
 * most one request per second, with results cached (found / not found for 30 days, errors retried after an hour).
 * The setting address_geocoding_enabled = 0 turns lookups off; addresses then never leave the manager.
 * Test seam: $GLOBALS['OPNMGR_GEOCODER'] = fn(string $address): ?array{lat:float, lon:float, label:string}.
 */

require_once __DIR__ . '/integrations/http.php';

const LOCATION_GEOCODER_URL = 'https://nominatim.openstreetmap.org/search';

if (!function_exists('location_setting')) {
    function location_setting(string $name, string $default): string
    {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return $v === false ? $default : (string)$v;
        } catch (Throwable $e) {
            return $default;
        }
    }

    function location_normalize_address(?string $a): string
    {
        return trim((string)preg_replace('/\s+/', ' ', (string)$a));
    }

    /**
     * Coordinates for an address, or null (empty, not found, lookup disabled or failed).
     * @return array{lat:float, lon:float, label:string}|null
     */
    function location_geocode(?string $address): ?array
    {
        $addr = location_normalize_address($address);
        if ($addr === '' || mb_strlen($addr) > 500) {
            return null;
        }
        $hash = hash('sha256', mb_strtolower($addr));
        $c = db()->prepare('SELECT * FROM geocode_cache WHERE address_hash = ?');
        $c->execute([$hash]);
        $row = $c->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            $age = time() - strtotime((string)$row['looked_up_at']);
            if ($row['status'] === 'ok') {
                return ['lat' => (float)$row['latitude'], 'lon' => (float)$row['longitude'], 'label' => (string)$row['display_name']];
            }
            if ($row['status'] === 'not_found' && $age < 30 * 86400) {
                return null;
            }
            if ($row['status'] === 'error' && $age < 3600) {
                return null;
            }
        }
        if (location_setting('address_geocoding_enabled', '1') !== '1') {
            return null;
        }
        [$result, $status] = location_geocode_query($addr);
        // Geocoders often fail on unit details ("Suite 145", "Unit 3", "Floor 2", "#200"): retry without them.
        $simple = location_strip_unit($addr);
        if ($result === null && $status === 'not_found' && $simple !== $addr && $simple !== '') {
            [$result, $status] = location_geocode_query($simple);
        }
        if ($result !== null && (abs($result['lat']) > 90 || abs($result['lon']) > 180)) {
            [$result, $status] = [null, 'not_found'];
        }
        db()->prepare('INSERT INTO geocode_cache (address_hash, latitude, longitude, display_name, status, looked_up_at) VALUES (?, ?, ?, ?, ?, NOW())
                       ON DUPLICATE KEY UPDATE latitude = VALUES(latitude), longitude = VALUES(longitude), display_name = VALUES(display_name),
                           status = VALUES(status), looked_up_at = NOW()')
            ->execute([$hash, $result['lat'] ?? null, $result['lon'] ?? null, $result['label'] ?? null, $status]);
        return $result;
    }

    /** Remove suite / unit / floor / room / "#n" parts of an address. */
    function location_strip_unit(string $addr): string
    {
        // "fl" is deliberately absent: it is also the Florida state code. The unit value must contain a digit.
        $s = preg_replace('/,?\s*\b(suite|ste|unit|apt|apartment|floor|room|rm|bldg|building)\b\.?\s*#?\s*[\w-]*\d[\w-]*/i', '', $addr);
        $s = preg_replace('/,?\s*#\s*[\w-]*\d[\w-]*/', '', (string)$s);
        return location_normalize_address(preg_replace('/\s*,\s*,/', ',', (string)$s));
    }

    /** One geocoder query. @return array{0: ?array, 1: string} result and status (ok | not_found | error) */
    function location_geocode_query(string $addr): array
    {
        $result = null;
        $status = 'error';
        if (isset($GLOBALS['OPNMGR_GEOCODER']) && is_callable($GLOBALS['OPNMGR_GEOCODER'])) {
            $result = ($GLOBALS['OPNMGR_GEOCODER'])($addr);
            $status = $result ? 'ok' : 'not_found';
        } else {
            // Nominatim usage policy: at most one request per second, identify the application.
            static $last = 0.0;
            $wait = 1.0 - (microtime(true) - $last);
            if ($wait > 0) {
                usleep((int)($wait * 1e6));
            }
            $last = microtime(true);
            $ver = defined('APP_VERSION') ? APP_VERSION : 'dev';
            $r = integration_http_request(LOCATION_GEOCODER_URL . '?' . http_build_query(['format' => 'jsonv2', 'limit' => 1, 'q' => $addr]), [
                'method' => 'GET', 'timeout' => 8, 'max_bytes' => 65536,
                'headers' => ['Accept: application/json', 'User-Agent: OPNManager/' . $ver . ' (self-hosted firewall manager; address geocoding)'],
            ]);
            if ($r['ok']) {
                $j = json_decode($r['body'], true);
                if (is_array($j) && isset($j[0]['lat'], $j[0]['lon']) && is_numeric($j[0]['lat']) && is_numeric($j[0]['lon'])) {
                    $result = ['lat' => (float)$j[0]['lat'], 'lon' => (float)$j[0]['lon'], 'label' => mb_substr((string)($j[0]['display_name'] ?? $addr), 0, 255)];
                    $status = 'ok';
                } elseif (is_array($j)) {
                    $status = 'not_found';
                }
            }
        }
        return [$result, $status];
    }

    /**
     * Recompute a firewall's location from its site or customer address. Manual locations are kept.
     * @return array{source:?string, lat:?float, lon:?float, label:string, reason:string}
     */
    function location_refresh_firewall(int $firewallId): array
    {
        $s = db()->prepare('SELECT f.id, f.location_source, f.latitude, f.longitude, s.address AS site_address, s.name AS site_name,
                                   c.address AS customer_address, c.name AS customer_name
                            FROM firewalls f LEFT JOIN sites s ON s.id = f.site_id LEFT JOIN customers c ON c.id = f.customer_id WHERE f.id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw) {
            return ['source' => null, 'lat' => null, 'lon' => null, 'label' => '', 'reason' => 'unknown firewall'];
        }
        if ($fw['location_source'] === 'manual') {
            return ['source' => 'manual', 'lat' => (float)$fw['latitude'], 'lon' => (float)$fw['longitude'], 'label' => 'set manually', 'reason' => ''];
        }
        foreach ([['site', $fw['site_address'], $fw['site_name']], ['customer', $fw['customer_address'], $fw['customer_name']]] as [$src, $addr, $who]) {
            if (location_normalize_address($addr) === '') {
                continue;
            }
            $g = location_geocode($addr);
            if ($g) {
                db()->prepare('UPDATE firewalls SET latitude = ?, longitude = ?, location_source = ?, location_label = ? WHERE id = ?')
                    ->execute([$g['lat'], $g['lon'], $src, mb_substr("{$who}: {$g['label']}", 0, 255), $firewallId]);
                return ['source' => $src, 'lat' => $g['lat'], 'lon' => $g['lon'], 'label' => $g['label'], 'reason' => ''];
            }
        }
        // No usable address: fall back to IP geolocation, which the map computes on its next load.
        if (in_array($fw['location_source'], ['site', 'customer'], true) || $fw['location_source'] === null) {
            db()->prepare('UPDATE firewalls SET latitude = NULL, longitude = NULL, location_source = NULL, location_label = NULL WHERE id = ?')->execute([$firewallId]);
        }
        $why = location_setting('address_geocoding_enabled', '1') !== '1' ? 'address lookups are turned off'
            : (location_normalize_address($fw['site_address']) . location_normalize_address($fw['customer_address']) === '' ? 'no site or customer address' : 'the address could not be located');
        return ['source' => 'geoip', 'lat' => null, 'lon' => null, 'label' => '', 'reason' => $why];
    }

    function location_refresh_customer(int $customerId): int
    {
        $s = db()->prepare('SELECT id FROM firewalls WHERE customer_id = ?');
        $s->execute([$customerId]);
        $n = 0;
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $id) {
            location_refresh_firewall((int)$id);
            $n++;
        }
        return $n;
    }

    function location_refresh_site(int $siteId): int
    {
        $s = db()->prepare('SELECT id FROM firewalls WHERE site_id = ?');
        $s->execute([$siteId]);
        $n = 0;
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $id) {
            location_refresh_firewall((int)$id);
            $n++;
        }
        return $n;
    }

    /** Set (manual) or clear (back to automatic) a firewall's location. */
    function location_set_manual(int $firewallId, ?float $lat, ?float $lon): array
    {
        if ($lat === null || $lon === null) {
            db()->prepare('UPDATE firewalls SET location_source = NULL WHERE id = ?')->execute([$firewallId]);
            $r = location_refresh_firewall($firewallId);
            audit_log('firewall.location', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
                'message' => 'Location set to automatic (' . ($r['source'] ?? 'geoip') . ')']);
            return ['ok' => true, 'result' => $r];
        }
        if ($lat < -90 || $lat > 90 || $lon < -180 || $lon > 180) {
            return ['ok' => false, 'error' => 'Latitude must be -90..90 and longitude -180..180'];
        }
        db()->prepare('UPDATE firewalls SET latitude = ?, longitude = ?, location_source = "manual", location_label = "set manually" WHERE id = ?')
            ->execute([$lat, $lon, $firewallId]);
        audit_log('firewall.location', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Location set manually to %.5f, %.5f', $lat, $lon)]);
        return ['ok' => true];
    }
}

if (!function_exists('server_location_get')) {
    /**
     * Where the management server is shown on the map (3.100.2). Set on Settings: from one of the sites (its address),
     * from an address, or from coordinates. Without a setting the map falls back to a GeoIP lookup of the server's
     * public address, which often points at the hosting provider rather than the real location.
     * @return array{latitude:float, longitude:float, label:string, mode:string, site_id:int}|null
     */
    function server_location_get(): ?array
    {
        try {
            $rows = db()->query("SELECT name, value FROM settings WHERE name LIKE 'server_location_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
        } catch (Throwable $e) {
            return null;
        }
        $lat = $rows['server_location_lat'] ?? '';
        $lon = $rows['server_location_lon'] ?? '';
        if (!is_numeric($lat) || !is_numeric($lon)) {
            return null;
        }
        return ['latitude' => (float)$lat, 'longitude' => (float)$lon, 'label' => (string)($rows['server_location_label'] ?? ''),
                'mode' => (string)($rows['server_location_mode'] ?? 'manual'), 'site_id' => (int)($rows['server_location_site_id'] ?? 0)];
    }

    /**
     * Save the server's location. $mode: 'site' (geocode that site's address), 'address' (geocode an address),
     * 'coordinates' (latitude and longitude as given), 'auto' (clear the setting: GeoIP again).
     * @return array{ok:bool, error:string}
     */
    function server_location_save(string $mode, int $siteId = 0, string $address = '', string $lat = '', string $lon = ''): array
    {
        $put = function (array $kv): void {
            $q = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
            foreach ($kv as $k => $v) { $q->execute([$k, (string)$v]); }
        };
        if ($mode === 'auto') {
            db()->exec("DELETE FROM settings WHERE name LIKE 'server\\_location\\_%'");
            audit_log('settings.server_location', ['message' => 'Management server location: automatic (GeoIP)']);
            return ['ok' => true, 'error' => ''];
        }
        if ($mode === 'site') {
            $q = db()->prepare('SELECT s.name, s.address, c.name AS customer FROM sites s LEFT JOIN customers c ON c.id = s.customer_id WHERE s.id = ?');
            $q->execute([$siteId]);
            $site = $q->fetch(PDO::FETCH_ASSOC);
            if (!$site) {
                return ['ok' => false, 'error' => 'Choose a site'];
            }
            if (trim((string)$site['address']) === '') {
                return ['ok' => false, 'error' => "The site '{$site['name']}' has no address; add one on the Sites page, or enter the address here"];
            }
            $g = location_geocode($site['address']);
            if (!$g) {
                return ['ok' => false, 'error' => "The address of '{$site['name']}' could not be located; enter coordinates instead"];
            }
            $label = ($site['customer'] ? $site['customer'] . ' / ' : '') . $site['name'];
            [$la, $lo] = [$g['lat'], $g['lon']];
        } elseif ($mode === 'address') {
            $g = location_geocode($address);
            if (!$g) {
                return ['ok' => false, 'error' => 'That address could not be located; check it, or enter coordinates instead'];
            }
            [$la, $lo, $label] = [$g['lat'], $g['lon'], location_normalize_address($address)];
        } elseif ($mode === 'coordinates') {
            if (!is_numeric($lat) || !is_numeric($lon) || abs((float)$lat) > 90 || abs((float)$lon) > 180) {
                return ['ok' => false, 'error' => 'Latitude -90 to 90 and longitude -180 to 180, e.g. 39.0997 and -94.5786'];
            }
            [$la, $lo, $label] = [(float)$lat, (float)$lon, sprintf('%.5f, %.5f', $lat, $lon)];
        } else {
            return ['ok' => false, 'error' => 'Unknown location mode'];
        }
        $put(['server_location_mode' => $mode, 'server_location_site_id' => $mode === 'site' ? $siteId : 0,
              'server_location_lat' => round($la, 6), 'server_location_lon' => round($lo, 6), 'server_location_label' => mb_substr($label, 0, 200)]);
        audit_log('settings.server_location', ['message' => sprintf('Management server location set (%s): %s at %.4f, %.4f', $mode, $label, $la, $lo)]);
        return ['ok' => true, 'error' => ''];
    }
}
