<?php
/**
 * Map tile provider for the dashboard's Locations widget (3.103.0; OpenStreetMap policy compliance 3.103.2).
 *
 * Modes (Settings > Dashboard map tiles):
 *   osm       OpenStreetMap's public tiles at exactly https://tile.openstreetmap.org/{z}/{x}/{y}.png (the default)
 *   custom    another https XYZ provider configured by an administrator
 *   self      tiles served by this installation (a path starting with /)
 *   disabled  no background map: the widget lists firewall locations instead
 *
 * OpenStreetMap's tile usage policy (https://operations.osmfoundation.org/policies/tiles/) requires the canonical URL
 * without a/b/c subdomains, a valid Referer from web pages, visible attribution linking to the copyright page, and no
 * bulk or prefetch downloads. Without a Referer the server answers HTTP 200 with an "Access blocked" image, which is
 * what 3.103.0's referrerPolicy 'no-referrer' caused. For OpenStreetMap the browser now sends the page's origin only
 * (strict-origin-when-cross-origin: no path, no query string); custom providers keep 'no-referrer'.
 *
 * The browser asks the tile server only for map squares ({z}/{x}/{y}); no firewall, customer or address data is sent.
 * The provider still sees the viewer's IP address, the application's origin (OpenStreetMap only) and the map area.
 * OPNManager itself never requests tiles from the server side (no proxy, no server-side fetch of arbitrary URLs).
 * The configured origin is added to the Content-Security-Policy (inc/header.php), so URLs are validated strictly.
 */

if (!function_exists('dashboard_map_tiles')) {
    if (!defined('DASHBOARD_TILE_OSM')) { define('DASHBOARD_TILE_OSM', 'https://tile.openstreetmap.org/{z}/{x}/{y}.png'); }
    if (!defined('DASHBOARD_TILE_OSM_ORIGIN')) { define('DASHBOARD_TILE_OSM_ORIGIN', 'https://tile.openstreetmap.org'); }
    if (!defined('DASHBOARD_TILE_DISABLED')) { define('DASHBOARD_TILE_DISABLED', 'disabled'); }

    /** True for the canonical OpenStreetMap URL and its deprecated a/b/c/{s} subdomain forms. */
    function dashboard_map_tile_is_osm(string $url): bool
    {
        return (bool)preg_match('#^https?://(\{s\}\.|[abc]\.)?tile\.openstreetmap\.org/\{z\}/\{x\}/\{y\}\.png$#i', trim($url));
    }

    /**
     * The provider in effect.
     * @return array{mode:string, url:string, attribution:string, custom:bool, referrer_policy:string}
     */
    function dashboard_map_tiles(bool $reset = false): array
    {
        static $cache = null;
        if ($reset) { $cache = null; }
        if ($cache !== null) { return $cache; }
        $s = dashboard_map_tile_settings();
        $url = trim($s['dashboard_map_tile_url'] ?? '');
        $attr = trim($s['dashboard_map_attribution'] ?? '');
        $osm = ['mode' => 'osm', 'url' => DASHBOARD_TILE_OSM, 'attribution' => '', 'custom' => false, 'referrer_policy' => 'strict-origin-when-cross-origin'];
        if ($url === DASHBOARD_TILE_DISABLED) {
            return $cache = ['mode' => 'disabled', 'url' => '', 'attribution' => '', 'custom' => false, 'referrer_policy' => 'no-referrer'];
        }
        // Empty, the legacy {s}. default saved by 3.103.0, or any other OpenStreetMap form: the canonical endpoint.
        if ($url === '' || dashboard_map_tile_is_osm($url) || dashboard_map_tile_url_error($url) !== null) {
            return $cache = $osm;
        }
        return $cache = ['mode' => str_starts_with($url, '/') ? 'self' : 'custom', 'url' => $url, 'attribution' => $attr, 'custom' => true,
                         'referrer_policy' => 'no-referrer'];
    }

    function dashboard_map_tile_settings(): array
    {
        try {
            $q = db()->prepare("SELECT `name`, `value` FROM settings WHERE `name` IN ('dashboard_map_tile_url', 'dashboard_map_attribution', 'dashboard_map_last_ok', 'dashboard_map_last_fail', 'dashboard_map_last_fail_reason')");
            $q->execute();
            return array_column($q->fetchAll(PDO::FETCH_ASSOC), 'value', 'name');
        } catch (Throwable $e) {
            return [];
        }
    }

    /** null when the URL is acceptable, else why not. */
    function dashboard_map_tile_url_error(string $url): ?string
    {
        if (strlen($url) > 300 || preg_match('/[\s"\'<>`\\\\]/', $url)) { return 'The URL may not contain spaces, quotes or angle brackets'; }
        if (!str_contains($url, '{z}') || !str_contains($url, '{x}') || !str_contains($url, '{y}')) { return 'The URL must contain {z}, {x} and {y}'; }
        if (preg_match('/[?#]/', $url)) { return 'The URL may not contain a query string or fragment (no cache-busting parameters)'; }
        if (str_starts_with($url, '/') && !str_starts_with($url, '//')) { return null; }   // self-hosted on this installation
        if (!preg_match('#^https://(\{s\}\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{2,5})?/#i', $url)) {
            return 'Use an https:// URL with a host name (optionally starting with {s}.), or a path on this server starting with /';
        }
        return null;
    }

    /** img-src sources for the provider in effect: exact hosts only ({s}. becomes one subdomain wildcard of that host). */
    function dashboard_map_tile_csp_source(): string
    {
        $t = dashboard_map_tiles();
        if ($t['mode'] === 'osm') { return DASHBOARD_TILE_OSM_ORIGIN; }
        if ($t['mode'] !== 'custom' || !preg_match('#^https://(\{s\}\.)?([^/:]+)(:\d+)?/#i', $t['url'], $m)) { return ''; }
        return 'https://' . ($m[1] !== '' ? '*.' : '') . strtolower($m[2]) . ($m[3] ?? '');
    }

    /**
     * connect-src source for the block check (OpenStreetMap only). The browser re-reads one tile it has already
     * displayed, normally from its own cache, to see whether the server labelled it uncacheable, which is how
     * OpenStreetMap marks an "Access blocked" image; the image itself cannot tell.
     */
    function dashboard_map_tile_connect_source(): string
    {
        return dashboard_map_tiles()['mode'] === 'osm' ? DASHBOARD_TILE_OSM_ORIGIN : '';
    }

    /**
     * @param string $mode osm | custom | self | disabled
     * @return array{ok:bool, error:string}
     */
    function dashboard_map_tiles_save(string $mode, string $url = '', string $attribution = ''): array
    {
        $url = trim($url);
        $attribution = trim($attribution);
        // 3.103.0 forms posted only a URL: empty meant OpenStreetMap, anything else a custom provider.
        if (!in_array($mode, ['osm', 'custom', 'self', 'disabled'], true)) {
            $mode = $url === '' || dashboard_map_tile_is_osm($url) ? 'osm' : (str_starts_with($url, '/') ? 'self' : 'custom');
        }
        if ($mode === 'osm' || $mode === 'disabled') {
            $store = $mode === 'osm' ? '' : DASHBOARD_TILE_DISABLED;
            $attribution = '';
        } else {
            if ($url === '') { return ['ok' => false, 'error' => 'Enter the tile URL']; }
            if (dashboard_map_tile_is_osm($url)) { return dashboard_map_tiles_save('osm'); }
            if (($err = dashboard_map_tile_url_error($url)) !== null) { return ['ok' => false, 'error' => $err]; }
            if ($mode === 'self' && !str_starts_with($url, '/')) { return ['ok' => false, 'error' => 'A self-hosted URL is a path on this server, starting with /'];  }
            if ($mode === 'custom' && str_starts_with($url, '/')) { return ['ok' => false, 'error' => 'A custom provider URL starts with https://']; }
            if (mb_strlen($attribution) > 200 || preg_match('/[<>]/', $attribution)) { return ['ok' => false, 'error' => 'The attribution is plain text, up to 200 characters']; }
            if ($attribution === '') { return ['ok' => false, 'error' => 'Tile providers require attribution; enter the text they ask for (for OpenStreetMap data: © OpenStreetMap contributors)']; }
            $store = $url;
        }
        $q = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
        $q->execute(['dashboard_map_tile_url', $store]);
        $q->execute(['dashboard_map_attribution', $attribution]);
        // A new provider starts with a clean record.
        db()->exec("DELETE FROM settings WHERE name IN ('dashboard_map_last_ok', 'dashboard_map_last_fail', 'dashboard_map_last_fail_reason')");
        dashboard_map_tiles(true);
        // Only the host is logged: a provider URL can carry an API key in its path.
        $host = $mode === 'custom' ? (string)parse_url(str_replace('{s}.', '', $url), PHP_URL_HOST) : '';
        audit_log('settings.dashboard_map_tiles', ['message' => 'Dashboard map tiles: ' . ['osm' => 'OpenStreetMap (default)', 'disabled' => 'disabled (locations list only)',
                                                     'self' => 'self-hosted on this server', 'custom' => 'custom provider ' . $host][$mode]]);
        return ['ok' => true, 'error' => ''];
    }

    /**
     * Record what a browser observed (Settings shows it). Throttled: one write per state every ten minutes.
     * $state ok | error | blocked | csp
     */
    function dashboard_map_tiles_report(string $state): bool
    {
        if (!in_array($state, ['ok', 'error', 'blocked', 'csp'], true)) { return false; }
        $s = dashboard_map_tile_settings();
        $key = $state === 'ok' ? 'dashboard_map_last_ok' : 'dashboard_map_last_fail';
        if (!empty($s[$key]) && strtotime($s[$key]) > time() - 600 && ($state === 'ok' || ($s['dashboard_map_last_fail_reason'] ?? '') === $state)) {
            return true;
        }
        $q = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
        $q->execute([$key, date('Y-m-d H:i:s')]);
        if ($state !== 'ok') { $q->execute(['dashboard_map_last_fail_reason', $state]); }
        return true;
    }
}
