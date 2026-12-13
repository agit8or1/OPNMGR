<?php
/**
 * Map tile provider for the dashboard's Locations widget (3.103.0).
 *
 * Default: OpenStreetMap's public tile servers, as before. An administrator can point the map at another provider or
 * at self-hosted tiles. The browser asks the tile server only for map squares ({z}/{x}/{y}); no firewall, customer
 * or address data is sent to it. The configured origin is added to the Content-Security-Policy (inc/header.php), so
 * the URL is validated strictly: https with {z}, {x} and {y}, or a path on this installation. The attribution is
 * plain text (the map shows it escaped).
 */

if (!function_exists('dashboard_map_tiles')) {
    if (!defined('DASHBOARD_TILE_DEFAULT')) { define('DASHBOARD_TILE_DEFAULT', 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png'); }

    /** @return array{url:string, attribution:string, custom:bool} */
    function dashboard_map_tiles(): array
    {
        static $cache = null;
        if ($cache !== null) { return $cache; }
        $url = '';
        $attr = '';
        try {
            $q = db()->prepare("SELECT `name`, `value` FROM settings WHERE `name` IN ('dashboard_map_tile_url', 'dashboard_map_attribution')");
            $q->execute();
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                if ($r['name'] === 'dashboard_map_tile_url') { $url = trim((string)$r['value']); }
                else { $attr = trim((string)$r['value']); }
            }
        } catch (Throwable $e) {}
        if ($url === '' || dashboard_map_tile_url_error($url) !== null) {
            return $cache = ['url' => DASHBOARD_TILE_DEFAULT, 'attribution' => '© OpenStreetMap contributors', 'custom' => false];
        }
        return $cache = ['url' => $url, 'attribution' => $attr, 'custom' => true];
    }

    /** null when the URL is acceptable, else why not. */
    function dashboard_map_tile_url_error(string $url): ?string
    {
        if (strlen($url) > 300 || preg_match('/[\s"\'<>`\\\\]/', $url)) { return 'The URL may not contain spaces, quotes or angle brackets'; }
        if (!str_contains($url, '{z}') || !str_contains($url, '{x}') || !str_contains($url, '{y}')) { return 'The URL must contain {z}, {x} and {y}'; }
        if (str_starts_with($url, '/') && !str_starts_with($url, '//')) { return null; }   // self-hosted on this installation
        if (!preg_match('#^https://(\{s\}\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{2,5})?/#i', $url)) {
            return 'Use an https:// URL with a host name (optionally starting with {s}.), or a path on this server starting with /';
        }
        return null;
    }

    /** The CSP img-src source for the configured provider ('' for the default or a same-origin path). */
    function dashboard_map_tile_csp_source(): string
    {
        $t = dashboard_map_tiles();
        if (!$t['custom'] || str_starts_with($t['url'], '/')) { return ''; }
        if (!preg_match('#^https://(\{s\}\.)?([^/:]+)(:\d+)?/#i', $t['url'], $m)) { return ''; }
        return 'https://' . ($m[1] !== '' ? '*.' : '') . strtolower($m[2]) . ($m[3] ?? '');
    }

    function dashboard_map_tiles_save(string $url, string $attribution): array
    {
        $url = trim($url);
        $attribution = trim($attribution);
        if ($url !== '' && ($err = dashboard_map_tile_url_error($url)) !== null) { return ['ok' => false, 'error' => $err]; }
        if (mb_strlen($attribution) > 200 || preg_match('/[<>]/', $attribution)) { return ['ok' => false, 'error' => 'The attribution is plain text, up to 200 characters']; }
        if ($url !== '' && $attribution === '') { return ['ok' => false, 'error' => 'Tile providers require attribution; enter the text they ask for']; }
        $q = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
        $q->execute(['dashboard_map_tile_url', $url]);
        $q->execute(['dashboard_map_attribution', $url === '' ? '' : $attribution]);
        audit_log('settings.dashboard_map_tiles', ['message' => $url === '' ? 'Dashboard map tiles: OpenStreetMap (default)' : 'Dashboard map tiles: ' . $url]);
        return ['ok' => true, 'error' => ''];
    }
}
