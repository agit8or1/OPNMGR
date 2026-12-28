<?php
/**
 * OPNManager Version Management
 * Single source of truth for all version information
 * Version is read from VERSION file to avoid hardcoding
 */

// Read version from VERSION file
$version_file = __DIR__ . '/../VERSION';
$app_version = file_exists($version_file) ? trim(file_get_contents($version_file)) : '2.2.3';

if (!defined('APP_NAME')) { define('APP_NAME', 'OPNManager'); }
if (!defined('APP_VERSION')) { define('APP_VERSION', $app_version); }
if (!defined('APP_VERSION_DATE')) { define('APP_VERSION_DATE', '2026-12-27'); }
if (!defined('APP_VERSION_NAME')) { define('APP_VERSION_NAME', 'Customer portal, SAML and LDAP sign-in, m0nitor connector'); }

// AGENT_VERSION is THE single constant for "newest agent available to install".
// Its value must match the newest released tarball in downloads/plugins/, because
// that is the only version a firewall can actually be upgraded to - an unreleased
// source bump here tells every agent to fetch a package that does not exist.
// inc/agent_version.php aliases LATEST_AGENT_VERSION to it; do not redefine it there.
// scripts/check_versions.php enforces this against the released artifact.
if (!defined('AGENT_VERSION')) { define('AGENT_VERSION', '1.9.9'); }
if (!defined('AGENT_VERSION_DATE')) { define('AGENT_VERSION_DATE', '2026-12-16'); }
// Oldest manager that can serve AGENT_VERSION (1.8.2 sends Ookla results, which
// 3.80.0 was the first to accept). Written into signed agent release records;
// a manager older than this refuses to stage the package.
if (!defined('AGENT_MIN_MANAGER_VERSION')) { define('AGENT_MIN_MANAGER_VERSION', '3.80.0'); }
// The pfSense agent (agent/pfsense/) is a separate package with its own
// version line: it shares the check-in protocol, not the OPNsense plugin.
if (!defined('PFSENSE_AGENT_VERSION')) { define('PFSENSE_AGENT_VERSION', '1.0.8'); }
if (!defined('AGENT_MIN_VERSION')) { define('AGENT_MIN_VERSION', '1.3.0'); } // Minimum supported agent version

// First agent release that collects OPNsense health telemetry (gateways, VPN,
// CARP, services, certificates). Firewalls below this report no health sections
// and are shown as "not reporting" rather than as a wall of false failures.
if (!defined('AGENT_HEALTH_MIN_VERSION')) { define('AGENT_HEALTH_MIN_VERSION', '1.6.0'); }

if (!defined('DATABASE_VERSION')) { define('DATABASE_VERSION', '1.4.0'); }
if (!defined('API_VERSION')) { define('API_VERSION', '1.1.0'); }
if (!defined('TUNNEL_PROXY_VERSION')) { define('TUNNEL_PROXY_VERSION', '2.1.0'); }

// System information
define('PHP_MIN_VERSION', '8.0');
define('BOOTSTRAP_VERSION', '5.3.8');
define('JQUERY_VERSION', '3.7.1');

// Changelog entries (most recent first)
function getChangelogEntries($limit = 10) {
    // The release history lives in inc/changelog.json (3.137.0): one entry per release, newest first, the text the
    // About page shows. It grew with every release as a PHP array literal, which the code-size baselines then counted
    // as code. $limit was once accepted and ignored (about.php asks for 3 and rendered the whole history): slice here.
    static $entries = null;
    if ($entries === null) {
        $decoded = json_decode((string)@file_get_contents(__DIR__ . '/changelog.json'), true);
        $entries = is_array($decoded) ? $decoded : [];
    }
    $limit = (int) $limit;
    return $limit > 0 ? array_slice($entries, 0, $limit) : $entries;
}

// Get system health status for about page (guarded to avoid conflict with api/health_monitor.php)
if (!function_exists('getSystemHealth')) {
function getSystemHealth() {
    $checks = [];
    $overall = 'healthy';

    // Database connectivity
    try {
        db()->query("SELECT 1");
        $checks['database'] = ['status' => 'ok', 'message' => 'Connected'];
    } catch (Exception $e) {
        $checks['database'] = ['status' => 'error', 'message' => 'Connection failed'];
        $overall = 'unhealthy';
    }

    // Command queue health
    try {
        $stmt = db()->prepare("
            SELECT
                SUM(CASE WHEN status = 'pending' AND created_at < DATE_SUB(NOW(), INTERVAL 10 MINUTE) THEN 1 ELSE 0 END) as stuck,
                SUM(CASE WHEN status = 'failed' AND completed_at > DATE_SUB(NOW(), INTERVAL 1 HOUR) THEN 1 ELSE 0 END) as recent_failures
            FROM firewall_commands
        ");
        $stmt->execute();
        $q = $stmt->fetch(PDO::FETCH_ASSOC);
        $stuck = (int)$q['stuck'];
        $failures = (int)$q['recent_failures'];
        if ($stuck > 5) {
            $checks['command_queue'] = ['status' => 'error', 'message' => "$stuck stuck commands"];
            $overall = 'unhealthy';
        } elseif ($stuck > 0 || $failures > 10) {
            $checks['command_queue'] = ['status' => 'warning', 'message' => "$stuck stuck, $failures recent failures"];
        } else {
            $checks['command_queue'] = ['status' => 'ok', 'message' => 'Healthy'];
        }
    } catch (Exception $e) {
        $checks['command_queue'] = ['status' => 'warning', 'message' => 'Unable to check'];
    }

    // Firewall agents
    try {
        $stmt = db()->query("
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN status = 'online' AND last_checkin > DATE_SUB(NOW(), INTERVAL 5 MINUTE) THEN 1 ELSE 0 END) as online
            FROM firewalls
        ");
        $f = $stmt->fetch(PDO::FETCH_ASSOC);
        $total = (int)$f['total'];
        $online = (int)$f['online'];
        if ($total > 0 && $online === 0) {
            $checks['firewall_agents'] = ['status' => 'error', 'message' => "0/$total online"];
            $overall = 'unhealthy';
        } elseif ($online < $total) {
            $checks['firewall_agents'] = ['status' => 'warning', 'message' => "$online/$total online"];
        } else {
            $checks['firewall_agents'] = ['status' => 'ok', 'message' => "$online/$total online"];
        }
    } catch (Exception $e) {
        $checks['firewall_agents'] = ['status' => 'warning', 'message' => 'Unable to check'];
    }

    // Disk space
    $free_pct = disk_free_space('/') / disk_total_space('/') * 100;
    if ($free_pct < 5) {
        $checks['disk_space'] = ['status' => 'error', 'message' => sprintf('%.0f%% free', $free_pct)];
        $overall = 'unhealthy';
    } elseif ($free_pct < 15) {
        $checks['disk_space'] = ['status' => 'warning', 'message' => sprintf('%.0f%% free', $free_pct)];
    } else {
        $checks['disk_space'] = ['status' => 'ok', 'message' => sprintf('%.0f%% free', $free_pct)];
    }

    return ['status' => $overall, 'checks' => $checks];
}
} // end function_exists('getSystemHealth')

// Get version info array
function getVersionInfo() {
    return [
        'app' => [
            'name' => APP_NAME,
            'version' => APP_VERSION,
            'date' => APP_VERSION_DATE,
            'codename' => APP_VERSION_NAME
        ],
        'agent' => [
            'version' => AGENT_VERSION,
            'date' => AGENT_VERSION_DATE,
            'min_supported' => AGENT_MIN_VERSION
        ],
        'tunnel_proxy' => [
            'version' => TUNNEL_PROXY_VERSION
        ],
        'database' => [
            'version' => DATABASE_VERSION
        ],
        'api' => [
            'version' => API_VERSION
        ],
        'dependencies' => [
            'php_min' => PHP_MIN_VERSION,
            'php_current' => PHP_VERSION,
            'bootstrap' => BOOTSTRAP_VERSION,
            'jquery' => JQUERY_VERSION
        ]
    ];
}
?>
