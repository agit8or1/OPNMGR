<?php
/**
 * Dashboard widget registry (3.103.0).
 *
 * The one list of widget types the dashboard can show. A layout may only contain types listed here (allowlist), with
 * sizes inside each type's bounds and options that match its schema; there are no custom HTML, script or iframe
 * widgets. To add a widget:
 *   1. add an entry here (name, category, icon, sizes, capability, renderer, options);
 *   2. add a data provider in inc/dashboard/data.php (dashboard_provider_<id>) that returns real, scoped data;
 *   3. use a generic renderer (list, bars, table, stat, kv, timeline) or add one in assets/js/dashboard/widgets.js.
 * A widget whose data does not exist yet is registered with 'available' => false and 'needs' explaining what is
 * missing: the catalog shows it as unavailable instead of drawing zeros. Details: docs/DASHBOARD.md.
 *
 * Sizes are grid units: 12 columns; row height is computed so the default layout fits the window (assets/js/dashboard).
 */

if (!function_exists('dashboard_widget_registry')) {
    if (!defined('DASHBOARD_SCHEMA_VERSION')) { define('DASHBOARD_SCHEMA_VERSION', 1); }
    if (!defined('DASHBOARD_COLUMNS')) { define('DASHBOARD_COLUMNS', 12); }
    if (!defined('DASHBOARD_MAX_ROWS')) { define('DASHBOARD_MAX_ROWS', 200); }
    if (!defined('DASHBOARD_MAX_WIDGETS')) { define('DASHBOARD_MAX_WIDGETS', 40); }
    if (!defined('DASHBOARD_MAX_LAYOUTS')) { define('DASHBOARD_MAX_LAYOUTS', 20); }
    if (!defined('DASHBOARD_MAX_JSON')) { define('DASHBOARD_MAX_JSON', 32768); }

    /** Category id => label, in catalog order. */
    function dashboard_categories(): array
    {
        return ['overview' => 'Overview', 'firewalls' => 'Firewalls', 'network' => 'Network', 'security' => 'Security',
                'monitoring' => 'Monitoring', 'vpn' => 'VPN', 'maintenance' => 'Maintenance', 'compliance' => 'Compliance',
                'system' => 'System', 'msp' => 'Customers'];
    }

    /** Options every widget accepts. */
    function dashboard_common_options(): array
    {
        return ['title' => ['type' => 'string', 'max' => 48, 'label' => 'Title', 'default' => ''],
                'refresh' => ['type' => 'enum', 'values' => [0, 15, 30, 60, 120, 300, 900], 'label' => 'Refresh', 'default' => 0,
                              'help' => '0 follows the dashboard setting']];
    }

    /** Options for widgets that can keep their own filter instead of the dashboard's. */
    function dashboard_filter_options(): array
    {
        return ['own_filter' => ['type' => 'bool', 'label' => 'Use its own filter', 'default' => false],
                'customer_id' => ['type' => 'customer', 'label' => 'Customer', 'default' => 0],
                'site_id' => ['type' => 'site', 'label' => 'Site', 'default' => 0]];
    }

    /**
     * Widget type id => definition. Keys:
     *   name, description, category, icon (Font Awesome name), w/h (default), minW/minH/maxW/maxH,
     *   cap (capability needed, or null for everyone who can open the dashboard), renderer (JS renderer),
     *   refresh (seconds; 0 = dashboard setting), options (schema), filterable (honours dashboard filters),
     *   available (false when the data does not exist yet) and needs (what is missing).
     */
    function dashboard_widget_registry(): array
    {
        static $reg = null;
        if ($reg !== null) {
            return $reg;
        }
        $limit = ['type' => 'int', 'min' => 3, 'max' => 50, 'label' => 'Rows', 'default' => 10];
        $w = function (array $d) {
            return $d + ['minW' => 2, 'minH' => 2, 'maxW' => 12, 'maxH' => 24, 'cap' => null, 'refresh' => 0, 'options' => [],
                         'filterable' => true, 'available' => true, 'needs' => '', 'renderer' => 'list'];
        };
        $reg = [
            // --- the default dashboard -----------------------------------------------------------------------------
            'attention' => $w(['name' => 'Needs attention', 'category' => 'overview', 'icon' => 'triangle-exclamation',
                'description' => 'Incidents and outages, most severe first, grouped, with the action for each.',
                'w' => 8, 'h' => 4, 'minW' => 3, 'minH' => 2, 'renderer' => 'attention',
                'options' => ['rows' => ['type' => 'int', 'min' => 3, 'max' => 50, 'label' => 'Rows', 'default' => 25],
                              'auto_height' => ['type' => 'bool', 'label' => 'Shrink when there is little to show', 'default' => true]]]),
            'inventory' => $w(['name' => 'Firewall inventory and health', 'category' => 'firewalls', 'icon' => 'shield-halved',
                'description' => 'Every firewall with status, health, gateways, VPNs, updates and last check-in. Sort, search, filter.',
                'w' => 8, 'h' => 8, 'minW' => 3, 'minH' => 3, 'renderer' => 'inventory',
                'options' => ['columns' => ['type' => 'columns', 'label' => 'Columns', 'default' => [],
                                            'values' => ['status', 'firewall', 'profile', 'customer', 'site', 'platform', 'version', 'wan', 'health', 'scan',
                                                         'memory', 'disk', 'cpu', 'gateway', 'vpn', 'updates', 'backup', 'drift', 'seen', 'alerts', 'agent', 'actions']],
                              'page_size' => ['type' => 'enum', 'values' => [10, 25, 50, 100], 'label' => 'Rows per page', 'default' => 25]]]),
            'activity' => $w(['name' => 'Recent activity', 'category' => 'overview', 'icon' => 'clock-rotate-left',
                'description' => 'Operational events: outages and recoveries, incidents, backups, updates, deployments, feeds.',
                'w' => 8, 'h' => 4, 'minW' => 3, 'minH' => 2, 'renderer' => 'activity',
                'options' => ['rows' => $limit, 'category' => ['type' => 'enum', 'label' => 'Category', 'default' => 'all',
                              'values' => ['all', 'availability', 'incident', 'network', 'vpn', 'backup', 'update', 'change', 'security', 'deployment']],
                              'severity' => ['type' => 'enum', 'label' => 'Lowest severity', 'default' => 'info', 'values' => ['info', 'warning', 'critical']]]]),
            'map' => $w(['name' => 'Locations', 'category' => 'overview', 'icon' => 'map-location-dot',
                'description' => 'Firewalls on a map, coloured by state, clustered, with the management server.',
                'w' => 4, 'h' => 6, 'minW' => 2, 'minH' => 3, 'renderer' => 'map',
                'options' => ['map_theme' => ['type' => 'enum', 'values' => ['auto', 'dark', 'light'], 'label' => 'Map style', 'default' => 'auto'],
                              'show_server' => ['type' => 'bool', 'label' => 'Show the management server', 'default' => true],
                              'cluster' => ['type' => 'bool', 'label' => 'Cluster nearby firewalls', 'default' => true]]]),
            'security' => $w(['name' => 'Security overview', 'category' => 'security', 'icon' => 'shield-virus', 'cap' => 'security.view',
                'description' => 'Coverage and findings: scans, exposure, IP reputation, Geo-IP, feeds, updates, certificates.',
                'w' => 4, 'h' => 7, 'minW' => 2, 'minH' => 3, 'renderer' => 'security']),
            'fleet' => $w(['name' => 'Fleet status', 'category' => 'overview', 'icon' => 'signal',
                'description' => 'Online, stale, offline and never seen, as a compact bar.',
                'w' => 4, 'h' => 3, 'minW' => 2, 'minH' => 2, 'renderer' => 'fleet',
                'options' => ['style' => ['type' => 'enum', 'values' => ['bar', 'donut', 'numbers', 'bars'], 'label' => 'Style', 'default' => 'bar']]]),

            // --- network ---------------------------------------------------------------------------------------------
            'gateways' => $w(['name' => 'Gateway availability', 'category' => 'network', 'icon' => 'route', 'cap' => 'health.view',
                'description' => 'Gateways that are down first, with latency and loss.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'wan_latency' => $w(['name' => 'WAN latency', 'category' => 'network', 'icon' => 'stopwatch', 'cap' => 'health.view',
                'description' => 'Highest gateway latency reported by the agents.', 'w' => 4, 'h' => 4, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'packet_loss' => $w(['name' => 'Packet loss', 'category' => 'network', 'icon' => 'wave-square', 'cap' => 'health.view',
                'description' => 'Gateways with the most packet loss.', 'w' => 4, 'h' => 4, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'bandwidth' => $w(['name' => 'WAN bandwidth', 'category' => 'network', 'icon' => 'gauge-high', 'cap' => 'health.view',
                'description' => 'Current WAN throughput per firewall, from the last two traffic samples (top consumers first).',
                'w' => 4, 'h' => 4, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'interfaces' => $w(['name' => 'WAN interfaces', 'category' => 'network', 'icon' => 'ethernet', 'cap' => 'health.view',
                'description' => 'WAN interface state and error counters.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'net_history' => $w(['name' => 'Gateway outages', 'category' => 'network', 'icon' => 'chart-column', 'cap' => 'health.view',
                'description' => 'Gateways going down per day, from recorded state changes.', 'w' => 4, 'h' => 3, 'renderer' => 'timeline',
                'options' => ['days' => ['type' => 'enum', 'values' => [7, 14, 30], 'label' => 'Days', 'default' => 14]]]),
            'dns_health' => $w(['name' => 'DNS health', 'category' => 'network', 'icon' => 'globe', 'cap' => 'health.view', 'w' => 6, 'h' => 4,
                'description' => 'Whether each firewall\'s own resolver answers, and how fast (agent 1.9.3).', 'renderer' => 'table', 'options' => ['rows' => $limit]]),

            // --- VPN -------------------------------------------------------------------------------------------------
            'vpn_summary' => $w(['name' => 'Active VPN tunnels', 'category' => 'vpn', 'icon' => 'lock', 'cap' => 'vpn.view',
                'description' => 'Tunnels up and down by type.', 'w' => 4, 'h' => 3, 'renderer' => 'kv']),
            'vpn_down' => $w(['name' => 'Disconnected VPN tunnels', 'category' => 'vpn', 'icon' => 'link-slash', 'cap' => 'vpn.view',
                'description' => 'Tunnels not up, marked monitored or not (site-to-site alerts by default).', 'w' => 6, 'h' => 4, 'renderer' => 'table',
                'options' => ['rows' => $limit, 'monitored_only' => ['type' => 'bool', 'label' => 'Monitored tunnels only', 'default' => false]]]),
            'vpn_s2s' => $w(['name' => 'Site-to-site VPN status', 'category' => 'vpn', 'icon' => 'arrows-left-right', 'cap' => 'vpn.view',
                'description' => 'Every site-to-site tunnel and its state.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'vpn_clients' => $w(['name' => 'Remote access connections', 'category' => 'vpn', 'icon' => 'laptop', 'cap' => 'vpn.view',
                'description' => 'Remote access peers connected now, per firewall.', 'w' => 4, 'h' => 3, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'vpn_history' => $w(['name' => 'VPN disconnects', 'category' => 'vpn', 'icon' => 'chart-column', 'cap' => 'vpn.view',
                'description' => 'Tunnels going down per day, from recorded state changes.', 'w' => 4, 'h' => 3, 'renderer' => 'timeline',
                'options' => ['days' => ['type' => 'enum', 'values' => [7, 14, 30], 'label' => 'Days', 'default' => 14]]]),

            // --- security --------------------------------------------------------------------------------------------
            'sec_findings' => $w(['name' => 'Critical security findings', 'category' => 'security', 'icon' => 'bug', 'cap' => 'security.view',
                'description' => 'The highest-weighted exposure findings across the fleet.', 'w' => 6, 'h' => 4, 'renderer' => 'list', 'options' => ['rows' => $limit]]),
            'sec_scores' => $w(['name' => 'Exposure risk distribution', 'category' => 'security', 'icon' => 'chart-simple', 'cap' => 'security.view',
                'description' => 'Firewalls per exposure risk band.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),
            'sec_reputation' => $w(['name' => 'IP reputation coverage', 'category' => 'security', 'icon' => 'shield', 'cap' => 'security.view',
                'description' => 'Firewalls blocking with current IP reputation lists.', 'w' => 4, 'h' => 2, 'renderer' => 'stat']),
            'sec_geo' => $w(['name' => 'Geo-IP coverage', 'category' => 'security', 'icon' => 'earth-americas', 'cap' => 'security.view',
                'description' => 'Firewalls enforcing geographic restrictions.', 'w' => 4, 'h' => 2, 'renderer' => 'stat']),
            'sec_feeds' => $w(['name' => 'Threat feed health', 'category' => 'security', 'icon' => 'rss', 'cap' => 'security.view',
                'description' => 'Each enabled feed, its state and when it last updated.', 'w' => 6, 'h' => 4, 'renderer' => 'table']),
            'sec_blocks' => $w(['name' => 'Recent emergency blocks', 'category' => 'security', 'icon' => 'ban', 'cap' => 'security.view',
                'description' => 'Addresses blocked with emergency blocking, newest first.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'sec_blocked_countries' => $w(['name' => 'Top blocked countries', 'category' => 'security', 'icon' => 'flag', 'cap' => 'security.view', 'w' => 4, 'h' => 3,
                'description' => 'Countries most often blocked in the last 7 days (agent 1.9.0 and the DB-IP dataset).', 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'sec_blocked_services' => $w(['name' => 'Top blocked services', 'category' => 'security', 'icon' => 'door-closed', 'cap' => 'security.view', 'w' => 4, 'h' => 3,
                'description' => 'Ports most often probed and blocked in the last 7 days (agent 1.9.0).', 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'cert_timeline' => $w(['name' => 'Certificate expiry', 'category' => 'compliance', 'icon' => 'certificate', 'cap' => 'health.view',
                'description' => 'Certificates in use that expire soonest.', 'w' => 6, 'h' => 4, 'renderer' => 'table',
                'options' => ['rows' => $limit, 'days' => ['type' => 'enum', 'values' => [30, 60, 90, 365], 'label' => 'Within days', 'default' => 90]]]),
            'sec_vulnerable_packages' => $w(['name' => 'Vulnerable packages', 'category' => 'security', 'icon' => 'bug', 'cap' => 'security.view', 'w' => 6, 'h' => 4,
                'description' => 'Installed packages with a published advisory (pkg audit, agent 1.9.4), per firewall.', 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'internet_facing' => $w(['name' => 'Internet-facing services', 'category' => 'security', 'icon' => 'tower-broadcast', 'cap' => 'security.view',
                'description' => 'Port forwards and published services found by exposure assessment.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'update_compliance' => $w(['name' => 'Security update compliance', 'category' => 'compliance', 'icon' => 'list-check',
                'description' => 'Firewalls up to date, with updates waiting, or not reporting.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),

            // --- maintenance -----------------------------------------------------------------------------------------
            'updates' => $w(['name' => 'Firmware updates available', 'category' => 'maintenance', 'icon' => 'download',
                'description' => 'Firewalls with an update waiting: running and available version.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'package_updates' => $w(['name' => 'Package updates', 'category' => 'maintenance', 'icon' => 'box', 'w' => 6, 'h' => 4,
                'description' => 'Plugins and packages with updates, per firewall (agent 1.9.3).', 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'reboots' => $w(['name' => 'Pending reboots', 'category' => 'maintenance', 'icon' => 'power-off',
                'description' => 'Firewalls that need a reboot to finish an update.', 'w' => 4, 'h' => 3, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'backup_compliance' => $w(['name' => 'Backup compliance', 'category' => 'compliance', 'icon' => 'box-archive', 'cap' => 'backup.view',
                'description' => 'Age of each firewall\'s last successful backup.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),
            'backup_failures' => $w(['name' => 'Backup failures', 'category' => 'maintenance', 'icon' => 'circle-xmark', 'cap' => 'backup.view',
                'description' => 'Firewalls whose last backup failed, with the error.', 'w' => 6, 'h' => 3, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'drift' => $w(['name' => 'Configuration drift', 'category' => 'compliance', 'icon' => 'code-compare', 'cap' => 'drift.view',
                'description' => 'Unacknowledged changes from each firewall\'s baseline.', 'w' => 6, 'h' => 3, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'maintenance' => $w(['name' => 'Scheduled maintenance', 'category' => 'maintenance', 'icon' => 'calendar-days',
                'description' => 'Maintenance windows now and coming up.', 'w' => 6, 'h' => 3, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'deployments' => $w(['name' => 'Recent deployments', 'category' => 'maintenance', 'icon' => 'rocket', 'cap' => 'template.view',
                'description' => 'Policy and VPN changes: planned, applied, failed, rolled back.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'failed_tasks' => $w(['name' => 'Failed tasks', 'category' => 'maintenance', 'icon' => 'circle-exclamation', 'cap' => 'command.view',
                'description' => 'Scheduled jobs and firewall commands that failed recently.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),

            // --- system ----------------------------------------------------------------------------------------------
            'server_health' => $w(['name' => 'Management server', 'category' => 'system', 'icon' => 'server', 'cap' => 'settings.manage', 'filterable' => false,
                'description' => 'Load, disk space, database and PHP on the OPNManager server.', 'w' => 4, 'h' => 3, 'renderer' => 'kv']),
            'agent_versions' => $w(['name' => 'Agent versions', 'category' => 'system', 'icon' => 'code-branch',
                'description' => 'How many firewalls run each agent version.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),
            'agent_connectivity' => $w(['name' => 'Agent connectivity', 'category' => 'system', 'icon' => 'plug',
                'description' => 'When agents last checked in.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),
            'job_queue' => $w(['name' => 'Command queue', 'category' => 'system', 'icon' => 'list-ol', 'cap' => 'command.view',
                'description' => 'Firewall commands waiting, sent and failed.', 'w' => 4, 'h' => 3, 'renderer' => 'kv']),
            'storage' => $w(['name' => 'Storage', 'category' => 'system', 'icon' => 'hard-drive', 'cap' => 'settings.manage', 'filterable' => false,
                'description' => 'Disk space on the server, and the firewalls with the fullest disks.', 'w' => 4, 'h' => 3, 'renderer' => 'bars']),
            'polling' => $w(['name' => 'Scheduled jobs', 'category' => 'system', 'icon' => 'rotate', 'cap' => 'settings.manage', 'filterable' => false,
                'description' => 'Last run of each background job, late ones first.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'integrations' => $w(['name' => 'Integration health', 'category' => 'system', 'icon' => 'plug-circle-check', 'cap' => 'integration.view', 'filterable' => false,
                'description' => 'Outbound deliveries to ticketing and chat in the last 24 hours.', 'w' => 4, 'h' => 3, 'renderer' => 'kv']),

            // --- customers -------------------------------------------------------------------------------------------
            'customer_health' => $w(['name' => 'Customer health', 'category' => 'msp', 'icon' => 'building', 'cap' => 'customer.view',
                'description' => 'Per customer: firewalls, offline, open incidents and average health.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'customers_attention' => $w(['name' => 'Customers needing attention', 'category' => 'msp', 'icon' => 'user-clock', 'cap' => 'customer.view',
                'description' => 'Customers with offline firewalls or critical incidents.', 'w' => 4, 'h' => 3, 'renderer' => 'list', 'options' => ['rows' => $limit]]),
            'worst_firewalls' => $w(['name' => 'Lowest health', 'category' => 'firewalls', 'icon' => 'heart-crack',
                'description' => 'The firewalls with the lowest health score.', 'w' => 4, 'h' => 4, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'customer_incidents' => $w(['name' => 'Incidents by customer', 'category' => 'msp', 'icon' => 'chart-bar', 'cap' => 'alert.view',
                'description' => 'Open incidents per customer.', 'w' => 4, 'h' => 3, 'renderer' => 'bars', 'options' => ['rows' => $limit]]),
            'site_availability' => $w(['name' => 'Site availability', 'category' => 'msp', 'icon' => 'location-dot', 'cap' => 'site.view',
                'description' => 'Firewalls online per site.', 'w' => 6, 'h' => 4, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'favorites' => $w(['name' => 'Favourite firewalls', 'category' => 'firewalls', 'icon' => 'star',
                'description' => 'The firewalls you starred, with their state.', 'w' => 4, 'h' => 3, 'renderer' => 'table', 'options' => ['rows' => $limit]]),
            'customer_overview' => $w(['name' => 'Customer overview', 'category' => 'msp', 'icon' => 'id-card', 'cap' => 'customer.view',
                'description' => 'One customer at a glance: firewalls, incidents, health, backups.', 'w' => 4, 'h' => 3, 'renderer' => 'kv',
                'options' => ['customer_id' => ['type' => 'customer', 'label' => 'Customer', 'default' => 0]]]),
        ];
        foreach ($reg as $id => &$d) {
            $d['id'] = $id;
            $d['options'] = dashboard_common_options() + ($d['filterable'] && !isset($d['options']['customer_id']) ? dashboard_filter_options() : []) + $d['options'];
        }
        unset($d);
        return $reg;
    }

    /** The built-in default layout (cannot be deleted; reset returns to it, or to the role's template). */
    function dashboard_default_layout(): array
    {
        // Left two thirds: attention, inventory, activity. Right third: map, security, fleet. Each side flows on its own;
        // 16 rows, and the row height is computed so this fits the window (assets/js/dashboard/core.js).
        return ['lg' => [
            ['id' => 'attention', 'type' => 'attention', 'x' => 0, 'y' => 0, 'w' => 8, 'h' => 4, 'config' => []],
            ['id' => 'inventory', 'type' => 'inventory', 'x' => 0, 'y' => 4, 'w' => 8, 'h' => 8, 'config' => []],
            ['id' => 'activity', 'type' => 'activity', 'x' => 0, 'y' => 12, 'w' => 8, 'h' => 4, 'config' => []],
            ['id' => 'map', 'type' => 'map', 'x' => 8, 'y' => 0, 'w' => 4, 'h' => 6, 'config' => []],
            ['id' => 'security', 'type' => 'security', 'x' => 8, 'y' => 6, 'w' => 4, 'h' => 7, 'config' => []],
            ['id' => 'fleet', 'type' => 'fleet', 'x' => 8, 'y' => 13, 'w' => 4, 'h' => 3, 'config' => []],
        ], 'sm' => null];
    }

    /** Summary cards: id => [label, default]. The first six are the default row, in this order. */
    function dashboard_kpi_catalog(): array
    {
        return [
            'online' => ['label' => 'Firewalls online', 'default' => true],
            'incidents' => ['label' => 'Open incidents', 'default' => true],
            'health' => ['label' => 'Fleet health', 'default' => true],
            'down' => ['label' => 'Gateways, VPNs down', 'default' => true],
            'updates' => ['label' => 'Updates available', 'default' => true],
            'drift' => ['label' => 'Drift and backups', 'default' => true],
            'certs' => ['label' => 'Certificates due', 'default' => false],
            'reboots' => ['label' => 'Pending reboots', 'default' => false],
            'exposure' => ['label' => 'High exposure risk', 'default' => false],
            'maintenance' => ['label' => 'In maintenance', 'default' => false],
            'agents' => ['label' => 'Agents to update', 'default' => false],
            'feeds' => ['label' => 'Threat feeds with problems', 'default' => false],
        ];
    }

    function dashboard_default_settings(): array
    {
        return [
            'refresh' => 60,
            'density' => 'auto',
            'autofit' => true,
            'kpis' => ['order' => array_keys(array_filter(dashboard_kpi_catalog(), fn($k) => $k['default'])), 'hidden' => [], 'size' => 'standard'],
            'filters' => [],
            'map' => ['center' => null, 'zoom' => null],
        ];
    }

    /** Registry entries the current user may use (capability check), keyed by type. */
    function dashboard_registry_for_user(): array
    {
        return array_filter(dashboard_widget_registry(), fn($d) => $d['cap'] === null || can($d['cap']));
    }
}
