<?php
/**
 * The one navigation definition (3.91.0). The sidebar, the collapsed rail and its flyouts, and the mobile drawer
 * are all drawn from this list, so a destination cannot exist in one and be missing from another.
 *
 * Every entry keeps the permission check it had before the redesign: `cap` is a capability for can(), `caps` a
 * list where any one is enough, `null` means every signed-in user. Groups with no visible entry are not drawn.
 * Account pages (profile, two-factor) and Support/About are also in the user menu.
 *
 * Labels are sentence case (MSPZero design system, "Words").
 */

if (!function_exists('opnmgr_nav_model')) {
    function opnmgr_nav_model(): array
    {
        return [
            ['id' => 'overview', 'label' => 'Overview', 'icon' => 'fa-gauge-high', 'items' => [
                ['label' => 'Dashboard', 'href' => '/dashboard.php', 'icon' => 'fa-chart-pie', 'pages' => ['dashboard.php'], 'cap' => null],
                ['label' => 'Global search', 'href' => '/search.php', 'icon' => 'fa-magnifying-glass', 'pages' => ['search.php'], 'cap' => null],
            ]],
            ['id' => 'fleet', 'label' => 'Fleet', 'icon' => 'fa-network-wired', 'items' => [
                ['label' => 'Firewalls', 'href' => '/firewalls.php', 'icon' => 'fa-shield-halved',
                 'pages' => ['firewalls.php', 'firewall_view.php', 'firewall_details.php', 'firewall_edit.php', 'firewall_capabilities.php'], 'cap' => null],
                ['label' => 'Customers', 'href' => '/customers.php', 'icon' => 'fa-building', 'pages' => ['customers.php'], 'cap' => null],
                ['label' => 'Sites', 'href' => '/sites.php', 'icon' => 'fa-location-dot', 'pages' => ['sites.php'], 'cap' => 'customer.view'],
                ['label' => 'Add firewall', 'href' => '/add_firewall_page.php', 'icon' => 'fa-plus',
                 'pages' => ['add_firewall_page.php', 'add_firewall.php', 'enroll_firewall_new.php'], 'cap' => null],
                ['label' => 'Onboarding', 'href' => '/onboarding.php', 'icon' => 'fa-file-import', 'pages' => ['onboarding.php'], 'cap' => 'onboarding.manage'],
                ['label' => 'Offboarding', 'href' => '/offboarding.php', 'icon' => 'fa-door-open', 'pages' => ['offboarding.php'], 'cap' => 'customer.offboard'],
                ['label' => 'Circuits', 'href' => '/circuits.php', 'icon' => 'fa-ethernet', 'pages' => ['circuits.php', 'circuit.php', 'circuit_report.php'], 'cap' => 'circuit.view'],
                ['label' => 'Lifecycle and capacity', 'href' => '/lifecycle.php', 'icon' => 'fa-hourglass-half', 'pages' => ['lifecycle.php'], 'cap' => 'firewall.view'],
                ['label' => 'Groups', 'href' => '/firewall_groups.php', 'icon' => 'fa-object-group', 'pages' => ['firewall_groups.php'], 'cap' => 'firewall.view'],
                ['label' => 'Tags', 'href' => '/manage_tags_ui.php', 'icon' => 'fa-tags', 'pages' => ['manage_tags_ui.php'], 'cap' => null],
                ['label' => 'Fleet updates', 'href' => '/fleet_updates.php', 'icon' => 'fa-arrows-rotate', 'pages' => ['fleet_updates.php'], 'cap' => 'firewall.view'],
                ['label' => 'Bulk operations', 'href' => '/bulk_operations.php', 'icon' => 'fa-layer-group', 'pages' => ['bulk_operations.php'], 'cap' => 'bulk.operate'],
                ['label' => 'Customer checks', 'href' => '/customer_checks.php', 'icon' => 'fa-clipboard-check', 'pages' => ['customer_checks.php'], 'cap' => 'customer.view'],
            ]],
            ['id' => 'operations', 'label' => 'Operations', 'icon' => 'fa-bell', 'items' => [
                ['label' => 'Alerts', 'href' => '/alerts.php', 'icon' => 'fa-bell', 'pages' => ['alerts.php', 'alert_history.php'], 'cap' => null],
                ['label' => 'Incidents', 'href' => '/incidents.php', 'icon' => 'fa-triangle-exclamation', 'pages' => ['incidents.php', 'incident_timeline.php'], 'cap' => 'alert.view'],
                ['label' => 'Maintenance windows', 'href' => '/maintenance.php', 'icon' => 'fa-calendar-check', 'pages' => ['maintenance.php'], 'cap' => 'maintenance.manage'],
                ['label' => 'Firewall health', 'href' => '/firewall_health.php', 'icon' => 'fa-heart-pulse', 'pages' => ['firewall_health.php'], 'cap' => 'health.view'],
                ['label' => 'Configuration drift', 'href' => '/config_drift.php', 'icon' => 'fa-code-compare', 'pages' => ['config_drift.php', 'config_ownership.php'], 'cap' => 'drift.view'],
                ['label' => 'Change calendar', 'href' => '/change_calendar.php', 'icon' => 'fa-calendar-days', 'pages' => ['change_calendar.php'], 'cap' => 'change.view'],
                ['label' => 'Configuration search', 'href' => '/config_search.php', 'icon' => 'fa-file-magnifying-glass', 'pages' => ['config_search.php'], 'cap' => 'config.search'],
                ['label' => 'Customer reports', 'href' => '/customer_reports.php', 'icon' => 'fa-file-lines',
                 'pages' => ['customer_reports.php', 'customer_report.php'], 'cap' => 'report.view'],
                ['label' => 'Audit log', 'href' => '/audit_log.php', 'icon' => 'fa-clipboard-list', 'pages' => ['audit_log.php'], 'cap' => 'audit.view'],
            ]],
            ['id' => 'network', 'label' => 'Network', 'icon' => 'fa-diagram-project', 'items' => [
                ['label' => 'Network tools', 'href' => '/network_tools.php', 'icon' => 'fa-toolbox', 'pages' => ['network_tools.php'], 'cap' => null],
                ['label' => 'VPN topology', 'href' => '/vpn_topology.php', 'icon' => 'fa-diagram-project',
                 'pages' => ['vpn_topology.php', 'vpn_diagnostics.php', 'vpn_routes.php'], 'cap' => 'vpn.view'],
                ['label' => 'VPN designer', 'href' => '/vpn_designer.php', 'icon' => 'fa-bezier-curve', 'pages' => ['vpn_designer.php'], 'cap' => 'vpn.view'],
                ['label' => 'VPN client setup', 'href' => '/vpn_clients.php', 'icon' => 'fa-user-plus', 'pages' => ['vpn_clients.php'], 'cap' => 'vpn.configure'],
                ['label' => 'Policy templates', 'href' => '/policy_templates.php', 'icon' => 'fa-file-shield',
                 'pages' => ['policy_templates.php', 'policy_template.php', 'policy_deploy.php', 'policy_compliance.php'], 'cap' => 'template.view'],
                ['label' => 'Rule lifecycle', 'href' => '/rule_lifecycle.php', 'icon' => 'fa-user-check', 'pages' => ['rule_lifecycle.php'], 'cap' => 'rule.lifecycle.view'],
            ]],
            ['id' => 'security', 'label' => 'Security Center', 'icon' => 'fa-shield-halved', 'items' => [
                // 3.101.3: four entries instead of nine. The specialist tools moved to one hub page; 'also' lists the pages each
                // hub leads to, with their own gates, so no destination is lost (tests/design_system_test.php).
                ['label' => 'Security overview', 'href' => '/security_center.php', 'icon' => 'fa-shield-halved',
                 'pages' => ['security_center.php', 'security_exposure.php', 'security_exposure_report.php'], 'cap' => 'security.view',
                 'also' => ['/security_exposure.php' => 'security.view']],
                ['label' => 'Security profiles', 'href' => '/security_profiles.php', 'icon' => 'fa-layer-group', 'pages' => ['security_profiles.php', 'security_profile.php'], 'cap' => 'security.view'],
                ['label' => 'Emergency blocking', 'href' => '/security_emergency.php', 'icon' => 'fa-hand', 'pages' => ['security_emergency.php'], 'cap' => 'security.view'],
                ['label' => 'More security tools', 'href' => '/security_tools.php', 'icon' => 'fa-toolbox',
                 'pages' => ['security_tools.php', 'security_reputation.php', 'security_geo.php', 'security_feeds.php', 'security_scan.php', 'security_lookup.php', 'security_exceptions.php', 'security_dns.php'],
                 'cap' => null,
                 'also' => ['/security_reputation.php' => 'security.view', '/security_geo.php' => 'security.view', '/security_feeds.php' => 'security.view',
                            '/security_scan.php' => null, '/security_lookup.php' => 'security.view', '/security_exceptions.php' => 'security.view', '/security_dns.php' => 'security.view']],
            ]],
            ['id' => 'admin', 'label' => 'Administration', 'icon' => 'fa-screwdriver-wrench', 'items' => [
                ['label' => 'Users and permissions', 'href' => '/users.php', 'icon' => 'fa-users', 'pages' => ['users.php'], 'cap' => 'user.manage'],
                ['label' => 'Integrations', 'href' => '/integrations.php', 'icon' => 'fa-plug',
                 'pages' => ['integrations.php', 'integration_routes.php', 'integration_deliveries.php', 'integration_tickets.php'], 'cap' => 'integration.view'],
                ['label' => 'Connected applications', 'href' => '/connected_applications.php', 'icon' => 'fa-link', 'pages' => ['connected_applications.php', 'connect_directory.php'], 'cap' => 'connect.view'],
                ['label' => 'Settings', 'href' => '/settings.php', 'icon' => 'fa-sliders',
                 'pages' => ['settings.php', 'branding.php', 'sso_settings.php', 'smtp_settings.php', 'proxy_settings.php', 'ai_settings.php', 'health_monitor.php', 'system_update.php', 'system_backup.php', 'manager_recovery.php'],
                 'cap' => 'settings.manage'],
                ['label' => 'Dashboard templates', 'href' => '/dashboard_templates.php', 'icon' => 'fa-layer-group', 'pages' => ['dashboard_templates.php'], 'cap' => 'dashboard.templates'],
                ['label' => 'Scheduled jobs', 'href' => '/settings_tasks.php', 'icon' => 'fa-clock', 'pages' => ['settings_tasks.php'], 'cap' => 'settings.manage'],
                ['label' => 'Logs', 'href' => '/logs.php', 'icon' => 'fa-list', 'pages' => ['logs.php', 'nginx_logs.php'], 'cap' => 'settings.manage'],
                ['label' => 'Command queue', 'href' => '/admin_queue.php', 'icon' => 'fa-list-check', 'pages' => ['admin_queue.php'], 'cap' => 'command.view'],
                ['label' => 'Documentation', 'href' => '/doc_viewer.php?page=documentation', 'icon' => 'fa-book', 'pages' => ['documentation.php', 'doc_viewer.php'], 'cap' => null],
                ['label' => 'Design system', 'href' => '/ui_showcase.php', 'icon' => 'fa-swatchbook', 'pages' => ['ui_showcase.php'], 'cap' => 'settings.manage'],
                ['label' => 'About', 'href' => '/about.php', 'icon' => 'fa-circle-info', 'pages' => ['about.php'], 'cap' => null],
            ]],
        ];
    }

    /** The model filtered for the signed-in user, with `active` flags. */
    function opnmgr_nav_visible(?string $currentPage = null): array
    {
        $currentPage ??= basename($_SERVER['PHP_SELF'] ?? '');
        $out = [];
        foreach (opnmgr_nav_model() as $g) {
            $items = [];
            foreach ($g['items'] as $it) {
                $cap = $it['cap'];
                if ($cap !== null && !(function_exists('can') && can($cap))) {
                    continue;
                }
                $it['active'] = in_array($currentPage, $it['pages'], true);
                $items[] = $it;
            }
            if ($items) {
                $g['items'] = $items;
                $g['active'] = (bool)array_filter($items, fn($i) => $i['active']);
                $out[] = $g;
            }
        }
        return $out;
    }
}
