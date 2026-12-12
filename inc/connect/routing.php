<?php
/**
 * Starter routing templates for a connected application (3.87.0). Each template creates an ordinary routing
 * rule (integration_routes) to the connection's destination through integration_route_save(), so it is edited,
 * disabled or deleted on the Integrations page like any other rule. Nothing is created without an administrator
 * choosing a template; applying one twice does nothing.
 *
 * Routine security activity (blocked connections, individual log lines) is never an incident in OPNManager, so
 * no template can send it; only incidents are routed.
 */

require_once __DIR__ . '/inbound.php';
require_once __DIR__ . '/../integrations/routing.php';
require_once __DIR__ . '/../alerting.php';

const CONNECT_ROUTING_TEMPLATES = [
    'critical' => ['label' => 'Critical events only', 'severities' => ['critical'], 'types' => [],
                   'description' => 'Critical incidents of every type (firewall offline, gateway down, HA fault, expired certificate, repeated agent authentication failures).'],
    'standard' => ['label' => 'Standard MSP monitoring', 'severities' => ['critical', 'warning'], 'types' => [],
                   'description' => 'Critical and warning incidents of every type; informational ones (agent outdated) stay in OPNManager.'],
    'security' => ['label' => 'Security events', 'severities' => [],
                   'types' => ['config.drift', 'backup.failed', 'cert.expiring', 'cert.expired', 'agent.auth_failures', 'update.failed'],
                   'description' => 'Configuration drift, backup and firmware update failures, certificate expiry and repeated agent authentication failures, any severity.'],
    'vpn' => ['label' => 'VPN monitoring', 'severities' => [], 'types' => ['vpn.down'],
              'description' => 'VPN tunnel down incidents.'],
    'full' => ['label' => 'Full monitoring', 'severities' => [], 'types' => [],
               'description' => 'Every incident, every severity.'],
];

if (!function_exists('connect_routing_template_apply')) {
    /** @return array{ok:bool, error:string, created:bool} */
    function connect_routing_template_apply(int $connectionId, string $template, string $actor, ?int $customerId = null): array
    {
        $tpl = CONNECT_ROUTING_TEMPLATES[$template] ?? null;
        $dest = connect_destination_for($connectionId);
        if ($tpl === null || $dest === null) {
            return ['ok' => false, 'error' => $tpl === null ? 'Unknown template' : 'This connection has no destination yet', 'created' => false];
        }
        $name = mb_substr("Connect #{$connectionId}: {$tpl['label']}" . ($customerId ? " (customer {$customerId})" : ''), 0, 100);
        $s = db()->prepare('SELECT id FROM integration_routes WHERE name = ? AND destination_id = ?');
        $s->execute([$name, (int)$dest['id']]);
        if ($s->fetchColumn()) {
            return ['ok' => true, 'error' => '', 'created' => false];
        }
        $events = array_values(array_filter(array_keys(INTEGRATION_EVENT_TYPES), fn($t) => str_starts_with($t, 'incident.') && $t !== 'incident.escalated'));
        $types = array_values(array_intersect($tpl['types'], array_keys(ALERT_TYPES)));
        $r = integration_route_save(['name' => $name, 'destination_id' => (int)$dest['id'], 'event_types' => $events,
            'severities' => $tpl['severities'], 'incident_types' => $types, 'customer_id' => $customerId ?? ''], null, $actor);
        if ($r['ok']) {
            connect_audit('connect.routing.template', $connectionId, "Routing template '{$tpl['label']}' applied by {$actor}", ['route_id' => $r['id']]);
        }
        return ['ok' => $r['ok'], 'error' => $r['error'], 'created' => $r['ok']];
    }

    /** Routing rules that send to this connection. */
    function connect_routes(int $connectionId): array
    {
        $dest = connect_destination_for($connectionId);
        if ($dest === null) {
            return [];
        }
        $s = db()->prepare('SELECT id, name, enabled, severities, incident_types, customer_id FROM integration_routes WHERE destination_id = ? ORDER BY id');
        $s->execute([(int)$dest['id']]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}
