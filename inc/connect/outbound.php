<?php
/**
 * Outbound Connect events: build the opnmgr-clientst0r/1 data, sign (PROTOCOL.md §9) and deliver over the
 * guarded transport. The durable queue, retries, backoff, dead letters and maintenance suppression are the
 * existing integration pipeline's (inc/integrations/delivery.php); this file is called from the
 * agit8or_connect connector and never queues anything itself.
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/core.php';

use Agit8or\Connect\{ConnectError, Json, Webhooks};

const CONNECT_PERMANENT_STATUSES = [400, 403, 404, 410, 413];

if (!function_exists('connect_send_event')) {
    /**
     * Sign and POST one envelope to the peer's events endpoint.
     *
     * @return array{outcome:string, http:?int, error:string, ip:string} outcome: success|retry|permanent
     */
    function connect_send_event(array $c, string $type, string $tenant, array|\stdClass $data, ?string $correlationId = null,
                                ?string $causationId = null, ?string $eventId = null, ?int $occurredAt = null): array
    {
        if ($c['state'] !== 'active' || connect_kill_switch()) {
            return ['outcome' => $c['state'] === 'revoked' ? 'permanent' : 'retry', 'http' => null,
                    'error' => connect_kill_switch() ? 'kill switch engaged' : "connection is {$c['state']}", 'ip' => ''];
        }
        $endpoints = Json::members(Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
        $url = (string)($endpoints['events'] ?? '');
        if ($url === '' || connect_origin($url) !== $c['peer_origin']) {
            return ['outcome' => 'permanent', 'http' => null, 'error' => 'peer events endpoint missing or off-origin', 'ip' => ''];
        }
        $key = connect_local_key((int)$c['id']);
        if ($key === null) {
            return ['outcome' => 'permanent', 'http' => null, 'error' => 'no active connection key', 'ip' => ''];
        }
        $env = Webhooks::envelope($type, $tenant, $data, connect_installation_id(), null, $correlationId, $causationId, 0, $eventId, $occurredAt);
        $body = Webhooks::body($env);
        // Agit8or-Connection carries the RECEIVER's id for this connection (our client_id there).
        $h = Webhooks::sign($key, (string)$c['peer_connection_id'], $env['id'], connect_installation_id(), (string)$c['peer_installation_id'], $body);
        $headers = [];
        foreach ($h as $k => $v) {
            $headers[] = "{$k}: {$v}";
        }
        $resp = connect_http('POST', $url, $headers, $body, (bool)$c['private_network']);
        $out = ['http' => $resp['status'] ?: null, 'ip' => $resp['ip'], 'error' => ''];
        if ($resp['ok']) {
            connect_update((int)$c['id'], ['last_event_out_at' => date('Y-m-d H:i:s'), 'last_success_at' => date('Y-m-d H:i:s')]);
            return $out + ['outcome' => 'success'];
        }
        $err = $resp['error'] !== '' ? $resp['error'] : "HTTP {$resp['status']}";
        $code = (Json::members(json_decode($resp['body'], true) ?: [])['error']['code'] ?? '');
        if (is_string($code) && preg_match('/^[a-z_]{1,64}$/', $code)) {
            $err .= " ({$code})";
        }
        connect_update((int)$c['id'], ['last_error' => mb_substr($err, 0, 255), 'last_error_at' => date('Y-m-d H:i:s')]);
        $permanent = in_array($resp['status'], CONNECT_PERMANENT_STATUSES, true) || str_contains($resp['error'], 'refused');
        return $out + ['outcome' => $permanent ? 'permanent' : 'retry', 'error' => $err];
    }

    /** OPNManager severity -> profile severity (§5.2). */
    function connect_profile_severity(string $s): string
    {
        return match ($s) {
            'critical' => 'critical',
            'warning' => 'medium',
            'info' => 'info',
            'high', 'medium', 'low' => $s,
            default => 'medium',
        };
    }

    /** OPNManager incident type -> [category, profile type] (§5.3). */
    function connect_profile_type(string $t): array
    {
        $map = [
            'firewall.offline' => ['connectivity', 'firewall_offline'], 'gateway.down' => ['connectivity', 'gateway_down'],
            'gateway.degraded' => ['connectivity', 'gateway_degraded'], 'gateway.flapping' => ['connectivity', 'gateway_flapping'],
            'vpn.down' => ['vpn', 'vpn_tunnel_down'], 'carp.fault' => ['firewall_health', 'ha_fault'],
            'service.stopped' => ['firewall_health', 'service_stopped'], 'cert.expiring' => ['certificate', 'certificate_expiring'],
            'cert.expired' => ['certificate', 'certificate_expired'], 'cpu.high' => ['firewall_health', 'cpu_high'],
            'memory.high' => ['firewall_health', 'memory_high'], 'disk.high' => ['firewall_health', 'disk_low'],
            'config.drift' => ['configuration', 'config_drift'], 'backup.failed' => ['backup', 'backup_failed'],
            'update.failed' => ['firmware', 'firmware_update_failed'], 'agent.outdated' => ['agent', 'agent_outdated'],
            'agent.auth_failures' => ['agent', 'agent_auth_failures'], 'job.stale' => ['agent', 'manager_job_stale'],
            'circuit.outage' => ['connectivity', 'isp_outage'], 'lifecycle.expiring' => ['firewall_health', 'lifecycle_expiring'],
        ];
        return $map[$t] ?? ['firewall_health', preg_replace('/[^a-z0-9_]/', '_', strtolower($t)) ?: 'other'];
    }

    /**
     * opnmgr.alert/1 data from an OPNManager integration envelope, or null when the event is not an alert.
     *
     * @return array{0:string, 1:array}|null [event type, data]
     */
    function connect_alert_from_envelope(array $env, int $revision): ?array
    {
        $type = (string)($env['type'] ?? '');
        $inc = $env['incident'] ?? null;
        if ($type === 'integration.test') {
            $now = time();
            return ['alert.raised', ['schema' => 'opnmgr.alert/1', 'incident_id' => 'inc-0', 'revision' => max(1, $revision), 'status' => 'open',
                'reopened' => false, 'category' => 'agent', 'type' => 'integration_test', 'severity' => 'info',
                'summary' => 'Test alert from OPNManager (no action needed)', 'details' => ['test' => true],
                'first_observed_at' => $now, 'last_observed_at' => $now, 'occurrence_count' => 1, 'acknowledged' => null, 'resolved_at' => null,
                'source' => ['application' => 'opnmgr', 'object_type' => 'incident', 'object_id' => '0']]];
        }
        if (!is_array($inc) || empty($inc['id'])) {
            return null;
        }
        $eventType = match ($type) {
            'incident.opened' => 'alert.raised',
            'incident.resolved' => 'alert.resolved',
            'incident.severity_changed', 'incident.acknowledged', 'incident.escalated', 'incident.reopened' => 'alert.updated',
            default => null,
        };
        if ($eventType === null) {
            return null;
        }
        [$cat, $ptype] = connect_profile_type((string)($inc['type'] ?? ''));
        $ts = static fn($v) => is_string($v) && ($t = strtotime($v)) !== false ? $t : null;
        $first = $ts($inc['first_seen_at'] ?? null) ?? $ts($env['occurred_at'] ?? null) ?? time();
        $last = $ts($env['occurred_at'] ?? null) ?? time();
        $status = match ((string)($inc['status'] ?? 'open')) {
            'acknowledged' => 'acknowledged',
            'resolved' => 'resolved',
            default => 'open',
        };
        $details = [];
        foreach ((array)($env['details'] ?? []) as $k => $v) {
            if (count($details) >= 24) {
                break;
            }
            if (is_scalar($v) || $v === null) {
                $details[mb_substr(preg_replace('/[^A-Za-z0-9_.-]/', '_', (string)$k), 0, 64)] = is_string($v) ? mb_substr($v, 0, 500) : $v;
            }
        }
        if ($type === 'incident.escalated' && isset($env['escalation']['level'])) {
            $details['escalation_level'] = (int)$env['escalation']['level'];
        }
        $ref = static fn(string $prefix, $obj, string $nameKey) => (is_array($obj) && !empty($obj['id']))
            ? array_filter(['id' => "{$prefix}-" . (int)$obj['id'], 'name' => isset($obj[$nameKey]) ? mb_substr((string)$obj[$nameKey], 0, 120) : null])
            : null;
        $data = [
            'schema' => 'opnmgr.alert/1', 'incident_id' => 'inc-' . (int)$inc['id'], 'revision' => max(1, $revision), 'status' => $status,
            'reopened' => $type === 'incident.reopened', 'category' => $cat, 'type' => $ptype,
            'severity' => connect_profile_severity((string)($inc['severity'] ?? $env['severity'] ?? 'warning')),
            'summary' => mb_substr((string)($env['summary'] ?? $ptype), 0, 200) ?: $ptype,
            'details' => $details ?: new \stdClass(),
            'first_observed_at' => $first, 'last_observed_at' => max($first, $last),
            'occurrence_count' => max(1, (int)($inc['occurrence_count'] ?? 1)),
            'acknowledged' => $status === 'acknowledged' ? ['at' => $last] : null,
            'resolved_at' => $status === 'resolved' ? $last : null,
            'source' => ['application' => 'opnmgr', 'object_type' => 'incident', 'object_id' => (string)(int)$inc['id'],
                         'path' => '/incidents.php?incident=' . (int)$inc['id']],
        ];
        foreach (['firewall' => ['fw', $env['firewall'] ?? null, 'hostname'], 'site' => ['site', $env['site'] ?? null, 'name'],
                  'customer_ref' => ['cust', $env['customer'] ?? null, 'name']] as $k => [$p, $o, $n]) {
            $r = $ref($p, $o, $n);
            if ($r) {
                $data[$k] = $r;
            }
        }
        if (!empty($inc['recurrence_of']) && preg_match('/^[0-9]+$/', (string)$inc['recurrence_of'])) {
            $data['details'] = (array)$data['details'] + ['recurrence_of' => 'inc-' . $inc['recurrence_of']];
        }
        return [$eventType, $data];
    }

    /** The peer's grant for one of our customers (tenant we may send), or null when unmapped. */
    function connect_peer_grant_for_customer(int $connectionId, int $customerId): ?array
    {
        $s = db()->prepare('SELECT * FROM connect_tenant_grants WHERE connection_id = ? AND direction = "peer" AND customer_id = ? AND active = 1');
        $s->execute([$connectionId, $customerId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
