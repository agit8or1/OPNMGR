<?php
/**
 * Native Agit8or Connect connector (first peer: Clientst0r, profile opnmgr-clientst0r/1).
 *
 * A destination of type agit8or_connect points at one active Connect connection (config: connection_id). The
 * existing pipeline routes, queues, retries and suppresses (maintenance, routing rules, dedupe); this connector
 * turns an incident event into a signed opnmgr.alert/1 event and posts it to the peer:
 *
 *   incident.opened -> alert.raised            incident.resolved -> alert.resolved
 *   incident.severity_changed | acknowledged | escalated -> alert.updated
 *   incident.reopened -> alert.updated (reopened: true)
 *   integration.test -> alert.raised (type integration_test, severity info)
 *
 * Tenant: our own id for the incident's customer (cust-<id>), sent ONLY when the peer granted that customer to
 * this connection; an unmapped customer's events are never sent (suppressed with a reason). Events without a
 * customer are not sent. Other event types are not this connector's (suppressed).
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/connector_base.php';
require_once __DIR__ . '/../connect/outbound.php';

if (!class_exists('OpnmgrConnectorAgit8orConnect')) {
    final class OpnmgrConnectorAgit8orConnect implements OpnmgrIntegrationConnector
    {
        public static function type(): string
        {
            return 'agit8or_connect';
        }

        public static function label(): string
        {
            return 'Agit8or Connect (Clientst0r)';
        }

        public static function validate(array $config, array $secrets, bool $allowInternal): array
        {
            $id = (int)($config['connection_id'] ?? 0);
            $c = $id > 0 ? connect_connection($id) : null;
            if ($c === null) {
                return ['Choose a paired connection'];
            }
            if ($c['state'] === 'revoked') {
                return ['That connection is revoked'];
            }
            return [];
        }

        public function deliver(array $dest, array $delivery, array $envelope): array
        {
            $c = connect_connection((int)($dest['config']['connection_id'] ?? 0));
            if ($c === null || $c['state'] === 'revoked') {
                return integration_result('permanent', ['error' => 'connection missing or revoked']);
            }
            if (!connect_enabled()) {
                return integration_result('retry', ['error' => 'Agit8or Connect is disabled on this installation']);
            }
            $rev = 1;
            try {
                $s = db()->prepare('SELECT id FROM integration_events WHERE event_id = ?');
                $s->execute([(string)($envelope['id'] ?? '')]);
                $rev = (int)($s->fetchColumn() ?: 1);
            } catch (Throwable $e) {
            }
            $mapped = connect_alert_from_envelope($envelope, $rev);
            if ($mapped === null) {
                return integration_result('success', ['error' => 'not an alert event for this connector (not sent)']);
            }
            [$type, $data] = $mapped;
            $customerId = (int)($envelope['customer']['id'] ?? 0);
            if (($envelope['type'] ?? '') === 'integration.test') {
                // The test goes to the first customer the peer granted, so it lands in a real, authorised tenant.
                $g = db()->prepare('SELECT customer_id FROM connect_tenant_grants WHERE connection_id = ? AND direction = "peer" AND active = 1 AND customer_id IS NOT NULL ORDER BY id LIMIT 1');
                $g->execute([(int)$c['id']]);
                $customerId = (int)($g->fetchColumn() ?: 0);
            }
            if ($customerId <= 0) {
                return integration_result('success', ['error' => 'event has no customer; not sent']);
            }
            if (connect_peer_grant_for_customer((int)$c['id'], $customerId) === null) {
                return integration_result('success', ['error' => "customer {$customerId} is not mapped on this connection; not sent"]);
            }
            $errs = connect_catalog()->validateEventData(CONNECT_PROFILE, $type, $data);
            if ($errs) {
                error_log('OPNMGR connect: refusing to send invalid ' . $type . ': ' . implode('; ', array_slice($errs, 0, 3)));
                return integration_result('permanent', ['error' => 'built event does not match ' . CONNECT_PROFILE]);
            }
            $r = connect_send_event($c, $type, connect_tenant_id($customerId), $data, 'opnmgr:' . $data['incident_id'], null,
                (string)($envelope['id'] ?? '') ?: null);
            return integration_result($r['outcome'], ['http' => $r['http'], 'error' => $r['error'], 'ip' => $r['ip']]);
        }
    }
}

integration_register_connector(OpnmgrConnectorAgit8orConnect::class);
