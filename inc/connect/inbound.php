<?php
/**
 * Inbound Connect events: authorization, durable recording and processing.
 *
 * Separation (in order): signature and freshness (server.php, Webhooks::verify) -> envelope and loop guard ->
 * authorization here (event type allowed for the connection, events:publish granted, tenant resolved through OUR
 * grant for this connection, profile negotiated for profile types) -> data validated against the profile schema
 * with unknown members dropped -> recorded in connect_inbound_events (state received) -> processed. A failure
 * after recording leaves the row `failed` for cron/connect_process_inbound.php to retry; a 2xx is only answered
 * once the event is recorded, so an accepted event is never lost.
 *
 * Ticket events update the incident's ticket link through integration_inbound_apply(): acknowledgement and
 * assignment only when enabled on the connection's destination; a resolved ticket records workflow state only
 * and NEVER resolves the incident or marks a firewall healthy. Nothing received triggers a firewall change.
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/core.php';
require_once __DIR__ . '/../integrations/inbound.php';
require_once __DIR__ . '/../integrations/tickets.php';

use Agit8or\Connect\{Catalog, ConnectError, Json};

if (!function_exists('connect_catalog')) {
    /** The bundled catalog, verified against the digest pinned in lib/agit8or-connect/PIN.json. */
    function connect_catalog(): Catalog
    {
        static $c = null;
        if ($c === null) {
            $root = __DIR__ . '/../../lib/agit8or-connect';
            $pin = Json::decode((string)file_get_contents("{$root}/PIN.json"));
            $c = Catalog::verifyRelease("{$root}/catalog", pinnedManifestSha256: (string)$pin['catalog_manifest_sha256']);
        }
        return $c;
    }

    function connect_accept_event(array $c, array $env): array
    {
        $type = (string)$env['type'];
        $connId = (int)$c['id'];
        if ($type === 'connect.test' && ($env['tenant'] ?? '') === '') {
            connect_update($connId, ['last_event_in_at' => date('Y-m-d H:i:s'), 'last_success_at' => date('Y-m-d H:i:s')]);
            connect_record_inbound($c, $env, null, null, 'processed');
            return [200, [], ['status' => 'accepted']];
        }
        if ($type === 'connect.connection.revoked' && ($env['tenant'] ?? '') === '') {
            connect_record_inbound($c, $env, null, null, 'processed');
            connect_revoke($connId, 'peer', false);
            return [200, [], ['status' => 'accepted']];
        }
        if (!in_array($type, CONNECT_INBOUND_EVENTS, true)) {
            throw new ConnectError('event_type_not_allowed', 'event type not accepted', 403);
        }
        $scopes = array_values(array_filter(explode(' ', $c['local_scopes_granted'])));
        if (!in_array('events:publish', $scopes, true)) {
            throw new ConnectError(ConnectError::INSUFFICIENT_SCOPE, 'events:publish not granted', 403);
        }
        $negotiated = Json::members(Json::decode($c['negotiated_extensions'] ?: '{}')) ?? [];
        if (str_starts_with($type, 'clientst0r.') && ($negotiated[CONNECT_PROFILE_EXTENSION] ?? null) !== 1) {
            throw new ConnectError('event_type_not_allowed', 'profile not negotiated for this connection', 403);
        }
        $grant = connect_authorize_tenant($c, $env['tenant'] ?? '', 'events:publish', $scopes);
        [$data, $errs] = connect_catalog()->receiveEventData(CONNECT_PROFILE, $type, $env['data'] ?? new \stdClass());
        if ($errs) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'event data does not match ' . CONNECT_PROFILE, 400);
        }
        $data = Json::members($data) ?? [];
        $subject = 'ticket:' . (string)($data['incident_id'] ?? '');
        $rowId = connect_record_inbound($c, array_merge($env, ['data' => $data]), (int)$grant['local_tenant'], [$subject, (int)$data['revision']], 'received');
        if ($rowId === null) {
            return [200, [], ['status' => 'duplicate']];
        }
        connect_update($connId, ['last_event_in_at' => date('Y-m-d H:i:s')]);
        try {
            connect_process_inbound_row($rowId);
        } catch (Throwable $e) {
            // Recorded: the retry job picks it up. The sender is told it was accepted.
            error_log('OPNMGR connect: inbound processing deferred: ' . $e->getMessage());
        }
        return [200, [], ['status' => 'accepted']];
    }

    /** Record once (UNIQUE connection, event id). Returns the row id, or null when already recorded. */
    function connect_record_inbound(array $c, array $env, ?int $customerId, ?array $subject, string $state): ?int
    {
        try {
            db()->prepare('INSERT INTO connect_inbound_events (connection_id, event_id, event_type, tenant, customer_id, correlation_id, causation_id,
                               data, subject_key, revision, state, processed_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([(int)$c['id'], (string)$env['id'], (string)$env['type'], mb_substr((string)($env['tenant'] ?? ''), 0, 128), $customerId,
                           mb_substr((string)($env['correlation_id'] ?? ''), 0, 128), mb_substr((string)($env['causation_id'] ?? ''), 0, 128),
                           Json::canonical($env['data'] ?? new \stdClass()), $subject[0] ?? null, $subject[1] ?? null, $state,
                           $state === 'processed' ? date('Y-m-d H:i:s') : null]);
            return (int)db()->lastInsertId();
        } catch (PDOException $e) {
            if ((int)($e->errorInfo[1] ?? 0) === 1062) {
                return null;
            }
            throw $e;
        }
    }

    /** Process one recorded event. Idempotent; applies only a revision newer than the last applied. */
    function connect_process_inbound_row(int $rowId): void
    {
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $s = $pdo->prepare('SELECT * FROM connect_inbound_events WHERE id = ? FOR UPDATE');
            $s->execute([$rowId]);
            $row = $s->fetch(PDO::FETCH_ASSOC);
            if (!$row || !in_array($row['state'], ['received', 'failed'], true)) {
                $pdo->commit();
                return;
            }
            $c = connect_connection((int)$row['connection_id']);
            $result = connect_apply_ticket_event($c, $row);
            $pdo->prepare('UPDATE connect_inbound_events SET state = ?, attempts = attempts + 1, last_error = ?, processed_at = NOW() WHERE id = ?')
                ->execute([$result['state'], $result['detail'] !== '' ? mb_substr($result['detail'], 0, 255) : null, $rowId]);
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            db()->prepare('UPDATE connect_inbound_events SET state = "failed", attempts = attempts + 1, last_error = ? WHERE id = ?')
                ->execute([mb_substr(preg_replace('/[^\x20-\x7e]/', '', $e->getMessage()), 0, 255), $rowId]);
            throw $e;
        }
    }

    /**
     * Apply one recorded ticket event inside the caller's transaction (3.138.0: through the SDK's Sync::prepare and
     * Sync::apply). The binding is built only from our own records: the connection, its negotiated extensions and
     * live scopes, and the customer the tenant resolved to at receipt. Sync::apply keeps a durable receipt per event
     * and a revision cursor per (connection, tenant pair, profile, schema, incident); duplicate, stale and unchanged
     * events are successful no-ops, and the same revision with different content is recorded as a conflict. The
     * ticket write runs in the same transaction, so a failure rolls back the cursor too and the retry applies it.
     *
     * @return array{state:string, detail:string}
     */
    function connect_apply_ticket_event(array $c, array $row): array
    {
        $data = Json::members(Json::decode($row['data'])) ?? [];
        $binding = ['owner_id' => connect_installation_id(), 'connection_id' => (string)$c['uuid'], 'active' => $c['state'] === 'active',
                    'local_app' => CONNECT_APP_TYPE, 'peer_app' => (string)$c['peer_app_type'], 'peer_installation' => (string)$c['peer_installation_id'],
                    'local_tenant' => connect_tenant_id((int)$row['customer_id']), 'remote_tenant' => (string)$row['tenant'],
                    'negotiated' => Json::members(Json::decode($c['negotiated_extensions'] ?: '{}')) ?? [],
                    'scopes' => array_values(array_filter(explode(' ', (string)$c['local_scopes_granted']))), 'inbound_events' => CONNECT_INBOUND_EVENTS];
        $env = ['id' => (string)$row['event_id'], 'type' => (string)$row['event_type'], 'tenant' => (string)$row['tenant'],
                'sender' => (string)$c['peer_installation_id'], 'data' => $data];
        $change = \Agit8or\Connect\Sync::prepare(connect_catalog(), $binding, $env);
        // Upgrade from before 3.138.0: seed the SDK cursor once from the revision recorded in connect_subject_revisions,
        // so an older revision is still stale after the upgrade.
        $cur = db()->prepare('SELECT revision FROM connect_subject_revisions WHERE connection_id = ? AND subject_key = ? FOR UPDATE');
        $cur->execute([$row['connection_id'], $row['subject_key']]);
        $have = $cur->fetchColumn();
        if ($have !== false) {
            db()->prepare('INSERT INTO connect_sync_cursor (subject_key, revision, payload_hash) VALUES (?, ?, ?)
                           ON DUPLICATE KEY UPDATE payload_hash = IF(VALUES(revision) > revision, VALUES(payload_hash), payload_hash),
                                                   revision = GREATEST(revision, VALUES(revision))')
                ->execute([$change['subject_key'], (int)$have, str_repeat('0', 64)]);
        }
        $result = null;
        $outcome = \Agit8or\Connect\Sync::apply(db(), $change, function (array $ch) use ($c, $row, &$result): void {
            $result = connect_apply_ticket_change($c, $row, $ch['data']);
            if ($result['state'] === 'failed') {
                throw new RuntimeException('ticket update failed: ' . $result['detail']);   // rolls back the cursor and receipt
            }
        });
        db()->prepare('INSERT INTO connect_subject_revisions (connection_id, subject_key, revision) VALUES (?, ?, ?)
                       ON DUPLICATE KEY UPDATE revision = GREATEST(revision, VALUES(revision))')->execute([$row['connection_id'], $row['subject_key'], $row['revision']]);
        return $outcome === 'applied' ? $result : ['state' => 'ignored', 'detail' => "sync outcome {$outcome}"];
    }

    /** The domain write for a ticket event (called by Sync::apply only for a newer revision). @return array{state:string, detail:string} */
    function connect_apply_ticket_change(array $c, array $row, array $data): array
    {
        if (!preg_match('/^inc-([0-9]{1,18})$/', (string)($data['incident_id'] ?? ''), $m)) {
            return ['state' => 'ignored', 'detail' => 'no incident reference'];
        }
        $incidentId = (int)$m[1];
        $inc = db()->prepare('SELECT i.id, i.customer_id, i.firewall_id, f.site_id FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id WHERE i.id = ?');
        $inc->execute([$incidentId]);
        $incident = $inc->fetch(PDO::FETCH_ASSOC);
        // The incident must belong to the customer the event's tenant resolved to: a peer cannot touch another
        // customer's incident by naming its id.
        if (!$incident || (int)$incident['customer_id'] !== (int)$row['customer_id']) {
            return ['state' => 'ignored', 'detail' => 'incident not found for this customer'];
        }
        $dest = connect_destination_for((int)$c['id']);
        if ($dest === null) {
            return ['state' => 'ignored', 'detail' => 'no destination configured for this connection'];
        }
        $ticket = Json::members($data['ticket'] ?? null) ?? [];
        $number = (string)($ticket['number'] ?? '');
        $url = isset($ticket['path']) && preg_match('#^/[A-Za-z0-9_./?=&%-]{0,200}$#', (string)$ticket['path'])
            ? $c['peer_origin'] . $ticket['path'] : null;
        $link = integration_ticket_link((int)$dest['id'], $incidentId);
        if ($link === null) {
            // Correlation kept on the link: connection (through its destination), incident, customer, site, firewall, ticket.
            db()->prepare('INSERT INTO integration_ticket_links (destination_id, incident_id, active_key, link_state, external_id, external_url, ticket_state,
                               customer_id, site_id, firewall_id, last_inbound_at) VALUES (?, ?, ?, "active", ?, ?, "open", ?, ?, ?, NOW())')
                ->execute([(int)$dest['id'], $incidentId, integration_link_key((int)$dest['id'], $incidentId), $number, $url, (int)$incident['customer_id'],
                           $incident['site_id'] !== null ? (int)$incident['site_id'] : null, $incident['firewall_id'] !== null ? (int)$incident['firewall_id'] : null]);
            $link = integration_ticket_link((int)$dest['id'], $incidentId);
        } elseif ($number !== '' && $link['external_id'] !== $number) {
            integration_ticket_link_touch((int)$link['id'], ['external_id' => $number, 'external_url' => $url]);
            $link['external_id'] = $number;
        }
        $action = match ((string)$row['event_type']) {
            'clientst0r.ticket.created' => 'updated',
            'clientst0r.ticket.acknowledged' => 'ack',
            'clientst0r.ticket.assigned' => 'assign',
            'clientst0r.ticket.resolved' => 'closed',
            'clientst0r.ticket.reopened' => 'reopened',
            default => in_array($ticket['status'] ?? '', ['resolved', 'closed'], true) ? 'closed' : 'updated',
        };
        $payload = ['assignee' => (string)($ticket['assignee'] ?? ''), 'author' => $c['peer_display_name']];
        // Ticket events are causally downstream of our alerts: the origin marker stops them being sent back.
        $r = integration_with_origin('inbound', (int)$dest['id'], fn() => integration_inbound_apply($dest, $link, $action, $payload));
        if (!empty($data['summary_update'])) {
            require_once __DIR__ . '/../alerting.php';
            alert_incident_event($incidentId, 'updated', 'Clientst0r ticket ' . $number . ': ' . integration_clean_text((string)$data['summary_update'], 300),
                'ext:' . $dest['name']);
        }
        return ['state' => $r['ok'] ? 'processed' : 'failed', 'detail' => (string)$r['detail']];
    }

    /** The integration destination (type agit8or_connect) that represents a connection, if any. */
    function connect_destination_for(int $connectionId): ?array
    {
        require_once __DIR__ . '/../integrations/destinations.php';
        // Not integration_destination_list(): that is scoped to the signed-in user, and this also runs in the
        // background (inbound events, cron).
        $s = db()->prepare("SELECT id, config_json FROM integration_destinations WHERE type = 'agit8or_connect'");
        $s->execute();
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $d) {
            if ((int)((json_decode((string)$d['config_json'], true) ?: [])['connection_id'] ?? 0) === $connectionId) {
                return integration_destination_load((int)$d['id']);
            }
        }
        return null;
    }

    /**
     * Revoke: immediately inactive, keys wiped, grants inactive, queued deliveries cancelled; records kept.
     * $notifyPeer: send a best-effort signed connect.connection.revoked first (Disconnect).
     */
    function connect_revoke(int $connectionId, string $by, bool $notifyPeer): void
    {
        $c = connect_connection($connectionId);
        if (!$c || $c['state'] === 'revoked') {
            return;
        }
        if ($notifyPeer && $c['state'] === 'active') {
            try {
                require_once __DIR__ . '/outbound.php';
                connect_send_event($c, 'connect.connection.revoked', '', new \stdClass());
            } catch (Throwable $e) {
                error_log('OPNMGR connect: revocation notice not delivered: ' . $e->getMessage());
            }
        }
        connect_update($connectionId, ['state' => 'revoked', 'tokens_not_before' => time()]);
        connect_wipe_keys($connectionId);
        require_once __DIR__ . '/qc_responder.php';
        connect_qc_remove_rules($connectionId);
        db()->prepare('UPDATE connect_tenant_grants SET active = 0 WHERE connection_id = ?')->execute([$connectionId]);
        $dest = connect_destination_for($connectionId);
        if ($dest) {
            db()->prepare('UPDATE integration_destinations SET enabled = 0 WHERE id = ?')->execute([(int)$dest['id']]);
            db()->prepare("UPDATE integration_deliveries SET status = 'cancelled' WHERE destination_id = ? AND status IN ('pending','retry')")
                ->execute([(int)$dest['id']]);
        }
        connect_audit('connect.connection.revoked', $connectionId, "Connection to {$c['peer_display_name']} revoked by {$by}");
    }
}
