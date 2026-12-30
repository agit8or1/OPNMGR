<?php
/**
 * OPNMGR Incident-Based Alerting
 *
 * An incident is one ongoing problem, not one message. It is opened when a
 * condition first becomes true, updated while it persists, and resolved when it
 * clears.
 *
 * This replaces "send an email whenever the condition is true and a 60-minute
 * timer has elapsed", which could not say "still down", never said "back
 * online", and gave nobody anything to acknowledge.
 *
 * Detection and notification are separate decisions:
 *
 *   - Detection always happens. An incident is always recorded, including
 *     during maintenance, because the period you most want a record of is the
 *     one where somebody was working on the box.
 *   - Notification is throttled, backs off as an incident ages, stops once
 *     acknowledged, and is withheld during maintenance - with the suppression
 *     itself recorded as an event.
 *
 * @since 3.15.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/maintenance.php';

if (!defined('ALERT_TYPES')) {
    /**
     * Known alert types: severity and a human label.
     *
     * Defined centrally so the UI, the evaluator and the notification layer
     * agree on what exists.
     */
    define('ALERT_TYPES', [
        'firewall.offline'       => ['severity' => 'critical', 'label' => 'Firewall offline'],
        'gateway.down'           => ['severity' => 'critical', 'label' => 'Gateway down'],
        'gateway.degraded'       => ['severity' => 'warning',  'label' => 'Gateway degraded'],
        'gateway.flapping'       => ['severity' => 'warning',  'label' => 'Gateway flapping'],
        'vpn.down'               => ['severity' => 'warning',  'label' => 'VPN tunnel down'],
        'carp.fault'             => ['severity' => 'critical', 'label' => 'CARP/HA fault'],
        'service.stopped'        => ['severity' => 'warning',  'label' => 'Service stopped'],
        'cert.expiring'          => ['severity' => 'warning',  'label' => 'Certificate expiring'],
        'cert.expired'           => ['severity' => 'critical', 'label' => 'Certificate expired'],
        'cpu.high'               => ['severity' => 'warning',  'label' => 'CPU sustained high'],
        'memory.high'            => ['severity' => 'warning',  'label' => 'Memory sustained high'],
        'disk.high'              => ['severity' => 'warning',  'label' => 'Disk space low'],
        'config.drift'           => ['severity' => 'warning',  'label' => 'Configuration drift'],
        'backup.failed'          => ['severity' => 'warning',  'label' => 'Backup failure'],
        'update.failed'          => ['severity' => 'warning',  'label' => 'Update failure'],
        'agent.outdated'         => ['severity' => 'info',     'label' => 'Agent outdated'],
        'agent.auth_failures'    => ['severity' => 'critical', 'label' => 'Repeated agent authentication failures'],
        'job.stale'              => ['severity' => 'warning',  'label' => 'Scheduled job not running'],
        // 3.119.0: raised by cron/evaluate_alerts.php since 3.85/3.112 but missing here, so alert_raise() refused them
        // and these opt-in conditions never opened an incident.
        'speedtest.slow'         => ['severity' => 'warning',  'label' => 'Speed test below expected'],
        'latency.high'           => ['severity' => 'warning',  'label' => 'Latency above expected'],
        'security.blocked_surge' => ['severity' => 'warning',  'label' => 'Blocked traffic above threshold'],
        // Raised by emergency_reconcile() (inc/security/emergency.php) when undoing an emergency block failed on a
        // firewall after every automatic retry: the address may still be blocked there. Resolved when it confirms.
        'security.unblock_failed' => ['severity' => 'critical', 'label' => 'Emergency block could not be removed'],
        // secmon.firewall_cve (3.120.0): opt-in, threshold = number of vulnerable packages.
        'security.vulnerable_packages' => ['severity' => 'warning', 'label' => 'Vulnerable packages installed'],
        // 3.131.0: opt-in, threshold = number of reported CVEs in the CISA Known Exploited Vulnerabilities catalog.
        'security.known_exploited' => ['severity' => 'critical', 'label' => 'Known exploited vulnerability installed'],
        // integ.m0nitor: a finding received from a linked m0nitor (inc/integrations/m0nitor.php); severity follows the finding.
        'm0nitor.finding'        => ['severity' => 'warning',  'label' => 'm0nitor finding'],
        // Rule lifecycle (inc/rule_lifecycle.php, migration 0097): a recertification reminder and its escalation, raised
        // once each by cron/rule_lifecycle.php; temporary access that could not be confirmed revoked at expiry.
        'rule.recert_due'        => ['severity' => 'warning',  'label' => 'Firewall rule review due'],
        'rule.recert_overdue'    => ['severity' => 'critical', 'label' => 'Firewall rule review overdue'],
        'rule.access_unresolved' => ['severity' => 'critical', 'label' => 'Temporary access not confirmed revoked'],
        // 3.150.0 (circuits.inventory): a mapped WAN gateway down on every linked firewall that is still checking in.
        // Opt-in; one incident per outage, a reconnect inside the hold-down keeps it (inc/circuits/incidents.php).
        'circuit.outage'         => ['severity' => 'critical', 'label' => 'Probable carrier failure'],
        // 3.150.0 (lifecycle.capacity): support, licence, warranty or end-of-life date approaching. Opt-in (days).
        'lifecycle.expiring'     => ['severity' => 'warning',  'label' => 'Support, licence or end of life approaching'],
    ]);
}

if (!function_exists('alert_setting')) {
    /**
     * Read an alerting setting with a fallback.
     */
    function alert_setting(string $name, $default) {
        static $cache = null;
        if ($cache === null) {
            try {
                $cache = db()->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
            } catch (Throwable $e) {
                $cache = [];
            }
        }
        $v = $cache[$name] ?? null;
        return ($v === null || $v === '') ? $default : $v;
    }
}

if (!function_exists('alert_dedupe_key')) {
    /**
     * Stable key identifying one problem on one object.
     */
    function alert_dedupe_key(?int $firewallId, string $type, ?string $objectKey): string {
        return substr(sprintf('%s|%s|%s', $firewallId ?? 'global', $type, $objectKey ?? '-'), 0, 191);
    }
}

if (!function_exists('alert_incident_event')) {
    /**
     * Record a state change on an incident.
     */
    function alert_incident_event(int $incidentId, string $event, ?string $detail = null, ?string $actor = null): void {
        try {
            db()->prepare(
                'INSERT INTO alert_incident_events (incident_id, event, detail, actor) VALUES (?,?,?,?)'
            )->execute([$incidentId, $event, $detail !== null ? substr($detail, 0, 512) : null, $actor]);
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_incident_event failed: ' . $e->getMessage());
        }
    }
}


if (!function_exists('alert_emit_integration_event')) {
    /**
     * Hand an incident transition to the integrations outbox (3.79.0).
     *
     * Transitions only - never called for a repeat sighting - so a condition
     * that persists produces no further events. Best effort: integrations must
     * never be able to break detection, so every failure is swallowed.
     */
    function alert_emit_integration_event(string $eventType, int $incidentId, array $extra = []): void {
        try {
            require_once __DIR__ . '/integrations/events.php';
            integration_emit($eventType, ['incident_id' => $incidentId] + $extra);
        } catch (Throwable $e) {
            error_log('OPNMGR: integration emit failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('alert_raise')) {
    /**
     * Assert that a condition is currently true.
     *
     * Idempotent: calling this every evaluation cycle while a problem persists
     * updates one incident rather than creating many.
     *
     * @param string $type      One of ALERT_TYPES
     * @param array  $opts      firewall_id, object_key, title, detail, metadata, severity
     * @return int Incident id, or 0 on failure
     */
    function alert_raise(string $type, array $opts = []): int {
        if (!isset(ALERT_TYPES[$type])) {
            error_log("OPNMGR: alert_raise called with unknown type '{$type}'");
            return 0;
        }

        $firewallId = isset($opts['firewall_id']) ? (int)$opts['firewall_id'] : null;
        $objectKey  = isset($opts['object_key']) ? substr((string)$opts['object_key'], 0, 128) : null;
        $severity   = $opts['severity'] ?? ALERT_TYPES[$type]['severity'];
        $key        = alert_dedupe_key($firewallId, $type, $objectKey);

        $title  = substr((string)($opts['title'] ?? ALERT_TYPES[$type]['label']), 0, 255);
        $detail = $opts['detail'] ?? null;
        $meta   = isset($opts['metadata']) && is_array($opts['metadata'])
                ? json_encode(audit_scrub_metadata($opts['metadata']))
                : null;

        // Resolve customer/site from the firewall so incidents can be filtered
        // by customer without another join at read time.
        $customerId = $siteId = null;
        if ($firewallId) {
            try {
                $stmt = db()->prepare('SELECT customer_id, site_id FROM firewalls WHERE id = ?');
                $stmt->execute([$firewallId]);
                if ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
                    $customerId = $row['customer_id'] !== null ? (int)$row['customer_id'] : null;
                    $siteId     = $row['site_id'] !== null ? (int)$row['site_id'] : null;
                }
            } catch (Throwable $e) {
                // non-fatal
            }
        }

        try {
            $find = db()->prepare('SELECT * FROM alert_incidents WHERE dedupe_key = ?');
            $find->execute([$key]);
            $existing = $find->fetch(PDO::FETCH_ASSOC);

            if ($existing) {
                db()->prepare(
                    'UPDATE alert_incidents
                        SET last_seen_at = NOW(), occurrence_count = occurrence_count + 1,
                            detail = ?, metadata = ?, severity = ?
                      WHERE id = ?'
                )->execute([$detail, $meta, $severity, (int)$existing['id']]);

                // Integrations: only an actual severity change is an event.
                if ($existing['severity'] !== $severity) {
                    alert_emit_integration_event('incident.severity_changed', (int)$existing['id'],
                        ['previous_severity' => $existing['severity'], 'severity' => $severity]);
                }

                return (int)$existing['id'];
            }

            db()->prepare(
                'INSERT INTO alert_incidents
                    (dedupe_key, dedupe_source, alert_type, object_key, severity, status,
                     firewall_id, customer_id, site_id, title, detail, metadata)
                 VALUES (?,?,?,?,?,"open",?,?,?,?,?,?)'
            )->execute([
                $key, $key, $type, $objectKey, $severity,
                $firewallId, $customerId, $siteId, $title, $detail, $meta,
            ]);

            $incidentId = (int)db()->lastInsertId();
            alert_incident_event($incidentId, 'opened', $title);

            // Integrations: a recurrence of a recently resolved condition is
            // "reopened" (carrying the earlier incident id) so ticket
            // connectors can apply their reopen-or-new-ticket policy.
            try {
                $prev = db()->prepare('SELECT id FROM alert_incidents WHERE dedupe_source = ? AND status = "resolved" AND id <> ?
                                        AND resolved_at >= DATE_SUB(NOW(), INTERVAL ? MINUTE) ORDER BY id DESC LIMIT 1');
                $prev->execute([$key, $incidentId, max(1, (int)alert_setting('integrations_reopen_window_minutes', 1440))]);
                $prevId = $prev->fetchColumn();
                alert_emit_integration_event($prevId ? 'incident.reopened' : 'incident.opened', $incidentId,
                    ['dedupe_key' => "incident:{$incidentId}:opened"] + ($prevId ? ['recurrence_of' => (int)$prevId] : []));
            } catch (Throwable $e) {
                error_log('OPNMGR: integration recurrence check failed: ' . $e->getMessage());
            }

            audit_log('alert.opened', [
                'actor_type'  => 'system',
                'object_type' => 'incident',
                'object_id'   => (string)$incidentId,
                'firewall_id' => $firewallId,
                'customer_id' => $customerId,
                'site_id'     => $siteId,
                'success'     => false,
                'message'     => $title,
                'metadata'    => ['alert_type' => $type, 'severity' => $severity],
            ]);

            return $incidentId;
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_raise failed: ' . $e->getMessage());
            return 0;
        }
    }
}

if (!function_exists('alert_resolve')) {
    /**
     * Assert that a condition is no longer true.
     *
     * Nulls dedupe_key so the same condition recurring later opens a fresh
     * incident instead of colliding with this closed one.
     *
     * @return bool Whether an open incident was actually closed
     */
    function alert_resolve(string $type, ?int $firewallId, ?string $objectKey = null, string $reason = 'condition cleared'): bool {
        $key = alert_dedupe_key($firewallId, $type, $objectKey);

        try {
            $find = db()->prepare('SELECT * FROM alert_incidents WHERE dedupe_key = ?');
            $find->execute([$key]);
            $incident = $find->fetch(PDO::FETCH_ASSOC);

            if (!$incident) {
                return false;
            }
            return alert_resolve_incident($incident, $reason);
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_resolve failed: ' . $e->getMessage());
            return false;
        }
    }
}

if (!function_exists('alert_resolve_incident')) {
    /**
     * Close one incident row with everything a resolution carries: the
     * timeline event, the integration event (so a linked ticket resolves) and
     * the audit entry. The single path for every resolution - the orphan sweep
     * used direct SQL until 3.82.0, so its incidents emitted no event and their
     * tickets never closed.
     *
     * @param array $incident a full alert_incidents row
     */
    function alert_resolve_incident(array $incident, string $reason, ?string $suppressedReason = null, bool $byUser = false): bool {
        try {
            $upd = db()->prepare(
                'UPDATE alert_incidents
                    SET status = "resolved", resolved_at = NOW(), dedupe_key = NULL,
                        suppressed_reason = COALESCE(?, suppressed_reason)
                  WHERE id = ? AND status IN ("open","acknowledged")'
            );
            $upd->execute([$suppressedReason, (int)$incident['id']]);
            if ($upd->rowCount() === 0) {
                return false;
            }

            alert_incident_event((int)$incident['id'], 'resolved', $reason, $byUser ? ($_SESSION['username'] ?? null) : null);
            alert_emit_integration_event('incident.resolved', (int)$incident['id'],
                ['dedupe_key' => "incident:{$incident['id']}:resolved", 'details' => ['reason' => $reason]]);

            audit_log('alert.resolved', [
                'actor_type'  => $byUser ? 'user' : 'system',   // byUser: a person resolved it (public API, 3.122.0)
                'object_type' => 'incident',
                'object_id'   => (string)$incident['id'],
                'firewall_id' => $incident['firewall_id'] !== null ? (int)$incident['firewall_id'] : null,
                'message'     => 'Resolved: ' . $incident['title'],
                'metadata'    => ['alert_type' => $incident['alert_type'] ?? null, 'reason' => $reason],
            ]);

            return true;
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_resolve_incident failed: ' . $e->getMessage());
            return false;
        }
    }
}

if (!function_exists('alert_acknowledge')) {
    /**
     * Acknowledge an incident: stop notifying, keep it open.
     */
    function alert_acknowledge(int $incidentId, string $note = ''): array {
        $stmt = db()->prepare(
            'UPDATE alert_incidents
                SET status = "acknowledged", acknowledged_at = NOW(),
                    acknowledged_by = ?, acknowledged_note = ?
              WHERE id = ? AND status = "open"'
        );
        $stmt->execute([
            $_SESSION['username'] ?? 'system',
            substr($note, 0, 255) ?: null,
            $incidentId,
        ]);

        if ($stmt->rowCount() === 0) {
            return ['ok' => false, 'error' => 'That incident is not open'];
        }

        alert_incident_event($incidentId, 'acknowledged', $note ?: null, $_SESSION['username'] ?? null);
        alert_emit_integration_event('incident.acknowledged', $incidentId,
            ['dedupe_key' => "incident:{$incidentId}:acknowledged", 'details' => ['acknowledged_by' => $_SESSION['username'] ?? 'system']]);

        audit_log('alert.acknowledged', [
            'object_type' => 'incident',
            'object_id'   => (string)$incidentId,
            'message'     => 'Incident acknowledged',
            'metadata'    => ['note' => substr($note, 0, 255)],
        ]);

        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('alert_should_notify')) {
    /**
     * Whether an incident warrants a notification right now.
     *
     * Rules, in order:
     *   - acknowledged or resolved incidents never notify
     *   - maintenance suppresses, and the suppression is recorded
     *   - the first occurrence notifies immediately
     *   - subsequent notifications back off, and stop after a maximum
     *
     * The backoff is what stops "a firewall is offline" arriving every two
     * minutes for a week.
     *
     * @return array{notify:bool, reason:string}
     */
    function alert_should_notify(array $incident): array {
        if (in_array($incident['status'], ['acknowledged', 'resolved'], true)) {
            return ['notify' => false, 'reason' => $incident['status']];
        }

        $firewallId = $incident['firewall_id'] !== null ? (int)$incident['firewall_id'] : null;
        if ($firewallId !== null && maintenance_suppresses_alerts($firewallId)) {
            return ['notify' => false, 'reason' => 'maintenance'];
        }

        $notifyCount = (int)$incident['notify_count'];
        $maxRepeats  = (int)alert_setting('alert_notify_max_repeats', 4);

        if ($notifyCount === 0) {
            return ['notify' => true, 'reason' => 'first occurrence'];
        }
        if ($notifyCount >= $maxRepeats) {
            return ['notify' => false, 'reason' => 'repeat limit reached'];
        }

        $base = max(5, (int)alert_setting('alert_notify_repeat_minutes', 60));
        // Double the interval each time: 60m, 120m, 240m...
        $waitMinutes = $base * (2 ** ($notifyCount - 1));

        $last = $incident['last_notified_at'] ? strtotime($incident['last_notified_at']) : 0;
        if ((time() - $last) < $waitMinutes * 60) {
            return ['notify' => false, 'reason' => 'within backoff window'];
        }

        return ['notify' => true, 'reason' => 'repeat after backoff'];
    }
}

if (!function_exists('alert_mark_notified')) {
    /**
     * Record that a notification was sent.
     */
    function alert_mark_notified(int $incidentId, string $detail = ''): void {
        try {
            db()->prepare(
                'UPDATE alert_incidents
                    SET notify_count = notify_count + 1, last_notified_at = NOW(),
                        suppressed = 0, suppressed_reason = NULL
                  WHERE id = ?'
            )->execute([$incidentId]);
            alert_incident_event($incidentId, 'notified', $detail ?: null);
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_mark_notified failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('alert_mark_suppressed')) {
    /**
     * Record that a notification was withheld, and why.
     *
     * The event is written once per reason change rather than on every
     * evaluation cycle, so a week-long maintenance window does not produce
     * thousands of identical rows.
     */
    function alert_mark_suppressed(int $incidentId, string $reason): void {
        try {
            $stmt = db()->prepare('SELECT suppressed, suppressed_reason FROM alert_incidents WHERE id = ?');
            $stmt->execute([$incidentId]);
            $current = $stmt->fetch(PDO::FETCH_ASSOC);

            $changed = !$current
                || (int)$current['suppressed'] !== 1
                || (string)$current['suppressed_reason'] !== $reason;

            db()->prepare('UPDATE alert_incidents SET suppressed = 1, suppressed_reason = ? WHERE id = ?')
                ->execute([substr($reason, 0, 128), $incidentId]);

            if ($changed) {
                alert_incident_event($incidentId, 'suppressed', $reason);
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_mark_suppressed failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('alert_scope_sql')) {
    /**
     * [sql, params] limiting alert_incidents i (joined to firewalls f) to the
     * signed-in user's customer scope. Unrestricted ("1=1") without a session.
     * @since 3.82.0
     */
    function alert_scope_sql(): array {
        if (!function_exists('scope_sql')) {
            require_once __DIR__ . '/scope.php';
        }
        return scope_sql('COALESCE(i.customer_id, f.customer_id)');
    }
}

if (!function_exists('alert_incident_in_scope')) {
    /** Whether the signed-in user's scope covers this incident. */
    function alert_incident_in_scope(int $incidentId): bool {
        [$w, $p] = alert_scope_sql();
        $s = db()->prepare("SELECT COUNT(*) FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id WHERE i.id = ? AND {$w}");
        $s->execute(array_merge([$incidentId], $p));
        return (int)$s->fetchColumn() > 0;
    }
}

if (!function_exists('alert_incident_where')) {
    /**
     * [WHERE sql, params] for alert_incidents i (LEFT JOIN firewalls f) under $filters, always including the signed-in
     * user's customer scope. Shared by alert_open_incidents(), alert_incident_count() and alert_incident_page() so a
     * page and its total can never disagree.
     *
     * @param array $filters status, severity, alert_type, firewall_id, customer_id
     * @return array{0:string, 1:array}
     * @since 3.122.0 (api.public)
     */
    function alert_incident_where(array $filters): array {
        $where  = [];
        $params = [];

        if (!empty($filters['status'])) {
            $where[]  = 'i.status = ?';
            $params[] = $filters['status'];
        } else {
            $where[] = 'i.status IN ("open","acknowledged")';
        }
        foreach (['severity' => 'i.severity', 'alert_type' => 'i.alert_type'] as $k => $col) {
            if (!empty($filters[$k])) {
                $where[]  = "{$col} = ?";
                $params[] = $filters[$k];
            }
        }
        foreach (['firewall_id' => 'i.firewall_id', 'customer_id' => 'i.customer_id'] as $k => $col) {
            if (!empty($filters[$k])) {
                $where[]  = "{$col} = ?";
                $params[] = (int)$filters[$k];
            }
        }

        // Customer scope (inc/scope.php). An incident with no customer is
        // visible only to unrestricted staff, like a firewall with none.
        [$scopeWhere, $scopeParams] = alert_scope_sql();
        $where[] = $scopeWhere;
        $params  = array_merge($params, $scopeParams);

        return ['WHERE ' . implode(' AND ', $where), $params];
    }
}

if (!function_exists('alert_incident_select_sql')) {
    /** The incident list query without LIMIT: severity first, then open before acknowledged, newest first, id as tie-break. */
    function alert_incident_select_sql(string $whereSql): string {
        return "SELECT i.*, f.hostname, c.name AS customer_name, s.name AS site_name
                  FROM alert_incidents i
                  LEFT JOIN firewalls f ON f.id = i.firewall_id
                  LEFT JOIN customers c ON c.id = i.customer_id
                  LEFT JOIN sites s ON s.id = i.site_id
                  {$whereSql}
                 ORDER BY FIELD(i.severity,'critical','warning','info'),
                          i.status = 'acknowledged', i.first_seen_at DESC, i.id DESC";
    }
}

if (!function_exists('alert_open_incidents')) {
    /**
     * Incidents for the alerts screen (at most 500; alert_incident_page() pages without that window).
     *
     * @param array $filters status, severity, firewall_id, customer_id, type
     */
    function alert_open_incidents(array $filters = [], int $limit = 200): array {
        [$whereSql, $params] = alert_incident_where($filters);
        $limit = max(1, min(500, $limit));

        try {
            $stmt = db()->prepare(alert_incident_select_sql($whereSql) . " LIMIT {$limit}");
            $stmt->execute($params);
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_open_incidents failed: ' . $e->getMessage());
            return [];
        }
    }
}

if (!function_exists('alert_incident_count')) {
    /**
     * How many incidents match $filters within the signed-in user's scope (the total for alert_incident_page()).
     * @since 3.122.0 (api.public)
     */
    function alert_incident_count(array $filters = []): int {
        [$whereSql, $params] = alert_incident_where($filters);
        $stmt = db()->prepare("SELECT COUNT(*) FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id {$whereSql}");
        $stmt->execute($params);
        return (int)$stmt->fetchColumn();
    }
}

if (!function_exists('alert_incident_page')) {
    /**
     * One page of incidents in the order of alert_open_incidents(), with no 500-row window: any offset, and the total.
     * Errors are thrown, not swallowed, so a caller never reports an empty page for a failed query.
     *
     * @return array{rows:array, total:int}
     * @since 3.122.0 (api.public)
     */
    function alert_incident_page(array $filters, int $limit, int $offset): array {
        [$whereSql, $params] = alert_incident_where($filters);
        $stmt = db()->prepare(alert_incident_select_sql($whereSql) . ' LIMIT ? OFFSET ?');
        $i = 1;
        foreach ($params as $v) {
            $stmt->bindValue($i++, $v, is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $stmt->bindValue($i++, max(1, $limit), PDO::PARAM_INT);
        $stmt->bindValue($i, max(0, $offset), PDO::PARAM_INT);
        $stmt->execute();
        return ['rows' => $stmt->fetchAll(PDO::FETCH_ASSOC), 'total' => alert_incident_count($filters)];
    }
}

if (!function_exists('alert_incident_scoped')) {
    /**
     * One incident (any status) with its firewall, customer and site names, or null when it does not exist or is
     * outside the signed-in user's customer scope - the two are indistinguishable.
     * @since 3.122.0 (api.public)
     */
    function alert_incident_scoped(int $incidentId): ?array {
        if ($incidentId < 1) {
            return null;
        }
        [$scopeWhere, $scopeParams] = alert_scope_sql();
        $stmt = db()->prepare(alert_incident_select_sql("WHERE i.id = ? AND {$scopeWhere}"));
        $stmt->execute(array_merge([$incidentId], $scopeParams));
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }
}

if (!function_exists('alert_incident_counts')) {
    /**
     * Counts for the KPI strip.
     */
    function alert_incident_counts(): array {
        $out = ['critical' => 0, 'warning' => 0, 'info' => 0,
                'acknowledged' => 0, 'suppressed' => 0, 'total_open' => 0];
        try {
            [$scopeWhere, $scopeParams] = alert_scope_sql();
            $stmt = db()->prepare(
                "SELECT i.severity, i.status, i.suppressed, COUNT(*) n
                   FROM alert_incidents i
                   LEFT JOIN firewalls f ON f.id = i.firewall_id
                  WHERE i.status IN ('open','acknowledged') AND {$scopeWhere}
                  GROUP BY i.severity, i.status, i.suppressed"
            );
            $stmt->execute($scopeParams);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

            foreach ($rows as $r) {
                $n = (int)$r['n'];
                $out['total_open'] += $n;
                if ($r['status'] === 'acknowledged') {
                    $out['acknowledged'] += $n;
                } else {
                    $out[$r['severity']] = ($out[$r['severity']] ?? 0) + $n;
                }
                if ((int)$r['suppressed'] === 1) {
                    $out['suppressed'] += $n;
                }
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: alert_incident_counts failed: ' . $e->getMessage());
        }
        return $out;
    }
}
