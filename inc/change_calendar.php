<?php
/**
 * Change calendar: freezes, blackout windows and emergency overrides (docs/INCIDENT_TIMELINE_AND_CHANGE_OWNERSHIP.md).
 *
 * Two questions are kept apart on purpose:
 *
 *   - Notification muting: a maintenance window (inc/maintenance.php) holds alert notifications. It says nothing about
 *     whether a change may be made, and nothing here reads it when deciding that.
 *   - Change permission: a freeze or blackout covering a firewall blocks scheduling or starting a policy deployment
 *     that targets it, unless an administrator recorded an emergency override for that deployment, with a reason and
 *     an expiry, before the time it runs. Every create, cancel, override, revoke and refusal is audited.
 *
 * The calendar view (cal_entries) also lists maintenance windows, weekly update windows, scheduled deployments,
 * deployments awaiting approval, expiring exceptions and HA dependencies, all in the signed-in user's customer scope.
 * Contract dates are not shown: OPNManager has no circuit inventory (roadmap item 11 in the implementation ledger).
 *
 * @since 3.150.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/scope.php';

if (!defined('CAL_FREEZE_KINDS')) {
    define('CAL_FREEZE_KINDS', ['freeze' => 'Change freeze', 'blackout' => 'Blackout window']);
    define('CAL_FREEZE_SCOPES', ['fleet', 'customer', 'site', 'firewall']);
    /** Longest freeze that can be recorded in one go, and the longest an emergency override may last. */
    define('CAL_FREEZE_MAX_DAYS', 90);
    define('CAL_OVERRIDE_MAX_HOURS', 72);
    /** How long a deployment is assumed to run when checking a scheduled start against freezes. */
    define('CAL_DEPLOYMENT_SPAN_SECONDS', 3600);
}

if (!function_exists('cal_actor')) {
    /** @return array{0:?int, 1:string} user id and name of whoever is acting (CLI and cron: system). */
    function cal_actor(): array {
        $name = (string)($_SESSION['username'] ?? (function_exists('audit_cli_username') ? (audit_cli_username() ?? 'system') : 'system'));
        return [isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null, $name];
    }

    /** A user-supplied date and time, read in the manager's time zone. */
    function cal_parse_time(string $v): ?int {
        $v = trim($v);
        if ($v === '' || strlen($v) > 32) {
            return null;
        }
        $ts = strtotime($v);
        return $ts === false ? null : $ts;
    }

    function cal_dt(int $ts): string {
        return date('Y-m-d H:i:s', $ts);
    }

    /** The customer a freeze scope belongs to (null for fleet, false when the object does not exist). */
    function cal_scope_customer(string $scope, ?int $scopeId) {
        if ($scope === 'fleet') {
            return null;
        }
        $sql = match ($scope) {
            'customer' => 'SELECT id FROM customers WHERE id = ?',
            'site'     => 'SELECT customer_id FROM sites WHERE id = ?',
            default    => 'SELECT customer_id FROM firewalls WHERE id = ?',
        };
        $s = db()->prepare($sql);
        $s->execute([(int)$scopeId]);
        $v = $s->fetchColumn();
        return $v === false ? false : ($v === null ? null : (int)$v);
    }

    /** Whether the signed-in user may see (and, with the capability, change) a freeze of this scope. */
    function cal_scope_visible(string $scope, ?int $scopeId): bool {
        if (scope_customer_ids() === null) {
            return true;
        }
        if ($scope === 'fleet') {
            return true;   // visible to everyone: it affects their firewalls too
        }
        $c = cal_scope_customer($scope, $scopeId);
        return $c !== false && $c !== null && scope_can_customer($c);
    }
}

if (!function_exists('cal_freeze_create')) {
    /**
     * Record a freeze or blackout window.
     *
     * @param array{kind?:string, scope?:string, scope_id?:int|string|null, starts_at?:string, ends_at?:string, reason?:string} $d
     * @return array{ok:bool, error:string, id:int}
     */
    function cal_freeze_create(array $d): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'id' => 0];
        $kind = (string)($d['kind'] ?? 'freeze');
        $scope = (string)($d['scope'] ?? '');
        $scopeId = $scope === 'fleet' ? null : (int)($d['scope_id'] ?? 0);
        $from = cal_parse_time((string)($d['starts_at'] ?? ''));
        $to = cal_parse_time((string)($d['ends_at'] ?? ''));
        $reason = trim((string)($d['reason'] ?? ''));
        if (!isset(CAL_FREEZE_KINDS[$kind])) {
            return $fail('Unknown kind');
        }
        if (!in_array($scope, CAL_FREEZE_SCOPES, true)) {
            return $fail('Choose what the freeze covers');
        }
        if ($scope === 'fleet' && scope_customer_ids() !== null) {
            return $fail('Only a user without a customer restriction can freeze the whole fleet');
        }
        if ($scope !== 'fleet' && ($scopeId <= 0 || cal_scope_customer($scope, $scopeId) === false || !cal_scope_visible($scope, $scopeId))) {
            return $fail(ucfirst($scope) . ' not found');
        }
        if ($from === null || $to === null || $to <= $from) {
            return $fail('Give a start and an end after it');
        }
        if ($to <= time()) {
            return $fail('The window has already ended');
        }
        if ($to - $from > CAL_FREEZE_MAX_DAYS * 86400) {
            return $fail('A freeze can last at most ' . CAL_FREEZE_MAX_DAYS . ' days; record another one after it');
        }
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 255) {
            return $fail('Give a reason (5 to 255 characters)');
        }
        [$uid, $uname] = cal_actor();
        db()->prepare('INSERT INTO change_freezes (kind, scope, scope_id, starts_at, ends_at, reason, created_by_user_id, created_by_username)
                       VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$kind, $scope, $scopeId, cal_dt($from), cal_dt($to), $reason, $uid, $uname]);
        $id = (int)db()->lastInsertId();
        audit_log('change.freeze.create', ['object_type' => 'change_freeze', 'object_id' => (string)$id,
            'firewall_id' => $scope === 'firewall' ? $scopeId : null,
            'message' => sprintf('%s recorded for %s%s, %s to %s', CAL_FREEZE_KINDS[$kind], $scope, $scopeId ? " #{$scopeId}" : '', cal_dt($from), cal_dt($to)),
            'metadata' => ['kind' => $kind, 'scope' => $scope, 'scope_id' => $scopeId, 'reason' => $reason]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }
}

if (!function_exists('cal_freeze_cancel')) {
    /** @return array{ok:bool, error:string} */
    function cal_freeze_cancel(int $id): array {
        $s = db()->prepare('SELECT * FROM change_freezes WHERE id = ? AND cancelled_at IS NULL');
        $s->execute([$id]);
        $f = $s->fetch(PDO::FETCH_ASSOC);
        if (!$f || !cal_scope_visible((string)$f['scope'], $f['scope_id'] !== null ? (int)$f['scope_id'] : null)
            || ($f['scope'] === 'fleet' && scope_customer_ids() !== null)) {
            return ['ok' => false, 'error' => 'Freeze not found'];
        }
        [, $uname] = cal_actor();
        db()->prepare('UPDATE change_freezes SET cancelled_at = NOW(), cancelled_by = ? WHERE id = ? AND cancelled_at IS NULL')->execute([$uname, $id]);
        audit_log('change.freeze.cancel', ['object_type' => 'change_freeze', 'object_id' => (string)$id,
            'message' => sprintf('%s #%d cancelled', CAL_FREEZE_KINDS[$f['kind']] ?? 'Freeze', $id)]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('cal_freezes_for_firewall')) {
    /**
     * Freezes and blackouts covering a firewall at any moment of [$from, $to). Not scope-filtered: this is the
     * enforcement path, which must see every freeze.
     *
     * @return array<int, array<string, mixed>>
     */
    function cal_freezes_for_firewall(int $firewallId, int $from, int $to): array {
        $s = db()->prepare(
            'SELECT z.* FROM change_freezes z JOIN firewalls f ON f.id = ?
              WHERE z.cancelled_at IS NULL AND z.starts_at < ? AND z.ends_at > ?
                AND (z.scope = "fleet"
                     OR (z.scope = "firewall" AND z.scope_id = f.id)
                     OR (z.scope = "site" AND f.site_id IS NOT NULL AND z.scope_id = f.site_id)
                     OR (z.scope = "customer" AND f.customer_id IS NOT NULL AND z.scope_id = f.customer_id))
              ORDER BY z.starts_at, z.id'
        );
        $s->execute([$firewallId, cal_dt(max($to, $from + 1)), cal_dt($from)]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('cal_override_create')) {
    /**
     * Administrator emergency override: lets one deployment be scheduled or started through a freeze until the expiry.
     *
     * @return array{ok:bool, error:string, id:int}
     */
    function cal_override_create(int $deploymentId, string $reason, string $expires): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'id' => 0];
        // Enforced here as well as on the page: an override is an administrator decision whoever calls this.
        if (!function_exists('current_role') || current_role() !== 'admin') {
            audit_log('change.override.refused', ['success' => false, 'object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
                'message' => 'Emergency override refused: administrators only']);
            return $fail('Only an administrator can record an emergency override');
        }
        $reason = trim($reason);
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 512) {
            return $fail('Give the emergency reason (10 to 512 characters)');
        }
        $exp = cal_parse_time($expires);
        if ($exp === null || $exp <= time()) {
            return $fail('Give an expiry in the future');
        }
        if ($exp > time() + CAL_OVERRIDE_MAX_HOURS * 3600) {
            return $fail('An emergency override can last at most ' . CAL_OVERRIDE_MAX_HOURS . ' hours');
        }
        $s = db()->prepare('SELECT status FROM policy_deployments WHERE id = ?');
        $s->execute([$deploymentId]);
        $status = $s->fetchColumn();
        if ($status === false || (function_exists('policy_deployment_in_scope') && !policy_deployment_in_scope($deploymentId))) {
            return $fail('Deployment not found');
        }
        if (!in_array($status, ['planned', 'approved'], true)) {
            return $fail('Only a planned or approved deployment can be given an override');
        }
        [$uid, $uname] = cal_actor();
        db()->prepare('INSERT INTO change_overrides (deployment_id, reason, expires_at, created_by_user_id, created_by_username) VALUES (?,?,?,?,?)')
            ->execute([$deploymentId, $reason, cal_dt($exp), $uid, $uname]);
        $id = (int)db()->lastInsertId();
        audit_log('change.override.create', ['object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
            'message' => sprintf('Emergency override for deployment #%d until %s', $deploymentId, cal_dt($exp)),
            'metadata' => ['override_id' => $id, 'reason' => $reason, 'expires_at' => cal_dt($exp)]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }
}

if (!function_exists('cal_override_revoke')) {
    /** @return array{ok:bool, error:string} */
    function cal_override_revoke(int $overrideId): array {
        $s = db()->prepare('SELECT deployment_id FROM change_overrides WHERE id = ? AND revoked_at IS NULL');
        $s->execute([$overrideId]);
        $dep = $s->fetchColumn();
        if ($dep === false || (function_exists('policy_deployment_in_scope') && !policy_deployment_in_scope((int)$dep))) {
            return ['ok' => false, 'error' => 'Override not found'];
        }
        [, $uname] = cal_actor();
        db()->prepare('UPDATE change_overrides SET revoked_at = NOW(), revoked_by = ? WHERE id = ?')->execute([$uname, $overrideId]);
        audit_log('change.override.revoke', ['object_type' => 'policy_deployment', 'object_id' => (string)$dep,
            'message' => "Emergency override #{$overrideId} withdrawn"]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('cal_override_active')) {
    /** The override that lets this deployment run at $at, if any. */
    function cal_override_active(int $deploymentId, int $at): ?array {
        $s = db()->prepare('SELECT * FROM change_overrides WHERE deployment_id = ? AND revoked_at IS NULL AND expires_at > ?
                             ORDER BY expires_at DESC LIMIT 1');
        $s->execute([$deploymentId, cal_dt($at)]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}

if (!function_exists('cal_deployment_permission')) {
    /**
     * Whether a deployment may be scheduled for (or started at) $from. Maintenance windows are deliberately not
     * consulted: they mute notifications and neither permit nor block a change.
     *
     * @return array{allowed:bool, reason:string, freezes:array, override:?array}
     */
    function cal_deployment_permission(int $deploymentId, int $from, ?int $to = null): array {
        $to ??= $from + CAL_DEPLOYMENT_SPAN_SECONDS;
        $s = db()->prepare('SELECT DISTINCT t.firewall_id, f.hostname FROM policy_deployment_targets t
                              JOIN firewalls f ON f.id = t.firewall_id WHERE t.deployment_id = ?');
        $s->execute([$deploymentId]);
        $freezes = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $t) {
            foreach (cal_freezes_for_firewall((int)$t['firewall_id'], $from, $to) as $z) {
                $z['firewall_id'] = (int)$t['firewall_id'];
                $z['hostname'] = $t['hostname'];
                $freezes[] = $z;
            }
        }
        if (!$freezes) {
            return ['allowed' => true, 'reason' => '', 'freezes' => [], 'override' => null];
        }
        $first = $freezes[0];
        $what = sprintf('%s #%d (%s to %s: %s) covers %s', CAL_FREEZE_KINDS[$first['kind']] ?? 'Freeze', $first['id'],
            $first['starts_at'], $first['ends_at'], $first['reason'], $first['hostname']);
        $ov = cal_override_active($deploymentId, $from);
        if ($ov !== null) {
            return ['allowed' => true, 'reason' => $what . '; emergency override #' . $ov['id'] . ' by ' . $ov['created_by_username']
                    . ' until ' . $ov['expires_at'], 'freezes' => $freezes, 'override' => $ov];
        }
        return ['allowed' => false, 'reason' => $what . '. An administrator can record an emergency override (reason and expiry) on the change calendar',
                'freezes' => $freezes, 'override' => null];
    }
}

if (!function_exists('cal_gate_deployment')) {
    /**
     * Enforcement hook used by inc/policy/deploy.php before a deployment is scheduled or started. A refusal is
     * audited; a pass through an override is audited too, so every change made during a freeze is traceable.
     *
     * @return array{allowed:bool, reason:string}
     */
    function cal_gate_deployment(int $deploymentId, int $at, string $what): array {
        try {
            $p = cal_deployment_permission($deploymentId, $at);
        } catch (Throwable $e) {
            // Fail closed: an unreadable calendar must not let a change through a freeze unnoticed.
            error_log('OPNMGR: cal_gate_deployment failed: ' . $e->getMessage());
            return ['allowed' => false, 'reason' => 'The change calendar could not be read; try again'];
        }
        if (!$p['allowed']) {
            audit_log('change.freeze.blocked', ['success' => false, 'object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
                'message' => "Deployment #{$deploymentId} not {$what}: " . mb_substr($p['reason'], 0, 400),
                'metadata' => ['freezes' => array_values(array_unique(array_map(fn($z) => (int)$z['id'], $p['freezes'])))]]);
        } elseif ($p['override'] !== null) {
            audit_log('change.override.used', ['object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
                'message' => "Deployment #{$deploymentId} {$what} during a freeze under emergency override #" . $p['override']['id'],
                'metadata' => ['override_id' => (int)$p['override']['id'], 'freezes' => array_values(array_unique(array_map(fn($z) => (int)$z['id'], $p['freezes'])))]]);
        }
        return ['allowed' => $p['allowed'], 'reason' => $p['reason']];
    }
}

if (!function_exists('cal_gate_refusal')) {
    /**
     * For inc/policy/deploy.php: null when a deployment may be scheduled or started at $at, else the refusal it
     * returns. A maintenance window is never consulted: it only mutes notifications.
     *
     * @return array{ok:false, error:string, frozen:true}|null
     */
    function cal_gate_refusal(int $deploymentId, int $at, string $what): ?array {
        $g = cal_gate_deployment($deploymentId, $at, $what);
        return $g['allowed'] ? null : ['ok' => false, 'error' => $g['reason'], 'frozen' => true];
    }
}

if (!function_exists('cal_entries')) {
    /** One calendar entry. */
    function cal_entry(string $type, int $start, ?int $end, string $title, array $extra = []): array {
        return ['type' => $type, 'start' => $start, 'end' => $end, 'title' => $title] + $extra;
    }

    /** Freezes and blackouts overlapping the range, each with how many earlier ones it overlaps. */
    function cal_entries_freezes(string $fromDt, string $toDt): array {
        $entries = [];
        $s = db()->prepare('SELECT z.*, UNIX_TIMESTAMP(z.starts_at) AS s_ts, UNIX_TIMESTAMP(z.ends_at) AS e_ts FROM change_freezes z
                             WHERE z.cancelled_at IS NULL AND z.starts_at < ? AND z.ends_at > ? ORDER BY z.starts_at');
        $s->execute([$toDt, $fromDt]);
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $z) {
            if (!cal_scope_visible((string)$z['scope'], $z['scope_id'] !== null ? (int)$z['scope_id'] : null)) {
                continue;
            }
            $overlap = count(array_filter($entries, fn($e) => $e['start'] < (int)$z['e_ts'] && (int)$e['end'] > (int)$z['s_ts']));
            $entries[] = cal_entry((string)$z['kind'], (int)$z['s_ts'], (int)$z['e_ts'], CAL_FREEZE_KINDS[$z['kind']] . ': ' . $z['reason'],
                ['id' => (int)$z['id'], 'scope' => $z['scope'], 'scope_id' => $z['scope_id'], 'by' => $z['created_by_username'],
                 'effect' => 'Blocks scheduling and starting deployments (administrator emergency override only)', 'overlaps' => $overlap]);
        }
        return $entries;
    }

    /** Maintenance windows: notification muting only. */
    function cal_entries_maintenance(string $fromDt, string $toDt): array {
        $entries = [];
        $s = db()->prepare('SELECT m.*, UNIX_TIMESTAMP(m.starts_at) AS s_ts, UNIX_TIMESTAMP(m.ends_at) AS e_ts FROM maintenance_windows m
                             WHERE m.status IN ("scheduled","active") AND m.starts_at < ? AND m.ends_at > ? ORDER BY m.starts_at');
        $s->execute([$toDt, $fromDt]);
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $m) {
            if (!cal_scope_visible((string)$m['scope'], (int)$m['scope_id'])) {
                continue;
            }
            $entries[] = cal_entry('maintenance', (int)$m['s_ts'], (int)$m['e_ts'], 'Maintenance window' . ($m['reason'] ? ': ' . $m['reason'] : ''),
                ['id' => (int)$m['id'], 'scope' => $m['scope'], 'scope_id' => (int)$m['scope_id'],
                 'effect' => (int)$m['suppress_alerts'] === 1 ? 'Mutes notifications only; does not permit or block changes' : 'Marks work in progress; mutes nothing, permits nothing']);
        }
        return $entries;
    }

    /** Occurrences of one weekly customer or site update window inside [$from, $to). */
    function cal_window_occurrences(array $w, int $from, int $to): array {
        $entries = [];
        $tz = in_array((string)$w['tz'], timezone_identifiers_list(), true) ? (string)$w['tz'] : date_default_timezone_get();
        $days = array_values(array_filter(array_map('trim', explode(',', (string)$w['wd'])), fn($d) => $d !== '' && ctype_digit($d) && (int)$d <= 6));
        [$sh, $sm] = array_map('intval', explode(':', substr((string)$w['ws'], 0, 5)));
        [$eh, $em] = array_map('intval', explode(':', substr((string)$w['we'], 0, 5)));
        $day = (new DateTimeImmutable('@' . ($from - 86400)))->setTimezone(new DateTimeZone($tz))->setTime(0, 0);
        for ($i = 0; $i < 64 && $day->getTimestamp() < $to; $i++, $day = $day->modify('+1 day')) {
            if ($days && !in_array($day->format('w'), $days, true)) {
                continue;
            }
            $st = $day->setTime($sh, $sm);
            $en = $day->setTime($eh, $em);
            if ($en <= $st) {
                $en = $en->modify('+1 day');
            }
            if ($st->getTimestamp() < $to && $en->getTimestamp() > $from) {
                $entries[] = cal_entry('update_window', $st->getTimestamp(), $en->getTimestamp(), ucfirst((string)$w['src']) . ' update window: ' . $w['name'],
                    ['effect' => 'Scheduled and automatic updates may run; policy deployments are not permitted or blocked by it', 'tz' => $tz]);
            }
        }
        return $entries;
    }

    /** Weekly customer / site update windows (automatic updates may run in them). */
    function cal_entries_update_windows(int $from, int $to): array {
        [$cw, $cp] = scope_sql('c.id');
        $s = db()->prepare("SELECT 'customer' AS src, c.id, c.name, c.timezone AS tz, c.maintenance_window_start AS ws, c.maintenance_window_end AS we,
                                   c.maintenance_window_days AS wd FROM customers c WHERE c.maintenance_window_start IS NOT NULL AND {$cw}
                            UNION ALL
                            SELECT 'site', s.id, s.name, COALESCE(s.timezone, c.timezone), s.maintenance_window_start, s.maintenance_window_end,
                                   s.maintenance_window_days FROM sites s JOIN customers c ON c.id = s.customer_id
                             WHERE s.maintenance_window_start IS NOT NULL AND {$cw}");
        $s->execute(array_merge($cp, $cp));
        $entries = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $w) {
            $entries = array_merge($entries, cal_window_occurrences($w, $from, $to));
        }
        return $entries;
    }

    /** Scheduled deployments (with freeze conflicts and HA gaps) and deployments awaiting approval. */
    function cal_entries_deployments(int $from, string $fromDt, string $toDt): array {
        $entries = [];
        $s = db()->prepare("SELECT d.id, d.status, d.scheduled_for, UNIX_TIMESTAMP(d.scheduled_for) AS s_ts, UNIX_TIMESTAMP(d.created_at) AS c_ts,
                                   t.name AS template_name, d.created_by
                              FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id
                             WHERE (d.status = 'approved' AND d.scheduled_for IS NOT NULL AND d.scheduled_for BETWEEN ? AND ?)
                                OR d.status = 'planned'
                             ORDER BY d.id DESC LIMIT 500");
        $s->execute([$fromDt, $toDt]);
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $d) {
            if (function_exists('policy_deployment_in_scope') && !policy_deployment_in_scope((int)$d['id'])) {
                continue;
            }
            if ($d['status'] !== 'approved') {
                $entries[] = cal_entry('pending_review', max($from, (int)$d['c_ts']), null, 'Deployment #' . $d['id'] . ' awaits approval: ' . $d['template_name'],
                    ['id' => (int)$d['id'], 'by' => $d['created_by']]);
                continue;
            }
            $perm = cal_deployment_permission((int)$d['id'], (int)$d['s_ts']);
            $entries[] = cal_entry('deployment', (int)$d['s_ts'], null, 'Scheduled deployment #' . $d['id'] . ': ' . $d['template_name'],
                ['id' => (int)$d['id'], 'conflict' => $perm['allowed'] ? ($perm['override'] ? 'override' : '') : 'blocked', 'conflict_reason' => $perm['reason'],
                 'ha' => cal_ha_gaps((int)$d['id'])]);
        }
        return $entries;
    }

    /** Pending update jobs and exceptions (configuration ownership and policy template) that expire in the range. */
    function cal_entries_jobs_exceptions(int $from, string $fromDt, string $toDt): array {
        $entries = [];
        [$fw, $fp] = scope_sql('f.customer_id');
        $s = db()->prepare("SELECT j.id, j.firewall_id, f.hostname, j.kind, UNIX_TIMESTAMP(j.created_at) AS c_ts FROM window_update_jobs j
                              JOIN firewalls f ON f.id = j.firewall_id WHERE j.status = 'pending' AND {$fw} LIMIT 200");
        $s->execute($fp);
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $j) {
            $entries[] = cal_entry('update_job', max($from, (int)$j['c_ts']), null, ucfirst((string)$j['kind']) . ' update pending for ' . $j['hostname'] . ' (next update window)',
                ['id' => (int)$j['id'], 'firewall_id' => (int)$j['firewall_id']]);
        }
        $s = db()->prepare("SELECT d.id, d.firewall_id, f.hostname, d.path, d.owner, UNIX_TIMESTAMP(d.expires_at) AS e_ts
                              FROM config_ownership_decisions d JOIN firewalls f ON f.id = d.firewall_id
                             WHERE d.action = 'exception' AND d.status = 'active' AND d.expires_at BETWEEN ? AND ? AND {$fw}");
        $s->execute(array_merge([$fromDt, $toDt], $fp));
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $x) {
            $entries[] = cal_entry('exception_expiry', (int)$x['e_ts'], null, 'Configuration exception expires on ' . $x['hostname'] . ': ' . $x['path'],
                ['id' => (int)$x['id'], 'firewall_id' => (int)$x['firewall_id'], 'by' => $x['owner']]);
        }
        $s = db()->prepare("SELECT x.id, x.firewall_id, f.hostname, x.object_key, x.owner, UNIX_TIMESTAMP(x.expires_at) AS e_ts
                              FROM policy_exceptions x JOIN firewalls f ON f.id = x.firewall_id
                             WHERE x.revoked_at IS NULL AND x.expires_at BETWEEN ? AND ? AND {$fw}");
        $s->execute(array_merge([$fromDt, $toDt], $fp));
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $x) {
            $entries[] = cal_entry('exception_expiry', (int)$x['e_ts'], null, 'Template exception expires on ' . $x['hostname'] . ': ' . $x['object_key'],
                ['id' => (int)$x['id'], 'firewall_id' => (int)$x['firewall_id'], 'by' => $x['owner']]);
        }
        return $entries;
    }

    /**
     * Everything on the change calendar between $from and $to, in the signed-in user's customer scope.
     *
     * @return array{entries:array<int, array<string, mixed>>, ha:array<int, array<string, mixed>>, notes:string[]}
     */
    function cal_entries(int $from, int $to): array {
        $to = min($to, $from + 62 * 86400);
        $fromDt = cal_dt($from);
        $toDt = cal_dt($to);
        $entries = array_merge(cal_entries_freezes($fromDt, $toDt), cal_entries_maintenance($fromDt, $toDt), cal_entries_update_windows($from, $to),
                               cal_entries_deployments($from, $fromDt, $toDt), cal_entries_jobs_exceptions($from, $fromDt, $toDt));
        usort($entries, fn($a, $b) => [$a['start'], $a['type']] <=> [$b['start'], $b['type']]);

        // HA dependencies: pairs whose members must be changed together (the deployment planner writes only the sync source).
        [$fw, $fp] = scope_sql('f.customer_id');
        $s = db()->prepare("SELECT f.id, f.hostname, f.ha_peer_firewall_id, p.hostname AS peer_hostname, f.carp_state
                              FROM firewalls f JOIN firewalls p ON p.id = f.ha_peer_firewall_id
                             WHERE f.id < f.ha_peer_firewall_id AND {$fw}");
        $s->execute($fp);
        $ha = $s->fetchAll(PDO::FETCH_ASSOC);

        return ['entries' => $entries, 'ha' => $ha,
                'notes' => ['Contract and circuit dates are not shown: OPNManager has no circuit inventory.']];
    }
}

if (!function_exists('cal_ha_gaps')) {
    /** HA partners of a deployment's targets that are not themselves targets (a change to one member only). @return string[] */
    function cal_ha_gaps(int $deploymentId): array {
        $s = db()->prepare('SELECT f.hostname, p.hostname AS peer FROM policy_deployment_targets t
                              JOIN firewalls f ON f.id = t.firewall_id
                              JOIN firewalls p ON p.id = f.ha_peer_firewall_id
                             WHERE t.deployment_id = ?
                               AND NOT EXISTS (SELECT 1 FROM policy_deployment_targets u WHERE u.deployment_id = t.deployment_id AND u.firewall_id = p.id)');
        $s->execute([$deploymentId]);
        return array_map(fn($r) => "{$r['hostname']} has HA partner {$r['peer']}, which is not in this deployment", $s->fetchAll(PDO::FETCH_ASSOC));
    }
}
