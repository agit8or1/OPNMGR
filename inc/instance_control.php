<?php
/**
 * Which copy of OPNManager may act on the outside world (manager recovery, docs/MANAGER_RECOVERY.md).
 *
 * Two controls, both stored in the database the instance runs on:
 *
 *   Paused     settings.instance_paused = '1'. A paused instance keeps its pages and its data, but sends nothing:
 *              no queued firewall command or proxy request is handed to an agent, no scheduled job runs
 *              (cron_run_begin()), no alert e-mail or Pushover message, no integration or Connect request.
 *              A restore sets it (sysbackup_restore_database(), scripts/manager_restore_rehearsal.php): a
 *              restored queue is stale, and the old installation may still be running. An administrator
 *              resumes on System backup > Recovery after reconciling.
 *
 *   Lease      manager_instance_lease, one row per lease name ('dispatch'). Scheduled jobs and the check-in
 *              command hand-out run only while this instance holds the lease; it is renewed as they run and
 *              expires after OPNMGR_INSTANCE_LEASE_TTL seconds without renewal. Two managers sharing one
 *              database therefore never both dispatch; a second one takes over only after the first has been
 *              silent for the whole TTL, or when an administrator takes it over explicitly.
 *
 * The instance id is NOT stored in the database (a restore would copy it): OPNMGR_INSTANCE_ID when set,
 * otherwise derived from /etc/machine-id, the host name and the database it uses. A restore on a new host or
 * into another database therefore has a new id.
 *
 * Failure policy: if the lease table does not exist yet (code deployed, migration 0094 not applied) dispatch is
 * allowed and logged, so an upgrade does not stop the fleet; any other database error refuses dispatch.
 * instance_paused() reads as not paused when the settings row cannot be read.
 *
 * Covered by tests/manager_recovery_test.php.
 *
 * @since 3.150.0
 */

declare(strict_types=1);

const OPNMGR_INSTANCE_LEASE_TTL = 600;
const OPNMGR_INSTANCE_LEASE = 'dispatch';

if (!function_exists('instance_id')) {
    /** This process's instance id ('inst-' + 16 hex), stable for one host and database. */
    function instance_id(): string
    {
        $env = getenv('OPNMGR_INSTANCE_ID');
        if (is_string($env) && preg_match('/^[A-Za-z0-9._-]{4,64}$/', $env)) {
            return $env;
        }
        $machine = is_readable('/etc/machine-id') ? trim((string)@file_get_contents('/etc/machine-id')) : '';
        $dbHost = defined('DB_HOST') ? (string)constant('DB_HOST') : '';
        $dbName = defined('DB_NAME') ? (string)constant('DB_NAME') : '';
        return 'inst-' . substr(hash('sha256', implode("\0", [$machine, (string)gethostname(), $dbHost, $dbName])), 0, 16);
    }
}

if (!function_exists('instance_paused')) {
    /** Whether this instance is paused (settings.instance_paused = '1'). */
    function instance_paused(): bool
    {
        if (!function_exists('db')) {
            return false;
        }
        try {
            $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
            $s->execute(['instance_paused']);
            return (string)$s->fetchColumn() === '1';
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read instance_paused: ' . $e->getMessage());
            return false;
        }
    }
}

if (!function_exists('instance_pause_detail')) {
    /** @return array{paused:bool, reason:string, by:string, at:string} */
    function instance_pause_detail(): array
    {
        $out = ['paused' => instance_paused(), 'reason' => '', 'by' => '', 'at' => ''];
        try {
            $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
            $s->execute(['instance_paused_detail']);
            $d = json_decode((string)$s->fetchColumn(), true);
            if (is_array($d)) {
                foreach (['reason', 'by', 'at'] as $k) {
                    $out[$k] = (string)($d[$k] ?? '');
                }
            }
        } catch (Throwable $e) {
            // detail is informational
        }
        return $out;
    }
}

if (!function_exists('instance_set_paused')) {
    /** Pause or resume this instance, recording who and why. */
    function instance_set_paused(bool $paused, string $reason, string $actor): void
    {
        $upsert = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
        $upsert->execute(['instance_paused', $paused ? '1' : '0']);
        $upsert->execute(['instance_paused_detail', json_encode([
            'reason' => mb_substr($reason, 0, 300), 'by' => mb_substr($actor, 0, 64), 'at' => date('c'), 'instance' => instance_id(),
        ])]);
        if (function_exists('audit_log')) {
            audit_log($paused ? 'manager.instance_paused' : 'manager.instance_resumed', [
                'object_type' => 'manager_instance', 'object_id' => instance_id(), 'message' => $reason,
            ]);
        }
    }
}

if (!function_exists('instance_lease_state')) {
    /** @return array{holder:?string, expires_at:?string, renewed_at:?string, expired:bool, mine:bool, available:bool} */
    function instance_lease_state(string $lease = OPNMGR_INSTANCE_LEASE): array
    {
        $out = ['holder' => null, 'expires_at' => null, 'renewed_at' => null, 'expired' => true, 'mine' => false, 'available' => true];
        try {
            $s = db()->prepare('SELECT holder_id, expires_at, renewed_at, expires_at < NOW() AS expired FROM manager_instance_lease WHERE lease_name = ?');
            $s->execute([$lease]);
            $r = $s->fetch(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            $out['available'] = false;
            return $out;
        }
        if (is_array($r)) {
            $out['holder'] = (string)$r['holder_id'];
            $out['expires_at'] = (string)$r['expires_at'];
            $out['renewed_at'] = (string)$r['renewed_at'];
            $out['expired'] = (int)$r['expired'] === 1;
            $out['mine'] = $out['holder'] === instance_id();
        }
        return $out;
    }
}

if (!function_exists('instance_lease_acquire')) {
    /**
     * Take or renew the lease for $holder (default: this instance). Succeeds when the lease is free, expired or
     * already held by $holder; $force takes it from a live holder (an administrator's explicit take-over).
     * Returns null when the lease table does not exist (pre-0094).
     */
    function instance_lease_acquire(?string $holder = null, int $ttl = OPNMGR_INSTANCE_LEASE_TTL, bool $force = false, string $lease = OPNMGR_INSTANCE_LEASE): ?bool
    {
        $holder ??= instance_id();
        $ttl = max(30, min(86400, $ttl));
        $host = substr((string)gethostname(), 0, 128);
        try {
            // Common case (every check-in): held by us with more than half the TTL left, so one read and no write.
            $cur = db()->prepare('SELECT holder_id = ? AND expires_at > DATE_ADD(NOW(), INTERVAL ? SECOND) FROM manager_instance_lease WHERE lease_name = ?');
            $cur->execute([$holder, intdiv($ttl, 2), $lease]);
            if (!$force && (string)$cur->fetchColumn() === '1') {
                return true;
            }
            db()->prepare('INSERT IGNORE INTO manager_instance_lease (lease_name, holder_id, holder_host, acquired_at, renewed_at, expires_at)
                           VALUES (?, ?, ?, NOW(), NOW(), DATE_ADD(NOW(), INTERVAL ? SECOND))')->execute([$lease, $holder, $host, $ttl]);
            db()->prepare('UPDATE manager_instance_lease
                              SET acquired_at = IF(holder_id = ?, acquired_at, NOW()), holder_id = ?, holder_host = ?,
                                  renewed_at = NOW(), expires_at = DATE_ADD(NOW(), INTERVAL ? SECOND)
                            WHERE lease_name = ? AND (holder_id = ? OR expires_at < NOW() OR ? = 1)')
                ->execute([$holder, $holder, $host, $ttl, $lease, $holder, $force ? 1 : 0]);
            $s = db()->prepare('SELECT holder_id FROM manager_instance_lease WHERE lease_name = ?');
            $s->execute([$lease]);
            return (string)$s->fetchColumn() === $holder;
        } catch (PDOException $e) {
            if (str_contains($e->getMessage(), 'manager_instance_lease') && ($e->errorInfo[1] ?? 0) === 1146) {
                return null;
            }
            throw $e;
        }
    }
}

if (!function_exists('instance_lease_release')) {
    /** Give the lease up (only if $holder holds it). */
    function instance_lease_release(?string $holder = null, string $lease = OPNMGR_INSTANCE_LEASE): void
    {
        try {
            db()->prepare('UPDATE manager_instance_lease SET expires_at = DATE_SUB(NOW(), INTERVAL 1 SECOND) WHERE lease_name = ? AND holder_id = ?')
                ->execute([$lease, $holder ?? instance_id()]);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not release the instance lease: ' . $e->getMessage());
        }
    }
}

if (!function_exists('instance_dispatch_allowed')) {
    /**
     * May this instance dispatch now? $what names the path for the log line ('cron:evaluate_alerts',
     * 'agent_commands'). Never throws.
     *
     * @return array{ok:bool, reason:string}
     */
    function instance_dispatch_allowed(string $what, ?string $holder = null): array
    {
        if (instance_paused()) {
            return ['ok' => false, 'reason' => "paused: {$what} held until an administrator resumes this instance"];
        }
        try {
            $got = instance_lease_acquire($holder);
        } catch (Throwable $e) {
            error_log('OPNMGR: instance lease check failed for ' . $what . ': ' . $e->getMessage());
            return ['ok' => false, 'reason' => 'the dispatch lease could not be checked'];
        }
        if ($got === null) {
            error_log('OPNMGR: manager_instance_lease missing (migration 0094 not applied); allowing ' . $what);
            return ['ok' => true, 'reason' => 'lease table missing'];
        }
        if (!$got) {
            $st = instance_lease_state();
            return ['ok' => false, 'reason' => "another instance ({$st['holder']}) holds the dispatch lease until {$st['expires_at']}"];
        }
        return ['ok' => true, 'reason' => ''];
    }
}

if (!function_exists('instance_delivery_blocked')) {
    /** Outbound delivery (alert e-mail, Pushover, integration, Connect): the reason it is refused, or null. */
    function instance_delivery_blocked(string $what): ?string
    {
        return instance_paused() ? "this OPNManager instance is paused; {$what} not sent" : null;
    }
}
