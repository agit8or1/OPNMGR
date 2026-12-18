<?php
/**
 * Firewall updates processed in the maintenance window (3.130.0, migration 0081).
 *
 * The window is the weekly one a site or customer already defines (start, end, days; 0 = Sunday, empty = every day),
 * read in that site's or customer's timezone. The firewall's site window wins over its customer's. A window whose end
 * is at or before its start runs past midnight; the days name the day it starts.
 *
 * Jobs (window_update_jobs):
 *   scheduled  "Install in the next window", asked for by an operator. It waits for the window and stays pending
 *              across windows until it runs or is cancelled.
 *   automatic  Created by wu_tick() in each window occurrence for a firewall whose effective policy is on and that has
 *              an update available. One per firewall per occurrence; if the window closes before it starts, it is
 *              skipped and the next window makes a new one. The policy is off unless switched on: firewall, then site,
 *              then customer (NULL = inherit).
 *
 * A job dispatches the same tracked install_updates command as the Update button, with the campaign safeguards:
 * firewall online, an update available, no other update queued or in a running campaign, HA partner never at the same
 * time (ha_dispatch_check()), and at least window_update_min_minutes (default 20) of the window left.
 *
 * Reboot: only when the update says it needs one (opnsense-update prints "Please reboot." after installing a new base
 * or kernel; seen on a production firewall), only when the job allows it, and only inside a window. A reboot that
 * cannot happen before the window closes waits for the next one. The job succeeds once the firewall checks in having
 * booted after the reboot was queued, and fails if it has not within 45 minutes.
 *
 * cron/fleet_update_dispatch.php calls wu_tick() every five minutes.
 */

require_once __DIR__ . '/agent_commands.php';
require_once __DIR__ . '/fleet_updates.php';
require_once __DIR__ . '/reboot_state.php';

const WU_ACTIVE = ['pending', 'dispatched', 'reboot_wait', 'rebooting'];
const WU_REBOOT_TIMEOUT_MINUTES = 45;
const WU_RESULT_TIMEOUT_HOURS = 12;

if (!function_exists('wu_setting')) {
    function wu_setting(string $name, string $default): string
    {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return $v === false || $v === null || $v === '' ? $default : (string)$v;
        } catch (Throwable $e) {
            return $default;
        }
    }

    /** SQL selecting everything the window and policy need, one row per firewall. */
    function wu_row_sql(string $where = '1=1'): string
    {
        return 'SELECT f.id, f.hostname, f.status, f.updates_available, f.current_version, f.version, f.uptime,
                       f.last_checkin, f.window_auto_update AS f_auto, f.window_auto_reboot AS f_reboot,
                       f.site_id, f.customer_id,
                       s.name AS site_name, s.timezone AS site_tz, s.maintenance_window_start AS site_start,
                       s.maintenance_window_end AS site_end, s.maintenance_window_days AS site_days,
                       s.window_auto_update AS s_auto, s.window_auto_reboot AS s_reboot,
                       c.name AS customer_name, c.timezone AS customer_tz, c.maintenance_window_start AS customer_start,
                       c.maintenance_window_end AS customer_end, c.maintenance_window_days AS customer_days,
                       c.window_auto_update AS c_auto, c.window_auto_reboot AS c_reboot
                  FROM firewalls f
                  LEFT JOIN sites s ON s.id = f.site_id
                  LEFT JOIN customers c ON c.id = COALESCE(f.customer_id, s.customer_id)
                 WHERE ' . $where;
    }

    function wu_firewall_row(int $firewallId): ?array
    {
        $s = db()->prepare(wu_row_sql('f.id = ?'));
        $s->execute([$firewallId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /**
     * The firewall's weekly window: its site's, otherwise its customer's.
     *
     * @return array{source:string, label:string, start:string, end:string, days:int[], tz:string}|null
     */
    function wu_window_from_row(array $r): ?array
    {
        foreach (['site', 'customer'] as $src) {
            if (!empty($r[$src . '_start']) && !empty($r[$src . '_end'])) {
                $days = [];
                foreach (explode(',', (string)($r[$src . '_days'] ?? '')) as $d) {
                    if (trim($d) !== '' && ctype_digit(trim($d)) && (int)$d <= 6) {
                        $days[] = (int)$d;
                    }
                }
                $tz = $r[$src . '_tz'] ?: ($r['site_tz'] ?? null) ?: ($r['customer_tz'] ?? null)
                    ?: wu_setting('default_timezone', date_default_timezone_get());
                if (!in_array($tz, timezone_identifiers_list(), true)) {
                    $tz = date_default_timezone_get();
                }
                return ['source' => $src, 'label' => (string)($r[$src . '_name'] ?? ''), 'start' => substr((string)$r[$src . '_start'], 0, 5),
                        'end' => substr((string)$r[$src . '_end'], 0, 5), 'days' => array_values(array_unique($days)), 'tz' => $tz];
            }
        }
        return null;
    }

    /**
     * Whether the window is open at $now, when the current occurrence started and ends, and when it next opens.
     *
     * @return array{open:bool, opened_at:?DateTimeImmutable, closes_at:?DateTimeImmutable,
     *               next_open:?DateTimeImmutable, minutes_left:int}
     */
    function wu_window_state(array $win, ?DateTimeImmutable $now = null): array
    {
        $tz = new DateTimeZone($win['tz']);
        $now = ($now ?? new DateTimeImmutable('now'))->setTimezone($tz);
        [$sh, $sm] = array_map('intval', explode(':', $win['start']));
        [$eh, $em] = array_map('intval', explode(':', $win['end']));
        $occurrence = function (DateTimeImmutable $day) use ($sh, $sm, $eh, $em): array {
            $start = $day->setTime($sh, $sm);
            $end = $day->setTime($eh, $em);
            if ($end <= $start) {
                $end = $day->modify('+1 day')->setTime($eh, $em);
            }
            return [$start, $end];
        };
        $allowed = fn(DateTimeImmutable $d) => $win['days'] === [] || in_array((int)$d->format('w'), $win['days'], true);
        $today = $now->setTime(0, 0);

        $out = ['open' => false, 'opened_at' => null, 'closes_at' => null, 'next_open' => null, 'minutes_left' => 0];
        foreach ([-1, 0] as $offset) {
            $day = $today->modify(($offset < 0 ? '' : '+') . $offset . ' day');
            if (!$allowed($day)) {
                continue;
            }
            [$start, $end] = $occurrence($day);
            if ($now >= $start && $now < $end) {
                $out['open'] = true;
                $out['opened_at'] = $start;
                $out['closes_at'] = $end;
                $out['minutes_left'] = intdiv($end->getTimestamp() - $now->getTimestamp(), 60);
            }
        }
        for ($i = 0; $i <= 8; $i++) {
            $day = $today->modify('+' . $i . ' day');
            if ($allowed($day) && ($start = $occurrence($day)[0]) > $now) {
                $out['next_open'] = $start;
                break;
            }
        }
        return $out;
    }

    /** @return array{auto:bool, reboot:bool, auto_source:string, reboot_source:string} */
    function wu_policy_from_row(array $r): array
    {
        $pick = function (string $field) use ($r): array {
            foreach (['f' => 'firewall', 's' => 'site', 'c' => 'customer'] as $p => $label) {
                if (isset($r[$p . '_' . $field]) && $r[$p . '_' . $field] !== null && $r[$p . '_' . $field] !== '') {
                    return [(int)$r[$p . '_' . $field] === 1, $label];
                }
            }
            return [false, 'default'];
        };
        [$auto, $autoSrc] = $pick('auto');
        [$reboot, $rebootSrc] = $pick('reboot');
        return ['auto' => $auto, 'reboot' => $reboot, 'auto_source' => $autoSrc, 'reboot_source' => $rebootSrc];
    }

    /** A time in the manager's own timezone, as stored in DATETIME columns. */
    function wu_local(DateTimeImmutable $t): string
    {
        return $t->setTimezone(new DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }

    /** "Sat 20 Dec 02:00 EST" in the window's own timezone. */
    function wu_when(?DateTimeImmutable $t): string
    {
        return $t ? $t->format('D j M H:i T') : '—';
    }

    function wu_describe_window(?array $win): string
    {
        if (!$win) {
            return 'No maintenance window';
        }
        $names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
        $days = $win['days'] ? implode(', ', array_map(fn($d) => $names[$d], $win['days'])) : 'every day';
        return sprintf('%s–%s %s (%s), from the %s%s', $win['start'], $win['end'], $days, $win['tz'], $win['source'],
            $win['label'] !== '' ? ' ' . $win['label'] : '');
    }

    function wu_active_job(int $firewallId): ?array
    {
        $s = db()->prepare('SELECT * FROM window_update_jobs WHERE firewall_id = ? AND status IN ("pending","dispatched","reboot_wait","rebooting")
                             ORDER BY id DESC LIMIT 1');
        $s->execute([$firewallId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** @return array<int, array> newest first */
    function wu_jobs(int $firewallId, int $limit = 10): array
    {
        $s = db()->prepare('SELECT * FROM window_update_jobs WHERE firewall_id = ? ORDER BY id DESC LIMIT ' . max(1, min(100, $limit)));
        $s->execute([$firewallId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Ask for an update in the firewall's next maintenance window.
     *
     * @return array{ok:bool, error:string, id:int}
     */
    function wu_schedule(int $firewallId, bool $rebootIfRequired): array
    {
        $row = wu_firewall_row($firewallId);
        if (!$row) {
            return ['ok' => false, 'error' => 'Firewall not found', 'id' => 0];
        }
        if (!wu_window_from_row($row)) {
            return ['ok' => false, 'error' => sprintf('%s has no maintenance window: set one on its site or customer first', $row['hostname']), 'id' => 0];
        }
        $built = build_structured_command('install_updates', [], platform_firewall($firewallId));
        if (!$built['ok']) {
            return ['ok' => false, 'error' => $row['hostname'] . ': ' . $built['error'], 'id' => 0];
        }
        if ($active = wu_active_job($firewallId)) {
            return ['ok' => false, 'error' => sprintf('%s already has a maintenance-window update (%s)', $row['hostname'], $active['status']), 'id' => 0];
        }
        db()->prepare('INSERT INTO window_update_jobs (firewall_id, kind, reboot_if_required, status, version_before, created_by_user_id, created_by_username)
                       VALUES (?, "scheduled", ?, "pending", LEFT(?, 64), ?, LEFT(?, 64))')
            ->execute([$firewallId, $rebootIfRequired ? 1 : 0, $row['current_version'] ?: $row['version'],
                       $_SESSION['user_id'] ?? null, $_SESSION['username'] ?? 'system']);
        $id = (int)db()->lastInsertId();
        audit_log('update.window.schedule', [
            'object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Update scheduled for the next maintenance window%s', $rebootIfRequired ? ', reboot if required' : ''),
            'metadata' => ['job_id' => $id],
        ]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    /** Cancel a job that has not dispatched anything yet (pending, or a reboot still waiting for a window). */
    function wu_cancel(int $jobId): array
    {
        $s = db()->prepare('SELECT * FROM window_update_jobs WHERE id = ?');
        $s->execute([$jobId]);
        $job = $s->fetch(PDO::FETCH_ASSOC);
        if (!$job) {
            return ['ok' => false, 'error' => 'Job not found', 'firewall_id' => 0];
        }
        if (!in_array($job['status'], ['pending', 'reboot_wait'], true)) {
            return ['ok' => false, 'error' => 'Only a job that is still waiting can be cancelled', 'firewall_id' => (int)$job['firewall_id']];
        }
        $note = $job['status'] === 'reboot_wait' ? 'Update installed; the reboot was cancelled by ' : 'Cancelled by ';
        db()->prepare('UPDATE window_update_jobs SET status = "cancelled", completed_at = NOW(), hold_reason = NULL,
                              result = CONCAT_WS("\n", result, LEFT(?, 200)) WHERE id = ?')
            ->execute([$note . ($_SESSION['username'] ?? 'system'), $jobId]);
        audit_log('update.window.cancel', [
            'object_type' => 'firewall', 'object_id' => (string)$job['firewall_id'], 'firewall_id' => (int)$job['firewall_id'],
            'message' => 'Maintenance-window update cancelled', 'metadata' => ['job_id' => $jobId],
        ]);
        return ['ok' => true, 'error' => '', 'firewall_id' => (int)$job['firewall_id']];
    }

    /**
     * Set the automatic policy on a firewall, site or customer. null = inherit (on a customer: off).
     */
    function wu_set_policy(string $scope, int $id, ?bool $auto, ?bool $reboot): array
    {
        $table = ['firewall' => 'firewalls', 'site' => 'sites', 'customer' => 'customers'][$scope] ?? null;
        if ($table === null) {
            return ['ok' => false, 'error' => 'Unknown scope'];
        }
        $toDb = fn(?bool $v) => $v === null ? null : ($v ? 1 : 0);
        $u = db()->prepare("UPDATE {$table} SET window_auto_update = ?, window_auto_reboot = ? WHERE id = ?");
        $u->execute([$toDb($auto), $toDb($reboot), $id]);
        $word = fn(?bool $v) => $v === null ? 'inherit' : ($v ? 'on' : 'off');
        audit_log('update.window.policy', [
            'object_type' => $scope, 'object_id' => (string)$id, 'firewall_id' => $scope === 'firewall' ? $id : null,
            'message' => sprintf('Automatic updates in the maintenance window: %s, reboot if required: %s', $word($auto), $word($reboot)),
        ]);
        return ['ok' => true, 'error' => ''];
    }

    function wu_hold(int $jobId, string $reason): void
    {
        db()->prepare('UPDATE window_update_jobs SET hold_reason = LEFT(?, 255) WHERE id = ?')->execute([$reason, $jobId]);
    }

    function wu_finish(int $jobId, string $status, string $result): void
    {
        db()->prepare('UPDATE window_update_jobs SET status = ?, completed_at = NOW(), hold_reason = NULL,
                              result = LEFT(CONCAT_WS("\n", result, ?), 4000) WHERE id = ?')
            ->execute([$status, $result, $jobId]);
    }

    /**
     * Try to start one pending job. Holds it (with the reason) when it cannot start yet.
     *
     * @return string dispatched | held | skipped | failed
     */
    function wu_try_dispatch(array $job, array $row, array $state, array &$inFlight): string
    {
        $jid = (int)$job['id'];
        $fid = (int)$row['id'];
        if (!$state['open']) {
            wu_hold($jid, $state['next_open'] ? 'Waiting for the maintenance window (opens ' . wu_when($state['next_open']) . ')'
                : 'No maintenance window is set for this firewall\'s site or customer');
            return 'held';
        }
        $min = max(0, (int)wu_setting('window_update_min_minutes', '20'));
        if ($state['minutes_left'] < $min) {
            wu_hold($jid, sprintf('Only %d minutes of the window left (needs %d); waiting for the next window', $state['minutes_left'], $min));
            return 'held';
        }
        if ($row['status'] !== 'online') {
            wu_hold($jid, 'Firewall is offline');
            return 'held';
        }
        if ((int)$row['updates_available'] !== 1) {
            wu_finish($jid, 'skipped', 'No update available when the window opened');
            return 'skipped';
        }
        $built = build_structured_command('install_updates', [], platform_firewall($fid));
        if (!$built['ok']) {
            wu_finish($jid, 'failed', $built['error']);
            return 'failed';
        }
        $q = db()->prepare("SELECT id FROM firewall_commands WHERE firewall_id = ? AND action = 'install_updates' AND status IN ('pending','sent') ORDER BY id DESC LIMIT 1");
        $q->execute([$fid]);
        if ($cmd = $q->fetchColumn()) {
            wu_hold($jid, sprintf('Another update is already queued (command #%d)', $cmd));
            return 'held';
        }
        $c = db()->prepare("SELECT t.campaign_id FROM update_campaign_targets t JOIN update_campaigns c ON c.id = t.campaign_id
                             WHERE t.firewall_id = ? AND t.status = 'dispatched' AND c.status = 'running' LIMIT 1");
        $c->execute([$fid]);
        if ($camp = $c->fetchColumn()) {
            wu_hold($jid, sprintf('Update campaign #%d is updating this firewall', $camp));
            return 'held';
        }
        $ha = ha_dispatch_check($fid, $inFlight);
        if (!$ha['safe']) {
            wu_hold($jid, $ha['reason']);
            return 'held';
        }
        $queued = queue_firewall_command($fid, $built['command'],
            sprintf('Maintenance-window update (%s job #%d): %s', $job['kind'], $jid, $built['label']),
            ['is_raw' => false, 'action' => 'install_updates', 'risk' => $built['risk']]);
        if (!$queued['ok']) {
            wu_finish($jid, 'failed', $queued['error']);
            return 'failed';
        }
        db()->prepare('UPDATE window_update_jobs SET status = "dispatched", command_id = ?, dispatched_at = NOW(), hold_reason = NULL,
                              window_opened_at = ?, version_before = COALESCE(version_before, LEFT(?, 64)) WHERE id = ?')
            ->execute([$queued['command_id'], wu_local($state['opened_at']), $row['current_version'] ?: $row['version'], $jid]);
        db()->prepare('UPDATE firewalls SET last_update_attempt_at = NOW(), last_update_result = "dispatched" WHERE id = ?')->execute([$fid]);
        $inFlight[] = $fid;
        audit_log('update.dispatch', [
            'object_type' => 'firewall', 'object_id' => (string)$fid, 'firewall_id' => $fid,
            'message' => sprintf('Update dispatched in the maintenance window (%s job #%d)', $job['kind'], $jid),
            'metadata' => ['job_id' => $jid, 'command_id' => $queued['command_id']],
        ]);
        return 'dispatched';
    }

    /** Fold a finished install command into its job. */
    function wu_reconcile_install(array $job, array $row): ?string
    {
        $s = db()->prepare('SELECT status, result, TIMESTAMPDIFF(HOUR, created_at, NOW()) AS age FROM firewall_commands WHERE id = ?');
        $s->execute([(int)$job['command_id']]);
        $cmd = $s->fetch(PDO::FETCH_ASSOC);
        $jid = (int)$job['id'];
        $fid = (int)$row['id'];
        if (!$cmd) {
            wu_finish($jid, 'failed', 'The update command no longer exists');
            return 'failed';
        }
        if (in_array($cmd['status'], ['pending', 'sent'], true)) {
            if ((int)$cmd['age'] >= WU_RESULT_TIMEOUT_HOURS) {
                wu_finish($jid, 'failed', sprintf('No result from the agent within %d hours (command #%d is %s)', WU_RESULT_TIMEOUT_HOURS, $job['command_id'], $cmd['status']));
                return 'failed';
            }
            return null;
        }
        $output = (string)$cmd['result'];
        $ok = $cmd['status'] === 'completed' && preg_match('/OPNMGR_UPDATE_EXIT=0\b/', $output);
        $versionAfter = $row['current_version'] ?: $row['version'];
        db()->prepare('UPDATE window_update_jobs SET version_after = LEFT(?, 64) WHERE id = ?')->execute([$versionAfter, $jid]);
        db()->prepare('UPDATE firewalls SET last_update_result = ?, last_update_error = ? WHERE id = ?')
            ->execute([$ok ? 'succeeded' : 'failed', $ok ? null : substr($output, 0, 255), $fid]);
        if (!$ok) {
            $code = preg_match('/OPNMGR_UPDATE_EXIT=(\d+)/', $output, $m) ? ' (exit ' . $m[1] . ')' : '';
            wu_finish($jid, 'failed', sprintf('The update did not succeed%s; see command #%d', $code, $job['command_id']));
            return 'failed';
        }
        $needsReboot = (bool)preg_match('/^Please reboot\./m', $output);
        if ($needsReboot && (int)$job['reboot_if_required'] === 1) {
            db()->prepare('UPDATE window_update_jobs SET status = "reboot_wait", result = ? WHERE id = ?')
                ->execute(['Installed; the update needs a reboot.', $jid]);
            return 'reboot_wait';
        }
        wu_finish($jid, 'succeeded', $needsReboot
            ? 'Installed. The update needs a reboot, which this job was not allowed to do: reboot it yourself.'
            : 'Installed; no reboot needed.');
        return 'succeeded';
    }

    /** Queue the reboot of a job in reboot_wait, inside the window. */
    function wu_start_reboot(array $job, array $row, array $state): string
    {
        $jid = (int)$job['id'];
        $fid = (int)$row['id'];
        if (!$state['open'] || $state['minutes_left'] < 5) {
            wu_hold($jid, $state['next_open'] ? 'The reboot waits for the next maintenance window (opens ' . wu_when($state['next_open']) . ')'
                : 'The reboot waits for a maintenance window; none is set for this firewall\'s site or customer');
            return 'held';
        }
        if ($row['status'] !== 'online') {
            wu_hold($jid, 'Firewall is offline');
            return 'held';
        }
        $built = build_structured_command('reboot', ['delay_minutes' => 1], platform_firewall($fid));
        if (!$built['ok']) {
            wu_finish($jid, 'failed', 'Installed, but the reboot could not be queued: ' . $built['error']);
            return 'failed';
        }
        $queued = queue_firewall_command($fid, $built['command'],
            sprintf('Maintenance-window reboot after update (%s job #%d)', $job['kind'], $jid),
            ['is_raw' => false, 'action' => 'reboot', 'parameters' => ['delay_minutes' => 1], 'risk' => $built['risk']]);
        if (!$queued['ok']) {
            wu_finish($jid, 'failed', 'Installed, but the reboot could not be queued: ' . $queued['error']);
            return 'failed';
        }
        db()->prepare('UPDATE window_update_jobs SET status = "rebooting", reboot_command_id = ?, reboot_at = NOW(), hold_reason = NULL WHERE id = ?')
            ->execute([$queued['command_id'], $jid]);
        audit_log('update.window.reboot', [
            'object_type' => 'firewall', 'object_id' => (string)$fid, 'firewall_id' => $fid,
            'message' => sprintf('Reboot queued in the maintenance window after an update that requires it (job #%d)', $jid),
            'metadata' => ['job_id' => $jid, 'command_id' => $queued['command_id']],
        ]);
        return 'rebooting';
    }

    /** A rebooting job succeeds once the firewall has checked in after booting again. */
    function wu_check_reboot(array $job, array $row): ?string
    {
        $jid = (int)$job['id'];
        $s = db()->prepare('SELECT status FROM firewall_commands WHERE id = ?');
        $s->execute([(int)$job['reboot_command_id']]);
        $cmdStatus = $s->fetchColumn();
        if (in_array($cmdStatus, ['failed', 'cancelled'], true)) {
            wu_finish($jid, 'failed', sprintf('Installed, but the reboot command was %s (command #%d)', $cmdStatus, $job['reboot_command_id']));
            return 'failed';
        }
        $rebootAt = strtotime((string)$job['reboot_at']);
        $booted = firewall_boot_time($row);
        $checkin = !empty($row['last_checkin']) ? strtotime($row['last_checkin']) : null;
        if ($booted !== null && $checkin !== null && $booted > $rebootAt && $checkin > $rebootAt) {
            wu_finish($jid, 'succeeded', 'Rebooted; checked in again at ' . $row['last_checkin'] . '.');
            return 'succeeded';
        }
        $age = db()->prepare('SELECT TIMESTAMPDIFF(MINUTE, reboot_at, NOW()) FROM window_update_jobs WHERE id = ?');
        $age->execute([$jid]);
        if ((int)$age->fetchColumn() >= WU_REBOOT_TIMEOUT_MINUTES) {
            wu_finish($jid, 'failed', sprintf('Not back: no check-in after the reboot within %d minutes', WU_REBOOT_TIMEOUT_MINUTES));
            return 'failed';
        }
        return null;
    }

    /**
     * One pass: finish what completed, reboot what may, create automatic jobs for open windows, dispatch what can start.
     *
     * @return array{dispatched:int, held:int, skipped:int, failed:int, succeeded:int, rebooting:int, created:int}
     */
    function wu_tick(?DateTimeImmutable $now = null): array
    {
        $out = ['dispatched' => 0, 'held' => 0, 'skipped' => 0, 'failed' => 0, 'succeeded' => 0, 'rebooting' => 0, 'created' => 0];
        $count = function (?string $r) use (&$out) {
            if ($r !== null && isset($out[$r])) {
                $out[$r]++;
            } elseif ($r === 'reboot_wait') {
                $out['held']++;
            }
        };
        $rows = [];
        foreach (db()->query(wu_row_sql('(s.maintenance_window_start IS NOT NULL OR c.maintenance_window_start IS NOT NULL
                                            OR f.id IN (SELECT firewall_id FROM window_update_jobs WHERE status IN ("pending","dispatched","reboot_wait","rebooting")))'))
                     ->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $rows[(int)$r['id']] = $r;
        }
        $states = [];
        $stateOf = function (int $fid) use (&$states, &$rows, $now): array {
            if (!isset($states[$fid])) {
                $win = wu_window_from_row($rows[$fid]);
                $states[$fid] = $win ? wu_window_state($win, $now) : ['open' => false, 'opened_at' => null, 'closes_at' => null, 'next_open' => null, 'minutes_left' => 0];
            }
            return $states[$fid];
        };
        $inFlight = array_map('intval', db()->query('SELECT firewall_id FROM window_update_jobs WHERE status IN ("dispatched","rebooting")')->fetchAll(PDO::FETCH_COLUMN));

        // 1. Installs that finished, reboots that came back.
        foreach (db()->query('SELECT * FROM window_update_jobs WHERE status IN ("dispatched","rebooting") ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $job) {
            $row = $rows[(int)$job['firewall_id']] ?? wu_firewall_row((int)$job['firewall_id']);
            if (!$row) {
                wu_finish((int)$job['id'], 'failed', 'The firewall was removed');
                $out['failed']++;
                continue;
            }
            $count($job['status'] === 'dispatched' ? wu_reconcile_install($job, $row) : wu_check_reboot($job, $row));
        }
        $inFlight = array_map('intval', db()->query('SELECT firewall_id FROM window_update_jobs WHERE status IN ("dispatched","rebooting")')->fetchAll(PDO::FETCH_COLUMN));

        // 2. Reboots waiting for a window.
        foreach (db()->query('SELECT * FROM window_update_jobs WHERE status = "reboot_wait" ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $job) {
            $fid = (int)$job['firewall_id'];
            if (!isset($rows[$fid])) {
                continue;
            }
            $count(wu_start_reboot($job, $rows[$fid], $stateOf($fid)));
        }

        // 3. Automatic jobs left over from a window that has closed are skipped; the next window makes a new one.
        foreach (db()->query('SELECT * FROM window_update_jobs WHERE status = "pending" AND kind = "automatic"')->fetchAll(PDO::FETCH_ASSOC) as $job) {
            $fid = (int)$job['firewall_id'];
            $st = isset($rows[$fid]) ? $stateOf($fid) : ['open' => false, 'opened_at' => null];
            if (!$st['open'] || wu_local($st['opened_at']) !== $job['auto_occurrence']) {
                wu_finish((int)$job['id'], 'skipped', 'The window closed before it could start' . ($job['hold_reason'] ? ': ' . $job['hold_reason'] : ''));
                $out['skipped']++;
            }
        }

        // 4. New automatic jobs for open windows.
        foreach ($rows as $fid => $row) {
            if ((int)$row['updates_available'] !== 1 || !wu_policy_from_row($row)['auto']) {
                continue;
            }
            $st = $stateOf($fid);
            if (!$st['open'] || wu_active_job($fid)) {
                continue;
            }
            $ins = db()->prepare('INSERT IGNORE INTO window_update_jobs (firewall_id, kind, reboot_if_required, status, auto_occurrence, version_before, created_by_username)
                                  VALUES (?, "automatic", ?, "pending", ?, LEFT(?, 64), "automatic")');
            $ins->execute([$fid, wu_policy_from_row($row)['reboot'] ? 1 : 0, wu_local($st['opened_at']), $row['current_version'] ?: $row['version']]);
            $out['created'] += $ins->rowCount();
        }

        // 5. Start what can start, oldest first.
        foreach (db()->query('SELECT * FROM window_update_jobs WHERE status = "pending" ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $job) {
            $fid = (int)$job['firewall_id'];
            if (!isset($rows[$fid])) {
                wu_hold((int)$job['id'], 'No maintenance window is set for this firewall\'s site or customer');
                $out['held']++;
                continue;
            }
            $count(wu_try_dispatch($job, $rows[$fid], $stateOf($fid), $inFlight));
        }
        return $out;
    }

    /** Status badge tone for the pages. */
    function wu_status_tone(string $status): string
    {
        return match ($status) {
            'succeeded' => 'success', 'failed' => 'danger', 'dispatched', 'rebooting' => 'info',
            'pending', 'reboot_wait' => 'warning', default => 'secondary',
        };
    }

    function wu_status_label(string $status): string
    {
        return match ($status) {
            'pending' => 'waiting for window', 'dispatched' => 'installing', 'reboot_wait' => 'reboot waiting for window',
            'rebooting' => 'rebooting', default => $status,
        };
    }
}

if (!function_exists('wu_days_fields')) {
    /** Day checkboxes for a weekly window (0 = Sunday; none ticked means every day). */
    function wu_days_fields(string $idPrefix, string $class): string
    {
        $out = '<div class="d-flex flex-wrap gap-2 mt-2" role="group" aria-label="Maintenance days (none ticked means every day)">';
        foreach (['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as $i => $n) {
            $out .= sprintf('<div class="form-check form-check-inline m-0"><input class="form-check-input %1$s" type="checkbox" id="%2$s%3$d" name="maintenance_window_days[]" value="%3$d">'
                . '<label class="form-check-label" for="%2$s%3$d">%4$s</label></div>', $class, $idPrefix, $i, $n);
        }
        return $out . '</div><div class="form-text">No day ticked means every day.</div>';
    }

    /**
     * The automatic-update fields on a site or customer form. Shown only to users who may install updates; the hidden
     * wu_policy_form marker tells wu_save_policy_from_post() the fields were on the form.
     */
    function wu_policy_fields(string $idPrefix, string $scope): string
    {
        if (!function_exists('can') || !can('update.install')) {
            return '';
        }
        $opts = $scope === 'site'
            ? ['inherit' => 'Inherit from the customer', 'on' => 'On', 'off' => 'Off']
            : ['off' => 'Off', 'on' => 'On'];
        $select = function (string $name, string $id, string $label) use ($opts): string {
            $o = '';
            foreach ($opts as $v => $l) {
                $o .= '<option value="' . $v . '">' . htmlspecialchars($l) . '</option>';
            }
            return '<div class="col-sm-6"><label class="form-label small mb-1" for="' . $id . '">' . $label . '</label>'
                . '<select class="form-select form-select-sm" name="' . $name . '" id="' . $id . '">' . $o . '</select></div>';
        };
        return '<input type="hidden" name="wu_policy_form" value="1"><div class="row g-2 mt-1">'
            . $select('window_auto_update', $idPrefix . 'Auto', 'Install available updates automatically in this window')
            . $select('window_auto_reboot', $idPrefix . 'Reboot', 'Reboot in the window if an update requires it')
            . '</div>';
    }

    /** Save the automatic-update fields posted with a site or customer form (update.install only). */
    function wu_save_policy_from_post(string $scope, int $id, array $post): void
    {
        if ($id <= 0 || empty($post['wu_policy_form']) || !function_exists('can') || !can('update.install')) {
            return;
        }
        $tri = fn($v) => match ((string)$v) { 'on' => true, 'off' => $scope === 'customer' ? null : false, default => null };
        $before = db()->prepare('SELECT window_auto_update, window_auto_reboot FROM ' . ($scope === 'site' ? 'sites' : 'customers') . ' WHERE id = ?');
        $before->execute([$id]);
        $old = $before->fetch(PDO::FETCH_NUM) ?: [null, null];
        $new = [$tri($post['window_auto_update'] ?? ''), $tri($post['window_auto_reboot'] ?? '')];
        $asDb = fn($v) => $v === null ? null : ($v ? 1 : 0);
        if ([$old[0] === null ? null : (int)$old[0], $old[1] === null ? null : (int)$old[1]] !== [$asDb($new[0]), $asDb($new[1])]) {
            wu_set_policy($scope, $id, $new[0], $new[1]);
        }
    }

    /** "on" / "off" / "inherit" for a stored policy value, as the form selects use. */
    function wu_policy_value($v, string $scope): string
    {
        return $v === null || $v === '' ? ($scope === 'site' ? 'inherit' : 'off') : ((int)$v === 1 ? 'on' : 'off');
    }
}
