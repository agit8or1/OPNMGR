<?php
/**
 * "View plan" and "Push plan" (3.136.0): the deployment steps behind the two buttons. A plan fetches the fresh backup
 * it needs and refreshes itself when the backup arrives; Push plan approves and applies. Loaded by deploy.php.
 */

if (!function_exists('policy_target_fresh_backup')) {
    /**
     * "View plan" / "Push plan" (3.136.0): a plan needs a recent backup, and asking for one was a button of its own.
     * When a target's plan is not built from a fresh enough backup, request one (at most once every 15 minutes per
     * firewall). Returns 'fresh' (nothing needed), 'requested' (asked now), 'waiting' (asked recently, not arrived)
     * or 'failed' (the request could not be queued).
     */
    function policy_target_fresh_backup(array $t): string {
        if (!in_array($t['status'], ['stale', 'blocked', 'planned'], true)) {
            return 'fresh';
        }
        $fid = (int)$t['firewall_id'];
        $base = policy_base_config($fid);
        if ($base['ok'] && $base['fresh']) {
            return 'fresh';
        }
        $q = db()->prepare("SELECT COUNT(*) FROM backups WHERE firewall_id = ? AND storage_path IS NULL
                             AND description LIKE 'Fresh backup for a policy plan%' AND created_at > NOW() - INTERVAL 15 MINUTE");
        $q->execute([$fid]);
        if ((int)$q->fetchColumn() > 0) {
            return 'waiting';
        }
        return policy_request_backup($fid, 'Fresh backup for a policy plan (deployment #' . (int)$t['deployment_id'] . ')')['ok'] ? 'requested' : 'failed';
    }

    /** Re-plan a planned/blocked/stale target when a newer backup than its base has arrived (3.136.0). */
    function policy_target_refresh_from_newer_backup(array $t): bool {
        if (!in_array($t['status'], ['stale', 'blocked', 'planned'], true)) {
            return false;
        }
        $base = policy_base_config((int)$t['firewall_id']);
        $newest = (int)($base['backup']['id'] ?? 0);
        if (!$base['ok'] || $newest <= (int)$t['base_backup_id']) {
            return false;
        }
        return policy_replan_target((int)$t['id'])['ok'];
    }

    /** Request fresh backups for every target of a deployment that needs one (after "View plan"). */
    function policy_deployment_request_fresh_backups(int $deploymentId): int {
        $n = 0;
        $q = db()->prepare('SELECT id FROM policy_deployment_targets WHERE deployment_id = ?');
        $q->execute([$deploymentId]);
        foreach ($q->fetchAll(PDO::FETCH_COLUMN) as $tid) {
            $t = policy_target_get((int)$tid);
            if ($t && policy_target_fresh_backup($t) === 'requested') { $n++; }
        }
        return $n;
    }

    /**
     * "Push plan" (3.136.0): approve the plans (unless already approved) and apply them, in one step. Each part keeps
     * its own rules: approval is bound to the exact plans and needs template.approve (and a second person under
     * two-person approval); applying needs template.apply and re-checks every firewall first.
     * @return array{ok:bool, error:string, msg?:string}
     */
    function policy_deployment_push(int $deploymentId): array {
        $dep = policy_deployment_get($deploymentId);
        if (!$dep) {
            return ['ok' => false, 'error' => 'Deployment not found'];
        }
        if ($dep['status'] === 'planned') {
            $a = policy_deployment_approve($deploymentId);
            if (!($a['ok'] ?? false)) {
                return ['ok' => false, 'error' => $a['error'] ?? 'The plan could not be approved'];
            }
        }
        $e = policy_deployment_execute($deploymentId);
        if (!($e['ok'] ?? false)) {
            return ['ok' => false, 'error' => $e['error'] ?? 'The plan could not be pushed'];
        }
        return ['ok' => true, 'error' => '', 'msg' => 'Pushing: each firewall takes a backup, applies the change, is checked, and rolls back on its own if it stops checking in.'];
    }

    /**
     * Where a requested fresh backup is (3.136.1), for the plan page's progress indicator: 1 requested (waiting for the
     * firewall's next check-in), 2 picked up by the firewall (uploading), 3 received. Null when no backup was requested
     * in the last 15 minutes.
     * @return null|array{step:int, requested_at:string, sent_at:?string, received_at:?string, last_checkin:?string, next_checkin:?string, failed:bool}
     */
    function policy_fresh_backup_progress(int $firewallId): ?array {
        $q = db()->prepare("SELECT id, created_at, uploaded_at, storage_path FROM backups WHERE firewall_id = ? AND description LIKE 'Fresh backup for a policy plan%'
                             AND created_at > NOW() - INTERVAL 15 MINUTE ORDER BY id DESC LIMIT 1");
        $q->execute([$firewallId]);
        $b = $q->fetch(PDO::FETCH_ASSOC);
        if (!$b) {
            return null;
        }
        $c = db()->prepare("SELECT status, sent_at, completed_at FROM firewall_commands WHERE firewall_id = ? AND action = 'retrieve_config'
                             AND created_at >= ? ORDER BY id ASC LIMIT 1");
        $c->execute([$firewallId, $b['created_at']]);
        $cmd = $c->fetch(PDO::FETCH_ASSOC) ?: [];
        $f = db()->prepare('SELECT last_checkin, checkin_interval FROM firewalls WHERE id = ?');
        $f->execute([$firewallId]);
        $fw = $f->fetch(PDO::FETCH_ASSOC) ?: [];
        $next = null;
        if (!empty($fw['last_checkin'])) {
            $every = max(30, (int)($fw['checkin_interval'] ?? 120));
            $t = strtotime((string)$fw['last_checkin']) + $every;
            while ($t < time() - 5) { $t += $every; }
            $next = date('Y-m-d H:i:s', $t);
        }
        $step = $b['storage_path'] !== null ? 3 : (!empty($cmd['sent_at']) ? 2 : 1);
        return ['step' => $step, 'requested_at' => (string)$b['created_at'], 'sent_at' => $cmd['sent_at'] ?? null,
                'received_at' => $b['storage_path'] !== null ? $b['uploaded_at'] : null, 'last_checkin' => $fw['last_checkin'] ?? null,
                'next_checkin' => $next, 'failed' => in_array($cmd['status'] ?? '', ['failed', 'cancelled'], true)];
    }

    /** The progress indicator for a plan waiting on its fresh backup (3.136.1). Everything is escaped. */
    function policy_fresh_backup_progress_html(array $p, string $hostname): string {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $hm = fn(?string $ts) => $ts ? date('H:i:s', strtotime($ts)) : '';
        if ($p['failed']) {
            return '<div class="alert alert-warning small py-2" role="status">The firewall could not send the backup. Press <strong>Refresh plan</strong> to try again.</div>';
        }
        $width = [1 => 'w-25', 2 => 'w-50', 3 => 'w-75'][$p['step']] ?? 'w-25';
        $wait = '';
        if ($p['step'] === 1 && $p['next_checkin']) {
            $in = strtotime($p['next_checkin']) - time();
            $wait = $in > 5 ? 'next check-in about ' . $hm($p['next_checkin']) . ' (in ' . $in . ' s)' : 'next check-in due now';
        }
        $steps = [
            [1, 'Backup requested', $hm($p['requested_at'])],
            [2, 'Picked up by ' . $hostname, $p['sent_at'] ? $hm($p['sent_at']) : $wait],
            [3, 'Backup received', $hm($p['received_at'])],
            [4, 'Plan rebuilt', ''],
        ];
        $o = '<div class="pd-progress mb-3" role="status" aria-live="polite" data-pd-waiting="1">'
           . '<div class="small fw-semibold mb-1"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>Getting a fresh backup from ' . $h($hostname) . '</div>'
           . '<div class="progress mb-2" role="progressbar" aria-label="Fresh backup progress" aria-valuemin="0" aria-valuemax="4" aria-valuenow="' . (int)$p['step'] . '">'
           . '<div class="progress-bar progress-bar-striped progress-bar-animated ' . $width . '"></div></div><ol class="pd-steps small mb-0">';
        foreach ($steps as [$n, $label, $when]) {
            $state = $n <= $p['step'] ? 'done' : ($n === $p['step'] + 1 ? 'now' : 'todo');
            $icon = ['done' => 'fas fa-circle-check', 'now' => 'fas fa-circle-notch fa-spin', 'todo' => 'far fa-circle'][$state];
            $o .= '<li class="pd-step-' . $state . '"><i class="' . $icon . ' me-1" aria-hidden="true"></i>' . $h($label)
                . ($when !== '' ? ' <span class="text-muted">' . $h($when) . '</span>' : '') . '</li>';
        }
        return $o . '</ol><div class="small text-muted mt-1">The firewall checks in every couple of minutes; this page updates by itself.</div></div>';
    }

    /**
     * Push progress for one target (3.136.1): approved -> backup taken -> change applied -> verified (the configuration
     * read back from the firewall matches the plan, and its agent checked in afterwards) -> confirmed. Null for a
     * target that is not being pushed. Failure and rollback are shown with the reason.
     */
    function policy_push_progress_html(array $t): ?string {
        $st = (string)$t['status'];
        $active = ['approved', 'pre_backup', 'applying', 'verifying', 'awaiting_peers', 'confirming'];
        $final = ['succeeded', 'failed', 'rolled_back'];
        if (!in_array($st, array_merge($active, $final), true)) {
            return null;
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $hm = fn($ts) => $ts ? date('H:i:s', strtotime((string)$ts)) : '';
        if ($st === 'failed' || $st === 'rolled_back') {
            return '<div class="alert alert-danger small py-2" role="alert"><strong>' . ($st === 'rolled_back' ? 'Not applied: rolled back.' : 'Push failed.') . '</strong> '
                . $h((string)$t['detail']) . ($st === 'rolled_back' ? ' The firewall is back on its configuration from before the push.' : '') . '</div>';
        }
        $reached = ['approved' => 1, 'pre_backup' => 1, 'applying' => 2, 'verifying' => 3, 'awaiting_peers' => 4, 'confirming' => 4, 'succeeded' => 5][$st];
        $sent = null;
        if ($st === 'applying' && !empty($t['apply_command_id'])) {
            $c = db()->prepare('SELECT status, sent_at FROM firewall_commands WHERE id = ?');
            $c->execute([(int)$t['apply_command_id']]);
            $sent = $c->fetch(PDO::FETCH_ASSOC) ?: null;
        }
        $now = [
            1 => 'Taking a backup of the firewall first',
            2 => $sent && $sent['sent_at'] ? 'Applying the change (sent ' . $hm($sent['sent_at']) . ')' : 'Waiting for the firewall to pick up the change (next check-in)',
            3 => 'Reading the configuration back from the firewall to check it',
            4 => $st === 'awaiting_peers' ? 'Verified; waiting for the other firewalls of this deployment' : 'Verified; confirming so the firewall keeps the change',
        ];
        $steps = [[1, 'Approved', $t['approved_at'] ?? ''], [2, 'Backup taken', $reached >= 2 ? 'backup #' . (int)$t['pre_backup_id'] : ''],
                  [3, 'Change applied', $reached >= 3 ? $hm($t['applied_at'] ?? null) : ''],
                  [4, 'Verified: configuration matches the plan, agent checking in', ''], [5, 'Confirmed', $reached >= 5 ? $hm($t['finished_at'] ?? null) : '']];
        $width = [1 => 'w-25', 2 => 'w-50', 3 => 'w-50', 4 => 'w-75', 5 => 'w-100'][$reached];
        $o = '<div class="pd-progress mb-3" role="status" aria-live="polite"' . ($st === 'succeeded' ? '' : ' data-pd-waiting="1"') . '>'
           . '<div class="small fw-semibold mb-1">' . ($st === 'succeeded'
                ? '<i class="fas fa-circle-check text-success me-1" aria-hidden="true"></i>Pushed and verified'
                : '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' . $h($now[$reached] ?? 'Pushing')) . '</div>'
           . '<div class="progress mb-2" role="progressbar" aria-label="Push progress" aria-valuemin="0" aria-valuemax="5" aria-valuenow="' . $reached . '">'
           . '<div class="progress-bar ' . ($st === 'succeeded' ? 'bg-success' : 'progress-bar-striped progress-bar-animated') . ' ' . $width . '"></div></div><ol class="pd-steps small mb-0">';
        foreach ($steps as [$n, $label, $when]) {
            $state = $n <= $reached ? 'done' : ($n === $reached + 1 ? 'now' : 'todo');
            $icon = ['done' => 'fas fa-circle-check', 'now' => 'fas fa-circle-notch fa-spin', 'todo' => 'far fa-circle'][$state];
            $o .= '<li class="pd-step-' . $state . '"><i class="' . $icon . ' me-1" aria-hidden="true"></i>' . $h($label)
                . ($when !== '' ? ' <span class="text-muted">' . $h(preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/', (string)$when) ? $hm($when) : $when) . '</span>' : '') . '</li>';
        }
        $o .= '</ol>';
        if (in_array($st, ['applying', 'verifying', 'awaiting_peers', 'confirming'], true) && !empty($t['recovery_deadline'])) {
            $o .= '<div class="small text-muted mt-1">If the change is not confirmed by ' . $h($hm($t['recovery_deadline']))
                . ', the firewall rolls back to its previous configuration on its own.</div>';
        }
        return $o . '</div>';
    }
}
