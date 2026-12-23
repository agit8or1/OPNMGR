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
        // 3.144.0: only while the deployment is still planned. Opening a stopped or cancelled deployment re-planned its
        // blocked targets (and logged a warning for a plan with errors).
        if (isset($t['deployment_status']) && $t['deployment_status'] !== 'planned') {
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

if (!function_exists('policy_push_when_ready_request')) {
    /** How long a "push when ready" request waits for its fresh backup before it gives up (3.143.0). */
    if (!defined('POLICY_PUSH_WHEN_READY_TTL')) { define('POLICY_PUSH_WHEN_READY_TTL', 1800); }

    /**
     * "Push profile" / "Push when ready" (3.143.0): push a planned deployment as soon as it can be pushed, without anyone
     * waiting on the plan page for the fresh backup. The request records who asked; the policy reconciler (every two
     * minutes) and this call itself run policy_push_when_ready_step(), which approves and applies as that administrator
     * through policy_deployment_push(): the same plan, approval, backup, check and automatic rollback as the Push plan
     * button. A plan with a real blocker is never pushed: the request stops and the firewall page shows why.
     * Callers check template.approve and template.apply.
     *
     * @return array{ok:bool, error:string, msg?:string, pushed?:bool}
     */
    function policy_push_when_ready_request(int $deploymentId): array {
        $dep = policy_deployment_get($deploymentId);
        if (!$dep || $dep['status'] !== 'planned') {
            return ['ok' => false, 'error' => 'Only a planned deployment can be pushed when ready'];
        }
        $uid = (int)($_SESSION['user_id'] ?? 0);
        if ($uid <= 0) {
            return ['ok' => false, 'error' => 'Sign in to push'];
        }
        foreach ($dep['targets'] as $t) {
            if (!scope_can_firewall((int)$t['firewall_id'])) {
                return ['ok' => false, 'error' => 'A firewall of this deployment is outside your scope'];
            }
        }
        $rev = policy_revision_get((int)$dep['revision_id']);
        $tp = policy_two_person_check($dep, $rev['content_decoded'] ?? [], policy_actor());
        if (!$tp['allowed']) {
            return ['ok' => false, 'error' => $tp['message'] . ' It cannot be pushed automatically.'];
        }
        db()->prepare('UPDATE policy_deployments SET push_when_ready_user_id = ?, push_when_ready_at = NOW(), push_when_ready_result = NULL WHERE id = ?')
            ->execute([$uid, $deploymentId]);
        audit_log('policy.deployment.push_when_ready', ['object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
            'message' => "Deployment #{$deploymentId}: push when ready requested"]);
        policy_deployment_request_fresh_backups($deploymentId);
        $s = policy_push_when_ready_step($deploymentId);
        if ($s['pushed'] > 0) {
            return ['ok' => true, 'error' => '', 'pushed' => true,
                    'msg' => 'Pushing now: each firewall takes a backup, applies the change, is checked, and rolls back on its own if it stops checking in.'];
        }
        if ($s['stopped'] > 0) {
            return ['ok' => false, 'error' => policy_push_when_ready_result($deploymentId) ?? 'It could not be pushed'];
        }
        return ['ok' => true, 'error' => '', 'pushed' => false,
                'msg' => 'It is pushed as soon as a fresh backup has arrived and the plan has no blocker, usually within a few minutes. You can leave this page.'];
    }

    /** The outcome of the last push-when-ready request, or null. */
    function policy_push_when_ready_result(int $deploymentId): ?string {
        $q = db()->prepare('SELECT push_when_ready_result FROM policy_deployments WHERE id = ?');
        $q->execute([$deploymentId]);
        $r = $q->fetchColumn();
        return is_string($r) && $r !== '' ? $r : null;
    }

    /** Withdraw a push-when-ready request (the plan stays as it is). */
    function policy_push_when_ready_cancel(int $deploymentId): array {
        $q = db()->prepare('UPDATE policy_deployments SET push_when_ready_user_id = NULL, push_when_ready_at = NULL, push_when_ready_result = ? WHERE id = ? AND push_when_ready_user_id IS NOT NULL');
        $q->execute(['Push when ready was withdrawn by ' . policy_actor() . '; nothing was pushed.', $deploymentId]);
        if ($q->rowCount() === 0) {
            return ['ok' => false, 'error' => 'Nothing is waiting to be pushed'];
        }
        audit_log('policy.deployment.push_when_ready_cancel', ['object_type' => 'policy_deployment', 'object_id' => (string)$deploymentId,
            'message' => "Deployment #{$deploymentId}: push when ready withdrawn"]);
        return ['ok' => true, 'error' => '', 'msg' => 'Withdrawn. The plan stays; nothing was pushed.'];
    }

    /**
     * Advance push-when-ready requests (3.143.0). For each: refresh plans from newer backups, ask for a fresh backup where
     * one is missing, and once every firewall's plan is fresh and approvable, push it as the administrator who asked.
     * Stops (never pushes) when the deployment is no longer planned, the request is older than 30 minutes, the
     * administrator may no longer approve and apply, or a plan built from a fresh backup still has a blocker.
     *
     * @return array{pushed:int, waiting:int, stopped:int}
     */
    function policy_push_when_ready_step(?int $onlyDeploymentId = null, ?int $now = null): array {
        $now ??= time();
        $out = ['pushed' => 0, 'waiting' => 0, 'stopped' => 0];
        $q = db()->prepare('SELECT id, push_when_ready_user_id, push_when_ready_at FROM policy_deployments
                             WHERE push_when_ready_user_id IS NOT NULL' . ($onlyDeploymentId ? ' AND id = ?' : '') . ' ORDER BY id');
        $q->execute($onlyDeploymentId ? [$onlyDeploymentId] : []);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $req) {
            $depId = (int)$req['id'];
            $dep = policy_deployment_get($depId);
            $user = policy_push_when_ready_user((int)$req['push_when_ready_user_id']);
            $why = match (true) {
                !$dep || $dep['status'] !== 'planned' => 'Not pushed automatically: the deployment is ' . ($dep ? 'already ' . $dep['status'] : 'gone') . '.',
                strtotime((string)$req['push_when_ready_at']) < $now - POLICY_PUSH_WHEN_READY_TTL
                    => 'Not pushed: no fresh backup arrived within 30 minutes (is the agent checking in?). Press Push again to retry.',
                $user === null => 'Not pushed: the administrator who asked may no longer approve and push changes.',
                default => '',
            };
            if ($why === '') {
                $state = policy_push_when_ready_readiness($dep, $user);
                if ($state === 'waiting') {
                    $out['waiting']++;
                    continue;
                }
                if ($state === 'ready') {
                    $r = policy_push_when_ready_as($user, $depId);
                    if ($r['ok']) {
                        policy_push_when_ready_finish($depId, 'Pushed when ready for ' . $user['username'] . ' at ' . date('H:i', $now) . '.', true);
                        $out['pushed']++;
                        continue;
                    }
                    $state = 'Not pushed: ' . ($r['error'] ?: 'the push was refused') . '.';
                }
                $why = $state;
            }
            policy_push_when_ready_finish($depId, $why, false);
            $out['stopped']++;
        }
        return $out;
    }

    /** Clear a request and keep its outcome; a request that did not push is audited. */
    function policy_push_when_ready_finish(int $depId, string $why, bool $pushed): void {
        db()->prepare('UPDATE policy_deployments SET push_when_ready_user_id = NULL, push_when_ready_at = NULL, push_when_ready_result = ? WHERE id = ?')
            ->execute([substr($why, 0, 255), $depId]);
        if (!$pushed) {
            audit_log('policy.deployment.push_when_ready_stopped', ['success' => false, 'object_type' => 'policy_deployment', 'object_id' => (string)$depId,
                'message' => "Deployment #{$depId}: " . $why]);
        }
    }

    /** The administrator who asked, while they are active and may still approve and apply; null otherwise. */
    function policy_push_when_ready_user(int $userId): ?array {
        require_once __DIR__ . '/../permissions.php';
        $u = db()->prepare('SELECT id, username, role, is_active FROM users WHERE id = ?');
        $u->execute([$userId]);
        $user = $u->fetch(PDO::FETCH_ASSOC) ?: null;
        $caps = $user ? capabilities_for_role((string)$user['role']) : [];
        return $user && (int)$user['is_active'] === 1 && in_array('template.approve', $caps, true) && in_array('template.apply', $caps, true) ? $user : null;
    }

    /**
     * Whether every firewall of a planned deployment can be pushed now: 'ready', 'waiting' (a fresh backup is still on
     * its way; asked for at most every 15 minutes) or the reason it must not be pushed ("Not pushed: ...", "Nothing ...").
     * Plans are refreshed from newer backups first. Firewalls that already match (skipped) need nothing.
     */
    function policy_push_when_ready_readiness(array $dep, array $user): string {
        $ready = true;
        $work = 0;
        foreach ($dep['targets'] as $t) {
            if ($t['status'] === 'skipped') {
                continue;
            }
            $work++;
            $fid = (int)$t['firewall_id'];
            if (!scope_can_firewall($fid, (int)$user['id'])) {
                return 'Not pushed: firewall #' . $fid . ' is outside the scope of ' . $user['username'] . '.';
            }
            policy_target_refresh_from_newer_backup($t);
            $t = policy_target_get((int)$t['id']) ?? $t;
            $base = policy_base_config($fid);
            if (!$base['ok'] || !$base['fresh']) {
                $ready = false;
                policy_target_fresh_backup($t);
                continue;
            }
            if ($t['status'] !== 'planned' || (int)$t['approvable'] !== 1) {
                // A blocker may have been fixed since the plan was built (a value set, changes allowed): re-plan once
                // against the fresh backup before calling it real (3.144.0).
                policy_replan_target((int)$t['id']);
                $t = policy_target_get((int)$t['id']) ?? $t;
            }
            if ($t['status'] === 'skipped') {
                $work--;
                continue;
            }
            if ($t['status'] !== 'planned' || (int)$t['approvable'] !== 1) {
                return 'Not pushed: ' . rtrim(policy_push_when_ready_target_blocker($t), '. ') . '. Open the plan to see it.';
            }
        }
        if ($work === 0) {
            return 'Nothing to push: every firewall already matches.';
        }
        return $ready ? 'ready' : 'waiting';
    }

    /** "hostname: first blocker" for a target whose plan, built from a fresh backup, cannot be approved. */
    function policy_push_when_ready_target_blocker(array $t): string {
        $blk = json_decode((string)($t['blockers'] ?? ''), true);
        $plan = json_decode((string)($t['plan_json'] ?? ''), true);
        $why = is_array($blk) && $blk ? (string)$blk[0] : (string)(($plan['errors'] ?? [])[0] ?? 'its plan cannot be approved (' . $t['status'] . ')');
        $hn = db()->prepare('SELECT hostname FROM firewalls WHERE id = ?');
        $hn->execute([(int)$t['firewall_id']]);
        return ((string)($hn->fetchColumn() ?: 'firewall #' . (int)$t['firewall_id'])) . ': ' . $why;
    }

    /** Push plan as the administrator who asked (the reconciler runs without a session); the session is restored. */
    function policy_push_when_ready_as(array $user, int $depId): array {
        $hadSession = isset($_SESSION) && is_array($_SESSION);
        $saved = $hadSession ? $_SESSION : null;
        $same = $hadSession && (int)($_SESSION['user_id'] ?? 0) === (int)$user['id'];
        if (!$same) {
            $_SESSION = ['user_id' => (int)$user['id'], 'username' => (string)$user['username'], 'role' => (string)$user['role']];
            $GLOBALS['OPNMGR_SCOPE_CACHE'] = [];
        }
        try {
            return policy_deployment_push($depId);
        } finally {
            if (!$same) {
                if ($hadSession) {
                    $_SESSION = $saved;
                } else {
                    unset($_SESSION);
                }
                $GLOBALS['OPNMGR_SCOPE_CACHE'] = [];
            }
        }
    }
}

if (!function_exists('policy_push_revision_to_firewall')) {
    /**
     * Push one published revision to one firewall from wherever it is referenced (3.144.0): Security Center, Policy
     * compliance, the dashboard, the firewall page. A push already on its way is reported, not repeated; a planned
     * single-firewall deployment of the same revision is reused, so repeated clicks do not pile up plans; otherwise a
     * new one is planned. Then policy_push_when_ready_request(): the same approval, backup, check and rollback as Push
     * plan, and never with a blocker. Callers check template.approve and template.apply and the firewall's scope.
     *
     * @return array{ok:bool, error:string, deployment_id:int, msg?:string, pushed?:bool}
     */
    function policy_push_revision_to_firewall(int $revisionId, int $firewallId, string $notes = ''): array {
        $rev = policy_revision_get($revisionId);
        if (!$rev || $rev['status'] !== 'published') {
            return ['ok' => false, 'error' => 'Only a published revision can be pushed', 'deployment_id' => 0];
        }
        $q = db()->prepare("SELECT d.id, d.status FROM policy_deployments d JOIN policy_deployment_targets t ON t.deployment_id = d.id
                             WHERE t.firewall_id = ? AND d.template_id = ? AND d.mode = 'apply'
                               AND (d.status IN ('approved', 'running') OR (d.status = 'planned' AND d.push_when_ready_user_id IS NOT NULL))
                             ORDER BY d.id DESC LIMIT 1");
        $q->execute([$firewallId, (int)$rev['template_id']]);
        if ($busy = $q->fetch(PDO::FETCH_ASSOC)) {
            return ['ok' => true, 'error' => '', 'deployment_id' => (int)$busy['id'], 'pushed' => $busy['status'] !== 'planned',
                    'msg' => 'Already being pushed (deployment #' . (int)$busy['id'] . ').'];
        }
        $q = db()->prepare("SELECT d.id FROM policy_deployments d WHERE d.status = 'planned' AND d.mode = 'apply' AND d.revision_id = ?
                               AND (SELECT COUNT(*) FROM policy_deployment_targets t WHERE t.deployment_id = d.id) = 1
                               AND EXISTS (SELECT 1 FROM policy_deployment_targets t WHERE t.deployment_id = d.id AND t.firewall_id = ?)
                             ORDER BY d.id DESC LIMIT 1");
        $q->execute([$revisionId, $firewallId]);
        $depId = (int)($q->fetchColumn() ?: 0);
        if ($depId === 0) {
            $d = policy_deployment_create($revisionId, [$firewallId], $notes);
            if (!$d['ok']) {
                return ['ok' => false, 'error' => $d['error'], 'deployment_id' => 0];
            }
            $depId = (int)$d['id'];
        }
        return policy_push_when_ready_request($depId) + ['deployment_id' => $depId];
    }
}

if (!function_exists('policy_missing_variables')) {
    /**
     * Values a plan is blocked on because nobody has set them (3.146.1): from the target's blockers
     * ("Variable management_sources (management_sources) has no value for this firewall"), with the type and label the
     * template declares. @return list<array{name:string, type:string, label:string}>
     */
    function policy_missing_variables(array $blockers, int $revisionId): array {
        $names = [];
        foreach ($blockers as $b) {
            if (preg_match('/^Variable ([a-z][a-z0-9_]{0,63}) \(.*\) has no value/', (string)$b, $m)) { $names[$m[1]] = true; }
        }
        if (!$names) {
            return [];
        }
        $rev = policy_revision_get($revisionId);
        $declared = [];
        foreach ((array)(($rev['content_decoded'] ?? [])['variables'] ?? []) as $v) { $declared[(string)$v['name']] = $v; }
        $out = [];
        foreach (array_keys($names) as $n) {
            if (!isset($declared[$n])) { continue; }
            $out[] = ['name' => $n, 'type' => (string)($declared[$n]['type'] ?? 'string'), 'label' => policy_variable_help($n, (string)($declared[$n]['label'] ?? $n))];
        }
        return $out;
    }

    /** Plain-language help for the values security profiles ask for. */
    function policy_variable_help(string $name, string $fallback): string {
        return [
            'management_sources' => 'Who may manage this firewall (web GUI and SSH) from the internet: addresses or networks, separated by commas. OPNManager itself always keeps access.',
            'authorized_smtp_servers' => 'Mail servers that computers on the LAN may send to on port 25: addresses or networks, separated by commas.',
            'wan_interface' => 'The internet-facing interface (for example wan).',
            'lan_interface' => 'The LAN interface (for example lan).',
        ][$name] ?? $fallback;
    }

    /**
     * Save a missing value for the target's firewall (or its customer) and re-plan the target (3.146.1).
     * $onlyManager: for an address list, "nobody but OPNManager": the manager's own addresses (policy_manager_source_ips),
     * which the management guard already allows, so nothing else is opened. Callers check template.manage and scope.
     * @return array{ok:bool, error:string, msg?:string}
     */
    function policy_set_missing_variable(array $t, string $name, string $value, string $scope, bool $onlyManager): array {
        $dep = policy_deployment_get((int)$t['deployment_id']);
        $missing = array_column(policy_missing_variables(json_decode((string)($t['blockers'] ?? ''), true) ?: [], (int)($dep['revision_id'] ?? 0)), null, 'name');
        if (!isset($missing[$name])) {
            return ['ok' => false, 'error' => 'That value is not missing from this plan'];
        }
        $type = $missing[$name]['type'];
        if ($onlyManager) {
            if (!str_starts_with($type, 'list:')) {
                return ['ok' => false, 'error' => '"Only OPNManager" applies to address lists'];
            }
            $value = (string)platform_setting('policy_manager_source_ips', '');
        }
        $fw = platform_firewall((int)$t['firewall_id']) ?? [];
        [$st, $sid] = $scope === 'customer' && !empty($fw['customer_id']) ? ['customer', (int)$fw['customer_id']] : ['firewall', (int)$t['firewall_id']];
        $r = policy_variable_set($st, $sid, (int)$dep['template_id'], $name, $type, $value);
        if (!$r['ok']) {
            return ['ok' => false, 'error' => $r['error']];
        }
        $rp = policy_replan_target((int)$t['id']);
        return ['ok' => true, 'error' => '', 'msg' => sprintf('Saved %s for this %s; the plan was rebuilt (%s).', $name, $st, $rp['status'] ?? 'replanned')];
    }

    /** The inline form for each missing value on the plan page (3.146.1). Everything is escaped. */
    function policy_missing_variables_form_html(array $t, array $blockers, int $revisionId): string {
        $vars = policy_missing_variables($blockers, $revisionId);
        if (!$vars) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $fw = platform_firewall((int)$t['firewall_id']) ?? [];
        $o = '<div class="alert alert-warning small" role="status"><strong>This plan needs a value nobody has set yet.</strong>';
        foreach ($vars as $v) {
            $id = 'mv-' . (int)$t['id'] . '-' . $h($v['name']);
            $o .= '<form method="post" class="mt-2"><input type="hidden" name="csrf" value="' . $h(function_exists('csrf_token') ? csrf_token() : '') . '">'
                . '<input type="hidden" name="action" value="set_variable"><input type="hidden" name="target_id" value="' . (int)$t['id'] . '">'
                . '<input type="hidden" name="name" value="' . $h($v['name']) . '">'
                . '<label class="form-label mb-1" for="' . $id . '"><code>' . $h($v['name']) . '</code>: ' . $h($v['label']) . '</label>'
                . '<div class="d-flex flex-wrap gap-2 align-items-center"><input class="form-control form-control-sm w-auto" id="' . $id . '" name="value" size="40"'
                . ' placeholder="' . (str_starts_with($v['type'], 'list:') ? '203.0.113.10, 198.51.100.0/24' : '') . '">'
                . (!empty($fw['customer_id']) ? '<select class="form-select form-select-sm w-auto" name="scope" aria-label="Save for"><option value="firewall">for this firewall</option><option value="customer">for its customer</option></select>' : '')
                . '<button class="btn btn-sm btn-primary">Save and rebuild the plan</button>'
                . ($v['name'] === 'management_sources' ? '<button class="btn btn-sm btn-outline-secondary" name="only_manager" value="1" title="Allow no one else from the internet; OPNManager keeps its access">Only OPNManager</button>' : '')
                . '</div></form>';
        }
        return $o . '</div>';
    }
}
