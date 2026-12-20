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
}
