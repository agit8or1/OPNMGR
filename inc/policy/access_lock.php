<?php
/**
 * Temporary access (inc/rule_access.php, docs/RULE_LIFECYCLE.md) and the generic policy pages.
 */

if (!function_exists('policy_deployment_access_locked')) {
    /**
     * Rule lifecycle (inc/rule_access.php): the activation of temporary access is approved, started and never scheduled
     * from the generic pages: only rla_approve() and the access scheduler may, so it can neither start early nor be
     * approved apart from its reversion. A removal (mode 'remove') of an access template is not locked: removing access
     * early only narrows it, and an unresolved grant's removal is reviewed on the deployment page.
     */
    function policy_deployment_access_locked(int $deploymentId): bool {
        $q = db()->prepare("SELECT t.managed_by, d.mode FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ?");
        $q->execute([$deploymentId]);
        $r = $q->fetch(PDO::FETCH_ASSOC);
        return $r && $r['managed_by'] === 'rule_access' && ($r['mode'] ?? 'apply') !== 'remove';
    }
}

if (!function_exists('policy_access_lock_refusal')) {
    /** The refusal the generic deployment functions return for a locked access activation, or null. */
    function policy_access_lock_refusal(int $deploymentId, string $what): ?array {
        if (!policy_deployment_access_locked($deploymentId)) {
            return null;
        }
        $why = ['approve' => 'approve it with its reversion in Rule lifecycle', 'start' => 'it starts by itself at the approved time',
                'schedule' => 'its time is part of the approved request'][$what] ?? 'it is managed by Rule lifecycle';
        return ['ok' => false, 'error' => 'This is the activation of temporary access; ' . $why] + ($what === 'approve' ? ['approved' => 0] : []);
    }
}
