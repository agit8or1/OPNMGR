<?php
/**
 * Optional two-person approval for policy deployments (3.104.0, roadmap seccenter.two_person).
 *
 * Settings > Change approval chooses when it applies:
 *   off           (default) anyone with template.approve may approve, including the person who planned it
 *   high_impact   deployments that can cut access or connectivity broadly need a second person (see
 *                 policy_deployment_impact())
 *   all           every deployment needs a second person
 * When it applies, nobody who planned the deployment or re-planned one of its targets can approve it. Planning and
 * approval are both audited, so the record names both people. Emergency blocking does not use this pipeline (it is
 * queued directly so it stays fast) and is not affected. Automated re-plans by the system do not count as a person.
 */

if (!function_exists('policy_two_person_mode')) {
    function policy_two_person_modes(): array
    {
        return ['off' => 'Off: the planner may approve their own changes', 'high_impact' => 'High-impact changes need a second person',
                'all' => 'Every change needs a second person'];
    }

    function policy_two_person_mode(): string
    {
        try {
            $q = db()->prepare("SELECT `value` FROM settings WHERE `name` = 'policy_two_person'");
            $q->execute();
            $v = (string)$q->fetchColumn();
        } catch (Throwable $e) {
            return 'off';
        }
        return isset(policy_two_person_modes()[$v]) ? $v : 'off';
    }

    /** @return array{ok:bool, error:string} */
    function policy_two_person_set(string $mode): array
    {
        if (!isset(policy_two_person_modes()[$mode])) { return ['ok' => false, 'error' => 'Unknown mode']; }
        $old = policy_two_person_mode();
        db()->prepare("INSERT INTO settings (name, value) VALUES ('policy_two_person', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$mode]);
        audit_log('settings.two_person_approval', ['message' => "Two-person approval: {$old} -> {$mode}", 'metadata' => ['from' => $old, 'to' => $mode]]);
        return ['ok' => true, 'error' => ''];
    }

    /** Active users who may approve deployments (template.approve), for the settings page's warning. */
    function policy_two_person_approvers(): int
    {
        $roles = opnmgr_permission_matrix()['template.approve'] ?? ['admin'];
        $in = implode(',', array_fill(0, count($roles), '?'));
        try {
            $q = db()->prepare("SELECT COUNT(*) FROM users WHERE is_active = 1 AND role IN ({$in})");
            $q->execute($roles);
            return (int)$q->fetchColumn();
        } catch (Throwable $e) {
            return 0;
        }
    }

    /**
     * Why a deployment is high impact, or '' when it is not. High impact: it reaches three or more firewalls, or it
     * contains a component that can cut access or connectivity broadly (management restrictions, IP reputation or
     * geographic blocking, DNS filtering, site-to-site tunnels, edits of hand-made tunnels, rule editor changes, firewall certificates through ACME, the emergency table, block or reject rules).
     */
    function policy_deployment_impact(array $content, int $targets): string
    {
        $why = [];
        if ($targets >= 3) { $why[] = "{$targets} firewalls"; }
        $labels = ['management_access' => 'management access restrictions', 'ip_reputation' => 'IP reputation blocking',
                   'geo_restriction' => 'geographic restrictions', 'wireguard_site_to_site' => 'a site-to-site tunnel',
                   'ipsec_site_to_site' => 'a site-to-site tunnel', 'openvpn_site_to_site' => 'a site-to-site tunnel',
                   'emergency_table' => 'the emergency block table',
                   'dns_blocklist' => 'DNS filtering', 'wireguard_peer_edit' => 'a change to a hand-made VPN tunnel', 'wireguard_peer_add' => 'a change to a hand-made VPN tunnel', 'ipsec_eap_user_add' => 'a change to a hand-made VPN tunnel', 'openvpn_user_add' => 'a change to a hand-made VPN tunnel',
                   'ipsec_tunnel_edit' => 'a change to a hand-made VPN tunnel', 'openvpn_instance_edit' => 'a change to a hand-made VPN tunnel',
                   'filter_rule_edit' => 'a change to firewall rules',
                   'acme_certificate' => 'firewall certificate issuance (ACME)'];
        foreach ((array)($content['components'] ?? []) as $c) {
            $type = (string)($c['type'] ?? '');
            if (isset($labels[$type])) { $why[$labels[$type]] = $labels[$type]; }
            if ($type === 'filter_rule' && in_array(strtolower((string)($c['action'] ?? 'pass')), ['block', 'reject'], true)) { $why['block rules'] = 'block rules'; }
        }
        return implode(', ', array_values($why));
    }

    /** Everyone who planned or re-planned the deployment. */
    function policy_deployment_planners(array $dep): array
    {
        $p = array_filter(array_map('trim', explode(',', (string)($dep['planned_by'] ?? ''))));
        if (!empty($dep['created_by'])) { $p[] = (string)$dep['created_by']; }
        return array_values(array_unique(array_filter($p, fn($u) => $u !== '' && $u !== 'system')));
    }

    function policy_deployment_add_planner(int $deploymentId, string $actor): void
    {
        if ($actor === '' || $actor === 'system') { return; }
        $q = db()->prepare('SELECT planned_by FROM policy_deployments WHERE id = ?');
        $q->execute([$deploymentId]);
        $list = array_filter(array_map('trim', explode(',', (string)$q->fetchColumn())));
        if (in_array($actor, $list, true)) { return; }
        $list[] = $actor;
        db()->prepare('UPDATE policy_deployments SET planned_by = ? WHERE id = ?')->execute([mb_substr(implode(',', $list), 0, 512), $deploymentId]);
    }

    /**
     * Whether $actor may approve: {required, reason, allowed, message, planners}.
     * @param array $dep policy_deployment_get() row (with targets)
     */
    function policy_two_person_check(array $dep, array $content, string $actor): array
    {
        $mode = policy_two_person_mode();
        $targets = count($dep['targets'] ?? []);
        $impact = policy_deployment_impact($content, $targets);
        $required = $mode === 'all' || ($mode === 'high_impact' && $impact !== '');
        $planners = policy_deployment_planners($dep);
        $allowed = !$required || !in_array($actor, $planners, true);
        return ['required' => $required, 'mode' => $mode, 'reason' => $mode === 'all' ? 'every change needs a second person' : $impact, 'allowed' => $allowed,
                'planners' => $planners,
                'message' => $allowed ? '' : 'Two-person approval: ' . implode(', ', $planners) . ' planned this deployment, so someone else with approval rights must approve it'
                                             . ($impact !== '' ? " (high impact: {$impact})" : '') . '.'];
    }
}
