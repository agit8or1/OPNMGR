<?php
/**
 * Security profiles on a firewall that already had another profile, or that lacks a protection (3.148.3).
 *
 * A firewall keeps one security profile (inc/security/profiles.php security_profile_assign). Switching profiles left
 * the old profile's aliases and rules behind under its marker, and the new profile then refused its own aliases
 * ("already exists and is not managed by this template"): found on the pfSense lab VM going from Standard to Medium.
 * And on a platform without a protection (DNS filtering is OPNsense Unbound only) the whole profile was refused.
 *
 * Covered by tests/security_profiles_test.php.
 */

if (!function_exists('policy_is_profile_template')) {
    /** Whether a template is a security profile's (security_profiles.template_id). */
    function policy_is_profile_template(int $templateId): bool {
        try {
            $q = db()->prepare('SELECT 1 FROM security_profiles WHERE template_id = ?');
            $q->execute([$templateId]);
            return (bool)$q->fetchColumn();
        } catch (Throwable $e) {
            return false;   // no security_profiles table yet
        }
    }
}

if (!function_exists('policy_profile_superseded_templates')) {
    /**
     * The other security profiles' templates, when $templateId is a security profile's. A firewall keeps one
     * profile (security_profile_assign), so whatever another profile left on it is this profile's to take over.
     *
     * @return int[]
     */
    function policy_profile_superseded_templates(int $templateId): array {
        if (!policy_is_profile_template($templateId)) {
            return [];
        }
        $q = db()->prepare('SELECT template_id FROM security_profiles WHERE template_id <> ? ORDER BY template_id');
        $q->execute([$templateId]);
        return array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
    }
}

if (!function_exists('policy_plan_not_supported')) {
    /**
     * A component the platform cannot do. A security profile is pushed as far as the platform allows: the component is
     * listed as skipped with the reason (compliance then says "exception"). Any other template is refused, as before.
     */
    function policy_plan_not_supported(array $o, string $reason, array $ctx, array &$plan): void {
        if (!empty($ctx['profile'])) {
            $plan['skipped'][$o['origin']] = ['key' => $o['origin'], 'reason' => 'Not available on this firewall: ' . $reason,
                                              'owner' => 'platform', 'expires_at' => null, 'platform' => true];
            return;
        }
        $plan['unsupported'][] = ['key' => $o['key'], 'reason' => $reason];
    }
}

if (!function_exists('policy_plan_take_over')) {
    /**
     * 3.148.3: a security profile takes over what another security profile left on the firewall. A firewall keeps one
     * profile, but switching (Standard to Medium, say) left the old profile's aliases and rules behind under its
     * marker, and the new profile then refused its own aliases ("already exists and is not managed by this
     * template"), so the switch could not be pushed. Each such object is re-marked as this template's with the same
     * object key: the normal planning below then updates the ones this profile has and deletes the rest, and the plan
     * shows both. An object whose key this template already has on the firewall is a duplicate and is deleted.
     *
     * @param array $ctx policy_context(): 'supersedes' lists the other security profiles' template ids
     */
    function policy_plan_take_over(DOMElement $root, array $dialect, string $family, int $tpl, array $ctx, array &$plan): void {
        $supersedes = array_map('intval', (array)($ctx['supersedes'] ?? []));
        if (!$supersedes) {
            return;
        }
        $kinds = ['alias', 'rule'];
        if ($family === 'opnsense') { array_push($kinds, 'dnsbl', 'cron'); }
        $from = [];
        foreach ($kinds as $kind) {
            $info = policy_marked_nodes($root, $kind, $dialect);
            $own = [];
            foreach ($info['nodes'] as $n) {
                $m = policy_parse_marker(policy_dom_text($n, $info['descr']));
                if ($m && $m[0] === $tpl) { $own[$m[1]] = true; }
            }
            foreach ($info['nodes'] as $n) {
                $text = (string)policy_dom_text($n, $info['descr']);
                $m = policy_parse_marker($text);
                if (!$m || $m[0] === $tpl || !in_array($m[0], $supersedes, true)) {
                    continue;
                }
                $from[$m[0]] = ($from[$m[0]] ?? 0) + 1;
                if (isset($own[$m[1]])) {
                    $identity = (string)(policy_dom_text($n, 'name') ?? $m[1]);
                    policy_dom_remove($n);
                    $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => $m[1], 'identity' => $identity,
                                          'fields' => [], 'object' => ['replaced_template' => $m[0]]];
                    continue;
                }
                $own[$m[1]] = true;
                // 3.148.4: pfSense keeps free text HTML-escaped ("manager&apos;s" inside CDATA). Re-marked as read, the
                // escape was escaped again on save ("&amp;apos;"), and the read-back after the first real push saw a
                // changed description and rolled the push back (lab VM, deployment 26). Decode it once, as
                // policy_apply_fields() does when it compares.
                $plain = $family === 'pfsense' ? html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8') : $text;
                $diff = policy_apply_fields($n, [$info['descr'] => policy_with_marker($plain, $tpl, $m[1], $m[2])]);
                $plan['changes'][] = ['op' => 'adopt', 'kind' => $kind, 'key' => $m[1], 'identity' => (string)(policy_dom_text($n, 'name') ?? $m[1]),
                                      'fields' => $diff, 'object' => ['replaced_template' => $m[0]]];
            }
        }
        foreach ($from as $old => $count) {
            $plan['warnings'][] = "Replaces security profile template {$old} on this firewall: its {$count} object(s) are taken over "
                . '(updated where this profile has the same protection, removed otherwise).';
        }
    }
}
