<?php
/**
 * Static firewall rule analysis (roadmap rules.analysis): duplicates, wholly and partly shadowed rules, conflicting
 * outcomes, redundancy, excessively broad permits, unused aliases and port aliases, redundant NAT, rules without a
 * description, long-disabled rules, safe consolidation candidates, and the alias dependency graph.
 *
 * Input is a normalised snapshot (opnmgr-snapshot/1, inc/providers/snapshot.php) of one stored configuration backup of
 * an OPNsense or pfSense firewall. Nothing here reads live state or contacts a firewall; every finding is as current as
 * the backup and says so.
 *
 * How pf decides (what the proofs rely on):
 *   - Rules are evaluated in order. A matching rule with "quick" ends evaluation; otherwise the LAST matching rule wins.
 *     Interface and group rules are always quick; floating rules are quick only when marked.
 *   - pfSense: one <filter> list; floating rules are evaluated first, then interface-group rules, then interface rules,
 *     each in document order.
 *   - OPNsense: the MVC section (ordered by sequence) and the legacy <filter> section are separate lists. Within each the
 *     same floating, group, interface order is used. The order BETWEEN the two sections belongs to the ruleset compiler
 *     and is not in the file, so any relation that depends on it is reported as uncertain, never guessed.
 *   - Disabled rules are not loaded. Rules the firewall adds itself (anti-lockout, default deny, bogons, DHCP, ICMPv6,
 *     automatic outbound NAT) are not in the configuration and are not modelled; a rule proven to decide nothing stays
 *     proven (an implicit rule can only take more traffic away from it), and nothing here claims what a rule decides.
 *
 * A rule B "decides nothing" (is wholly shadowed) when every packet B matches is decided elsewhere: by an earlier quick
 * rule that matches all of it, or (for a non-quick B) by any later rule that matches all of it. "B within A" is proven
 * dimension by dimension: interfaces (groups expanded, negation), direction, address family, protocol, source and
 * destination addresses (aliases expanded recursively with cycle detection, negation, interface networks), ports. The
 * covering rule is under-approximated and the covered rule over-approximated: options the model does not evaluate
 * (schedules, "tagged", ICMP types, TCP flags, OS, state limits) on the COVERING rule make the result uncertain, because
 * they could make it match less; on the covered rule they only make it match less, so the proof stands.
 *
 * Findings carry: proof (which rule covers which, field by field), the rules and objects involved, confidence (proven,
 * likely, uncertain), counterexamples considered, scope and uncertainty. A proposal (inc/rule_optimization.php) is only
 * ever derived from a structural finding (a rule that decides nothing, or a duplicate), never from age or counters.
 */

require_once __DIR__ . '/rule_analysis_sets.php';
require_once __DIR__ . '/rule_analysis_model.php';
require_once __DIR__ . '/rule_analysis_graph.php';
require_once __DIR__ . '/providers/snapshot.php';

if (!defined('RULE_ANALYSIS_VERSION')) {
    define('RULE_ANALYSIS_VERSION', 'rule-analysis/1');
    define('RULE_ANALYSIS_MAX_RULES', 2000);
    define('RULE_ANALYSIS_MAX_FINDINGS', 1500);
    define('RULE_ANALYSIS_LONG_DISABLED_DAYS', 90);
}


if (!function_exists('rule_analysis_run')) {
    /**
     * Analyse a snapshot.
     *
     * @param array<string, mixed> $snap opnmgr-snapshot/1
     * @param array{raw_xml?:string, now?:int, disabled_since?:array<string,string>, long_disabled_days?:int, usage?:array<string,array>} $opts
     *        raw_xml: the configuration the snapshot came from, to find alias references outside rules;
     *        disabled_since: rule native id => earliest backup time from which the rule was disabled without a break;
     *        usage: rule native id => a usage summary (inc/rule_usage.php), shown with findings, never used to decide them.
     * @return array<string, mixed>
     */
    function rule_analysis_run(array $snap, array $opts = []): array
    {
        $family = (string)($snap['device']['family'] ?? '');
        $out = ['version' => RULE_ANALYSIS_VERSION, 'ok' => false, 'error' => '', 'family' => $family, 'findings' => [], 'graph' => [],
                'stats' => [], 'limits' => [], 'source' => $snap['provenance'] ?? []];
        if (empty($snap['ok']) || !in_array($family, ['opnsense', 'pfsense'], true)) {
            $out['error'] = 'Rule analysis is available for OPNsense and pfSense configurations only';
            return $out;
        }
        $ctx = ra_context($snap);
        $total = count((array)$snap['rules']['items']);
        $rules = ra_prepare_rules($snap, $ctx, $family);
        if ($total > RULE_ANALYSIS_MAX_RULES) {
            $out['limits'][] = 'Only the first ' . RULE_ANALYSIS_MAX_RULES . " of {$total} rules were compared with each other.";
        }
        // State shared by the stages: dead = rules removable without changing a verdict; coverers = rules a proof relies on
        // (never proposed themselves in the same analysis).
        $S = ['family' => $family, 'ctx' => $ctx, 'rules' => $rules, 'enabled' => array_values(array_filter($rules, fn($r) => !empty($r['enabled']))),
              'dead' => [], 'coverers' => [], 'findings' => [], 'opts' => $opts, 'now' => (int)($opts['now'] ?? time())];
        ra_stage_shadow($S);
        ra_stage_later($S);
        ra_stage_hygiene($S);
        ra_stage_disabled($S);
        foreach (ra_consolidation($S['enabled'], $S['dead'], $family) as $c) {
            $r = $c['_rule'];
            unset($c['_rule']);
            ra_add($S, $c + ['objects' => [], 'scope' => ra_scope_text($r, $family), 'proposal' => null]);
        }
        $graph = rule_analysis_graph($snap, $S['ctx'], (string)($opts['raw_xml'] ?? ''));
        ra_stage_graph($S, $graph);
        foreach (ra_nat_findings($snap, $S['ctx'], $rules) as $f) {
            ra_add($S, $f);
        }
        ra_attach_usage($S, (array)($opts['usage'] ?? []));
        $list = ra_sorted_findings($S['findings']);
        $out['limits'] = array_merge($out['limits'], ra_limits($S, count($list)));
        $byType = [];
        foreach ($list as $f) {
            $byType[$f['type']] = ($byType[$f['type']] ?? 0) + 1;
        }
        $out['ok'] = true;
        $out['findings'] = $list;
        $out['graph'] = $graph;
        $out['stats'] = ['rules' => $total, 'enabled' => count($S['enabled']), 'disabled' => $total - count($S['enabled']), 'aliases' => count($ctx['aliases']),
                         'findings' => count($list), 'by_type' => $byType, 'decide_nothing' => count($S['dead'])];
        return $out;
    }

    /**
     * Rules in evaluation order (section, then floating/group/interface, then position; OPNsense sections are never ordered
     * against each other), with their match specification. From here on 'position' is the evaluation position within the
     * rule's list; the snapshot's list position is kept as 'list_position', and 'label' numbers the rule within its group
     * as the rule viewer and the firewall's own pages do.
     */
    function ra_prepare_rules(array $snap, array &$ctx, string $family): array
    {
        $rules = [];
        foreach (array_slice((array)$snap['rules']['items'], 0, RULE_ANALYSIS_MAX_RULES) as $r) {
            $r['cat'] = ra_rule_category($r, $ctx);
            $rules[] = $r;
        }
        usort($rules, fn($a, $b) => [$a['section'], $a['cat'], $a['position']] <=> [$b['section'], $b['cat'], $b['position']]);
        $counter = [];
        $gcount = [];
        foreach ($rules as $i => $r) {
            $rules[$i]['spec'] = ra_rule_spec($r, $ctx);
            $rules[$i]['idx'] = $i;
            $rules[$i]['list_position'] = (int)$r['position'];
            $rules[$i]['position'] = $counter[$r['section']] = ($counter[$r['section']] ?? 0) + 1;
            $group = $r['cat'] === 0 ? 'floating' : implode(',', (array)$r['interfaces']);
            $gk = $r['section'] . '|' . $r['cat'] . '|' . $group;
            $gcount[$gk] = ($gcount[$gk] ?? 0) + 1;
            $rules[$i]['group_position'] = $gcount[$gk];
            $rules[$i]['label'] = ra_label($r, $family, $group, $gcount[$gk]);
        }
        return $rules;
    }

    function ra_label(array $r, string $family, string $group, int $pos): string
    {
        $desc = trim((string)($r['description'] ?? ''));
        $sec = $family === 'opnsense' ? ($r['section'] === 'mvc' ? ' (current)' : ' (legacy)') : '';
        $d = $desc === '' ? '' : " '" . (mb_strlen($desc) > 60 ? mb_substr($desc, 0, 57) . '...' : $desc) . "'";
        return "#{$pos} in {$group}{$sec}{$d}";
    }

    function ra_add(array &$S, array $f): void
    {
        if (count($S['findings']) < RULE_ANALYSIS_MAX_FINDINGS) {
            $S['findings'][$f['id']] = $f;
        }
    }

    function ra_scope_text(array $r, string $family): string
    {
        $sec = $family === 'opnsense' ? ($r['section'] === 'mvc' ? 'current (MVC) rules' : 'legacy <filter> rules') : 'filter rules';
        $cat = ['floating', 'interface group', 'interface'][$r['cat']];
        return "{$sec}, {$cat} " . ($r['interfaces'] ? implode(', ', (array)$r['interfaces']) : 'any interface') . ', direction ' . $r['direction'];
    }

    /** A disable proposal for a rule, or null when the rule has no reference the rule editor can address. */
    function ra_disable(array $b, string $outcome, string $reason): ?array
    {
        $ref = ra_rule_ref($b);
        return $ref['ref'] !== '' ? ['kind' => 'disable', 'rule' => $ref, 'outcome' => $outcome, 'reason' => $reason] : null;
    }

    /** The common part of a finding about rule $b. */
    function ra_rule_finding(array $S, array $b, string $type, array $parts): array
    {
        return ['id' => ra_finding_id($parts['id_type'] ?? $type, $parts['id_parts']), 'type' => $type, 'rules' => [ra_rule_ref($b)],
                'objects' => ra_rule_objects($b, $S['ctx']), 'scope' => ra_scope_text($b, $S['family']), 'covering' => [],
                'uncertainty' => [], 'counterexamples' => [], 'proposal' => null];
    }

    // --- 1. duplicates, wholly shadowed, conflicts -----------------------------------------------------------------

    /** Candidate pairs: rules that share an interface, plus rules on every interface (floating without one, "not"). */
    function ra_stage_shadow(array &$S): void
    {
        $bucket = [];
        $everywhere = [];
        foreach ($S['enabled'] as $i => $r) {
            if ($r['spec']['iface']['all']) {
                $everywhere[] = $i;
                continue;
            }
            foreach (array_keys($r['spec']['iface']['set']) as $k) {
                $bucket[$k][] = $i;
            }
        }
        $n = count($S['enabled']);
        for ($j = 0; $j < $n; $j++) {
            $b = $S['enabled'][$j];
            if (!$b['spec']['af']) {
                ra_finding_nothing($S, $b);
                continue;
            }
            $cands = $everywhere;
            if ($b['spec']['iface']['all']) {
                $cands = range(0, $n - 1);
            } else {
                foreach (array_keys($b['spec']['iface']['set']) as $k) {
                    $cands = array_merge($cands, $bucket[$k] ?? []);
                }
            }
            $cands = array_values(array_unique($cands));
            sort($cands);
            ra_shadow_one($S, $j, $cands);
        }
    }

    /**
     * Sort the candidates of rule $j into: the first proven coverer, those that might cover it, and earlier quick rules that
     * decide part of its traffic differently; then record the strongest finding.
     */
    function ra_shadow_one(array &$S, int $j, array $cands): void
    {
        $b = $S['enabled'][$j];
        $proven = null;
        $uncertain = [];
        $partial = [];
        foreach ($cands as $i) {
            $a = $S['enabled'][$i];
            if ($i === $j || isset($S['dead'][$a['native_id']]) || !ra_may_take($a, $b, $S['family'])) {
                continue;
            }
            $order = ra_order($a, $b, $S['family']);
            $w = ra_within($b['spec'], $a['spec']);
            if ($w['result'] === 'yes' && $order !== 'unknown') {
                $proven = $proven ?? [$a, $w, $order];
            } elseif ($w['result'] === 'yes' || ($w['result'] === 'unknown' && $order !== 'unknown' && !in_array('no', $w['dims'], true))) {
                $uncertain[] = [$a, $w, $order];
            } elseif ($order === 'before' && count($partial) < 3 && $a['action'] !== $b['action'] && ra_overlap($a['spec'], $b['spec']) === 'yes') {
                $partial[] = $a;
            }
        }
        if ($proven !== null) {
            ra_finding_proven($S, $b, ...$proven);
            return;
        }
        $comb = ra_combined_cover($b, $S['enabled'], $S['family'], $S['dead']);
        if ($comb !== null) {
            ra_finding_combined($S, $b, $comb);
            return;
        }
        if (ra_finding_cross_duplicate($S, $b, $uncertain)) {
            return;
        }
        if ($uncertain) {
            ra_finding_possible($S, $b, ...$uncertain[0]);
        }
        foreach ($partial as $a) {
            ra_finding_partial($S, $b, $a);
        }
    }

    /**
     * Whether rule A can take any of rule B's packets: an earlier quick rule, or (B not quick) any later rule; across
     * OPNsense sections either order, as long as one of the two could end evaluation before the other.
     */
    function ra_may_take(array $a, array $b, string $family): bool
    {
        if (ra_iface_overlap($a['spec']['iface'], $b['spec']['iface']) === 'no') {
            return false;
        }
        $order = ra_order($a, $b, $family);
        if ($order === 'unknown') {
            return $a['quick'] || !$b['quick'];
        }
        return $order === 'before' ? (bool)$a['quick'] : !$b['quick'];
    }

    function ra_finding_nothing(array &$S, array $b): void
    {
        $S['dead'][$b['native_id']] = true;
        ra_add($S, ['severity' => 'low', 'confidence' => 'proven', 'decides_nothing' => true, 'title' => 'Rule that matches nothing',
            'summary' => "Rule {$b['label']} is for {$b['ip_version']} but its source or destination has no address of that family, so it matches no packet.",
            'proof' => [['field' => 'address family', 'covered' => (string)$b['ip_version'],
                         'covering' => ra_ep_text($b['source']) . ' to ' . ra_ep_text($b['destination']), 'relation' => 'no common family']],
            'counterexamples' => ['An address of the rule\'s family in both source and destination: none.'],
            'proposal' => ra_disable($b, 'unchanged', 'The rule matches no packet (proven), so disabling it changes no verdict.')]
            + ra_rule_finding($S, $b, 'matches_nothing', ['id_parts' => [$b['section'], $b['native_id']]]));
    }

    /** Side effects of removing a dead rule that the model does not evaluate: each makes the outcome uncertain. */
    function ra_dead_caveats(array $b, string $order): array
    {
        $caveats = [];
        if (!empty($b['tag'])) {
            $caveats[] = 'This rule sets a tag; whether pf applies tags of a rule that is not the deciding one is not modelled.';
        }
        if (!empty($b['associated_rule_id'])) {
            $caveats[] = 'This rule belongs to a NAT rule (associated-rule-id); change the NAT rule instead.';
        }
        if (!$b['quick'] && $b['log'] && $order === 'after') {
            $caveats[] = 'This rule logs; whether pf logs a matching rule that is later overridden is not modelled.';
        }
        return $caveats;
    }

    function ra_finding_proven(array &$S, array $b, array $a, array $w, string $order): void
    {
        $dup = ra_within($a['spec'], $b['spec'])['result'] === 'yes';
        $type = $a['action'] === $b['action'] ? ($dup ? 'duplicate' : 'redundant') : 'shadowed_conflict';
        $why = $order === 'before'
            ? "rule {$a['label']} comes first, is quick, and matches every packet this rule matches"
            : "this rule is not quick and the later rule {$a['label']} matches every packet it matches, so the later rule's verdict wins";
        $caveats = ra_dead_caveats($b, $order);
        $S['dead'][$b['native_id']] = true;
        $S['coverers'][$a['native_id']] = true;
        $titles = ['duplicate' => 'Duplicate rule', 'redundant' => 'Redundant rule (wholly shadowed, same action)',
                   'shadowed_conflict' => 'Wholly shadowed rule with the opposite outcome'];
        $extra = ['duplicate' => ' The two rules match exactly the same traffic.', 'redundant' => '',
                  'shadowed_conflict' => " Its {$b['action']} never takes effect; the covering rule {$a['action']}s that traffic."];
        $counter = [$order === 'before' ? 'A packet of this rule reaching it first: impossible, the covering rule is quick and earlier in the same list.'
                                        : 'This rule winning as the last match: impossible, a later rule matches all of its packets.',
                    'A packet this rule matches outside the covering rule: none, every field is within (see proof).'];
        if ($b['schedule']) {
            $counter[] = 'This rule has a schedule: it matches less while inactive, never more, so the proof holds at every time.';
        }
        if ($b['match_extras']) {
            $counter[] = 'This rule has options the model does not evaluate (' . implode(', ', $b['match_extras']) . '): they narrow it, so the proof holds.';
        }
        $counter[] = 'Rules the firewall adds itself (not in the configuration) can only take traffic away from this rule, never give it some.';
        $differ = ra_side_effects($a) == ra_side_effects($b) ? [] : ['The rules differ in options that do not change matching (log, gateway, state type, tag or schedule).'];
        ra_add($S, ['severity' => $type === 'shadowed_conflict' ? 'medium' : 'low', 'confidence' => 'proven', 'decides_nothing' => true,
            'title' => $titles[$type], 'summary' => "Rule {$b['label']} ({$b['action']}) never decides a packet: {$why}." . $extra[$type],
            'covering' => [ra_rule_ref($a)], 'proof' => ra_proof($b, $a, $w['dims']), 'counterexamples' => $counter,
            'uncertainty' => array_merge($caveats, $differ),
            'proposal' => ra_disable($b, $caveats ? 'uncertain' : 'unchanged',
                                     $caveats ? implode(' ', $caveats) : 'The rule decides no packet (proven), so disabling it changes no verdict.')]
            + ra_rule_finding($S, $b, $type, ['id_parts' => [$b['section'], $b['native_id'], $a['section'], $a['native_id']]]));
    }

    function ra_finding_combined(array &$S, array $b, array $comb): void
    {
        $S['dead'][$b['native_id']] = true;
        foreach ($comb['rules'] as $cr) {
            $S['coverers'][$cr['native_id']] = true;
        }
        $same = !array_filter($comb['rules'], fn($a) => $a['action'] !== $b['action']);
        $type = $same ? 'redundant' : 'shadowed_conflict';
        ra_add($S, ['severity' => $same ? 'low' : 'medium', 'confidence' => 'proven', 'decides_nothing' => true,
            'title' => 'Wholly shadowed by a combination of earlier rules',
            'summary' => "Rule {$b['label']} never decides a packet: the earlier quick rules " . implode(', ', array_map(fn($a) => $a['label'], $comb['rules']))
                . " together match every packet it matches (they differ from it only in {$comb['dim']}, and their {$comb['dim']} values cover its own).",
            'covering' => array_map('ra_rule_ref', $comb['rules']),
            'proof' => [['field' => $comb['dim'], 'covered' => $comb['covered_text'], 'covering' => $comb['covering_text'], 'relation' => 'within the union'],
                        ['field' => 'every other field', 'covered' => 'as configured', 'covering' => 'within (each rule)', 'relation' => 'within']],
            'counterexamples' => ['A value of ' . $comb['dim'] . ' outside every covering rule: none, the union contains the whole set.'],
            'proposal' => ra_disable($b, ra_dead_caveats($b, 'before') ? 'uncertain' : 'unchanged', 'The rule decides no packet (proven), so disabling it changes no verdict.')]
            + ra_rule_finding($S, $b, $type, ['id_type' => $type . '_combined',
                                              'id_parts' => array_merge([$b['section'], $b['native_id']], array_map(fn($a) => $a['native_id'], $comb['rules']))]));
    }

    /**
     * Identical rules in the two OPNsense sections: whichever is evaluated first, the other decides nothing, and because
     * they are identical (side effects too) either can go. Reported once, on the legacy rule.
     */
    function ra_finding_cross_duplicate(array &$S, array $b, array $uncertain): bool
    {
        foreach ($uncertain as [$a, $w, $order]) {
            if ($order !== 'unknown' || $w['result'] !== 'yes' || $b['section'] !== 'legacy' || $a['spec']['limits'] || $b['spec']['limits']
                || ra_side_effects($a) != ra_side_effects($b) || ra_within($a['spec'], $b['spec'])['result'] !== 'yes') {
                continue;
            }
            $S['dead'][$b['native_id']] = true;
            $S['coverers'][$a['native_id']] = true;
            ra_add($S, ['severity' => 'low', 'confidence' => 'proven', 'decides_nothing' => true, 'title' => 'Duplicate rule in the other rule section',
                'summary' => "Rule {$b['label']} is identical to rule {$a['label']} in what it matches and does. "
                    . 'Which of the two is evaluated first is not in the configuration, but because they are identical either one can go without changing any verdict.',
                'covering' => [ra_rule_ref($a)], 'proof' => ra_proof($b, $a, $w['dims']),
                'counterexamples' => ['Either evaluation order: the first of the two decides exactly what the second would have decided.'],
                'uncertainty' => ['The order between the current (MVC) and legacy sections is unknown; it does not matter for identical rules.'],
                'proposal' => ra_disable($b, empty($b['tag']) ? 'unchanged' : 'uncertain', 'An identical rule stays in place, so disabling this one changes no verdict.')]
                + ra_rule_finding($S, $b, 'duplicate', ['id_parts' => [$b['section'], $b['native_id'], $a['section'], $a['native_id']]]));
            return true;
        }
        return false;
    }

    function ra_finding_possible(array &$S, array $b, array $a, array $w, string $order): void
    {
        $reasons = [];
        if ($order === 'unknown') {
            $reasons[] = 'The covering rule is in the other OPNsense rule section; the order between the current (MVC) and legacy sections is not in the configuration.';
        }
        foreach ($w['dims'] as $f => $v) {
            if ($v === 'unknown') {
                $reasons[] = "The {$f} cannot be compared: it uses a value the configuration does not pin down (an URL table, GeoIP or dynamic alias, a host name, an address assigned by DHCP, or the firewall itself).";
            }
        }
        if ($a['spec']['limits']) {
            $reasons[] = 'The covering rule has options the model does not evaluate (' . implode(', ', $a['spec']['limits']) . '), which could make it match less; a schedule makes the relation time-dependent.';
        }
        ra_add($S, ['severity' => 'info', 'confidence' => 'uncertain', 'title' => 'Possibly shadowed (cannot be proven)',
            'summary' => "Rule {$b['label']} may never decide a packet because of rule {$a['label']}, but this cannot be proven from the configuration.",
            'covering' => [ra_rule_ref($a)], 'proof' => ra_proof($b, $a, $w['dims']),
            'counterexamples' => ['Not excluded: traffic this rule matches that the other rule does not, or the other rule evaluated after this one.'],
            'uncertainty' => array_values(array_unique($reasons))]
            + ra_rule_finding($S, $b, 'possibly_shadowed', ['id_parts' => [$b['section'], $b['native_id'], $a['section'], $a['native_id']]]));
    }

    function ra_finding_partial(array &$S, array $b, array $a): void
    {
        ra_add($S, ['severity' => 'info', 'confidence' => 'proven', 'title' => 'Partly shadowed with a different outcome',
            'summary' => "Part of the traffic rule {$b['label']} ({$b['action']}) matches is decided earlier by rule {$a['label']} ({$a['action']}). "
                . 'This is the normal shape of an exception placed before a general rule; check it is intended.',
            'covering' => [ra_rule_ref($a)], 'proof' => ra_proof($b, $a, ra_within($b['spec'], $a['spec'])['dims']),
            'counterexamples' => ['Overlap shown on every field; some of this rule\'s traffic is outside the earlier rule, so the rule is still used.']]
            + ra_rule_finding($S, $b, 'partly_shadowed', ['id_parts' => [$b['section'], $b['native_id'], $a['section'], $a['native_id']]]));
    }

    // --- 1b. redundant because a LATER rule does the same ----------------------------------------------------------

    /**
     * A quick rule B that a later quick rule A covers, with the same action and options, and no rule between them that
     * could decide part of B's traffic differently: without B, its packets reach A (or a rule between them that does
     * exactly what B does), so every verdict stays. Rules already found removable are not used as A.
     */
    function ra_stage_later(array &$S): void
    {
        foreach ($S['enabled'] as $b) {
            if (isset($S['dead'][$b['native_id']]) || isset($S['coverers'][$b['native_id']]) || !$b['quick'] || $b['spec']['limits'] || ra_editor_ref($b) === '') {
                continue;
            }
            $a = ra_later_cover($S, $b);
            if ($a === null) {
                continue;
            }
            $S['dead'][$b['native_id']] = true;
            ra_add($S, ['severity' => 'low', 'confidence' => 'proven', 'decides_nothing' => false, 'title' => 'Redundant rule (a later rule does the same)',
                'summary' => "Rule {$b['label']} is covered by the later rule {$a['label']}, which has the same action and options, and no rule between them "
                    . 'decides any of its traffic differently. Without it, the same packets get the same verdict from the later rule.',
                'covering' => [ra_rule_ref($a)], 'proof' => ra_proof($b, $a, ra_within($b['spec'], $a['spec'])['dims']),
                'counterexamples' => ['A rule between the two that would take part of this traffic with another action or other options: none (every rule between them checked).',
                                      'This rule\'s packets not matched by the later rule: none, every field is within (see proof).'],
                'uncertainty' => ['Per-rule counters and log lines for this traffic move to the later rule.'],
                'proposal' => ra_disable($b, empty($b['associated_rule_id']) ? 'unchanged' : 'uncertain',
                                         'The later rule gives every packet of this rule the same verdict with the same options (proven).')]
                + ra_rule_finding($S, $b, 'redundant', ['id_type' => 'redundant_later', 'id_parts' => [$b['section'], $b['native_id'], $a['section'], $a['native_id']]]));
        }
    }

    /** The first later quick rule that covers B with the same action and options, with nothing different in between. */
    function ra_later_cover(array $S, array $b): ?array
    {
        foreach ($S['enabled'] as $a) {
            if ($a === $b || isset($S['dead'][$a['native_id']]) || !$a['quick'] || ra_order($b, $a, $S['family']) !== 'before'
                || ra_side_effects($a) != ra_side_effects($b) || ra_within($b['spec'], $a['spec'])['result'] !== 'yes') {
                continue;
            }
            if (!ra_differs_between($S, $b, $a)) {
                return $a;
            }
        }
        return null;
    }

    /** Whether a quick rule between B and A could take part of B's traffic with another action or other options. */
    function ra_differs_between(array $S, array $b, array $a): bool
    {
        foreach ($S['enabled'] as $x) {
            if ($x === $a || $x === $b || !$x['quick'] || ra_order($b, $x, $S['family']) !== 'before' || ra_order($x, $a, $S['family']) !== 'before') {
                continue;
            }
            if (ra_overlap($x['spec'], $b['spec']) !== 'no' && ra_side_effects($x) != ra_side_effects($b)) {
                return true;
            }
        }
        return false;
    }

    // --- 2. broad permits, missing descriptions --------------------------------------------------------------------

    function ra_stage_hygiene(array &$S): void
    {
        foreach ($S['enabled'] as $r) {
            $s = $r['spec'];
            if ($r['action'] === 'pass' && $s['src']['any'] && $s['dst']['any'] && ($s['protos'] === null || $s['dport'] === null)) {
                ra_finding_broad($S, $r);
            }
            if (trim((string)($r['description'] ?? '')) === '') {
                ra_add($S, ['severity' => 'info', 'confidence' => 'proven', 'title' => 'Rule without a description',
                    'summary' => "Rule {$r['label']} has no description, so its purpose and owner cannot be read from the configuration.",
                    'proof' => [['field' => 'description', 'covered' => '(empty)', 'covering' => '', 'relation' => 'empty']], 'objects' => [],
                    'uncertainty' => ['An owner is not part of the configuration; rule ownership is not tracked yet.']]
                    + ra_rule_finding($S, $r, 'missing_description', ['id_parts' => [$r['section'], $r['native_id']]]));
            }
        }
    }

    function ra_finding_broad(array &$S, array $r): void
    {
        $s = $r['spec'];
        $onWan = $s['iface']['all'] || array_intersect_key($s['iface']['set'], $S['ctx']['wan']);
        $anyProto = $s['protos'] === null;
        $guessed = $onWan && !$S['ctx']['wan_certain'];
        ra_add($S, ['severity' => $onWan ? 'high' : ($anyProto ? 'medium' : 'low'), 'confidence' => $guessed ? 'likely' : 'proven',
            'title' => 'Excessively broad permit',
            'summary' => "Rule {$r['label']} passes " . ($anyProto ? 'every protocol' : 'every port of ' . implode('/', array_keys((array)$s['protos'])))
                . ' from any source to any destination' . ($onWan ? ' on an internet-facing interface' : '') . '.',
            'proof' => [['field' => 'source', 'covered' => ra_ep_text($r['source']), 'covering' => 'any', 'relation' => 'equal'],
                        ['field' => 'destination', 'covered' => ra_ep_text($r['destination']), 'covering' => 'any', 'relation' => 'equal'],
                        ['field' => 'protocol / port', 'covered' => ($r['protocol'] ?: 'any') . ' ' . ((string)($r['destination']['port'] ?? '') ?: 'any port'),
                         'covering' => 'any', 'relation' => 'equal']],
            'objects' => [],
            'counterexamples' => [$onWan ? 'An interface with an upstream gateway is internet-facing.' : 'A LAN "allow all" rule is a common, deliberate default; review rather than remove.'],
            'uncertainty' => $guessed ? ['No gateway is configured, so the interface named wan was taken as internet-facing.'] : []]
            + ra_rule_finding($S, $r, 'broad_permit', ['id_parts' => [$r['section'], $r['native_id']]]));
    }

    // --- 3. long-disabled rules ------------------------------------------------------------------------------------

    function ra_stage_disabled(array &$S): void
    {
        $days = max(1, (int)($S['opts']['long_disabled_days'] ?? RULE_ANALYSIS_LONG_DISABLED_DAYS));
        foreach ($S['rules'] as $r) {
            if (!empty($r['enabled'])) {
                continue;
            }
            [$ageDays, $evidence] = ra_disabled_age($S, $r);
            if ($ageDays !== null && $ageDays < $days) {
                continue;
            }
            $known = $ageDays !== null;
            ra_add($S, ['severity' => 'info', 'confidence' => $known ? 'proven' : 'uncertain',
                'title' => $known ? "Disabled for at least {$ageDays} days" : 'Disabled rule of unknown age',
                'summary' => "Rule {$r['label']} is disabled" . ($known ? " and has been for at least {$ageDays} days" : '; when it was disabled is not recorded')
                    . '. A disabled rule changes nothing; it is listed for review only, never proposed for deletion on age alone.',
                'proof' => array_map(fn($e) => ['field' => 'evidence', 'covered' => $e, 'covering' => '', 'relation' => ''], $evidence ?: ['No change stamp and no backup history']),
                'counterexamples' => ['A rule kept disabled on purpose (an emergency switch, a seasonal rule) is normal.'],
                'uncertainty' => $known ? [] : ['MVC rules carry no change stamp; backup history gives a lower bound when available.']]
                + ra_rule_finding($S, $r, 'long_disabled', ['id_parts' => [$r['section'], $r['native_id']]]));
        }
    }

    /** [days at least, evidence lines] from backup history (an unbroken run) and the rule's own change stamp. */
    function ra_disabled_age(array $S, array $r): array
    {
        $since = $S['opts']['disabled_since'][$r['native_id']] ?? null;
        $stamp = $r['updated_at'] ?? $r['created_at'] ?? null;
        $evidence = [];
        $age = null;
        if ($since !== null) {
            $age = (int)floor(($S['now'] - strtotime($since . ' UTC')) / 86400);
            $evidence[] = "Disabled in every stored backup checked since {$since} UTC (a lower bound).";
        }
        if ($stamp !== null) {
            $age = max($age ?? 0, (int)floor(($S['now'] - strtotime($stamp . ' UTC')) / 86400));
            $evidence[] = "Last changed {$stamp} UTC (the rule's own change stamp; the rule may have been disabled earlier or at that change).";
        }
        return [$age, $evidence];
    }

    // --- 5. dependency graph findings ------------------------------------------------------------------------------

    function ra_stage_graph(array &$S, array $graph): void
    {
        foreach ($graph['cycles'] as $c) {
            $members = array_slice($c, 0, -1);
            $affected = [];
            foreach ($members as $m) {
                foreach ($graph['aliases'][$m]['impact_rules'] ?? [] as $rr) {
                    $affected[$rr['section'] . ':' . $rr['native_id']] = $rr;
                }
            }
            ra_add($S, ['id' => ra_finding_id('alias_cycle', $members), 'type' => 'alias_cycle', 'severity' => 'medium', 'confidence' => 'proven',
                'title' => 'Alias reference cycle',
                'summary' => 'The aliases ' . implode(', ', $members) . ' contain each other (' . implode(' > ', $c) . '); the firewall cannot resolve them as intended, and '
                    . count($affected) . ' enabled rule(s) use them.',
                'rules' => [], 'covering' => [], 'proof' => [['field' => 'cycle', 'covered' => implode(' > ', $c), 'covering' => '', 'relation' => 'cycle']],
                'objects' => $members, 'counterexamples' => [], 'scope' => 'aliases',
                'uncertainty' => ['Rules that use these aliases are compared only where the cycle does not matter; elsewhere they are uncertain.'], 'proposal' => null]);
        }
        foreach ($graph['aliases'] as $name => $g) {
            if (!$g['unused'] || $g['managed']) {
                continue;
            }
            $isPort = strtolower((string)$g['type']) === 'port';
            ra_add($S, ['id' => ra_finding_id('unused_alias', [$name]), 'type' => $isPort ? 'unused_service' : 'unused_alias', 'severity' => 'info',
                'confidence' => 'likely', 'title' => $isPort ? 'Unused port alias (service)' : 'Unused alias',
                'summary' => "Alias {$name} is not referenced by any filter rule, NAT rule or other alias" . ($g['only_disabled'] ? ' except disabled rules' : '') . '.',
                'rules' => [], 'covering' => [],
                'proof' => [['field' => 'references', 'covered' => 'filter rules, NAT (port forward, outbound, 1:1), aliases, other configuration sections',
                             'covering' => $g['only_disabled'] ? 'disabled rules only' : 'none', 'relation' => 'searched']],
                'objects' => [$name], 'counterexamples' => ['Checked every other part of the stored configuration for the name.'], 'scope' => 'aliases',
                'uncertainty' => ['Consumers outside the configuration (API clients, scripts, packages that read aliases at run time) cannot be seen.'],
                'proposal' => null]);
        }
    }

    // --- 7. usage, shown with findings but never deciding them, and the result ---------------------------------------

    function ra_attach_usage(array &$S, array $usage): void
    {
        foreach ($S['findings'] as $id => $f) {
            foreach ($f['rules'] as $rr) {
                if (isset($usage[$rr['native_id']])) {
                    $S['findings'][$id]['usage'][$rr['native_id']] = $usage[$rr['native_id']];
                }
            }
        }
    }

    function ra_sorted_findings(array $findings): array
    {
        $rank = ['high' => 0, 'medium' => 1, 'low' => 2, 'info' => 3];
        $list = array_values($findings);
        usort($list, fn($a, $b) => [$rank[$a['severity']], $a['type'], $a['rules'][0]['position'] ?? 0] <=> [$rank[$b['severity']], $b['type'], $b['rules'][0]['position'] ?? 0]);
        return $list;
    }

    function ra_limits(array $S, int $count): array
    {
        $out = [];
        if ($count >= RULE_ANALYSIS_MAX_FINDINGS) {
            $out[] = 'Stopped after ' . RULE_ANALYSIS_MAX_FINDINGS . ' findings.';
        }
        $sections = array_unique(array_column($S['rules'], 'section'));
        if ($S['family'] === 'opnsense' && count($sections) > 1) {
            $out[] = 'This configuration has both current (MVC) and legacy rules. Relations between the two sections depend on an order that is not in the configuration and are reported as uncertain.';
        }
        $out[] = 'Rules the firewall adds itself (anti-lockout, default deny, bogons, automatic outbound NAT) are not in the configuration and are not analysed.';
        return $out;
    }
}
