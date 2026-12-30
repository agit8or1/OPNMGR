<?php
/**
 * Rule analysis, part two (inc/rule_analysis.php, roadmap rules.analysis): combination cover, safe consolidation
 * candidates, the alias dependency graph and NAT findings.
 */

require_once __DIR__ . '/rule_analysis_model.php';

if (!function_exists('ra_combined_cover')) {
    /**
     * B within the union of earlier quick rules that equal B in every dimension except one of source, destination or
     * destination port, whose values of that dimension together cover B's. Exact sets only (no symbols, no negation).
     */
    function ra_combined_cover(array $b, array $enabled, string $family, array $dead = []): ?array
    {
        $dims = ['source' => 'src', 'destination' => 'dst', 'destination port' => 'dport'];
        foreach ($dims as $label => $key) {
            $cands = [];
            foreach ($enabled as $a) {
                if ($a['native_id'] === $b['native_id'] && $a['section'] === $b['section'] || !$a['quick'] || ra_order($a, $b, $family) !== 'before' || $a['spec']['limits'] || isset($dead[$a['native_id']])) {
                    continue;
                }
                $w = ra_within($b['spec'], $a['spec']);
                $others = $w['dims'];
                unset($others[$label]);
                if (ra_all(array_values($others)) !== 'yes' || $w['result'] === 'yes') {
                    continue;
                }
                $cands[] = $a;
            }
            if (count($cands) < 2) {
                continue;
            }
            if ($key === 'dport') {
                $bp = $b['spec']['dport'];
                $u = ['r' => [], 'sym' => []];
                foreach ($cands as $a) {
                    $u = ra_ports_union($u, $a['spec']['dport']);
                    if ($u === null) {
                        break;
                    }
                }
                if ($bp !== null && !$bp['sym'] && ($u === null || (!$u['sym'] && ra_ports_subset($bp, $u) === 'yes'))) {
                    return ['dim' => $label, 'rules' => $cands, 'covered_text' => (string)$b['destination']['port'],
                            'covering_text' => implode(' + ', array_map(fn($a) => (string)$a['destination']['port'], $cands))];
                }
                continue;
            }
            $bs = $b['spec'][$key];
            if ($bs['sym'] || $bs['neg_sym']) {
                continue;
            }
            $u = ra_addr_empty();
            foreach ($cands as $a) {
                $u = ra_addr_union($u, $a['spec'][$key]);
            }
            if ($u['sym'] || $u['neg_sym']) {
                continue;
            }
            $ok = true;
            foreach ($b['spec']['af'] as $f) {
                if (ra_addr_subset($bs, $u, $f) !== 'yes') {
                    $ok = false;
                }
            }
            if ($ok && $b['spec']['af']) {
                $side = $key === 'src' ? 'source' : 'destination';
                return ['dim' => $label, 'rules' => $cands, 'covered_text' => ra_ep_text($b[$side]),
                        'covering_text' => implode(' + ', array_map(fn($a) => ra_ep_text($a[$side]), $cands))];
            }
        }
        return null;
    }

    /**
     * Safe consolidation candidates: two rules of the same list and category, with every option equal except one of
     * source, destination or destination port, and no rule between them that could change the order's meaning (an
     * overlapping rule with a different action, or one whose overlap cannot be decided). Merging them into one rule
     * (an alias of both values) keeps every verdict. Export only: the rule editor does not create aliases.
     */
    function ra_consolidation(array $enabled, array $dead, string $family): array
    {
        $out = [];
        $n = count($enabled);
        for ($i = 0; $i < $n && count($out) < 200; $i++) {
            $a = $enabled[$i];
            if (isset($dead[$a['native_id']]) || $a['spec']['limits']) {
                continue;
            }
            for ($j = $i + 1; $j < $n && $j <= $i + 25; $j++) {
                $b = $enabled[$j];
                $field = isset($dead[$b['native_id']]) ? null : ra_consolidation_field($a, $b);
                if ($field === null || ra_consolidation_blocked($enabled, $i, $j)) {
                    continue;
                }
                $out[] = ra_consolidation_finding($a, $b, $field, $j - $i - 1);
                break;
            }
        }
        return $out;
    }

    /** What two rules are compared on besides the one differing field: everything else must be equal. */
    function ra_consolidation_shape(array $r): array
    {
        return ra_side_effects($r) + ['interfaces' => $r['interfaces'], 'interface_not' => (bool)$r['interface_not'], 'direction' => $r['direction'],
                                      'ip' => $r['ip_version'], 'protocol' => $r['protocol'], 'section' => $r['section'], 'cat' => $r['cat']];
    }

    /**
     * The one field two rules differ in (source, destination or destination port) when they can merge: exact values only
     * (no URL tables, host names, DHCP networks, negation), and neither within the other (that is a redundancy).
     */
    function ra_consolidation_field(array $a, array $b): ?string
    {
        if (ra_consolidation_shape($a) != ra_consolidation_shape($b)) {
            return null;
        }
        $diff = [];
        foreach (['source', 'destination'] as $side) {
            if ((string)$a[$side]['net'] !== (string)$b[$side]['net'] || (bool)$a[$side]['not'] !== (bool)$b[$side]['not']) {
                $diff[] = $side;
            }
            if ((string)($a[$side]['port'] ?? '') !== (string)($b[$side]['port'] ?? '')) {
                $diff[] = $side . ' port';
            }
        }
        if (count($diff) !== 1 || $diff[0] === 'source port') {
            return null;
        }
        $field = $diff[0];
        $key = ['source' => 'src', 'destination' => 'dst', 'destination port' => 'dport'][$field];
        foreach ([$a, $b] as $r) {
            $s = $r['spec'][$key];
            if (!empty($r[$field]['not']) || ($s !== null && ($s['sym'] || !empty($s['neg_sym'])))) {
                return null;
            }
        }
        if (ra_within($a['spec'], $b['spec'])['result'] !== 'no' || ra_within($b['spec'], $a['spec'])['result'] !== 'no') {
            return null;
        }
        return $field;
    }

    /** Whether a rule between positions $i and $j overlaps either with a different action, or cannot be decided. */
    function ra_consolidation_blocked(array $enabled, int $i, int $j): bool
    {
        for ($k = $i + 1; $k < $j; $k++) {
            $m = $enabled[$k];
            foreach ([$enabled[$i], $enabled[$j]] as $x) {
                $ov = ra_overlap($m['spec'], $x['spec']);
                if ($ov === 'unknown' || ($ov === 'yes' && $m['action'] !== $x['action'])) {
                    return true;
                }
            }
        }
        return false;
    }

    function ra_consolidation_finding(array $a, array $b, string $field, int $between): array
    {
        $va = $field === 'destination port' ? (string)$a['destination']['port'] : ra_ep_text($a[$field]);
        $vb = $field === 'destination port' ? (string)$b['destination']['port'] : ra_ep_text($b[$field]);
        return [
            'id' => ra_finding_id('consolidation', [$a['section'], $a['native_id'], $b['native_id']]),
            'type' => 'consolidation', 'severity' => 'info', 'confidence' => 'proven',
            'title' => 'Safe consolidation candidate',
            'summary' => "Rules {$a['label']} and {$b['label']} differ only in {$field} ({$va} / {$vb}); one rule with an alias of both values keeps every verdict.",
            'rules' => [ra_rule_ref($a), ra_rule_ref($b)], 'covering' => [],
            'proof' => [['field' => $field, 'covered' => $vb, 'covering' => $va, 'relation' => 'only difference'],
                        ['field' => 'rules between them', 'covered' => (string)$between, 'covering' => 'none overlaps with a different action', 'relation' => 'checked']],
            'counterexamples' => ['A rule between the two that takes part of one rule\'s traffic with another action: none (checked every rule between them).'],
            'uncertainty' => ['Export only: merging needs a new alias, which the rule editor does not create.'],
            '_rule' => $b,
        ];
    }

    /** Names in a comma-separated value. */
    function ra_tokens(?string $v): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/\s*,\s*/', (string)$v) ?: []), fn($t) => $t !== ''));
    }

    /**
     * Alias dependency graph: for each alias, its nested aliases, the aliases that contain it, the filter rules and NAT
     * rules that use it directly, every rule affected through nesting (the impact of changing it), cycles, and whether it
     * is used at all (other configuration sections are searched in the raw configuration when it is given).
     */
    function rule_analysis_graph(array $snap, array &$ctx, string $rawXml = ''): array
    {
        $al = ra_graph_nodes($ctx);
        ra_graph_rule_refs($al, $snap);
        ra_graph_nat_refs($al, $snap);
        $cycles = ra_graph_cycles($al);
        foreach ($cycles as $c) {
            foreach ($c as $n) {
                $al[$n]['in_cycle'] = true;
            }
        }
        ra_graph_impact($al);
        foreach (ra_graph_elsewhere(array_keys($al), $rawXml) as $n) {
            $al[$n]['elsewhere'] = true;
        }
        $out = [];
        foreach ($al as $n => $g) {
            $usedDirect = $g['rules'] || $g['nat'] || $g['member_of'] || $g['elsewhere'];
            $out[$n] = ['type' => $g['type'], 'description' => $g['description'], 'members' => array_keys($g['members']),
                        'member_of' => array_keys($g['member_of']), 'rules' => array_values($g['rules']), 'rules_disabled' => array_values($g['rules_disabled']),
                        'nat' => array_values($g['nat']), 'impact_rules' => array_values($g['impact_rules']), 'impact_nat' => array_values($g['impact_nat']),
                        'elsewhere' => $g['elsewhere'], 'managed' => $g['managed'], 'in_cycle' => $g['in_cycle'],
                        'unused' => !$usedDirect, 'only_disabled' => !$usedDirect && (bool)$g['rules_disabled']];
        }
        ksort($out, SORT_NATURAL | SORT_FLAG_CASE);
        return ['aliases' => $out, 'cycles' => array_values($cycles)];
    }

    function ra_graph_nodes(array $ctx): array
    {
        $al = [];
        foreach ($ctx['aliases'] as $name => $a) {
            $al[$name] = ['name' => $name, 'type' => (string)($a['type'] ?? ''), 'description' => (string)($a['description'] ?? ''),
                          'members' => [], 'member_of' => [], 'rules' => [], 'rules_disabled' => [], 'nat' => [],
                          'managed' => str_starts_with($name, 'OPNMGR_') || str_starts_with($name, '__'), 'in_cycle' => false,
                          'elsewhere' => false, 'impact_rules' => [], 'impact_nat' => []];
        }
        foreach ($ctx['aliases'] as $name => $a) {
            foreach ((array)$a['entries'] as $e) {
                $e = trim((string)$e);
                if (isset($al[$e])) {
                    $al[$name]['members'][$e] = true;
                    $al[$e]['member_of'][$name] = true;
                }
            }
        }
        return $al;
    }

    function ra_graph_rule_refs(array &$al, array $snap): void
    {
        foreach ((array)$snap['rules']['items'] as $r) {
            $ref = ['native_id' => (string)$r['native_id'], 'section' => (string)$r['section'], 'position' => (int)$r['position'],
                    'description' => (string)($r['description'] ?? ''), 'enabled' => (bool)$r['enabled']];
            $bucket = $r['enabled'] ? 'rules' : 'rules_disabled';
            foreach (['source', 'destination'] as $side) {
                foreach (array_merge(ra_tokens($r[$side]['net'] ?? ''), ra_tokens($r[$side]['port'] ?? '')) as $t) {
                    if (isset($al[$t])) {
                        $al[$t][$bucket][$r['section'] . ':' . $r['native_id']] = $ref;
                    }
                }
            }
        }
    }

    function ra_graph_nat_refs(array &$al, array $snap): void
    {
        $nat = $snap['nat'] ?? [];
        $natRefs = [];
        foreach ((array)($nat['port_forwards'] ?? []) as $i => $p) {
            $natRefs[] = ['port forward', $i + 1, (string)($p['description'] ?? ''),
                          [$p['source']['net'] ?? '', $p['source']['port'] ?? '', $p['destination']['net'] ?? '', $p['destination']['port'] ?? '', $p['target'] ?? '', $p['local_port'] ?? '']];
        }
        foreach ((array)($nat['outbound'] ?? []) as $i => $p) {
            $natRefs[] = ['outbound NAT', $i + 1, (string)($p['description'] ?? ''), [$p['source']['net'] ?? '', $p['destination']['net'] ?? '', $p['target'] ?? '']];
        }
        foreach ((array)($nat['one_to_one'] ?? []) as $i => $p) {
            $natRefs[] = ['1:1 NAT', $i + 1, (string)($p['description'] ?? ''), [$p['internal'] ?? '', $p['external'] ?? '']];
        }
        foreach ($natRefs as [$kind, $index, $desc, $values]) {
            foreach (ra_tokens(implode(',', array_map('strval', $values))) as $t) {
                if (isset($al[$t])) {
                    $al[$t]['nat'][$kind . ' #' . $index] = ['kind' => $kind, 'index' => $index, 'description' => $desc];
                }
            }
        }
    }

    /** Cycles of nested aliases (depth-first search). */
    function ra_graph_cycles(array $al): array
    {
        $cycles = [];
        $state = [];
        foreach (array_keys($al) as $n) {
            if (($state[$n] ?? 0) === 0) {
                $stack = [];
                ra_graph_visit($al, (string)$n, $state, $stack, $cycles);
            }
        }
        return $cycles;
    }

    function ra_graph_visit(array $al, string $n, array &$state, array &$stack, array &$cycles): void
    {
        $state[$n] = 1;
        $stack[] = $n;
        foreach (array_keys($al[$n]['members']) as $m) {
            $st = $state[$m] ?? 0;
            if ($st === 1) {
                $c = array_merge(array_slice($stack, (int)array_search($m, $stack, true)), [$m]);
                $cycles[implode('>', $c)] = $c;
            } elseif ($st === 0) {
                ra_graph_visit($al, (string)$m, $state, $stack, $cycles);
            }
        }
        array_pop($stack);
        $state[$n] = 2;
    }

    /** Impact: every rule and NAT rule reached through any chain of containing aliases. */
    function ra_graph_impact(array &$al): void
    {
        foreach (array_keys($al) as $n) {
            $seen = [$n => true];
            $queue = [$n];
            while ($queue) {
                $x = array_shift($queue);
                $al[$n]['impact_rules'] += $al[$x]['rules'];
                $al[$n]['impact_nat'] += $al[$x]['nat'];
                foreach (array_diff(array_keys($al[$x]['member_of']), array_keys($seen)) as $p) {
                    $seen[$p] = true;
                    $queue[] = $p;
                }
            }
        }
    }

    /** Alias names referenced outside aliases, filter rules and NAT (other configuration sections) in the raw configuration. */
    function ra_graph_elsewhere(array $names, string $rawXml): array
    {
        $doc = new DOMDocument();
        if ($rawXml === '' || !@$doc->loadXML($rawXml, LIBXML_NONET)) {
            return [];
        }
        $skip = ['aliases', 'Alias', 'filter', 'nat', 'rules', 'snatrules', 'onetoone'];
        $texts = [];
        foreach ((new DOMXPath($doc))->query('//text()') ?: [] as $t) {
            $inside = false;
            for ($q = $t->parentNode; $q instanceof DOMElement; $q = $q->parentNode) {
                $inside = $inside || in_array($q->nodeName, $skip, true);
            }
            if (!$inside) {
                $texts[] = $t->textContent;
            }
        }
        $blob = "\n" . implode("\n", $texts) . "\n";
        return array_values(array_filter($names, fn($n) => (bool)preg_match('/(^|[\s,|])' . preg_quote((string)$n, '/') . '($|[\s,|])/m', $blob)));
    }

    /** NAT findings: duplicate or covered port forwards, outbound rules not loaded, duplicate 1:1 mappings. */
    function ra_nat_findings(array $snap, array &$ctx, array $rules): array
    {
        $nat = $snap['nat'] ?? [];
        $out = [];
        $mode = strtolower((string)($nat['outbound_mode'] ?? ''));
        $ob = array_values(array_filter((array)($nat['outbound'] ?? []), fn($r) => !empty($r['enabled'])));
        if ($ob && in_array($mode, ['automatic', 'disabled'], true)) {
            $out[] = ['id' => ra_finding_id('nat_outbound_inactive', [(string)count($ob), $mode]), 'type' => 'redundant_nat', 'severity' => 'low', 'confidence' => 'proven',
                      'title' => 'Outbound NAT rules that are not loaded',
                      'summary' => count($ob) . " enabled outbound NAT rule(s) exist, but the outbound NAT mode is {$mode}, so they are not used.",
                      'rules' => [], 'covering' => [], 'proof' => [['field' => 'outbound NAT mode', 'covered' => $mode, 'covering' => 'hybrid or manual (advanced) needed', 'relation' => 'not loaded']],
                      'objects' => [], 'counterexamples' => ['Switching the mode to hybrid or manual would load them; check whether that was intended.'],
                      'scope' => 'outbound NAT', 'uncertainty' => [], 'proposal' => null];
        }
        return array_merge($out, ra_nat_port_forward_findings($nat, $ctx, $rules), ra_nat_one_to_one_findings($nat));
    }

    function ra_nat_port_forward_findings(array $nat, array &$ctx, array $rules): array
    {
        $pf = [];
        foreach ((array)($nat['port_forwards'] ?? []) as $i => $p) {
            if (!empty($p['enabled'])) {
                $pf[] = ['i' => $i + 1, 'p' => $p, 'spec' => ra_rule_spec(['interfaces' => $p['interface'], 'interface_not' => false, 'direction' => 'in',
                    'ip_version' => 'inet46', 'protocol' => (string)$p['protocol'], 'source' => $p['source'], 'destination' => $p['destination'],
                    'match_extras' => [], 'schedule' => null, 'tagged' => null, 'scope' => 'interface'], $ctx)];
            }
        }
        $out = [];
        foreach ($pf as $bi => $b) {
            foreach (array_slice($pf, 0, $bi) as $a) {
                if (ra_within($b['spec'], $a['spec'])['result'] === 'yes') {
                    $out[] = ra_nat_shadow_finding($b, $a);
                    break;
                }
            }
            $assoc = (string)($b['p']['associated_rule'] ?? '');
            $off = $assoc === '' || $assoc === 'pass' ? [] : array_filter($rules, fn($r) => ($r['associated_rule_id'] ?? '') === $assoc && empty($r['enabled']));
            if ($off) {
                $r = reset($off);
                $out[] = ['id' => ra_finding_id('nat_rule_disabled', [(string)$b['i'], $assoc]), 'type' => 'redundant_nat', 'severity' => 'low', 'confidence' => 'uncertain',
                          'title' => 'Port forward whose filter rule is disabled',
                          'summary' => "Port forward #{$b['i']} redirects traffic, but its own filter rule is disabled; the forwarded traffic is blocked unless another rule passes it.",
                          'rules' => [ra_rule_ref($r)], 'covering' => [], 'proof' => [['field' => 'associated rule', 'covered' => $assoc, 'covering' => 'disabled', 'relation' => '']],
                          'objects' => [], 'counterexamples' => ['Another pass rule may admit the traffic; not checked.'], 'scope' => 'port forwards',
                          'uncertainty' => ['Whether another rule passes the forwarded traffic is not analysed.'], 'proposal' => null];
            }
        }
        return $out;
    }

    function ra_nat_shadow_finding(array $b, array $a): array
    {
        $tb = (string)$b['p']['target'] . ':' . (string)$b['p']['local_port'];
        $ta = (string)$a['p']['target'] . ':' . (string)$a['p']['local_port'];
        $same = $ta === $tb;
        $desc = (string)($b['p']['description'] ?? '');
        return ['id' => ra_finding_id('nat_shadowed', [(string)$b['i'], (string)$a['i']]), 'type' => 'redundant_nat', 'severity' => $same ? 'low' : 'medium',
                'confidence' => 'proven', 'title' => $same ? 'Duplicate port forward' : 'Port forward that never matches',
                'summary' => "Port forward #{$b['i']}" . ($desc !== '' ? " ({$desc})" : '')
                    . " is never used: the earlier port forward #{$a['i']} matches every connection it matches (the first matching redirect wins)."
                    . ($same ? '' : ' They send traffic to different targets.'),
                'rules' => [], 'covering' => [],
                'proof' => [['field' => 'interface, protocol, source, destination, port', 'covered' => "#{$b['i']}", 'covering' => "#{$a['i']}", 'relation' => 'within'],
                            ['field' => 'target', 'covered' => $tb, 'covering' => $ta, 'relation' => $same ? 'equal' : 'different']],
                'objects' => [], 'counterexamples' => ['A connection that reaches the later port forward: none, the earlier one matches first.'],
                'scope' => 'port forwards', 'uncertainty' => ['NAT rules are reported only; the rule editor does not change NAT, so no proposal is made.'], 'proposal' => null];
    }

    function ra_nat_one_to_one_findings(array $nat): array
    {
        $out = [];
        $seen = [];
        foreach ((array)($nat['one_to_one'] ?? []) as $i => $o) {
            if (empty($o['enabled'])) {
                continue;
            }
            $k = (string)$o['interface'] . '|' . (string)$o['external'];
            if (!isset($seen[$k])) {
                $seen[$k] = $i + 1;
                continue;
            }
            $out[] = ['id' => ra_finding_id('nat_1to1_dup', [$k, (string)$i]), 'type' => 'redundant_nat', 'severity' => 'low', 'confidence' => 'likely',
                      'title' => 'Two 1:1 NAT mappings for one external address',
                      'summary' => '1:1 NAT #' . ($i + 1) . " maps the external address {$o['external']} that 1:1 NAT #{$seen[$k]} already maps on the same interface.",
                      'rules' => [], 'covering' => [], 'proof' => [['field' => 'external address', 'covered' => (string)$o['external'], 'covering' => (string)$o['external'], 'relation' => 'equal']],
                      'objects' => [], 'counterexamples' => [], 'scope' => '1:1 NAT', 'uncertainty' => ['Which mapping pf uses for return traffic is not modelled.'], 'proposal' => null];
        }
        return $out;
    }
}
