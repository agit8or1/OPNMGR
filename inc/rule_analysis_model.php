<?php
/**
 * Model for static rule analysis (inc/rule_analysis.php, roadmap rules.analysis): resolving a snapshot's names into
 * address and port sets, the match specification of a rule, and the relations "within", "overlap" and evaluation
 * order that every proof is built from. See inc/rule_analysis.php for the semantics.
 */

require_once __DIR__ . '/rule_analysis_sets.php';

if (!function_exists('ra_service_ports')) {
    /** Service names pf and the GUIs accept in port fields (the common ones); anything else stays a symbol. */
    function ra_service_ports(): array
    {
        return ['ftp' => 21, 'ssh' => 22, 'telnet' => 23, 'smtp' => 25, 'domain' => 53, 'dns' => 53, 'http' => 80, 'www' => 80, 'pop3' => 110,
                'ntp' => 123, 'imap' => 143, 'snmp' => 161, 'ldap' => 389, 'https' => 443, 'isakmp' => 500, 'submission' => 587,
                'ldaps' => 636, 'imaps' => 993, 'pop3s' => 995, 'openvpn' => 1194, 'ms-wbt-server' => 3389, 'ipsec-nat-t' => 4500];
    }

    /** Alias types whose content lists addresses or other aliases. Others (urltable, geoip, asn, mac, ...) are symbols. */
    function ra_static_alias_types(): array
    {
        return ['host', 'network', 'networkgroup', 'hosts', 'networks'];
    }

    /**
     * Context for resolving a snapshot's names: interfaces, groups, aliases, internet-facing interfaces.
     * @param array<string, mixed> $snap
     */
    function ra_context(array $snap): array
    {
        $ifs = [];
        foreach ((array)($snap['interfaces'] ?? []) as $i) {
            $ifs[(string)$i['native_id']] = $i;
        }
        $groups = [];
        foreach ((array)($snap['groups'] ?? []) as $g) {
            $groups[(string)$g['native_id']] = array_values((array)$g['members']);
        }
        $aliases = [];
        foreach ((array)($snap['addresses'] ?? []) as $a) {
            if (($a['name'] ?? '') !== '' && !isset($aliases[$a['name']])) {
                $aliases[(string)$a['name']] = $a;
            }
        }
        $wan = [];
        foreach ((array)($snap['routing_context']['gateways'] ?? []) as $g) {
            if (!empty($g['interface'])) {
                $wan[(string)$g['interface']] = true;
            }
        }
        $wanCertain = (bool)$wan;
        if (!$wan && isset($ifs['wan'])) {
            $wan['wan'] = true;   // no gateway configured: the interface called wan is the likely uplink
        }
        return ['family' => (string)($snap['device']['family'] ?? ''), 'interfaces' => $ifs, 'groups' => $groups, 'aliases' => $aliases,
                'wan' => $wan, 'wan_certain' => $wanCertain, 'cycles' => [], 'warnings' => []];
    }

    /**
     * Resolve one address value of a rule (a comma list is allowed) into an address set, with a human-readable trace.
     * @param array<string, true> $seen alias names on the current expansion path (cycle detection)
     */
    function ra_resolve_addr(string $value, array &$ctx, array $seen = [], int $depth = 0): array
    {
        $value = trim($value);
        if ($value === '' || strtolower($value) === 'any') {
            return ra_addr_any();
        }
        $set = ra_addr_empty();
        foreach (preg_split('/\s*,\s*/', $value) ?: [] as $tok) {
            $set = ra_addr_union($set, ra_resolve_addr_token($tok, $ctx, $seen, $depth));
        }
        return $set;
    }

    function ra_sym(string $name): array
    {
        $s = ra_addr_empty();
        $s['sym'][$name] = true;
        return $s;
    }

    function ra_resolve_addr_token(string $tok, array &$ctx, array $seen, int $depth): array
    {
        $tok = trim($tok);
        if ($tok === '' || strtolower($tok) === 'any') {
            return ra_addr_any();
        }
        if ($tok === '(self)' || strtolower($tok) === 'this firewall') {
            return ra_sym('(self)');
        }
        $p = ra_parse_ip_token($tok);
        if ($p !== null) {
            $s = ra_addr_empty();
            $s['r' . $p[0]] = [[$p[1], $p[2]]];
            return $s;
        }
        if (isset($ctx['aliases'][$tok])) {
            return ra_resolve_alias($tok, $ctx, $seen, $depth);
        }
        return ra_resolve_interface($tok, $ctx);
    }

    /** An address alias, expanded recursively; a cycle, a dynamic type or too deep a nesting is a symbol. */
    function ra_resolve_alias(string $tok, array &$ctx, array $seen, int $depth): array
    {
        $a = $ctx['aliases'][$tok];
        if (isset($seen[$tok])) {
            $cycle = array_merge(array_keys($seen), [$tok]);
            $ctx['cycles'][implode('>', $cycle)] = $cycle;
            return ra_sym('alias:' . $tok);
        }
        if ($depth > 16 || !in_array(strtolower((string)($a['type'] ?? '')), ra_static_alias_types(), true) || empty($a['enabled'])) {
            return ra_sym('alias:' . $tok);
        }
        $seen[$tok] = true;
        $s = ra_addr_empty();
        foreach ((array)$a['entries'] as $e) {
            $e = trim((string)$e);
            if ($e === '') {
                continue;
            }
            $known = ra_parse_ip_token($e) !== null || isset($ctx['aliases'][$e]);
            // A host name resolves at run time: a symbol.
            $s = ra_addr_union($s, $known ? ra_resolve_addr_token($e, $ctx, $seen, $depth + 1) : ra_sym('fqdn:' . strtolower($e)));
        }
        return $s;
    }

    /** Interface networks and addresses (lan, lanip, wanip, opt1, opt1ip); an address not in the file is a symbol. */
    function ra_resolve_interface(string $tok, array $ctx): array
    {
        $ifKey = $tok;
        $isIp = false;
        if (!isset($ctx['interfaces'][$ifKey]) && str_ends_with($tok, 'ip') && isset($ctx['interfaces'][substr($tok, 0, -2)])) {
            $ifKey = substr($tok, 0, -2);
            $isIp = true;
        }
        if (!isset($ctx['interfaces'][$ifKey])) {
            return ra_sym('name:' . $tok);
        }
        $symName = ($isIp ? 'ifaddr:' : 'ifnet:') . $ifKey;
        $i = $ctx['interfaces'][$ifKey];
        $s = ra_addr_empty();
        $known = false;
        foreach ([['ipv4', 'ipv4_prefix', 4], ['ipv6', 'ipv6_prefix', 6]] as [$ipK, $pK, $fam]) {
            $ip = (string)($i[$ipK] ?? '');
            $bits = (string)($i[$pK] ?? '');
            if ($ip === '') {
                continue;
            }
            $known = true;
            $p = ra_parse_ip_token($isIp ? $ip : $ip . '/' . $bits);
            if ($p !== null && ($isIp || ctype_digit($bits))) {
                $s['r' . $fam] = ra_ranges_norm(array_merge($s['r' . $fam], [[$p[1], $p[2]]]));
            } else {
                $s['sym'][$symName] = true;   // dhcp, pppoe, track6: not in the file
            }
        }
        return $known ? $s : ra_sym($symName);
    }

    /** Resolve a port value: null for any; otherwise ranges and symbols. */
    function ra_resolve_ports(?string $value, array &$ctx, array $seen = [], int $depth = 0): ?array
    {
        $value = trim((string)$value);
        if ($value === '' || strtolower($value) === 'any') {
            return null;
        }
        $out = ['r' => [], 'sym' => []];
        foreach (preg_split('/\s*,\s*/', $value) ?: [] as $tok) {
            $tok = trim($tok);
            if ($tok === '') {
                continue;
            }
            if (preg_match('/^(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?$/', $tok, $m)) {
                $lo = (int)$m[1];
                $hi = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : $lo;
                if ($lo <= $hi && $hi <= 65535) {
                    $out['r'][] = [$lo, $hi];
                    continue;
                }
            }
            $svc = ra_service_ports();
            if (isset($svc[strtolower($tok)])) {
                $out['r'][] = [$svc[strtolower($tok)], $svc[strtolower($tok)]];
                continue;
            }
            $a = $ctx['aliases'][$tok] ?? null;
            if ($a !== null && strtolower((string)$a['type']) === 'port' && !isset($seen[$tok]) && $depth <= 16 && !empty($a['enabled'])) {
                $seen[$tok] = true;
                foreach ((array)$a['entries'] as $e) {
                    $sub = ra_resolve_ports((string)$e, $ctx, $seen, $depth + 1);
                    if ($sub === null) {
                        return null;
                    }
                    $out['r'] = array_merge($out['r'], $sub['r']);
                    $out['sym'] += $sub['sym'];
                }
                continue;
            }
            if ($a !== null && isset($seen[$tok])) {
                $cycle = array_merge(array_keys($seen), [$tok]);
                $ctx['cycles'][implode('>', $cycle)] = $cycle;
            }
            $out['sym']['port:' . $tok] = true;
        }
        $out['r'] = ra_ranges_norm($out['r']);
        return $out;
    }

    /** Evaluation category: floating 0, interface group 1, interface 2. */
    function ra_rule_category(array $r, array $ctx): int
    {
        if (($r['scope'] ?? '') === 'floating') {
            return 0;
        }
        $ifs = (array)$r['interfaces'];
        return count($ifs) === 1 && isset($ctx['groups'][$ifs[0]]) ? 1 : 2;
    }

    /** The usage summary of one rule, from a list keyed by native id; null for an old-section copy (rule_usage_superseded_copies()). */
    function rule_usage_for_rule(array $usage, array $rule): ?array
    {
        $u = $usage[(string)$rule['native_id']] ?? null;
        return $u !== null && !empty($u['current_copy_only']) && ($rule['section'] ?? '') === 'legacy' ? null : $u;
    }

    /** A rule's identity across backups: OPNsense can hold one uuid in both rule sections, as two rules. */
    function ra_rule_key(array $r): string
    {
        return ($r['section'] ?? '') . ':' . ($r['native_id'] ?? '');
    }

    /** The reference the rule editor uses: the uuid, or tracker:N for a legacy rule without one. */
    function ra_editor_ref(array $r): string
    {
        $id = (string)($r['native_id'] ?? '');
        return ($r['section'] ?? '') === 'legacy' && ctype_digit($id) ? 'tracker:' . $id : $id;
    }

    /**
     * The match specification of one snapshot rule.
     * @param array<string, mixed> $r snapshot rule
     */
    function ra_rule_spec(array $r, array &$ctx): array
    {
        $ipv = (string)($r['ip_version'] ?? 'inet');
        $af = $ipv === 'inet6' ? [6] : ($ipv === 'inet46' ? [4, 6] : [4]);
        $proto = strtolower(trim((string)($r['protocol'] ?? 'any')));
        $protos = ($proto === '' || $proto === 'any') ? null : ($proto === 'tcp/udp' ? ['tcp' => true, 'udp' => true] : [$proto => true]);
        $src = ra_endpoint_set((array)($r['source'] ?? []), $ctx);
        $dst = ra_endpoint_set((array)($r['destination'] ?? []), $ctx);
        $portsApply = $protos !== null && !array_diff_key($protos, ['tcp' => 1, 'udp' => 1]);
        $limits = (array)($r['match_extras'] ?? []);
        foreach (['schedule', 'tagged'] as $k) {
            if (!empty($r[$k])) {
                $limits[] = $k . ' ' . $r[$k];
            }
        }
        $effAf = array_values(array_filter($af, fn($f) => !ra_addr_family_empty($src, $f) && !ra_addr_family_empty($dst, $f)));
        return ['iface' => ra_iface_spec($r, $ctx), 'dir' => strtolower((string)($r['direction'] ?? 'in')) ?: 'in', 'af' => $effAf, 'af_declared' => $af,
                'protos' => $protos, 'src' => $src, 'dst' => $dst,
                'sport' => $portsApply ? ra_resolve_ports($r['source']['port'] ?? null, $ctx) : null,
                'dport' => $portsApply ? ra_resolve_ports($r['destination']['port'] ?? null, $ctx) : null,
                'limits' => array_values($limits)];
    }

    /** An endpoint's address set, negation applied. */
    function ra_endpoint_set(array $ep, array &$ctx): array
    {
        $s = ra_resolve_addr((string)($ep['net'] ?? 'any'), $ctx);
        return empty($ep['not']) ? $s : ra_addr_negate($s);
    }

    /** Interfaces: groups expanded to members; floating with no interface = every interface; "not" = all except. */
    function ra_iface_spec(array $r, array $ctx): array
    {
        $ifs = [];
        foreach ((array)$r['interfaces'] as $i) {
            $i = (string)$i;
            foreach (isset($ctx['groups'][$i]) ? $ctx['groups'][$i] : ($i !== '' ? [$i] : []) as $m) {
                $ifs[$m] = true;
            }
        }
        if (!$ifs) {
            return ['all' => true, 'set' => []];
        }
        return ['all' => !empty($r['interface_not']), 'set' => $ifs];
    }

    /** Whether interface set $b is within $a: yes/no (interfaces are always known by name). */
    function ra_iface_subset(array $b, array $a): string
    {
        if ($a['all'] && !$a['set']) {
            return 'yes';
        }
        if ($a['all']) {   // a = all except a.set
            if ($b['all']) {
                return !array_diff_key($a['set'], $b['all'] && $b['set'] ? $b['set'] : []) ? 'yes' : 'no';
            }
            return array_intersect_key($b['set'], $a['set']) ? 'no' : 'yes';
        }
        if ($b['all']) {
            return 'no';
        }
        return !array_diff_key($b['set'], $a['set']) ? 'yes' : 'no';
    }

    function ra_iface_overlap(array $a, array $b): string
    {
        if ($a['all'] && $b['all']) {
            return 'yes';
        }
        if ($a['all'] || $b['all']) {
            [$all, $other] = $a['all'] ? [$a, $b] : [$b, $a];
            return array_diff_key($other['set'], $all['set']) ? 'yes' : 'no';
        }
        return array_intersect_key($a['set'], $b['set']) ? 'yes' : 'no';
    }

    /**
     * Per-dimension comparison of B within A, and the overall answer.
     * @return array{result:string, dims:array<string,string>}
     */
    function ra_within(array $b, array $a): array
    {
        $d = [];
        $d['interface'] = ra_iface_subset($b['iface'], $a['iface']);
        $d['direction'] = ($a['dir'] === 'any' || $a['dir'] === $b['dir']) ? 'yes' : 'no';
        $d['address family'] = !array_diff($b['af'], $a['af']) ? 'yes' : 'no';
        if ($a['protos'] === null) {
            $d['protocol'] = 'yes';
        } elseif ($b['protos'] === null) {
            $d['protocol'] = 'no';
        } else {
            $d['protocol'] = !array_diff_key($b['protos'], $a['protos']) ? 'yes' : 'no';
        }
        $d['source port'] = ra_ports_subset($b['sport'], $a['sport']);
        $d['destination port'] = ra_ports_subset($b['dport'], $a['dport']);
        $src = [];
        $dst = [];
        foreach ($b['af'] as $f) {
            $src[] = ra_addr_subset($b['src'], $a['src'], $f);
            $dst[] = ra_addr_subset($b['dst'], $a['dst'], $f);
        }
        $d['source'] = ra_all($src);
        $d['destination'] = ra_all($dst);
        $res = ra_all(array_values($d));
        if ($res === 'yes' && $a['limits']) {
            $res = 'unknown';   // options the model does not evaluate could make A match less
        }
        if (!$b['af']) {
            $res = 'yes';       // B matches nothing at all
        }
        return ['result' => $res, 'dims' => $d];
    }

    /** Whether A and B can match a common packet: yes/no/unknown. */
    function ra_overlap(array $a, array $b): string
    {
        $r = [];
        $r[] = ra_iface_overlap($a['iface'], $b['iface']);
        $r[] = ($a['dir'] === 'any' || $b['dir'] === 'any' || $a['dir'] === $b['dir']) ? 'yes' : 'no';
        $fams = array_values(array_intersect($a['af'], $b['af']));
        if (!$fams) {
            return 'no';
        }
        if ($a['protos'] !== null && $b['protos'] !== null && !array_intersect_key($a['protos'], $b['protos'])) {
            return 'no';
        }
        $r[] = ra_ports_overlap($a['sport'], $b['sport']);
        $r[] = ra_ports_overlap($a['dport'], $b['dport']);
        $famRes = [];
        foreach ($fams as $f) {
            $famRes[] = ra_all([ra_addr_overlap($a['src'], $b['src'], $f), ra_addr_overlap($a['dst'], $b['dst'], $f)]);
        }
        $r[] = in_array('yes', $famRes, true) ? 'yes' : (in_array('unknown', $famRes, true) ? 'unknown' : 'no');
        $res = ra_all($r);
        if ($res === 'yes' && ($a['limits'] || $b['limits'])) {
            $res = 'unknown';
        }
        return $res;
    }

    /** Relative evaluation order: 'before' (A first), 'after', or 'unknown' (OPNsense, different sections). */
    function ra_order(array $a, array $b, string $family): string
    {
        if ($family === 'opnsense' && $a['section'] !== $b['section']) {
            return 'unknown';
        }
        return [$a['cat'], $a['position']] < [$b['cat'], $b['position']] ? 'before' : 'after';
    }

    /** Human-readable text of a rule's endpoint (as configured), for proofs. */
    function ra_ep_text(array $ep): string
    {
        $t = (!empty($ep['not']) ? 'not ' : '') . ((string)($ep['net'] ?? '') !== '' ? (string)$ep['net'] : 'any');
        return $t;
    }

    /** A compact reference to a rule for findings and pages. */
    function ra_rule_ref(array $r): array
    {
        return ['native_id' => (string)$r['native_id'], 'ref' => ra_editor_ref($r), 'section' => (string)$r['section'],
                'category' => ['floating', 'group', 'interface'][$r['cat']] ?? 'interface', 'position' => (int)$r['position'],
                'list_position' => (int)($r['list_position'] ?? $r['position']), 'label' => (string)($r['label'] ?? ('#' . $r['position'])),
                'interfaces' => array_values((array)$r['interfaces']), 'action' => (string)$r['action'], 'quick' => (bool)$r['quick'],
                'enabled' => (bool)$r['enabled'], 'description' => (string)($r['description'] ?? '')];
    }

    /** Field-by-field proof that B is within A. */
    function ra_proof(array $b, array $a, array $dims): array
    {
        $ifText = fn(array $r) => $r['interfaces'] ? implode(', ', (array)$r['interfaces']) . (!empty($r['interface_not']) ? ' (negated)' : '') : 'any interface';
        $proto = fn(array $r) => (string)($r['protocol'] ?: 'any');
        $fields = [
            'interface' => [$ifText($b), $ifText($a)],
            'direction' => [(string)$b['direction'], (string)$a['direction']],
            'address family' => [(string)$b['ip_version'], (string)$a['ip_version']],
            'protocol' => [$proto($b), $proto($a)],
            'source' => [ra_ep_text($b['source']), ra_ep_text($a['source'])],
            'source port' => [(string)($b['source']['port'] ?? '') ?: 'any', (string)($a['source']['port'] ?? '') ?: 'any'],
            'destination' => [ra_ep_text($b['destination']), ra_ep_text($a['destination'])],
            'destination port' => [(string)($b['destination']['port'] ?? '') ?: 'any', (string)($a['destination']['port'] ?? '') ?: 'any'],
        ];
        $out = [];
        foreach ($fields as $f => [$bv, $av]) {
            $rel = $dims[$f] ?? 'yes';
            $out[] = ['field' => $f, 'covered' => $bv, 'covering' => $av,
                      'relation' => $rel === 'yes' ? ($bv === $av ? 'equal' : 'within') : ($rel === 'no' ? 'not within' : 'cannot be proven')];
        }
        return $out;
    }

    /** Side-effect fields that matter when a rule is removed: equal on both rules? */
    function ra_side_effects(array $r): array
    {
        return ['action' => (string)$r['action'], 'quick' => (bool)$r['quick'], 'log' => (bool)$r['log'], 'gateway' => (string)($r['gateway'] ?? ''),
                'state' => (string)($r['state_type'] ?? ''), 'tag' => (string)($r['tag'] ?? ''), 'schedule' => (string)($r['schedule'] ?? ''),
                'limits' => array_values((array)($r['match_extras'] ?? []))];
    }

    function ra_finding_id(string $type, array $parts): string
    {
        return substr(hash('sha256', $type . '|' . implode('|', $parts)), 0, 20);
    }

    /** Alias names a rule uses (addresses and ports, nested ones included). */
    function ra_rule_objects(array $r, array $ctx): array
    {
        $names = [];
        foreach (['source', 'destination'] as $side) {
            foreach ([(string)($r[$side]['net'] ?? ''), (string)($r[$side]['port'] ?? '')] as $v) {
                foreach (preg_split('/\s*,\s*/', $v) ?: [] as $t) {
                    if (isset($ctx['aliases'][$t])) {
                        $names[$t] = true;
                    }
                }
            }
        }
        return array_keys($names);
    }
}
