<?php
/**
 * OPNMGR read-only firewall rule viewer (roadmap: policy.rules_ui).
 *
 * Builds a display model of a firewall's filter and NAT rules from its newest
 * stored configuration backup. Nothing here talks to a firewall or writes
 * anything: the view is exactly as current as the last backup, and the page
 * says so.
 *
 * Sources read:
 *   - OPNsense MVC filter rules   <OPNsense><Firewall><Filter><rules><rule>
 *     (where current installations keep their rules; <filter/> is often empty)
 *   - legacy filter rules         <filter><rule>  (OPNsense legacy, pfSense)
 *   - port forwards               <nat><rule>
 *   - outbound NAT                <nat><outbound> (mode + rules) and MVC
 *                                 <OPNsense><Firewall><Filter><snatrules>
 *   - 1:1 NAT                     <nat><onetoone> and MVC <Filter><onetoone>
 *   - aliases                     MVC <Alias><aliases> and legacy <aliases>
 *   - interface descriptions      <interfaces>, groups from <ifgroups>
 *
 * Filter rule parsing and ordering are reused from inc/platform/config_model.php
 * (MVC rules by <sequence>, legacy rules in document order). Any other
 * rule-bearing MVC section under <Filter> (for example NPTv6) is reported as
 * a warning rather than silently skipped.
 *
 * @since rules viewer (policy.rules_ui)
 */

require_once __DIR__ . '/platform/config_model.php';
require_once __DIR__ . '/config_drift.php';
require_once __DIR__ . '/backup_storage.php';

if (!defined('RULES_VIEWER_FLOATING')) {
    define('RULES_VIEWER_FLOATING', '__floating__');
}

if (!function_exists('rules_viewer_build')) {
    /**
     * Turn a config.xml into the rule viewer's display model.
     *
     * @return array{ok:bool, error:string, platform:?string, interfaces:array, aliases:array,
     *               filter:array, groups:array, nat:array, warnings:string[]}
     */
    function rules_viewer_build(string $xml): array
    {
        $empty = ['ok' => false, 'error' => '', 'platform' => null, 'interfaces' => [], 'aliases' => [],
                  'filter' => [], 'groups' => [], 'nat' => ['port_forwards' => [], 'outbound' => ['mode' => null, 'rules' => []],
                  'one_to_one' => []], 'warnings' => []];
        $root = platform_parse_xml($xml);
        if ($root === null) {
            return ['error' => 'The configuration backup is not well-formed XML'] + $empty;
        }
        $platform = match (strtolower($root->getName())) {
            'opnsense' => 'opnsense',
            'pfsense'  => 'pfsense',
            default    => null,
        };
        if ($platform === null) {
            return ['error' => 'Unrecognised configuration root <' . substr($root->getName(), 0, 32) . '>'] + $empty;
        }

        $view = ['ok' => true, 'error' => '', 'platform' => $platform, 'warnings' => []];
        $view['interfaces'] = rules_viewer_interfaces($root);
        $view['aliases'] = rules_viewer_aliases($root, $platform);

        $ctx = ['interfaces' => $view['interfaces'], 'aliases' => $view['aliases']];

        $view['filter'] = [];
        foreach (platform_norm_filter($root, $platform) as $r) {
            $view['filter'][] = rules_viewer_filter_row($r, $ctx);
        }
        $view['groups'] = rules_viewer_group_filter($view['filter'], $view['interfaces']);
        $view['nat'] = rules_viewer_nat($root, $ctx);

        // Rule-bearing MVC sections this viewer does not read.
        $known = ['rules', 'snatrules', 'onetoone', 'general'];
        foreach ($root->xpath('/opnsense/OPNsense/Firewall/Filter/*') ?: [] as $section) {
            $name = $section->getName();
            if (in_array($name, $known, true)) {
                continue;
            }
            $n = isset($section->rule) ? count($section->rule) : 0;
            if ($n > 0) {
                $view['warnings'][] = sprintf('The configuration has %d rule(s) in the <%s> section, which this viewer does not show.',
                                              $n, substr($name, 0, 32));
            }
        }
        if ($platform === 'opnsense' && !$view['filter']) {
            $view['warnings'][] = 'No filter rules were found in either <filter> or <OPNsense><Firewall><Filter><rules>.';
        }
        return $view;
    }
}

if (!function_exists('rules_viewer_interfaces')) {
    /**
     * Interface key => ['label' => description, 'kind' => interface|group|builtin].
     * Config order is kept: it is the order the firewall's own GUI uses.
     */
    function rules_viewer_interfaces(SimpleXMLElement $root): array
    {
        $out = [];
        foreach (platform_norm_interfaces($root) as $key => $if) {
            $out[$key] = ['label' => (string)$if['descr'], 'kind' => 'interface', 'enabled' => (bool)$if['enabled']];
        }
        if (isset($root->ifgroups)) {
            foreach ($root->ifgroups->ifgroupentry as $g) {
                $name = platform_xml_text($g, 'ifname');
                if ($name !== null && !isset($out[$name])) {
                    $out[$name] = ['label' => $name . ' (group)', 'kind' => 'group', 'enabled' => true];
                }
            }
        }
        // Interfaces the firewall creates itself, which rules can name but
        // <interfaces> may not list.
        $builtin = ['enc0' => 'IPsec', 'openvpn' => 'OpenVPN', 'wireguard' => 'WireGuard', 'lo0' => 'Loopback',
                    'ipsec' => 'IPsec', 'l2tp' => 'L2TP', 'pppoe' => 'PPPoE server'];
        foreach ($builtin as $key => $label) {
            if (!isset($out[$key])) {
                $out[$key] = ['label' => $label, 'kind' => 'builtin', 'enabled' => true];
            }
        }
        return $out;
    }
}

if (!function_exists('rules_viewer_aliases')) {
    /** Alias name => ['type', 'content' => string[], 'description', 'enabled', 'source']. */
    function rules_viewer_aliases(SimpleXMLElement $root, string $platform): array
    {
        $out = [];
        foreach (platform_norm_aliases($root, $platform) as $a) {
            $name = (string)($a['name'] ?? '');
            if ($name === '' || isset($out[$name])) {
                continue;
            }
            $content = $a['content'];
            if ($a['source'] === 'mvc' && count($content) === 1 && str_contains($content[0], ',')) {
                // Some MVC alias types store a comma separated list.
                $content = platform_split_list($content[0], '/\s*,\s*/');
            }
            $out[$name] = [
                'type'        => (string)($a['type'] ?? ''),
                'content'     => array_values($content),
                'description' => (string)($a['description'] ?? ''),
                'enabled'     => (bool)$a['enabled'],
                'source'      => (string)$a['source'],
                'url'         => (string)($a['platform_fields']['url'] ?? ''),
            ];
        }
        ksort($out, SORT_NATURAL | SORT_FLAG_CASE);
        return $out;
    }
}

if (!function_exists('rules_viewer_alias_members')) {
    /**
     * An alias's entries with nested aliases expanded (depth-bounded, cycle safe).
     * @return string[]
     */
    function rules_viewer_alias_members(string $name, array $aliases, int $depth = 0, array $seen = []): array
    {
        if (!isset($aliases[$name]) || $depth > 5 || isset($seen[$name])) {
            return [];
        }
        $seen[$name] = true;
        $out = [];
        foreach ($aliases[$name]['content'] as $entry) {
            if (isset($aliases[$entry]) && !isset($seen[$entry])) {
                foreach (rules_viewer_alias_members($entry, $aliases, $depth + 1, $seen) as $m) {
                    $out[] = $m;
                }
            } else {
                $out[] = $entry;
            }
        }
        return array_values(array_unique($out));
    }
}

if (!function_exists('rules_viewer_iface_label')) {
    function rules_viewer_iface_label(string $key, array $interfaces): string
    {
        if ($key === RULES_VIEWER_FLOATING) {
            return 'Floating';
        }
        return $interfaces[$key]['label'] ?? $key;
    }
}

if (!function_exists('rules_viewer_net_token')) {
    /**
     * One address/network value as a display token.
     * @return array{raw:string, label:string, alias:bool}
     */
    function rules_viewer_net_token(string $raw, array $ctx): array
    {
        $raw = trim($raw);
        $lower = strtolower($raw);
        if ($raw === '' || $lower === 'any') {
            return ['raw' => 'any', 'label' => 'any', 'alias' => false];
        }
        if ($lower === '(self)' || $lower === 'self' || $lower === 'this firewall') {
            return ['raw' => $raw, 'label' => 'This firewall', 'alias' => false];
        }
        if (isset($ctx['aliases'][$raw])) {
            return ['raw' => $raw, 'label' => $raw, 'alias' => true];
        }
        $ifs = $ctx['interfaces'];
        if (isset($ifs[$raw])) {
            return ['raw' => $raw, 'label' => $ifs[$raw]['label'] . ' net', 'alias' => false];
        }
        if (str_ends_with($raw, 'ip') && isset($ifs[substr($raw, 0, -2)])) {
            return ['raw' => $raw, 'label' => $ifs[substr($raw, 0, -2)]['label'] . ' address', 'alias' => false];
        }
        return ['raw' => $raw, 'label' => $raw, 'alias' => false];
    }
}

if (!function_exists('rules_viewer_port_token')) {
    /** @return array{raw:string, label:string, alias:bool} */
    function rules_viewer_port_token(string $raw, array $ctx): array
    {
        $raw = trim($raw);
        if (isset($ctx['aliases'][$raw])) {
            return ['raw' => $raw, 'label' => $raw, 'alias' => true];
        }
        return ['raw' => $raw, 'label' => $raw, 'alias' => false];
    }
}

if (!function_exists('rules_viewer_endpoint')) {
    /**
     * @param string|null $net  Raw value (MVC allows a comma separated list)
     * @return array{not:bool, nets:array, ports:array, text:string}
     */
    function rules_viewer_endpoint(?string $net, ?string $port, bool $not, array $ctx): array
    {
        $nets = [];
        foreach (platform_split_list($net ?? 'any', '/\s*,\s*/') ?: ['any'] as $v) {
            $nets[] = rules_viewer_net_token($v, $ctx);
        }
        $ports = [];
        foreach (platform_split_list($port, '/\s*,\s*/') as $v) {
            $ports[] = rules_viewer_port_token($v, $ctx);
        }
        $text = ($not ? '! ' : '') . implode(', ', array_column($nets, 'label'));
        return ['not' => $not, 'nets' => $nets, 'ports' => $ports, 'text' => $text,
                'port_text' => $ports ? implode(', ', array_column($ports, 'label')) : ''];
    }
}

if (!function_exists('rules_viewer_filter_row')) {
    function rules_viewer_filter_row(array $r, array $ctx): array
    {
        $ifaces = $r['interface'];
        $key = ($r['floating'] || count($ifaces) !== 1) ? RULES_VIEWER_FLOATING : $ifaces[0];
        $src = rules_viewer_endpoint($r['source']['net'] ?? 'any', $r['source']['port'] ?? null, (bool)($r['source']['not'] ?? false), $ctx);
        $dst = rules_viewer_endpoint($r['destination']['net'] ?? 'any', $r['destination']['port'] ?? null, (bool)($r['destination']['not'] ?? false), $ctx);
        $labels = array_map(fn($i) => rules_viewer_iface_label($i, $ctx['interfaces']), $ifaces);
        return [
            'kind'        => 'filter',
            'section'     => $r['section'],
            'position'    => (int)$r['order'] + 1,
            'sequence'    => $r['section'] === 'mvc' ? (int)($r['sequence'] ?? 0) : null,
            'id'          => (string)$r['id'],
            'group'       => $key,
            'interfaces'  => $ifaces,
            'interface_text' => ($r['interface_not'] ? 'not ' : '') . ($labels ? implode(', ', $labels) : 'any'),
            'action'      => strtolower((string)$r['action']),
            'enabled'     => (bool)$r['enabled'],
            'quick'       => (bool)$r['quick'],
            'direction'   => (string)$r['direction'],
            'ipprotocol'  => (string)$r['ipprotocol'],
            'protocol'    => (string)$r['protocol'],
            'source'      => $src,
            'destination' => $dst,
            'log'         => (bool)$r['log'],
            'gateway'     => (string)($r['gateway'] ?? ''),
            'description' => (string)($r['description'] ?? ''),
        ];
    }
}

if (!function_exists('rules_viewer_explain')) {
    /**
     * One plain sentence on where a filter rule sits and what it does when it matches (provider-contract/1 read-only
     * slice): its section, position and sequence, floating or interface scope, quick (first match wins) or not (last
     * match wins), direction, action, logging, and whether it is evaluated at all. From the stored backup only.
     */
    function rules_viewer_explain(array $row, string $platform): string
    {
        $section = $row['section'] === 'mvc'
            ? sprintf('Rule %d of the current (MVC) rules, sequence %d', (int)$row['position'], (int)$row['sequence'])
            : sprintf('Rule %d of the legacy <filter> rules', (int)$row['position']);
        $scope = $row['group'] === RULES_VIEWER_FLOATING
            ? sprintf('floating on %s, direction %s', $row['interface_text'], $row['direction'] !== '' ? $row['direction'] : 'any')
            : sprintf('on %s, inbound', $row['interface_text']);
        if ($platform === 'pfsense') {
            $scope .= $row['group'] === RULES_VIEWER_FLOATING ? ' (pfSense evaluates floating rules before interface rules)' : '';
        }
        $match = $row['quick'] ? 'the first matching rule decides (quick)' : 'not quick: a later matching rule overrides it (last match wins)';
        $verb = match ($row['action']) {
            'pass' => 'passes', 'block' => 'blocks (drops)', 'reject' => 'rejects', default => $row['action'],
        };
        $out = sprintf('%s; %s; %s; a match %s the traffic%s.', $section, $scope, $match, $verb, $row['log'] ? ' and is logged' : '');
        if (!$row['enabled']) {
            $out .= ' Disabled: the firewall does not evaluate it.';
        }
        return $out;
    }
}

if (!function_exists('rules_viewer_group_filter')) {
    /**
     * Group filter rules for display: Floating first, then interface groups,
     * then interfaces in configuration order, then anything unknown. Within a
     * group the MVC section precedes the legacy one, each in its own order.
     *
     * @return array<string, array{label:string, rules:array}>
     */
    function rules_viewer_group_filter(array $rows, array $interfaces): array
    {
        $order = [RULES_VIEWER_FLOATING => 0];
        $i = 1;
        foreach ($interfaces as $key => $if) {
            if ($if['kind'] === 'group') {
                $order[$key] = $i++;
            }
        }
        foreach ($interfaces as $key => $if) {
            if (!isset($order[$key])) {
                $order[$key] = $i++;
            }
        }
        $groups = [];
        foreach ($rows as $row) {
            $groups[$row['group']][] = $row;
        }
        uksort($groups, fn($a, $b) => [$order[$a] ?? PHP_INT_MAX, $a] <=> [$order[$b] ?? PHP_INT_MAX, $b]);
        $out = [];
        foreach ($groups as $key => $list) {
            usort($list, fn($a, $b) => [$a['section'] === 'mvc' ? 0 : 1, $a['position']] <=> [$b['section'] === 'mvc' ? 0 : 1, $b['position']]);
            $out[$key] = ['label' => rules_viewer_iface_label((string)$key, $interfaces), 'rules' => $list];
        }
        return $out;
    }
}

if (!function_exists('rules_viewer_rule_id')) {
    /** A NAT rule's native identity for rule records (inc/rule_lifecycle.php): its uuid, else a pfSense tracker, else ''. */
    function rules_viewer_rule_id(SimpleXMLElement $r): string
    {
        $uuid = (string)($r['uuid'] ?? '');
        return $uuid !== '' ? $uuid : (string)(platform_xml_text($r, 'tracker') ?? '');
    }
}

if (!function_exists('rules_viewer_nat')) {
    function rules_viewer_nat(SimpleXMLElement $root, array $ctx): array
    {
        $nat = ['port_forwards' => [], 'outbound' => ['mode' => null, 'rules' => []], 'one_to_one' => []];
        $ifLabel = fn(?string $v) => implode(', ', array_map(fn($i) => rules_viewer_iface_label($i, $ctx['interfaces']),
                                                              platform_split_list($v))) ?: 'any';

        if (isset($root->nat)) {
            // Port forwards. OPNsense 26.x writes a <sequence>; pfSense uses document order.
            $rows = [];
            $doc = 0;
            foreach ($root->nat->rule as $r) {
                $src = platform_legacy_endpoint($r->source ?? null);
                $dst = platform_legacy_endpoint($r->destination ?? null);
                $rows[] = [
                    'kind'        => 'port_forward',
                    'section'     => 'legacy',
                    'sort'        => [(int)platform_xml_text($r, 'sequence', '0'), $doc++],
                    'id'          => rules_viewer_rule_id($r),
                    'enabled'     => !platform_xml_flag($r, 'disabled'),
                    'interface_text' => $ifLabel(platform_xml_text($r, 'interface')),
                    'interfaces'  => platform_split_list(platform_xml_text($r, 'interface')),
                    'ipprotocol'  => (string)platform_xml_text($r, 'ipprotocol', 'inet'),
                    'protocol'    => (string)platform_xml_text($r, 'protocol', 'any'),
                    'source'      => rules_viewer_endpoint($src['net'], $src['port'], $src['not'], $ctx),
                    'destination' => rules_viewer_endpoint($dst['net'], $dst['port'], $dst['not'], $ctx),
                    'target'      => rules_viewer_endpoint(platform_xml_text($r, 'target'), platform_xml_text($r, 'local-port'), false, $ctx),
                    'nordr'       => platform_xml_flag($r, 'nordr'),
                    'description' => (string)platform_xml_text($r, 'descr', ''),
                ];
            }
            usort($rows, fn($a, $b) => $a['sort'] <=> $b['sort']);
            foreach ($rows as $i => $row) {
                unset($row['sort']);
                $row['position'] = $i + 1;
                $nat['port_forwards'][] = $row;
            }

            if (isset($root->nat->outbound)) {
                $nat['outbound']['mode'] = platform_xml_text($root->nat->outbound, 'mode', 'automatic');
                $i = 0;
                foreach ($root->nat->outbound->rule as $r) {
                    $src = platform_legacy_endpoint($r->source ?? null);
                    $dst = platform_legacy_endpoint($r->destination ?? null);
                    $nat['outbound']['rules'][] = [
                        'kind'        => 'outbound',
                        'section'     => 'legacy',
                        'position'    => ++$i,
                        'id'          => rules_viewer_rule_id($r),
                        'enabled'     => !platform_xml_flag($r, 'disabled'),
                        'interface_text' => $ifLabel(platform_xml_text($r, 'interface')),
                        'interfaces'  => platform_split_list(platform_xml_text($r, 'interface')),
                        'protocol'    => (string)platform_xml_text($r, 'protocol', 'any'),
                        'source'      => rules_viewer_endpoint($src['net'], platform_xml_text($r, 'sourceport') ?? $src['port'], $src['not'], $ctx),
                        'destination' => rules_viewer_endpoint($dst['net'], platform_xml_text($r, 'dstport') ?? $dst['port'], $dst['not'], $ctx),
                        'target'      => rules_viewer_endpoint(platform_xml_text($r, 'target') ?? 'interface address', platform_xml_text($r, 'natport'), false, $ctx),
                        'nonat'       => platform_xml_flag($r, 'nonat'),
                        'description' => (string)platform_xml_text($r, 'descr', ''),
                    ];
                }
            }

            $i = 0;
            foreach ($root->nat->onetoone as $r) {
                $src = platform_legacy_endpoint($r->source ?? null);
                $dst = platform_legacy_endpoint($r->destination ?? null);
                $nat['one_to_one'][] = [
                    'kind'        => 'one_to_one',
                    'section'     => 'legacy',
                    'position'    => ++$i,
                    'id'          => rules_viewer_rule_id($r),
                    'enabled'     => !platform_xml_flag($r, 'disabled'),
                    'interface_text' => $ifLabel(platform_xml_text($r, 'interface')),
                    'interfaces'  => platform_split_list(platform_xml_text($r, 'interface')),
                    'external'    => (string)platform_xml_text($r, 'external', ''),
                    'internal'    => rules_viewer_endpoint($src['net'], null, $src['not'], $ctx),
                    'destination' => rules_viewer_endpoint($dst['net'], null, $dst['not'], $ctx),
                    'type'        => (string)platform_xml_text($r, 'type', 'binat'),
                    'description' => (string)platform_xml_text($r, 'descr', ''),
                ];
            }
        }

        // OPNsense MVC outbound NAT (Firewall > NAT > Source NAT).
        $mvc = [];
        foreach ($root->xpath('/opnsense/OPNsense/Firewall/Filter/snatrules/rule') ?: [] as $doc => $r) {
            $mvc[] = [
                'kind'        => 'outbound',
                'section'     => 'mvc',
                'sort'        => [(int)platform_xml_text($r, 'sequence', '0'), $doc],
                'id'          => rules_viewer_rule_id($r),
                'enabled'     => platform_xml_bool01($r, 'enabled', true),
                'interface_text' => $ifLabel(platform_xml_text($r, 'interface')),
                'interfaces'  => platform_split_list(platform_xml_text($r, 'interface')),
                'protocol'    => (string)platform_xml_text($r, 'protocol', 'any'),
                'source'      => rules_viewer_endpoint(platform_xml_text($r, 'source_net', 'any'), platform_xml_text($r, 'source_port'),
                                                       platform_xml_bool01($r, 'source_not'), $ctx),
                'destination' => rules_viewer_endpoint(platform_xml_text($r, 'destination_net', 'any'), platform_xml_text($r, 'destination_port'),
                                                       platform_xml_bool01($r, 'destination_not'), $ctx),
                'target'      => rules_viewer_endpoint(platform_xml_text($r, 'target') ?? 'interface address', platform_xml_text($r, 'target_port'), false, $ctx),
                'nonat'       => platform_xml_bool01($r, 'nonat'),
                'description' => (string)platform_xml_text($r, 'description', ''),
            ];
        }
        usort($mvc, fn($a, $b) => $a['sort'] <=> $b['sort']);
        foreach ($mvc as $i => $row) {
            unset($row['sort']);
            $row['position'] = $i + 1;
            $nat['outbound']['rules'][] = $row;
        }

        // OPNsense MVC 1:1 NAT.
        $mvc = [];
        foreach ($root->xpath('/opnsense/OPNsense/Firewall/Filter/onetoone/rule') ?: [] as $doc => $r) {
            $mvc[] = [
                'kind'        => 'one_to_one',
                'section'     => 'mvc',
                'sort'        => [(int)platform_xml_text($r, 'sequence', '0'), $doc],
                'id'          => rules_viewer_rule_id($r),
                'enabled'     => platform_xml_bool01($r, 'enabled', true),
                'interface_text' => $ifLabel(platform_xml_text($r, 'interface')),
                'interfaces'  => platform_split_list(platform_xml_text($r, 'interface')),
                'external'    => (string)platform_xml_text($r, 'external', ''),
                'internal'    => rules_viewer_endpoint(platform_xml_text($r, 'source_net', 'any'), null, platform_xml_bool01($r, 'source_not'), $ctx),
                'destination' => rules_viewer_endpoint(platform_xml_text($r, 'destination_net', 'any'), null, platform_xml_bool01($r, 'destination_not'), $ctx),
                'type'        => (string)platform_xml_text($r, 'type', 'binat'),
                'description' => (string)platform_xml_text($r, 'description', ''),
            ];
        }
        usort($mvc, fn($a, $b) => $a['sort'] <=> $b['sort']);
        foreach ($mvc as $i => $row) {
            unset($row['sort']);
            $row['position'] = $i + 1;
            $nat['one_to_one'][] = $row;
        }

        return $nat;
    }
}

if (!function_exists('rules_viewer_row_text')) {
    /** Everything a text search can match in a row, lower-cased. */
    function rules_viewer_row_text(array $row, array $aliases): string
    {
        $parts = [$row['description'] ?? '', $row['interface_text'] ?? '', $row['action'] ?? '', $row['protocol'] ?? '',
                  $row['gateway'] ?? '', $row['external'] ?? '', $row['id'] ?? ''];
        foreach (['source', 'destination', 'target', 'internal'] as $k) {
            if (!isset($row[$k])) {
                continue;
            }
            foreach (array_merge($row[$k]['nets'], $row[$k]['ports']) as $t) {
                $parts[] = $t['raw'];
                $parts[] = $t['label'];
                if ($t['alias']) {
                    $parts[] = implode(' ', rules_viewer_alias_members($t['raw'], $aliases));
                }
            }
        }
        return strtolower(implode(' ', $parts));
    }
}

if (!function_exists('rules_viewer_filter_view')) {
    /**
     * Apply the page's interface filter and text search.
     *
     * $iface: '' (all), RULES_VIEWER_FLOATING, or an interface key. NAT rows
     * match an interface when they name it.
     */
    function rules_viewer_filter_view(array $view, string $iface, string $q): array
    {
        $q = strtolower(trim($q));
        $aliases = $view['aliases'];
        $keep = function (array $row, bool $isFilter) use ($iface, $q, $aliases): bool {
            if ($iface !== '') {
                if ($isFilter && $row['group'] !== $iface && !in_array($iface, $row['interfaces'], true)) {
                    return false;
                }
                if (!$isFilter && !in_array($iface, $row['interfaces'], true)) {
                    return false;
                }
            }
            return $q === '' || str_contains(rules_viewer_row_text($row, $aliases), $q);
        };
        $groups = [];
        foreach ($view['groups'] as $key => $g) {
            $rows = array_values(array_filter($g['rules'], fn($r) => $keep($r, true)));
            if ($rows) {
                $groups[$key] = ['label' => $g['label'], 'rules' => $rows];
            }
        }
        $view['groups'] = $groups;
        $view['filter'] = array_values(array_filter($view['filter'], fn($r) => $keep($r, true)));
        $view['nat']['port_forwards'] = array_values(array_filter($view['nat']['port_forwards'], fn($r) => $keep($r, false)));
        $view['nat']['outbound']['rules'] = array_values(array_filter($view['nat']['outbound']['rules'], fn($r) => $keep($r, false)));
        $view['nat']['one_to_one'] = array_values(array_filter($view['nat']['one_to_one'], fn($r) => $keep($r, false)));
        return $view;
    }
}

if (!function_exists('rules_viewer_interface_options')) {
    /** Interface filter choices: only interfaces that carry at least one rule. */
    function rules_viewer_interface_options(array $view): array
    {
        $used = [];
        foreach ($view['filter'] as $r) {
            $used[$r['group']] = true;
            foreach ($r['interfaces'] as $i) {
                $used[$i] = true;
            }
        }
        foreach ([$view['nat']['port_forwards'], $view['nat']['outbound']['rules'], $view['nat']['one_to_one']] as $list) {
            foreach ($list as $r) {
                foreach ($r['interfaces'] as $i) {
                    $used[$i] = true;
                }
            }
        }
        $out = [];
        if (isset($used[RULES_VIEWER_FLOATING])) {
            $out[RULES_VIEWER_FLOATING] = 'Floating';
        }
        foreach ($view['interfaces'] as $key => $if) {
            if (isset($used[$key])) {
                $out[$key] = $if['label'];
            }
        }
        foreach (array_keys($used) as $key) {
            if (!isset($out[$key])) {
                $out[$key] = (string)$key;
            }
        }
        return $out;
    }
}

if (!function_exists('rules_viewer_load')) {
    /**
     * The newest readable configuration backup of a firewall, as a view.
     * Uses the same backup selection as configuration search.
     *
     * @return array view + ['backup' => row|null, 'backup_at' => ?string]
     */
    function rules_viewer_load(int $firewallId): array
    {
        $diag = null;
        $row = drift_latest_backup($firewallId, 500, $diag);
        if ($row === null) {
            return ['ok' => false, 'error' => 'No configuration backup with a readable file exists for this firewall yet.',
                    'backup' => null, 'backup_at' => null, 'diag' => $diag];
        }
        $loaded = drift_load_backup_xml((int)$row['id']);
        if (!$loaded['ok']) {
            return ['ok' => false, 'error' => $loaded['error'], 'backup' => $row, 'backup_at' => null, 'diag' => $diag];
        }
        $view = rules_viewer_build($loaded['xml']);
        $view['backup'] = $row;
        $view['backup_at'] = $row['uploaded_at'] ?: $row['created_at'];
        $view['diag'] = $diag;
        if (!empty($diag['skipped_unreadable'])) {
            $view['warnings'][] = sprintf('%d newer backup(s) exist but cannot be read by the web server; this view is from an older one.',
                                          (int)$diag['skipped_unreadable']);
        }
        return $view;
    }
}

if (!function_exists('rules_viewer_csv_rows')) {
    /** Flat rows for CSV export: one per filter or NAT rule. */
    function rules_viewer_csv_rows(array $view): array
    {
        $tok = fn(array $ep) => $ep['text'];
        $out = [['kind', 'interface', 'section', 'position', 'enabled', 'action', 'protocol', 'source', 'source_port',
                 'destination', 'destination_port', 'target', 'target_port', 'description']];
        foreach ($view['groups'] as $g) {
            foreach ($g['rules'] as $r) {
                $out[] = ['filter', $g['label'], $r['section'], $r['position'], $r['enabled'] ? 'yes' : 'no', $r['action'],
                          $r['protocol'], $tok($r['source']), $r['source']['port_text'], $tok($r['destination']),
                          $r['destination']['port_text'], $r['gateway'], '', $r['description']];
            }
        }
        foreach ($view['nat']['port_forwards'] as $r) {
            $out[] = ['port_forward', $r['interface_text'], $r['section'], $r['position'], $r['enabled'] ? 'yes' : 'no',
                      $r['nordr'] ? 'no rdr' : 'rdr', $r['protocol'], $tok($r['source']), $r['source']['port_text'],
                      $tok($r['destination']), $r['destination']['port_text'], $r['target']['text'], $r['target']['port_text'], $r['description']];
        }
        foreach ($view['nat']['outbound']['rules'] as $r) {
            $out[] = ['outbound_nat', $r['interface_text'], $r['section'], $r['position'], $r['enabled'] ? 'yes' : 'no',
                      $r['nonat'] ? 'no nat' : 'nat', $r['protocol'], $tok($r['source']), $r['source']['port_text'],
                      $tok($r['destination']), $r['destination']['port_text'], $r['target']['text'], $r['target']['port_text'], $r['description']];
        }
        foreach ($view['nat']['one_to_one'] as $r) {
            $out[] = ['one_to_one_nat', $r['interface_text'], $r['section'], $r['position'], $r['enabled'] ? 'yes' : 'no',
                      $r['type'], '', $tok($r['internal']), '', $tok($r['destination']), '', $r['external'], '', $r['description']];
        }
        return $out;
    }
}

if (!function_exists('rules_viewer_csv_cell')) {
    /** Neutralise spreadsheet formula injection (descriptions are firewall-supplied). */
    function rules_viewer_csv_cell($v): string
    {
        $v = (string)$v;
        if ($v !== '' && strpbrk($v[0], "=+-@\t\r") !== false) {
            $v = "'" . $v;
        }
        return $v;
    }
}

if (!function_exists('rules_viewer_csv')) {
    function rules_viewer_csv(array $view): string
    {
        $fh = fopen('php://temp', 'w+');
        foreach (rules_viewer_csv_rows($view) as $row) {
            fputcsv($fh, array_map('rules_viewer_csv_cell', $row), ',', '"', '\\');
        }
        rewind($fh);
        $csv = (string)stream_get_contents($fh);
        fclose($fh);
        return $csv;
    }
}
