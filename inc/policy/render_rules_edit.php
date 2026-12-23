<?php
/**
 * Policy rendering for the firewall rule editor (roadmap policy.rules_editor).
 *
 * A filter_rule_edit component names ONE operation on ONE filter rule of an OPNsense configuration:
 *
 *   add     a new rule (its uuid is chosen when the edit is made, so planning again finds it), placed at the top or
 *           bottom of its interface group or before/after another rule of that group;
 *   edit    the rule's action, enabled state, interfaces, direction, quick, IP version, protocol, source and destination
 *           (network, negation, port), log and description; nothing else of the rule (gateway, state options,
 *           schedules, tags, categories) is written;
 *   toggle  enabled or disabled;
 *   delete  the rule is removed;
 *   move    the rule is placed at the top or bottom of its group, or before/after another rule of the group.
 *
 * Sections: the current MVC section (OPNsense/Firewall/Filter/rules, rules by uuid, order by <sequence>) and the legacy
 * <filter> section (rules by uuid attribute, or tracker:N when a rule has none; order is document order). OPNManager's
 * own rules (descriptions carrying an [opnmgr:...] marker) are never edited here: they belong to their template.
 *
 * The planner refuses (plan error) when the rule is not in the configuration being planned, when its reference is
 * ambiguous, when it is an OPNManager-managed rule, when it is on another firewall, or when the parts of the rule the
 * operation does not set changed after the edit was made (a fingerprint recorded at edit time). Every value is checked
 * against the configuration being planned: interfaces and aliases must exist there, protocols, ports and addresses are
 * validated (filter_var / inet_pton through policy_valid_ip and policy_valid_cidr).
 *
 * Anti-lockout: the manager's management path (policy_manager_source_ips to the firewall on TCP 22, 80, 443 and the
 * firewall's configured web GUI and SSH ports, and the firewall to the manager on TCP 443) is evaluated for every
 * interface before and after the change, with pf's order (floating, interface groups, interfaces; quick and
 * last-match), OPNsense's implicit anti-lockout rule and default deny. Values that cannot be resolved (URL tables,
 * unknown aliases, addresses assigned by DHCP) count as "might match". A change that turns a verdict that could pass
 * into one that could block is a blocker. Without configured manager addresses only description and log edits pass.
 *
 * Planning again on the configuration it produced changes nothing (read-back verification): an added rule is found by
 * its uuid, an edit or toggle that is already in place is "unchanged", a deleted rule that is gone is "unchanged",
 * and a move whose placement already holds is "unchanged".
 */

if (!defined('POLICY_RULE_EDIT_FLOATING')) {
    define('POLICY_RULE_EDIT_FLOATING', '__floating__');
}

if (!function_exists('policy_rule_edit_ops')) {
    function policy_rule_edit_ops(): array
    {
        return ['add', 'edit', 'toggle', 'delete', 'move'];
    }

    /** Canonical protocol => [MVC spelling, legacy spelling]. */
    function policy_rule_edit_protocols(): array
    {
        return ['any' => ['any', ''], 'tcp' => ['TCP', 'tcp'], 'udp' => ['UDP', 'udp'], 'tcp/udp' => ['TCP/UDP', 'tcp/udp'],
                'icmp' => ['ICMP', 'icmp'], 'ipv6-icmp' => ['IPV6-ICMP', 'ipv6-icmp'], 'esp' => ['ESP', 'esp'], 'ah' => ['AH', 'ah'],
                'gre' => ['GRE', 'gre']];
    }

    /** Fields an edit sets, per section (storage names). Everything else of a rule is its identity. */
    function policy_rule_edit_editable(string $section): array
    {
        return $section === 'mvc'
            ? ['enabled', 'action', 'quick', 'interface', 'interfacenot', 'direction', 'ipprotocol', 'protocol', 'source_net', 'source_not',
               'source_port', 'destination_net', 'destination_not', 'destination_port', 'log', 'description']
            : ['type', 'interface', 'ipprotocol', 'protocol', 'floating', 'quick', 'direction', 'source', 'destination', 'log', 'disabled', 'enabled', 'descr'];
    }

    /** A rule reference: a uuid attribute, or tracker:N for a legacy rule without one. */
    function policy_rule_edit_ref_ok(string $section, string $ref): bool
    {
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $ref)) {
            return true;
        }
        return $section === 'legacy' && (bool)preg_match('/^tracker:\d{1,12}$/', $ref);
    }

    function policy_rule_edit_container(DOMElement $root, string $section): ?DOMElement
    {
        return $section === 'mvc' ? policy_dom_path($root, 'OPNsense/Firewall/Filter/rules') : policy_dom_child($root, 'filter');
    }

    function policy_rule_edit_node_ref(DOMElement $n, string $section): string
    {
        $u = $n->getAttribute('uuid');
        if ($u !== '' && policy_rule_edit_ref_ok('mvc', $u)) {
            return $u;
        }
        $t = (string)policy_dom_text($n, 'tracker');
        return $section === 'legacy' && ctype_digit($t) && strlen($t) <= 12 ? 'tracker:' . $t : '';
    }

    /**
     * The rules of a section in evaluation order: [['node', 'ref', 'seq']]. MVC by <sequence> then document order,
     * legacy in document order.
     */
    function policy_rule_edit_nodes(DOMElement $root, string $section): array
    {
        $c = policy_rule_edit_container($root, $section);
        $out = [];
        foreach ($c ? policy_dom_children($c, 'rule') : [] as $i => $n) {
            $out[] = ['node' => $n, 'ref' => policy_rule_edit_node_ref($n, $section), 'seq' => (int)policy_dom_text($n, 'sequence'), 'doc' => $i];
        }
        if ($section === 'mvc') {
            usort($out, fn($a, $b) => [$a['seq'], $a['doc']] <=> [$b['seq'], $b['doc']]);
        }
        return $out;
    }

    /** @return array{node:?DOMElement, count:int} */
    function policy_rule_edit_find(DOMElement $root, string $section, string $ref): array
    {
        $hits = array_values(array_filter(policy_rule_edit_nodes($root, $section), fn($r) => $r['ref'] !== '' && $r['ref'] === $ref));
        return ['node' => count($hits) === 1 ? $hits[0]['node'] : null, 'count' => count($hits)];
    }

    /** Legacy presence flag (<log/>, <disabled>1</disabled>): set unless the text says otherwise. */
    function policy_rule_edit_flag(DOMElement $n, string $child): bool
    {
        $c = policy_dom_child($n, $child);
        return $c !== null && in_array(strtolower(trim($c->textContent)), ['', '1', 'yes', 'on', 'true'], true);
    }

    /** Set or clear a legacy presence flag, whatever spelling it had (<x/>, <x>1</x>, <x>0</x>). */
    function policy_rule_edit_set_flag(DOMElement $n, string $child, bool $on): void
    {
        if ($c = policy_dom_child($n, $child)) { policy_dom_remove($c); }
        if ($on) {
            $e = $n->ownerDocument->createElement($child);
            $e->appendChild($n->ownerDocument->createTextNode('1'));
            policy_dom_insert($n, $e);
        }
    }

    /** A legacy <source>/<destination> block as {net, not, port}. */
    function policy_rule_edit_legacy_ep(?DOMElement $e): array
    {
        if ($e === null) {
            return ['net' => 'any', 'not' => false, 'port' => ''];
        }
        $net = trim((string)policy_dom_text($e, 'network'));
        if ($net === '') { $net = trim((string)policy_dom_text($e, 'address')); }
        return ['net' => $net === '' ? 'any' : $net, 'not' => policy_rule_edit_flag($e, 'not') && trim((string)policy_dom_text($e, 'not')) !== '0',
                'port' => trim((string)policy_dom_text($e, 'port'))];
    }

    /**
     * What a rule means, independent of the section's storage: the shape edits are expressed in.
     * @return array{enabled:bool, action:string, interfaces:string[], interfacenot:bool, floating:bool, quick:bool, direction:string,
     *               ipprotocol:string, protocol:string, source:array, destination:array, log:bool, description:string, gateway:string,
     *               managed:bool, group:string}
     */
    function policy_rule_edit_read(DOMElement $n, string $section): array
    {
        $t = fn(string $f, string $d = '') => ($x = policy_dom_text($n, $f)) === null ? $d : trim($x);
        $ifs = array_values(array_filter(array_map('trim', explode(',', $t('interface'))), fn($v) => $v !== ''));
        if ($section === 'mvc') {
            $v = ['enabled' => $t('enabled', '1') !== '0', 'action' => strtolower($t('action', 'pass')) ?: 'pass', 'interfaces' => $ifs,
                  'interfacenot' => $t('interfacenot') === '1', 'floating' => count($ifs) !== 1, 'quick' => $t('quick', '1') !== '0',
                  'direction' => strtolower($t('direction', 'in')) ?: 'in', 'ipprotocol' => $t('ipprotocol', 'inet') ?: 'inet',
                  'protocol' => strtolower($t('protocol', 'any')) ?: 'any',
                  'source' => ['net' => $t('source_net', 'any') ?: 'any', 'not' => $t('source_not') === '1', 'port' => $t('source_port')],
                  'destination' => ['net' => $t('destination_net', 'any') ?: 'any', 'not' => $t('destination_not') === '1', 'port' => $t('destination_port')],
                  'log' => $t('log') === '1', 'description' => (string)policy_dom_text($n, 'description')];
        } else {
            $floating = policy_rule_edit_flag($n, 'floating') && $t('floating') !== 'no';
            $v = ['enabled' => !(policy_rule_edit_flag($n, 'disabled') && $t('disabled') !== '0') && $t('enabled', '1') !== '0',
                  'action' => strtolower($t('type', 'pass')) ?: 'pass', 'interfaces' => $ifs, 'interfacenot' => false, 'floating' => $floating,
                  'quick' => $floating ? policy_rule_edit_flag($n, 'quick') && $t('quick') !== 'no' : true,
                  'direction' => strtolower($t('direction', $floating ? 'any' : 'in')) ?: ($floating ? 'any' : 'in'),
                  'ipprotocol' => $t('ipprotocol', 'inet') ?: 'inet', 'protocol' => strtolower($t('protocol', 'any')) ?: 'any',
                  'source' => policy_rule_edit_legacy_ep(policy_dom_child($n, 'source')),
                  'destination' => policy_rule_edit_legacy_ep(policy_dom_child($n, 'destination')),
                  'log' => policy_rule_edit_flag($n, 'log'), 'description' => (string)policy_dom_text($n, 'descr')];
        }
        $v['gateway'] = $t('gateway');
        $v['managed'] = stripos($v['description'], '[opnmgr:') !== false;
        $v['group'] = $v['floating'] || $v['interfacenot'] ? POLICY_RULE_EDIT_FLOATING : ($ifs[0] ?? POLICY_RULE_EDIT_FLOATING);
        return $v;
    }

    /** Canonical form of a rule node without the excluded children (recursively, attributes included). */
    function policy_rule_edit_canonical(DOMElement $n, array $exclude = []): array
    {
        $out = ['@' => []];
        foreach ($n->attributes ?? [] as $a) { $out['@'][$a->nodeName] = $a->nodeValue; }
        ksort($out['@']);
        foreach (policy_dom_children($n) as $c) {
            if (in_array($c->nodeName, $exclude, true)) { continue; }
            $out[$c->nodeName][] = policy_dom_children($c) ? policy_rule_edit_canonical($c) : trim($c->textContent);
        }
        ksort($out);
        return $out;
    }

    /**
     * What must not have changed between the edit and the plan, per operation: for an edit, everything it does not set;
     * for a toggle, everything but the enabled state; for a delete or move, the whole rule. The position never counts.
     */
    function policy_rule_edit_fingerprint(DOMElement $n, string $section, string $op): string
    {
        $exclude = ['sequence'];
        if ($op === 'edit') {
            $exclude = array_merge($exclude, policy_rule_edit_editable($section));
        } elseif ($op === 'toggle') {
            $exclude = array_merge($exclude, $section === 'mvc' ? ['enabled'] : ['disabled', 'enabled']);
        }
        return hash('sha256', json_encode(policy_rule_edit_canonical($n, $exclude), JSON_UNESCAPED_SLASHES));
    }

    // -----------------------------------------------------------------------------------------------------------------
    // What the configuration offers: interfaces, aliases, addresses
    // -----------------------------------------------------------------------------------------------------------------

    /**
     * Interfaces (with their addresses), groups, aliases and management ports of a configuration.
     * @return array{interfaces:array, groups:array, builtin:array, aliases:array, unknown_addrs:bool, ports:int[], antilockout:?string}
     */
    function policy_rule_edit_env(DOMElement $root): array
    {
        $env = ['interfaces' => [], 'groups' => [], 'builtin' => [], 'aliases' => [], 'unknown_addrs' => false, 'ports' => [22, 80, 443], 'antilockout' => null];
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $nets = [];
                foreach ([['ipaddr', 'subnet'], ['ipaddrv6', 'subnetv6']] as [$a, $b]) {
                    $ip = trim((string)policy_dom_text($i, $a));
                    $bits = trim((string)policy_dom_text($i, $b));
                    if ($ip === '') { continue; }
                    if (policy_valid_ip($ip) && ctype_digit($bits)) {
                        $nets[] = [$ip, (int)$bits];
                    } else {
                        $env['unknown_addrs'] = true;   // dhcp, pppoe, track6 ...: the address is not in the configuration
                    }
                }
                $env['interfaces'][$i->nodeName] = ['descr' => (string)policy_dom_text($i, 'descr'), 'nets' => $nets];
            }
        }
        if ($vips = policy_dom_child($root, 'virtualip')) {
            foreach (policy_dom_children($vips, 'vip') as $vip) {
                $ip = trim((string)policy_dom_text($vip, 'subnet'));
                $if = trim((string)policy_dom_text($vip, 'interface'));
                $bits = trim((string)policy_dom_text($vip, 'subnet_bits'));
                if (policy_valid_ip($ip) && isset($env['interfaces'][$if])) {
                    $env['interfaces'][$if]['nets'][] = [$ip, ctype_digit($bits) ? (int)$bits : (str_contains($ip, ':') ? 128 : 32)];
                }
            }
        }
        if ($g = policy_dom_child($root, 'ifgroups')) {
            foreach (policy_dom_children($g, 'ifgroupentry') as $e) {
                $name = trim((string)policy_dom_text($e, 'ifname'));
                if ($name !== '') {
                    $env['groups'][$name] = array_values(array_filter(preg_split('/[\s,]+/', (string)policy_dom_text($e, 'members')) ?: [], fn($v) => $v !== ''));
                }
            }
        }
        // Interfaces the firewall creates for a configured feature; rules may name them although <interfaces> does not.
        $features = ['enc0' => policy_dom_path($root, 'OPNsense/Swanctl') ?? policy_dom_child($root, 'ipsec'),
                     'openvpn' => policy_dom_path($root, 'OPNsense/OpenVPN/Instances') ?? policy_dom_child($root, 'openvpn'),
                     'wireguard' => policy_dom_path($root, 'OPNsense/wireguard')];
        foreach ($features as $k => $node) {
            if ($node !== null && !isset($env['interfaces'][$k])) { $env['builtin'][$k] = true; }
        }
        foreach (['mvc', 'legacy'] as $d) {
            $info = policy_alias_nodes($root, $d);
            foreach ($info['nodes'] as $a) {
                $name = trim((string)policy_dom_text($a, 'name'));
                if ($name === '' || isset($env['aliases'][$name])) { continue; }
                $raw = (string)policy_dom_text($a, $info['content']);
                $env['aliases'][$name] = ['type' => strtolower(trim((string)policy_dom_text($a, 'type'))),
                                          'content' => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', $raw) ?: []), fn($v) => $v !== ''))];
            }
        }
        foreach (['system/webgui/port', 'system/ssh/port'] as $p) {
            $v = trim((string)(($n = policy_dom_path($root, $p)) ? $n->textContent : ''));
            if (ctype_digit($v) && (int)$v >= 1 && (int)$v <= 65535) { $env['ports'][] = (int)$v; }
        }
        $env['ports'] = array_values(array_unique($env['ports']));
        // OPNsense's implicit anti-lockout rule: on LAN (or WAN when there is no LAN), unless switched off.
        if (policy_dom_path($root, 'system/webgui/noantilockout') === null) {
            $env['antilockout'] = isset($env['interfaces']['lan']) ? 'lan' : (count($env['interfaces']) === 1 && isset($env['interfaces']['wan']) ? 'wan' : null);
        }
        return $env;
    }

    /** Whether an interface key can be named by a rule in this configuration. */
    function policy_rule_edit_iface_known(string $k, array $env): bool
    {
        return isset($env['interfaces'][$k]) || isset($env['groups'][$k]) || isset($env['builtin'][$k]);
    }

    /** Address field: any, (self), an interface net, an interface address (<if>ip), an alias, an IP or network-aligned CIDR. */
    function policy_rule_edit_net_error(string $v, string $what, array $env, string $ipproto): ?string
    {
        if ($v === 'any' || $v === '(self)') {
            return null;
        }
        if (policy_rule_edit_iface_known($v, $env) || (str_ends_with($v, 'ip') && isset($env['interfaces'][substr($v, 0, -2)]))) {
            return null;
        }
        if (isset($env['aliases'][$v])) {
            return $env['aliases'][$v]['type'] === 'port' ? "{$what}: '{$v}' is a port alias, not an address alias" : null;
        }
        if (policy_valid_ip($v) || policy_valid_cidr($v)) {
            $v6 = str_contains($v, ':');
            if (($ipproto === 'inet' && $v6) || ($ipproto === 'inet6' && !$v6)) {
                return "{$what}: '{$v}' is IPv" . ($v6 ? '6' : '4') . ' but the rule is for IPv' . ($v6 ? '4' : '6') . ' only';
            }
            return null;
        }
        if (preg_match('#^[0-9a-fA-F:.]+/\d{1,3}$#', $v)) {
            return "{$what}: '{$v}' is not a network-aligned CIDR";
        }
        return "{$what}: '{$v}' is not any, this firewall, an interface network or address, an alias of this firewall, an IP address or a network";
    }

    /** Port field: empty, a port, a range N-M, or a port alias of this firewall. */
    function policy_rule_edit_port_error(string $v, string $what, array $env): ?string
    {
        if ($v === '' || policy_valid_port($v)) {
            return null;
        }
        if (isset($env['aliases'][$v])) {
            return $env['aliases'][$v]['type'] === 'port' ? null : "{$what}: '{$v}' is not a port alias";
        }
        return "{$what}: '{$v}' is not a port (1-65535), a range like 8000-8080 or a port alias of this firewall";
    }

    /**
     * Server-side validation of a rule's values against the configuration. A value equal to the rule's current value is
     * accepted as it is (a rule may already name something this editor would not offer, such as a built-in alias).
     * @return string[]
     */
    function policy_rule_edit_check_values(array $v, array $env, ?array $cur, string $section): array
    {
        $e = [];
        $same = fn(string $k) => $cur !== null && ($cur[$k] ?? null) === ($v[$k] ?? null);
        if (!in_array($v['action'] ?? '', ['pass', 'block', 'reject'], true)) { $e[] = 'Action: pass, block or reject'; }
        $ifs = (array)($v['interfaces'] ?? []);
        if (!$ifs) { $e[] = 'Interfaces: choose at least one interface'; }
        if (count($ifs) > 16) { $e[] = 'Interfaces: at most 16'; }
        if (count(array_unique($ifs)) !== count($ifs)) { $e[] = 'Interfaces: an interface is listed twice'; }
        foreach ($ifs as $i) {
            if (!is_string($i) || !preg_match('/^[A-Za-z][A-Za-z0-9_.-]{0,31}$/', $i) || (!policy_rule_edit_iface_known($i, $env) && !($cur !== null && in_array($i, $cur['interfaces'], true)))) {
                $e[] = "Interfaces: '" . (is_string($i) ? $i : '?') . "' is not an interface of this firewall";
            }
        }
        $floating = !empty($v['floating']) || count($ifs) !== 1;
        if ($section === 'mvc' && !empty($v['floating']) && count($ifs) === 1) {
            $e[] = 'Floating: in the current (MVC) section a floating rule names two or more interfaces';
        }
        if (!in_array($v['direction'] ?? '', ['in', 'out', 'any'], true)) { $e[] = 'Direction: in, out or any'; }
        elseif ($v['direction'] === 'any' && !$floating) { $e[] = 'Direction: "any" is only valid on a floating rule'; }
        if (!in_array($v['ipprotocol'] ?? '', ['inet', 'inet6', 'inet46'], true)) { $e[] = 'IP version: IPv4, IPv6 or both'; }
        $proto = (string)($v['protocol'] ?? '');
        if (!isset(policy_rule_edit_protocols()[$proto])) {
            $e[] = 'Protocol: any, TCP, UDP, TCP/UDP, ICMP, IPv6-ICMP, ESP, AH or GRE';
        } elseif ($proto === 'icmp' && ($v['ipprotocol'] ?? '') === 'inet6') {
            $e[] = 'Protocol: ICMP is IPv4; use IPv6-ICMP for an IPv6 rule';
        } elseif ($proto === 'ipv6-icmp' && ($v['ipprotocol'] ?? '') !== 'inet6') {
            $e[] = 'Protocol: IPv6-ICMP needs an IPv6 rule';
        }
        $ports = in_array($proto, ['tcp', 'udp', 'tcp/udp'], true);
        foreach (['source' => 'Source', 'destination' => 'Destination'] as $k => $label) {
            $ep = (array)($v[$k] ?? []);
            $net = (string)($ep['net'] ?? '');
            $curEp = $cur[$k] ?? null;
            if ($net === '' || mb_strlen($net) > 128 || preg_match('/[\s,\x00-\x1f\x7f]/', $net)) {
                $e[] = "{$label}: one value (any, an alias, an interface network, an address or a network)";
            } elseif (!($curEp !== null && $curEp['net'] === $net) && ($err = policy_rule_edit_net_error($net, $label, $env, (string)($v['ipprotocol'] ?? 'inet')))) {
                $e[] = $err;
            }
            $port = (string)($ep['port'] ?? '');
            if ($port !== '' && !$ports) {
                $e[] = "{$label} port: ports need protocol TCP, UDP or TCP/UDP";
            } elseif ($port !== '' && !($curEp !== null && $curEp['port'] === $port) && ($err = policy_rule_edit_port_error($port, "{$label} port", $env))) {
                $e[] = $err;
            }
            if ($net === 'any' && !empty($ep['not'])) { $e[] = "{$label}: \"not any\" would match nothing"; }
        }
        $d = (string)($v['description'] ?? '');
        if (!$same('description')) {
            if (mb_strlen($d) > 255 || preg_match('/[\x00-\x1f\x7f]/', $d)) { $e[] = 'Description: at most 255 printable characters'; }
            if (stripos($d, '[opnmgr:') !== false) { $e[] = "Description: '[opnmgr:' is reserved for rules OPNManager's templates manage"; }
        }
        return array_values(array_unique($e));
    }

    /** One endpoint as text: "! net port p". */
    function policy_rule_edit_ep_text(array $ep): string
    {
        return ($ep['not'] ? '! ' : '') . $ep['net'] . ($ep['port'] !== '' ? ' port ' . $ep['port'] : '');
    }

    /** The values as the before/after preview shows them. */
    function policy_rule_edit_display(array $v): array
    {
        return ['enabled' => $v['enabled'] ? 'yes' : 'no', 'action' => $v['action'],
                'interfaces' => ($v['interfacenot'] ?? false ? 'not ' : '') . implode(', ', $v['interfaces']),
                'floating' => $v['floating'] ? 'yes' : 'no', 'quick' => $v['quick'] ? 'yes' : 'no', 'direction' => $v['direction'],
                'ipprotocol' => $v['ipprotocol'], 'protocol' => $v['protocol'], 'source' => policy_rule_edit_ep_text($v['source']),
                'destination' => policy_rule_edit_ep_text($v['destination']), 'log' => $v['log'] ? 'yes' : 'no', 'description' => $v['description']];
    }

    /** Normalise values from a component (or form) into the shape policy_rule_edit_read() returns. */
    function policy_rule_edit_values(array $r): array
    {
        $ep = fn($x) => ['net' => trim((string)($x['net'] ?? 'any')), 'not' => !empty($x['not']), 'port' => str_replace(':', '-', trim((string)($x['port'] ?? '')))];
        $ifs = array_values(array_map(fn($i) => is_string($i) ? trim($i) : '', (array)($r['interfaces'] ?? [])));
        $floating = !empty($r['floating']) || count($ifs) !== 1;
        return ['enabled' => !empty($r['enabled']), 'action' => strtolower(trim((string)($r['action'] ?? ''))), 'interfaces' => $ifs,
                'interfacenot' => false, 'floating' => $floating, 'quick' => $floating ? !empty($r['quick']) : true,
                'direction' => strtolower(trim((string)($r['direction'] ?? 'in'))), 'ipprotocol' => trim((string)($r['ipprotocol'] ?? 'inet')),
                'protocol' => strtolower(trim((string)($r['protocol'] ?? 'any'))), 'source' => $ep((array)($r['source'] ?? [])),
                'destination' => $ep((array)($r['destination'] ?? [])), 'log' => !empty($r['log']), 'description' => (string)($r['description'] ?? '')];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Writing
    // -----------------------------------------------------------------------------------------------------------------

    /** A legacy endpoint block for values. */
    function policy_rule_edit_legacy_want(array $ep, array $env): array
    {
        $net = $ep['net'];
        $w = match (true) {
            $net === 'any' => ['any' => ''],
            $net === '(self)', policy_rule_edit_iface_known($net, $env),
            str_ends_with($net, 'ip') && isset($env['interfaces'][substr($net, 0, -2)]) => ['network' => $net],
            default => ['address' => $net],
        };
        if ($ep['port'] !== '') { $w['port'] = $ep['port']; }
        if ($ep['not']) { $w['not'] = ''; }
        return $w;
    }

    /**
     * Write values onto a rule node; only logical fields that differ from the node's current meaning are touched.
     * @return array diff [logical field => [from, to]]
     */
    function policy_rule_edit_write(DOMElement $n, string $section, array $v, array $env): array
    {
        $cur = policy_rule_edit_read($n, $section);
        $a = policy_rule_edit_display($cur);
        $b = policy_rule_edit_display($v);
        $diff = [];
        foreach ($b as $k => $to) {
            if ($a[$k] !== $to) { $diff[$k] = [$a[$k], $to]; }
        }
        if (!$diff) {
            return [];
        }
        $proto = policy_rule_edit_protocols()[$v['protocol']];
        if ($section === 'mvc') {
            $set = [];
            if (isset($diff['enabled'])) { $set['enabled'] = $v['enabled'] ? '1' : '0'; }
            if (isset($diff['action'])) { $set['action'] = $v['action']; }
            if (isset($diff['quick'])) { $set['quick'] = $v['quick'] ? '1' : '0'; }
            if (isset($diff['interfaces'])) { $set['interface'] = implode(',', $v['interfaces']); if ($cur['interfacenot']) { $set['interfacenot'] = '0'; } }
            if (isset($diff['direction'])) { $set['direction'] = $v['direction']; }
            if (isset($diff['ipprotocol'])) { $set['ipprotocol'] = $v['ipprotocol']; }
            if (isset($diff['protocol'])) { $set['protocol'] = $proto[0]; }
            foreach (['source', 'destination'] as $s) {
                if (isset($diff[$s])) {
                    $set["{$s}_net"] = $v[$s]['net'];
                    $set["{$s}_not"] = $v[$s]['not'] ? '1' : '0';
                    $set["{$s}_port"] = $v[$s]['port'];
                }
            }
            if (isset($diff['log'])) { $set['log'] = $v['log'] ? '1' : '0'; }
            if (isset($diff['description'])) { $set['description'] = $v['description']; }
            policy_apply_fields($n, $set);
            return $diff;
        }
        $set = [];
        if (isset($diff['enabled'])) {
            policy_rule_edit_set_flag($n, 'disabled', !$v['enabled']);
            if (policy_dom_child($n, 'enabled') !== null) { $set['enabled'] = $v['enabled'] ? '1' : '0'; }
        }
        if (isset($diff['action'])) { $set['type'] = $v['action']; }
        if (isset($diff['interfaces'])) { $set['interface'] = implode(',', $v['interfaces']); }
        if (isset($diff['ipprotocol'])) { $set['ipprotocol'] = $v['ipprotocol']; }
        if (isset($diff['floating']) || isset($diff['quick']) || isset($diff['direction'])) {
            foreach (['floating', 'quick', 'direction'] as $f) {
                if ($c = policy_dom_child($n, $f)) { policy_dom_remove($c); }
            }
            if ($v['floating']) {
                $set['floating'] = 'yes';
                if ($v['quick']) { $set['quick'] = 'yes'; }
                $set['direction'] = $v['direction'];
            } elseif ($v['direction'] !== 'in') {
                $set['direction'] = $v['direction'];
            }
        }
        if (isset($diff['protocol'])) {
            if ($proto[1] === '') {
                if ($c = policy_dom_child($n, 'protocol')) { policy_dom_remove($c); }
            } else {
                $set['protocol'] = $proto[1];
            }
        }
        if (isset($diff['log'])) { policy_rule_edit_set_flag($n, 'log', $v['log']); }
        if (isset($diff['description'])) { $set['descr'] = $v['description']; }
        policy_apply_fields($n, $set);
        foreach (['source', 'destination'] as $s) {
            if (isset($diff[$s])) { policy_legacy_endpoint_set($n, $s, policy_rule_edit_legacy_want($v[$s], $env)); }
        }
        return $diff;
    }

    /** A new rule node with the values. */
    function policy_rule_edit_build(DOMDocument $doc, DOMElement $container, string $section, string $ref, array $v, array $env): DOMElement
    {
        [$indent, $unit] = policy_dom_child_indent($container);
        $proto = policy_rule_edit_protocols()[$v['protocol']];
        if ($section === 'mvc') {
            $fields = ['enabled' => $v['enabled'] ? '1' : '0', 'statetype' => 'keep', 'sequence' => '1', 'action' => $v['action'],
                       'quick' => $v['quick'] ? '1' : '0', 'interfacenot' => '0', 'interface' => implode(',', $v['interfaces']),
                       'direction' => $v['direction'], 'ipprotocol' => $v['ipprotocol'], 'protocol' => $proto[0],
                       'source_net' => $v['source']['net'], 'source_not' => $v['source']['not'] ? '1' : '0', 'source_port' => $v['source']['port'],
                       'destination_net' => $v['destination']['net'], 'destination_not' => $v['destination']['not'] ? '1' : '0',
                       'destination_port' => $v['destination']['port'], 'gateway' => '', 'log' => $v['log'] ? '1' : '0', 'categories' => '',
                       'description' => $v['description']];
            return policy_dom_build($doc, 'rule', $fields, ['uuid' => $ref], $indent, $unit);
        }
        $fields = ['type' => $v['action'], 'interface' => implode(',', $v['interfaces']), 'ipprotocol' => $v['ipprotocol']];
        if ($proto[1] !== '') { $fields['protocol'] = $proto[1]; }
        if ($v['floating']) {
            $fields['floating'] = 'yes';
            if ($v['quick']) { $fields['quick'] = 'yes'; }
            $fields['direction'] = $v['direction'];
        } elseif ($v['direction'] !== 'in') {
            $fields['direction'] = $v['direction'];
        }
        $fields['source'] = policy_rule_edit_legacy_want($v['source'], $env);
        $fields['destination'] = policy_rule_edit_legacy_want($v['destination'], $env);
        if ($v['log']) { $fields['log'] = ''; }
        if (!$v['enabled']) { $fields['disabled'] = '1'; }
        $fields['descr'] = $v['description'];
        // pfSense (3.140.0) keeps no XML attributes - its parser drops them, so a uuid would be gone after the firewall's
        // next write - and names its rules by <tracker>. A new pfSense rule is referenced as tracker:N, as pfSense's GUI
        // makes them, with the same <created> stamp. The stamp is the tracker (chosen once, when the change is planned, from
        // the time): a plan must render the same every time, or approval re-plans it forever (3.141.1: time() here made
        // every pfSense rule add fail approval with "the plan changed after approval").
        if (preg_match('/^tracker:(\d{1,12})$/', $ref, $m)) {
            $fields['tracker'] = $m[1];
            $fields['created'] = ['time' => $m[1], 'username' => 'OPNManager'];
            return policy_dom_build($doc, 'rule', $fields, [], $indent, $unit);
        }
        return policy_dom_build($doc, 'rule', $fields, ['uuid' => $ref], $indent, $unit);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Placement
    // -----------------------------------------------------------------------------------------------------------------

    /** The rules of one group of a section, in evaluation order: [['node', 'ref']]. */
    function policy_rule_edit_group_rules(DOMElement $root, string $section, string $group): array
    {
        return array_values(array_filter(policy_rule_edit_nodes($root, $section),
            fn($r) => policy_rule_edit_read($r['node'], $section)['group'] === $group));
    }

    /** "#3 of 7 in lan" for a node. */
    function policy_rule_edit_position_text(DOMElement $root, string $section, DOMElement $n): string
    {
        $g = policy_rule_edit_read($n, $section)['group'];
        $list = policy_rule_edit_group_rules($root, $section, $g);
        foreach ($list as $i => $r) {
            if ($r['node']->isSameNode($n)) {
                return '#' . ($i + 1) . ' of ' . count($list) . ' in ' . ($g === POLICY_RULE_EDIT_FLOATING ? 'floating' : $g);
            }
        }
        return '-';
    }

    /** Whether the node already stands where the placement says. */
    function policy_rule_edit_placed(DOMElement $root, string $section, DOMElement $n, array $p): bool
    {
        $g = policy_rule_edit_read($n, $section)['group'];
        $list = policy_rule_edit_group_rules($root, $section, $g);
        $idx = null;
        foreach ($list as $i => $r) { if ($r['node']->isSameNode($n)) { $idx = $i; } }
        if ($idx === null) { return false; }
        return match ($p['at']) {
            'top'    => $idx === 0,
            'bottom' => $idx === count($list) - 1,
            'before' => isset($list[$idx + 1]) && $list[$idx + 1]['ref'] === $p['anchor'],
            'after'  => $idx > 0 && $list[$idx - 1]['ref'] === $p['anchor'],
            default  => false,
        };
    }

    /**
     * Put the node where the placement says (it is already in the container). MVC: a sequence number between its new
     * neighbours in its group, renumbering that group (steps of 100, order kept) only when there is no gap; legacy:
     * document order.
     * Returns an error, or null.
     */
    function policy_rule_edit_place(DOMElement $root, string $section, DOMElement $n, array $p, array &$plan, string $key): ?string
    {
        $g = policy_rule_edit_read($n, $section)['group'];
        $others = array_values(array_filter(policy_rule_edit_group_rules($root, $section, $g), fn($r) => !$r['node']->isSameNode($n)));
        $all = array_values(array_filter(policy_rule_edit_nodes($root, $section), fn($r) => !$r['node']->isSameNode($n)));
        // Index in $all before which the node goes (count($all) = at the end).
        $pos = count($all);
        $idxOf = function (DOMElement $x) use ($all): int { foreach ($all as $i => $r) { if ($r['node']->isSameNode($x)) { return $i; } } return -1; };
        if ($p['at'] === 'top') {
            $pos = $others ? $idxOf($others[0]['node']) : count($all);
        } elseif ($p['at'] === 'bottom') {
            $pos = $others ? $idxOf($others[count($others) - 1]['node']) + 1 : count($all);
        } else {
            $anchor = null;
            foreach ($others as $r) { if ($r['ref'] === $p['anchor']) { $anchor = $r['node']; } }
            if ($anchor === null) {
                return "The rule to place it {$p['anchor']} is not in the same interface group of this section any more";
            }
            $pos = $idxOf($anchor) + ($p['at'] === 'after' ? 1 : 0);
        }
        if ($section === 'legacy') {
            $c = $n->parentNode;
            policy_dom_remove($n);
            if ($pos < count($all)) {
                policy_dom_insert($c, $n, $all[$pos]['node']);
            } elseif ($all) {
                $last = $all[count($all) - 1]['node'];
                $next = $last->nextSibling;
                while ($next !== null && !($next instanceof DOMElement)) { $next = $next->nextSibling; }
                policy_dom_insert($c, $n, $next);
            } else {
                policy_dom_insert($c, $n);
            }
            return null;
        }
        // MVC: order matters within the group only (pf evaluates floating rules, groups and each interface apart), so the
        // new sequence number lies between the group neighbours; without a gap the group alone is renumbered.
        $gpos = match ($p['at']) {
            'top' => 0, 'bottom' => count($others),
            default => (function () use ($others, $p): int { foreach ($others as $i => $r) { if ($r['ref'] === $p['anchor']) { return $i + ($p['at'] === 'after' ? 1 : 0); } } return count($others); })(),
        };
        $prev = $gpos > 0 ? $others[$gpos - 1]['seq'] : 0;
        $next = $gpos < count($others) ? $others[$gpos]['seq'] : null;
        $seq = null;
        if ($next === null) {
            $seq = $prev + 100 <= 99999 ? $prev + 100 : ($prev + 1 <= 99999 ? $prev + 1 : null);
        } elseif ($next - $prev >= 2) {
            $seq = intdiv($prev + $next, 2);
        }
        if ($seq !== null) {
            policy_dom_set($n, 'sequence', (string)$seq);
            return null;
        }
        $order = $others;
        array_splice($order, $gpos, 0, [['node' => $n]]);
        $step = max(1, min(100, intdiv(99999, count($order) + 1)));
        $moved = 0;
        foreach ($order as $i => $r) {
            $want = (string)(($i + 1) * $step);
            $before = policy_dom_text($r['node'], 'sequence');
            if (policy_dom_set($r['node'], 'sequence', $want) && !$r['node']->isSameNode($n)) {
                $moved++;
                $plan['changes'][] = ['op' => 'modify', 'kind' => 'filter_rule', 'key' => $key,
                                      'identity' => (string)policy_dom_text($r['node'], 'description') ?: (string)$r['node']->getAttribute('uuid'),
                                      'fields' => ['sequence' => [$before, $want]], 'object' => ['section' => 'mvc', 'renumbered' => true]];
            }
        }
        if ($moved) {
            $plan['warnings'][] = "There was no free sequence number at the new position, so {$moved} other rule(s) of this interface in the current (MVC) section were renumbered in steps of {$step}; their order is unchanged.";
        }
        return null;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Anti-lockout: the manager's management path before and after the change
    // -----------------------------------------------------------------------------------------------------------------

    /** Three-valued and: 'no' wins, then 'maybe'. */
    function policy_rule_edit_and(array $vals): string
    {
        return in_array('no', $vals, true) ? 'no' : (in_array('maybe', $vals, true) ? 'maybe' : 'yes');
    }

    /** Three-valued or over a list ('no' for an empty list). */
    function policy_rule_edit_or(array $vals): string
    {
        return in_array('yes', $vals, true) ? 'yes' : (in_array('maybe', $vals, true) ? 'maybe' : 'no');
    }

    /** Does an address value match the probe side: ['fw' => true] (the firewall) or ['ip' => address]? */
    function policy_rule_edit_addr(string $net, array $side, array $env, int $depth = 0): string
    {
        $net = trim($net);
        $l = strtolower($net);
        if ($net === '' || $l === 'any') { return 'yes'; }
        if ($l === '(self)' || $l === 'self') { return isset($side['fw']) ? 'yes' : 'no'; }
        if (isset($env['aliases'][$net])) {
            $a = $env['aliases'][$net];
            if ($depth > 5 || !in_array($a['type'], ['host', 'network', 'networkgroup'], true)) { return 'maybe'; }
            return policy_rule_edit_or(array_map(fn($x) => policy_rule_edit_addr($x, $side, $env, $depth + 1), $a['content']));
        }
        $ifAddr = str_ends_with($net, 'ip') ? substr($net, 0, -2) : null;
        if ($ifAddr !== null && isset($env['interfaces'][$ifAddr])) {
            if (isset($side['fw'])) { return 'maybe'; }
            $nets = $env['interfaces'][$ifAddr]['nets'];
            if (!$nets) { return 'maybe'; }
            return policy_rule_edit_or(array_map(fn($x) => policy_ip_in($side['ip'], $x[0]) ? 'yes' : 'no', $nets));
        }
        $members = isset($env['groups'][$net]) ? $env['groups'][$net] : (isset($env['interfaces'][$net]) ? [$net] : null);
        if ($members !== null || isset($env['builtin'][$net])) {
            if (isset($side['fw']) || $members === null) { return 'maybe'; }
            $out = [];
            foreach ($members as $m) {
                $nets = $env['interfaces'][$m]['nets'] ?? [];
                if (!$nets) { $out[] = 'maybe'; }
                foreach ($nets as [$ip, $bits]) {
                    $out[] = policy_ip_in($side['ip'], policy_rule_edit_net_of($ip, $bits)) ? 'yes' : 'no';
                }
            }
            return policy_rule_edit_or($out);
        }
        if (policy_valid_ip($net) || preg_match('#^[0-9a-fA-F:.]+/\d{1,3}$#', $net)) {
            if (isset($side['fw'])) {
                foreach ($env['interfaces'] as $i) {
                    foreach ($i['nets'] as [$ip]) { if (policy_ip_in($ip, $net)) { return 'maybe'; } }
                }
                return $env['unknown_addrs'] ? 'maybe' : 'no';
            }
            return policy_ip_in($side['ip'], $net) ? 'yes' : 'no';
        }
        return 'maybe';   // a host name, a built-in alias, anything this check cannot see into
    }

    /** The network an interface address is in. */
    function policy_rule_edit_net_of(string $ip, int $bits): string
    {
        $b = inet_pton($ip);
        $out = '';
        for ($i = 0; $i < strlen($b); $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $out .= chr(ord($b[$i]) & (0xff << (8 - $keep)) & 0xff);
        }
        return inet_ntop($out) . '/' . $bits;
    }

    function policy_rule_edit_port(string $p, int $port, array $env, int $depth = 0): string
    {
        $p = trim($p);
        if ($p === '') { return 'yes'; }
        if (str_contains($p, ',')) {
            return policy_rule_edit_or(array_map(fn($x) => policy_rule_edit_port($x, $port, $env, $depth), explode(',', $p)));
        }
        if (isset($env['aliases'][$p])) {
            if ($depth > 5 || $env['aliases'][$p]['type'] !== 'port') { return 'maybe'; }
            return policy_rule_edit_or(array_map(fn($x) => policy_rule_edit_port($x, $port, $env, $depth + 1), $env['aliases'][$p]['content']));
        }
        if (preg_match('/^(\d{1,5})(?:[-:](\d{1,5}))?$/', $p, $m)) {
            $hi = isset($m[2]) ? (int)$m[2] : (int)$m[1];
            return $port >= (int)$m[1] && $port <= $hi ? 'yes' : 'no';
        }
        $named = ['ssh' => 22, 'http' => 80, 'https' => 443, 'www' => 80];
        return isset($named[strtolower($p)]) ? ($named[strtolower($p)] === $port ? 'yes' : 'no') : 'maybe';
    }

    /** Does a rule match a probe? */
    function policy_rule_edit_match(array $r, array $probe, array $env): string
    {
        if (!in_array($r['protocol'], ['any', 'tcp', 'tcp/udp'], true)) { return 'no'; }
        if ($r['ipprotocol'] !== 'inet46' && $r['ipprotocol'] !== $probe['family']) { return 'no'; }
        $side = function (array $ep, array $who) use ($env): string {
            $m = policy_rule_edit_addr($ep['net'], $who, $env);
            return $ep['not'] ? ['yes' => 'no', 'no' => 'yes', 'maybe' => 'maybe'][$m] : $m;
        };
        $parts = [$side($r['source'], $probe['src']), $side($r['destination'], $probe['dst'])];
        if ($r['protocol'] !== 'any') {
            $parts[] = policy_rule_edit_port($r['destination']['port'], $probe['port'], $env);
            if ($r['source']['port'] !== '') { $parts[] = 'maybe'; }   // the client's source port is not known
        }
        $m = policy_rule_edit_and($parts);
        // A block or reject rule being changed is judged pessimistically: if it might match, it matches.
        if ($m === 'maybe' && !empty($r['pessimist']) && $r['action'] !== 'pass') {
            return 'yes';
        }
        return $m;
    }

    /**
     * Every rule of a configuration (both sections) that is enabled, read as policy_rule_edit_read() does.
     * @return array{mvc:array, legacy:array}
     */
    function policy_rule_edit_model(DOMElement $root): array
    {
        $out = ['mvc' => [], 'legacy' => []];
        foreach (['mvc', 'legacy'] as $s) {
            foreach (policy_rule_edit_nodes($root, $s) as $r) {
                $v = policy_rule_edit_read($r['node'], $s);
                if ($v['enabled']) { $out[$s][] = $v + ['ref' => $r['ref'], 'section' => $s]; }
            }
        }
        return $out;
    }

    /** The rules pf evaluates for traffic on one interface and direction, for one interleaving of the two sections. */
    function policy_rule_edit_chain(array $model, string $iface, string $dir, array $env, bool $mvcFirst): array
    {
        $applies = function (array $r) use ($iface, $dir): bool {
            $on = $r['interfacenot'] ? !in_array($iface, $r['interfaces'], true) : (!$r['interfaces'] || in_array($iface, $r['interfaces'], true));
            return $on && ($r['direction'] === 'any' || $r['direction'] === $dir);
        };
        $groupsOf = array_keys(array_filter($env['groups'], fn($m) => in_array($iface, $m, true)));
        $tiers = [[], [], []];
        foreach ($mvcFirst ? ['mvc', 'legacy'] : ['legacy', 'mvc'] as $s) {
            foreach ($model[$s] as $r) {
                if ($r['group'] === POLICY_RULE_EDIT_FLOATING) {
                    if ($applies($r)) { $tiers[0][] = $r; }
                } elseif (in_array($r['group'], $groupsOf, true)) {
                    if ($r['direction'] === $dir) { $tiers[1][] = $r; }
                } elseif ($r['group'] === $iface && $r['direction'] === $dir) {
                    $tiers[2][] = $r;
                }
            }
        }
        return array_merge(...$tiers);
    }

    /** The set of verdicts ('pass', 'block') a chain can give a probe; quick rules stop, otherwise the last match wins. */
    function policy_rule_edit_verdicts(array $chain, array $probe, array $env, string $default): array
    {
        $memo = [];
        $walk = function (int $i, ?string $last) use (&$walk, &$memo, $chain, $probe, $env, $default): array {
            $k = $i . ':' . ($last ?? '-');
            if (isset($memo[$k])) { return $memo[$k]; }
            if ($i >= count($chain)) { return $memo[$k] = [$last ?? $default]; }
            $r = $chain[$i];
            $m = policy_rule_edit_match($r, $probe, $env);
            $v = $r['action'] === 'pass' ? 'pass' : 'block';
            $hit = $r['quick'] ? [$v] : $walk($i + 1, $v);
            $out = match ($m) { 'yes' => $hit, 'no' => $walk($i + 1, $last), default => array_merge($hit, $walk($i + 1, $last)) };
            return $memo[$k] = array_values(array_unique($out));
        };
        return $walk(0, null);
    }

    /** Verdicts for every management probe: "label" => verdict set. */
    function policy_rule_edit_mgmt_verdicts(array $model, array $env, array $managerIps): array
    {
        $ifaces = array_keys($env['interfaces']);
        foreach (array_merge($model['mvc'], $model['legacy']) as $r) {
            foreach ($r['interfaces'] as $i) {
                if (!isset($env['groups'][$i]) && !in_array($i, $ifaces, true)) { $ifaces[] = $i; }
            }
        }
        $out = [];
        foreach ($managerIps as $ip) {
            $fam = str_contains($ip, ':') ? 'inet6' : 'inet';
            foreach ($ifaces as $if) {
                foreach ($env['ports'] as $port) {
                    $probe = ['family' => $fam, 'src' => ['ip' => $ip], 'dst' => ['fw' => true], 'port' => $port];
                    $set = [];
                    foreach ([true, false] as $mvcFirst) {
                        $chain = policy_rule_edit_chain($model, $if, 'in', $env, $mvcFirst);
                        if ($env['antilockout'] === $if) {
                            array_unshift($chain, ['action' => 'pass', 'quick' => true, 'protocol' => 'tcp', 'ipprotocol' => 'inet46',
                                'source' => ['net' => 'any', 'not' => false, 'port' => ''], 'destination' => ['net' => '(self)', 'not' => false, 'port' => '']]);
                        }
                        $set = array_merge($set, policy_rule_edit_verdicts($chain, $probe, $env, 'block'));
                    }
                    $out["from the manager ({$ip}) to the firewall on TCP {$port} via {$if}"] = array_values(array_unique($set));
                }
                $probe = ['family' => $fam, 'src' => ['fw' => true], 'dst' => ['ip' => $ip], 'port' => 443];
                $set = [];
                foreach ([true, false] as $mvcFirst) {
                    $set = array_merge($set, policy_rule_edit_verdicts(policy_rule_edit_chain($model, $if, 'out', $env, $mvcFirst), $probe, $env, 'pass'));
                }
                $out["from the firewall to the manager ({$ip}) on TCP 443 via {$if}"] = array_values(array_unique($set));
            }
        }
        return $out;
    }

    /**
     * Blockers for a change that could cut the management path: a probe whose verdict could pass before and could
     * block after, with a different set of possible verdicts.
     * @return string[]
     */
    function policy_rule_edit_lockout(array $before, array $after, array $env, array $managerIps, string $label, array $changed = []): array
    {
        $b = policy_rule_edit_mgmt_verdicts($before, $env, $managerIps);
        $a = policy_rule_edit_mgmt_verdicts($after, $env, $managerIps);
        // Again with the changed rule judged pessimistically, so an uncertain rule set cannot hide an uncertain change.
        foreach ($after as $s => $rules) {
            foreach ($rules as $i => $r) {
                if ($changed && $s === $changed[0] && $r['ref'] === $changed[1]) { $after[$s][$i]['pessimist'] = true; }
            }
        }
        $ap = policy_rule_edit_mgmt_verdicts($after, $env, $managerIps);
        $out = [];
        foreach ($ap as $probe => $set) {
            $was = $b[$probe] ?? ['block'];
            $plain = $a[$probe] ?? $set;
            sort($set);
            sort($was);
            sort($plain);
            if ($set !== $was && in_array('block', $set, true) && in_array('pass', $was, true)) {
                $out[] = "{$label} would block the management path {$probe}"
                       . (count($plain) > 1 || $plain !== $set ? ' (it might match, depending on values this check cannot resolve)' : '')
                       . '. Narrow the rule or allow the manager first.';
            }
        }
        return $out;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Component -> object -> plan
    // -----------------------------------------------------------------------------------------------------------------

    function policy_rule_edit_objects(array $c, array $ctx, array &$errors, string $where): array
    {
        if ((int)($c['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this rule change was made for another firewall and cannot be deployed here";
            return [];
        }
        $op = (string)($c['operation'] ?? '');
        $section = (string)($c['section'] ?? '');
        $ref = (string)($c['rule_ref'] ?? '');
        if (!in_array($op, policy_rule_edit_ops(), true) || !in_array($section, ['mvc', 'legacy'], true) || !policy_rule_edit_ref_ok($section, $ref)
            || ($op !== 'add' && !preg_match('/^[0-9a-f]{64}$/', (string)($c['fingerprint'] ?? '')))) {
            $errors[] = "{$where}: the operation, section, rule reference or recorded fingerprint is invalid";
            return [];
        }
        $placement = null;
        if (in_array($op, ['add', 'move'], true)) {
            $p = (array)($c['placement'] ?? []);
            $at = (string)($p['at'] ?? '');
            $anchor = (string)($p['anchor'] ?? '');
            if (!in_array($at, ['top', 'bottom', 'before', 'after'], true) || (in_array($at, ['before', 'after'], true) && (!policy_rule_edit_ref_ok($section, $anchor) || $anchor === $ref))) {
                $errors[] = "{$where}: the placement is invalid";
                return [];
            }
            $placement = ['at' => $at, 'anchor' => in_array($at, ['before', 'after'], true) ? $anchor : ''];
        }
        // The rule values are a nested object, which variable substitution would flatten; this internal component has no
        // variables, so they are read as stored.
        return [['kind' => 'rule_edit', 'key' => (string)$c['key'], 'origin' => (string)$c['key'], 'op' => $op, 'section' => $section, 'ref' => $ref,
                 'fingerprint' => (string)($c['fingerprint'] ?? ''), 'enabled' => !empty($c['enabled']), 'placement' => $placement,
                 'values' => in_array($op, ['add', 'edit'], true) ? policy_rule_edit_values((array)($c['rule'] ?? [])) : null]];
    }

    function policy_plan_rule_edit(DOMDocument $doc, DOMElement $root, array $objects, array &$plan, array $ctx): void
    {
        foreach ($objects as $o) {
            if ($o['kind'] !== 'rule_edit') { continue; }
            $cur = null;
            $plan['managed'][] = ['kind' => 'rule_edit', 'key' => $o['key']];
            $s = $o['section'];
            $container = policy_rule_edit_container($root, $s);
            if ($container === null) {
                $plan['errors'][] = $s === 'mvc' ? "This firewall's configuration has no current (MVC) rule section; nothing was changed"
                                                 : "This firewall's configuration has no legacy <filter> section; nothing was changed";
                continue;
            }
            $env = policy_rule_edit_env($root);
            $before = policy_rule_edit_model($root);
            $found = policy_rule_edit_find($root, $s, $o['ref']);
            $n = $found['node'];
            if ($found['count'] > 1) {
                $plan['errors'][] = "Two rules of this section carry the reference {$o['ref']}; nothing was changed";
                continue;
            }
            $label = 'This rule change';
            $change = null;
            if ($o['op'] === 'add') {
                $v = $o['values'];
                if ($e = policy_rule_edit_check_values($v, $env, null, $s)) {
                    $plan['errors'] = array_merge($plan['errors'], $e);
                    continue;
                }
                $label = "The new rule '" . ($v['description'] !== '' ? $v['description'] : $o['ref']) . "'";
                if ($n !== null) {
                    // Planned again after it was applied: the rule is there; only its values are brought back.
                    $diff = policy_rule_edit_write($n, $s, $v, $env);
                    $change = ['op' => $diff ? 'modify' : 'unchanged', 'fields' => $diff];
                } else {
                    $n = policy_rule_edit_build($doc, $container, $s, $o['ref'], $v, $env);
                    policy_dom_insert($container, $n);
                    if ($err = policy_rule_edit_place($root, $s, $n, $o['placement'], $plan, $o['key'])) {
                        $plan['errors'][] = $err . '; nothing was changed';
                        continue;
                    }
                    $fields = [];
                    foreach (policy_rule_edit_display($v) as $f => $to) { $fields[$f] = [null, $to]; }
                    $fields['position'] = [null, policy_rule_edit_position_text($root, $s, $n)];
                    $change = ['op' => 'create', 'fields' => $fields];
                }
            } else {
                if ($n === null) {
                    if ($o['op'] === 'delete') {
                        $plan['warnings'][] = "The rule {$o['ref']} is no longer in this firewall's configuration: it is already deleted";
                        $plan['changes'][] = ['op' => 'unchanged', 'kind' => 'filter_rule', 'key' => $o['key'], 'identity' => $o['ref'], 'fields' => [],
                                              'object' => ['section' => $s, 'ref' => $o['ref'], 'operation' => 'delete']];
                        continue;
                    }
                    $plan['errors'][] = "The rule {$o['ref']} is not in this firewall's configuration (it was removed, or the backup is older than the change); nothing was changed";
                    continue;
                }
                $cur = policy_rule_edit_read($n, $s);
                if ($cur['managed']) {
                    $plan['errors'][] = "This rule is managed by an OPNManager template ('{$cur['description']}'); change the template instead";
                    continue;
                }
                if (!hash_equals($o['fingerprint'], policy_rule_edit_fingerprint($n, $s, $o['op']))) {
                    $plan['errors'][] = "The rule '" . ($cur['description'] !== '' ? $cur['description'] : $o['ref']) . "' changed on the firewall after this change was made; open it again";
                    continue;
                }
                $label = "The change to rule '" . ($cur['description'] !== '' ? $cur['description'] : $o['ref']) . "'";
                if ($o['op'] === 'edit') {
                    $v = $o['values'];
                    if ($e = policy_rule_edit_check_values($v, $env, $cur, $s)) {
                        $plan['errors'] = array_merge($plan['errors'], $e);
                        continue;
                    }
                    $diff = policy_rule_edit_write($n, $s, $v, $env);
                    $change = ['op' => $diff ? 'modify' : 'unchanged', 'fields' => $diff];
                } elseif ($o['op'] === 'toggle') {
                    $diff = $cur['enabled'] === $o['enabled'] ? [] : policy_rule_edit_write($n, $s, ['enabled' => $o['enabled']] + $cur, $env);
                    $change = ['op' => $diff ? 'modify' : 'unchanged', 'fields' => $diff];
                } elseif ($o['op'] === 'delete') {
                    $fields = [];
                    foreach (policy_rule_edit_display($cur) as $f => $from) { $fields[$f] = [$from, null]; }
                    $fields['position'] = [policy_rule_edit_position_text($root, $s, $n), null];
                    policy_dom_remove($n);
                    $change = ['op' => 'delete', 'fields' => $fields];
                } else {   // move
                    if (policy_rule_edit_placed($root, $s, $n, $o['placement'])) {
                        $change = ['op' => 'unchanged', 'fields' => []];
                    } else {
                        $from = policy_rule_edit_position_text($root, $s, $n);
                        if ($err = policy_rule_edit_place($root, $s, $n, $o['placement'], $plan, $o['key'])) {
                            $plan['errors'][] = $err . '; nothing was changed';
                            continue;
                        }
                        $to = policy_rule_edit_position_text($root, $s, $n);
                        $change = ['op' => $from === $to ? 'unchanged' : 'modify', 'fields' => $from === $to ? [] : ['position' => [$from, $to]]];
                    }
                }
            }
            $after = policy_rule_edit_model($root);
            $managerIps = (array)($ctx['manager_ips'] ?? []);
            // A change of description or logging alone does not change what passes.
            $cosmetic = $o['op'] === 'edit' && !array_diff(array_keys($change['fields']), ['description', 'log']);
            if ($change['op'] !== 'unchanged' && !$cosmetic) {
                if (!$managerIps) {
                    $plan['blockers'][] = "{$label} changes what the firewall lets through, and the manager's source addresses are not configured "
                        . '(setting policy_manager_source_ips), so the plan cannot prove it keeps the management path open.';
                } elseif ($managerIps) {
                    $plan['blockers'] = array_merge($plan['blockers'], policy_rule_edit_lockout($before, $after, $env, $managerIps, $label, [$s, $o['ref']]));
                }
            }
            $ident = $n->parentNode !== null ? policy_rule_edit_read($n, $s)['description'] : ($cur['description'] ?? '');
            $plan['changes'][] = ['op' => $change['op'], 'kind' => 'filter_rule', 'key' => $o['key'], 'identity' => $ident !== '' ? $ident : $o['ref'],
                                  'fields' => $change['fields'], 'object' => ['section' => $s, 'ref' => $o['ref'], 'operation' => $o['op']]];
        }
        $plan['blockers'] = array_values(array_unique($plan['blockers']));
    }
}
