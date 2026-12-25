<?php
/**
 * OPNMGR policy templates: planning and rendering.
 *
 *   policy_plan($baseXml, $ctx)  -> the semantic plan for one firewall and the
 *                                   full target configuration (artifact)
 *
 * The artifact is built by structured DOM edits of the base configuration:
 * nodes are found by identity, fields are set by element name, nodes are
 * inserted, moved or removed. No regular expression or text substitution ever
 * touches the XML. Everything outside the managed nodes is left as the DOM
 * parsed it, which tests prove section by section with canonical XML.
 *
 * Managed-object identity
 * -----------------------
 * Every object a template creates carries a marker at the end of its
 * description:
 *
 *     Allow DNS [opnmgr:tpl=12:obj=allow_dns]
 *
 * tpl is the template id (stable across revisions), obj the component key;
 * rules of a template's bottom block carry a trailing `:bottom` so other
 * templates can place their own blocks around them.
 * Objects with a uuid (OPNsense MVC aliases, rules, syslog destinations) also
 * get a deterministic uuid derived from tpl+key, and pfSense rules a
 * deterministic <tracker>, so re-rendering the same plan produces the same
 * bytes - which is what lets the artifact be re-rendered at fetch time and
 * checked against the approved sha256 instead of being stored.
 *
 * An object without the marker is unmanaged and is never modified, moved or
 * removed. If a template object's name collides with an unmanaged object, the
 * plan is blocked until an operator maps it explicitly
 * (policy_mapping_set); the mapped object then appears as "adopt" with the
 * exact fields that will change.
 *
 * Settings without an object identity (system DNS list, NTP list, pfSense
 * remote syslog slots) are owned by the component as a whole; the plan shows
 * the before and after values.
 *
 * Ordering
 * --------
 * Within a rule section a template's rules form one contiguous block: `top`
 * rules go before every unmanaged rule, `bottom` rules after them. Blocks of
 * several templates are ordered by template id (lower id nearer the edge of
 * the section), so planning one template never reorders another and the
 * placement is a pure function of the configuration - re-planning a result
 * yields no moves. In OPNsense MVC the evaluation order is <sequence>; top
 * rules get 1..n, bottom rules 99000+i, and are also placed first/last in the
 * document so equal sequence numbers resolve in the managed block's favour
 * (tie-breaking inside OPNsense is NOT verified on a live device). See
 * docs/POLICY_TEMPLATES.md for floating/interface rules on pfSense.
 *
 * Secrets: the plan only ever contains fields of managed objects, which are
 * template values. It never contains anything read from unrelated parts of the
 * configuration, and policy_redact() is applied to everything persisted.
 *
 * @since 3.79.0
 */

require_once __DIR__ . '/model.php';
require_once __DIR__ . '/assignment.php';
require_once __DIR__ . '/render_openvpn.php';
require_once __DIR__ . '/render_ipsec.php';
require_once __DIR__ . '/render_wg_edit.php';
require_once __DIR__ . '/render_wg_add.php';
require_once __DIR__ . '/render_vpn_users.php';
require_once __DIR__ . '/render_vpn_edit.php';
require_once __DIR__ . '/render_rules_edit.php';
require_once __DIR__ . '/render_openvpn_s2s.php';
require_once __DIR__ . '/render_ipsec_ra.php';
require_once __DIR__ . '/render_acme.php';
require_once __DIR__ . '/render_profile_switch.php';

const POLICY_MARKER_RE = '/\s*\[opnmgr:tpl=(\d+):obj=([a-z0-9_]+)(:bottom)?\]\s*$/';

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

if (!function_exists('policy_marker')) {
    /** $bottom marks a rule of the bottom block, so other templates can place theirs around it. */
    function policy_marker(int $templateId, string $key, bool $bottom = false): string {
        return "[opnmgr:tpl={$templateId}:obj={$key}" . ($bottom ? ':bottom' : '') . ']';
    }
}

if (!function_exists('policy_parse_marker')) {
    /** @return array{0:int,1:string,2:bool}|null  [template id, object key, bottom block] */
    function policy_parse_marker(?string $descr): ?array {
        if ($descr !== null && preg_match(POLICY_MARKER_RE, $descr, $m)) {
            return [(int)$m[1], $m[2], ($m[3] ?? '') !== ''];
        }
        return null;
    }
}

if (!function_exists('policy_uuid')) {
    /** Deterministic RFC 4122-shaped uuid for a managed object. */
    function policy_uuid(int $templateId, string $key): string {
        $h = hash('sha256', "opnmgr-policy:{$templateId}:{$key}");
        return sprintf('%s-%s-5%s-%s%s-%s', substr($h, 0, 8), substr($h, 8, 4), substr($h, 13, 3),
            dechex(8 | (hexdec($h[16]) & 3)), substr($h, 17, 3), substr($h, 20, 12));
    }
}

if (!function_exists('policy_tracker')) {
    /** Deterministic pfSense rule tracker in a band pfSense's time()-based trackers never reach. */
    function policy_tracker(int $templateId, string $key): string {
        return (string)(4000000000 + (hexdec(substr(hash('sha256', "opnmgr-tracker:{$templateId}:{$key}"), 0, 7)) % 200000000));
    }
}

if (!function_exists('policy_ip_in')) {
    /** Whether an IP lies in an IP/CIDR. */
    function policy_ip_in(string $ip, string $net): bool {
        if (!str_contains($net, '/')) {
            return @inet_pton($ip) !== false && @inet_pton($ip) === @inet_pton($net);
        }
        [$base, $bits] = explode('/', $net, 2);
        $a = @inet_pton($ip);
        $b = @inet_pton($base);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $bits = (int)$bits;
        for ($i = 0; $i < $bits; $i++) {
            $byte = intdiv($i, 8);
            $mask = 1 << (7 - $i % 8);
            if ((ord($a[$byte]) & $mask) !== (ord($b[$byte]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}

if (!function_exists('policy_redact')) {
    /**
     * Last line of defence for anything persisted or shown: drop
     * credential-bearing keys and any value shaped like key material.
     */
    function policy_redact($data, int $depth = 0) {
        if ($depth > 10) {
            return '[truncated]';
        }
        if (is_array($data)) {
            $out = [];
            foreach ($data as $k => $v) {
                if (is_string($k) && preg_match('/pass(word|wd)?|secret|psk|pre-?shared|private|prv|key$|token|bcrypt|hash$/i', $k)
                    && !in_array($k, ['plan_hash', 'content_hash', 'key', 'object_key'], true)) {
                    $out[$k] = '[redacted]';
                    continue;
                }
                $out[$k] = policy_redact($v, $depth + 1);
            }
            return $out;
        }
        if (is_string($data) && preg_match('/-----BEGIN [A-Z ]*PRIVATE KEY-----|\$2[aby]\$\d\d\$/', $data)) {
            return '[redacted]';
        }
        if (is_string($data) && str_contains($data, 'security_rep_list.php')) {
            // IP reputation list URLs carry a per-firewall token (3.89.0).
            $data = (string)preg_replace('/([?&]t=)[0-9a-f]{64}/', '$1[redacted]', $data);
        }
        return $data;
    }
}

// ---------------------------------------------------------------------------
// DOM helpers (structured edits only)
// ---------------------------------------------------------------------------

if (!function_exists('policy_dom_load')) {
    function policy_dom_load(string $xml): ?DOMDocument {
        if ($xml === '' || stripos($xml, '<!DOCTYPE') !== false) {
            return null;
        }
        $doc = new DOMDocument();
        $doc->preserveWhiteSpace = true;
        $doc->formatOutput = false;
        $prev = libxml_use_internal_errors(true);
        $ok = $doc->loadXML($xml, LIBXML_NONET | LIBXML_PARSEHUGE);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        return $ok ? $doc : null;
    }
}

if (!function_exists('policy_dom_child')) {
    function policy_dom_child(DOMNode $parent, string $name): ?DOMElement {
        foreach ($parent->childNodes as $c) {
            if ($c instanceof DOMElement && $c->nodeName === $name) {
                return $c;
            }
        }
        return null;
    }
}

if (!function_exists('policy_dom_children')) {
    /** @return DOMElement[] */
    function policy_dom_children(DOMNode $parent, ?string $name = null): array {
        $out = [];
        foreach ($parent->childNodes as $c) {
            if ($c instanceof DOMElement && ($name === null || $c->nodeName === $name)) {
                $out[] = $c;
            }
        }
        return $out;
    }
}

if (!function_exists('policy_dom_path')) {
    /** Walk element names from a node; null when any step is missing. */
    function policy_dom_path(DOMNode $from, string $path): ?DOMElement {
        $n = $from;
        foreach (explode('/', $path) as $step) {
            $n = policy_dom_child($n, $step);
            if ($n === null) {
                return null;
            }
        }
        return $n instanceof DOMElement ? $n : null;
    }
}

if (!function_exists('policy_dom_text')) {
    function policy_dom_text(DOMElement $el, string $child): ?string {
        $c = policy_dom_child($el, $child);
        return $c === null ? null : $c->textContent;
    }
}

if (!function_exists('policy_dom_indent')) {
    /** Whitespace preceding a node, i.e. its indentation, or null. */
    function policy_dom_indent(DOMNode $n): ?string {
        $p = $n->previousSibling;
        if ($p instanceof DOMText && trim($p->data) === '') {
            $nl = strrpos($p->data, "\n");
            return $nl === false ? null : substr($p->data, $nl + 1);
        }
        return null;
    }
}

if (!function_exists('policy_dom_child_indent')) {
    /** [childIndent, unit] for a container. */
    function policy_dom_child_indent(DOMElement $parent): array {
        $own = policy_dom_indent($parent) ?? '';
        $unit = str_contains($own, "\t") ? "\t" : '  ';
        foreach (policy_dom_children($parent) as $c) {
            $ci = policy_dom_indent($c);
            if ($ci !== null) {
                if (strlen($ci) > strlen($own)) {
                    $unit = substr($ci, strlen($own)) ?: $unit;
                }
                return [$ci, $unit];
            }
        }
        return [$own . $unit, $unit];
    }
}

if (!function_exists('policy_dom_insert')) {
    /**
     * Insert $new into $parent before $ref (or at the end), with indentation
     * that matches its siblings so the file stays readable.
     */
    function policy_dom_insert(DOMElement $parent, DOMElement $new, ?DOMNode $ref = null): void {
        $doc = $parent->ownerDocument;
        [$indent] = policy_dom_child_indent($parent);
        $hasElements = (bool)policy_dom_children($parent);
        if ($ref !== null) {
            $parent->insertBefore($new, $ref);
            $parent->insertBefore($doc->createTextNode("\n" . $indent), $ref);
            return;
        }
        if (!$hasElements) {
            // Empty container (<rules/> or whitespace only): give it a body.
            while ($parent->firstChild) {
                $parent->removeChild($parent->firstChild);
            }
            $parent->appendChild($doc->createTextNode("\n" . $indent));
            $parent->appendChild($new);
            $parent->appendChild($doc->createTextNode("\n" . (policy_dom_indent($parent) ?? '')));
            return;
        }
        $last = $parent->lastChild;
        if ($last instanceof DOMText && trim($last->data) === '') {
            $parent->insertBefore($doc->createTextNode("\n" . $indent), $last);
            $parent->insertBefore($new, $last);
        } else {
            $parent->appendChild($doc->createTextNode("\n" . $indent));
            $parent->appendChild($new);
        }
    }
}

if (!function_exists('policy_dom_remove')) {
    function policy_dom_remove(DOMElement $el): void {
        $parent = $el->parentNode;
        $prev = $el->previousSibling;
        if ($prev instanceof DOMText && trim($prev->data) === '') {
            $parent->removeChild($prev);
        }
        $parent->removeChild($el);
    }
}

if (!function_exists('policy_dom_build')) {
    /**
     * Build an element from an ordered field list.
     * Values: string -> text, '' -> empty element, array -> nested element.
     */
    function policy_dom_build(DOMDocument $doc, string $name, array $fields, array $attrs, string $indent, string $unit): DOMElement {
        $el = $doc->createElement($name);
        foreach ($attrs as $k => $v) {
            $el->setAttribute($k, $v);
        }
        foreach ($fields as $k => $v) {
            $el->appendChild($doc->createTextNode("\n" . $indent . $unit));
            if (is_array($v)) {
                $el->appendChild(policy_dom_build($doc, $k, $v, [], $indent . $unit, $unit));
            } else {
                $c = $doc->createElement($k);
                if ((string)$v !== '') {
                    $c->appendChild($doc->createTextNode((string)$v));
                }
                $el->appendChild($c);
            }
        }
        if ($fields) {
            $el->appendChild($doc->createTextNode("\n" . $indent));
        }
        return $el;
    }
}

if (!function_exists('policy_dom_set')) {
    /**
     * Set a scalar child field; returns true when it changed.
     * Missing children are appended with matching indentation.
     */
    function policy_dom_set(DOMElement $el, string $child, string $value): bool {
        $c = policy_dom_child($el, $child);
        if ($c !== null) {
            if ($c->textContent === $value && !policy_dom_children($c)) {
                return false;
            }
            while ($c->firstChild) {
                $c->removeChild($c->firstChild);
            }
            if ($value !== '') {
                $c->appendChild($el->ownerDocument->createTextNode($value));
            }
            return true;
        }
        $n = $el->ownerDocument->createElement($child);
        if ($value !== '') {
            $n->appendChild($el->ownerDocument->createTextNode($value));
        }
        policy_dom_insert($el, $n);
        return true;
    }
}

if (!function_exists('policy_dom_set_flag')) {
    /** pfSense/legacy presence flag (<log/>). */
    function policy_dom_set_flag(DOMElement $el, string $child, bool $on): bool {
        $c = policy_dom_child($el, $child);
        if ($on && $c === null) {
            policy_dom_insert($el, $el->ownerDocument->createElement($child));
            return true;
        }
        if (!$on && $c !== null) {
            policy_dom_remove($c);
            return true;
        }
        return false;
    }
}

if (!function_exists('policy_dom_ensure')) {
    /** Find or create a container chain below $from. */
    function policy_dom_ensure(DOMElement $from, string $path): DOMElement {
        $n = $from;
        foreach (explode('/', $path) as $step) {
            $c = policy_dom_child($n, $step);
            if ($c === null) {
                $c = $n->ownerDocument->createElement($step);
                policy_dom_insert($n, $c);
            }
            $n = $c;
        }
        return $n;
    }
}

// ---------------------------------------------------------------------------
// Dialect and inventory
// ---------------------------------------------------------------------------

if (!function_exists('policy_config_dialect')) {
    /** Which layout this configuration uses for each section we manage. */
    function policy_config_dialect(DOMElement $root): array {
        $isOpn = $root->nodeName === 'opnsense';
        return [
            'aliases' => $isOpn && policy_dom_path($root, 'OPNsense/Firewall/Alias/aliases') ? 'mvc' : 'legacy',
            'rules'   => $isOpn && policy_dom_path($root, 'OPNsense/Firewall/Filter/rules') ? 'mvc' : 'legacy',
            'syslog'  => $isOpn ? (policy_dom_path($root, 'OPNsense/Syslog') ? 'mvc' : 'none') : 'legacy',
            // 3.106.0: OPNsense 25.7+ keeps DNS blocklist policies as dnsbl/blocklist items; earlier releases had one
            // policy with its fields directly under dnsbl.
            'dnsbl'   => $isOpn ? policy_config_dnsbl_dialect($root) : 'none',
        ];
    }
}

if (!function_exists('policy_config_dnsbl_dialect')) {
    function policy_config_dnsbl_dialect(DOMElement $root): string {
        $u = policy_dom_path($root, 'OPNsense/unboundplus');
        if (!$u) {
            return 'none';
        }
        $d = policy_dom_child($u, 'dnsbl');
        if ($d) {
            foreach (policy_dom_children($d) as $c) {
                if (in_array($c->nodeName, ['enabled', 'type', 'lists', 'whitelists', 'blocklists', 'wildcards', 'address', 'nxdomain'], true)) {
                    return 'legacy';
                }
            }
        }
        return 'multi';
    }
}

if (!function_exists('policy_config_interfaces')) {
    function policy_config_interfaces(DOMElement $root): array {
        $out = [];
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $c) {
                $out[$c->nodeName] = true;
            }
        }
        if ($groups = policy_dom_child($root, 'ifgroups')) {
            foreach (policy_dom_children($groups, 'ifgroupentry') as $g) {
                $n = policy_dom_text($g, 'ifname');
                if ($n !== null && $n !== '') { $out[$n] = true; }
            }
        }
        return array_keys($out);
    }
}

if (!function_exists('policy_alias_nodes')) {
    /** @return array{container:?DOMElement, nodes:DOMElement[], descr:string, content:string} */
    function policy_alias_nodes(DOMElement $root, string $dialect): array {
        if ($dialect === 'mvc') {
            $c = policy_dom_path($root, 'OPNsense/Firewall/Alias/aliases');
            return ['container' => $c, 'nodes' => $c ? policy_dom_children($c, 'alias') : [],
                    'descr' => 'description', 'content' => 'content'];
        }
        $c = policy_dom_child($root, 'aliases');
        return ['container' => $c, 'nodes' => $c ? policy_dom_children($c, 'alias') : [],
                'descr' => 'descr', 'content' => 'address'];
    }
}

if (!function_exists('policy_rule_nodes')) {
    function policy_rule_nodes(DOMElement $root, string $dialect): array {
        if ($dialect === 'mvc') {
            $c = policy_dom_path($root, 'OPNsense/Firewall/Filter/rules');
            return ['container' => $c, 'nodes' => $c ? policy_dom_children($c, 'rule') : [], 'descr' => 'description'];
        }
        $c = policy_dom_child($root, 'filter');
        return ['container' => $c, 'nodes' => $c ? policy_dom_children($c, 'rule') : [], 'descr' => 'descr'];
    }
}

// ---------------------------------------------------------------------------
// Substitution and concrete validation
// ---------------------------------------------------------------------------

if (!function_exists('policy_subst')) {
    /**
     * Replace {{var}} references. A value that is exactly one reference takes
     * the variable's value as-is (lists stay lists); a reference embedded in
     * text must be scalar.
     *
     * @throws InvalidArgumentException on an unknown or list-in-text reference
     */
    function policy_subst($value, array $values) {
        if (is_array($value)) {
            $out = [];
            foreach ($value as $v) {
                $r = policy_subst($v, $values);
                if (is_array($r)) { array_push($out, ...$r); } else { $out[] = $r; }
            }
            return $out;
        }
        if (!is_string($value)) {
            return $value;
        }
        if (preg_match('/^\{\{\s*([a-z][a-z0-9_]*)\s*\}\}$/', $value, $m)) {
            if (!isset($values[$m[1]])) {
                throw new InvalidArgumentException("variable {$m[1]} has no value");
            }
            return $values[$m[1]]['value'];
        }
        return preg_replace_callback('/\{\{\s*([a-z][a-z0-9_]*)\s*\}\}/', function ($m) use ($values) {
            if (!isset($values[$m[1]])) {
                throw new InvalidArgumentException("variable {$m[1]} has no value");
            }
            if (is_array($values[$m[1]]['value'])) {
                throw new InvalidArgumentException("list variable {$m[1]} cannot be embedded in text");
            }
            return (string)$values[$m[1]]['value'];
        }, $value);
    }
}

if (!function_exists('policy_emergency_alias_type')) {
    /** 3.146.0: the emergency table's alias type: OPNsense "external"; pfSense has none, so an empty host alias. */
    function policy_emergency_alias_type(array $ctx): string {
        return ($ctx['family'] ?? 'opnsense') === 'pfsense' ? 'host' : 'external';
    }

    /** Whether a concrete alias object is the emergency table (an external alias, or pfSense's host alias marked as such). */
    function policy_is_emergency_alias(array $o): bool {
        return ($o['alias_type'] ?? '') === 'external' || !empty($o['emergency']);
    }
}

if (!function_exists('policy_concrete_objects')) {
    /**
     * Turn template components into concrete objects for one firewall:
     * variables substituted, management_access expanded, every value
     * validated against the target configuration.
     *
     * @return array{objects:array, errors:string[]}
     */
    function policy_concrete_objects(array $content, array $values, array $ifaces, array $configAliases, array $ctx = []): array {
        $errors = [];
        $objects = [];
        $tplAliases = [];
        foreach ($content['components'] as $c) {
            if ($c['type'] === 'alias') { $tplAliases[strtolower((string)$c['name'])] = $c['alias_type']; }
            if (in_array($c['type'], ['ip_reputation', 'geo_restriction'], true)) { $tplAliases[strtolower((string)$c['name'])] = 'network'; }
            if ($c['type'] === 'emergency_table') { $tplAliases['opnmgr_emergency'] = 'network'; }
            if ($c['type'] === 'wireguard_site_to_site') {
                foreach (['LOCAL', 'REMOTE'] as $sfx) { $tplAliases[strtolower('OPNMGR_WG_S2S_' . (int)($c['link_id'] ?? 0) . '_' . $sfx)] = 'network'; }
            }
            if ($c['type'] === 'wireguard_remote_access' && ($c['access_mode'] ?? 'split') === 'split') {
                $tplAliases[strtolower(policy_wg_alias_name((int)($c['server_id'] ?? 0)))] = 'network';
            }
            if ($c['type'] === 'ipsec_site_to_site') {
                foreach (['LOCAL', 'REMOTE'] as $sfx) { $tplAliases[strtolower('OPNMGR_IPSEC_' . (int)($c['link_id'] ?? 0) . '_' . $sfx)] = 'network'; }
            }
            if ($c['type'] === 'openvpn_site_to_site') {
                foreach (['LOCAL', 'REMOTE'] as $sfx) { $tplAliases[strtolower(policy_ovpns2s_alias((int)($c['link_id'] ?? 0), $sfx))] = 'network'; }
            }
            if ($c['type'] === 'ipsec_remote_access') {
                $tplAliases[strtolower(policy_ipsec_ra_alias((int)($c['server_id'] ?? 0), 'POOL'))] = 'network';
                $tplAliases[strtolower(policy_ipsec_ra_alias((int)($c['server_id'] ?? 0), 'NETS'))] = 'network';
            }
            if ($c['type'] === 'openvpn_remote_access' && ($c['access_mode'] ?? 'split') === 'split') {
                $tplAliases[strtolower(policy_ovpn_alias_name((int)($c['server_id'] ?? 0)))] = 'network';
            }
            if ($c['type'] === 'management_access') { $tplAliases[strtolower(policy_mgmt_alias_name($c))] = 'network'; }
        }
        $aliasKnown = fn(string $n) => isset($tplAliases[strtolower($n)]) || isset($configAliases[strtolower($n)]);

        $checkIface = function (string $i, string $where) use ($ifaces, &$errors) {
            if (!in_array($i, $ifaces, true)) {
                $errors[] = "{$where}: interface '{$i}' does not exist on this firewall (check the interface mapping)";
                return false;
            }
            return true;
        };
        $checkEndpoint = function (string $v, string $where) use ($checkIface, $aliasKnown, &$errors) {
            if ($v === 'any' || $v === 'self') { return; }
            if (str_starts_with($v, 'net:')) { $checkIface(substr($v, 4), $where); return; }
            if (policy_valid_ip($v) || policy_valid_cidr($v)) { return; }
            if (policy_valid_alias_name($v) && $aliasKnown($v)) { return; }
            $errors[] = "{$where}: '{$v}' is not any, self, net:<interface>, an IP, a network-aligned CIDR or a known alias";
        };
        $checkPortRef = function (string $v, string $where) use ($aliasKnown, &$errors) {
            if ($v === '' || policy_valid_port($v) || (policy_valid_alias_name($v) && $aliasKnown($v))) { return; }
            $errors[] = "{$where}: '{$v}' is not a port, port range or known port alias";
        };

        foreach ($content['components'] as $c) {
            $where = "Component {$c['key']}";
            try {
                $s = [];
                foreach ($c as $f => $v) {
                    $s[$f] = in_array($f, ['key', 'type'], true) ? $v : policy_subst($v, $values);
                }
            } catch (InvalidArgumentException $e) {
                $errors[] = "{$where}: " . $e->getMessage();
                continue;
            }

            switch ($c['type']) {
                case 'alias':
                    $entries = array_values(array_map('strval', (array)$s['content']));
                    $type = $s['alias_type'];
                    foreach ($entries as $i => $e) {
                        $ok = match ($type) {
                            'host'    => policy_valid_ip($e) || policy_valid_hostname($e),
                            'network' => policy_valid_ip($e) || policy_valid_cidr($e),
                            'port'    => policy_valid_port($e),
                            default   => false,
                        };
                        if (!$ok) { $errors[] = "{$where}: '{$e}' is not a valid {$type} alias entry"; }
                        if ($type === 'port') { $entries[$i] = str_replace('-', ':', $e); }
                    }
                    if (!policy_valid_alias_name((string)$s['name'])) {
                        $errors[] = "{$where}: alias name '{$s['name']}' is invalid";
                    }
                    $objects[] = ['kind' => 'alias', 'key' => $c['key'], 'origin' => $c['key'], 'name' => (string)$s['name'],
                                  'alias_type' => $type, 'content' => $entries, 'description' => (string)$s['description']];
                    break;

                case 'filter_rule':
                    $ifs = array_values(array_map('strval', (array)$s['interfaces']));
                    foreach ($ifs as $i) { $checkIface($i, $where); }
                    $proto = strtolower((string)$s['protocol']);
                    if (!in_array($proto, ['any', 'tcp', 'udp', 'tcp/udp', 'icmp'], true)) {
                        $errors[] = "{$where}: protocol '{$proto}' is not supported";
                    }
                    if (!in_array($s['action'], ['pass', 'block', 'reject'], true)) {
                        $errors[] = "{$where}: action '{$s['action']}' is invalid";
                    }
                    foreach (['source', 'destination'] as $ep) { $checkEndpoint((string)$s[$ep], "{$where} {$ep}"); }
                    foreach (['source_port', 'destination_port'] as $pp) {
                        $checkPortRef((string)$s[$pp], "{$where} {$pp}");
                        if ((string)$s[$pp] !== '' && !in_array($proto, ['tcp', 'udp', 'tcp/udp'], true)) {
                            $errors[] = "{$where}: {$pp} needs protocol tcp, udp or tcp/udp";
                        }
                    }
                    $floating = (bool)$s['floating'] || count($ifs) > 1;
                    if ($s['direction'] === 'any' && !$floating) {
                        $errors[] = "{$where}: direction any is only valid on a floating rule";
                    }
                    $objects[] = ['kind' => 'rule', 'key' => $c['key'], 'origin' => $c['key'], 'action' => $s['action'],
                                  'interfaces' => $ifs, 'direction' => (string)$s['direction'],
                                  'ipprotocol' => (string)$s['ipprotocol'], 'protocol' => $proto,
                                  'source' => (string)$s['source'], 'source_port' => (string)$s['source_port'],
                                  'destination' => (string)$s['destination'], 'destination_port' => (string)$s['destination_port'],
                                  'log' => (bool)$s['log'], 'floating' => $floating, 'position' => (string)$s['position'],
                                  'description' => (string)$s['description']];
                    break;

                case 'management_access':
                    $iface = (string)$s['interface'];
                    $checkIface($iface, $where);
                    $src = [];
                    foreach ((array)$s['sources'] as $v) {
                        $v = (string)$v;
                        if (!policy_valid_ip($v) && !policy_valid_cidr($v)) { $errors[] = "{$where}: source '{$v}' is invalid"; }
                        $src[] = $v;
                    }
                    $ports = [];
                    foreach ((array)$s['ports'] as $p) {
                        if (!policy_valid_port((string)$p)) { $errors[] = "{$where}: port '{$p}' is invalid"; }
                        $ports[] = str_replace('-', ':', (string)$p);
                    }
                    $aliasName = policy_mgmt_alias_name($s);
                    $portAlias = substr($aliasName, 0, 25) . '_PORTS';
                    $desc = (string)$s['description'];
                    $objects[] = ['kind' => 'alias', 'key' => $c['key'] . '__src', 'origin' => $c['key'], 'name' => $aliasName,
                                  'alias_type' => 'network', 'content' => $src, 'description' => $desc . ' (sources)'];
                    $objects[] = ['kind' => 'alias', 'key' => $c['key'] . '__ports', 'origin' => $c['key'], 'name' => $portAlias,
                                  'alias_type' => 'port', 'content' => $ports, 'description' => $desc . ' (ports)'];
                    $objects[] = ['kind' => 'rule', 'key' => $c['key'] . '__allow', 'origin' => $c['key'], 'action' => 'pass',
                                  'interfaces' => [$iface], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'tcp',
                                  'source' => $aliasName, 'source_port' => '', 'destination' => 'self',
                                  'destination_port' => $portAlias, 'log' => false, 'floating' => false,
                                  'position' => 'top', 'description' => $desc . ': allow', 'mgmt_sources' => $src];
                    if (!empty($s['block_others'])) {
                        $objects[] = ['kind' => 'rule', 'key' => $c['key'] . '__block', 'origin' => $c['key'], 'action' => 'block',
                                      'interfaces' => [$iface], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'tcp',
                                      'source' => 'any', 'source_port' => '', 'destination' => 'self',
                                      'destination_port' => $portAlias, 'log' => true, 'floating' => false,
                                      'position' => 'top', 'description' => $desc . ': block others',
                                      'mgmt_sources' => $src];
                    }
                    break;

                case 'ip_reputation':
                    $objects = array_merge($objects, policy_reputation_objects($c, $s, $ctx, $checkIface, $errors, $where));
                    break;

                case 'geo_restriction':
                    $objects = array_merge($objects, policy_geo_objects($c, $s, $ctx, $checkIface, $errors, $where));
                    break;

                case 'dns_blocklist':
                    $objects = array_merge($objects, policy_dns_objects($c, $s, $ctx, $errors, $where));
                    break;

                case 'upnp_disable':
                    $objects[] = ['kind' => 'upnp_off', 'key' => $c['key'], 'origin' => $c['key']];
                    break;

                case 'wireguard_remote_access':
                    $objects = array_merge($objects, policy_wireguard_objects($c, $s, $ctx, $checkIface, $errors, $where));
                    break;

                case 'emergency_table':
                    $wanE = array_values(array_map('strval', (array)$s['wan_interfaces']));
                    $lanE = array_values(array_map('strval', (array)$s['lan_interfaces']));
                    foreach (array_merge($wanE, $lanE) as $i) { $checkIface($i, $where); }
                    // An external alias is a pf table OPNManager fills at runtime; the emergency service refuses the
                    // manager's and firewalls' own addresses, so the table never contains them (excludes_manager).
                    // 3.146.0: pfSense has no external alias; an empty host alias is the table there (see policy_component_compat).
                    $objects[] = ['kind' => 'alias', 'key' => $c['key'] . '__table', 'origin' => $c['key'], 'name' => 'OPNMGR_EMERGENCY',
                                  'alias_type' => policy_emergency_alias_type($ctx), 'emergency' => true,
                                  'content' => [], 'excludes_manager' => true,
                                  'description' => 'Emergency blocks (entries are added by OPNManager at runtime)'];
                    $mk = fn(string $sfx, array $ifs, string $src, string $dst, string $label) => ['kind' => 'rule', 'key' => $c['key'] . $sfx,
                        'origin' => $c['key'], 'action' => 'block', 'interfaces' => $ifs, 'direction' => 'in', 'ipprotocol' => 'inet46',
                        'protocol' => 'any', 'source' => $src, 'source_port' => '', 'destination' => $dst, 'destination_port' => '',
                        'log' => (bool)$s['log'], 'floating' => count($ifs) > 1, 'position' => 'top', 'description' => 'Emergency blocks: ' . $label];
                    if ($wanE) { $objects[] = $mk('__in', $wanE, 'OPNMGR_EMERGENCY', 'any', 'inbound'); }
                    if ($lanE) { $objects[] = $mk('__out', $lanE, 'any', 'OPNMGR_EMERGENCY', 'outbound'); }
                    break;

                case 'wireguard_site_to_site':
                    $objects = array_merge($objects, policy_wg_link_objects($c, $ctx, $checkIface, $errors, $where));
                    break;

                case 'openvpn_remote_access':
                    $objects = array_merge($objects, policy_openvpn_objects($c, $s, $ctx, $checkIface, $errors, $where));
                    break;

                case 'ipsec_site_to_site':
                    $objects = array_merge($objects, policy_ipsec_objects($c, $ctx, $checkIface, $errors, $where));
                    break;

                case 'wireguard_peer_edit':
                    $objects = array_merge($objects, policy_wg_peer_edit_objects($c, $s, $ctx, $errors, $where));
                    break;
                case 'wireguard_peer_add':
                    $objects = array_merge($objects, policy_wg_peer_add_objects($c, $s, $ctx, $errors, $where));
                    break;
                case 'ipsec_eap_user_add':
                case 'openvpn_user_add':
                    $objects = array_merge($objects, policy_hmu_objects($c, $s, $ctx, $errors, $where));
                    break;
                case 'ipsec_tunnel_edit':
                    $objects = array_merge($objects, policy_ipsec_tunnel_edit_objects($c, $s, $ctx, $errors, $where));
                    break;
                case 'openvpn_instance_edit':
                    $objects = array_merge($objects, policy_openvpn_instance_edit_objects($c, $s, $ctx, $errors, $where));
                    break;
                case 'filter_rule_edit':
                    $objects = array_merge($objects, policy_rule_edit_objects($c, $ctx, $errors, $where));
                    break;
                case 'openvpn_site_to_site':
                    $objects = array_merge($objects, policy_ovpns2s_objects($c, $ctx, $checkIface, $errors, $where));
                    break;
                case 'ipsec_remote_access':
                    $objects = array_merge($objects, policy_ipsec_ra_objects($c, $s, $ctx, $checkIface, $errors, $where));
                    break;

                case 'acme_certificate':
                    $objects = array_merge($objects, policy_acme_objects($c, $s, $ctx, $errors, $where));
                    break;

                case 'dns_servers':
                    $list = array_values(array_map('strval', (array)$s['servers']));
                    foreach ($list as $v) { if (!policy_valid_ip($v)) { $errors[] = "{$where}: '{$v}' is not an IP address"; } }
                    $objects[] = ['kind' => 'dns', 'key' => $c['key'], 'origin' => $c['key'], 'servers' => $list];
                    break;

                case 'ntp_servers':
                    $list = array_values(array_map('strval', (array)$s['servers']));
                    foreach ($list as $v) {
                        if (!policy_valid_ip($v) && !policy_valid_hostname($v)) { $errors[] = "{$where}: '{$v}' is not a host"; }
                    }
                    $objects[] = ['kind' => 'ntp', 'key' => $c['key'], 'origin' => $c['key'], 'servers' => $list];
                    break;

                case 'remote_syslog':
                    $host = (string)$s['host'];
                    if (!policy_valid_ip($host) && !policy_valid_hostname($host)) { $errors[] = "{$where}: '{$host}' is not a host"; }
                    if (!policy_valid_port((string)$s['port']) || str_contains((string)$s['port'], '-')) {
                        $errors[] = "{$where}: '{$s['port']}' is not a port";
                    }
                    $objects[] = ['kind' => 'syslog', 'key' => $c['key'], 'origin' => $c['key'], 'host' => $host,
                                  'port' => (string)$s['port'], 'transport' => (string)$s['transport']];
                    break;
            }
        }
        return ['objects' => $objects, 'errors' => $errors];
    }
}

if (!function_exists('policy_reputation_objects')) {
    /**
     * Concrete objects for an ip_reputation component (3.89.0): one URL-table alias and, unless monitoring, block
     * rules at the top of the rule set. Feeds are checked here so an undeliverable feed blocks the plan.
     */
    function policy_reputation_objects(array $c, array $s, array $ctx, callable $checkIface, array &$errors, string $where): array {
        if (!function_exists('security_rep_url')) {
            require_once __DIR__ . '/../security/reputation.php';
        }
        $out = [];
        $fw = (int)($ctx['firewall_id'] ?? 0);
        $tpl = (int)($ctx['template_id'] ?? 0);
        if ($fw <= 0 || $tpl <= 0) {
            $errors[] = "{$where}: IP reputation needs a concrete firewall and template";
            return [];
        }
        $name = (string)$s['name'];
        if (!policy_valid_alias_name($name)) {
            $errors[] = "{$where}: alias name '{$name}' is invalid";
        }
        $feeds = array_values(array_unique(array_map('strval', (array)$s['feeds'])));
        if (!$feeds) {
            $errors[] = "{$where}: select at least one feed";
        }
        foreach ($feeds as $slug) {
            $p = security_rep_feed_by_slug($slug);
            if (!$p) {
                $errors[] = "{$where}: unknown feed '{$slug}'";
                continue;
            }
            $d = security_rep_delivery_allowed($p);
            if (!$d['ok']) {
                $errors[] = "{$where}: feed {$p['name']} cannot be used: {$d['reason']}";
            }
        }
        $dir = (string)$s['direction'];
        $wan = array_values(array_map('strval', (array)$s['wan_interfaces']));
        $lan = array_values(array_map('strval', (array)$s['lan_interfaces']));
        foreach ($wan as $i) { $checkIface($i, $where); }
        foreach ($lan as $i) { $checkIface($i, $where); }
        if (in_array($dir, ['inbound', 'both'], true) && !$wan) {
            $errors[] = "{$where}: inbound blocking needs at least one internet-facing interface";
        }
        if (in_array($dir, ['outbound', 'both'], true) && !$lan) {
            $errors[] = "{$where}: outbound blocking needs at least one internal interface";
        }
        $desc = (string)$s['description'];
        $hours = (int)$s['update_hours'];
        $out[] = ['kind' => 'alias', 'key' => $c['key'] . '__list', 'origin' => $c['key'], 'name' => $name, 'alias_type' => 'urltable',
                  'content' => [security_rep_url($fw, $tpl, (string)$c['key'])], 'updatefreq_days' => round($hours / 24, 4),
                  'description' => $desc . ' (list)', 'excludes_manager' => true];
        if ((string)$s['mode'] === 'monitor') {
            return $out;
        }
        // 3.112.0: inbound blocking can be limited to selected internal destinations and services. Empty: everything
        // (the behaviour before). Outbound rules are unaffected: they protect clients, whatever they connect to.
        $nets = array_values(array_map('strval', (array)($s['protect_networks'] ?? [])));
        $ports = [];
        foreach ((array)($s['ports'] ?? []) as $p) {
            if (!policy_valid_port((string)$p)) { $errors[] = "{$where}: port '{$p}' is invalid"; }
            $ports[] = str_replace('-', ':', (string)$p);
        }
        $proto = $ports ? (string)($s['protocol'] ?? 'tcp/udp') : 'any';
        $inDst = 'any';
        if ($nets) {
            $inDst = count($nets) === 1 ? $nets[0] : substr($name, 0, 26) . '_DST';
            if (count($nets) > 1) {
                $out[] = ['kind' => 'alias', 'key' => $c['key'] . '__dst', 'origin' => $c['key'], 'name' => $inDst, 'alias_type' => 'network',
                          'content' => $nets, 'description' => $desc . ' (protected destinations)'];
            }
        }
        $inPort = '';
        if ($ports) {
            $inPort = count($ports) === 1 ? $ports[0] : substr($name, 0, 25) . '_PORTS';
            if (count($ports) > 1) {
                $out[] = ['kind' => 'alias', 'key' => $c['key'] . '__ports', 'origin' => $c['key'], 'name' => $inPort, 'alias_type' => 'port',
                          'content' => $ports, 'description' => $desc . ' (protected services)'];
            }
        }
        $rule = fn(string $suffix, array $ifs, string $src, string $dst, string $label, string $protocol = 'any', string $dport = '') => [
            'kind' => 'rule', 'key' => $c['key'] . $suffix, 'origin' => $c['key'], 'action' => 'block', 'interfaces' => $ifs,
            'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => $protocol, 'source' => $src, 'source_port' => '',
            'destination' => $dst, 'destination_port' => $dport, 'log' => (bool)$s['log'], 'floating' => count($ifs) > 1,
            'position' => 'top', 'description' => $desc . ': ' . $label];
        if (in_array($dir, ['inbound', 'both'], true) && $wan) {
            $out[] = $rule('__in', $wan, $name, $inDst, ($nets || $ports) ? 'block inbound from listed addresses to protected services' : 'block inbound from listed addresses',
                           $proto, $inPort);
        }
        if (in_array($dir, ['outbound', 'both'], true) && $lan) {
            $out[] = $rule('__out', $lan, 'any', $name, 'block outbound to listed addresses');
        }
        return $out;
    }
}

if (!function_exists('policy_geo_objects')) {
    /**
     * Concrete objects for a geo_restriction component (3.90.0): one URL-table alias and, unless monitoring, one
     * block rule "source (or destination) IN list". Rules are never negated: in allow mode the served list is the
     * complement (every public address outside the allowed countries), so an empty or not-yet-fetched table blocks
     * nothing instead of everything. Manager, firewall and special-use addresses are never in the list.
     */
    function policy_geo_objects(array $c, array $s, array $ctx, callable $checkIface, array &$errors, string $where): array {
        if (!function_exists('security_geo_active')) {
            require_once __DIR__ . '/../security/geoip.php';
        }
        $fw = (int)($ctx['firewall_id'] ?? 0);
        $tpl = (int)($ctx['template_id'] ?? 0);
        if ($fw <= 0 || $tpl <= 0) {
            $errors[] = "{$where}: geographic restrictions need a concrete firewall and template";
            return [];
        }
        $name = (string)$s['name'];
        if (!policy_valid_alias_name($name)) { $errors[] = "{$where}: alias name '{$name}' is invalid"; }
        $countries = array_values(array_unique(array_map(fn($x) => strtoupper((string)$x), (array)$s['countries'])));
        foreach ($countries as $cc) {
            if (!isset(SECURITY_GEO_COUNTRIES[$cc])) { $errors[] = "{$where}: '{$cc}' is not a country code"; }
        }
        $vpnOnly = !empty($s['vpn_only']);
        if (!$countries && !$vpnOnly) { $errors[] = "{$where}: select at least one country"; }
        $mode = (string)$s['mode'];
        $dir = (string)$s['direction'];
        if ($mode === 'allow' && $dir !== 'inbound') {
            $errors[] = "{$where}: a country allow list applies to inbound traffic only (an outbound allow list would cut off most of the internet)";
        }
        if (security_geo_active() === null) {
            $errors[] = "{$where}: no geolocation dataset is active; enable and download it under Geographic Restrictions first";
        }
        if (trim((string)$s['purpose']) === '') { $errors[] = "{$where}: a business purpose is required"; }
        $ifs = array_values(array_map('strval', (array)$s['interfaces']));
        foreach ($ifs as $i) { $checkIface($i, $where); }
        if (!$ifs) { $errors[] = "{$where}: select at least one interface"; }
        $ports = [];
        foreach ((array)$s['ports'] as $p) {
            if (!policy_valid_port((string)$p)) { $errors[] = "{$where}: port '{$p}' is invalid"; }
            $ports[] = str_replace('-', ':', (string)$p);
        }
        $proto = (string)$s['protocol'];
        if ($ports && !in_array($proto, ['tcp', 'udp', 'tcp/udp'], true)) {
            $errors[] = "{$where}: limiting to ports needs protocol tcp, udp or tcp/udp";
        }
        $desc = (string)$s['description'];
        $dests = array_values(array_map('strval', (array)($s['destinations'] ?? [])));
        $trusted = array_values(array_map('strval', (array)($s['trusted_networks'] ?? [])));
        if ($vpnOnly) {
            // Reachable over VPN only: every internet source is blocked for the service. Without a port that would be
            // every service on the interface - including the VPN endpoint itself and the manager's path - so a
            // VPN-only restriction must name its service.
            if ($dir !== 'inbound') { $errors[] = "{$where}: VPN-only applies to inbound traffic"; }
            if (!$ports) { $errors[] = "{$where}: VPN-only needs the service's port (blocking every port would cut off the VPN itself)"; }
        }
        $netAlias = function (string $suffix, array $nets, string $label) use ($c, $name, $desc, &$out): string {
            if (count($nets) === 1) { return $nets[0]; }
            $alias = substr($name, 0, 31 - strlen($suffix)) . $suffix;
            $out[] = ['kind' => 'alias', 'key' => $c['key'] . strtolower('__' . trim($suffix, '_')), 'origin' => $c['key'], 'name' => $alias,
                      'alias_type' => 'network', 'content' => $nets, 'description' => $desc . " ({$label})"];
            return $alias;
        };
        $out = [];
        if ($vpnOnly) {
            if (!empty($s['monitor'])) { return $out; }
            $portAliasV = '';
            if (count($ports) > 1) {
                $portAliasV = substr($name, 0, 25) . '_PORTS';
                $out[] = ['kind' => 'alias', 'key' => $c['key'] . '__ports', 'origin' => $c['key'], 'name' => $portAliasV, 'alias_type' => 'port',
                          'content' => $ports, 'description' => $desc . ' (ports)'];
            }
            $dportV = $portAliasV !== '' ? $portAliasV : ($ports[0] ?? '');
            $dstV = $dests ? $netAlias('_DST', $dests, 'protected destinations') : 'any';
            if ($trusted) {
                $out[] = ['kind' => 'rule', 'key' => $c['key'] . '__trust', 'origin' => $c['key'], 'action' => 'pass', 'interfaces' => $ifs,
                          'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => $proto, 'source' => $netAlias('_TRUST', $trusted, 'trusted networks'),
                          'source_port' => '', 'destination' => $dstV, 'destination_port' => $dportV, 'log' => false,
                          'floating' => count($ifs) > 1, 'position' => 'top', 'description' => $desc . ': allow trusted networks'];
            }
            $out[] = ['kind' => 'rule', 'key' => $c['key'] . '__rule', 'origin' => $c['key'], 'action' => 'block', 'interfaces' => $ifs,
                      'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => $proto, 'source' => 'any', 'source_port' => '',
                      'destination' => $dstV, 'destination_port' => $dportV, 'log' => (bool)$s['log'], 'floating' => count($ifs) > 1,
                      'position' => 'top', 'description' => $desc . ': reachable over VPN only'];
            return $out;
        }
        $out = [['kind' => 'alias', 'key' => $c['key'] . '__list', 'origin' => $c['key'], 'name' => $name, 'alias_type' => 'urltable',
                 'content' => [security_rep_url($fw, $tpl, (string)$c['key'])], 'updatefreq_days' => round((int)$s['update_hours'] / 24, 4),
                 'description' => $desc . ' (' . ($mode === 'allow' ? 'addresses outside the allowed countries' : 'blocked countries') . ')',
                 'excludes_manager' => true]];
        if (!empty($s['monitor'])) {
            return $out;
        }
        $portAlias = '';
        if (count($ports) > 1) {
            $portAlias = substr($name, 0, 25) . '_PORTS';
            $out[] = ['kind' => 'alias', 'key' => $c['key'] . '__ports', 'origin' => $c['key'], 'name' => $portAlias, 'alias_type' => 'port',
                      'content' => $ports, 'description' => $desc . ' (ports)'];
        }
        $dport = $portAlias !== '' ? $portAlias : ($ports[0] ?? '');
        $inbound = $dir === 'inbound';
        // 3.113.0: an inbound restriction can protect selected destinations only; trusted networks are left out of the
        // served list (security_geo_compose), so the block rule never matches them.
        $dstIn = ($inbound && $dests) ? $netAlias('_DST', $dests, 'protected destinations') : 'any';
        $out[] = ['kind' => 'rule', 'key' => $c['key'] . '__rule', 'origin' => $c['key'], 'action' => 'block', 'interfaces' => $ifs,
                  'direction' => 'in', 'ipprotocol' => 'inet46', 'protocol' => $ports ? $proto : 'any',
                  'source' => $inbound ? $name : 'any', 'source_port' => '',
                  'destination' => $inbound ? $dstIn : $name, 'destination_port' => $dport, 'log' => (bool)$s['log'],
                  'floating' => count($ifs) > 1, 'position' => 'top',
                  'description' => $desc . ': ' . ($mode === 'allow' ? 'block sources outside the allowed countries' : ($inbound ? 'block sources in listed countries' : 'block destinations in listed countries'))];
        return $out;
    }
}

// ---------------------------------------------------------------------------
// The planner
// ---------------------------------------------------------------------------

if (!function_exists('policy_plan')) {
    /**
     * Plan one template revision against one firewall's configuration.
     *
     * @param string $baseXml raw bytes of the base configuration
     * @param array  $ctx template_id, revision_id, content_hash, content, values
     *                    (resolved variables), family, exceptions (by key),
     *                    mappings (key => ref), manager_ips, tracked
     *                    (key => previously applied value, for slot settings)
     * @return array plan: ok, errors, blockers, warnings, changes, unsupported,
     *               skipped, managed, sync_items, base_fingerprint,
     *               artifact_sha256, plan_hash, xml (artifact; never persist)
     */
    function policy_plan(string $baseXml, array $ctx): array {
        $tpl = (int)$ctx['template_id'];
        $plan = ['ok' => false, 'errors' => [], 'blockers' => [], 'warnings' => [], 'changes' => [],
                 'unsupported' => [], 'skipped' => [], 'managed' => [], 'sync_items' => [],
                 'base_fingerprint' => hash('sha256', $baseXml), 'artifact_sha256' => null,
                 'plan_hash' => null, 'xml' => null, 'dialect' => []];

        $doc = policy_dom_load($baseXml);
        if ($doc === null) {
            $plan['errors'][] = 'The base configuration is not well-formed XML';
            return $plan;
        }
        $root = $doc->documentElement;
        $family = (string)($ctx['family'] ?? '');
        if (!in_array($root->nodeName, ['opnsense', 'pfsense'], true) || $root->nodeName !== $family) {
            $plan['errors'][] = sprintf('The base configuration is <%s> but the firewall is %s; never planned across products',
                                        substr($root->nodeName, 0, 32), $family ?: 'unverified');
            return $plan;
        }
        $dialect = policy_config_dialect($root);
        $plan['dialect'] = $dialect;

        $values = $ctx['values'] ?? [];
        $exceptions = $ctx['exceptions'] ?? [];
        $mappings = $ctx['mappings'] ?? [];
        $tracked = $ctx['tracked'] ?? [];

        // Aliases already in the configuration, for endpoint validation and
        // collision detection.
        $aliasInfo = policy_alias_nodes($root, $dialect['aliases']);
        $configAliases = [];
        foreach ($aliasInfo['nodes'] as $n) {
            $configAliases[strtolower((string)policy_dom_text($n, 'name'))] = $n;
        }

        if (isset($exceptions['*'])) {
            $plan['skipped'][] = ['key' => '*', 'reason' => 'Exception for the whole template: ' . $exceptions['*']['reason'],
                                  'owner' => $exceptions['*']['owner'], 'expires_at' => $exceptions['*']['expires_at']];
            $plan['ok'] = true;
            return policy_plan_finish($plan, $baseXml, null, $ctx);
        }

        $conc = policy_concrete_objects($ctx['content'], $values, policy_config_interfaces($root), $configAliases, $ctx);
        if ($conc['errors']) {
            $plan['errors'] = array_merge($plan['errors'], $conc['errors']);
            return $plan;
        }
        // 3.134.0: the management guard. A template that blocks anything also passes the manager's traffic first.
        $conc['objects'] = policy_management_guard_objects($conc['objects'], $ctx, $tpl, $root);

        $objects = [];
        foreach ($conc['objects'] as $o) {
            if (isset($exceptions[$o['origin']])) {
                $e = $exceptions[$o['origin']];
                $plan['skipped'][$o['origin']] = ['key' => $o['origin'], 'reason' => $e['reason'], 'owner' => $e['owner'],
                                                  'expires_at' => $e['expires_at']];
                continue;
            }
            $kindType = ['alias' => 'alias', 'rule' => 'filter_rule', 'dns' => 'dns_servers',
                         'ntp' => 'ntp_servers', 'syslog' => 'remote_syslog',
                         'wg_server' => 'wireguard_remote_access', 'wg_peer' => 'wireguard_remote_access',
                         'wg_remove' => 'wireguard_site_to_site',
                         'ovpn_server' => 'openvpn_remote_access', 'ovpn_remove' => 'openvpn_remote_access',
                         'ipsec_conn' => 'ipsec_site_to_site', 'ipsec_remove' => 'ipsec_site_to_site',
                         'wg_peer_edit' => 'wireguard_peer_edit', 'wg_peer_add' => 'wireguard_peer_add', 'ipsec_user_add' => 'ipsec_eap_user_add', 'ovpn_user_add' => 'openvpn_user_add',
                         'ipsec_edit' => 'ipsec_tunnel_edit', 'ovpn_edit' => 'openvpn_instance_edit',
                         'rule_edit' => 'filter_rule_edit',
                         'ovpns2s_instance' => 'openvpn_site_to_site', 'ovpns2s_remove' => 'openvpn_site_to_site',
                         'ipsec_ra' => 'ipsec_remote_access', 'ipsec_ra_remove' => 'ipsec_remote_access',
                         'dnsbl' => 'dns_blocklist', 'dnsbl_cron' => 'dns_blocklist', 'upnp_off' => 'upnp_disable',
                         'acme' => 'acme_certificate', 'acme_cron' => 'acme_certificate'][$o['kind']];
            if (policy_is_emergency_alias($o)) { $kindType = 'emergency_table'; }
            $compat = policy_component_compat($kindType, $family, $dialect);
            if (!$compat['supported']) {
                policy_plan_not_supported($o, $compat['reason'], $ctx, $plan);
                continue;
            }
            if ($o['kind'] === 'syslog' && $family === 'pfsense' && $o['transport'] !== 'udp4') {
                $plan['unsupported'][] = ['key' => $o['key'], 'reason' => 'pfSense remote syslog is UDP only'];
                continue;
            }
            $objects[] = $o;
        }
        $plan['skipped'] = array_values($plan['skipped']);
        foreach ($plan['unsupported'] as $u) {
            $plan['blockers'][] = "Component {$u['key']} is not supported on this firewall: {$u['reason']}";
        }

        $keep = array_flip(array_map(fn($o) => $o['key'], $objects));
        $excepted = [];
        foreach ($conc['objects'] as $o) {
            if (isset($exceptions[$o['origin']])) { $excepted[$o['key']] = true; }
        }

        // 3.148.3: objects another security profile left on this firewall become this profile's (render_profile_switch.php).
        policy_plan_take_over($root, $dialect, $family, $tpl, $ctx, $plan);

        // --- aliases ---------------------------------------------------------
        foreach ($objects as $o) {
            if ($o['kind'] === 'alias') {
                policy_plan_alias($doc, $root, $dialect['aliases'], $tpl, $o, $mappings, $configAliases, $plan);
            }
        }
        policy_plan_remove_orphans($root, 'alias', $dialect, $tpl, $keep, $excepted, $plan);

        // --- rules -----------------------------------------------------------
        $rules = array_values(array_filter($objects, fn($o) => $o['kind'] === 'rule'));
        if ($rules || policy_plan_has_managed($root, 'rule', $dialect, $tpl)) {
            policy_plan_rules($doc, $root, $dialect['rules'], $tpl, $rules, $mappings, $plan);
        }
        policy_plan_remove_orphans($root, 'rule', $dialect, $tpl, $keep, $excepted, $plan);

        // --- settings --------------------------------------------------------
        foreach ($objects as $o) {
            match ($o['kind']) {
                'dns'    => policy_plan_dns($root, $o, $plan),
                'ntp'    => policy_plan_ntp($root, $o, $plan),
                'syslog' => policy_plan_syslog($doc, $root, $family, $tpl, $o, $mappings, $tracked, $plan),
                default  => null,
            };
        }
        if ($family === 'opnsense' && $dialect['syslog'] === 'mvc') {
            policy_plan_remove_orphans($root, 'syslog', $dialect, $tpl, $keep, $excepted, $plan);
        }
        // --- DNS filtering (Unbound blocklist policies) ------------------------------
        foreach ($objects as $o) {
            if ($o['kind'] === 'dnsbl') { policy_plan_dnsbl($doc, $root, $tpl, $o, $mappings, $plan); }
            if ($o['kind'] === 'dnsbl_cron') { policy_plan_dnsbl_cron($doc, $root, $tpl, $o, $plan); }
        }
        if ($family === 'opnsense' && $dialect['dnsbl'] === 'multi') {
            policy_plan_remove_orphans($root, 'dnsbl', $dialect, $tpl, $keep, $excepted, $plan);
        }
        if ($family === 'opnsense') {
            policy_plan_remove_orphans($root, 'cron', $dialect, $tpl, $keep, $excepted, $plan);
        }
        foreach ($objects as $o) {
            if ($o['kind'] === 'upnp_off') { policy_plan_upnp_off($root, $o, $plan); }
        }
        // --- WireGuard (VPN Manager) -------------------------------------------
        if ($family === 'opnsense') {
            policy_plan_wireguard($doc, $root, $tpl, $objects, $plan, $ctx);
            policy_plan_openvpn($doc, $root, $tpl, $objects, $plan);
            policy_plan_ipsec($doc, $root, $tpl, $objects, $plan);
            policy_plan_wg_peer_edit($root, $objects, $plan, $ctx);
            policy_plan_wg_peer_add($doc, $root, $objects, $plan, $ctx);
            policy_plan_hmu($doc, $root, $objects, $plan);
            policy_plan_ipsec_tunnel_edit($root, $objects, $plan, $ctx);
            policy_plan_openvpn_instance_edit($root, $objects, $plan, $ctx);
            policy_plan_ovpn_s2s($doc, $root, $tpl, $objects, $plan);
            policy_plan_ipsec_ra($doc, $root, $tpl, $objects, $plan);
            policy_plan_acme($doc, $root, $tpl, $objects, $plan, $ctx);
        }
        // Filter rule edits: OPNsense and pfSense (the legacy <filter> section; 3.140.0).
        policy_plan_rule_edit($doc, $root, $objects, $plan, $ctx);
        policy_plan_management_path($objects, $configAliases, $ctx['manager_ips'] ?? [], $plan);

        // HA: which sync items the changes touch.
        $catalog = policy_component_catalog();
        $origins = [];
        foreach ($conc['objects'] as $o) { $origins[$o['key']] = $o['origin']; }
        $types = [];
        foreach ($ctx['content']['components'] as $c) { $types[$c['key']] = $c['type']; }
        foreach ($plan['changes'] as $ch) {
            $type = $types[$origins[$ch['key']] ?? $ch['key']] ?? ($ch['kind'] === 'rule' ? 'filter_rule' : $ch['kind']);
            foreach ($catalog[$type]['sync'] ?? [] as $si) { $plan['sync_items'][$si] = true; }
        }
        $plan['sync_items'] = array_keys($plan['sync_items']);

        $plan['ok'] = !$plan['errors'];
        $changed = (bool)array_filter($plan['changes'], fn($c) => $c['op'] !== 'unchanged');
        return policy_plan_finish($plan, $baseXml, $changed ? $doc : null, $ctx);
    }
}

if (!function_exists('policy_plan_finish')) {
    function policy_plan_finish(array $plan, string $baseXml, ?DOMDocument $doc, array $ctx): array {
        $plan['changes'] = array_values(array_filter($plan['changes'], fn($c) => $c['op'] !== 'unchanged'));
        $plan['change_count'] = count($plan['changes']);
        if ($doc !== null) {
            $xml = $doc->saveXML();
            // Keep the declaration the device wrote, if any, rather than libxml's.
            if (preg_match('/^<\?xml[^>]*\?>/', $baseXml, $decl) && str_starts_with($xml, '<?xml')) {
                $xml = $decl[0] . substr($xml, strpos($xml, '?>') + 2);
            }
            $plan['xml'] = $xml;
            $plan['artifact_sha256'] = hash('sha256', $xml);
        } else {
            $plan['xml'] = null;
            $plan['artifact_sha256'] = $plan['change_count'] ? null : $plan['base_fingerprint'];
        }
        $plan['plan_hash'] = hash('sha256', policy_canonical_json([
            'base' => $plan['base_fingerprint'], 'revision' => (int)($ctx['revision_id'] ?? 0),
            'content_hash' => (string)($ctx['content_hash'] ?? ''), 'changes' => policy_redact($plan['changes']),
            'artifact' => $plan['artifact_sha256'], 'skipped' => array_column($plan['skipped'], 'key'),
        ]));
        return $plan;
    }
}

if (!function_exists('policy_plan_public')) {
    /** What may be stored, shown or audited: no artifact, everything redacted. */
    function policy_plan_public(array $plan): array {
        unset($plan['xml']);
        return policy_redact($plan);
    }
}

if (!function_exists('policy_find_managed')) {
    /** The node carrying the marker for tpl/key among $nodes. */
    function policy_find_managed(array $nodes, string $descrField, int $tpl, string $key): ?DOMElement {
        foreach ($nodes as $n) {
            $m = policy_parse_marker(policy_dom_text($n, $descrField));
            if ($m && $m[0] === $tpl && $m[1] === $key) {
                return $n;
            }
        }
        return null;
    }
}

if (!function_exists('policy_with_marker')) {
    function policy_with_marker(string $descr, int $tpl, string $key, bool $bottom = false): string {
        $descr = trim(preg_replace(POLICY_MARKER_RE, '', $descr));
        return trim($descr . ' ' . policy_marker($tpl, $key, $bottom));
    }
}

if (!function_exists('policy_apply_fields')) {
    /**
     * Set fields on an existing node; returns [field => [from, to]] for what
     * changed. $flags are presence flags (legacy dialect).
     */
    function policy_apply_fields(DOMElement $n, array $fields, array $flags = []): array {
        $diff = [];
        foreach ($fields as $f => $v) {
            $before = policy_dom_text($n, $f);
            // 3.145.1: pfSense writes free text HTML-escaped (an apostrophe becomes &apos; inside CDATA), so its <descr>
            // read back as "manager&apos;s" while the plan says "manager's": the read-back saw a change that was not
            // there and rolled the push back (lab VM, deployment 15). The same text is not a change.
            if ($f === 'descr' && $before !== null && $before !== (string)$v
                && html_entity_decode($before, ENT_QUOTES | ENT_HTML5, 'UTF-8') === (string)$v) {
                continue;
            }
            if (policy_dom_set($n, $f, (string)$v)) {
                $diff[$f] = [$before, (string)$v];
            }
        }
        foreach ($flags as $f => $on) {
            $before = policy_dom_child($n, $f) !== null;
            if (policy_dom_set_flag($n, $f, $on)) {
                $diff[$f] = [$before ? 'set' : 'unset', $on ? 'set' : 'unset'];
            }
        }
        return $diff;
    }
}

// --- aliases ----------------------------------------------------------------

if (!function_exists('policy_plan_alias')) {
    function policy_plan_alias(DOMDocument $doc, DOMElement $root, string $dialect, int $tpl, array $o,
                               array $mappings, array $configAliases, array &$plan): void {
        $info = policy_alias_nodes($root, $dialect);
        $descr = policy_with_marker($o['description'], $tpl, $o['key']);
        $content = $dialect === 'mvc' ? implode("\n", $o['content']) : implode(' ', $o['content']);
        $isUrl = $o['alias_type'] === 'urltable';
        if ($isUrl) {
            // URL table (3.89.0): OPNsense keeps the URL in <content> and the refresh interval in days (<updatefreq>);
            // pfSense keeps it in <url> with whole days.
            $fields = $dialect === 'mvc'
                ? ['enabled' => '1', 'name' => $o['name'], 'type' => 'urltable', 'content' => $o['content'][0],
                   'updatefreq' => (string)$o['updatefreq_days'], 'description' => $descr]
                : ['name' => $o['name'], 'type' => 'urltable', 'url' => $o['content'][0],
                   'updatefreq' => (string)max(1, (int)ceil((float)$o['updatefreq_days'])), 'address' => '', 'descr' => $descr];
        } else {
            $fields = $dialect === 'mvc'
                ? ['enabled' => '1', 'name' => $o['name'], 'type' => $o['alias_type'], 'content' => $content, 'description' => $descr]
                : ['name' => $o['name'], 'type' => $o['alias_type'], 'address' => $content, 'descr' => $descr];
        }
        $summary = ['name' => $o['name'], 'type' => $o['alias_type'], 'content' => policy_redact($o['content'])];
        $plan['managed'][] = ['kind' => 'alias', 'key' => $o['key'], 'name' => $o['name']];

        $node = policy_find_managed($info['nodes'], $info['descr'], $tpl, $o['key']);
        $op = 'modify';
        if ($node === null && isset($mappings[$o['key']])) {
            $node = $configAliases[strtolower($mappings[$o['key']])] ?? null;
            if ($node === null) {
                $plan['blockers'][] = "Alias {$o['name']}: the mapped object '{$mappings[$o['key']]}' no longer exists";
                return;
            }
            if (policy_parse_marker(policy_dom_text($node, $info['descr']))) {
                $plan['blockers'][] = "Alias {$o['name']}: the mapped object is already managed by a template";
                return;
            }
            $op = 'adopt';
        }
        if ($node !== null) {
            $other = $configAliases[strtolower($o['name'])] ?? null;
            if ($other !== null && !$other->isSameNode($node)) {
                $plan['blockers'][] = "Alias {$o['name']}: another alias already uses that name";
                return;
            }
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? $op : 'unchanged', 'kind' => 'alias', 'key' => $o['key'],
                                  'identity' => $o['name'], 'fields' => $diff, 'object' => $summary];
            return;
        }
        if (isset($configAliases[strtolower($o['name'])])) {
            $plan['blockers'][] = "Alias {$o['name']} already exists and is not managed by this template. "
                . 'It is not adopted automatically: map it explicitly or rename the template alias.';
            return;
        }
        $container = $info['container'] ?? ($dialect === 'mvc'
            ? policy_dom_ensure($root, 'OPNsense/Firewall/Alias/aliases') : policy_dom_ensure($root, 'aliases'));
        [$indent, $unit] = policy_dom_child_indent($container);
        if ($dialect === 'mvc') {
            $new = policy_dom_build($doc, 'alias', [
                'enabled' => '1', 'name' => $o['name'], 'type' => $o['alias_type'], 'proto' => '', 'interface' => '',
                'counters' => '0', 'updatefreq' => $isUrl ? (string)$o['updatefreq_days'] : '',
                'content' => $isUrl ? $o['content'][0] : $content, 'categories' => '', 'description' => $descr,
            ], ['uuid' => policy_uuid($tpl, $o['key'])], $indent, $unit);
        } else {
            $new = policy_dom_build($doc, 'alias', $fields, [], $indent, $unit);
        }
        policy_dom_insert($container, $new);
        $plan['changes'][] = ['op' => 'create', 'kind' => 'alias', 'key' => $o['key'], 'identity' => $o['name'],
                              'fields' => [], 'object' => $summary];
    }
}

// --- rules ------------------------------------------------------------------

if (!function_exists('policy_rule_fields')) {
    /** [fields, flags, newNodeFields] for a rule in a dialect. */
    function policy_rule_fields(array $o, string $dialect, int $tpl, int $sequence): array {
        $descr = policy_with_marker($o['description'], $tpl, $o['key'], $o['position'] === 'bottom');
        if ($dialect === 'mvc') {
            $net = fn(string $v) => $v === 'self' ? '(self)' : (str_starts_with($v, 'net:') ? substr($v, 4) : $v);
            $proto = ['any' => 'any', 'tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'icmp' => 'ICMP'][$o['protocol']];
            $f = [
                'enabled' => '1', 'sequence' => (string)$sequence, 'action' => $o['action'], 'quick' => '1',
                'interface' => implode(',', $o['interfaces']), 'direction' => $o['direction'],
                'ipprotocol' => $o['ipprotocol'], 'protocol' => $proto,
                'source_net' => $net($o['source']), 'source_not' => '0', 'source_port' => $o['source_port'],
                'destination_net' => $net($o['destination']), 'destination_not' => '0',
                'destination_port' => $o['destination_port'], 'log' => $o['log'] ? '1' : '0', 'description' => $descr,
            ];
            $new = ['enabled' => '1', 'statetype' => 'keep', 'sequence' => (string)$sequence, 'action' => $o['action'],
                    'quick' => '1', 'interfacenot' => '0', 'interface' => $f['interface'], 'direction' => $o['direction'],
                    'ipprotocol' => $o['ipprotocol'], 'protocol' => $proto, 'source_net' => $f['source_net'],
                    'source_not' => '0', 'source_port' => $o['source_port'], 'destination_net' => $f['destination_net'],
                    'destination_not' => '0', 'destination_port' => $o['destination_port'], 'gateway' => '',
                    'log' => $f['log'], 'categories' => '', 'description' => $descr];
            return [$f, [], $new];
        }
        $ep = function (string $v, string $port) {
            $e = match (true) {
                $v === 'any'                => ['any' => ''],
                $v === 'self'               => ['network' => '(self)'],
                str_starts_with($v, 'net:') => ['network' => substr($v, 4)],
                default                     => ['address' => $v],
            };
            if ($port !== '') { $e['port'] = $port; }
            return $e;
        };
        $f = ['type' => $o['action'], 'interface' => implode(',', $o['interfaces']), 'ipprotocol' => $o['ipprotocol'],
              'descr' => $descr];
        if ($o['protocol'] !== 'any') { $f['protocol'] = $o['protocol']; }
        if ($o['floating']) { $f['floating'] = 'yes'; $f['quick'] = 'yes'; $f['direction'] = $o['direction']; }
        $new = ['tracker' => policy_tracker($tpl, $o['key'])] + $f
             + ['source' => $ep($o['source'], $o['source_port']), 'destination' => $ep($o['destination'], $o['destination_port'])];
        if ($o['log']) { $new['log'] = ''; }
        return [$f, ['log' => $o['log']], $new];
    }
}

if (!function_exists('policy_legacy_endpoint_set')) {
    /** Rewrite a legacy <source>/<destination> block; returns [from, to] or null. */
    function policy_legacy_endpoint_set(DOMElement $rule, string $which, array $want): ?array {
        $cur = policy_dom_child($rule, $which);
        $have = [];
        if ($cur) {
            foreach (policy_dom_children($cur) as $c) { $have[$c->nodeName] = $c->nodeName === 'any' ? '' : $c->textContent; }
        }
        ksort($have);
        $w = $want;
        ksort($w);
        if ($have === $w) {
            return null;
        }
        $doc = $rule->ownerDocument;
        $indent = $cur ? (policy_dom_indent($cur) ?? '') : policy_dom_child_indent($rule)[0];
        [, $unit] = policy_dom_child_indent($rule);
        $new = policy_dom_build($doc, $which, $want, [], $indent, $unit);
        if ($cur) {
            $rule->replaceChild($new, $cur);
        } else {
            policy_dom_insert($rule, $new);
        }
        $fmt = fn($a) => implode(' ', array_map(fn($k, $v) => $v === '' ? $k : "{$k}={$v}", array_keys($a), $a));
        return [$fmt($have), $fmt($w)];
    }
}

if (!function_exists('policy_plan_rules')) {
    /**
     * Create / modify a template's rules and place them as one block per
     * position. Only this template's nodes are ever moved.
     */
    function policy_plan_rules(DOMDocument $doc, DOMElement $root, string $dialect, int $tpl, array $rules,
                               array $mappings, array &$plan): void {
        $info = policy_rule_nodes($root, $dialect);
        $container = $info['container'] ?? ($dialect === 'mvc'
            ? policy_dom_ensure($root, 'OPNsense/Firewall/Filter/rules') : policy_dom_ensure($root, 'filter'));
        $descrF = $info['descr'];
        $before = array_map(fn($n) => spl_object_id($n), policy_dom_children($container, 'rule'));

        $byPos = ['top' => [], 'bottom' => []];
        foreach ($rules as $o) { $byPos[$o['position'] === 'bottom' ? 'bottom' : 'top'][] = $o; }

        $placed = ['top' => [], 'bottom' => []];
        foreach (['top', 'bottom'] as $pos) {
            foreach ($byPos[$pos] as $i => $o) {
                $seq = $pos === 'top' ? $i + 1 : 99000 + $i;
                [$fields, $flags, $newFields] = policy_rule_fields($o, $dialect, $tpl, $seq);
                $plan['managed'][] = ['kind' => 'rule', 'key' => $o['key'], 'position' => $pos];
                $summary = ['action' => $o['action'], 'interfaces' => $o['interfaces'], 'protocol' => $o['protocol'],
                            'source' => $o['source'], 'source_port' => $o['source_port'],
                            'destination' => $o['destination'], 'destination_port' => $o['destination_port'],
                            'direction' => $o['direction'], 'floating' => $o['floating'], 'log' => $o['log'],
                            'position' => $pos, 'order' => $i];
                $node = policy_find_managed(policy_dom_children($container, 'rule'), $descrF, $tpl, $o['key']);
                $op = 'modify';
                if ($node === null && isset($mappings[$o['key']])) {
                    foreach (policy_dom_children($container, 'rule') as $n) {
                        $ref = $n->getAttribute('uuid') ?: (string)policy_dom_text($n, 'tracker');
                        if ($ref !== '' && $ref === $mappings[$o['key']]) { $node = $n; }
                    }
                    if ($node === null || policy_parse_marker(policy_dom_text($node, $descrF))) {
                        $plan['blockers'][] = "Rule {$o['key']}: the mapped rule '{$mappings[$o['key']]}' is missing or already managed";
                        continue;
                    }
                    $op = 'adopt';
                }
                if ($node !== null) {
                    $diff = policy_apply_fields($node, $fields, $flags);
                    if ($dialect === 'legacy') {
                        foreach (['source', 'destination'] as $w) {
                            if ($d = policy_legacy_endpoint_set($node, $w, $newFields[$w])) { $diff[$w] = $d; }
                        }
                        foreach (['floating', 'quick', 'direction', 'protocol'] as $opt) {
                            if (!isset($fields[$opt]) && ($c = policy_dom_child($node, $opt))) {
                                $diff[$opt] = [$c->textContent, null];
                                policy_dom_remove($c);
                            }
                        }
                        if (policy_dom_child($node, 'disabled')) {
                            $diff['disabled'] = ['set', 'unset'];
                            policy_dom_remove(policy_dom_child($node, 'disabled'));
                        }
                    }
                    $plan['changes'][] = ['op' => $diff ? $op : 'unchanged', 'kind' => 'rule', 'key' => $o['key'],
                                          'identity' => $o['description'] ?: $o['key'], 'fields' => $diff, 'object' => $summary];
                } else {
                    [$indent, $unit] = policy_dom_child_indent($container);
                    $attrs = $dialect === 'mvc' ? ['uuid' => policy_uuid($tpl, $o['key'])] : [];
                    $node = policy_dom_build($doc, 'rule', $newFields, $attrs, $indent, $unit);
                    policy_dom_insert($container, $node);
                    $plan['changes'][] = ['op' => 'create', 'kind' => 'rule', 'key' => $o['key'],
                                          'identity' => $o['description'] ?: $o['key'], 'fields' => [], 'object' => $summary];
                }
                $placed[$pos][] = $node;
            }
        }

        // Placement: detach this template's placed nodes, then insert the top
        // block after leading blocks of lower-id templates and the bottom
        // block before trailing blocks of higher-id templates.
        foreach (array_merge($placed['top'], $placed['bottom']) as $n) {
            if ($n->parentNode) { policy_dom_remove($n); }
        }
        $marker = fn(DOMElement $n) => policy_parse_marker(policy_dom_text($n, $descrF));
        $topRef = null;
        foreach (policy_dom_children($container, 'rule') as $n) {
            $m = $marker($n);
            if ($m && $m[0] < $tpl && !$m[2]) { continue; }     // lower-id template's top block
            $topRef = $n;
            break;
        }
        foreach ($placed['top'] as $n) {
            policy_dom_insert($container, $n, $topRef);
        }
        $all = policy_dom_children($container, 'rule');
        $bottomRef = null;
        for ($i = count($all) - 1; $i >= 0; $i--) {
            $m = $marker($all[$i]);
            if ($m && $m[0] > $tpl && $m[2]) { $bottomRef = $all[$i]; continue; }   // higher-id template's bottom block
            break;
        }
        foreach ($placed['bottom'] as $n) {
            policy_dom_insert($container, $n, $bottomRef);
        }

        // Did the order of pre-existing rules change?
        $existing = array_flip($before);
        $after = array_values(array_filter(array_map(fn($n) => spl_object_id($n), policy_dom_children($container, 'rule')),
                                           fn($id) => isset($existing[$id])));
        if ($after !== $before) {
            $plan['changes'][] = ['op' => 'reorder', 'kind' => 'rule', 'key' => '*', 'identity' => 'rule order',
                                  'fields' => [], 'object' => ['section' => $dialect]];
        }

        if ($dialect === 'mvc' && $placed['top']) {
            $ties = 0;
            foreach (policy_dom_children($container, 'rule') as $n) {
                if (!policy_parse_marker(policy_dom_text($n, $descrF)) && (int)policy_dom_text($n, 'sequence') <= count($placed['top'])) {
                    $ties++;
                }
            }
            if ($ties) {
                $plan['warnings'][] = sprintf('%d unmanaged MVC rule(s) use sequence numbers inside the managed top band (1-%d); '
                    . 'order between equal sequence numbers is decided by OPNsense and has not been verified on a live device.',
                    $ties, count($placed['top']));
            }
        }
    }
}

if (!function_exists('policy_plan_has_managed')) {
    function policy_plan_has_managed(DOMElement $root, string $kind, array $dialect, int $tpl): bool {
        $info = $kind === 'rule' ? policy_rule_nodes($root, $dialect['rules']) : policy_alias_nodes($root, $dialect['aliases']);
        foreach ($info['nodes'] as $n) {
            $m = policy_parse_marker(policy_dom_text($n, $info['descr']));
            if ($m && $m[0] === $tpl) { return true; }
        }
        return false;
    }
}

if (!function_exists('policy_marked_nodes')) {
    /**
     * The configuration nodes of one kind that can carry a template marker, and the field the marker is in.
     *
     * @return array{nodes: DOMElement[], descr: string}
     */
    function policy_marked_nodes(DOMElement $root, string $kind, array $dialect): array {
        $mvc = ['syslog' => ['OPNsense/Syslog/destinations', 'destination'], 'dnsbl' => ['OPNsense/unboundplus/dnsbl', 'blocklist'],
                'cron' => ['OPNsense/cron/jobs', 'job']];
        if (isset($mvc[$kind])) {
            $c = policy_dom_path($root, $mvc[$kind][0]);
            return ['nodes' => $c ? policy_dom_children($c, $mvc[$kind][1]) : [], 'descr' => 'description'];
        }
        return $kind === 'rule' ? policy_rule_nodes($root, $dialect['rules']) : policy_alias_nodes($root, $dialect['aliases']);
    }
}

if (!function_exists('policy_plan_remove_orphans')) {
    /**
     * Remove this template's managed objects that the revision no longer
     * contains. Objects under an exception are left alone.
     */
    function policy_plan_remove_orphans(DOMElement $root, string $kind, array $dialect, int $tpl, array $keep,
                                        array $excepted, array &$plan): void {
        $info = policy_marked_nodes($root, $kind, $dialect);
        foreach ($info['nodes'] as $n) {
            $m = policy_parse_marker(policy_dom_text($n, $info['descr']));
            if (!$m || $m[0] !== $tpl || isset($keep[$m[1]])) {
                continue;
            }
            if (isset($excepted[$m[1]])) {
                $plan['warnings'][] = "Managed {$kind} {$m[1]} is under an exception and is left as it is";
                continue;
            }
            $identity = (string)(policy_dom_text($n, 'name') ?? $m[1]);
            policy_dom_remove($n);
            $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => $m[1], 'identity' => $identity,
                                  'fields' => [], 'object' => []];
        }
    }
}

// --- settings ---------------------------------------------------------------

if (!function_exists('policy_plan_dns')) {
    function policy_plan_dns(DOMElement $root, array $o, array &$plan): void {
        $sys = policy_dom_ensure($root, 'system');
        $nodes = policy_dom_children($sys, 'dnsserver');
        $cur = array_values(array_filter(array_map(fn($n) => trim($n->textContent), $nodes), fn($v) => $v !== ''));
        $plan['managed'][] = ['kind' => 'dns', 'key' => $o['key'], 'value' => $o['servers']];
        if ($cur === $o['servers'] && count($nodes) === count($cur)) {
            return;
        }
        $ref = null;
        if ($nodes) {
            $last = end($nodes);
            $ref = $last->nextSibling;
            while ($ref && !($ref instanceof DOMElement)) { $ref = $ref->nextSibling; }
            foreach ($nodes as $n) { policy_dom_remove($n); }
        }
        foreach ($o['servers'] as $s) {
            $n = $root->ownerDocument->createElement('dnsserver');
            $n->appendChild($root->ownerDocument->createTextNode($s));
            policy_dom_insert($sys, $n, $ref);
        }
        if ($root->nodeName === 'pfsense') {
            foreach (policy_dom_children($sys) as $c) {
                if (preg_match('/^dns\dgw$/', $c->nodeName) && !in_array(trim($c->textContent), ['', 'none'], true)) {
                    $plan['warnings'][] = "pfSense {$c->nodeName} binds a DNS server to a gateway; it is not managed and may now refer to a different server";
                }
            }
        }
        $plan['changes'][] = ['op' => 'modify', 'kind' => 'dns', 'key' => $o['key'], 'identity' => 'system/dnsserver',
                              'fields' => ['servers' => [implode(' ', $cur), implode(' ', $o['servers'])]],
                              'object' => ['servers' => $o['servers']]];
    }
}

if (!function_exists('policy_plan_ntp')) {
    function policy_plan_ntp(DOMElement $root, array $o, array &$plan): void {
        $sys = policy_dom_ensure($root, 'system');
        $want = implode(' ', $o['servers']);
        $before = policy_dom_text($sys, 'timeservers');
        $plan['managed'][] = ['kind' => 'ntp', 'key' => $o['key'], 'value' => $o['servers']];
        if (trim((string)$before) === $want) {
            return;
        }
        policy_dom_set($sys, 'timeservers', $want);
        $plan['changes'][] = ['op' => 'modify', 'kind' => 'ntp', 'key' => $o['key'], 'identity' => 'system/timeservers',
                              'fields' => ['servers' => [$before, $want]], 'object' => ['servers' => $o['servers']]];
    }
}

if (!function_exists('policy_plan_syslog')) {
    function policy_plan_syslog(DOMDocument $doc, DOMElement $root, string $family, int $tpl, array $o,
                                array $mappings, array $tracked, array &$plan): void {
        $summary = ['host' => $o['host'], 'port' => $o['port'], 'transport' => $o['transport']];
        if ($family === 'pfsense') {
            $sys = policy_dom_ensure($root, 'syslog');
            $want = $o['host'] . ':' . $o['port'];
            $slots = ['remoteserver', 'remoteserver2', 'remoteserver3'];
            $prev = $tracked[$o['key']] ?? null;
            $plan['managed'][] = ['kind' => 'syslog', 'key' => $o['key'], 'value' => $want];
            $target = null;
            foreach ($slots as $s) {
                if (trim((string)policy_dom_text($sys, $s)) === $want) {
                    if (policy_dom_set_flag($sys, 'enable', true)) {
                        $plan['changes'][] = ['op' => 'modify', 'kind' => 'syslog', 'key' => $o['key'],
                                              'identity' => 'syslog/enable', 'fields' => ['enable' => ['unset', 'set']],
                                              'object' => $summary];
                    }
                    return;
                }
                if ($prev !== null && trim((string)policy_dom_text($sys, $s)) === $prev) { $target = $s; }
            }
            $op = 'modify';
            if ($target === null) {
                foreach ($slots as $s) {
                    if (trim((string)policy_dom_text($sys, $s)) === '') { $target = $s; $op = 'create'; break; }
                }
            }
            if ($target === null) {
                $plan['blockers'][] = 'All three pfSense remote syslog slots are used by settings this template does not manage';
                return;
            }
            $before = policy_dom_text($sys, $target);
            policy_dom_set($sys, $target, $want);
            policy_dom_set_flag($sys, 'enable', true);
            $plan['warnings'][] = 'pfSense remote syslog categories (logall, filter, ...) are not managed; review them on the firewall';
            $plan['changes'][] = ['op' => $op, 'kind' => 'syslog', 'key' => $o['key'], 'identity' => "syslog/{$target}",
                                  'fields' => [$target => [$before, $want]], 'object' => $summary];
            return;
        }

        $dest = policy_dom_ensure($root, 'OPNsense/Syslog/destinations');
        $nodes = policy_dom_children($dest, 'destination');
        $descr = policy_with_marker('Remote syslog', $tpl, $o['key']);
        $fields = ['enabled' => '1', 'transport' => $o['transport'], 'hostname' => $o['host'], 'port' => $o['port'],
                   'description' => $descr];
        $plan['managed'][] = ['kind' => 'syslog', 'key' => $o['key'], 'value' => $o['host'] . ':' . $o['port']];
        $node = policy_find_managed($nodes, 'description', $tpl, $o['key']);
        $op = 'modify';
        if ($node === null && isset($mappings[$o['key']])) {
            foreach ($nodes as $n) { if ($n->getAttribute('uuid') === $mappings[$o['key']]) { $node = $n; } }
            if ($node === null || policy_parse_marker(policy_dom_text($node, 'description'))) {
                $plan['blockers'][] = "Syslog {$o['key']}: the mapped destination is missing or already managed";
                return;
            }
            $op = 'adopt';
        }
        if ($node !== null) {
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? $op : 'unchanged', 'kind' => 'syslog', 'key' => $o['key'],
                                  'identity' => $o['host'], 'fields' => $diff, 'object' => $summary];
            return;
        }
        foreach ($nodes as $n) {
            if (policy_dom_text($n, 'hostname') === $o['host'] && policy_dom_text($n, 'port') === $o['port']) {
                $plan['blockers'][] = "An unmanaged syslog destination for {$o['host']}:{$o['port']} already exists; map it explicitly";
                return;
            }
        }
        [$indent, $unit] = policy_dom_child_indent($dest);
        $new = policy_dom_build($doc, 'destination', [
            'enabled' => '1', 'transport' => $o['transport'], 'program' => '', 'level' => '', 'facility' => '',
            'hostname' => $o['host'], 'certificate' => '', 'port' => $o['port'], 'rfc5424' => '0', 'description' => $descr,
        ], ['uuid' => policy_uuid($tpl, $o['key'])], $indent, $unit);
        policy_dom_insert($dest, $new);
        $plan['changes'][] = ['op' => 'create', 'kind' => 'syslog', 'key' => $o['key'], 'identity' => $o['host'],
                              'fields' => [], 'object' => $summary];
    }
}

// --- DNS filtering --------------------------------------------------------------

if (!function_exists('policy_dns_objects')) {
    /**
     * Concrete object for a dns_blocklist component (3.106.0): one Unbound blocklist policy. OPNsense's own lists are
     * downloaded by the firewall from their publishers; OPNManager domain feeds are served from a tokenised URL like
     * the IP reputation list.
     */
    function policy_dns_objects(array $c, array $s, array $ctx, array &$errors, string $where): array {
        require_once __DIR__ . '/../security/dns.php';
        $fw = (int)($ctx['firewall_id'] ?? 0);
        $tpl = (int)($ctx['template_id'] ?? 0);
        if ($fw <= 0 || $tpl <= 0) {
            $errors[] = "{$where}: DNS filtering needs a concrete firewall and template";
            return [];
        }
        $catalog = security_dns_list_catalog();
        $lists = array_values(array_unique(array_map('strval', (array)$s['lists'])));
        foreach ($lists as $l) {
            if (!isset($catalog[$l])) { $errors[] = "{$where}: '{$l}' is not a DNS blocklist OPNsense provides"; }
        }
        $feeds = array_values(array_unique(array_map('strval', (array)$s['feeds'])));
        foreach ($feeds as $slug) {
            $p = security_rep_feed_by_slug($slug);
            $d = $p ? security_dns_feed_delivery($p) : ['ok' => false, 'reason' => 'unknown feed'];
            if (!$d['ok']) { $errors[] = "{$where}: feed " . ($p['name'] ?? $slug) . " cannot be used: {$d['reason']}"; }
        }
        $dom = function (array $v, string $what) use (&$errors, $where): array {
            $out = [];
            foreach ($v as $d) {
                $n = security_feed_normalize_domain((string)$d);
                if (!$n['ok']) { $errors[] = "{$where}: {$what} '{$d}' is not usable: {$n['reason']}"; continue; }
                $out[] = $n['value'];
            }
            return array_values(array_unique($out));
        };
        $block = $dom((array)$s['block_domains'], 'blocked domain');
        $allow = $dom((array)$s['allow_domains'], 'allowed domain');
        // The manager's own name always resolves, whatever the lists contain (the agent checks in by that name).
        $allow = array_values(array_unique(array_merge($allow, security_dns_protected_domains())));
        foreach (security_dns_protected_domains() as $ph) {
            foreach ($block as $b) {
                if ($b === $ph || str_ends_with($ph, '.' . $b)) { $errors[] = "{$where}: blocking '{$b}' would block the OPNManager server ({$ph}) the firewall checks in to"; }
            }
        }
        $nets = [];
        foreach ((array)$s['source_nets'] as $n) {
            $n = strtolower(trim((string)$n));
            if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $errors[] = "{$where}: client network '{$n}' is not an address or network-aligned CIDR"; continue; }
            $nets[] = $n;
        }
        if (!$lists && !$feeds && !$block) {
            $errors[] = "{$where}: choose at least one blocklist, feed or blocked domain";
        }
        $urls = $feeds ? [security_rep_url($fw, $tpl, (string)$c['key'])] : [];
        return [['kind' => 'dnsbl', 'key' => $c['key'] . '__dnsbl', 'origin' => $c['key'], 'lists' => $lists, 'urls' => $urls,
                 'block_domains' => $block, 'allow_domains' => $allow, 'source_nets' => $nets, 'nxdomain' => (bool)$s['nxdomain'],
                 'description' => mb_substr((string)$s['description'], 0, 200)],
                // OPNsense refreshes blocklists only when its "unbound dnsbl" action runs: a daily job, at a minute spread
                // by firewall so a fleet does not download at once (deterministic, so re-planning converges).
                ['kind' => 'dnsbl_cron', 'key' => $c['key'] . '__refresh', 'origin' => $c['key'], 'minute' => (string)(($fw * 7) % 60),
                 'hour' => (string)(3 + $fw % 3), 'description' => 'Refresh DNS blocklists']];
    }
}

if (!function_exists('policy_plan_dnsbl')) {
    /** Create, adopt or update this template's Unbound blocklist policy (OPNsense/unboundplus/dnsbl/blocklist). */
    function policy_plan_dnsbl(DOMDocument $doc, DOMElement $root, int $tpl, array $o, array $mappings, array &$plan): void {
        $gen = policy_dom_path($root, 'OPNsense/unboundplus/general');
        if (!$gen || trim((string)policy_dom_text($gen, 'enabled')) !== '1') {
            $plan['blockers'][] = 'Unbound DNS is not enabled on this firewall, so a DNS blocklist would have no effect. Turn on Unbound (Services > Unbound DNS) or remove DNS filtering from the template.';
            return;
        }
        $parent = policy_dom_ensure($root, 'OPNsense/unboundplus/dnsbl');
        $nodes = policy_dom_children($parent, 'blocklist');
        $descr = policy_with_marker($o['description'] !== '' ? $o['description'] : 'DNS filtering', $tpl, $o['key']);
        $fields = ['enabled' => '1', 'type' => implode(',', $o['lists']), 'lists' => implode(',', $o['urls']),
                   'allowlists' => implode(',', $o['allow_domains']), 'blocklists' => implode(',', $o['block_domains']), 'wildcards' => '',
                   'source_nets' => implode(',', $o['source_nets']), 'address' => '', 'nxdomain' => $o['nxdomain'] ? '1' : '0',
                   'cache_ttl' => '72000', 'description' => $descr];
        $summary = ['lists' => $o['lists'], 'feeds_url' => (bool)$o['urls'], 'blocked_domains' => count($o['block_domains']),
                    'allowed_domains' => count($o['allow_domains']), 'clients' => $o['source_nets'] ?: ['all'], 'nxdomain' => $o['nxdomain']];
        $plan['managed'][] = ['kind' => 'dnsbl', 'key' => $o['key'], 'value' => implode(',', $o['lists'])];
        $plan['warnings'][] = 'DNS filtering only affects clients that use this firewall for DNS. Add the "Force DNS through the firewall" protection so clients cannot bypass it.';
        $node = policy_find_managed($nodes, 'description', $tpl, $o['key']);
        $op = 'modify';
        if ($node === null && isset($mappings[$o['key']])) {
            foreach ($nodes as $n) { if ($n->getAttribute('uuid') === $mappings[$o['key']]) { $node = $n; } }
            if ($node === null || policy_parse_marker((string)policy_dom_text($node, 'description'))) {
                $plan['blockers'][] = "DNS filtering {$o['key']}: the mapped blocklist policy is missing or already managed";
                return;
            }
            $op = 'adopt';
        }
        if ($node !== null) {
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? $op : 'unchanged', 'kind' => 'dnsbl', 'key' => $o['key'],
                                  'identity' => 'DNS blocklist: ' . ($o['description'] ?: 'DNS filtering'), 'fields' => $diff, 'object' => $summary];
            return;
        }
        [$indent, $unit] = policy_dom_child_indent($parent);
        $new = policy_dom_build($doc, 'blocklist', $fields, ['uuid' => policy_uuid($tpl, $o['key'])], $indent, $unit);
        policy_dom_insert($parent, $new);
        $plan['changes'][] = ['op' => 'create', 'kind' => 'dnsbl', 'key' => $o['key'], 'identity' => 'DNS blocklist: ' . ($o['description'] ?: 'DNS filtering'),
                              'fields' => [], 'object' => $summary];
    }
}

if (!function_exists('policy_plan_dnsbl_cron')) {
    /** The managed daily cron job that refreshes the firewall's Unbound blocklists (OPNsense/cron/jobs/job). */
    function policy_plan_dnsbl_cron(DOMDocument $doc, DOMElement $root, int $tpl, array $o, array &$plan): void {
        $gen = policy_dom_path($root, 'OPNsense/unboundplus/general');
        if (!$gen || trim((string)policy_dom_text($gen, 'enabled')) !== '1') {
            return;   // policy_plan_dnsbl() has already blocked the plan
        }
        $parent = policy_dom_ensure($root, 'OPNsense/cron/jobs');
        $fields = ['origin' => 'cron', 'enabled' => '1', 'minutes' => $o['minute'], 'hours' => $o['hour'], 'days' => '*', 'months' => '*',
                   'weekdays' => '*', 'who' => 'root', 'command' => 'unbound dnsbl', 'parameters' => '',
                   'description' => policy_with_marker($o['description'], $tpl, $o['key'])];
        $summary = ['schedule' => sprintf('daily at %02d:%02d', (int)$o['hour'], (int)$o['minute']), 'command' => 'unbound dnsbl'];
        $plan['managed'][] = ['kind' => 'cron', 'key' => $o['key'], 'value' => $summary['schedule']];
        $node = policy_find_managed(policy_dom_children($parent, 'job'), 'description', $tpl, $o['key']);
        if ($node !== null) {
            $diff = policy_apply_fields($node, $fields);
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'cron', 'key' => $o['key'], 'identity' => 'Cron: refresh DNS blocklists',
                                  'fields' => $diff, 'object' => $summary];
            return;
        }
        [$indent, $unit] = policy_dom_child_indent($parent);
        policy_dom_insert($parent, policy_dom_build($doc, 'job', $fields, ['uuid' => policy_uuid($tpl, $o['key'])], $indent, $unit));
        $plan['changes'][] = ['op' => 'create', 'kind' => 'cron', 'key' => $o['key'], 'identity' => 'Cron: refresh DNS blocklists', 'fields' => [], 'object' => $summary];
    }
}

if (!function_exists('policy_plan_upnp_off')) {
    /** Switch the UPnP plugin off: os-upnp treats the presence of <enable> as "on". Nothing to do when it is absent. */
    function policy_plan_upnp_off(DOMElement $root, array $o, array &$plan): void {
        $plan['managed'][] = ['kind' => 'upnp', 'key' => $o['key'], 'value' => 'off'];
        $cfg = policy_dom_path($root, 'installedpackages/miniupnpd/config');
        $en = $cfg ? policy_dom_child($cfg, 'enable') : null;
        if ($en === null) {
            $plan['changes'][] = ['op' => 'unchanged', 'kind' => 'upnp', 'key' => $o['key'], 'identity' => 'UPnP', 'fields' => [], 'object' => ['upnp' => 'off']];
            return;
        }
        $before = trim($en->textContent);
        policy_dom_remove($en);
        $plan['warnings'][] = 'Turning off UPnP stops devices on the network opening ports on their own; games consoles and some conferencing tools may need a port forward instead.';
        $plan['changes'][] = ['op' => 'modify', 'kind' => 'upnp', 'key' => $o['key'], 'identity' => 'UPnP', 'fields' => ['enable' => [$before !== '' ? $before : 'set', 'unset']],
                              'object' => ['upnp' => 'off']];
    }
}

// --- management path ----------------------------------------------------------

if (!function_exists('policy_management_guard_objects')) {
    /**
     * The management guard (3.134.0): the agent and the manager must never be cut off by a rule OPNManager puts on a
     * firewall, so that a bad policy can always be undone from here.
     *
     * When a template's objects contain any rule that is not a pass, one rule is put first in the template's block:
     *   in   pass quick, every interface, from the manager's addresses to the firewall itself, any protocol and port
     * floating with quick, ahead of every block rule of the template (top position, first), with an alias of the
     * manager's addresses (setting policy_manager_source_ips). The plan-time check (policy_plan_management_path) still
     * refuses a block rule that could match the manager: the guard is the second layer, not a reason to relax the first.
     *
     * 3.145.0: there is no longer an "out" rule (firewall itself -> manager). It broke what it was meant to protect: on
     * fw48 (OPNsense 26.7, push #8, 2026-12-22) it took over the firewall's own traffic to the manager from OPNsense's
     * built-in "pass out route-to (wan gw) from (wan) ... allow-opts" rule, and every agent check-in (TCP 443) timed out
     * while ICMP still answered, until the firewall's recovery timer reverted the push 15 minutes later. Traffic the
     * firewall originates is already passed by the platform's own rule and is only ever matched by outbound rules, so
     * instead policy_plan_management_path refuses any block rule that applies outbound to any destination.
     * A removal ('remove' mode) has no objects, so nothing is guarded or kept: the guard goes with the template.
     *
     * @param list<array> $objects
     * @param array $ctx the planning context (manager_ips)
     * @return list<array>
     */
    function policy_management_guard_objects(array $objects, array $ctx, int $tpl, DOMElement $root): array {
        $managerIps = (array)($ctx['manager_ips'] ?? []);
        $blocks = false;
        foreach ($objects as $o) {
            if (($o['kind'] ?? '') === 'rule' && ($o['action'] ?? 'pass') !== 'pass') { $blocks = true; break; }
        }
        $ips = array_values(array_filter($managerIps, fn($ip) => policy_valid_ip((string)$ip)));
        if (!$blocks || !$ips) {
            return $objects;
        }
        $ifs = [];
        if ($node = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($node) as $c) {
                if ($c->nodeName !== 'lo0') { $ifs[] = $c->nodeName; }
            }
        }
        if (!$ifs) {
            return $objects;
        }
        $v6 = (bool)array_filter($ips, fn($ip) => str_contains($ip, ':'));
        $v4 = (bool)array_filter($ips, fn($ip) => !str_contains($ip, ':'));
        $proto = $v4 && $v6 ? 'inet46' : ($v6 ? 'inet6' : 'inet');
        $alias = 'OPNMGR_MGR_T' . $tpl;
        $base = ['kind' => 'rule', 'origin' => 'opnmgr_mgmt_guard', 'action' => 'pass', 'interfaces' => $ifs, 'ipprotocol' => $proto,
                 // Logged (3.137.0): the manager's own connection must always be visible in the firewall log. Unlogged, the
                 // 2026-12-20 outage left no trace of whether the agent's traffic was leaving the firewall.
                 'protocol' => 'any', 'source_port' => '', 'destination_port' => '', 'log' => true, 'floating' => true, 'position' => 'top'];
        $guard = [
            ['kind' => 'alias', 'key' => 'opnmgr_mgmt_guard__hosts', 'origin' => 'opnmgr_mgmt_guard', 'name' => $alias, 'alias_type' => 'host',
             'content' => $ips, 'description' => 'OPNManager management guard: the manager\'s addresses'],
            $base + ['key' => 'opnmgr_mgmt_guard__in', 'direction' => 'in', 'source' => $alias, 'destination' => 'self',
                     'description' => 'OPNManager management guard: the manager can always reach this firewall'],
        ];
        return array_merge($guard, $objects);
    }
}

if (!function_exists('policy_rule_blocks_own_traffic')) {
    /**
     * 3.145.0: a block applied outbound also sees the firewall's own traffic (the agent's check-ins), so one aimed at
     * any destination could cut the agent off. There is no outbound guard rule any more (it broke fw48's check-ins on
     * 2026-12-22), so policy_plan_management_path refuses such a rule instead.
     */
    function policy_rule_blocks_own_traffic(array $o, callable $portsHit): bool {
        return ($o['direction'] ?? 'in') !== 'in' && in_array($o['destination'], ['any', ''], true)
            && ($o['destination_port'] === '' || $portsHit($o['destination_port']));
    }

    /** Whether a block rule could stop traffic to the manager at $ip: aimed at it, or (3.145.0) outbound to anything. */
    function policy_rule_blocks_manager_outbound(array $o, string $ip, callable $matches, callable $portsHit): bool {
        $aimed = $o['destination'] !== 'self' && $o['destination'] !== 'any' && $matches($o['destination'], $ip)
                 && ($o['destination_port'] === '' || $portsHit($o['destination_port']));
        return $aimed || policy_rule_blocks_own_traffic($o, $portsHit);
    }
}

if (!function_exists('policy_plan_management_path')) {
    /**
     * Refuse plans that could cut the manager off.
     *
     * The manager reaches a firewall from known source addresses
     * (policy_manager_source_ips) for SSH, the GUI and tunnels, and the agent
     * reaches the manager outbound on 443. A managed block/reject rule that
     * could match either is a blocker. When the manager's addresses are not
     * configured nothing can be proven, so every block/reject rule is a blocker
     * until they are.
     */
    function policy_plan_management_path(array $objects, array $configAliases, array $managerIps, array &$plan): void {
        $tplAlias = [];
        foreach ($objects as $o) {
            if ($o['kind'] === 'alias') { $tplAlias[strtolower($o['name'])] = $o; }
        }
        $mgmtPorts = ['22', '80', '443', '8443'];
        $matches = function (string $ep, string $ip) use ($tplAlias): bool {
            if ($ep === 'any' || str_starts_with($ep, 'net:') || $ep === 'self') {
                return $ep !== 'self';
            }
            if (policy_valid_ip($ep) || policy_valid_cidr($ep)) {
                return policy_ip_in($ip, $ep);
            }
            $a = $tplAlias[strtolower($ep)] ?? null;
            if ($a !== null && (in_array($a['alias_type'] ?? '', ['urltable', 'external'], true) || !empty($a['emergency']))) {
                // A URL table's content is fetched later: only an OPNManager reputation list, which is composed without
                // any manager address (security_rep_compose), is known not to contain the manager.
                return empty($a['excludes_manager']);
            }
            if ($a !== null) {
                foreach ($a['content'] as $c) { if (policy_valid_ip($c) || policy_valid_cidr($c)) { if (policy_ip_in($ip, $c)) { return true; } } }
                return false;
            }
            return true;   // an alias we cannot see into could contain anything
        };
        $portsHit = function (string $port) use ($tplAlias, $mgmtPorts): bool {
            if ($port === '') { return true; }
            $list = isset($tplAlias[strtolower($port)]) ? $tplAlias[strtolower($port)]['content'] : [$port];
            foreach ($list as $p) {
                $p = str_replace(':', '-', $p);
                if (!policy_valid_port($p)) { return true; }
                [$lo, $hi] = str_contains($p, '-') ? array_map('intval', explode('-', $p)) : [(int)$p, (int)$p];
                foreach ($mgmtPorts as $m) { if ((int)$m >= $lo && (int)$m <= $hi) { return true; } }
            }
            return false;
        };

        foreach ($objects as $o) {
            if ($o['kind'] !== 'rule' || $o['action'] === 'pass') {
                continue;
            }
            if (!$managerIps) {
                $plan['blockers'][] = "Rule {$o['key']} blocks traffic, and the manager's source addresses are not configured "
                    . '(setting policy_manager_source_ips), so the plan cannot prove it keeps the management path open.';
                continue;
            }
            foreach ($managerIps as $ip) {
                // A destination that is an OPNManager reputation list never contains the firewall's own addresses
                // (security_rep_protected_addresses), so the rule cannot match manager -> firewall traffic.
                $dstA = $tplAlias[strtolower($o['destination'])] ?? null;
                $dstExcludesFirewall = $dstA !== null && (in_array($dstA['alias_type'] ?? '', ['urltable', 'external'], true) || !empty($dstA['emergency']))
                                       && !empty($dstA['excludes_manager']);   // 3.146.0: pfSense's emergency table is a host alias
                $inbound = !$dstExcludesFirewall && $matches($o['source'], $ip) && $portsHit($o['destination_port']);
                if ($inbound && isset($o['mgmt_sources'])) {
                    // A management_access block rule is preceded by its allow rule.
                    $covered = false;
                    foreach ($o['mgmt_sources'] as $src) { if (policy_ip_in($ip, $src)) { $covered = true; } }
                    $inbound = !$covered;
                }
                $outbound = policy_rule_blocks_manager_outbound($o, $ip, $matches, $portsHit);
                if ($inbound || $outbound) {
                    $plan['blockers'][] = sprintf('Rule %s would block the management path %s the manager (%s). '
                        . 'Narrow the rule or add an explicit allow for the manager first.',
                        $o['key'], $inbound ? 'from' : 'to', $ip);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Read-back verification
// ---------------------------------------------------------------------------

if (!function_exists('policy_verify_readback')) {
    /**
     * Whether a configuration read back from the firewall contains exactly the
     * planned managed objects: re-planning the same revision on it must yield
     * no changes, and the set of managed identities must match.
     *
     * @return array{ok:bool, reasons:string[]}
     */
    function policy_verify_readback(string $xml, array $ctx, array $expectedManaged): array {
        $p = policy_plan($xml, $ctx);
        $reasons = array_merge($p['errors'], array_map(fn($c) => "{$c['op']} {$c['kind']} {$c['key']}", $p['changes']));
        $want = array_map(fn($m) => $m['kind'] . ':' . $m['key'], $expectedManaged);
        $got = array_map(fn($m) => $m['kind'] . ':' . $m['key'], $p['managed']);
        sort($want);
        sort($got);
        if ($want !== $got) {
            $reasons[] = 'Managed objects differ from the plan';
        }
        return ['ok' => !$reasons, 'reasons' => $reasons];
    }
}


// ---------------------------------------------------------------------------
// WireGuard remote access (VPN Manager, 3.95.0)
// ---------------------------------------------------------------------------

if (!function_exists('policy_wg_alias_name')) {
    /** The alias holding the networks remote-access clients may reach (split tunnel). */
    function policy_wg_alias_name(int $serverId): string {
        return 'OPNMGR_WG_RA_' . $serverId;
    }

    /** Object key of the server and of each peer: stable, so UUIDs derived from them are stable. */
    function policy_wg_peer_key(string $componentKey, int $peerId): string {
        return $componentKey . '__peer' . $peerId;
    }

    /**
     * Concrete objects for a wireguard_remote_access component: the server, one object per client, an alias of the
     * allowed networks (split tunnel), a WAN rule for the listen port and a rule on the WireGuard interface group.
     *
     * The component renders only for the template and firewall its server belongs to, and only while the keys in the
     * database match the public keys in the revision: a copied component or a rotated key never renders silently.
     */
    function policy_wireguard_objects(array $c, array $s, array $ctx, callable $checkIface, array &$errors, string $where): array {
        if (!function_exists('vpn_wg_valid_key')) {
            require_once __DIR__ . '/../vpn/wireguard.php';
        }
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        $sid = (int)$s['server_id'];
        $q = db()->prepare('SELECT * FROM vpn_wg_servers WHERE id = ?');
        $q->execute([$sid]);
        $srv = $q->fetch(PDO::FETCH_ASSOC);
        if (!$srv) {
            $errors[] = "{$where}: the remote-access server it names does not exist";
            return [];
        }
        if ((int)$srv['template_id'] !== (int)($ctx['template_id'] ?? -1) || (int)$srv['firewall_id'] !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this remote-access server belongs to another firewall or template and cannot be deployed here";
            return [];
        }
        if (!empty($s['removed'])) {
            if ($srv['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the server is still active"; }
            return [];   // nothing to render: policy_plan_wireguard() deletes what this server issued
        }
        if ($srv['status'] !== 'active') {
            $errors[] = "{$where}: the remote-access server was removed; this revision is out of date";
            return [];
        }
        $priv = opnmgr_decrypt($srv['private_key_enc']);
        if (!$priv || vpn_wg_public_key($priv) !== $srv['public_key'] || $srv['public_key'] !== (string)$s['server_public_key']) {
            $errors[] = "{$where}: the server key in the database does not match this revision; create a new revision from the VPN tab";
            return [];
        }
        $name = (string)$s['name'];
        if (!vpn_wg_valid_name($name)) { $errors[] = "{$where}: name '{$name}' may use letters, digits, '.', '_', '-' and spaces (64 at most)"; }
        $port = (string)$s['listen_port'];
        if (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535) { $errors[] = "{$where}: listen port '{$port}' is invalid"; }
        $pool = vpn_wg_pool((string)$s['tunnel_cidr']);
        if (!$pool) { $errors[] = "{$where}: tunnel network '{$s['tunnel_cidr']}' must be a private IPv4 network from /16 to /29"; }
        $host = (string)$s['endpoint_host'];
        if (!policy_valid_ip($host) && !policy_valid_hostname($host)) { $errors[] = "{$where}: endpoint '{$host}' is not an address or host name"; }
        $dns = array_values(array_filter(array_map('trim', explode(',', (string)$s['peer_dns']))));
        foreach ($dns as $d) { if (!policy_valid_ip($d)) { $errors[] = "{$where}: client DNS '{$d}' is not an IP address"; } }
        $mode = (string)$s['access_mode'];
        $allowed = array_values(array_map('strval', (array)$s['allowed_networks']));
        if ($mode === 'split') {
            if (!$allowed) { $errors[] = "{$where}: a split tunnel needs at least one network clients may reach"; }
            foreach ($allowed as $n) { if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $errors[] = "{$where}: '{$n}' is not a network"; } }
        } elseif ($mode !== 'full') {
            $errors[] = "{$where}: access mode must be full or split";
        }
        $wan = (string)$s['wan_interface'];
        $checkIface($wan, $where);
        $keepalive = (int)$s['keepalive'];
        if ($keepalive < 0 || $keepalive > 600) { $errors[] = "{$where}: keepalive must be 0 to 600 seconds"; }
        if ($errors) {
            return [];
        }

        $peers = [];
        $seenIp = [];
        foreach ((array)($c['peers'] ?? []) as $i => $p) {   // unsubstituted: policy_subst() flattens nested lists
            $pid = (int)($p['id'] ?? 0);
            $pq = db()->prepare('SELECT * FROM vpn_wg_peers WHERE id = ? AND server_id = ?');
            $pq->execute([$pid, $sid]);
            $row = $pq->fetch(PDO::FETCH_ASSOC);
            $pw = "{$where} client " . ($i + 1);
            if (!$row || $row['status'] !== 'active') { $errors[] = "{$pw}: not an active client of this server"; continue; }
            if ($row['public_key'] !== (string)($p['public_key'] ?? '') || !vpn_wg_valid_key($row['public_key'])) {
                $errors[] = "{$pw}: its key changed after this revision was made; create a new revision";
                continue;
            }
            if (!vpn_wg_overlaps((string)$s['tunnel_cidr'], $row['tunnel_ip'] . '/32') || isset($seenIp[$row['tunnel_ip']])
                || $row['tunnel_ip'] === vpn_wg_server_ip((string)$s['tunnel_cidr'])) {
                $errors[] = "{$pw}: address {$row['tunnel_ip']} is outside the pool or already used";
                continue;
            }
            $seenIp[$row['tunnel_ip']] = true;
            $psk = opnmgr_decrypt($row['psk_enc']);
            if (!$psk || !vpn_wg_valid_key($psk)) { $errors[] = "{$pw}: its preshared key cannot be read"; continue; }
            $peers[] = ['kind' => 'wg_peer', 'key' => policy_wg_peer_key($c['key'], $pid), 'origin' => $c['key'],
                        'name' => (string)$row['name'], 'pubkey' => $row['public_key'], 'psk' => $psk,
                        'tunneladdress' => $row['tunnel_ip'] . '/32', 'keepalive' => (string)$keepalive];
        }
        if ($errors) {
            return [];
        }
        $all = db()->prepare('SELECT id FROM vpn_wg_peers WHERE server_id = ?');
        $all->execute([$sid]);
        $knownKeys = array_map(fn($id) => policy_wg_peer_key($c['key'], (int)$id), $all->fetchAll(PDO::FETCH_COLUMN));

        $serverIp = vpn_wg_server_ip((string)$s['tunnel_cidr']);
        $objects = [[
            'kind' => 'wg_server', 'key' => $c['key'], 'origin' => $c['key'], 'name' => $name, 'port' => $port,
            'tunneladdress' => $serverIp . '/' . $pool['prefix'], 'tunnel_cidr' => (string)$s['tunnel_cidr'],
            'privkey' => $priv, 'pubkey' => $srv['public_key'], 'peer_dns' => implode(',', $dns),
            'endpoint' => $host . ':' . $port, 'peer_keys' => array_column($peers, 'key'), 'known_peer_keys' => $knownKeys,
        ]];
        $objects = array_merge($objects, $peers);
        $label = 'WireGuard remote access ' . $name;
        $dest = 'any';
        if ($mode === 'split') {
            $dest = policy_wg_alias_name($sid);
            $objects[] = ['kind' => 'alias', 'key' => $c['key'] . '__nets', 'origin' => $c['key'], 'name' => $dest,
                          'alias_type' => 'network', 'content' => $allowed, 'description' => $label . ': networks clients may reach'];
        }
        $objects[] = ['kind' => 'rule', 'key' => $c['key'] . '__wan', 'origin' => $c['key'], 'action' => 'pass',
                      'interfaces' => [$wan], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'udp',
                      'source' => 'any', 'source_port' => '', 'destination' => 'self', 'destination_port' => $port,
                      'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': clients connect'];
        $objects[] = ['kind' => 'rule', 'key' => $c['key'] . '__tunnel', 'origin' => $c['key'], 'action' => 'pass',
                      'interfaces' => ['wireguard'], 'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'any',
                      'source' => (string)$s['tunnel_cidr'], 'source_port' => '', 'destination' => $dest, 'destination_port' => '',
                      'log' => false, 'floating' => false, 'position' => 'top',
                      'description' => $label . ($mode === 'full' ? ': clients reach everything' : ': clients reach allowed networks')];
        return $objects;
    }

    /**
     * Write the server and clients into OPNsense/wireguard, keep unmanaged instances untouched, and delete clients
     * this template issued that are no longer in the revision (revoked, or rotated under a new key).
     */
    function policy_plan_wireguard(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan, array $ctx = []): void {
        if (!function_exists('vpn_wg_overlaps')) {
            require_once __DIR__ . '/../vpn/wireguard.php';
        }
        $servers = array_values(array_filter($objects, fn($o) => $o['kind'] === 'wg_server'));
        $peers = array_values(array_filter($objects, fn($o) => $o['kind'] === 'wg_peer'));
        $wg = policy_dom_path($root, 'OPNsense/wireguard');
        $srvSec = $wg ? policy_dom_child($wg, 'server') : null;
        $cliSec = $wg ? policy_dom_child($wg, 'client') : null;
        $genSec = $wg ? policy_dom_child($wg, 'general') : null;

        // Removed site-to-site links: delete exactly the instance and peer they created on this firewall.
        foreach (array_filter($objects, fn($o) => $o['kind'] === 'wg_remove') as $o) {
            foreach ([[$srvSec, 'servers', 'server', 'wg_server'], [$cliSec, 'clients', 'client', 'wg_peer']] as [$sec, $boxName, $tag, $kind]) {
                $box = $sec ? policy_dom_child($sec, $boxName) : null;
                foreach ($box ? policy_dom_children($box, $tag) : [] as $n) {
                    if (in_array($n->getAttribute('uuid'), $o['uuids'], true)) {
                        $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => 'removed:' . $n->getAttribute('uuid'),
                                              'identity' => (string)policy_dom_text($n, 'name'), 'fields' => [], 'object' => []];
                        policy_dom_remove($n);
                    }
                }
            }
        }

        // Networks routed into a tunnel must not capture this firewall's own networks, its WAN address or the manager.
        $ownNets = [];
        $wanAddrs = [];
        if ($ifs = policy_dom_child($root, 'interfaces')) {
            foreach (policy_dom_children($ifs) as $i) {
                $ip = (string)policy_dom_text($i, 'ipaddr');
                $bits = (string)policy_dom_text($i, 'subnet');
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($bits)) {
                    $ownNets[$i->nodeName] = $ip . '/' . $bits;
                    if ($i->nodeName === 'wan') { $wanAddrs[] = $ip; }
                }
            }
        }
        // Networks other WireGuard peers on this firewall already route (their allowed IPs), excluding our own objects.
        $ownUuids = [];
        foreach ($servers as $o) {
            foreach (array_merge([$o['key']], $o['known_peer_keys'] ?? []) as $k) { $ownUuids[policy_uuid($tpl, $k)] = true; }
        }
        $routedByOthers = [];
        $cliBoxAll = $cliSec ? policy_dom_child($cliSec, 'clients') : null;
        foreach ($cliBoxAll ? policy_dom_children($cliBoxAll, 'client') : [] as $n) {
            if (isset($ownUuids[$n->getAttribute('uuid')]) || policy_dom_text($n, 'enabled') !== '1') { continue; }
            foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'tunneladdress')))) as $a) {
                if (!str_contains($a, ':')) { $routedByOthers[] = [$a, (string)policy_dom_text($n, 'name')]; }
            }
        }
        foreach ($servers as $o) {
            foreach ($routedByOthers as [$a, $who]) {
                if (!empty($o['tunnel_cidr']) && vpn_wg_overlaps($o['tunnel_cidr'], $a)) {
                    $plan['blockers'][] = "{$o['name']}: the tunnel network {$o['tunnel_cidr']} overlaps {$a}, which the existing WireGuard peer '{$who}' on this firewall already routes";
                    break;
                }
            }
        }
        foreach ($peers as $p) {
            foreach ($p['route_check'] ?? [] as $net) {
                foreach ($routedByOthers as [$a, $who]) {
                    if (vpn_wg_overlaps($net, $a)) {
                        $plan['blockers'][] = "{$p['name']}: the remote network {$net} is already routed to the existing WireGuard peer '{$who}' ({$a}) on this firewall; two tunnels cannot carry the same network. Remove or change that peer first, or choose other networks";
                    }
                }
                foreach ($ownNets as $ifName => $own) {
                    if ($ifName !== 'lo0' && vpn_wg_overlaps($net, $own)) {
                        $plan['blockers'][] = "{$p['name']}: the remote network {$net} overlaps this firewall's {$ifName} network ({$own}); traffic for it would be routed into the tunnel";
                    }
                }
                $peerEp = (string)($p['serveraddress'] ?? '');
                if (filter_var($peerEp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && vpn_wg_overlaps($net, $peerEp . '/32')) {
                    $plan['blockers'][] = "{$p['name']}: the remote network {$net} contains the other site's own endpoint {$peerEp}; the tunnel would route itself into the tunnel and never come up";
                }
                foreach (array_merge($ctx['manager_ips'] ?? [], $wanAddrs) as $addr) {
                    if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && vpn_wg_overlaps($net, $addr . '/32')) {
                        $plan['blockers'][] = "{$p['name']}: the remote network {$net} contains {$addr} (the manager or this firewall's WAN address); routing it into the tunnel could cut management off";
                    }
                }
            }
        }
        if (!$servers) {
            // Remote access removed from this template: delete the server and every client it issued.
            if (!$srvSec || !$cliSec) {
                return;
            }
            try {
                $q = db()->prepare("SELECT id FROM vpn_wg_servers WHERE template_id = ? AND status = 'removed'");
                $q->execute([$tpl]);
                $gone = $q->fetchAll(PDO::FETCH_COLUMN);
            } catch (Throwable $e) {
                return;
            }
            foreach ($gone as $sid) {
                $own = [policy_uuid($tpl, 'wg_ra') => 'wg_server'];
                $pq = db()->prepare('SELECT id FROM vpn_wg_peers WHERE server_id = ?');
                $pq->execute([(int)$sid]);
                foreach ($pq->fetchAll(PDO::FETCH_COLUMN) as $pid) { $own[policy_uuid($tpl, policy_wg_peer_key('wg_ra', (int)$pid))] = 'wg_peer'; }
                foreach ([[$srvSec, 'servers', 'server'], [$cliSec, 'clients', 'client']] as [$sec, $boxName, $tag]) {
                    $box = policy_dom_child($sec, $boxName);
                    if (!$box) { continue; }
                    foreach (policy_dom_children($box, $tag) as $n) {
                        $u = $n->getAttribute('uuid');
                        if (isset($own[$u])) {
                            $plan['changes'][] = ['op' => 'delete', 'kind' => $own[$u], 'key' => 'removed:' . $u,
                                                  'identity' => (string)policy_dom_text($n, 'name'), 'fields' => [], 'object' => []];
                            policy_dom_remove($n);
                        }
                    }
                }
            }
            return;
        }
        if (!$srvSec || !$cliSec || !$genSec || !$srvSec->getAttribute('version') || !$cliSec->getAttribute('version')) {
            $plan['blockers'][] = 'WireGuard has never been configured on this firewall, so its configuration sections do not exist yet. '
                . 'Open VPN > WireGuard on the firewall once and save (no instance needed), take a new backup, and plan again.';
            return;
        }
        $srvBox = policy_dom_ensure($srvSec, 'servers');
        $cliBox = policy_dom_ensure($cliSec, 'clients');
        $byUuid = fn(DOMElement $box, string $tag) => array_reduce(policy_dom_children($box, $tag),
            function ($acc, $n) { $acc[$n->getAttribute('uuid')] = $n; return $acc; }, []);

        foreach ($servers as $o) {
            $uuid = policy_uuid($tpl, $o['key']);
            $srvNodes = $byUuid($srvBox, 'server');
            $node = $srvNodes[$uuid] ?? null;
            $usedInstances = [];
            foreach ($srvNodes as $u => $n) {
                if ($u === $uuid) { continue; }
                $usedInstances[] = (int)policy_dom_text($n, 'instance');
                if ((string)policy_dom_text($n, 'port') === $o['port'] && policy_dom_text($n, 'enabled') === '1') {
                    $plan['blockers'][] = "WireGuard instance '" . policy_dom_text($n, 'name') . "' on this firewall already listens on port {$o['port']}; choose another port";
                }
                foreach (array_filter(array_map('trim', explode(',', (string)policy_dom_text($n, 'tunneladdress')))) as $net) {
                    if (str_contains($net, ':')) { continue; }
                    if (vpn_wg_overlaps($o['tunnel_cidr'], $net)) {
                        $plan['blockers'][] = "The tunnel network {$o['tunnel_cidr']} overlaps instance '" . policy_dom_text($n, 'name') . "' ({$net}); choose another network";
                    }
                }
                if (strcasecmp((string)policy_dom_text($n, 'name'), $o['name']) === 0) {
                    $plan['blockers'][] = "A WireGuard instance named '{$o['name']}' already exists on this firewall; choose another name";
                }
            }
            $instance = $node !== null ? (string)policy_dom_text($node, 'instance') : null;
            if ($instance === null || $instance === '') {
                $i = 0;
                while (in_array($i, $usedInstances, true)) { $i++; }
                $instance = (string)$i;
            }
            // Client UUIDs: ours, plus any client someone attached to this server on the firewall (kept, not managed).
            $peerUuids = array_map(fn($k) => policy_uuid($tpl, $k), $o['peer_keys']);
            $ownAll = array_flip(array_map(fn($k) => policy_uuid($tpl, $k), $o['known_peer_keys']));
            if ($node !== null) {
                foreach (array_filter(explode(',', (string)policy_dom_text($node, 'peers'))) as $u) {
                    if (!isset($ownAll[$u]) && !in_array($u, $peerUuids, true)) { $peerUuids[] = $u; }
                }
            }
            $fields = [
                'enabled' => '1', 'name' => $o['name'], 'instance' => $instance, 'pubkey' => $o['pubkey'], 'privkey' => $o['privkey'],
                'port' => $o['port'], 'mtu' => '', 'dns' => '', 'tunneladdress' => $o['tunneladdress'], 'disableroutes' => '0',
                'gateway' => '', 'carp_depend_on' => '', 'peers' => implode(',', $peerUuids), 'debug' => '0',
                'endpoint' => $o['endpoint'], 'peer_dns' => $o['peer_dns'],
            ];
            $summary = ['name' => $o['name'], 'port' => $o['port'], 'tunnel' => $o['tunneladdress'], 'clients' => count($o['peer_keys'])];
            $plan['managed'][] = ['kind' => 'wg_server', 'key' => $o['key']];
            if ($node !== null) {
                $diff = policy_apply_fields($node, $fields);
                $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'wg_server', 'key' => $o['key'],
                                      'identity' => $o['name'], 'fields' => $diff, 'object' => $summary];
            } else {
                [$indent, $unit] = policy_dom_child_indent($srvBox);
                policy_dom_insert($srvBox, policy_dom_build($doc, 'server', $fields, ['uuid' => $uuid], $indent, $unit));
                $plan['changes'][] = ['op' => 'create', 'kind' => 'wg_server', 'key' => $o['key'], 'identity' => $o['name'],
                                      'fields' => [], 'object' => $summary];
            }

            // Clients.
            $cliNodes = $byUuid($cliBox, 'client');
            $wanted = [];
            foreach ($peers as $p) {
                if (!in_array($p['key'], $o['peer_keys'], true)) { continue; }
                $pu = policy_uuid($tpl, $p['key']);
                $wanted[$pu] = true;
                foreach ($cliNodes as $u => $n) {
                    if ($u !== $pu && !isset($ownAll[$u]) && policy_dom_text($n, 'pubkey') === $p['pubkey']) {
                        $plan['blockers'][] = "Client '{$p['name']}': an unmanaged WireGuard peer on this firewall already uses its public key";
                    }
                }
                $pf = ['enabled' => '1', 'name' => $p['name'], 'pubkey' => $p['pubkey'], 'psk' => $p['psk'],
                       'tunneladdress' => $p['tunneladdress'], 'serveraddress' => (string)($p['serveraddress'] ?? ''),
                       'serverport' => (string)($p['serverport'] ?? ''), 'keepalive' => $p['keepalive']];
                $psum = ['name' => $p['name'], 'address' => $p['tunneladdress']];
                $plan['managed'][] = ['kind' => 'wg_peer', 'key' => $p['key']];
                if (isset($cliNodes[$pu])) {
                    $diff = policy_apply_fields($cliNodes[$pu], $pf);
                    $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'wg_peer', 'key' => $p['key'],
                                          'identity' => $p['name'], 'fields' => $diff, 'object' => $psum];
                } else {
                    [$indent, $unit] = policy_dom_child_indent($cliBox);
                    policy_dom_insert($cliBox, policy_dom_build($doc, 'client', $pf, ['uuid' => $pu], $indent, $unit));
                    $plan['changes'][] = ['op' => 'create', 'kind' => 'wg_peer', 'key' => $p['key'], 'identity' => $p['name'],
                                          'fields' => [], 'object' => $psum];
                }
            }
            // Clients this server issued that the revision no longer has: revoked.
            foreach ($cliNodes as $u => $n) {
                if (isset($ownAll[$u]) && !isset($wanted[$u])) {
                    $plan['changes'][] = ['op' => 'delete', 'kind' => 'wg_peer', 'key' => 'revoked:' . $u,
                                          'identity' => (string)policy_dom_text($n, 'name'), 'fields' => [], 'object' => []];
                    policy_dom_remove($n);
                }
            }
        }

        if (policy_dom_text($genSec, 'enabled') !== '1') {
            $before = policy_dom_text($genSec, 'enabled');
            policy_dom_set($genSec, 'enabled', '1');
            $plan['changes'][] = ['op' => 'modify', 'kind' => 'wg_general', 'key' => 'wireguard_general', 'identity' => 'WireGuard',
                                  'fields' => ['enabled' => [$before, '1']], 'object' => []];
        }
    }
}

if (!function_exists('policy_wg_link_objects')) {
    /**
     * Concrete objects for one side of a WireGuard site-to-site link (3.96.0). The firewall being planned decides the
     * side: side A takes the first host of the /30 transfer network, side B the second. Renders only in the link's
     * own template, on one of its two firewalls, with keys that match the database.
     */
    function policy_wg_link_objects(array $c, array $ctx, callable $checkIface, array &$errors, string $where): array {
        if (!function_exists('vpn_wg_valid_key')) {
            require_once __DIR__ . '/../vpn/wireguard.php';
        }
        if (!function_exists('opnmgr_decrypt')) {
            require_once __DIR__ . '/../crypto.php';
        }
        $q = db()->prepare('SELECT * FROM vpn_wg_links WHERE id = ?');
        $q->execute([(int)($c['link_id'] ?? 0)]);
        $link = $q->fetch(PDO::FETCH_ASSOC);
        $fid = (int)($ctx['firewall_id'] ?? -1);
        if (!$link || (int)$link['template_id'] !== (int)($ctx['template_id'] ?? -1)
            || !in_array($fid, [(int)$link['a_firewall_id'], (int)$link['b_firewall_id']], true)) {
            $errors[] = "{$where}: this site-to-site link does not belong to this template and firewall";
            return [];
        }
        $me = $fid === (int)$link['a_firewall_id'] ? 'a' : 'b';
        $them = $me === 'a' ? 'b' : 'a';
        $key = (string)$c['key'];
        $peerKey = $key . '__peer';
        if (!empty($c['removed'])) {
            if ($link['status'] !== 'removed') { $errors[] = "{$where}: marked removed, but the link is still active"; return []; }
            return [['kind' => 'wg_remove', 'key' => $key . '__remove', 'origin' => $key,
                     'uuids' => [policy_uuid((int)$ctx['template_id'], $key), policy_uuid((int)$ctx['template_id'], $peerKey)]]];
        }
        if ($link['status'] !== 'active') {
            $errors[] = "{$where}: the link was removed; this revision is out of date";
            return [];
        }
        foreach (['a', 'b'] as $side) {
            if ($link["{$side}_public_key"] !== (string)($c["{$side}_public_key"] ?? '')) {
                $errors[] = "{$where}: the keys changed after this revision was made; create a new revision from the VPN tab";
                return [];
            }
        }
        $priv = opnmgr_decrypt($link["{$me}_private_key_enc"]);
        $psk = opnmgr_decrypt($link['psk_enc']);
        if (!$priv || vpn_wg_public_key($priv) !== $link["{$me}_public_key"] || !$psk || !vpn_wg_valid_key($psk)) {
            $errors[] = "{$where}: this side's keys cannot be read";
            return [];
        }
        [$net, $bits] = array_pad(explode('/', (string)$c['tunnel_cidr'], 2), 2, '');
        $base = ip2long($net);
        if ($base === false || $bits !== '30' || ($base & 3) !== 0) {
            $errors[] = "{$where}: the transfer network must be an aligned /30";
            return [];
        }
        $ip = ['a' => long2ip($base + 1), 'b' => long2ip($base + 2)];
        $name = (string)$c['name'];
        if (!vpn_wg_valid_name($name)) { $errors[] = "{$where}: name '{$name}' is not valid on the firewall"; }
        $myNets = array_values(array_map('strval', (array)$c["{$me}_networks"]));
        $theirNets = array_values(array_map('strval', (array)$c["{$them}_networks"]));
        foreach (array_merge($myNets, $theirNets) as $n) {
            if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { $errors[] = "{$where}: '{$n}' is not a network"; }
        }
        foreach ($myNets as $m) {
            foreach ($theirNets as $t) {
                if (vpn_wg_overlaps($m, $t)) { $errors[] = "{$where}: {$m} on this side overlaps {$t} on the other side; the sites need distinct networks"; }
            }
        }
        $wan = (string)$c["{$me}_wan_interface"];
        $checkIface($wan, $where);
        if ($errors) {
            return [];
        }
        $tpl = (int)$ctx['template_id'];
        $port = (string)$c["{$me}_port"];
        $label = 'WireGuard link ' . $name;
        $local = 'OPNMGR_WG_S2S_' . (int)$link['id'] . '_LOCAL';
        $remote = 'OPNMGR_WG_S2S_' . (int)$link['id'] . '_REMOTE';
        return [
            ['kind' => 'wg_server', 'key' => $key, 'origin' => $key, 'name' => $name, 'port' => $port,
             'tunneladdress' => $ip[$me] . '/30', 'tunnel_cidr' => (string)$c['tunnel_cidr'], 'privkey' => $priv,
             'pubkey' => $link["{$me}_public_key"], 'peer_dns' => '', 'endpoint' => '', 'peer_keys' => [$peerKey], 'known_peer_keys' => [$peerKey]],
            ['kind' => 'wg_peer', 'key' => $peerKey, 'origin' => $key, 'name' => $name . ' peer', 'pubkey' => $link["{$them}_public_key"],
             'psk' => $psk, 'tunneladdress' => implode(',', array_merge([$ip[$them] . '/32'], $theirNets)),
             'serveraddress' => (string)$c["{$them}_endpoint"], 'serverport' => (string)$c["{$them}_port"],
             'keepalive' => (string)(int)$c['keepalive'], 'route_check' => $theirNets],
            ['kind' => 'alias', 'key' => $key . '__local', 'origin' => $key, 'name' => $local, 'alias_type' => 'network',
             'content' => $myNets, 'description' => $label . ': networks at this site'],
            ['kind' => 'alias', 'key' => $key . '__remote', 'origin' => $key, 'name' => $remote, 'alias_type' => 'network',
             'content' => $theirNets, 'description' => $label . ': networks at the other site'],
            ['kind' => 'rule', 'key' => $key . '__wan', 'origin' => $key, 'action' => 'pass', 'interfaces' => [$wan], 'direction' => 'in',
             'ipprotocol' => 'inet', 'protocol' => 'udp', 'source' => 'any', 'source_port' => '', 'destination' => 'self',
             'destination_port' => $port, 'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': tunnel'],
            ['kind' => 'rule', 'key' => $key . '__in', 'origin' => $key, 'action' => 'pass', 'interfaces' => ['wireguard'], 'direction' => 'in',
             'ipprotocol' => 'inet', 'protocol' => 'any', 'source' => $remote, 'source_port' => '', 'destination' => $local,
             'destination_port' => '', 'log' => false, 'floating' => false, 'position' => 'top', 'description' => $label . ': other site to this site'],
        ];
    }
}

